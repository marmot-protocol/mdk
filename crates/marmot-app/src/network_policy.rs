//! Installation-wide network policy persistence. The policy lives in the
//! root's shared store; proxy credentials are sealed there under the root's
//! network policy key, the one secret kept in the platform keyring.

use std::path::Path;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use marmot_account::{NetworkPolicyKey, NetworkPolicyKeyStore};
use rand::Rng as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use storage_sqlite::{
    NetworkPolicyKeyRef, NetworkPolicySealing, NetworkPolicySnapshot,
    SealedNetworkPolicyCredential, SqliteSharedStorage, StoredNetworkPolicy,
};
use transport_nostr_adapter::network_proxy::{self as proxy, NetworkPolicy};
use zeroize::Zeroizing;

use crate::AppError;

const SHARED_DB_FILE: &str = "shared.sqlite3";

/// Binds a sealed credential to its purpose, key and policy, so ciphertext
/// copied to another row or root fails to open.
const CREDENTIAL_AAD_PREFIX: &[u8] = b"mdk-network-policy-credential-v1";

/// Prepare and canonicalize the root once, preserving existing permissions
/// and rejecting untrusted aliases through the private directory walk.
pub(crate) fn resolve_root(root: &Path) -> Result<std::path::PathBuf, AppError> {
    let root = std::path::absolute(root).map_err(unavailable)?;
    fs_private::create_missing_dirs_private(&root).map_err(unavailable)?;
    root.canonicalize().map_err(unavailable)
}

fn storage(root: &Path) -> Result<SqliteSharedStorage, AppError> {
    SqliteSharedStorage::open(root.join(SHARED_DB_FILE)).map_err(unavailable)
}

/// A fresh random identifier for a key or a save.
fn random_id() -> String {
    let mut bytes = [0u8; 16];
    UnwrapErr(SysRng).fill_bytes(&mut bytes);
    hex::encode(bytes)
}

const KEY_ID_PREFIX: &str = "network-policy-key-";

fn new_key_id() -> String {
    format!("{KEY_ID_PREFIX}{}", random_id())
}

/// Whether `key_id` has the form [`new_key_id`] generates. The stored
/// reference is data: a row naming anything else, such as an account's
/// signing-key entry, must never reach the keyring.
fn is_generated_key_id(key_id: &str) -> bool {
    key_id.strip_prefix(KEY_ID_PREFIX).is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn checked_key_ref(key_ref: NetworkPolicyKeyRef) -> Result<NetworkPolicyKeyRef, AppError> {
    if is_generated_key_id(&key_ref.key_id) {
        Ok(key_ref)
    } else {
        Err(unavailable(
            "the stored network policy key reference is not one MDK generated",
        ))
    }
}

/// Read the saved policy without installing it. `None` means no override; the
/// legacy environment fallback still applies. A sealed credential is opened
/// with the root's network policy key, read from the keyring service recorded
/// with it. A missing key or a credential that fails to open is an error,
/// never direct mode.
///
/// Use this before a client is open on `root`: like [`set_network_policy`],
/// it takes the root's runtime lease and refuses while a client holds it. With
/// a client open, use [`crate::MarmotApp::load_network_policy`].
pub fn load_network_policy(root: impl AsRef<Path>) -> Result<Option<NetworkPolicy>, AppError> {
    let _guard = persist_lock();
    let root = &resolve_root(root.as_ref())?;
    let snapshot = {
        let _lease = acquire_free_lease(root)?;
        ensure_not_resetting(root)?;
        read_snapshot(root)?
    };
    Ok(open_snapshot(snapshot)?.map(|(policy, _)| policy))
}

/// [`load_network_policy`] on an open client's shared store. The caller
/// holds that client's storage admission only while this reads.
pub(crate) fn snapshot_on_open_root(
    storage: &SqliteSharedStorage,
) -> Result<NetworkPolicySnapshot, AppError> {
    storage.network_policy_snapshot().map_err(unavailable)
}

/// Open a snapshot's sealed credential. The SQLite read is already finished,
/// so keyring I/O never holds the shared store.
pub(crate) fn open_snapshot(
    snapshot: NetworkPolicySnapshot,
) -> Result<Option<(NetworkPolicy, String)>, AppError> {
    let NetworkPolicySnapshot { saved, key } = snapshot;
    let Some((stored, save_token)) = saved else {
        return Ok(None);
    };
    let Some(endpoint) = &stored.proxy_endpoint else {
        return Ok(Some((NetworkPolicy::Off, save_token)));
    };
    let addr = endpoint
        .parse::<std::net::SocketAddr>()
        .map_err(|_| unavailable("the saved proxy endpoint is malformed"))?;
    let credentials = match &stored.sealed_credential {
        Some(sealed) => {
            let key_ref =
                key.ok_or_else(|| unavailable("the network policy key reference is missing"))?;
            let key = read_key(&key_ref)?
                .ok_or_else(|| unavailable("the network policy key is missing from the keyring"))?;
            Some(open_credential(&key, &key_ref, &stored, sealed)?)
        }
        None => None,
    };
    let policy = NetworkPolicy::Required(proxy::ProxyConfig {
        addr,
        credentials,
        tor_egress: stored.tor_egress,
    });
    proxy::validate_network_policy(&policy).map_err(unavailable)?;
    Ok(Some((policy, save_token)))
}

/// Read the root's policy and key reference in one transaction and close the
/// connection before any keyring I/O. A root without a shared store has saved
/// nothing; reading it neither creates the store nor touches the root.
fn read_snapshot(root: &Path) -> Result<NetworkPolicySnapshot, AppError> {
    if !root
        .join(SHARED_DB_FILE)
        .try_exists()
        .map_err(unavailable)?
    {
        return Ok(NetworkPolicySnapshot {
            saved: None,
            key: None,
        });
    }
    let storage = storage(root)?;
    let snapshot = storage.network_policy_snapshot().map_err(unavailable);
    let closed = storage.close().map_err(unavailable);
    let snapshot = snapshot?;
    closed?;
    Ok(snapshot)
}

/// The saved policy of a root whose lease the caller holds.
fn load_saved_policy(root: &Path) -> Result<Option<(NetworkPolicy, String)>, AppError> {
    open_snapshot(read_snapshot(root)?)
}

/// The root's runtime lease for a free load or save: these open their own
/// connection, which a client's close could not see.
fn acquire_free_lease(root: &Path) -> Result<crate::MarmotRootRuntimeLease, AppError> {
    crate::MarmotRootRuntimeLease::try_acquire(root).map_err(|error| match error {
        AppError::RuntimeBusy => {
            unavailable("a client is open on this root; use it so closing it waits for this call")
        }
        other => unavailable(other),
    })
}

/// What [`set_network_policy`] did with a valid policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkPolicySave {
    /// Saved, and this process now routes by it.
    Installed,
    /// Saved, but this process already has a different policy installed, or an
    /// invalid latched `WN_SOCKS5_*` environment and so no usable policy. The
    /// saved one applies from the next launch; `network_status` keeps
    /// reporting the installed state until then.
    SavedForRestart,
}

/// Validate and save a policy, then install it if this process has none yet.
/// A process routes by one policy for its lifetime, so a change made after any
/// client exists is saved for the next launch rather than refused.
///
/// The save is one durable SQLite commit: once this returns, it survives a
/// system crash. Credentials are sealed under the root's network policy key.
/// The first authenticated save on a root with no key writes a new key to the
/// keyring under `keychain_service` and records it in the same commit as the
/// credential; later saves reuse the recorded key and write no keyring entry.
/// A recorded key this process cannot read fails the save closed, like a
/// load: it is never replaced, and resetting the root is the way forward.
/// A first key write the keyring reports as failed records nothing and keeps
/// the previous saved policy; retrying the save does not need a reset.
///
/// Use this before a client is open on `root`: it takes the root's runtime
/// lease for the save and refuses while a client holds it. With a client
/// open, use [`crate::MarmotApp::set_network_policy`], which coordinates with
/// closing that client's storage.
pub fn set_network_policy(
    root: impl AsRef<Path>,
    keychain_service: &str,
    policy: &NetworkPolicy,
) -> Result<NetworkPolicySave, AppError> {
    let _guard = persist_lock();
    proxy::validate_network_policy(policy).map_err(invalid)?;
    let root = &resolve_root(root.as_ref())?;
    // Refuse while a client owns the root: its close could not see this save.
    let _lease = acquire_free_lease(root)?;
    ensure_not_resetting(root)?;
    let storage = storage(root)?;
    let result = save_policy(&storage, keychain_service, policy);
    // Closing releases the connection even when it reports an error, and a
    // save that committed stands: reporting it failed would tell the caller
    // its policy was not saved.
    let closed = storage.close();
    let saved = result?;
    if closed.is_err() {
        tracing::warn!(
            target: "marmot_app::network_policy",
            method = "set_network_policy",
            "closing the shared store after a committed policy save reported an error"
        );
    }
    Ok(apply_saved(root, policy, saved))
}

/// [`set_network_policy`] for a root whose client is open and holds its
/// lease; the caller holds that client's storage admission.
pub(crate) fn set_network_policy_on_open_root(
    root: &Path,
    storage: &SqliteSharedStorage,
    keychain_service: &str,
    policy: &NetworkPolicy,
) -> Result<NetworkPolicySave, AppError> {
    let _guard = persist_lock();
    proxy::validate_network_policy(policy).map_err(invalid)?;
    let saved = save_policy(storage, keychain_service, policy)?;
    Ok(apply_saved(root, policy, saved))
}

/// Install a saved policy if this process has none yet, and record a save
/// left for restart.
fn apply_saved(root: &Path, policy: &NetworkPolicy, save_token: String) -> NetworkPolicySave {
    // The policy validated, so the only refusal left is a different policy
    // already routing this process. Clients this process opens on the root
    // keep that live policy until restart, for as long as the root holds this
    // very save. Every save replaces the root's entry, so a save matching the
    // live policy clears it.
    let outcome = match proxy::set_network_policy(policy) {
        Ok(()) => NetworkPolicySave::Installed,
        Err(_) => NetworkPolicySave::SavedForRestart,
    };
    let pending = (outcome == NetworkPolicySave::SavedForRestart).then_some(save_token);
    record_pending_restart(root, pending);
    outcome
}

/// Seal and commit `policy` on an open store. Returns the save's token.
fn save_policy(
    storage: &SqliteSharedStorage,
    keychain_service: &str,
    policy: &NetworkPolicy,
) -> Result<String, AppError> {
    let mut sealed_under = None;
    let stored = match policy {
        NetworkPolicy::Off => StoredNetworkPolicy {
            proxy_endpoint: None,
            tor_egress: false,
            sealed_credential: None,
        },
        NetworkPolicy::Required(proxy) => {
            let mut stored = StoredNetworkPolicy {
                proxy_endpoint: Some(proxy.addr.to_string()),
                tor_egress: proxy.tor_egress,
                sealed_credential: None,
            };
            // The keyring opens only when this policy has a credential, so Off
            // and an unauthenticated proxy save on a host without one.
            if let Some(credentials) = &proxy.credentials {
                let sealing = sealing_key(storage, keychain_service)?;
                stored.sealed_credential = Some(seal_credential(
                    &sealing.key,
                    &sealing.key_ref,
                    &stored,
                    credentials,
                )?);
                sealed_under = Some(sealing);
            }
            stored
        }
    };
    let save_token = random_id();
    // A failure leaves a key this save created referenced by nothing: one
    // keyring entry that protects nothing. It is not deleted here, because
    // deleting is itself a keyring write, which on Android can replace
    // entries other processes wrote since this one loaded the keyring.
    storage
        .set_network_policy(
            &stored,
            sealed_under.as_ref().map(|sealing| NetworkPolicySealing {
                key: &sealing.key_ref,
                first: sealing.first,
            }),
            &save_token,
        )
        .map_err(|error| match error {
            cgka_traits::storage::StorageError::NotFound => {
                unavailable("the network policy key changed during the save; save again")
            }
            other => unavailable(other),
        })?;
    Ok(save_token)
}

/// The key a save seals its credential under.
struct SealingKey {
    key_ref: NetworkPolicyKeyRef,
    key: NetworkPolicyKey,
    /// A new key for a root that records none.
    first: bool,
}

/// The key to seal a credential under: the root's recorded key, or for a root
/// with none, a new key written to the keyring under `keychain_service`.
///
/// A recorded key this process cannot read fails closed. It is never taken as
/// lost and replaced: an unreadable key may still be on disk, and replacing it
/// would orphan the saved credential sealed under it. A keyring that fails to
/// answer is an error, never a missing key.
fn sealing_key(
    storage: &SqliteSharedStorage,
    keychain_service: &str,
) -> Result<SealingKey, AppError> {
    if let Some(key_ref) = storage.network_policy_key().map_err(unavailable)? {
        let key_ref = checked_key_ref(key_ref)?;
        let key = read_key(&key_ref)?.ok_or_else(missing_key)?;
        return Ok(SealingKey {
            key_ref,
            key,
            first: false,
        });
    }
    let key_ref = NetworkPolicyKeyRef {
        key_id: new_key_id(),
        service: keychain_service.trim().to_owned(),
    };
    let mut key = Zeroizing::new([0_u8; 32]);
    UnwrapErr(SysRng).fill_bytes(key.as_mut_slice());
    NetworkPolicyKeyStore::new(&key_ref.service)
        .and_then(|keys| keys.write(&key_ref.key_id, &key))
        .map_err(unavailable)?;
    Ok(SealingKey {
        key_ref,
        key,
        first: true,
    })
}

fn missing_key() -> AppError {
    unavailable(
        "the network policy key is missing from the keyring; reset this root to save credentials again",
    )
}

fn read_key(key_ref: &NetworkPolicyKeyRef) -> Result<Option<NetworkPolicyKey>, AppError> {
    if !is_generated_key_id(&key_ref.key_id) {
        return Err(unavailable(
            "the stored network policy key reference is not one MDK generated",
        ));
    }
    NetworkPolicyKeyStore::new(&key_ref.service)
        .and_then(|keys| keys.read(&key_ref.key_id))
        .map_err(unavailable)
}

fn credential_aad(key_ref: &NetworkPolicyKeyRef, stored: &StoredNetworkPolicy) -> Vec<u8> {
    let endpoint = stored.proxy_endpoint.as_deref().unwrap_or_default();
    let mut aad = CREDENTIAL_AAD_PREFIX.to_vec();
    for field in [key_ref.key_id.as_bytes(), endpoint.as_bytes()] {
        aad.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
        aad.extend_from_slice(field);
    }
    aad.push(u8::from(stored.tor_egress));
    aad
}

/// Length-prefixed so neither field's bytes can be mistaken for the other.
fn seal_credential(
    key: &NetworkPolicyKey,
    key_ref: &NetworkPolicyKeyRef,
    stored: &StoredNetworkPolicy,
    credentials: &proxy::Credentials,
) -> Result<SealedNetworkPolicyCredential, AppError> {
    let mut plaintext = Zeroizing::new(Vec::new());
    for field in [
        credentials.username.as_bytes(),
        credentials.password.as_bytes(),
    ] {
        plaintext.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
        plaintext.extend_from_slice(field);
    }
    let mut nonce = [0_u8; 12];
    UnwrapErr(SysRng).fill_bytes(&mut nonce);
    let ciphertext = ChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| unavailable("the proxy credentials could not be sealed"))?
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &plaintext,
                aad: &credential_aad(key_ref, stored),
            },
        )
        .map_err(|_| unavailable("the proxy credentials could not be sealed"))?;
    Ok(SealedNetworkPolicyCredential { nonce, ciphertext })
}

fn open_credential(
    key: &NetworkPolicyKey,
    key_ref: &NetworkPolicyKeyRef,
    stored: &StoredNetworkPolicy,
    sealed: &SealedNetworkPolicyCredential,
) -> Result<proxy::Credentials, AppError> {
    let corrupt = || unavailable("the saved proxy credentials do not open with the root's key");
    let plaintext = Zeroizing::new(
        ChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|_| corrupt())?
            .decrypt(
                (&sealed.nonce).into(),
                Payload {
                    msg: &sealed.ciphertext,
                    aad: &credential_aad(key_ref, stored),
                },
            )
            .map_err(|_| corrupt())?,
    );
    let mut rest = plaintext.as_slice();
    let mut fields = Vec::with_capacity(2);
    for _ in 0..2 {
        let (len, tail) = rest.split_first_chunk::<4>().ok_or_else(corrupt)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| corrupt())?;
        if tail.len() < len {
            return Err(corrupt());
        }
        let (field, tail) = tail.split_at(len);
        fields.push(Zeroizing::new(
            std::str::from_utf8(field)
                .map_err(|_| corrupt())?
                .to_owned(),
        ));
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(corrupt());
    }
    let password = fields.pop().ok_or_else(corrupt)?;
    let username = fields.pop().ok_or_else(corrupt)?;
    Ok(proxy::Credentials { username, password })
}

/// Install the root's saved policy before constructing any client. With no
/// saved policy the `WN_SOCKS5_*` environment's choice is installed instead;
/// invalid values fail here, rather than at the first connection, without
/// latching anything, so a later valid save in this process still installs. A
/// process that already routes by a valid policy keeps it when the root's
/// saved policy matches it or is the one this process last saved there for
/// restart; any other saved policy fails closed rather than route by a policy
/// the root did not choose; so does a root with no saved policy whose
/// environment selects a different one.
///
/// Like [`load_network_policy`], this takes the root's runtime lease while it
/// reads, so it refuses while a client or a reset holds the root.
pub fn install_network_policy(root: impl AsRef<Path>) -> Result<(), AppError> {
    let _guard = persist_lock();
    let root = &resolve_root(root.as_ref())?;
    let _lease = acquire_free_lease(root)?;
    select_policy(root)
}

/// Install from the same canonical root whose lease the caller holds.
pub(crate) fn install_network_policy_at(root: &Path) -> Result<(), AppError> {
    let _guard = persist_lock();
    select_policy(root)
}

/// [`crate::PreparedMarmotRoot::install_network_policy`]: the prepared root
/// proves nothing about who holds the root, so take its lease for the read.
/// Shared where supported, so callers holding their own shared lease, such as
/// the CLI and its daemon, still install.
pub(crate) fn install_network_policy_on_prepared_root(root: &Path) -> Result<(), AppError> {
    let _guard = persist_lock();
    #[cfg(unix)]
    let lease = crate::MarmotRootRuntimeLease::try_acquire_shared(root);
    #[cfg(not(unix))]
    let lease = crate::MarmotRootRuntimeLease::try_acquire(root);
    let _lease = lease.map_err(|error| match error {
        AppError::RuntimeBusy => unavailable("a client or a reset holds this root"),
        other => unavailable(other),
    })?;
    select_policy(root)
}

/// What [`reset_local_root`] could determine about the network policy key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkPolicyKeyForget {
    /// The root has no shared store or no key: nothing was in the keyring.
    NoKey,
    /// The key was deleted and no longer reads back.
    Removed,
    /// The shared store could not be read, so the key, if any, could not be
    /// named. The files were wiped, but a keyring entry may remain.
    StoreUnreadable(String),
    /// The keyring refused to delete the key. The files were wiped anyway:
    /// the key protects only credentials the reset removed, and stopping
    /// would leave the reset marker refusing the root on every retry while
    /// the keyring keeps failing. The keyring entry may remain.
    RemovalFailed(String),
    /// The stored key reference is not one MDK generated, so the keyring was
    /// not touched. Deleting the entry it names could destroy an unrelated
    /// secret, such as an account's signing key. The files were wiped.
    InvalidKeyReference,
    /// A reset interrupted before this one had already wiped the shared
    /// store, so the key, if one was recorded, cannot be named. Earlier
    /// attempts recorded no confirmed deletion; a keyring entry may remain.
    RemovalUncertain,
}

/// Present while [`reset_local_root`] wipes a root. Opening the root refuses
/// while it exists, so a reset cut short by an error or a process exit cannot
/// leave accounts behind that a later launch opens with the environment's
/// default policy instead of the one the reset was removing.
const RESET_MARKER_FILE: &str = ".marmot-reset-in-progress";

/// Written into the reset marker once the key reference has been handled, so
/// a resumed reset can tell a confirmed deletion from one that may remain.
const RESET_MARKER_KEY_DONE: &[u8] = b"key-handled\n";

/// Wipe the root's data and forget its network policy key. The directory and
/// runtime lock file remain in place: replacing the lock inode would let an
/// opener acquire a new lock while the wipe still holds the old one. A missing
/// root is left alone. A busy lease stops the reset before it changes
/// anything; an unreadable shared store is reported in the outcome.
///
/// Before deleting the key or any file, the reset creates a marker in the
/// root and syncs the directory. Until the reset finishes, opening the root
/// and installing, loading or saving its policy fail with
/// [`AppError::NetworkPolicyUnavailable`]; running the reset again finishes
/// it. A keyring that refuses to delete the key does not stop the wipe
/// ([`NetworkPolicyKeyForget::RemovalFailed`]). Once every file is
/// removed, the directory is synced again before the marker goes, so the
/// marker outlives the files it guards. Where directory sync is unavailable
/// (outside Unix) the marker still guards against an interrupted process, but
/// not against a system crash reordering those removals.
///
/// The marker is only ever created new, never opened for writing, so a
/// pre-existing marker hard-linked to a file elsewhere is never truncated. A
/// reset resumed after its shared store was already wiped reports
/// [`NetworkPolicyKeyForget::RemovalUncertain`] unless an earlier attempt
/// confirmed the key's deletion.
pub fn reset_local_root(root: impl AsRef<Path>) -> Result<NetworkPolicyKeyForget, AppError> {
    let root = std::path::absolute(root.as_ref())?;
    #[cfg(not(unix))]
    match std::fs::symlink_metadata(&root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(NetworkPolicyKeyForget::NoKey);
        }
        Err(error) => return Err(error.into()),
        // A directory symlink or junction names another directory, whose
        // contents the wipe would delete after canonicalizing.
        Ok(metadata) if is_reparse_point(&metadata) || !metadata.is_dir() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a Marmot data directory must be a plain directory, not a link",
            )
            .into());
        }
        Ok(_) => {}
    };
    // Keep Unix's no-follow directory checks before canonicalizing. In
    // particular, neither a caller-owned symlink nor `..` can name a wipe.
    #[cfg(unix)]
    if fs_private::inspect_directory_path(&root)?.is_none() {
        return Ok(NetworkPolicyKeyForget::NoKey);
    }
    let root = root.canonicalize()?;
    if root.parent().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the filesystem root is not a Marmot data directory",
        )
        .into());
    }
    let _lease = crate::MarmotRootRuntimeLease::try_acquire(&root)?;
    let marker = root.join(RESET_MARKER_FILE);
    // Keep the descriptor this reset created: recording the key handled
    // writes through it, never by reopening the path, which another process
    // could have replaced with a link to a file elsewhere.
    let created = match fs_private::create_new_private(&marker) {
        Ok(file) => {
            file.sync_all()?;
            Some(file)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => None,
        Err(error) => return Err(error.into()),
    };
    sync_directory(&root)?;
    // A resumed reset whose shared store is already gone cannot name the key.
    // Unless the attempt that created the marker confirmed the key handled,
    // a keyring entry may remain.
    let store_wiped = created.is_none() && !root.join(SHARED_DB_FILE).try_exists()?;
    let outcome = match forget_network_policy_key(&root)? {
        NetworkPolicyKeyForget::NoKey if store_wiped && !marker_records_key_done(&marker) => {
            NetworkPolicyKeyForget::RemovalUncertain
        }
        outcome => outcome,
    };
    if let Some(mut file) = created
        && matches!(
            outcome,
            NetworkPolicyKeyForget::NoKey | NetworkPolicyKeyForget::Removed
        )
    {
        use std::io::Write;
        file.write_all(RESET_MARKER_KEY_DONE)?;
        file.sync_all()?;
    }
    for entry in std::fs::read_dir(&root)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == crate::MARMOT_ROOT_RUNTIME_LOCK_FILE || name == RESET_MARKER_FILE {
            continue;
        }
        #[cfg(test)]
        interrupt_reset_at(&name)?;
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    sync_directory(&root)?;
    remove_marker(&marker)?;
    sync_directory(&root)?;
    Ok(outcome)
}

/// Whether the marker records that an earlier attempt confirmed the key's
/// deletion. Read without following a final link. A marker that cannot be
/// opened or read as a regular file, such as a link, FIFO, directory or
/// unreadable file, records nothing: the reset reports the removal as
/// uncertain and still finishes, rather than stopping on every retry.
fn marker_records_key_done(marker: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) =
        fs_private::open_existing_regular_nofollow(marker, std::fs::OpenOptions::new().read(true))
    else {
        return false;
    };
    let mut contents = Vec::new();
    file.by_ref()
        .take(RESET_MARKER_KEY_DONE.len() as u64 + 1)
        .read_to_end(&mut contents)
        .is_ok_and(|_| contents == RESET_MARKER_KEY_DONE)
}

/// Remove the marker without following it. A directory left at the marker's
/// name is removed with its contents, which stay inside the leased root.
fn remove_marker(marker: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(marker)?.is_dir() {
        std::fs::remove_dir_all(marker)
    } else {
        std::fs::remove_file(marker)
    }
}

#[cfg(not(unix))]
fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// Make a directory's entries durable, so a marker written in it survives a
/// crash before the files it guards are removed.
fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Refuse a root whose reset has not finished.
fn ensure_not_resetting(root: &Path) -> Result<(), AppError> {
    match std::fs::symlink_metadata(root.join(RESET_MARKER_FILE)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(unavailable(error)),
        Ok(_) => Err(unavailable(
            "a reset of this root did not finish; run the reset again",
        )),
    }
}

/// The step at which the next reset in this process stops, for tests that
/// interrupt a reset partway: an entry name, or [`RESET_KEY_FORGOTTEN`].
#[cfg(test)]
pub(crate) static INTERRUPT_RESET_AT: std::sync::Mutex<Option<&'static str>> =
    std::sync::Mutex::new(None);

/// The reset step right after the key is deleted, before any file is removed.
#[cfg(test)]
pub(crate) const RESET_KEY_FORGOTTEN: &str = "<key forgotten>";

#[cfg(test)]
fn interrupt_reset_at(name: &std::ffi::OsStr) -> std::io::Result<()> {
    let interrupt = INTERRUPT_RESET_AT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if interrupt.is_some_and(|at| name == at) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "reset interrupted for a test",
        ));
    }
    Ok(())
}

fn forget_network_policy_key(root: &Path) -> Result<NetworkPolicyKeyForget, AppError> {
    let _guard = persist_lock();
    let key_ref = read_snapshot(root).map(|snapshot| snapshot.key);
    let key_ref = match key_ref {
        Ok(Some(key_ref)) => key_ref,
        Ok(None) => return Ok(NetworkPolicyKeyForget::NoKey),
        Err(error) => return Ok(NetworkPolicyKeyForget::StoreUnreadable(error.to_string())),
    };
    if !is_generated_key_id(&key_ref.key_id) {
        return Ok(NetworkPolicyKeyForget::InvalidKeyReference);
    }
    if let Err(error) =
        NetworkPolicyKeyStore::new(&key_ref.service).and_then(|keys| keys.delete(&key_ref.key_id))
    {
        return Ok(NetworkPolicyKeyForget::RemovalFailed(error.to_string()));
    }
    #[cfg(test)]
    interrupt_reset_at(std::ffi::OsStr::new(RESET_KEY_FORGOTTEN)).map_err(unavailable)?;
    Ok(NetworkPolicyKeyForget::Removed)
}

fn select_policy(root: &Path) -> Result<(), AppError> {
    ensure_not_resetting(root)?;
    match proxy::installed_network_policy() {
        Some(Ok(live)) => match load_saved_policy(root)? {
            Some((saved, save_token)) => {
                if saved != live && pending_restart(root).as_deref() != Some(save_token.as_str()) {
                    return Err(unavailable(
                        "this process routes by a different network policy; restart to open this root",
                    ));
                }
            }
            // No saved policy: the root's choice is the environment fallback.
            None => {
                let chosen = proxy::environment_network_policy()
                    .map_err(crate::network_proxy::config_error)?;
                if chosen != live {
                    return Err(unavailable(
                        "this process routes by a different network policy; restart to open this root",
                    ));
                }
            }
        },
        Some(Err(error)) => return Err(crate::network_proxy::config_error(error)),
        None => match load_saved_policy(root)? {
            // Validated by the load; a refusal here is another thread's
            // install winning the race, which is a conflict, not bad input.
            Some((policy, _)) => proxy::set_network_policy(&policy).map_err(unavailable)?,
            // Install the environment's own choice rather than accept whatever
            // won the latch: another thread's different policy is a conflict.
            // An invalid environment fails as on master.
            None => {
                let chosen = proxy::environment_network_policy()
                    .map_err(crate::network_proxy::config_error)?;
                proxy::set_network_policy(&chosen).map_err(unavailable)?;
            }
        },
    }
    Ok(())
}

/// The token of the save this process last made on each root while a
/// different policy already routed it. Clients this process opens there keep
/// the live policy until restart, but only while the root still holds that
/// very save: any later save, even of an identical policy and even in a
/// replaced or restored database, has another token and is not exempt.
/// Host constructors and pre-open saves use the canonical installation path.
type PendingRestarts = Vec<(std::path::PathBuf, String)>;

fn pending_restarts() -> std::sync::MutexGuard<'static, PendingRestarts> {
    static PENDING: std::sync::Mutex<PendingRestarts> = std::sync::Mutex::new(Vec::new());
    PENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Replace the root's entry; `None` clears it.
fn record_pending_restart(root: &Path, save_token: Option<String>) {
    let mut pending = pending_restarts();
    pending.retain(|(path, _)| path != root);
    if let Some(token) = save_token {
        pending.push((root.to_path_buf(), token));
    }
}

fn pending_restart(root: &Path) -> Option<String> {
    pending_restarts()
        .iter()
        .find(|(path, _)| path == root)
        .map(|(_, token)| token.clone())
}

fn invalid(details: impl ToString) -> AppError {
    AppError::InvalidNetworkPolicy {
        details: details.to_string(),
    }
}

fn unavailable(details: impl ToString) -> AppError {
    AppError::NetworkPolicyUnavailable {
        details: details.to_string(),
    }
}

/// Serializes this process's saves, key creation and installs, so two threads
/// never create two keys or interleave a save with the install it races.
fn persist_lock() -> std::sync::MutexGuard<'static, ()> {
    static PERSIST: std::sync::Mutex<()> = std::sync::Mutex::new(());
    PERSIST
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

//! Persistent account home: local Nostr account records and signing credentials.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use std::fs;
use zeroize::Zeroizing;

use crate::error::{AccountHomeError, AccountHomeResult};
use crate::io::{
    read_json, read_private_json, read_private_json_bounded, sync_directory,
    validate_account_label, validate_existing_account_label, write_private_bytes,
    write_private_json,
};
use crate::secret_store::{
    AccountSecretStore, KeychainSecretStore, LocalFileSecretStore,
    scrub_and_remove_local_secret_file,
};

const ACCOUNT_RECORD_FILE: &str = "account.json";
pub(crate) const EXTERNAL_DATABASE_CREDENTIAL_PREFIX: &str = ".external-sqlcipher/";
pub(crate) const NIP46_CREDENTIAL_PREFIX: &str = ".nip46-client/";
pub(crate) const ACCOUNT_PQ_IDENTITY_CREDENTIAL_PREFIX: &str = ".pq-identity-mldsa44/";
const NIP46_SESSION_FILE: &str = ".nip46-session.json";
const NIP46_REMOVING_FILE: &str = ".nip46-session-removing.json";
const MAX_NIP46_RECORD_BYTES: u64 = 128 * 1024;
const ACCOUNT_SETUP_STATE_FILE: &str = ".account-setup.json";
const ACCOUNT_SETUP_CONTEXT_FILE: &str = ".account-setup-context.json";
/// Per-account NIP-49 KEY_SECURITY_BYTE status record. Records only a status
/// byte, never key material, so it is written with public file permissions.
const ACCOUNT_KEY_SECURITY_FILE: &str = "key-security.json";
pub(crate) const ACCOUNT_SECRET_FILE: &str = "secret.json";
pub const EXTERNAL_SQLCIPHER_SECRET_FILE: &str = ".external-sqlcipher-secret";
pub(crate) const LOCAL_FILE_SECRET_BACKEND: &str = "local-dev-file";
const TRACE_TARGET: &str = "marmot_account::home";
/// Subdirectory of the home root that holds account directories that have been
/// atomically renamed out of the live `accounts/` namespace by
/// [`AccountHome::remove_account`] and are pending best-effort deletion. It is
/// deliberately not under `accounts/` so account enumeration never observes a
/// tombstone as a live record.
const WIPE_TOMBSTONE_DIR: &str = ".wipe-tombstones";
/// Owner-only directory under the home root storing durable cleanup journals
/// for post-commit wipe work (named tombstones and independent secret-store
/// credentials) when deletion fails or a wipe is interrupted before finishing.
const PENDING_CREDENTIAL_CLEANUPS_DIR: &str = ".pending-credential-cleanups";
const PENDING_CREDENTIAL_CLEANUP_VERSION: u32 = 1;
const MAX_PENDING_CREDENTIAL_CLEANUP_BYTES: u64 = 16 * 1024;

/// Disambiguates concurrent tombstone names within a single process.
static TOMBSTONE_COUNTER: AtomicU64 = AtomicU64::new(0);
/// Bumped whenever an `AccountHome` instance mutates `accounts/` or `account.json`
/// so independent `AccountHome` handles in the same process never serve stale
/// cached listings even within the same filesystem timestamp tick.
static ACCOUNT_HOME_MUTATION_EPOCH: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, PartialEq, Eq)]
struct FsMetadataFingerprint {
    modified: Option<std::time::SystemTime>,
    len: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(unix)]
    nlink: u64,
    #[cfg(windows)]
    file_attributes: u32,
    #[cfg(windows)]
    creation_time: u64,
    #[cfg(windows)]
    last_write_time: u64,
}

impl FsMetadataFingerprint {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        #[cfg(windows)]
        use std::os::windows::fs::MetadataExt as _;

        Self {
            modified: meta.modified().ok(),
            len: meta.len(),
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
            #[cfg(unix)]
            mode: meta.mode(),
            #[cfg(unix)]
            ctime: meta.ctime(),
            #[cfg(unix)]
            ctime_nsec: meta.ctime_nsec(),
            #[cfg(unix)]
            nlink: meta.nlink(),
            #[cfg(windows)]
            file_attributes: meta.file_attributes(),
            #[cfg(windows)]
            creation_time: meta.creation_time(),
            #[cfg(windows)]
            last_write_time: meta.last_write_time(),
        }
    }
}

fn is_missing_metadata_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

fn fingerprint_matches(
    metadata: std::io::Result<fs::Metadata>,
    expected: &Option<FsMetadataFingerprint>,
) -> bool {
    match metadata {
        Ok(meta) => expected
            .as_ref()
            .is_some_and(|fingerprint| *fingerprint == FsMetadataFingerprint::from_metadata(&meta)),
        Err(error) if is_missing_metadata_error(&error) => expected.is_none(),
        Err(_) => false,
    }
}

struct AccountsCacheEntry {
    epoch: u64,
    accounts_dir: Option<FsMetadataFingerprint>,
    /// Tracks only `accounts/<entry>/account.json` (not the per-account directory)
    /// so SQLite/WAL churn inside an account directory does not bust `accounts()`.
    record_files: Vec<(PathBuf, Option<FsMetadataFingerprint>)>,
    accounts: Vec<AccountSummary>,
}

impl AccountsCacheEntry {
    fn matches_disk(&self, accounts_dir: &Path) -> bool {
        fingerprint_matches(fs::metadata(accounts_dir), &self.accounts_dir)
            && self.record_files.iter().all(|(path, fingerprint)| {
                fingerprint_matches(fs::symlink_metadata(path), fingerprint)
            })
    }
}

/// Persistent home for local Nostr account records and their signing
/// credentials.
///
/// One `AccountHome` instance and its clones serialize check-then-act
/// filesystem and secret-store mutations through their shared internal mutation
/// lock (including account creation/import, session credential mutations,
/// pending-cleanup reconciliation, and [`AccountHome::remove_account`]).
/// Independently opened `AccountHome` handles in the same process, as well as
/// callers across separate processes, must still serialize mutations
/// externally.
#[derive(Clone)]
pub struct AccountHome {
    root: PathBuf,
    secret_store: Arc<dyn AccountSecretStore>,
    /// Serializes mutating operations whose check-then-act sequences would
    /// otherwise race against concurrent callers, including session credential
    /// writes/removals and the account wipe commit point.
    mutation_lock: Arc<Mutex<()>>,
    accounts_cache: Arc<Mutex<Option<Arc<AccountsCacheEntry>>>>,
    #[cfg(test)]
    accounts_disk_scans: Arc<AtomicUsize>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountSummary {
    pub label: String,
    pub account_id_hex: String,
    pub local_signing: bool,
    /// The account signs through an external signer instead of a
    /// local nsec. Public/tracked accounts keep both signing flags false.
    #[serde(default)]
    pub external_signing: bool,
    /// Durable local runtime state for reversible sign-out. A signed-out
    /// account keeps its local signing secret and account directory but must not
    /// be auto-started by runtime reconciliation until an explicit sign-in
    /// clears this flag.
    #[serde(default)]
    pub signed_out: bool,
    /// The account's device group removed this device after its link was
    /// made. An unlinked account is also signed out, and stays so: it can
    /// only be wiped, and coming back is a new link (mdk#2628 D67).
    #[serde(default)]
    pub unlinked: bool,
}

enum ExternalWrite<'a> {
    Login,
    Onboarding(Option<&'a AccountSummary>),
}

/// The account record change made by one external-signer setup attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalSetupOrigin {
    /// The mutation created a new external-signing account record.
    Created,
    /// The mutation enabled external signing on a tracked account.
    Promoted,
    /// The account already supported external signing and was not changed.
    Existing,
}

/// Nonsecret, versioned metadata for an account's remote-signing session.
/// The communication key is stored separately through [`AccountSecretStore`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Nip46SessionRecord {
    pub version: u32,
    pub user_public_key: String,
    pub remote_signer_public_key: String,
    pub client_public_key: String,
    pub relays: Vec<String>,
    pub name: String,
    pub permission_version: u32,
    pub permissions: Vec<String>,
}

/// Credential ownership observed atomically while storing a pairing.
#[derive(Debug)]
pub enum Nip46SessionWrite {
    /// This write created the communication credential.
    Created,
    /// Keep this record and its existing key if later account setup rolls back.
    /// An orphaned existing key retains the newly repaired public record.
    Existing(Nip46SessionRecord),
}

/// Whether cleanup knows that this account owns a NIP-46 credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nip46Removal {
    /// Generic external-account cleanup must not query an unrelated host vault.
    Recorded,
    /// Explicit NIP-46 removal also revokes a key whose metadata was lost.
    IncludingOrphaned,
}

fn invalid_nip46_record() -> AccountHomeError {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "invalid NIP-46 session metadata",
    )
    .into()
}

impl Nip46SessionRecord {
    fn validate(&self, account: &AccountSummary) -> AccountHomeResult<()> {
        if !account.external_signing || account.local_signing {
            return Err(AccountHomeError::InvalidSecretKey);
        }
        if self.version != 1
            || self.permission_version == 0
            || self.relays.is_empty()
            || self.relays.len() > 16
            || self.name.len() > 256
            || self.name.chars().any(char::is_control)
            || self.permissions.len() > 64
            || self.permissions.iter().any(|grant| {
                grant.is_empty()
                    || grant.len() > 256
                    || !grant.is_ascii()
                    || grant.bytes().any(|byte| byte.is_ascii_control())
            })
            || self.relays.iter().any(|relay| {
                relay.len() > 2048
                    || relay.chars().any(char::is_control)
                    || nostr::prelude::RelayUrl::parse(relay).is_err()
            })
        {
            return Err(invalid_nip46_record());
        }
        for public_key in [
            &self.user_public_key,
            &self.remote_signer_public_key,
            &self.client_public_key,
        ] {
            if public_key.len() != 64
                || !nostr::prelude::PublicKey::from_hex(public_key)
                    .is_ok_and(|key| key.to_hex() == *public_key)
            {
                return Err(AccountHomeError::InvalidPublicKey);
            }
        }
        if self.user_public_key != account.account_id_hex {
            return Err(AccountHomeError::AccountIdMismatch);
        }
        Ok(())
    }
}

/// Whether a missing external device key may be created before any database exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalSecretMode {
    Existing,
    Create,
}

/// Provenance for a strict Nostr private-key import used by account setup.
///
/// A live account record is never treated as idempotent by this flow. The
/// only reusable state is an exact account-id-keyed signing credential whose
/// filesystem account record is absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NostrAccountImport {
    account: AccountSummary,
}

/// Durable provenance and progress for an account setup that has not committed.
///
/// This file is created with the account record and removed only after the app
/// runtime has completed setup. It makes task cancellation and process death
/// recoverable without treating the mere existence of `session.sqlite` as evidence
/// that a KeyPackage was previously published.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountSetupState {
    pub account_id_hex: String,
    pub reused_account_id_credential: bool,
    #[serde(default)]
    pub kind: AccountSetupKind,
    pub phase: AccountSetupPhase,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccountSetupKind {
    #[default]
    ImportedIdentity,
    GeneratedIdentity,
    PublicIdentity,
    ExternalSigner,
    /// Host-driven setup must remain gated until its app checkpoint completes.
    InteractiveIdentity,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccountSetupPhase {
    #[default]
    LocalStateCreated,
    /// The identity, app-visible profile, account database, stable KeyPackage
    /// slot, private KeyPackage material, and exact signed publication bytes
    /// are durable locally. Generated-account callers may return at this
    /// boundary; network publication remains journaled and resumable.
    LocalReady,
    /// Set before publishing the account's replaceable bootstrap records
    /// (relay lists and, for generated identities, the empty follow list and
    /// default profile). A retry may safely republish those records, but setup
    /// rollback must stop here because a relay may already have accepted one
    /// member of the batch.
    BootstrapPublicationStarted,
    /// Every required bootstrap record reached at least one relay and its
    /// local directory projection is durable.
    BootstrapPublicationConfirmed,
    /// Set before entering KeyPackage preparation/publication. If the task is
    /// cancelled after this point, the SQLCipher lifecycle is authoritative:
    /// exact signed bytes are persisted there before the first network send.
    KeyPackagePublicationStarted,
    KeyPackagePublicationConfirmed,
}

impl NostrAccountImport {
    pub fn account(&self) -> &AccountSummary {
        &self.account
    }
}

/// A decrypted NIP-49 `ncryptsec1...` backup, ready to import once and drop.
///
/// Deliberately neither `Clone` nor `Debug`: the signing key is zeroized on
/// drop, and it must never reach a log or a formatted error.
pub struct DecryptedNcryptsec {
    secret_key: nostr::prelude::SecretKey,
    key_handled_insecurely: bool,
}

impl DecryptedNcryptsec {
    /// Nostr public key hex this backup signs for, the imported account id.
    pub fn account_id_hex(&self) -> String {
        self.keys().public_key().to_hex()
    }

    /// The backup advertises NIP-49 KEY_SECURITY_BYTE 0x00 (weak handling).
    pub fn key_handled_insecurely(&self) -> bool {
        self.key_handled_insecurely
    }

    /// Transient canonical `nsec1...` form, for APIs that only accept one.
    /// Zeroized on drop; keep it alive no longer than the call that needs it.
    pub fn secret_nsec(&self) -> Zeroizing<String> {
        use nostr::nips::nip19::ToBech32;
        Zeroizing::new(
            self.secret_key
                .to_bech32()
                .expect("nsec bech32 encode is infallible"),
        )
    }

    fn keys(&self) -> nostr::prelude::Keys {
        nostr::prelude::Keys::new(self.secret_key.clone())
    }
}

impl AccountSummary {
    pub fn can_sign(&self) -> bool {
        self.local_signing || self.external_signing
    }

    pub fn is_active_signing(&self) -> bool {
        self.can_sign() && !self.signed_out
    }

    pub fn is_active_local_signing(&self) -> bool {
        self.local_signing && !self.signed_out
    }
}

/// Outcome returned by [`AccountHome::reconcile_pending_credential_cleanups`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PendingCredentialCleanupReport {
    /// Journals whose remaining tombstones and credentials finished cleaning up.
    pub reconciled: usize,
    /// Journals whose cleanup could not finish yet and remain pending on disk.
    pub pending: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PendingCredentialCleanup {
    version: u32,
    label: String,
    account_id_hex: String,
    tombstone_name: Option<String>,
    remove_signing_secret: bool,
    remove_external_database_secret: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    remove_pq_identity_secret: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl PendingCredentialCleanup {
    fn has_remaining_work(&self) -> bool {
        self.tombstone_name.is_some()
            || self.remove_signing_secret
            || self.remove_external_database_secret
            || self.remove_pq_identity_secret
    }

    fn is_valid(&self) -> bool {
        self.version == PENDING_CREDENTIAL_CLEANUP_VERSION
            && validate_existing_account_label(&self.label).is_ok()
            && is_valid_account_id_hex(&self.account_id_hex)
            && self
                .tombstone_name
                .as_deref()
                .is_none_or(|name| validate_existing_account_label(name).is_ok())
    }
}

#[derive(Default)]
struct LiveAccountInventory {
    accounts: Vec<AccountSummary>,
    incomplete_labels: HashSet<String>,
    incomplete_account_ids: HashSet<String>,
}

fn is_valid_account_id_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn path_present(path: &Path) -> std::io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

fn scrub_tombstoned_local_secrets(tombstone: &Path, method: &'static str) {
    let secret_path = tombstone.join(ACCOUNT_SECRET_FILE);
    if scrub_and_remove_local_secret_file(&secret_path).is_err() {
        tracing::warn!(
            target: TRACE_TARGET,
            method = method,
            "failed to scrub tombstoned local signing secret before directory deletion"
        );
    }
    let external_secret_path = tombstone.join(EXTERNAL_SQLCIPHER_SECRET_FILE);
    if scrub_and_remove_local_secret_file(&external_secret_path).is_err() {
        tracing::warn!(
            target: TRACE_TARGET,
            method = method,
            "failed to scrub tombstoned external SQLCipher secret before directory deletion"
        );
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredKeySecurity {
    /// NIP-49 KEY_SECURITY_BYTE. 0x00 = weak/insecure (revealed/exported in
    /// raw form), 0x01 = not known to have been handled insecurely, 0x02 =
    /// unknown/untracked. We only ever transition toward 0x00.
    key_security_byte: u8,
    /// Account id (Nostr public key hex) of the key this marker describes.
    /// `None` for markers written before it was recorded: those are honoured
    /// for whichever key owns the label, as they always were.
    #[serde(default)]
    public_key_hex: Option<String>,
}

impl StoredKeySecurity {
    /// A marker without a recorded key predates key binding and is honoured.
    fn owns(&self, account_id_hex: &str) -> bool {
        self.public_key_hex
            .as_deref()
            .is_none_or(|key| key == account_id_hex)
    }
}

fn external_database_credential(account: &AccountSummary) -> AccountSummary {
    synthetic_credential(account, EXTERNAL_DATABASE_CREDENTIAL_PREFIX)
}

/// Keyed by account id as well as label, so a later account that reuses a
/// wiped account's label never finds, and adopts, that account's seed.
fn pq_identity_credential(account: &AccountSummary) -> AccountSummary {
    synthetic_credential(
        account,
        &format!(
            "{ACCOUNT_PQ_IDENTITY_CREDENTIAL_PREFIX}{}-",
            account.account_id_hex
        ),
    )
}

fn synthetic_credential(account: &AccountSummary, prefix: &str) -> AccountSummary {
    use sha2::{Digest, Sha256};
    let label = format!("{prefix}{}", account.label);
    let account_id_hex = hex::encode(Sha256::digest(label.as_bytes()));
    AccountSummary {
        label,
        account_id_hex,
        local_signing: false,
        external_signing: false,
        signed_out: false,
        unlinked: false,
    }
}

impl AccountHome {
    pub fn open(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        let secret_store = Arc::new(LocalFileSecretStore::new(&root));
        Self::open_with_secret_store(root, secret_store)
    }

    pub fn open_with_keychain(
        root: impl AsRef<Path>,
        service_name: impl Into<String>,
    ) -> AccountHomeResult<Self> {
        let secret_store = Arc::new(KeychainSecretStore::new(service_name)?);
        Ok(Self::open_with_secret_store(root, secret_store))
    }

    pub fn open_with_secret_store(
        root: impl AsRef<Path>,
        secret_store: Arc<dyn AccountSecretStore>,
    ) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
            secret_store,
            mutation_lock: Arc::new(Mutex::new(())),
            accounts_cache: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            accounts_disk_scans: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the directory for `label` after validating it as a safe single
    /// path component (rejecting traversal, separators, colons, and control
    /// characters on all platforms, plus Windows-reserved names on Windows).
    pub fn try_account_dir(&self, label: &str) -> AccountHomeResult<PathBuf> {
        validate_existing_account_label(label)?;
        Ok(self.accounts_dir().join(label))
    }

    /// Return the directory for a validated account `label`.
    ///
    /// # Panics
    ///
    /// Panics if `label` fails path-safety validation. Callers with untrusted
    /// labels should use [`Self::try_account_dir`].
    pub fn account_dir(&self, label: &str) -> PathBuf {
        self.try_account_dir(label)
            .expect("AccountHome::account_dir requires a safe account label")
    }

    pub fn create_account(&self, label: &str) -> AccountHomeResult<AccountSummary> {
        let keys = nostr::prelude::Keys::generate();
        self.write_signing_account_for_label(label, &keys)
    }

    pub fn create_nostr_account(&self) -> AccountHomeResult<AccountSummary> {
        let keys = nostr::prelude::Keys::generate();
        self.write_signing_account(&keys)
    }

    /// Create a generated identity with its setup journal durable before the
    /// account becomes visible. A restart can therefore resume the same
    /// identity instead of minting another one.
    pub fn create_nostr_account_for_setup(&self) -> AccountHomeResult<AccountSummary> {
        let keys = nostr::prelude::Keys::generate();
        let account = AccountSummary {
            label: keys.public_key().to_hex(),
            account_id_hex: keys.public_key().to_hex(),
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        validate_account_label(&account.label)?;
        self.reconcile_pending_credential_cleanups_best_effort_locked();
        if self.account_record_path(&account.label).exists() {
            return Err(AccountHomeError::AccountExists(account.label));
        }
        self.begin_account_setup_locked(
            &account,
            false,
            AccountSetupKind::GeneratedIdentity,
            AccountSetupPhase::LocalStateCreated,
        )?;
        if let Err(err) = self.secret_store.write_secret(&account, &keys) {
            let _ = self.secret_store.remove_secret(&account);
            let _ = fs::remove_dir_all(self.account_dir(&account.label));
            self.invalidate_accounts_cache();
            return Err(err);
        }
        if let Err(err) = self.write_account_record(&account) {
            let _ = self.secret_store.remove_secret(&account);
            let _ = fs::remove_dir_all(self.account_dir(&account.label));
            self.invalidate_accounts_cache();
            return Err(err);
        }
        Ok(account)
    }

    /// Recover an active generated setup that did not yet remove its journal.
    pub fn resumable_generated_account_setup(&self) -> AccountHomeResult<Option<AccountSummary>> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = self.accounts_dir();
        if !dir.exists() {
            return Ok(None);
        }
        let mut entries = fs::read_dir(&dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let Some(label) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if validate_existing_account_label(&label).is_err() {
                continue;
            }
            let Some(state) = self.raw_account_setup_state(&label)? else {
                continue;
            };
            if state.kind != AccountSetupKind::GeneratedIdentity {
                continue;
            }
            let account = AccountSummary {
                label: label.clone(),
                account_id_hex: state.account_id_hex,
                local_signing: true,
                external_signing: false,
                signed_out: false,
                unlinked: false,
            };
            if account.label != account.account_id_hex {
                return Err(AccountHomeError::AccountIdMismatch);
            }
            if self.account_record_path(&label).exists() {
                let recorded = self.account(&label)?;
                if recorded.signed_out || recorded.unlinked {
                    continue;
                }
            } else {
                let has_secret = self.secret_store.has_secret_for_label(&label)?
                    || self
                        .secret_store
                        .has_secret_for_account_id(&account.account_id_hex)?;
                if !has_secret {
                    let result = fs::remove_dir_all(self.account_dir(&label));
                    self.invalidate_accounts_cache();
                    result?;
                    continue;
                }
                self.write_account_record(&account)?;
            }
            let keys = self.secret_store.load_secret(&account)?;
            if keys.public_key().to_hex() != account.account_id_hex {
                return Err(AccountHomeError::AccountIdMismatch);
            }
            return Ok(Some(account));
        }
        Ok(None)
    }

    pub fn import_account(
        &self,
        label: &str,
        secret_key: &str,
    ) -> AccountHomeResult<AccountSummary> {
        let keys = nostr::prelude::Keys::parse(secret_key)
            .map_err(|_| AccountHomeError::InvalidSecretKey)?;
        self.write_signing_account_for_label(label, &keys)
    }

    /// Import a local signing identity, reusing or repairing an exact match.
    ///
    /// This is intended for repeatable bootstrap flows. It never creates a
    /// second local-signing record for the same public key, and a retry can
    /// finish an import interrupted after the account record was persisted but
    /// before its secret was written.
    pub fn import_account_idempotent(
        &self,
        label: &str,
        secret_key: &str,
    ) -> AccountHomeResult<AccountSummary> {
        let keys = nostr::prelude::Keys::parse(secret_key)
            .map_err(|_| AccountHomeError::InvalidSecretKey)?;
        self.import_account_idempotent_keys(label, &keys, false)
    }

    /// [`Self::import_account_idempotent`] for an already decrypted backup.
    ///
    /// A backup that advertises weak (0x00) key handling records that byte
    /// before the account is created or reactivated. It only ever lowers the
    /// byte: an existing 0x00 stays 0x00.
    pub fn import_decrypted_account_idempotent(
        &self,
        label: &str,
        backup: &DecryptedNcryptsec,
    ) -> AccountHomeResult<AccountSummary> {
        self.import_account_idempotent_keys(label, &backup.keys(), backup.key_handled_insecurely())
    }

    fn import_account_idempotent_keys(
        &self,
        label: &str,
        keys: &nostr::prelude::Keys,
        mark_weak: bool,
    ) -> AccountHomeResult<AccountSummary> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        validate_existing_account_label(label)?;
        self.reconcile_pending_credential_cleanups_best_effort_locked();

        let account_id_hex = keys.public_key().to_hex();
        if self.account_record_path(label).exists() {
            let account = self.account(label)?;
            if account.account_id_hex != account_id_hex || !account.local_signing {
                return Err(AccountHomeError::AccountExists(label.to_owned()));
            }
            if mark_weak {
                self.write_weak_key_security(label, &account_id_hex)?;
            }
            return self.reuse_or_repair_signing_account(account, keys);
        }

        if let Some(account) = self
            .accounts()?
            .into_iter()
            .find(|account| account.local_signing && account.account_id_hex == account_id_hex)
        {
            if mark_weak {
                self.write_weak_key_security(&account.label, &account.account_id_hex)?;
            }
            return self.reuse_or_repair_signing_account(account, keys);
        }

        validate_account_label(label)?;
        // Before the record or secret, so a retry — even a plain-nsec one —
        // keeps 0x00 instead of falling back to the unknown default. A label
        // still carrying another key's 0x00 marker loses it here, and
        // re-importing that key later reads the unknown default instead: only
        // possible with a host-chosen label, because app setup labels are the
        // account id, so a label never moves between keys there.
        if mark_weak {
            self.write_weak_key_security(label, &account_id_hex)?;
        }

        let account = AccountSummary {
            label: label.to_owned(),
            account_id_hex,
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };

        // Recover a credential left behind by the old secret-first import
        // ordering (#822), or a same-label local-file secret whose record was
        // interrupted. Verify that it is the requested identity before making
        // the account visible again.
        if self.secret_store.has_secret_for_label(label)?
            || self
                .secret_store
                .has_secret_for_account_id(&account.account_id_hex)?
        {
            let stored_keys = self.secret_store.load_secret(&account)?;
            if stored_keys.public_key() != keys.public_key() {
                return Err(AccountHomeError::AccountIdMismatch);
            }
            self.write_account_record(&account)?;
            return Ok(account);
        }

        self.write_new_signing_account(&account, keys)
    }

    pub fn import_nostr_account(&self, secret_key: &str) -> AccountHomeResult<AccountSummary> {
        let keys = nostr::prelude::Keys::parse(secret_key)
            .map_err(|_| AccountHomeError::InvalidSecretKey)?;
        self.write_signing_account(&keys)
    }

    /// Import a Nostr private key for runtime account setup, resuming only an
    /// exact journaled setup or orphaned account-id-keyed credential.
    ///
    /// Committed account records remain duplicates and are rejected. This is
    /// narrower than [`Self::import_account_idempotent`]: it also exists for
    /// uninstall/reinstall recovery where an app's filesystem home was removed
    /// while its Keychain entry survived.
    pub fn import_nostr_account_idempotent(
        &self,
        secret_key: &str,
    ) -> AccountHomeResult<NostrAccountImport> {
        self.import_nostr_account_with_setup_kind(secret_key, AccountSetupKind::ImportedIdentity)
    }

    /// Persist the interactive setup provenance before making a new identity
    /// visible. A crash before the app writes its detailed checkpoint remains
    /// distinguishable from a completed or legacy account.
    pub fn import_nostr_account_for_onboarding(
        &self,
        secret_key: &str,
    ) -> AccountHomeResult<NostrAccountImport> {
        self.import_nostr_account_with_setup_kind(secret_key, AccountSetupKind::InteractiveIdentity)
    }

    /// Decrypt a NIP-49 `ncryptsec1...` backup without touching the account home.
    pub fn decrypt_ncryptsec(
        ncryptsec: &str,
        passphrase: &str,
    ) -> AccountHomeResult<DecryptedNcryptsec> {
        let (secret_key, key_security) =
            crate::nip49_export::decrypt_ncryptsec(ncryptsec, passphrase)?;
        Ok(DecryptedNcryptsec {
            secret_key,
            key_handled_insecurely: key_security == nostr::nips::nip49::KeySecurity::Weak,
        })
    }

    /// Import a decrypted backup for runtime account setup.
    pub fn import_decrypted_account_for_onboarding(
        &self,
        backup: &DecryptedNcryptsec,
    ) -> AccountHomeResult<NostrAccountImport> {
        self.import_keys_with_setup_kind(
            backup.keys(),
            AccountSetupKind::InteractiveIdentity,
            // A backup that advertises weak handling stays weak; never upgrade.
            backup.key_handled_insecurely(),
        )
    }

    /// Import a NIP-49 `ncryptsec` plus passphrase for runtime account setup.
    pub fn import_encrypted_account_for_onboarding(
        &self,
        ncryptsec: &str,
        passphrase: &str,
    ) -> AccountHomeResult<NostrAccountImport> {
        let backup = Self::decrypt_ncryptsec(ncryptsec, passphrase)?;
        self.import_decrypted_account_for_onboarding(&backup)
    }

    /// Encrypted counterpart of [`Self::import_nostr_account_idempotent`].
    pub fn import_decrypted_ncryptsec_idempotent(
        &self,
        backup: &DecryptedNcryptsec,
    ) -> AccountHomeResult<NostrAccountImport> {
        self.import_keys_with_setup_kind(
            backup.keys(),
            AccountSetupKind::ImportedIdentity,
            // A backup that advertises weak handling stays weak; never upgrade.
            backup.key_handled_insecurely(),
        )
    }

    fn import_nostr_account_with_setup_kind(
        &self,
        secret_key: &str,
        kind: AccountSetupKind,
    ) -> AccountHomeResult<NostrAccountImport> {
        let keys = nostr::prelude::Keys::parse(secret_key)
            .map_err(|_| AccountHomeError::InvalidSecretKey)?;
        self.import_keys_with_setup_kind(keys, kind, false)
    }

    /// `mark_weak` records a NIP-49 0x00 key-security byte under the mutation
    /// lock before this import can write or reject anything, so a crash or a
    /// failure anywhere in it still leaves 0x00 for a later retry — including a
    /// plain-nsec one, which never writes that byte itself.
    fn import_keys_with_setup_kind(
        &self,
        keys: nostr::prelude::Keys,
        kind: AccountSetupKind,
        mark_weak: bool,
    ) -> AccountHomeResult<NostrAccountImport> {
        let account_id_hex = keys.public_key().to_hex();
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        validate_account_label(&account_id_hex)?;
        self.reconcile_pending_credential_cleanups_best_effort_locked();

        if self.account_record_path(&account_id_hex).exists() {
            let account = self.account(&account_id_hex)?;
            let Some(setup) = self.account_setup_state(&account_id_hex)? else {
                return Err(AccountHomeError::AccountExists(account.label));
            };
            if !account.local_signing || setup.account_id_hex != account.account_id_hex {
                return Err(AccountHomeError::AccountExists(account_id_hex));
            }
            let stored_keys = self.secret_store.load_secret(&account)?;
            if stored_keys.public_key() != keys.public_key() {
                return Err(AccountHomeError::AccountIdMismatch);
            }
            if mark_weak {
                self.mark_key_handled_insecurely(&account.label)?;
            }
            return Ok(NostrAccountImport { account });
        }
        let account = AccountSummary {
            label: account_id_hex.clone(),
            account_id_hex,
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };
        if let Some(setup) = self.raw_account_setup_state(&account.label)? {
            if setup.account_id_hex != account.account_id_hex || setup.kind != kind {
                return Err(AccountHomeError::AccountExists(account.label));
            }
            if mark_weak {
                self.write_weak_key_security(&account.label, &account.account_id_hex)?;
            }
            match self.secret_store.load_secret(&account) {
                Ok(stored_keys) if stored_keys.public_key() == keys.public_key() => {}
                Ok(_) => return Err(AccountHomeError::AccountIdMismatch),
                Err(AccountHomeError::SecretNotFound(_)) => {
                    self.secret_store.write_secret(&account, &keys)?;
                }
                Err(AccountHomeError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                    self.secret_store.write_secret(&account, &keys)?;
                }
                Err(err) => return Err(err),
            }
            self.write_account_record(&account)?;
            return Ok(NostrAccountImport { account });
        }
        // First, before anything that can fail below: a rejected or interrupted
        // import must still leave the marker that says this key was handled
        // weakly, so a later retry — even a plain-nsec one, which never writes
        // that byte — keeps 0x00 instead of the unknown default. The marker
        // names this key, so importing a different key under the label ignores it.
        if mark_weak {
            self.write_weak_key_security(&account.label, &account.account_id_hex)?;
        }
        if self.secret_store.has_secret_for_label(&account.label)? {
            return Err(AccountHomeError::AccountExists(account.label));
        }
        if self.accounts()?.iter().any(|existing| {
            existing.local_signing && existing.account_id_hex == account.account_id_hex
        }) {
            return Err(AccountHomeError::AccountIdInUse(account.account_id_hex));
        }
        let reused_account_id_credential = self
            .secret_store
            .has_secret_for_account_id(&account.account_id_hex)?;
        let setup = AccountSetupState {
            account_id_hex: account.account_id_hex.clone(),
            reused_account_id_credential,
            kind,
            phase: AccountSetupPhase::LocalStateCreated,
        };
        self.write_account_setup_state(&account.label, &setup)?;
        if reused_account_id_credential {
            let stored_keys = self.secret_store.load_secret(&account)?;
            if stored_keys.public_key() != keys.public_key() {
                return Err(AccountHomeError::AccountIdMismatch);
            }
        } else if let Err(err) = self.secret_store.write_secret(&account, &keys) {
            let _ = self.secret_store.remove_secret(&account);
            self.roll_back_import_locked(&account);
            return Err(err);
        }
        if let Err(err) = self.write_account_record(&account) {
            if !reused_account_id_credential {
                let _ = self.secret_store.remove_secret(&account);
            }
            self.roll_back_import_locked(&account);
            return Err(err);
        }

        Ok(NostrAccountImport { account })
    }

    /// Create the durable setup journal for a newly-created account.
    pub fn begin_account_setup(
        &self,
        account: &AccountSummary,
        reused_account_id_credential: bool,
    ) -> AccountHomeResult<AccountSetupState> {
        self.begin_account_setup_with(
            account,
            reused_account_id_credential,
            AccountSetupKind::ImportedIdentity,
            AccountSetupPhase::LocalStateCreated,
        )
    }

    pub fn begin_account_setup_with(
        &self,
        account: &AccountSummary,
        reused_account_id_credential: bool,
        kind: AccountSetupKind,
        phase: AccountSetupPhase,
    ) -> AccountHomeResult<AccountSetupState> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        self.begin_account_setup_locked(account, reused_account_id_credential, kind, phase)
    }

    fn begin_account_setup_locked(
        &self,
        account: &AccountSummary,
        reused_account_id_credential: bool,
        kind: AccountSetupKind,
        phase: AccountSetupPhase,
    ) -> AccountHomeResult<AccountSetupState> {
        let state = AccountSetupState {
            account_id_hex: account.account_id_hex.clone(),
            reused_account_id_credential,
            kind,
            phase,
        };
        self.write_account_setup_state(&account.label, &state)?;
        Ok(state)
    }

    pub fn account_setup_state(
        &self,
        account_ref: &str,
    ) -> AccountHomeResult<Option<AccountSetupState>> {
        let account = self.account(account_ref)?;
        self.raw_account_setup_state(&account.label)
    }

    fn raw_account_setup_state(&self, label: &str) -> AccountHomeResult<Option<AccountSetupState>> {
        match read_json(self.account_setup_state_path(label)) {
            Ok(state) => Ok(Some(state)),
            Err(AccountHomeError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    pub fn set_account_setup_phase(
        &self,
        account_ref: &str,
        phase: AccountSetupPhase,
    ) -> AccountHomeResult<()> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = self.account(account_ref)?;
        let Some(mut state) = self.raw_account_setup_state(&account.label)? else {
            return Err(AccountHomeError::AccountSetupStateMissing);
        };
        if state.account_id_hex != account.account_id_hex {
            return Err(AccountHomeError::AccountIdMismatch);
        }
        state.phase = phase;
        write_private_json(self.account_setup_state_path(&account.label), &state)
    }

    fn write_account_setup_state(
        &self,
        label: &str,
        state: &AccountSetupState,
    ) -> AccountHomeResult<()> {
        validate_existing_account_label(label)?;
        write_private_json(self.account_setup_state_path(label), state)
    }

    pub fn complete_account_setup(&self, account_ref: &str) -> AccountHomeResult<()> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = self.account(account_ref)?;
        for path in [
            self.account_setup_state_path(&account.label),
            self.account_setup_context_path(&account.label),
        ] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }

    /// Store app-owned, opaque setup context alongside the account journal.
    /// The account layer does not interpret these bytes; it only provides the
    /// same private, atomic durability contract as the journal itself.
    pub fn set_account_setup_context(
        &self,
        account_ref: &str,
        bytes: &[u8],
    ) -> AccountHomeResult<()> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = self.account(account_ref)?;
        if self.raw_account_setup_state(&account.label)?.is_none() {
            return Err(AccountHomeError::AccountSetupStateMissing);
        }
        write_private_bytes(self.account_setup_context_path(&account.label), bytes)
    }

    pub fn account_setup_context(&self, account_ref: &str) -> AccountHomeResult<Option<Vec<u8>>> {
        let account = self.account(account_ref)?;
        match fs::read(self.account_setup_context_path(&account.label)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// App-owned onboarding checkpoint. Unlike setup context, this survives
    /// setup completion so a host can distinguish checked from legacy accounts.
    /// Bytes are private and atomically replaced; this layer assigns no meaning
    /// to their schema or to the onboarding policy.
    pub fn set_account_onboarding(&self, account_ref: &str, bytes: &[u8]) -> AccountHomeResult<()> {
        let account = self.account(account_ref)?;
        write_private_bytes(
            self.account_dir(&account.label).join("onboarding.json"),
            bytes,
        )
    }

    pub fn account_onboarding(&self, account_ref: &str) -> AccountHomeResult<Option<Vec<u8>>> {
        let account = self.account(account_ref)?;
        match fs::read(self.account_dir(&account.label).join("onboarding.json")) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Restore or remove an active onboarding checkpoint while rolling back an
    /// uncommitted sign-in attempt. Only permitted while the account is signed
    /// out so a live account can never lose its onboarding gate.
    pub fn restore_account_onboarding(
        &self,
        account_ref: &str,
        bytes: Option<&[u8]>,
    ) -> AccountHomeResult<()> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = self.account(account_ref)?;
        if !account.signed_out {
            return Err(AccountHomeError::AccountExists(account.label));
        }
        let path = self.account_dir(&account.label).join("onboarding.json");
        match bytes {
            Some(bytes) => write_private_bytes(path, bytes),
            None => match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err.into()),
            },
        }
    }

    /// Newest timestamp this device authored per replaceable record kind.
    /// Kinds are opaque to this layer; callers record a floor before signing
    /// so a later version is never authored behind one already published,
    /// even after a restart.
    pub fn replaceable_record_floors(
        &self,
        account_ref: &str,
    ) -> AccountHomeResult<BTreeMap<u64, u64>> {
        let account = self.account(account_ref)?;
        match read_json(self.replaceable_record_floors_path(&account.label)) {
            Ok(floors) => Ok(floors),
            Err(AccountHomeError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(BTreeMap::new())
            }
            Err(err) => Err(err),
        }
    }

    /// Raise one kind's floor to `created_at`; a lower value leaves it unchanged.
    /// The owner-only file is atomically replaced.
    pub fn advance_replaceable_record_floor(
        &self,
        account_ref: &str,
        kind: u64,
        created_at: u64,
    ) -> AccountHomeResult<()> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = self.account(account_ref)?;
        let mut floors = self.replaceable_record_floors(&account.label)?;
        let floor = floors.entry(kind).or_insert(0);
        if *floor >= created_at {
            return Ok(());
        }
        *floor = created_at;
        write_private_json(self.replaceable_record_floors_path(&account.label), &floors)
    }

    /// App-owned relay-list replication still owed: published records some
    /// relay has not yet been seen serving. It outlives setup and is removed
    /// with the account. Bytes are private and atomically replaced; this layer
    /// assigns no meaning to their schema.
    pub fn relay_list_replication(&self, account_ref: &str) -> AccountHomeResult<Option<Vec<u8>>> {
        let account = self.account(account_ref)?;
        match fs::read(self.relay_list_replication_path(&account.label)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Replace the owed relay-list replication, or remove it with `None`.
    pub fn set_relay_list_replication(
        &self,
        account_ref: &str,
        bytes: Option<&[u8]>,
    ) -> AccountHomeResult<()> {
        let account = self.account(account_ref)?;
        let path = self.relay_list_replication_path(&account.label);
        match bytes {
            Some(bytes) => write_private_bytes(path, bytes),
            None => match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err.into()),
            },
        }
    }

    /// Retain the last cancelled checkpoint while removing its active gate.
    /// The caller must first durably sign out and retain any setup journal.
    /// A later cancellation replaces this evidence even if publication is uncertain.
    pub fn archive_account_onboarding(&self, account_ref: &str) -> AccountHomeResult<()> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = self.account(account_ref)?;
        if !account.signed_out {
            return Err(AccountHomeError::AccountExists(account.label));
        }
        let directory = self.account_dir(&account.label);
        match fs::rename(
            directory.join("onboarding.json"),
            directory.join("onboarding-cancelled.json"),
        ) {
            Ok(()) => {
                #[cfg(unix)]
                fs::File::open(directory)?.sync_all()?;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Private opaque recovery journal. The app owns its schema and retains the
    /// interrupted checkpoints here before clearing their active gates.
    pub fn set_account_onboarding_recovery(
        &self,
        account_ref: &str,
        bytes: &[u8],
    ) -> AccountHomeResult<()> {
        let account = self.account(account_ref)?;
        write_private_bytes(
            self.account_dir(&account.label)
                .join("onboarding-recovery.json"),
            bytes,
        )
    }

    pub fn account_onboarding_recovery(
        &self,
        account_ref: &str,
    ) -> AccountHomeResult<Option<Vec<u8>>> {
        let account = self.account(account_ref)?;
        match fs::read(
            self.account_dir(&account.label)
                .join("onboarding-recovery.json"),
        ) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Replace old gates with an app-supplied recovery tombstone. Write the
    /// active gate before atomically renaming it over the cancelled gate, so
    /// older readers always encounter a checkpoint they must validate.
    pub fn finish_recovered_account_onboarding(
        &self,
        account_ref: &str,
        tombstone: &[u8],
    ) -> AccountHomeResult<()> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = self.account(account_ref)?;
        if !account.signed_out || self.account_onboarding_recovery(&account.label)?.is_none() {
            return Err(AccountHomeError::AccountExists(account.label));
        }
        let directory = self.account_dir(&account.label);
        write_private_bytes(directory.join("onboarding.json"), tombstone)?;
        fs::rename(
            directory.join("onboarding.json"),
            directory.join("onboarding-cancelled.json"),
        )?;
        #[cfg(unix)]
        fs::File::open(directory)?.sync_all()?;
        Ok(())
    }

    /// Read the retained cancellation record for an explicit onboarding restart.
    pub fn cancelled_account_onboarding(
        &self,
        account_ref: &str,
    ) -> AccountHomeResult<Option<Vec<u8>>> {
        let account = self.account(account_ref)?;
        match fs::read(
            self.account_dir(&account.label)
                .join("onboarding-cancelled.json"),
        ) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Remove an explicitly-authorized legacy incomplete setup while retaining
    /// the matching account-id-keyed credential for the immediate retry.
    pub fn reset_incomplete_setup_preserving_credential(
        &self,
        account_ref: &str,
    ) -> AccountHomeResult<()> {
        let account = self.account(account_ref)?;
        let preserve = self
            .secret_store
            .has_secret_for_account_id(&account.account_id_hex)?;
        self.remove_account_inner(account_ref, Some(&account), preserve)
    }

    pub fn add_public_account(&self, public_key: &str) -> AccountHomeResult<AccountSummary> {
        let account_id_hex = Self::account_id_for_public_key(public_key)?;
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.reconcile_pending_credential_cleanups_best_effort_locked();
        if self.account_record_path(&account_id_hex).exists() {
            return Err(AccountHomeError::AccountExists(account_id_hex));
        }
        let account = AccountSummary {
            label: account_id_hex.clone(),
            account_id_hex,
            local_signing: false,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };
        self.write_account_record(&account)?;
        Ok(account)
    }

    pub fn add_external_signer_account(
        &self,
        public_key: &str,
    ) -> AccountHomeResult<AccountSummary> {
        self.add_external_signer_account_with_origin(public_key)
            .map(|(account, _)| account)
    }

    /// Create, promote, or adopt an external signer account. The origin describes
    /// what this call changed under the account-home mutation lock.
    pub fn add_external_signer_account_with_origin(
        &self,
        public_key: &str,
    ) -> AccountHomeResult<(AccountSummary, ExternalSetupOrigin)> {
        self.write_external_signer_account(public_key, ExternalWrite::Login)
    }

    /// Reject changes to the account since interactive setup checked it.
    /// Write the journal before publishing the new account record.
    pub fn prepare_external_signer_for_onboarding(
        &self,
        public_key: &str,
        expected: Option<&AccountSummary>,
    ) -> AccountHomeResult<(AccountSummary, ExternalSetupOrigin)> {
        self.write_external_signer_account(public_key, ExternalWrite::Onboarding(expected))
    }

    fn write_external_signer_account(
        &self,
        public_key: &str,
        mode: ExternalWrite<'_>,
    ) -> AccountHomeResult<(AccountSummary, ExternalSetupOrigin)> {
        let account_id_hex = Self::account_id_for_public_key(public_key)?;
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.reconcile_pending_credential_cleanups_best_effort_locked();
        if self.account_record_path(&account_id_hex).exists() {
            let mut account = self.account(&account_id_hex)?;
            if let ExternalWrite::Onboarding(expected) = mode
                && expected != Some(&account)
            {
                return Err(AccountHomeError::AccountExists(account_id_hex));
            }
            if account.local_signing {
                return Err(AccountHomeError::AccountExists(account_id_hex));
            }
            if account.external_signing {
                return Ok((account, ExternalSetupOrigin::Existing));
            }
            account.external_signing = true;
            self.write_account_record(&account)?;
            return Ok((account, ExternalSetupOrigin::Promoted));
        }
        if let ExternalWrite::Onboarding(Some(_)) = mode {
            return Err(AccountHomeError::UnknownAccount(account_id_hex));
        }
        let account = AccountSummary {
            label: account_id_hex.clone(),
            account_id_hex,
            local_signing: false,
            external_signing: true,
            signed_out: false,
            unlinked: false,
        };
        let mut wrote_journal = false;
        if let ExternalWrite::Onboarding(None) = mode {
            if let Some(state) = self.raw_account_setup_state(&account.label)? {
                if state.account_id_hex != account.account_id_hex
                    || state.kind != AccountSetupKind::InteractiveIdentity
                    || state.phase != AccountSetupPhase::LocalStateCreated
                    || state.reused_account_id_credential
                {
                    return Err(AccountHomeError::AccountExists(account.label));
                }
            } else {
                self.begin_account_setup_locked(
                    &account,
                    false,
                    AccountSetupKind::InteractiveIdentity,
                    AccountSetupPhase::LocalStateCreated,
                )?;
                wrote_journal = true;
            }
        }
        if let Err(error) = self.write_account_record(&account) {
            if wrote_journal {
                fs::remove_file(self.account_setup_state_path(&account.label))?;
            }
            return Err(error);
        }
        Ok((account, ExternalSetupOrigin::Created))
    }

    /// Restore a promoted account to its prior tracked state. Setup rollback
    /// must call this only for an attempt that received [`ExternalSetupOrigin::Promoted`].
    pub fn revert_external_signer_upgrade(&self, account_ref: &str) -> AccountHomeResult<()> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut account = self.account(account_ref)?;
        if account.external_signing && !account.local_signing {
            account.external_signing = false;
            self.write_account_record(&account)?;
        }
        Ok(())
    }

    pub fn account_id_for_secret(secret_key: &str) -> AccountHomeResult<String> {
        let keys = nostr::prelude::Keys::parse(secret_key)
            .map_err(|_| AccountHomeError::InvalidSecretKey)?;
        Ok(keys.public_key().to_hex())
    }

    pub fn account_id_for_public_key(public_key: &str) -> AccountHomeResult<String> {
        nostr::prelude::PublicKey::parse(public_key)
            .map(|pubkey| pubkey.to_hex())
            .map_err(|_| AccountHomeError::InvalidPublicKey)
    }

    pub fn account(&self, account_ref: &str) -> AccountHomeResult<AccountSummary> {
        if validate_existing_account_label(account_ref).is_ok() {
            let path = self.account_record_path(account_ref);
            if path.exists() {
                return Self::read_account_record(path);
            }
        }

        let account_id = Self::account_id_for_public_key(account_ref)
            .map_err(|_| AccountHomeError::UnknownAccount(account_ref.to_owned()))?;
        let path = self.account_record_path(&account_id);
        if !path.exists() {
            return Err(AccountHomeError::UnknownAccount(account_ref.to_owned()));
        }
        Self::read_account_record(path)
    }

    fn read_account_record(path: impl AsRef<Path>) -> AccountHomeResult<AccountSummary> {
        let account: AccountSummary = read_private_json(path)?;
        validate_existing_account_label(&account.label)?;
        Ok(account)
    }

    pub fn accounts(&self) -> AccountHomeResult<Vec<AccountSummary>> {
        let current_epoch = ACCOUNT_HOME_MUTATION_EPOCH.load(Ordering::Acquire);
        let cached = self
            .accounts_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(entry) = cached
            && entry.epoch == current_epoch
            && entry.matches_disk(&self.accounts_dir())
        {
            return Ok(entry.accounts.clone());
        }
        self.scan_and_cache_accounts()
    }

    /// Load device-local database key material for an external account through
    /// the configured secret store. The synthetic credential is not an account
    /// signing key and never produces an account record. Host vault and default
    /// keychain stores keep it encrypted; the development file store retains its
    /// explicit file-backed policy. Existing plaintext keys are migrated before
    /// their legacy inode is scrubbed, preserving already-encrypted databases.
    /// Use `Create` only before the account's first database is created.
    pub fn external_database_secret(
        &self,
        account_ref: &str,
        mode: ExternalSecretMode,
    ) -> AccountHomeResult<Zeroizing<[u8; 32]>> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let account = self.account(account_ref)?;
        if !account.external_signing || account.local_signing {
            return Err(AccountHomeError::InvalidSecretKey);
        }
        let credential = external_database_credential(&account);
        let legacy_path = self
            .account_dir(&account.label)
            .join(EXTERNAL_SQLCIPHER_SECRET_FILE);
        let legacy = match fs::read_to_string(&legacy_path) {
            Ok(raw) => {
                let raw = Zeroizing::new(raw);
                Some(nostr::prelude::Keys::new(
                    nostr::prelude::SecretKey::from_hex(raw.trim())
                        .map_err(|_| AccountHomeError::InvalidSecretKey)?,
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let exists = self.secret_store.has_secret_for_label(&credential.label)?
            || self
                .secret_store
                .has_secret_for_account_id(&credential.account_id_hex)?;
        let keys = if exists {
            let keys = self.secret_store.load_secret(&credential)?;
            if legacy
                .as_ref()
                .is_some_and(|legacy| legacy.secret_key() != keys.secret_key())
            {
                return Err(AccountHomeError::AccountIdMismatch);
            }
            keys
        } else {
            let keys = match legacy.as_ref() {
                Some(keys) => keys.clone(),
                None if mode == ExternalSecretMode::Create => nostr::prelude::Keys::generate(),
                None => return Err(AccountHomeError::SecretNotFound(credential.label)),
            };
            // A durable write and verified read precede every first DB open.
            // Never substitute the user key or NIP-46 client transport key.
            self.secret_store.write_secret(&credential, &keys)?;
            let stored = self.secret_store.load_secret(&credential)?;
            if stored.secret_key() != keys.secret_key() {
                return Err(AccountHomeError::AccountIdMismatch);
            }
            stored
        };
        if legacy.is_some() {
            scrub_and_remove_local_secret_file(&legacy_path)?;
        }
        let secret = keys
            .secret_key()
            .as_secret_bytes()
            .try_into()
            .map_err(|_| AccountHomeError::InvalidSecretKey)?;
        Ok(Zeroizing::new(secret))
    }

    /// The account's stored `ML-DSA-44` (`0x8011`) seed, or `None` when the
    /// secret store holds none.
    pub fn pq_identity_seed(
        &self,
        account_ref: &str,
    ) -> AccountHomeResult<Option<Zeroizing<[u8; 32]>>> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let account = self.account(account_ref)?;
        if !account.can_sign() {
            return Err(AccountHomeError::SecretNotFound(account.account_id_hex));
        }
        self.load_pq_identity_seed_locked(&pq_identity_credential(&account))
    }

    /// Load this account's `ML-DSA-44` (`0x8011`) seed from the secret store,
    /// or generate one from the OS CSPRNG (never from the `nsec`) when the
    /// store holds none. A store that cannot answer, such as a locked vault,
    /// fails the call instead of minting a key. A seed that is truly gone is
    /// replaced, and peers that pinned the old key see a key change to accept.
    pub fn ensure_pq_identity_seed(
        &self,
        account_ref: &str,
    ) -> AccountHomeResult<Zeroizing<[u8; 32]>> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let account = self.account(account_ref)?;
        if !account.can_sign() {
            return Err(AccountHomeError::SecretNotFound(account.account_id_hex));
        }
        let cred = pq_identity_credential(&account);
        if let Some(seed) = self.load_pq_identity_seed_locked(&cred)? {
            return Ok(seed);
        }
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *seed)
            .map_err(|err| AccountHomeError::SecretStore(format!("OS CSPRNG failed: {err}")))?;
        let stored = self
            .secret_store
            .write_raw_secret(&cred, &seed)
            .and_then(|()| self.secret_store.load_raw_secret(&cred))
            .and_then(|stored| {
                if stored.as_slice() == seed.as_slice() {
                    Ok(())
                } else {
                    Err(AccountHomeError::SecretStore(
                        "stored account PQ identity seed did not read back".into(),
                    ))
                }
            });
        if let Err(err) = stored {
            let _ = self.secret_store.remove_secret(&cred);
            return Err(err);
        }
        Ok(seed)
    }

    /// Replace this account's `ML-DSA-44` (`0x8011`) seed with `seed`, the
    /// account's seed another of its devices sent (kind `478`, mdk#4174).
    /// Returns whether the stored seed changed. A write that does not read
    /// back puts the previous seed back, or removes the new one when there
    /// was none, before failing.
    pub fn replace_pq_identity_seed(
        &self,
        account_ref: &str,
        seed: &[u8; 32],
    ) -> AccountHomeResult<bool> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let account = self.account(account_ref)?;
        if !account.can_sign() {
            return Err(AccountHomeError::SecretNotFound(account.account_id_hex));
        }
        let cred = pq_identity_credential(&account);
        let previous = self.load_pq_identity_seed_locked(&cred)?;
        if previous
            .as_ref()
            .is_some_and(|previous| previous.as_slice() == seed.as_slice())
        {
            return Ok(false);
        }
        let stored = self
            .secret_store
            .write_raw_secret(&cred, seed)
            .and_then(|()| self.secret_store.load_raw_secret(&cred))
            .and_then(|stored| {
                if stored.as_slice() == seed.as_slice() {
                    Ok(())
                } else {
                    Err(AccountHomeError::SecretStore(
                        "stored account PQ identity seed did not read back".into(),
                    ))
                }
            });
        if let Err(err) = stored {
            let _ = match previous {
                Some(previous) => self.secret_store.write_raw_secret(&cred, &previous),
                None => self.secret_store.remove_secret(&cred),
            };
            return Err(err);
        }
        Ok(true)
    }

    fn pq_identity_seed_stored(&self, cred: &AccountSummary) -> AccountHomeResult<bool> {
        Ok(self.secret_store.has_secret_for_label(&cred.label)?
            || self
                .secret_store
                .has_secret_for_account_id(&cred.account_id_hex)?)
    }

    fn load_pq_identity_seed_locked(
        &self,
        cred: &AccountSummary,
    ) -> AccountHomeResult<Option<Zeroizing<[u8; 32]>>> {
        if !self.pq_identity_seed_stored(cred)? {
            return Ok(None);
        }
        self.secret_store.load_raw_secret(cred).map(Some)
    }

    /// Store a verified remote-signing session without storing its key in metadata.
    /// A confirmed missing key permits explicit re-pairing after an interrupted store.
    /// Replacing an existing key requires explicit session removal first.
    pub fn store_nip46_session(
        &self,
        account_ref: &str,
        keys: &nostr::prelude::Keys,
        record: &Nip46SessionRecord,
    ) -> AccountHomeResult<Nip46SessionWrite> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = self.account(account_ref)?;
        record.validate(&account)?;
        if record.client_public_key != keys.public_key().to_hex() {
            return Err(AccountHomeError::AccountIdMismatch);
        }
        let directory = self.account_dir(&account.label);
        if directory.join(NIP46_REMOVING_FILE).try_exists()? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "NIP-46 session removal is incomplete; retry removal",
            )
            .into());
        }
        let path = directory.join(NIP46_SESSION_FILE);
        let previous = self.read_nip46_record(&account)?;
        let credential = synthetic_credential(&account, NIP46_CREDENTIAL_PREFIX);
        let stored_keys = match self.secret_store.load_secret(&credential) {
            Ok(keys) => Some(keys),
            Err(AccountHomeError::SecretNotFound(_)) => None,
            Err(AccountHomeError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                None
            }
            Err(error) => return Err(error),
        };
        if let Some(stored_keys) = stored_keys {
            if previous.as_ref().is_some_and(|previous| {
                previous.client_public_key != record.client_public_key
                    || previous.remote_signer_public_key != record.remote_signer_public_key
            }) {
                return Err(AccountHomeError::AccountIdMismatch);
            }
            if stored_keys.secret_key() != keys.secret_key() {
                return Err(AccountHomeError::AccountIdMismatch);
            }
            write_private_json(&path, record)?;
            Ok(Nip46SessionWrite::Existing(
                previous.unwrap_or_else(|| record.clone()),
            ))
        } else {
            // Publish a public descriptor before entering the secret store. A
            // crash after the key write remains discoverable on cold restore.
            write_private_json(&path, record)?;
            let written = self
                .secret_store
                .write_secret(&credential, keys)
                .and_then(|()| {
                    if self.secret_store.load_secret(&credential)?.secret_key() != keys.secret_key()
                    {
                        return Err(AccountHomeError::AccountIdMismatch);
                    }
                    Ok(())
                });
            if let Err(error) = written {
                self.secret_store.remove_secret(&credential)?;
                fs::remove_file(&path)?;
                #[cfg(unix)]
                fs::File::open(directory)?.sync_all()?;
                return Err(error);
            }
            Ok(Nip46SessionWrite::Created)
        }
    }

    /// Restore metadata and its separate communication key. Corruption is an error.
    pub fn load_nip46_session(
        &self,
        account_ref: &str,
    ) -> AccountHomeResult<Option<(nostr::prelude::Keys, Nip46SessionRecord)>> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = self.account(account_ref)?;
        if self
            .account_dir(&account.label)
            .join(NIP46_REMOVING_FILE)
            .try_exists()?
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "NIP-46 session removal is incomplete; retry removal",
            )
            .into());
        }
        let Some(record) = self.read_nip46_record(&account)? else {
            return Ok(None);
        };
        let keys = self
            .secret_store
            .load_secret(&synthetic_credential(&account, NIP46_CREDENTIAL_PREFIX))?;
        if keys.public_key().to_hex() != record.client_public_key {
            return Err(AccountHomeError::AccountIdMismatch);
        }
        Ok(Some((keys, record)))
    }

    /// Remove the session locally, without requiring the remote signer to respond.
    /// A failed secret-store deletion leaves a removal record for an explicit retry.
    pub fn remove_nip46_session(
        &self,
        account_ref: &str,
        removal: Nip46Removal,
    ) -> AccountHomeResult<()> {
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = self.account(account_ref)?;
        self.remove_nip46_session_inner(&account, removal)
    }

    fn read_nip46_record(
        &self,
        account: &AccountSummary,
    ) -> AccountHomeResult<Option<Nip46SessionRecord>> {
        let path = self.account_dir(&account.label).join(NIP46_SESSION_FILE);
        let record: Nip46SessionRecord =
            match read_private_json_bounded(&path, MAX_NIP46_RECORD_BYTES) {
                Ok(record) => record,
                Err(AccountHomeError::Io(error))
                    if error.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(error),
            };
        record.validate(account)?;
        Ok(Some(record))
    }

    fn remove_nip46_session_inner(
        &self,
        account: &AccountSummary,
        removal: Nip46Removal,
    ) -> AccountHomeResult<()> {
        let directory = self.account_dir(&account.label);
        if removal == Nip46Removal::Recorded {
            let mut recorded = false;
            for name in [NIP46_SESSION_FILE, NIP46_REMOVING_FILE] {
                match fs::symlink_metadata(directory.join(name)) {
                    Ok(_) => {
                        recorded = true;
                        break;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if !recorded {
                return Ok(());
            }
        }
        let path = directory.join(NIP46_SESSION_FILE);
        let removing = directory.join(NIP46_REMOVING_FILE);
        let credential = synthetic_credential(account, NIP46_CREDENTIAL_PREFIX);
        if removal == Nip46Removal::IncludingOrphaned
            && !path.try_exists()?
            && !removing.try_exists()?
        {
            match self.secret_store.load_secret(&credential) {
                Err(AccountHomeError::SecretNotFound(_)) => return Ok(()),
                Err(AccountHomeError::Io(error))
                    if error.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Ok(());
                }
                // Only confirmed absence permits a no-op. Deletion can still
                // recover a credential that cannot be read or decoded.
                _ => {}
            }
        }
        match fs::rename(&path, &removing) {
            Ok(()) => {
                #[cfg(unix)]
                fs::File::open(&directory)?.sync_all()?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !removing.try_exists()? {
                    // An orphan has no descriptor to rename, but deletion still
                    // needs a durable intent before entering the host vault.
                    write_private_json(&removing, &())?;
                }
            }
            Err(error) => return Err(error.into()),
        }
        self.secret_store.remove_secret(&credential)?;
        match fs::remove_file(removing) {
            Ok(()) => {
                #[cfg(unix)]
                fs::File::open(directory)?.sync_all()?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    /// List the complete account catalog or report a read error. Unlike `accounts`,
    /// this never hides an account whose record cannot be read or decoded.
    /// Metadata-probe errors also propagate: an inaccessible directory is not an
    /// empty catalog. This holds the shared mutation lock across enumeration to
    /// serialize with guarded mutations through this `AccountHome`.
    /// The legacy `accounts` method retains its unlocked, best-effort behavior.
    pub fn accounts_strict(&self) -> AccountHomeResult<Vec<AccountSummary>> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.read_accounts_strict()
    }

    fn invalidate_accounts_cache(&self) {
        *self
            .accounts_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        ACCOUNT_HOME_MUTATION_EPOCH.fetch_add(1, Ordering::AcqRel);
    }

    fn cache_accounts_if_unmodified(&self, epoch_before: u64, entry: AccountsCacheEntry) {
        let dir = self.accounts_dir();
        if ACCOUNT_HOME_MUTATION_EPOCH.load(Ordering::Acquire) == epoch_before
            && fingerprint_matches(fs::metadata(&dir), &entry.accounts_dir)
        {
            *self
                .accounts_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(entry));
        }
    }

    fn scan_and_cache_accounts(&self) -> AccountHomeResult<Vec<AccountSummary>> {
        let epoch_before = ACCOUNT_HOME_MUTATION_EPOCH.load(Ordering::Acquire);
        #[cfg(test)]
        self.accounts_disk_scans.fetch_add(1, Ordering::SeqCst);

        let dir = self.accounts_dir();
        let dir_fp = match fs::metadata(&dir) {
            Ok(meta) => Some(FsMetadataFingerprint::from_metadata(&meta)),
            Err(error) if is_missing_metadata_error(&error) => {
                self.cache_accounts_if_unmodified(
                    epoch_before,
                    AccountsCacheEntry {
                        epoch: epoch_before,
                        accounts_dir: None,
                        record_files: Vec::new(),
                        accounts: Vec::new(),
                    },
                );
                return Ok(Vec::new());
            }
            // Match `dir.exists() == false` without caching transient or permission failures.
            Err(_) => return Ok(Vec::new()),
        };

        let mut accounts = Vec::new();
        let mut record_files = Vec::new();
        let mut skipped_unreadable_records = 0usize;
        let mut cacheable = true;

        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type().is_ok_and(|ft| ft.is_file()) {
                continue;
            }
            let path = entry.path().join(ACCOUNT_RECORD_FILE);
            // Stat without following symlinks before reading so a concurrent
            // external edit cannot pair pre-edit JSON bytes with a post-edit
            // fingerprint, and symlink swaps are never masked as cache hits.
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    record_files.push((
                        path.clone(),
                        Some(FsMetadataFingerprint::from_metadata(&meta)),
                    ));
                    match Self::read_account_record(&path) {
                        Ok(account) => accounts.push(account),
                        Err(_) => {
                            skipped_unreadable_records += 1;
                            cacheable = false;
                        }
                    }
                }
                Err(error) if is_missing_metadata_error(&error) => {
                    record_files.push((path, None));
                }
                Err(_) => cacheable = false,
            }
        }

        if skipped_unreadable_records > 0 {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "accounts",
                skipped_account_records = skipped_unreadable_records,
                "skipped unreadable account records while listing accounts"
            );
        }
        accounts.sort_by(|a: &AccountSummary, b| a.account_id_hex.cmp(&b.account_id_hex));

        if cacheable {
            self.cache_accounts_if_unmodified(
                epoch_before,
                AccountsCacheEntry {
                    epoch: epoch_before,
                    accounts_dir: dir_fp,
                    record_files,
                    accounts: accounts.clone(),
                },
            );
        }
        Ok(accounts)
    }

    fn read_accounts_strict(&self) -> AccountHomeResult<Vec<AccountSummary>> {
        let dir = self.accounts_dir();
        if !dir.try_exists()? {
            return Ok(Vec::new());
        }

        let mut accounts = Vec::new();
        for entry in fs::read_dir(dir)? {
            let path = entry?.path().join(ACCOUNT_RECORD_FILE);
            if path.try_exists()? {
                accounts.push(Self::read_account_record(path)?);
            }
        }
        accounts.sort_by(|a: &AccountSummary, b| a.account_id_hex.cmp(&b.account_id_hex));
        Ok(accounts)
    }

    /// Persist the reversible sign-out marker for a local-signing account.
    ///
    /// This deliberately does not touch the signing secret or account directory:
    /// it only controls whether runtimes should auto-start the account worker.
    pub fn set_account_signed_out(
        &self,
        account_ref: &str,
        signed_out: bool,
    ) -> AccountHomeResult<AccountSummary> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut account = self.account(account_ref)?;
        if !account.can_sign() {
            return Err(AccountHomeError::SecretNotFound(account.account_id_hex));
        }
        if !signed_out && account.unlinked {
            return Err(AccountHomeError::AccountUnlinked(account.label));
        }
        if account.signed_out == signed_out {
            return Ok(account);
        }
        account.signed_out = signed_out;
        self.write_account_record(&account)?;
        Ok(account)
    }

    /// Record that this device was unlinked from the account: signed out for
    /// good, in one record write. Signing in, or importing the account's key
    /// over this record, is refused from then on; only removing the account
    /// clears it.
    pub fn mark_account_unlinked(&self, account_ref: &str) -> AccountHomeResult<AccountSummary> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut account = self.account(account_ref)?;
        if account.unlinked && account.signed_out {
            return Ok(account);
        }
        account.unlinked = true;
        account.signed_out = true;
        self.write_account_record(&account)?;
        Ok(account)
    }

    /// Remove an account's entire local footprint: its on-disk account
    /// directory (the SQLCipher session database with MLS state + projections,
    /// cached media/source-epoch secrets, on-disk KeyPackage material, and the
    /// SQL account record) and its signing secret.
    ///
    /// # All-or-nothing local wipe
    ///
    /// Any NIP-46 session credential is removed first; a secret-store failure
    /// leaves the account live and its session removal available for retry.
    /// The account directory is then **atomically renamed** out of the live
    /// `accounts/` namespace into a tombstone under [`WIPE_TOMBSTONE_DIR`]; only
    /// then are the secret and the tombstone bytes deleted. `fs::rename` within
    /// the same filesystem is atomic, so from the perspective of every live
    /// account read ([`AccountHome::account`], [`AccountHome::accounts`]) the
    /// account either still fully exists (rename not yet done) or is entirely
    /// gone (rename done) — there is no observable partial-MLS-DB state.
    ///
    /// This matters for destructive sign-out (`sign_out_and_wipe`): the issue
    /// invariant is that once the MLS-DB wipe starts it must complete, because a
    /// half-wiped MLS database is worse than either extreme. The rename is that
    /// commit point. If the rename itself fails, the account directory remains
    /// intact, but its NIP-46 session may already be removed. After the rename
    /// commits, tombstoned local secret files are always scrubbed and tombstone
    /// deletion is attempted best-effort (orphan bytes outside `accounts/` do
    /// not fail removal), while any independent secret-store deletion error is
    /// propagated after local cleanup finishes.
    pub fn remove_account(&self, account_ref: &str) -> AccountHomeResult<()> {
        self.remove_account_inner(account_ref, None, false)
    }

    /// Remove an unchanged, signed-in account whose setup is still in
    /// `LocalStateCreated`. Keep any signing credential recovered from the
    /// vault during setup.
    ///
    /// `before_remove` runs only for an eligible account, under the same lock
    /// as phase writes. Acquire any app locks that can lead back to an
    /// account-home mutation before calling this method, not inside the hook.
    pub fn rollback_account_setup<E>(
        &self,
        expected: &AccountSummary,
        before_remove: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E>
    where
        E: From<AccountHomeError>,
    {
        if expected.signed_out {
            return Ok(());
        }
        let _guard = self.mutation_lock.lock().unwrap_or_else(|p| p.into_inner());
        let account = match self.account(&expected.label) {
            Ok(account) if &account == expected => account,
            Ok(_) | Err(AccountHomeError::UnknownAccount(_)) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let Some(setup) = self.raw_account_setup_state(&account.label)? else {
            return Ok(());
        };
        if setup.account_id_hex != account.account_id_hex {
            return Err(AccountHomeError::AccountIdMismatch.into());
        }
        if setup.phase != AccountSetupPhase::LocalStateCreated {
            return Ok(());
        }

        self.reconcile_pending_credential_cleanups_best_effort_locked();
        before_remove()?;
        self.remove_account_locked(account, setup.reused_account_id_credential)
            .map_err(E::from)
    }

    /// Roll back an unpublished import, keeping any signing credential
    /// recovered from the vault during import.
    pub fn rollback_nostr_account_import(
        &self,
        imported: &NostrAccountImport,
    ) -> AccountHomeResult<()> {
        self.rollback_account_setup(imported.account(), || Ok(()))
    }

    fn remove_account_inner(
        &self,
        account_ref: &str,
        expected: Option<&AccountSummary>,
        preserve_account_id_credential: bool,
    ) -> AccountHomeResult<()> {
        // Hold the shared handle mutation lock across reconciliation, the
        // shared-credential check, the pre-commit journal, the rename commit
        // point, and secret deletion. Independently opened `AccountHome`
        // handles (in this or another process) must serialize externally so
        // they do not reconcile a pre-commit journal before rename commits.
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.reconcile_pending_credential_cleanups_best_effort_locked();
        let account = self.account(account_ref)?;
        if expected.is_some_and(|expected| expected != &account) {
            return Err(AccountHomeError::AccountExists(account.label));
        }
        self.remove_account_locked(account, preserve_account_id_credential)
    }

    fn remove_account_locked(
        &self,
        account: AccountSummary,
        preserve_account_id_credential: bool,
    ) -> AccountHomeResult<()> {
        if preserve_account_id_credential {
            if !self
                .secret_store
                .has_secret_for_account_id(&account.account_id_hex)?
            {
                return Err(AccountHomeError::SecretNotFound(
                    account.account_id_hex.clone(),
                ));
            }
            let stored_keys = self.secret_store.load_secret(&account)?;
            if stored_keys.public_key().to_hex() != account.account_id_hex {
                return Err(AccountHomeError::AccountIdMismatch);
            }
        }

        // Resolve fallible shared-credential policy before the rename commit
        // point while holding `mutation_lock`, so a lookup failure leaves the
        // account live and untouched rather than stranding a tombstone. Check
        // even for non-signing records so removing a public record after a
        // reinstall still deletes a surviving same-ID vault credential unless
        // another signing record depends on it.
        let remove_signing_secret = if preserve_account_id_credential {
            false
        } else {
            !self.secret_shared_with_other_record(&account)?
        };

        // The session credential lives outside the account directory. Delete it
        // before the wipe commits so a vault failure remains actionable.
        self.remove_nip46_session_inner(&account, Nip46Removal::Recorded)?;

        let live_dir = self.account_dir(&account.label);
        let live_dir_exists = live_dir.exists();
        // Decide by what the vault holds, not by the account's signing mode,
        // which a demoted external-signer account no longer has. A lookup that
        // fails (locked vault) must not block removal or lose a seed: journal
        // the cleanup, since removing an absent credential succeeds.
        let remove_pq_identity_secret = self
            .pq_identity_seed_stored(&pq_identity_credential(&account))
            .unwrap_or(true);
        let tombstone_name = self.allocate_tombstone_name(&account.label)?;
        let mut pending = PendingCredentialCleanup {
            version: PENDING_CREDENTIAL_CLEANUP_VERSION,
            label: account.label.clone(),
            account_id_hex: account.account_id_hex.clone(),
            tombstone_name: live_dir_exists.then(|| tombstone_name.clone()),
            remove_signing_secret,
            remove_external_database_secret: account.external_signing,
            remove_pq_identity_secret,
        };
        if live_dir_exists {
            fs_private::create_dir_all_private(&self.wipe_tombstones_dir())?;
        }
        let journal_path = if pending.has_remaining_work() {
            fs_private::create_dir_all_private(&self.pending_credential_cleanups_dir())?;
            // Publish the cleanup and tombstone directories in `self.root`
            // before writing the journal or crossing the wipe commit point.
            sync_directory(&self.root)?;
            let path = self.pending_credential_cleanup_path(&tombstone_name);
            write_private_json(&path, &pending)?;
            Some(path)
        } else {
            if live_dir_exists {
                sync_directory(&self.root)?;
            }
            None
        };

        // Commit point: atomically move the live account directory into the
        // tombstone namespace. After this returns Ok the account is no longer a
        // live record and the MLS DB can never be observed half-wiped. A
        // missing directory is treated as already-removed (idempotent).
        let moved_tombstone = match self.move_account_dir_to_tombstone(&live_dir, &tombstone_name) {
            Ok(moved) => moved,
            Err(err) => {
                if let Some(path) = journal_path.as_ref() {
                    let _ = fs::remove_file(path);
                    let _ = sync_directory(&self.pending_credential_cleanups_dir());
                }
                return Err(err);
            }
        };
        if !moved_tombstone {
            pending.tombstone_name = None;
        }

        // The wipe already committed. Never return early from post-commit
        // cleanup failures: always attempt independent secret-store deletion,
        // both tombstoned local secret-file scrubs, and recursive tombstone
        // deletion before propagating any credential-removal failure so local
        // plaintext key material is always scrubbed and callers are never told
        // an independent credential was removed when its deletion failed.
        let mut post_commit_secret_err: Option<AccountHomeError> = None;
        if pending.remove_external_database_secret {
            match self
                .secret_store
                .remove_secret(&external_database_credential(&account))
            {
                Ok(()) => pending.remove_external_database_secret = false,
                Err(err) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "remove_account",
                        kind = "external_database",
                        "failed to remove independent credential after wipe commit"
                    );
                    post_commit_secret_err = Some(err);
                }
            }
        }

        if pending.remove_pq_identity_secret {
            match self
                .secret_store
                .remove_secret(&pq_identity_credential(&account))
            {
                Ok(()) => pending.remove_pq_identity_secret = false,
                Err(err) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "remove_account",
                        kind = "pq_identity",
                        "failed to remove independent credential after wipe commit"
                    );
                    if post_commit_secret_err.is_none() {
                        post_commit_secret_err = Some(err);
                    }
                }
            }
        }

        // Drop the signing secret unless a twin record still depends on a
        // shared (account-id-keyed) credential. For the local-file store the
        // secret lived inside the account directory we just renamed, so this is
        // a no-op (NotFound -> Ok); the tombstoned secret file is scrubbed below
        // before recursive directory deletion. For the keychain store the entry
        // is independent of the directory and is removed here.
        if pending.remove_signing_secret {
            match self.secret_store.remove_secret(&account) {
                Ok(()) => pending.remove_signing_secret = false,
                Err(err) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "remove_account",
                        kind = "signing",
                        "failed to remove independent credential after wipe commit"
                    );
                    if post_commit_secret_err.is_none() {
                        post_commit_secret_err = Some(err);
                    }
                }
            }
        }

        // For the local-file secret store, the signing secret moved into the
        // tombstone with the account directory before `remove_secret` ran. Scrub
        // that file explicitly before the recursive unlink so destructive wipe
        // does not devolve to `remove_dir_all` on plaintext key material.
        if moved_tombstone && self.delete_wipe_tombstone(&tombstone_name, "remove_account") {
            pending.tombstone_name = None;
        }

        if let Some(path) = journal_path.as_ref() {
            let _ = self.finish_pending_credential_cleanup(path, &pending, "remove_account");
        }

        if let Some(err) = post_commit_secret_err {
            return Err(err);
        }
        Ok(())
    }

    /// Reconcile any durable post-commit wipe work left behind when
    /// secret-store deletion failed or a wipe crashed before completing.
    ///
    /// Safe across process restarts: named tombstones are scrubbed and deleted
    /// without touching unrelated directories in `.wipe-tombstones`, and
    /// credentials owned by a live account or live signing twin are never
    /// deleted.
    pub fn reconcile_pending_credential_cleanups(
        &self,
    ) -> AccountHomeResult<PendingCredentialCleanupReport> {
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.reconcile_pending_credential_cleanups_locked()
    }

    fn reconcile_pending_credential_cleanups_best_effort_locked(&self) {
        if self.reconcile_pending_credential_cleanups_locked().is_err() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "reconcile_pending_credential_cleanups_best_effort",
                "pending credential cleanup reconciliation aborted; will retry on later mutation or startup"
            );
        }
    }

    fn reconcile_pending_credential_cleanups_locked(
        &self,
    ) -> AccountHomeResult<PendingCredentialCleanupReport> {
        let cleanups_dir = self.pending_credential_cleanups_dir();
        match fs::symlink_metadata(&cleanups_dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PendingCredentialCleanupReport::default());
            }
            Err(err) => return Err(err.into()),
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "pending credential cleanups path is not a real directory",
                )
                .into());
            }
            Ok(_) => {}
        }

        let mut entries = Vec::new();
        for entry in fs::read_dir(&cleanups_dir)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.ends_with(".json") {
                entries.push((name, entry));
            }
        }
        if entries.is_empty() {
            return Ok(PendingCredentialCleanupReport::default());
        }
        entries.sort_by(|(a, _), (b, _)| a.cmp(b));

        let inventory = self.live_account_inventory_strict()?;
        let mut report = PendingCredentialCleanupReport::default();

        for (_, entry) in entries {
            let is_regular_file = entry
                .file_type()
                .map(|file_type| file_type.is_file())
                .unwrap_or(false);
            if !is_regular_file {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "reconcile_pending_credential_cleanups",
                    "skipping invalid entry in pending credential cleanup directory"
                );
                report.pending += 1;
                continue;
            }

            let entry_path = entry.path();
            let mut record = match read_private_json_bounded::<PendingCredentialCleanup>(
                &entry_path,
                MAX_PENDING_CREDENTIAL_CLEANUP_BYTES,
            ) {
                Ok(record) if record.is_valid() => record,
                Ok(_) | Err(_) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "reconcile_pending_credential_cleanups",
                        "skipping unreadable or invalid pending credential cleanup journal"
                    );
                    report.pending += 1;
                    continue;
                }
            };

            if let Some(tombstone_name) = record.tombstone_name.clone()
                && self
                    .delete_wipe_tombstone(&tombstone_name, "reconcile_pending_credential_cleanups")
            {
                record.tombstone_name = None;
            }

            let synthetic_summary = AccountSummary {
                label: record.label.clone(),
                account_id_hex: record.account_id_hex.clone(),
                local_signing: false,
                external_signing: false,
                signed_out: false,
                unlinked: false,
            };
            let exact_live_signing_account = inventory.accounts.iter().any(|other| {
                other.local_signing
                    && other.label == record.label
                    && other.account_id_hex == record.account_id_hex
            });
            let live_signing_label = inventory
                .accounts
                .iter()
                .any(|other| other.local_signing && other.label == record.label)
                || inventory.incomplete_labels.contains(&record.label);
            let live_external_label = inventory.accounts.iter().any(|other| {
                other.external_signing && !other.local_signing && other.label == record.label
            }) || inventory.incomplete_labels.contains(&record.label);
            let live_signing_twin =
                inventory.accounts.iter().any(|other| {
                    other.local_signing && other.account_id_hex == record.account_id_hex
                }) || inventory
                    .incomplete_account_ids
                    .contains(&record.account_id_hex);

            if record.remove_external_database_secret {
                if live_external_label
                    || self
                        .secret_store
                        .remove_secret(&external_database_credential(&synthetic_summary))
                        .is_ok()
                {
                    record.remove_external_database_secret = false;
                } else {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "reconcile_pending_credential_cleanups",
                        kind = "external_database",
                        "failed to remove independent credential during cleanup reconciliation"
                    );
                }
            }

            // The PQ credential is per account id and minted only on open, so
            // only a live re-import of the same account can own it; an
            // unfinished directory never does.
            let pq_identity_still_owned = inventory.accounts.iter().any(|other| {
                other.can_sign()
                    && other.label == record.label
                    && other.account_id_hex == record.account_id_hex
            });
            if record.remove_pq_identity_secret {
                if pq_identity_still_owned
                    || self
                        .secret_store
                        .remove_secret(&pq_identity_credential(&synthetic_summary))
                        .is_ok()
                {
                    record.remove_pq_identity_secret = false;
                } else {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = "reconcile_pending_credential_cleanups",
                        kind = "pq_identity",
                        "failed to remove independent credential during cleanup reconciliation"
                    );
                }
            }

            if record.remove_signing_secret {
                let mut remove_wiped_signing_secret = || {
                    if self.secret_store.remove_secret(&synthetic_summary).is_ok() {
                        record.remove_signing_secret = false;
                    } else {
                        tracing::warn!(
                            target: TRACE_TARGET,
                            method = "reconcile_pending_credential_cleanups",
                            kind = "signing",
                            "failed to remove independent credential during cleanup reconciliation"
                        );
                    }
                };
                if exact_live_signing_account {
                    record.remove_signing_secret = false;
                } else if live_signing_twin || live_signing_label {
                    // Account-id-keyed credentials are protected by a live
                    // signing twin (same `account_id_hex`), whereas label-keyed
                    // stores keep independent entries per label so only a live
                    // local-signing `record.label` protects that label slot;
                    // lookup failures retain the journal.
                    match self
                        .secret_store
                        .has_secret_for_account_id(&record.account_id_hex)
                    {
                        Ok(true) if live_signing_twin => {
                            record.remove_signing_secret = false;
                        }
                        Ok(false) if live_signing_label => {
                            record.remove_signing_secret = false;
                        }
                        Ok(_) => remove_wiped_signing_secret(),
                        Err(_) => {
                            tracing::warn!(
                                target: TRACE_TARGET,
                                method = "reconcile_pending_credential_cleanups",
                                "failed to check account-id credential during cleanup reconciliation"
                            );
                        }
                    }
                } else {
                    remove_wiped_signing_secret();
                }
            }

            if self.finish_pending_credential_cleanup(
                &entry_path,
                &record,
                "reconcile_pending_credential_cleanups",
            ) {
                report.reconciled += 1;
            } else {
                report.pending += 1;
            }
        }

        Ok(report)
    }

    fn live_account_inventory_strict(&self) -> AccountHomeResult<LiveAccountInventory> {
        let dir = self.accounts_dir();
        match fs::symlink_metadata(&dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LiveAccountInventory::default());
            }
            Err(err) => return Err(err.into()),
            Ok(meta) if !meta.file_type().is_dir() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "accounts directory path is not a real directory",
                )
                .into());
            }
            Ok(_) => {}
        }

        let mut inventory = LiveAccountInventory::default();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "account directory entry must not be a symlink",
                )
                .into());
            }
            if !file_type.is_dir() {
                continue;
            }
            let Some(dir_label) = entry.file_name().to_str().map(str::to_owned) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "account directory name is not valid UTF-8",
                )
                .into());
            };
            let record_path = entry.path().join(ACCOUNT_RECORD_FILE);
            if path_present(&record_path)? {
                let account = Self::read_account_record(record_path)?;
                if account.label != dir_label {
                    inventory.incomplete_labels.insert(dir_label);
                }
                inventory.accounts.push(account);
            } else {
                inventory.incomplete_labels.insert(dir_label.clone());
                if validate_existing_account_label(&dir_label).is_ok()
                    && let Some(setup) = self.raw_account_setup_state(&dir_label)?
                {
                    inventory
                        .incomplete_account_ids
                        .insert(setup.account_id_hex);
                }
            }
        }
        Ok(inventory)
    }

    fn allocate_tombstone_name(&self, label: &str) -> AccountHomeResult<String> {
        let tombstone_root = self.wipe_tombstones_dir();
        let cleanups_dir = self.pending_credential_cleanups_dir();
        for _ in 0..32 {
            let attempt = TOMBSTONE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = format!("{label}.{}.{attempt}", std::process::id());
            if !path_present(&tombstone_root.join(&candidate))?
                && !path_present(&cleanups_dir.join(format!("{candidate}.json")))?
            {
                return Ok(candidate);
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate unique account wipe tombstone",
        )
        .into())
    }

    /// Atomically rename a live account directory into the tombstone namespace.
    ///
    /// Returns `Ok(true)` on success, or `Ok(false)` if the live directory
    /// did not exist (already removed). On any other error the live directory
    /// is left untouched so the caller can report that the wipe never started.
    fn move_account_dir_to_tombstone(
        &self,
        live_dir: &Path,
        tombstone_name: &str,
    ) -> AccountHomeResult<bool> {
        let tombstone_root = self.wipe_tombstones_dir();
        let tombstone = tombstone_root.join(tombstone_name);
        match fs::rename(live_dir, &tombstone) {
            Ok(()) => {
                self.invalidate_accounts_cache();
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Only treat ENOENT as "already removed" when `live_dir` is
                // absent; if `.wipe-tombstones` disappeared, leave live intact.
                if matches!(
                    fs::symlink_metadata(live_dir),
                    Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound
                ) {
                    return Ok(false);
                }
                return Err(err.into());
            }
            Err(err) => return Err(err.into()),
        }
        if sync_directory(&tombstone_root).is_err() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "move_account_dir_to_tombstone",
                "failed to sync wipe tombstone directory after commit"
            );
        }
        if let Some(accounts_dir) = live_dir.parent()
            && sync_directory(accounts_dir).is_err()
        {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "move_account_dir_to_tombstone",
                "failed to sync accounts directory after commit"
            );
        }
        Ok(true)
    }

    fn delete_wipe_tombstone(&self, tombstone_name: &str, method: &'static str) -> bool {
        let ensure_real_dir = |path: &Path| -> Option<bool> {
            match fs::symlink_metadata(path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(true),
                Ok(meta) if meta.file_type().is_dir() => None,
                Ok(_) | Err(_) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = method,
                        "skipping unsafe or symlinked wipe tombstone during cleanup"
                    );
                    Some(false)
                }
            }
        };

        let tombstone_root = self.wipe_tombstones_dir();
        if let Some(done) = ensure_real_dir(&tombstone_root) {
            return done;
        }
        let tombstone_path = tombstone_root.join(tombstone_name);
        match ensure_real_dir(&tombstone_path) {
            Some(true) => {}
            Some(false) => return false,
            None => {
                scrub_tombstoned_local_secrets(&tombstone_path, method);
                match fs::remove_dir_all(&tombstone_path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        tracing::warn!(
                            target: TRACE_TARGET,
                            method = method,
                            "failed to delete wiped account tombstone; bytes are orphaned but no live account remains"
                        );
                        return false;
                    }
                }
            }
        }
        if sync_directory(&tombstone_root).is_err() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = method,
                "failed to sync wipe tombstone directory after deletion"
            );
            return false;
        }
        true
    }

    fn finish_pending_credential_cleanup(
        &self,
        path: &Path,
        pending: &PendingCredentialCleanup,
        method: &'static str,
    ) -> bool {
        if !pending.has_remaining_work() {
            match fs::remove_file(path) {
                Ok(()) => {
                    let _ = sync_directory(&self.pending_credential_cleanups_dir());
                    return true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
                Err(_) => {
                    tracing::warn!(
                        target: TRACE_TARGET,
                        method = method,
                        "failed to remove completed pending credential cleanup journal"
                    );
                    return false;
                }
            }
        }
        // Keep the initial journal immutable on disk until every remaining step
        // completes: tombstone scrub and secret-store removal are idempotent and
        // live-account ownership checks protect active credentials, whereas
        // rewriting an existing journal in place on Windows uses a `.old.`
        // two-step rename whose crash window could hide the journal from startup.
        false
    }

    /// Account-id-keyed stores hold one credential per account id, so records
    /// with the same account id share a single credential. The shared
    /// credential must outlive this record while another signing record still
    /// depends on it.
    ///
    /// This helper is only safe when the caller already holds
    /// `AccountHome::mutation_lock`, which serializes the check against
    /// concurrent removals on twin records. See
    /// [`AccountHome::remove_account`].
    fn secret_shared_with_other_record(&self, account: &AccountSummary) -> AccountHomeResult<bool> {
        if !self
            .secret_store
            .has_secret_for_account_id(&account.account_id_hex)?
        {
            return Ok(false);
        }
        Ok(self.accounts()?.iter().any(|other| {
            other.local_signing
                && other.label != account.label
                && other.account_id_hex == account.account_id_hex
        }))
    }

    pub fn load_signing_keys(&self, account_ref: &str) -> AccountHomeResult<nostr::prelude::Keys> {
        let account = self.account(account_ref)?;
        if !account.local_signing {
            return Err(AccountHomeError::SecretNotFound(account.account_id_hex));
        }
        let keys = self.secret_store.load_secret(&account)?;
        if keys.public_key().to_hex() != account.account_id_hex {
            return Err(AccountHomeError::AccountIdMismatch);
        }
        Ok(keys)
    }

    /// NIP-49 KEY_SECURITY_BYTE for `account_ref`. Defaults to 0x02
    /// (unknown/untracked) when no status has been persisted yet, and also when
    /// the persisted marker names a different key than the one this label
    /// holds now (a leftover from a failed import of another key).
    pub fn key_security_byte(&self, account_ref: &str) -> AccountHomeResult<u8> {
        let account = self.account(account_ref)?;
        let path = self
            .account_dir(&account.label)
            .join(ACCOUNT_KEY_SECURITY_FILE);
        match read_private_json::<StoredKeySecurity>(&path) {
            Ok(stored) if stored.owns(&account.account_id_hex) => Ok(stored.key_security_byte),
            Ok(_) => Ok(0x02),
            Err(AccountHomeError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(0x02)
            }
            Err(err) => Err(err),
        }
    }

    /// Mark `account_ref`'s key as handled insecurely (NIP-49 KEY_SECURITY_BYTE
    /// 0x00). Idempotent and monotonic: once 0x00 it stays 0x00 across restarts,
    /// and the marker records the key it belongs to.
    pub fn mark_key_handled_insecurely(&self, account_ref: &str) -> AccountHomeResult<()> {
        let account = self.account(account_ref)?;
        let path = self
            .account_dir(&account.label)
            .join(ACCOUNT_KEY_SECURITY_FILE);
        write_private_json(
            &path,
            &StoredKeySecurity {
                key_security_byte: 0x00,
                public_key_hex: Some(account.account_id_hex.clone()),
            },
        )
    }

    /// Rollback for an import that failed after it began writing, under the
    /// mutation lock: no account record and no setup journal survive, so nothing
    /// claims the account exists. The caller removes any secret it wrote.
    /// `key-security.json` stays: it records the key, not the account, and a
    /// retry must keep 0x00 rather than fall back to the unknown default.
    fn roll_back_import_locked(&self, account: &AccountSummary) {
        let _ = fs::remove_file(self.account_setup_state_path(&account.label));
        let _ = fs::remove_file(self.account_setup_context_path(&account.label));
        let _ = fs::remove_file(self.account_record_path(&account.label));
        let _ = sync_directory(&self.account_dir(&account.label));
        self.invalidate_accounts_cache();
    }

    /// Same 0x00 mark, for imports that must persist it before the account
    /// record becomes visible. `account_id_hex` is the key being imported, so a
    /// later import of a different key under this label does not inherit it.
    fn write_weak_key_security(&self, label: &str, account_id_hex: &str) -> AccountHomeResult<()> {
        write_private_json(
            self.account_dir(label).join(ACCOUNT_KEY_SECURITY_FILE),
            &StoredKeySecurity {
                key_security_byte: 0x00,
                public_key_hex: Some(account_id_hex.to_owned()),
            },
        )
    }

    /// Export `account_ref`'s raw private key in canonical `nsec1...` bech32
    /// form (NIP-19). Reading the raw key out is a NIP-49 "insecure handling"
    /// event, so this also flips the persisted KEY_SECURITY_BYTE to 0x00.
    ///
    /// The returned value is zeroized on drop for Rust callers. That guarantee
    /// stops once a caller clones or converts it into a plain `String`, including
    /// at the UniFFI boundary; unwrap it only there and keep the host-side string
    /// transient.
    pub fn reveal_nsec(&self, account_ref: &str) -> AccountHomeResult<Zeroizing<String>> {
        use nostr::nips::nip19::ToBech32;
        let keys = self.load_signing_keys(account_ref)?;
        let nsec = Zeroizing::new(
            keys.secret_key()
                .to_bech32()
                .expect("nsec bech32 encode is infallible"),
        );
        // Persist the insecure-handling marker only after a successful encode.
        self.mark_key_handled_insecurely(account_ref)?;
        Ok(nsec)
    }

    /// Export `account_ref`'s private key as a password-encrypted NIP-49
    /// `ncryptsec1...` backup string using the fixed mobile-friendly log_n=18.
    ///
    /// This does not mark the key as handled insecurely: the raw secret never
    /// leaves the engine in plaintext, so the persisted KEY_SECURITY_BYTE is
    /// copied into the encrypted export as associated data and left unchanged.
    pub fn export_encrypted_secret_key(
        &self,
        account_ref: &str,
        passphrase: &str,
    ) -> AccountHomeResult<String> {
        if passphrase.is_empty() {
            return Err(AccountHomeError::EmptyPassphrase);
        }
        let account = self.account(account_ref)?;
        if !account.is_active_local_signing() {
            return Err(AccountHomeError::SecretNotFound(account.account_id_hex));
        }
        let key_security_byte = self.key_security_byte(&account.label)?;
        let keys = self.load_signing_keys(&account.label)?;
        crate::nip49_export::export_ncryptsec(keys.secret_key(), passphrase, key_security_byte)
    }

    fn write_signing_account(
        &self,
        keys: &nostr::prelude::Keys,
    ) -> AccountHomeResult<AccountSummary> {
        let label = keys.public_key().to_hex();
        self.write_signing_account_for_label(&label, keys)
    }

    fn write_signing_account_for_label(
        &self,
        label: &str,
        keys: &nostr::prelude::Keys,
    ) -> AccountHomeResult<AccountSummary> {
        let label = label.to_owned();
        validate_account_label(&label)?;
        let _guard = self
            .mutation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.reconcile_pending_credential_cleanups_best_effort_locked();
        if self.account_record_path(&label).exists()
            || self.secret_store.has_secret_for_label(&label)?
        {
            return Err(AccountHomeError::AccountExists(label));
        }
        let account_id_hex = keys.public_key().to_hex();
        if self
            .secret_store
            .has_secret_for_account_id(&account_id_hex)?
        {
            return Err(AccountHomeError::AccountIdInUse(account_id_hex));
        }
        let account = AccountSummary {
            label,
            account_id_hex,
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };
        self.write_new_signing_account(&account, keys)
    }

    fn reuse_or_repair_signing_account(
        &self,
        mut account: AccountSummary,
        keys: &nostr::prelude::Keys,
    ) -> AccountHomeResult<AccountSummary> {
        if account.unlinked {
            return Err(AccountHomeError::AccountUnlinked(account.label));
        }
        match self.secret_store.load_secret(&account) {
            Ok(stored_keys) => {
                if stored_keys.public_key() != keys.public_key() {
                    return Err(AccountHomeError::AccountIdMismatch);
                }
            }
            Err(AccountHomeError::SecretNotFound(_)) => {
                self.secret_store.write_secret(&account, keys)?;
            }
            Err(AccountHomeError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                self.secret_store.write_secret(&account, keys)?;
            }
            Err(err) => return Err(err),
        }
        if account.signed_out {
            account.signed_out = false;
            self.write_account_record(&account)?;
        }
        Ok(account)
    }

    fn write_new_signing_account(
        &self,
        account: &AccountSummary,
        keys: &nostr::prelude::Keys,
    ) -> AccountHomeResult<AccountSummary> {
        // Record first so a crash cannot leave an invisible keychain credential
        // that permanently blocks re-import. A record without a secret is
        // visible/removable and `import_account_idempotent` repairs it on retry.
        self.write_account_record(account)?;
        if let Err(err) = self.secret_store.write_secret(account, keys) {
            let _ = fs::remove_file(self.account_record_path(&account.label));
            let _ = fs::remove_dir(self.account_dir(&account.label));
            self.invalidate_accounts_cache();
            return Err(err);
        }
        Ok(account.clone())
    }

    fn write_account_record(&self, account: &AccountSummary) -> AccountHomeResult<()> {
        validate_existing_account_label(&account.label)?;
        let result = write_private_json(self.account_record_path(&account.label), account);
        self.invalidate_accounts_cache();
        result
    }

    fn accounts_dir(&self) -> PathBuf {
        self.root.join("accounts")
    }

    fn wipe_tombstones_dir(&self) -> PathBuf {
        self.root.join(WIPE_TOMBSTONE_DIR)
    }

    fn pending_credential_cleanups_dir(&self) -> PathBuf {
        self.root.join(PENDING_CREDENTIAL_CLEANUPS_DIR)
    }

    fn pending_credential_cleanup_path(&self, tombstone_name: &str) -> PathBuf {
        self.pending_credential_cleanups_dir()
            .join(format!("{tombstone_name}.json"))
    }

    fn account_record_path(&self, label: &str) -> PathBuf {
        self.account_dir(label).join(ACCOUNT_RECORD_FILE)
    }

    fn replaceable_record_floors_path(&self, label: &str) -> PathBuf {
        self.account_dir(label).join("replaceable-floors.json")
    }

    fn relay_list_replication_path(&self, label: &str) -> PathBuf {
        self.account_dir(label).join("relay-list-replication.json")
    }

    fn account_setup_state_path(&self, label: &str) -> PathBuf {
        self.account_dir(label).join(ACCOUNT_SETUP_STATE_FILE)
    }

    fn account_setup_context_path(&self, label: &str) -> PathBuf {
        self.account_dir(label).join(ACCOUNT_SETUP_CONTEXT_FILE)
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
mod tests {
    use super::*;

    static ACCOUNTS_CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn accounts_cache_hits_on_steady_state_and_ignores_unrelated_account_dir_files() {
        let _guard = ACCOUNTS_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let cloned = home.clone();

        // Missing `accounts/` dir scans once and hits cache on repeat reads.
        assert!(home.accounts().unwrap().is_empty());
        let scans_after_empty = home.accounts_disk_scans.load(Ordering::SeqCst);
        assert_eq!(scans_after_empty, 1);
        assert!(cloned.accounts().unwrap().is_empty());
        assert_eq!(
            home.accounts_disk_scans.load(Ordering::SeqCst),
            scans_after_empty
        );

        let alice = home.create_account("alice").unwrap();
        let first = home.accounts().unwrap();
        assert_eq!(first, vec![alice.clone()]);
        let scans_after_create = home.accounts_disk_scans.load(Ordering::SeqCst);
        assert_eq!(scans_after_create, 2);

        // Repeated calls across clones hit the cache with zero additional scans.
        for _ in 0..5 {
            assert_eq!(home.accounts().unwrap(), vec![alice.clone()]);
            assert_eq!(cloned.accounts().unwrap(), vec![alice.clone()]);
        }
        assert_eq!(
            home.accounts_disk_scans.load(Ordering::SeqCst),
            scans_after_create
        );

        // SQLite WAL/SHM churn inside an account directory must not invalidate `accounts()`.
        let wal_path = home.account_dir("alice").join("app-cache.sqlite3-wal");
        fs::write(&wal_path, b"wal-frame-1").unwrap();
        assert_eq!(home.accounts().unwrap(), vec![alice.clone()]);
        fs::write(&wal_path, b"wal-frame-2-longer").unwrap();
        assert_eq!(home.accounts().unwrap(), vec![alice.clone()]);
        fs::remove_file(&wal_path).unwrap();
        assert_eq!(home.accounts().unwrap(), vec![alice]);
        assert_eq!(
            home.accounts_disk_scans.load(Ordering::SeqCst),
            scans_after_create,
            "unrelated files in account subdirectories must not trigger accounts() rescans"
        );
    }

    #[test]
    fn accounts_cache_invalidates_across_handles_and_external_disk_edits() {
        let _guard = ACCOUNTS_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let other_home = AccountHome::open(dir.path());

        let alice = home.create_account("alice").unwrap();
        assert_eq!(home.accounts().unwrap(), vec![alice.clone()]);

        // `accounts()` must never reconcile `.pending-credential-cleanups/`.
        let pending_dir = dir.path().join(PENDING_CREDENTIAL_CLEANUPS_DIR);
        fs_private::create_dir_all_private(&pending_dir).unwrap();
        let pending_journal = pending_dir.join("pending.json");
        fs_private::write_private(&pending_journal, b"{}").unwrap();

        // Separate `AccountHome` handle mutating the same root invalidates `home`'s cache.
        let bob = other_home.create_account("bob").unwrap();
        let mut expected = vec![alice.clone(), bob.clone()];
        expected.sort_by(|a, b| a.account_id_hex.cmp(&b.account_id_hex));
        assert_eq!(home.accounts().unwrap(), expected);

        let alice_signed_out = other_home.set_account_signed_out("alice", true).unwrap();
        let bob_unlinked = other_home.mark_account_unlinked("bob").unwrap();
        expected = vec![alice_signed_out.clone(), bob_unlinked];
        expected.sort_by(|a, b| a.account_id_hex.cmp(&b.account_id_hex));
        assert_eq!(home.accounts().unwrap(), expected);

        other_home.remove_account("bob").unwrap();
        assert_eq!(home.accounts().unwrap(), vec![alice_signed_out.clone()]);

        // Direct filesystem writes bypassing `AccountHome` invalidate via fingerprints:
        let sorted_by_id_and_label = |mut accounts: Vec<AccountSummary>| {
            accounts.sort_by(|a, b| {
                a.account_id_hex
                    .cmp(&b.account_id_hex)
                    .then_with(|| a.label.cmp(&b.label))
            });
            accounts
        };
        // 1. Adding an alias `account.json`
        let alias = AccountSummary {
            label: "z-alias".to_owned(),
            ..alice_signed_out.clone()
        };
        let alias_dir = home.account_dir(&alias.label);
        fs_private::create_dir_all_private(&alias_dir).unwrap();
        let alias_json = serde_json::to_vec(&alias).unwrap();
        fs_private::write_private(&alias_dir.join(ACCOUNT_RECORD_FILE), &alias_json).unwrap();
        assert_eq!(
            sorted_by_id_and_label(home.accounts().unwrap()),
            sorted_by_id_and_label(vec![alice_signed_out.clone(), alias.clone()])
        );

        // 2. Creating an empty subdir first, then populating `account.json` later
        let empty_dir = home.account_dir("delayed");
        fs_private::create_dir_all_private(&empty_dir).unwrap();
        assert_eq!(
            sorted_by_id_and_label(home.accounts().unwrap()),
            sorted_by_id_and_label(vec![alice_signed_out.clone(), alias.clone()])
        );
        let delayed = AccountSummary {
            label: "delayed".to_owned(),
            account_id_hex: "ff".repeat(32),
            local_signing: false,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };
        fs_private::write_private(
            &empty_dir.join(ACCOUNT_RECORD_FILE),
            &serde_json::to_vec(&delayed).unwrap(),
        )
        .unwrap();
        assert_eq!(
            sorted_by_id_and_label(home.accounts().unwrap()),
            sorted_by_id_and_label(vec![
                alice_signed_out.clone(),
                alias.clone(),
                delayed.clone()
            ])
        );

        // 3. Corrupting `account.json` externally: `accounts()` skips & refuses to cache,
        //    `accounts_strict()` returns an error, and restoring recovers the listing.
        fs_private::write_private(&alias_dir.join(ACCOUNT_RECORD_FILE), b"broken").unwrap();
        assert_eq!(
            sorted_by_id_and_label(home.accounts().unwrap()),
            sorted_by_id_and_label(vec![alice_signed_out.clone(), delayed.clone()])
        );
        assert!(home.accounts_strict().is_err());

        fs_private::write_private(&alias_dir.join(ACCOUNT_RECORD_FILE), &alias_json).unwrap();
        assert_eq!(
            sorted_by_id_and_label(home.accounts().unwrap()),
            sorted_by_id_and_label(vec![alice_signed_out.clone(), alias.clone(), delayed])
        );

        // 4. Removing `account.json` externally drops that account on next `accounts()`.
        fs::remove_file(empty_dir.join(ACCOUNT_RECORD_FILE)).unwrap();
        assert_eq!(
            sorted_by_id_and_label(home.accounts().unwrap()),
            sorted_by_id_and_label(vec![alice_signed_out, alias])
        );

        // Read-only `accounts()` left the pending cleanup journal untouched.
        assert!(pending_journal.exists());
    }

    #[cfg(unix)]
    #[test]
    fn accounts_cache_invalidates_on_mode_change_and_symlink_swap() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        let _guard = ACCOUNTS_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let alice = home.create_account("alice").unwrap();
        let record_path = home.account_dir("alice").join(ACCOUNT_RECORD_FILE);
        let tightened_mode = fs::symlink_metadata(&record_path).unwrap().mode();

        assert_eq!(home.accounts().unwrap(), vec![alice.clone()]);
        let scans_after_initial = home.accounts_disk_scans.load(Ordering::SeqCst);
        assert_eq!(scans_after_initial, 1);

        // Simulate a coarse-ctime filesystem where `chmod 0o644` lands inside
        // the same timestamp tick as the cached `0o600` entry: keep post-chmod
        // timestamps/inode in the cached entry so ONLY `mode` differs from disk.
        fs::set_permissions(&record_path, fs::Permissions::from_mode(0o644)).unwrap();
        let mut same_tick_fp =
            FsMetadataFingerprint::from_metadata(&fs::symlink_metadata(&record_path).unwrap());
        same_tick_fp.mode = tightened_mode;
        {
            let mut guard = home.accounts_cache.lock().unwrap();
            let prev = guard.as_ref().unwrap();
            *guard = Some(Arc::new(AccountsCacheEntry {
                epoch: prev.epoch,
                accounts_dir: prev.accounts_dir.clone(),
                record_files: vec![(record_path.clone(), Some(same_tick_fp))],
                accounts: prev.accounts.clone(),
            }));
        }

        assert_eq!(home.accounts().unwrap(), vec![alice.clone()]);
        let scans_after_chmod = home.accounts_disk_scans.load(Ordering::SeqCst);
        assert!(scans_after_chmod > scans_after_initial);
        assert_eq!(
            fs::symlink_metadata(&record_path).unwrap().mode() & 0o777,
            0o600
        );

        // Steady-state reads once tightened settle back into cache hits.
        assert_eq!(home.accounts().unwrap(), vec![alice.clone()]);
        let scans_steady = home.accounts_disk_scans.load(Ordering::SeqCst);
        assert_eq!(home.accounts().unwrap(), vec![alice]);
        assert_eq!(
            home.accounts_disk_scans.load(Ordering::SeqCst),
            scans_steady
        );

        // Swap `account.json` with a symlink to its moved original file and
        // seed the cache with the target file's `fs::metadata` fingerprint +
        // post-rename `accounts_dir` fingerprint. Following symlinks would
        // match `fs::metadata(&record_path)`; `symlink_metadata` must miss.
        let moved_path = dir.path().join("moved-account.json");
        fs::rename(&record_path, &moved_path).unwrap();
        symlink(&moved_path, &record_path).unwrap();
        let target_fp = FsMetadataFingerprint::from_metadata(&fs::metadata(&moved_path).unwrap());
        let current_accounts_dir_fp =
            FsMetadataFingerprint::from_metadata(&fs::metadata(home.accounts_dir()).unwrap());
        {
            let mut guard = home.accounts_cache.lock().unwrap();
            let prev = guard.as_ref().unwrap();
            *guard = Some(Arc::new(AccountsCacheEntry {
                epoch: prev.epoch,
                accounts_dir: Some(current_accounts_dir_fp),
                record_files: vec![(record_path, Some(target_fp))],
                accounts: prev.accounts.clone(),
            }));
        }

        assert!(home.accounts().unwrap().is_empty());
        assert!(home.accounts_disk_scans.load(Ordering::SeqCst) > scans_steady);
        assert!(home.accounts_strict().is_err());
    }
}

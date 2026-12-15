//! Account secret storage: the `AccountSecretStore` trait and its file- and
//! keychain-backed implementations.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::{AccountHomeError, AccountHomeResult};
use crate::home::{ACCOUNT_SECRET_FILE, AccountSummary, LOCAL_FILE_SECRET_BACKEND};
use crate::io::{read_secret_json, remove_file_then_scrub, write_secret_json};
#[cfg(target_os = "ios")]
use crate::keyring::build_legacy_ios_keyring_entry;
use crate::keyring::{
    build_keyring_entry, initialize_keyring_store, map_keyring_error, write_keyring_secret,
};

#[derive(Serialize, Deserialize)]
struct StoredAccountSecret {
    #[serde(default = "stored_secret_version")]
    version: u32,
    #[serde(default = "stored_secret_backend")]
    backend: String,
    secret_key_hex: StoredSecretKeyHex,
}

fn parse_raw_secret_hex(secret_hex: &str) -> AccountHomeResult<Zeroizing<[u8; 32]>> {
    let secret_hex = secret_hex.trim();
    if secret_hex.len() != 64 {
        return Err(AccountHomeError::InvalidSecretKey);
    }
    let mut raw = Zeroizing::new([0_u8; 32]);
    hex::decode_to_slice(secret_hex, &mut *raw).map_err(|_| AccountHomeError::InvalidSecretKey)?;
    Ok(raw)
}

/// Zeroizing wrapper for the `secret_key_hex` JSON string field.
///
/// The custom serde impls intentionally preserve the old on-disk wire format:
/// `"secret_key_hex"` remains a plain JSON string, while Rust-owned buffers
/// zeroize the decoded secret hex when dropped.
struct StoredSecretKeyHex(Zeroizing<String>);

impl StoredSecretKeyHex {
    fn new(secret_key_hex: String) -> Self {
        Self(Zeroizing::new(secret_key_hex))
    }

    fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Serialize for StoredSecretKeyHex {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for StoredSecretKeyHex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::new)
    }
}

pub trait AccountSecretStore: Send + Sync {
    fn has_secret_for_label(&self, label: &str) -> AccountHomeResult<bool>;
    /// Whether the store already holds a credential keyed by account id.
    /// Stores that key one credential per label never share entries across
    /// records, so the default reports `false`.
    fn has_secret_for_account_id(&self, _account_id_hex: &str) -> AccountHomeResult<bool> {
        Ok(false)
    }
    fn write_secret(
        &self,
        account: &AccountSummary,
        keys: &nostr::prelude::Keys,
    ) -> AccountHomeResult<()>;
    fn load_secret(&self, account: &AccountSummary) -> AccountHomeResult<nostr::prelude::Keys>;
    fn write_raw_secret(
        &self,
        account: &AccountSummary,
        secret: &[u8; 32],
    ) -> AccountHomeResult<()> {
        let secret_key = nostr::prelude::SecretKey::from_slice(secret)
            .map_err(|_| AccountHomeError::InvalidSecretKey)?;
        let keys = nostr::prelude::Keys::new(secret_key);
        self.write_secret(account, &keys)
    }
    fn load_raw_secret(&self, account: &AccountSummary) -> AccountHomeResult<Zeroizing<[u8; 32]>> {
        let keys = self.load_secret(account)?;
        let raw: [u8; 32] = keys
            .secret_key()
            .as_secret_bytes()
            .try_into()
            .map_err(|_| AccountHomeError::InvalidSecretKey)?;
        Ok(Zeroizing::new(raw))
    }
    fn remove_secret(&self, account: &AccountSummary) -> AccountHomeResult<()>;
}

#[derive(Clone, Debug)]
pub struct LocalFileSecretStore {
    root: PathBuf,
}

impl LocalFileSecretStore {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    fn secret_path(&self, label: &str) -> PathBuf {
        self.root
            .join("accounts")
            .join(label)
            .join(ACCOUNT_SECRET_FILE)
    }
}

impl AccountSecretStore for LocalFileSecretStore {
    fn has_secret_for_label(&self, label: &str) -> AccountHomeResult<bool> {
        Ok(self.secret_path(label).exists())
    }

    fn write_secret(
        &self,
        account: &AccountSummary,
        keys: &nostr::prelude::Keys,
    ) -> AccountHomeResult<()> {
        // Move the plaintext hex directly into a zeroizing field before JSON
        // serialization so no crate-owned String copy is dropped unwiped.
        write_secret_json(
            self.secret_path(&account.label),
            &StoredAccountSecret {
                version: stored_secret_version(),
                backend: stored_secret_backend(),
                secret_key_hex: StoredSecretKeyHex::new(keys.secret_key().to_secret_hex()),
            },
        )
    }

    fn load_secret(&self, account: &AccountSummary) -> AccountHomeResult<nostr::prelude::Keys> {
        let secret: StoredAccountSecret = read_secret_json(self.secret_path(&account.label))?;
        if secret.backend != LOCAL_FILE_SECRET_BACKEND {
            return Err(AccountHomeError::UnsupportedSecretBackend(
                secret.backend.clone(),
            ));
        }
        nostr::prelude::Keys::parse(secret.secret_key_hex.as_str())
            .map_err(|_| AccountHomeError::InvalidSecretKey)
    }

    fn write_raw_secret(
        &self,
        account: &AccountSummary,
        secret: &[u8; 32],
    ) -> AccountHomeResult<()> {
        write_secret_json(
            self.secret_path(&account.label),
            &StoredAccountSecret {
                version: stored_secret_version(),
                backend: stored_secret_backend(),
                secret_key_hex: StoredSecretKeyHex::new(hex::encode(secret)),
            },
        )
    }

    fn load_raw_secret(&self, account: &AccountSummary) -> AccountHomeResult<Zeroizing<[u8; 32]>> {
        let secret: StoredAccountSecret = read_secret_json(self.secret_path(&account.label))?;
        if secret.backend != LOCAL_FILE_SECRET_BACKEND {
            return Err(AccountHomeError::UnsupportedSecretBackend(
                secret.backend.clone(),
            ));
        }
        parse_raw_secret_hex(secret.secret_key_hex.as_str())
    }

    fn remove_secret(&self, account: &AccountSummary) -> AccountHomeResult<()> {
        scrub_and_remove_local_secret_file(&self.secret_path(&account.label))
    }
}

/// Best-effort overwrite of the local secret file's bytes as it is unlinked.
///
/// The plaintext signing key sits at rest in this file, so deleting it with a
/// bare `fs::remove_file` would leave the key hex recoverable in freed disk
/// blocks. We unlink it, then overwrite the removed inode with zeros and
/// `fsync` through a handle opened before the unlink, so a concurrent reader
/// never parses a zeroed file that is still linked (see
/// [`remove_file_then_scrub`]). A missing file is treated as already-removed
/// (`NotFound -> Ok`) to preserve idempotent removal semantics.
///
/// The scrub is best-effort: on some filesystems (copy-on-write, log-structured,
/// SSD wear-leveling) an in-place overwrite does not necessarily reach the
/// original physical blocks. This narrows the residue window for the dev-only
/// local-file backend without claiming a guaranteed secure erase.
pub(crate) fn scrub_and_remove_local_secret_file(path: &Path) -> AccountHomeResult<()> {
    Ok(remove_file_then_scrub(path)?)
}

#[derive(Clone, Debug)]
pub struct KeychainSecretStore {
    service_name: String,
}

impl KeychainSecretStore {
    pub fn new(service_name: impl Into<String>) -> AccountHomeResult<Self> {
        let service_name = service_name.into().trim().to_owned();
        if service_name.is_empty() {
            return Err(AccountHomeError::EmptySecretStoreService);
        }
        initialize_keyring_store()?;
        Ok(Self { service_name })
    }

    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    fn entry_for_account(&self, account_id_hex: &str) -> AccountHomeResult<keyring_core::Entry> {
        build_keyring_entry(&self.service_name, account_id_hex)
    }

    #[cfg(target_os = "ios")]
    fn legacy_entry_for_account(
        &self,
        account_id_hex: &str,
    ) -> AccountHomeResult<keyring_core::Entry> {
        build_legacy_ios_keyring_entry(&self.service_name, account_id_hex)
    }

    fn remove_entry(entry: keyring_core::Entry) -> AccountHomeResult<()> {
        match entry.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(err) => Err(map_keyring_error(err)),
        }
    }

    #[cfg(target_os = "ios")]
    fn remove_legacy_ios_secret(&self, account_id_hex: &str) -> AccountHomeResult<()> {
        Self::remove_entry(self.legacy_entry_for_account(account_id_hex)?)
    }

    #[cfg(target_os = "ios")]
    fn cleanup_legacy_ios_secret(&self, account_id_hex: &str) {
        let _ = self.remove_legacy_ios_secret(account_id_hex);
    }

    #[cfg(not(target_os = "ios"))]
    fn cleanup_legacy_ios_secret(&self, _account_id_hex: &str) {}

    #[cfg(target_os = "ios")]
    fn migrate_legacy_ios_secret(
        &self,
        account: &AccountSummary,
    ) -> AccountHomeResult<nostr::prelude::Keys> {
        let legacy_secret = match self
            .legacy_entry_for_account(&account.account_id_hex)?
            .get_password()
        {
            Ok(secret) => Zeroizing::new(secret),
            Err(keyring_core::Error::NoEntry) => {
                return Err(AccountHomeError::SecretNotFound(
                    account.account_id_hex.clone(),
                ));
            }
            Err(err) => return Err(map_keyring_error(err)),
        };
        let keys = nostr::prelude::Keys::parse(legacy_secret.as_str())
            .map_err(|_| AccountHomeError::InvalidSecretKey)?;

        write_keyring_secret(
            &self.service_name,
            &account.account_id_hex,
            legacy_secret.as_str(),
        )?;
        let replacement = self
            .entry_for_account(&account.account_id_hex)?
            .get_password()
            .map(Zeroizing::new)
            .map_err(map_keyring_error)?;
        if replacement.as_str() != legacy_secret.as_str() {
            return Err(AccountHomeError::SecretStore(
                "iOS background keychain migration verification failed".into(),
            ));
        }
        self.cleanup_legacy_ios_secret(&account.account_id_hex);
        Ok(keys)
    }
}

impl AccountSecretStore for KeychainSecretStore {
    fn has_secret_for_label(&self, _label: &str) -> AccountHomeResult<bool> {
        Ok(false)
    }

    fn has_secret_for_account_id(&self, account_id_hex: &str) -> AccountHomeResult<bool> {
        match self.entry_for_account(account_id_hex)?.get_password() {
            Ok(secret_key) => {
                let _secret_key = Zeroizing::new(secret_key);
                Ok(true)
            }
            #[cfg(target_os = "ios")]
            Err(keyring_core::Error::NoEntry) => {
                match self
                    .legacy_entry_for_account(account_id_hex)?
                    .get_password()
                {
                    Ok(secret_key) => {
                        let _secret_key = Zeroizing::new(secret_key);
                        Ok(true)
                    }
                    Err(keyring_core::Error::NoEntry) => Ok(false),
                    Err(err) => Err(map_keyring_error(err)),
                }
            }
            #[cfg(not(target_os = "ios"))]
            Err(keyring_core::Error::NoEntry) => Ok(false),
            Err(err) => Err(map_keyring_error(err)),
        }
    }

    fn write_secret(
        &self,
        account: &AccountSummary,
        keys: &nostr::prelude::Keys,
    ) -> AccountHomeResult<()> {
        let secret_key_hex = Zeroizing::new(keys.secret_key().to_secret_hex());
        write_keyring_secret(
            &self.service_name,
            &account.account_id_hex,
            secret_key_hex.as_str(),
        )?;
        self.cleanup_legacy_ios_secret(&account.account_id_hex);
        Ok(())
    }

    fn load_secret(&self, account: &AccountSummary) -> AccountHomeResult<nostr::prelude::Keys> {
        match self
            .entry_for_account(&account.account_id_hex)?
            .get_password()
        {
            Ok(secret_key) => {
                let secret_key = Zeroizing::new(secret_key);
                let keys = nostr::prelude::Keys::parse(secret_key.as_str())
                    .map_err(|_| AccountHomeError::InvalidSecretKey)?;
                self.cleanup_legacy_ios_secret(&account.account_id_hex);
                Ok(keys)
            }
            #[cfg(target_os = "ios")]
            Err(keyring_core::Error::NoEntry) => self.migrate_legacy_ios_secret(account),
            #[cfg(not(target_os = "ios"))]
            Err(keyring_core::Error::NoEntry) => Err(AccountHomeError::SecretNotFound(
                account.account_id_hex.clone(),
            )),
            Err(err) => Err(map_keyring_error(err)),
        }
    }

    fn write_raw_secret(
        &self,
        account: &AccountSummary,
        secret: &[u8; 32],
    ) -> AccountHomeResult<()> {
        let secret_hex = Zeroizing::new(hex::encode(secret));
        write_keyring_secret(
            &self.service_name,
            &account.account_id_hex,
            secret_hex.as_str(),
        )?;
        Ok(())
    }

    fn load_raw_secret(&self, account: &AccountSummary) -> AccountHomeResult<Zeroizing<[u8; 32]>> {
        match self
            .entry_for_account(&account.account_id_hex)?
            .get_password()
        {
            Ok(secret_hex) => {
                let secret_hex = Zeroizing::new(secret_hex);
                parse_raw_secret_hex(secret_hex.as_str())
            }
            Err(keyring_core::Error::NoEntry) => Err(AccountHomeError::SecretNotFound(
                account.account_id_hex.clone(),
            )),
            Err(err) => Err(map_keyring_error(err)),
        }
    }

    fn remove_secret(&self, account: &AccountSummary) -> AccountHomeResult<()> {
        #[cfg(target_os = "ios")]
        {
            let current_result = self
                .entry_for_account(&account.account_id_hex)
                .and_then(Self::remove_entry);
            let legacy_result = self.remove_legacy_ios_secret(&account.account_id_hex);
            match (current_result, legacy_result) {
                (Ok(()), Ok(())) => Ok(()),
                (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
                (Err(current), Err(legacy)) => Err(AccountHomeError::SecretStore(format!(
                    "failed to remove current and legacy iOS keychain entries: current: {current}; legacy: {legacy}"
                ))),
            }
        }

        #[cfg(not(target_os = "ios"))]
        {
            Self::remove_entry(self.entry_for_account(&account.account_id_hex)?)
        }
    }
}

/// The platform-keyring entry holding one root's network policy key. Proxy
/// credentials are sealed under this key and stored in the root's own
/// database, so the keyring holds a single long-lived secret per root rather
/// than one entry per save.
///
/// Every write and delete returns the backend's error. A read back after
/// either checks only what this process sees. The pinned Android backend
/// updates its in-memory `SharedPreferences` before writing them to disk and
/// discards the disk write's result, so on Android a successful write or
/// delete is not known to have reached storage, and nothing here can detect
/// that it did not; see [`Self::confirms_persistence`].
///
/// On Android each key lives in its own named keyring store, so in its own
/// `SharedPreferences` file. The backend writes a process's whole cached copy
/// of a file back on every commit; one file per key keeps a stale copy from
/// overwriting any other root's key.
#[derive(Clone, Debug)]
pub struct NetworkPolicyKeyStore {
    service_name: String,
    #[cfg(test)]
    process: Option<std::sync::Arc<crate::android_keyring_model::AndroidKeyringProcess>>,
}

/// The 32-byte key, zeroed on drop.
pub type NetworkPolicyKey = Zeroizing<[u8; 32]>;

const NETWORK_POLICY_KEY_PREFIX: &str = "network-policy-key-v1:";

/// What [`NetworkPolicyKeyStore::delete`] writes over a key before deleting
/// it. Reads treat it as no key.
const NETWORK_POLICY_KEY_TOMBSTONE: &str = "network-policy-key-deleted-v1";

/// The vendor prefix of `android-native-keyring-store`, whose writes and
/// deletes report success whether or not they reached disk.
const UNCONFIRMED_PERSISTENCE_VENDOR: &str = "Android SharedPreferences/KeyStore";

impl NetworkPolicyKeyStore {
    pub fn new(service_name: impl Into<String>) -> AccountHomeResult<Self> {
        let service_name = service_name.into().trim().to_owned();
        if service_name.is_empty() {
            return Err(AccountHomeError::EmptySecretStoreService);
        }
        initialize_keyring_store()?;
        Ok(Self {
            service_name,
            #[cfg(test)]
            process: None,
        })
    }

    #[cfg(test)]
    fn with_process(
        service_name: &str,
        process: std::sync::Arc<crate::android_keyring_model::AndroidKeyringProcess>,
    ) -> Self {
        Self {
            service_name: service_name.to_owned(),
            process: Some(process),
        }
    }

    /// Whether this keyring's backend reports a write or delete that did not
    /// reach storage. False for the Android backend, which reports success
    /// regardless; then only a later process loading the key confirms a write.
    #[must_use]
    pub fn confirms_persistence(&self) -> bool {
        #[cfg(test)]
        if let Some(process) = &self.process {
            return process.confirms_persistence();
        }
        keyring_core::get_default_store()
            .is_some_and(|store| !store.vendor().starts_with(UNCONFIRMED_PERSISTENCE_VENDOR))
    }

    /// Write `key` under `key_id`, then read it back. A backend error fails
    /// the write even when this process already reads the new value. The
    /// read back is not proof of persistence; see the type's docs.
    pub fn write(&self, key_id: &str, key: &NetworkPolicyKey) -> AccountHomeResult<()> {
        Self::validate_key_id(key_id)?;
        let encoded = Zeroizing::new(format!(
            "{NETWORK_POLICY_KEY_PREFIX}{}",
            hex::encode(key.as_slice())
        ));
        self.set(key_id, encoded.as_str())?;
        match self.read(key_id)? {
            Some(read) if read.as_slice() == key.as_slice() => Ok(()),
            _ => Err(AccountHomeError::SecretStore(
                "network policy key did not read back after writing".into(),
            )),
        }
    }

    /// `None` when the keyring has no entry for `key_id`.
    pub fn read(&self, key_id: &str) -> AccountHomeResult<Option<NetworkPolicyKey>> {
        Self::validate_key_id(key_id)?;
        let encoded = Zeroizing::new(match self.entry(key_id)?.get_password() {
            Ok(encoded) => encoded,
            Err(keyring_core::Error::NoEntry) => return Ok(None),
            Err(error) => return Err(map_keyring_error(error)),
        });
        if encoded.as_str() == NETWORK_POLICY_KEY_TOMBSTONE {
            return Ok(None);
        }
        let hex = encoded
            .strip_prefix(NETWORK_POLICY_KEY_PREFIX)
            .ok_or_else(Self::invalid_encoding)?;
        let mut key = Zeroizing::new([0_u8; 32]);
        hex::decode_to_slice(hex, key.as_mut_slice()).map_err(|_| Self::invalid_encoding())?;
        Ok(Some(key))
    }

    /// Overwrite the entry with a tombstone, delete it, then confirm this
    /// process no longer reads a key. The overwrite always reaches the
    /// backend: a retry after a failed delete would otherwise find the entry
    /// already gone from a cache that never reached disk, and report success
    /// without writing anything. Any backend error fails the delete.
    pub fn delete(&self, key_id: &str) -> AccountHomeResult<()> {
        Self::validate_key_id(key_id)?;
        self.set(key_id, NETWORK_POLICY_KEY_TOMBSTONE)?;
        KeychainSecretStore::remove_entry(self.entry(key_id)?)?;
        match self.read(key_id)? {
            None => Ok(()),
            Some(_) => Err(AccountHomeError::SecretStore(
                "network policy key is still present after deleting it".into(),
            )),
        }
    }

    fn entry(&self, key_id: &str) -> AccountHomeResult<keyring_core::Entry> {
        match self.key_store(key_id)? {
            Some(store) => store
                .build(&self.service_name, key_id, None)
                .map_err(map_keyring_error),
            None => build_keyring_entry(&self.service_name, key_id),
        }
    }

    fn set(&self, key_id: &str, value: &str) -> AccountHomeResult<()> {
        if self.key_store(key_id)?.is_some() {
            return self
                .entry(key_id)?
                .set_password(value)
                .map_err(map_keyring_error);
        }
        write_keyring_secret(&self.service_name, key_id, value)
    }

    /// The named store holding `key_id` on Android, or `None` where keys
    /// share the platform's default store.
    fn key_store(
        &self,
        key_id: &str,
    ) -> AccountHomeResult<Option<std::sync::Arc<keyring_core::CredentialStore>>> {
        #[cfg(test)]
        if let Some(process) = &self.process {
            return Ok(Some(process.vault(key_id)));
        }
        #[cfg(feature = "test-support")]
        if let Some(process) = crate::android_keyring_model::current() {
            return Ok(Some(process.vault(key_id)));
        }
        #[cfg(target_os = "android")]
        {
            let config = std::collections::HashMap::from([("name", key_id)]);
            android_native_keyring_store::Store::new_with_configuration(&config)
                .map(|store| Some(store as std::sync::Arc<keyring_core::CredentialStore>))
                .map_err(map_keyring_error)
        }
        #[cfg(not(target_os = "android"))]
        Ok(None)
    }

    fn validate_key_id(key_id: &str) -> AccountHomeResult<()> {
        if key_id.is_empty()
            || key_id.len() > 128
            || !key_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(AccountHomeError::SecretStore(
                "invalid network policy key id".into(),
            ));
        }
        Ok(())
    }

    fn invalid_encoding() -> AccountHomeError {
        AccountHomeError::SecretStore("invalid network policy key encoding".into())
    }
}

pub(crate) fn stored_secret_version() -> u32 {
    1
}

pub(crate) fn stored_secret_backend() -> String {
    LOCAL_FILE_SECRET_BACKEND.to_owned()
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
mod tests {
    use super::*;
    use crate::io::overwrite_file_with_zeros;
    use std::fs;

    fn network_policy_key_store() -> NetworkPolicyKeyStore {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        NetworkPolicyKeyStore::new(format!(
            "mdk-test-network-policy-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ))
        .unwrap()
    }

    #[test]
    fn network_policy_keys_round_trip_and_delete_with_confirmation() {
        let store = network_policy_key_store();
        assert!(store.read("key-1").unwrap().is_none());
        let key = Zeroizing::new([7_u8; 32]);
        store.write("key-1", &key).unwrap();
        assert_eq!(
            store.read("key-1").unwrap().unwrap().as_slice(),
            key.as_slice()
        );
        store.delete("key-1").unwrap();
        store.delete("key-1").unwrap();
        assert!(store.read("key-1").unwrap().is_none());
    }

    fn on(
        disk: &std::sync::Arc<crate::android_keyring_model::AndroidKeyringDisk>,
        on_failure: crate::android_keyring_model::CommitFailure,
    ) -> NetworkPolicyKeyStore {
        NetworkPolicyKeyStore::with_process(
            "service",
            crate::android_keyring_model::AndroidKeyringProcess::start(disk, on_failure),
        )
    }

    /// The pinned Android backend reports a write whose disk commit failed as
    /// a success, and this process then reads the key back from memory.
    /// Nothing here can see the failure, so the store must not claim the
    /// write persisted; the next process does not load it.
    #[test]
    fn the_pinned_android_backend_never_confirms_persistence() {
        use crate::android_keyring_model::{AndroidKeyringDisk, CommitFailure};
        let disk = AndroidKeyringDisk::new();
        let keys = on(&disk, CommitFailure::Ignored);
        let key = Zeroizing::new([3_u8; 32]);

        disk.fail_commits_after(0);
        keys.write("key-1", &key).unwrap();
        assert_eq!(
            keys.read("key-1").unwrap().unwrap().as_slice(),
            key.as_slice(),
            "the in-memory copy took the write"
        );
        assert!(!keys.confirms_persistence());
        assert!(
            on(&disk, CommitFailure::Ignored)
                .read("key-1")
                .unwrap()
                .is_none(),
            "a later process does not load it"
        );
        assert!(network_policy_key_store().confirms_persistence());
    }

    /// A backend that reports a failed disk commit fails the write, even
    /// though this process already reads the new key from memory.
    #[test]
    fn a_reported_commit_failure_fails_the_write_despite_an_in_memory_readback() {
        use crate::android_keyring_model::{AndroidKeyringDisk, CommitFailure};
        let disk = AndroidKeyringDisk::new();
        let keys = on(&disk, CommitFailure::Reported);
        let key = Zeroizing::new([3_u8; 32]);

        disk.fail_commits_after(0);
        assert!(keys.write("key-1", &key).is_err());
        assert_eq!(
            keys.read("key-1").unwrap().unwrap().as_slice(),
            key.as_slice(),
            "the in-memory copy took the write"
        );
        assert!(
            on(&disk, CommitFailure::Reported)
                .read("key-1")
                .unwrap()
                .is_none()
        );
    }

    /// With a backend that reports failed commits, a delete whose removal
    /// commit failed leaves this process seeing no key while the disk keeps
    /// it. A retry must still reach the disk instead of accepting the cached
    /// absence, which the tombstone write ensures.
    #[test]
    fn a_delete_retry_after_a_failed_commit_still_reaches_the_disk() {
        use crate::android_keyring_model::{AndroidKeyringDisk, CommitFailure};
        let disk = AndroidKeyringDisk::new();
        let keys = on(&disk, CommitFailure::Reported);
        let key = Zeroizing::new([4_u8; 32]);
        keys.write("key-1", &key).unwrap();

        // The tombstone commits; the removal after it fails.
        disk.fail_commits_after(1);
        assert!(keys.delete("key-1").is_err());
        assert!(keys.read("key-1").unwrap().is_none());
        disk.fail_commits_after(0);
        assert!(
            keys.delete("key-1").is_err(),
            "a cached absence is not a delete"
        );

        disk.heal();
        keys.delete("key-1").unwrap();
        assert!(
            on(&disk, CommitFailure::Reported)
                .read("key-1")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn network_policy_keys_reject_a_malformed_entry() {
        let store = network_policy_key_store();
        let entry = build_keyring_entry(&store.service_name, "key").unwrap();
        for encoded in [
            "not-a-key",
            "network-policy-key-v1:zz",
            "network-policy-key-v1:00",
        ] {
            entry.set_password(encoded).unwrap();
            assert!(store.read("key").is_err(), "{encoded}");
        }
    }

    #[test]
    fn network_policy_keys_validate_service_and_ids() {
        assert!(NetworkPolicyKeyStore::new("  ").is_err());
        let store = network_policy_key_store();
        let key = Zeroizing::new([1_u8; 32]);
        for id in ["", "has space", "slash/id", "unicodé", &"a".repeat(129)] {
            assert!(store.write(id, &key).is_err());
            assert!(store.read(id).is_err());
            assert!(store.delete(id).is_err());
        }
        let debug = format!("{store:?}");
        assert!(!debug.contains("0101"));
    }

    #[test]
    fn overwrite_file_with_zeros_replaces_all_bytes_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.json");
        let secret = "deadbeef".repeat(8);
        fs::write(&path, secret.as_bytes()).unwrap();
        let original_len = fs::metadata(&path).unwrap().len();
        assert!(original_len > 0);

        overwrite_file_with_zeros(&path).unwrap();

        // The file still exists with the same length, but every byte that held
        // the plaintext key has been overwritten with zero before any unlink.
        let scrubbed = fs::read(&path).unwrap();
        assert_eq!(scrubbed.len() as u64, original_len);
        assert!(scrubbed.iter().all(|byte| *byte == 0));
        assert!(!scrubbed.windows(4).any(|w| w == b"dead"));
    }

    #[test]
    fn scrub_and_remove_local_secret_file_removes_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.json");
        fs::write(&path, b"00112233445566778899aabbccddeeff").unwrap();
        assert!(path.exists());

        scrub_and_remove_local_secret_file(&path).unwrap();

        assert!(!path.exists());
    }

    #[test]
    fn scrub_and_remove_local_secret_file_is_ok_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("does-not-exist.json");
        assert!(!path.exists());

        scrub_and_remove_local_secret_file(&path).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn scrub_and_remove_does_not_follow_a_secret_symlink() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        let secret_path = dir.path().join("secret.json");
        fs::write(&target, b"must remain intact").unwrap();
        symlink(&target, &secret_path).unwrap();

        scrub_and_remove_local_secret_file(&secret_path).unwrap();

        assert_eq!(fs::read(&target).unwrap(), b"must remain intact");
        assert!(!secret_path.exists());
    }

    #[test]
    fn local_file_remove_secret_scrubs_and_unlinks_the_secret_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFileSecretStore::new(dir.path());
        let keys = nostr::prelude::Keys::generate();
        let secret_hex = keys.secret_key().to_secret_hex();
        let account = AccountSummary {
            label: "scrub-me".to_owned(),
            account_id_hex: keys.public_key().to_hex(),
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };

        store.write_secret(&account, &keys).unwrap();
        let secret_path = store.secret_path(&account.label);
        let on_disk = fs::read_to_string(&secret_path).unwrap();
        assert!(on_disk.contains(&secret_hex));

        store.remove_secret(&account).unwrap();
        assert!(!secret_path.exists());

        // Removing an already-removed secret stays idempotent.
        store.remove_secret(&account).unwrap();
    }
}

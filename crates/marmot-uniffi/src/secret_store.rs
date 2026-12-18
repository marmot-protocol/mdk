//! Host-supplied account-secret storage.
//!
//! By default account signing keys live in the platform keychain
//! ([`crate::Marmot::new`]). A host that already owns an encrypted store —
//! a desktop client with a password-sealed vault, an iOS host that wants
//! its own Keychain access-control flags, an Android host layering its own
//! Keystore policy — implements [`SecretStore`] and constructs through
//! [`crate::Marmot::new_with_secret_store`] instead.
//!
//! The boundary is strings only: the signing key crosses as secret-key hex
//! and an account is identified by its `label` plus `account_id_hex`, which
//! is everything a store needs from `AccountSummary`.

use std::sync::Arc;

use marmot_account::{AccountSecretStore, AccountSummary};
use zeroize::Zeroizing;

use crate::MarmotKitError;

/// Foreign-implemented storage for account signing keys.
///
/// Implementations must be thread-safe: the runtime calls these methods
/// from worker threads and may call them concurrently.
///
/// This is a storage boundary, not a security boundary. The plaintext
/// secret-key hex crosses it in both directions; whatever protection the
/// key gets (encryption, an OS keystore, a password-derived seal) is the
/// implementation's responsibility.
#[uniffi::export(with_foreign)]
pub trait SecretStore: Send + Sync {
    /// Whether a credential is stored under `label`.
    fn has_secret_for_label(&self, label: String) -> Result<bool, MarmotKitError>;

    /// Whether a credential is stored under `account_id_hex`. Stores that
    /// key one credential per label report `false`.
    fn has_secret_for_account_id(&self, account_id_hex: String) -> Result<bool, MarmotKitError>;

    /// Persist `secret_key_hex` for this account, replacing any existing
    /// credential.
    fn write_secret(
        &self,
        label: String,
        account_id_hex: String,
        secret_key_hex: String,
    ) -> Result<(), MarmotKitError>;

    /// Return the stored secret-key hex, or [`MarmotKitError::SecretNotFound`]
    /// when this account has no credential.
    fn load_secret(&self, label: String, account_id_hex: String) -> Result<String, MarmotKitError>;

    /// Remove this account's credential. Removing a missing credential
    /// succeeds.
    fn remove_secret(&self, label: String, account_id_hex: String) -> Result<(), MarmotKitError>;
}

/// Adapts a foreign [`SecretStore`] to the engine's [`AccountSecretStore`].
pub(crate) struct ForeignSecretStore {
    store: Arc<dyn SecretStore>,
}

impl ForeignSecretStore {
    pub(crate) fn new(store: Arc<dyn SecretStore>) -> Self {
        Self { store }
    }
}

impl AccountSecretStore for ForeignSecretStore {
    fn has_secret_for_label(&self, label: &str) -> marmot_account::AccountHomeResult<bool> {
        self.store
            .has_secret_for_label(label.to_owned())
            .map_err(account_home_error)
    }

    fn has_secret_for_account_id(
        &self,
        account_id_hex: &str,
    ) -> marmot_account::AccountHomeResult<bool> {
        self.store
            .has_secret_for_account_id(account_id_hex.to_owned())
            .map_err(account_home_error)
    }

    fn write_secret(
        &self,
        account: &AccountSummary,
        keys: &nostr::prelude::Keys,
    ) -> marmot_account::AccountHomeResult<()> {
        let secret_key_hex = Zeroizing::new(keys.secret_key().to_secret_hex());
        self.store
            .write_secret(
                account.label.clone(),
                account.account_id_hex.clone(),
                secret_key_hex.to_string(),
            )
            .map_err(account_home_error)
    }

    fn load_secret(
        &self,
        account: &AccountSummary,
    ) -> marmot_account::AccountHomeResult<nostr::prelude::Keys> {
        let secret_key_hex = Zeroizing::new(
            self.store
                .load_secret(account.label.clone(), account.account_id_hex.clone())
                .map_err(account_home_error)?,
        );
        nostr::prelude::Keys::parse(secret_key_hex.as_str())
            .map_err(|_| marmot_account::AccountHomeError::InvalidSecretKey)
    }

    fn write_raw_secret(
        &self,
        account: &AccountSummary,
        secret: &[u8; 32],
    ) -> marmot_account::AccountHomeResult<()> {
        let secret_hex = Zeroizing::new(hex::encode(secret));
        self.store
            .write_secret(
                account.label.clone(),
                account.account_id_hex.clone(),
                secret_hex.to_string(),
            )
            .map_err(account_home_error)
    }

    fn load_raw_secret(
        &self,
        account: &AccountSummary,
    ) -> marmot_account::AccountHomeResult<Zeroizing<[u8; 32]>> {
        let secret_hex = Zeroizing::new(
            self.store
                .load_secret(account.label.clone(), account.account_id_hex.clone())
                .map_err(account_home_error)?,
        );
        let trimmed = secret_hex.trim();
        if trimmed.len() != 64 {
            return Err(marmot_account::AccountHomeError::InvalidSecretKey);
        }
        let mut raw = Zeroizing::new([0_u8; 32]);
        hex::decode_to_slice(trimmed, &mut *raw)
            .map_err(|_| marmot_account::AccountHomeError::InvalidSecretKey)?;
        Ok(raw)
    }

    fn remove_secret(&self, account: &AccountSummary) -> marmot_account::AccountHomeResult<()> {
        self.store
            .remove_secret(account.label.clone(), account.account_id_hex.clone())
            .map_err(account_home_error)
    }
}

/// Map a host-reported failure onto the account layer's existing secret-store
/// error variants. `SecretNotFound` and an unavailable store are the two the
/// engine reacts to differently; everything else is opaque store failure.
fn account_home_error(error: MarmotKitError) -> marmot_account::AccountHomeError {
    use marmot_account::AccountHomeError;

    match error {
        MarmotKitError::SecretNotFound { details } => AccountHomeError::SecretNotFound(details),
        MarmotKitError::KeystoreUnavailable { details } => {
            AccountHomeError::SecretStoreUnavailable(details)
        }
        other => AccountHomeError::SecretStore(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    struct MapStore {
        entries: Mutex<BTreeMap<(String, String), String>>,
    }

    impl SecretStore for MapStore {
        fn has_secret_for_label(&self, label: String) -> Result<bool, MarmotKitError> {
            Ok(self
                .entries
                .lock()
                .unwrap()
                .keys()
                .any(|(key, _)| *key == label))
        }

        fn has_secret_for_account_id(
            &self,
            account_id_hex: String,
        ) -> Result<bool, MarmotKitError> {
            Ok(self
                .entries
                .lock()
                .unwrap()
                .keys()
                .any(|(_, id)| *id == account_id_hex))
        }

        fn write_secret(
            &self,
            label: String,
            account_id_hex: String,
            secret_key_hex: String,
        ) -> Result<(), MarmotKitError> {
            self.entries
                .lock()
                .unwrap()
                .insert((label, account_id_hex), secret_key_hex);
            Ok(())
        }

        fn load_secret(
            &self,
            label: String,
            account_id_hex: String,
        ) -> Result<String, MarmotKitError> {
            self.entries
                .lock()
                .unwrap()
                .get(&(label, account_id_hex.clone()))
                .cloned()
                .ok_or(MarmotKitError::SecretNotFound {
                    details: account_id_hex,
                })
        }

        fn remove_secret(
            &self,
            label: String,
            account_id_hex: String,
        ) -> Result<(), MarmotKitError> {
            self.entries
                .lock()
                .unwrap()
                .remove(&(label, account_id_hex));
            Ok(())
        }
    }

    fn summary(keys: &nostr::prelude::Keys) -> AccountSummary {
        AccountSummary {
            label: "vault-account".to_owned(),
            account_id_hex: keys.public_key().to_hex(),
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        }
    }

    #[test]
    fn foreign_store_roundtrips_the_signing_key() {
        let host = Arc::new(MapStore {
            entries: Mutex::new(BTreeMap::new()),
        });
        let store = ForeignSecretStore::new(host.clone());
        let keys = nostr::prelude::Keys::generate();
        let account = summary(&keys);

        assert!(!store.has_secret_for_label(&account.label).unwrap());
        store.write_secret(&account, &keys).unwrap();
        assert!(store.has_secret_for_label(&account.label).unwrap());
        assert!(
            store
                .has_secret_for_account_id(&account.account_id_hex)
                .unwrap()
        );
        let other_keys = nostr::prelude::Keys::generate();
        let other_account = summary(&other_keys);
        assert_eq!(
            other_account.label, account.label,
            "different roots may reuse a host label"
        );
        assert!(
            !store
                .has_secret_for_account_id(&other_account.account_id_hex)
                .unwrap()
        );
        store.write_secret(&other_account, &other_keys).unwrap();
        assert!(
            host.entries
                .lock()
                .unwrap()
                .get(&(account.label.clone(), account.account_id_hex.clone()))
                .is_some_and(|secret| secret == &keys.secret_key().to_secret_hex()),
            "host received the wrong first identity slot"
        );
        assert!(
            host.entries
                .lock()
                .unwrap()
                .get(&(
                    other_account.label.clone(),
                    other_account.account_id_hex.clone()
                ))
                .is_some_and(|secret| secret == &other_keys.secret_key().to_secret_hex()),
            "host received the wrong second identity slot"
        );
        assert_eq!(
            store.load_secret(&other_account).unwrap().secret_key(),
            other_keys.secret_key()
        );
        assert_eq!(
            store.load_secret(&account).unwrap().secret_key(),
            keys.secret_key()
        );

        store.remove_secret(&account).unwrap();
        assert!(
            !store
                .has_secret_for_account_id(&account.account_id_hex)
                .unwrap()
        );
        assert!(
            store
                .has_secret_for_account_id(&other_account.account_id_hex)
                .unwrap()
        );
        assert!(store.has_secret_for_label(&account.label).unwrap());
        assert_eq!(
            store.load_secret(&other_account).unwrap().secret_key(),
            other_keys.secret_key()
        );
        store.remove_secret(&other_account).unwrap();
        assert!(!store.has_secret_for_label(&account.label).unwrap());
        assert!(matches!(
            store.load_secret(&account),
            Err(marmot_account::AccountHomeError::SecretNotFound(_))
        ));
        host.entries.lock().unwrap().insert(
            (account.label.clone(), account.account_id_hex.clone()),
            "not-a-secret-key".into(),
        );
        assert!(matches!(
            store.load_secret(&account),
            Err(marmot_account::AccountHomeError::InvalidSecretKey)
        ));
    }

    #[test]
    fn host_errors_map_onto_existing_secret_store_variants() {
        assert!(matches!(
            account_home_error(MarmotKitError::SecretNotFound {
                details: "gone".into()
            }),
            marmot_account::AccountHomeError::SecretNotFound(_)
        ));
        assert!(matches!(
            account_home_error(MarmotKitError::KeystoreUnavailable {
                details: "locked".into()
            }),
            marmot_account::AccountHomeError::SecretStoreUnavailable(_)
        ));
        assert!(matches!(
            account_home_error(MarmotKitError::Runtime {
                details: "boom".into()
            }),
            marmot_account::AccountHomeError::SecretStore(_)
        ));
    }
}

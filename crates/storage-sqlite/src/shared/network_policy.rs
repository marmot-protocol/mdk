use super::SqliteSharedStorage;
use super::error::SharedSqliteResultExt;
use crate::base::connection::{CachedSql, retry_on_busy};
use crate::bool_i64;
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

/// Installation-wide network policy override. Credentials are sealed, never
/// stored in plaintext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredNetworkPolicy {
    /// A validated, credential-free proxy endpoint. `None` means explicit Off.
    pub proxy_endpoint: Option<String>,
    /// Whether the required proxy provides Tor egress. Must be false for Off.
    pub tor_egress: bool,
    /// Proxy credentials sealed under this root's network policy key. Must be
    /// `None` for Off.
    pub sealed_credential: Option<SealedNetworkPolicyCredential>,
}

/// AEAD output: a 12-byte nonce and the ciphertext with its 16-byte tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedNetworkPolicyCredential {
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

/// The keyring entry holding this root's network policy key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkPolicyKeyRef {
    pub key_id: String,
    pub service: String,
}

/// What [`SqliteSharedStorage::network_policy_snapshot`] read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkPolicySnapshot {
    /// The saved policy and its save token; `None` means no override.
    pub saved: Option<(StoredNetworkPolicy, String)>,
    /// The root's network policy key reference, if one was created.
    pub key: Option<NetworkPolicyKeyRef>,
}

const POLICY_SQL: &str =
    "SELECT proxy_endpoint, tor_egress, credential_nonce, credential_ciphertext,
        save_token
 FROM network_policy_settings WHERE id = 1";

const KEY_SQL: &str = "SELECT key_id, service FROM network_policy_key WHERE id = 1";

fn policy_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(StoredNetworkPolicy, String)> {
    let nonce: Option<Vec<u8>> = row.get(2)?;
    let ciphertext: Option<Vec<u8>> = row.get(3)?;
    let sealed_credential = match (nonce, ciphertext) {
        (Some(nonce), Some(ciphertext)) => Some(SealedNetworkPolicyCredential {
            // The schema pins the nonce to 12 bytes.
            nonce: nonce.try_into().unwrap_or([0; 12]),
            ciphertext,
        }),
        _ => None,
    };
    let policy = StoredNetworkPolicy {
        proxy_endpoint: row.get(0)?,
        tor_egress: row.get(1)?,
        sealed_credential,
    };
    Ok((policy, row.get(4)?))
}

fn key_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NetworkPolicyKeyRef> {
    Ok(NetworkPolicyKeyRef {
        key_id: row.get(0)?,
        service: row.get(1)?,
    })
}

impl SqliteSharedStorage {
    /// Reads the installation override. `None` means no override has been stored.
    pub fn network_policy(&self) -> StorageResult<Option<StoredNetworkPolicy>> {
        Ok(self.network_policy_save()?.map(|(policy, _)| policy))
    }

    /// Reads the installation override with the token unique to the save that
    /// wrote it.
    pub fn network_policy_save(&self) -> StorageResult<Option<(StoredNetworkPolicy, String)>> {
        self.lock()?
            .query_row_cached(POLICY_SQL, [], policy_row)
            .optional()
            .storage()
    }

    /// The root's network policy key reference, if one was created.
    pub fn network_policy_key(&self) -> StorageResult<Option<NetworkPolicyKeyRef>> {
        self.lock()?
            .query_row_cached(KEY_SQL, [], key_row)
            .optional()
            .storage()
    }

    /// The saved policy with its save token, and the key reference, read in
    /// one transaction so a credential is never paired with a key reference
    /// from another save.
    pub fn network_policy_snapshot(&self) -> StorageResult<NetworkPolicySnapshot> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().storage()?;
        let saved = tx
            .query_row(POLICY_SQL, [], policy_row)
            .optional()
            .storage()?;
        let key = tx.query_row(KEY_SQL, [], key_row).optional().storage()?;
        tx.commit().storage()?;
        Ok(NetworkPolicySnapshot { saved, key })
    }

    /// Record the root's network policy key, durably. Only the first key is
    /// kept: a concurrent creator that lost the race reads back the winner's
    /// reference and must seal under that key instead of its own.
    pub fn set_network_policy_key_if_absent(
        &self,
        key: &NetworkPolicyKeyRef,
    ) -> StorageResult<NetworkPolicyKeyRef> {
        self.durable_write(|tx| {
            tx.execute(
                "INSERT INTO network_policy_key (id, key_id, service) VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO NOTHING",
                params![key.key_id, key.service],
            )
            .storage()?;
            tx.query_row(KEY_SQL, [], key_row).storage()
        })
    }

    /// Replace the root's key reference, durably, only if it is still
    /// `expected`: for a key the keyring no longer holds. A concurrent
    /// replacement wins; the loser reads back the winner's reference.
    pub fn replace_network_policy_key(
        &self,
        expected: &NetworkPolicyKeyRef,
        key: &NetworkPolicyKeyRef,
    ) -> StorageResult<NetworkPolicyKeyRef> {
        self.durable_write(|tx| {
            tx.execute(
                "UPDATE network_policy_key SET key_id = ?3, service = ?4
                 WHERE id = 1 AND key_id = ?1 AND service = ?2",
                params![expected.key_id, expected.service, key.key_id, key.service],
            )
            .storage()?;
            tx.query_row(KEY_SQL, [], key_row).storage()
        })
    }

    /// Atomically and durably replaces the installation's network policy
    /// override: when this returns, the row survives a system crash.
    ///
    /// The caller must validate the endpoint before passing it here. A
    /// sealed credential needs `sealed_under`, the key it was sealed with,
    /// which must still be the root's recorded key when the row commits;
    /// otherwise this fails with [`StorageError::NotFound`] and nothing is
    /// written, so no row is committed that its key cannot open. `save_token`
    /// must be unique to this save; the caller generates it.
    pub fn set_network_policy(
        &self,
        policy: &StoredNetworkPolicy,
        sealed_under: Option<&NetworkPolicyKeyRef>,
        save_token: &str,
    ) -> StorageResult<()> {
        if policy.sealed_credential.is_some() != sealed_under.is_some() {
            return Err(StorageError::Backend(
                "a sealed credential needs exactly the key it was sealed under".into(),
            ));
        }
        self.durable_write(|tx| {
            if let Some(sealed_under) = sealed_under {
                let current = tx.query_row(KEY_SQL, [], key_row).optional().storage()?;
                if current.as_ref() != Some(sealed_under) {
                    return Err(StorageError::NotFound);
                }
            }
            tx.execute(
                "INSERT INTO network_policy_settings
                    (id, proxy_endpoint, tor_egress, credential_nonce, credential_ciphertext,
                     save_token)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                    proxy_endpoint = excluded.proxy_endpoint,
                    tor_egress = excluded.tor_egress,
                    credential_nonce = excluded.credential_nonce,
                    credential_ciphertext = excluded.credential_ciphertext,
                    save_token = excluded.save_token",
                params![
                    policy.proxy_endpoint.as_deref(),
                    bool_i64(policy.tor_egress),
                    policy
                        .sealed_credential
                        .as_ref()
                        .map(|sealed| sealed.nonce.as_slice()),
                    policy
                        .sealed_credential
                        .as_ref()
                        .map(|sealed| sealed.ciphertext.as_slice()),
                    save_token,
                ],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Run `write` in an IMMEDIATE transaction committed with
    /// `synchronous = FULL`, so it is on disk when this returns even though
    /// the shared store otherwise commits with `NORMAL`. The connection's
    /// setting is restored afterwards.
    fn durable_write<T>(
        &self,
        mut write: impl FnMut(&rusqlite::Transaction<'_>) -> StorageResult<T>,
    ) -> StorageResult<T> {
        retry_on_busy(|| {
            let mut conn = self.lock()?;
            conn.pragma_update(None, "synchronous", "FULL").storage()?;
            let result = (|| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .storage()?;
                let value = write(&tx)?;
                tx.commit().storage()?;
                Ok(value)
            })();
            let restored = conn.pragma_update(None, "synchronous", "NORMAL").storage();
            let value = result?;
            restored?;
            Ok(value)
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> NetworkPolicyKeyRef {
        NetworkPolicyKeyRef {
            key_id: "key-1".into(),
            service: "service-a".into(),
        }
    }

    fn sealed(byte: u8) -> SealedNetworkPolicyCredential {
        SealedNetworkPolicyCredential {
            nonce: [byte; 12],
            ciphertext: vec![byte; 24],
        }
    }

    fn required(sealed_credential: Option<SealedNetworkPolicyCredential>) -> StoredNetworkPolicy {
        StoredNetworkPolicy {
            proxy_endpoint: Some("127.0.0.1:9050".into()),
            tor_egress: true,
            sealed_credential,
        }
    }

    #[test]
    fn required_sealed_and_explicit_off_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.sqlite3");
        let storage = SqliteSharedStorage::open(&path).unwrap();
        assert_eq!(storage.network_policy().unwrap(), None);
        assert_eq!(storage.network_policy_key().unwrap(), None);

        storage.set_network_policy_key_if_absent(&key()).unwrap();
        storage
            .set_network_policy(&required(Some(sealed(1))), Some(&key()), "save-1")
            .unwrap();
        storage.close().unwrap();
        let storage = SqliteSharedStorage::open(&path).unwrap();
        assert_eq!(
            storage.network_policy_save().unwrap(),
            Some((required(Some(sealed(1))), "save-1".to_owned()))
        );
        assert_eq!(storage.network_policy_key().unwrap(), Some(key()));

        let off = StoredNetworkPolicy {
            proxy_endpoint: None,
            tor_egress: false,
            sealed_credential: None,
        };
        storage.set_network_policy(&off, None, "save-2").unwrap();
        storage.close().unwrap();
        let storage = SqliteSharedStorage::open(&path).unwrap();
        assert_eq!(storage.network_policy().unwrap(), Some(off));
        // The key outlives policies that no longer use it.
        assert_eq!(storage.network_policy_key().unwrap(), Some(key()));
    }

    #[test]
    fn the_first_key_wins_and_a_sealed_credential_needs_one() {
        let storage = SqliteSharedStorage::in_memory().unwrap();
        assert!(matches!(
            storage.set_network_policy(&required(Some(sealed(1))), Some(&key()), "t"),
            Err(StorageError::NotFound)
        ));
        assert_eq!(storage.network_policy().unwrap(), None);
        // A credential-free policy needs no key.
        storage
            .set_network_policy(&required(None), None, "t")
            .unwrap();

        assert_eq!(
            storage.set_network_policy_key_if_absent(&key()).unwrap(),
            key()
        );
        let loser = NetworkPolicyKeyRef {
            key_id: "key-2".into(),
            service: "service-b".into(),
        };
        assert_eq!(
            storage.set_network_policy_key_if_absent(&loser).unwrap(),
            key()
        );
        assert_eq!(storage.network_policy_key().unwrap(), Some(key()));

        // A credential sealed under a key that is no longer the root's is
        // refused, so no row is committed that its key cannot open.
        assert!(matches!(
            storage.set_network_policy(&required(Some(sealed(2))), Some(&loser), "t"),
            Err(StorageError::NotFound)
        ));
        assert_eq!(storage.network_policy().unwrap(), Some(required(None)));
        storage
            .set_network_policy(&required(Some(sealed(2))), Some(&key()), "t")
            .unwrap();
    }

    #[test]
    fn a_key_is_replaced_only_while_it_is_the_expected_one() {
        let storage = SqliteSharedStorage::in_memory().unwrap();
        storage.set_network_policy_key_if_absent(&key()).unwrap();
        let replacement = NetworkPolicyKeyRef {
            key_id: "key-2".into(),
            service: "service-b".into(),
        };
        assert_eq!(
            storage
                .replace_network_policy_key(&key(), &replacement)
                .unwrap(),
            replacement
        );
        // A second replacement of the original lost the race and reads back
        // the winner.
        let late = NetworkPolicyKeyRef {
            key_id: "key-3".into(),
            service: "service-a".into(),
        };
        assert_eq!(
            storage.replace_network_policy_key(&key(), &late).unwrap(),
            replacement
        );
        assert_eq!(
            storage.network_policy_snapshot().unwrap(),
            NetworkPolicySnapshot {
                saved: None,
                key: Some(replacement),
            }
        );
    }

    #[test]
    fn durable_writes_restore_the_connection_setting() {
        let storage = SqliteSharedStorage::in_memory().unwrap();
        storage
            .set_network_policy(&required(None), None, "t")
            .unwrap();
        let synchronous: i64 = storage
            .lock()
            .unwrap()
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        // 1 is NORMAL: the shared store's setting for everything else.
        assert_eq!(synchronous, 1);
    }

    #[test]
    fn invalid_policy_shapes_leave_previous_policy_intact() {
        let storage = SqliteSharedStorage::in_memory().unwrap();
        storage.set_network_policy_key_if_absent(&key()).unwrap();
        storage
            .set_network_policy(&required(None), None, "t")
            .unwrap();
        let short_nonce = |conn: &rusqlite::Connection| {
            conn.execute(
                "UPDATE network_policy_settings SET credential_nonce = x'00',
                    credential_ciphertext = zeroblob(16) WHERE id = 1",
                [],
            )
        };
        for invalid in [
            StoredNetworkPolicy {
                proxy_endpoint: None,
                tor_egress: true,
                sealed_credential: None,
            },
            StoredNetworkPolicy {
                proxy_endpoint: None,
                tor_egress: false,
                sealed_credential: Some(sealed(1)),
            },
            StoredNetworkPolicy {
                proxy_endpoint: Some(String::new()),
                tor_egress: false,
                sealed_credential: None,
            },
            required(Some(SealedNetworkPolicyCredential {
                nonce: [0; 12],
                ciphertext: vec![0; 15],
            })),
        ] {
            let sealed_under = invalid.sealed_credential.as_ref().map(|_| key());
            assert!(matches!(
                storage.set_network_policy(&invalid, sealed_under.as_ref(), "t"),
                Err(StorageError::Backend(message))
                    if message.contains(&rusqlite::ffi::SQLITE_CONSTRAINT_CHECK.to_string())
            ));
        }
        assert!(short_nonce(&storage.lock().unwrap()).is_err());
        assert_eq!(storage.network_policy().unwrap(), Some(required(None)));
    }

    #[test]
    fn network_policy_schema_rejects_non_singleton_id_and_non_boolean_egress() {
        let storage = SqliteSharedStorage::in_memory().unwrap();
        let conn = storage.lock().unwrap();
        for (id, tor_egress) in [(2, 0), (1, 2)] {
            let error = conn
                .execute(
                    "INSERT INTO network_policy_settings (id, proxy_endpoint, tor_egress, save_token)
                     VALUES (?1, 'socks5h://proxy.example:1080', ?2, 't')",
                    params![id, tor_egress],
                )
                .unwrap_err();
            assert_eq!(
                error.sqlite_error().map(|error| error.extended_code),
                Some(rusqlite::ffi::SQLITE_CONSTRAINT_CHECK)
            );
        }
    }
}

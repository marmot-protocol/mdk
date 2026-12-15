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

/// The key a credential was sealed under, for
/// [`SqliteSharedStorage::set_network_policy`].
#[derive(Clone, Copy, Debug)]
pub struct NetworkPolicySealing<'a> {
    /// The key the credential was sealed under. The root's recorded key must
    /// be this one, or absent, when the row commits.
    pub key: &'a NetworkPolicyKeyRef,
    /// Whether `key` is new and the root records no key yet. The reference is
    /// then recorded in the same transaction as the sealed row.
    pub first: bool,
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

    /// Atomically and durably replaces the installation's network policy
    /// override: when this returns `Ok`, the row survives a system crash.
    ///
    /// The caller must validate the endpoint before passing it here. A sealed
    /// credential needs `sealing`, the key it was sealed under. That key must
    /// already be the root's recorded key or, with `sealing.first`, the root
    /// must record none, and the reference is recorded in the same transaction
    /// as the row. Otherwise this fails with [`StorageError::NotFound`] and
    /// nothing is written; a recorded key is never replaced. `save_token` must
    /// be unique to this save; the caller generates it.
    ///
    /// An error means nothing was committed: once the transaction commits,
    /// this returns `Ok`.
    pub fn set_network_policy(
        &self,
        policy: &StoredNetworkPolicy,
        sealing: Option<NetworkPolicySealing<'_>>,
        save_token: &str,
    ) -> StorageResult<()> {
        if policy.sealed_credential.is_some() != sealing.is_some() {
            return Err(StorageError::Backend(
                "a sealed credential needs exactly the key it was sealed under".into(),
            ));
        }
        self.durable_write(|tx| {
            if let Some(sealing) = &sealing {
                let current = tx.query_row(KEY_SQL, [], key_row).optional().storage()?;
                match current {
                    Some(current) if current == *sealing.key => {}
                    None if sealing.first => {
                        tx.execute(
                            "INSERT INTO network_policy_key (id, key_id, service)
                             VALUES (1, ?1, ?2)",
                            params![sealing.key.key_id, sealing.key.service],
                        )
                        .storage()?;
                    }
                    _ => return Err(StorageError::NotFound),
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
    /// the shared store otherwise commits with `NORMAL`. An error means the
    /// transaction did not commit. Restoring `NORMAL` afterwards is best
    /// effort: a connection left at `FULL` is only slower, and failing a
    /// write that committed would tell the caller it did not.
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
            if conn.pragma_update(None, "synchronous", "NORMAL").is_err() {
                tracing::warn!(
                    target: "storage_sqlite::shared",
                    method = "durable_write",
                    "could not restore synchronous = NORMAL after a durable write",
                );
            }
            result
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

    fn under(key: &NetworkPolicyKeyRef, first: bool) -> Option<NetworkPolicySealing<'_>> {
        Some(NetworkPolicySealing { key, first })
    }

    fn other_key() -> NetworkPolicyKeyRef {
        NetworkPolicyKeyRef {
            key_id: "key-2".into(),
            service: "service-b".into(),
        }
    }

    #[test]
    fn required_sealed_and_explicit_off_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.sqlite3");
        let storage = SqliteSharedStorage::open(&path).unwrap();
        assert_eq!(storage.network_policy().unwrap(), None);
        assert_eq!(storage.network_policy_key().unwrap(), None);

        storage
            .set_network_policy(&required(Some(sealed(1))), under(&key(), true), "save-1")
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

    /// The first key is recorded with the first sealed row, and only while
    /// the root has none. A recorded key is never replaced: a save sealed
    /// under any other key writes nothing.
    #[test]
    fn a_recorded_key_is_never_replaced() {
        let storage = SqliteSharedStorage::in_memory().unwrap();
        assert!(matches!(
            storage.set_network_policy(&required(Some(sealed(1))), None, "t"),
            Err(StorageError::Backend(_))
        ));
        // A credential-free policy needs no key.
        storage
            .set_network_policy(&required(None), None, "t")
            .unwrap();
        // A key that is neither recorded nor new to a keyless root.
        assert!(matches!(
            storage.set_network_policy(&required(Some(sealed(1))), under(&key(), false), "t"),
            Err(StorageError::NotFound)
        ));

        storage
            .set_network_policy(&required(Some(sealed(1))), under(&key(), true), "t")
            .unwrap();
        for first in [true, false] {
            assert!(matches!(
                storage.set_network_policy(
                    &required(Some(sealed(2))),
                    under(&other_key(), first),
                    "u"
                ),
                Err(StorageError::NotFound)
            ));
        }
        assert_eq!(
            storage.network_policy_snapshot().unwrap(),
            NetworkPolicySnapshot {
                saved: Some((required(Some(sealed(1))), "t".to_owned())),
                key: Some(key()),
            }
        );
        // The recorded key seals later saves.
        storage
            .set_network_policy(&required(Some(sealed(2))), under(&key(), false), "u")
            .unwrap();
    }

    /// A first sealed save that fails to commit records no key either.
    #[test]
    fn an_aborted_first_save_records_no_key() {
        let storage = SqliteSharedStorage::in_memory().unwrap();
        let truncated = required(Some(SealedNetworkPolicyCredential {
            nonce: [2; 12],
            ciphertext: vec![2; 15],
        }));
        assert!(
            storage
                .set_network_policy(&truncated, under(&key(), true), "new")
                .is_err()
        );
        assert_eq!(
            storage.network_policy_snapshot().unwrap(),
            NetworkPolicySnapshot {
                saved: None,
                key: None,
            }
        );
    }

    /// Once the transaction commits, the save reports success even if the
    /// connection's setting cannot be restored afterwards, so a caller never
    /// undoes a committed save.
    #[test]
    fn a_committed_save_succeeds_when_restoring_the_setting_fails() {
        use rusqlite::hooks::{AuthAction, Authorization};
        let storage = SqliteSharedStorage::in_memory().unwrap();
        storage
            .lock()
            .unwrap()
            .authorizer(Some(
                |context: rusqlite::hooks::AuthContext<'_>| match context.action {
                    AuthAction::Pragma {
                        pragma_name,
                        pragma_value: Some(value),
                    } if pragma_name.eq_ignore_ascii_case("synchronous")
                        && value.eq_ignore_ascii_case("NORMAL") =>
                    {
                        Authorization::Deny
                    }
                    _ => Authorization::Allow,
                },
            ))
            .unwrap();
        storage
            .set_network_policy(&required(Some(sealed(1))), under(&key(), true), "t")
            .unwrap();
        assert_eq!(
            storage.network_policy_snapshot().unwrap(),
            NetworkPolicySnapshot {
                saved: Some((required(Some(sealed(1))), "t".to_owned())),
                key: Some(key()),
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
        storage
            .set_network_policy(&required(Some(sealed(1))), under(&key(), true), "t")
            .unwrap();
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
            let key = key();
            let sealing = invalid
                .sealed_credential
                .as_ref()
                .and_then(|_| under(&key, false));
            assert!(matches!(
                storage.set_network_policy(&invalid, sealing, "t"),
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

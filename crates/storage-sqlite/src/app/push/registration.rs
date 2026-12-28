//! This device's own push registration: its token and server, the server's KEM
//! key, the switch for native push, and the chats that are still owed a share of
//! the registration or its removal.
use super::i64_to_u8;
use crate::app::notification_settings::AccountNotificationSettings;
use crate::app::query_rows;
use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, bool_i64, i64_to_usize, unix_now_ms};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPushRegistration {
    pub account_label: String,
    pub account_id_hex: String,
    pub platform: u8,
    pub token_fingerprint: String,
    pub server_pubkey_hex: String,
    pub relay_hint: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub last_shared_at_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountStoredPushRegistration {
    pub registration: AccountPushRegistration,
    pub token_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPendingPushRegistrationRemoval {
    pub group_id_hex: String,
    pub registration: AccountPushRegistration,
    pub last_attempted_at_ms: Option<i64>,
}

/// Authenticated `0x647a` (`MLKEM768-X25519`) server KEM public key config bound
/// to `server_pubkey_hex`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPushServerKemConfig {
    pub server_pubkey_hex: String,
    pub server_kem_pk: Vec<u8>,
    pub server_key_id_hex: String,
    pub updated_at_ms: i64,
}

impl SqliteAppStorage {
    pub fn set_native_push_enabled(
        &self,
        account_label: &str,
        account_id_hex: &str,
        enabled: bool,
    ) -> StorageResult<AccountNotificationSettings> {
        self.ensure_notification_settings(account_label, account_id_hex)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let was_enabled = conn
                .query_row_cached(
                    "SELECT native_push_enabled FROM notification_settings
                     WHERE account_label = ?1",
                    params![account_label],
                    |row| Ok(row.get::<_, i64>(0)? != 0),
                )
                .storage()?;
            let now_ms = unix_now_ms();
            conn.execute_cached(
                "UPDATE notification_settings
                 SET native_push_enabled = ?2, updated_at_ms = ?3
                 WHERE account_label = ?1",
                params![account_label, bool_i64(enabled), now_ms],
            )
            .storage()?;
            if enabled && !was_enabled {
                let queued = conn
                    .execute_cached(
                        "INSERT INTO pending_push_registration_shares (
                            group_id_hex, token_fingerprint,
                            registration_updated_at_ms, queued_at_ms,
                            last_attempted_at_ms
                         )
                         SELECT account_groups.group_id_hex,
                                push_registration.token_fingerprint,
                                push_registration.updated_at_ms, ?1, NULL
                         FROM account_groups
                         CROSS JOIN push_registration
                         WHERE account_groups.self_membership = 'member'
                           AND account_groups.reinitialized = 0
                         ON CONFLICT(group_id_hex) DO UPDATE SET
                            token_fingerprint = excluded.token_fingerprint,
                            registration_updated_at_ms = excluded.registration_updated_at_ms,
                            queued_at_ms = excluded.queued_at_ms,
                            last_attempted_at_ms = NULL",
                        params![now_ms],
                    )
                    .storage()?;
                if queued > 0 {
                    conn.execute_cached(
                        "UPDATE push_registration SET last_shared_at_ms = NULL",
                        [],
                    )
                    .storage()?;
                }
            } else if !enabled {
                if let Some(existing) = push_registration_with_conn(&conn, account_label)? {
                    queue_push_registration_removals_with_conn(
                        &conn,
                        &existing.registration,
                        now_ms,
                    )?;
                }
                conn.execute_cached("DELETE FROM pending_push_registration_shares", [])
                    .storage()?;
                conn.execute_cached(
                    "DELETE FROM push_registration WHERE account_label = ?1",
                    params![account_label],
                )
                .storage()?;
            }
            drop(conn);
            self.notification_settings(account_label, account_id_hex)
        })
    }

    pub fn push_registration(
        &self,
        account_label: &str,
    ) -> StorageResult<Option<AccountStoredPushRegistration>> {
        push_registration_with_conn(&*self.lock()?, account_label)
    }

    pub fn upsert_push_registration(
        &self,
        mut registration: AccountPushRegistration,
        token_bytes: Vec<u8>,
    ) -> StorageResult<AccountStoredPushRegistration> {
        self.connection.with_transaction(|| {
            let existing = self.push_registration(&registration.account_label)?;
            // Hosts re-register on foreground. Keep an unchanged registration's
            // revision and partial gossip progress instead of requeueing every
            // joined group each time the app resumes.
            if let Some(existing) = &existing
                && existing.registration.account_id_hex == registration.account_id_hex
                && existing.registration.platform == registration.platform
                && existing.registration.token_fingerprint == registration.token_fingerprint
                && existing.registration.server_pubkey_hex == registration.server_pubkey_hex
                && existing.registration.relay_hint == registration.relay_hint
                && existing.token_bytes == token_bytes
            {
                return Ok(existing.clone());
            }
            let created_at_ms = existing
                .as_ref()
                .map(|existing| existing.registration.created_at_ms)
                .unwrap_or(registration.created_at_ms);
            if let Some(existing) = &existing
                && registration.updated_at_ms <= existing.registration.updated_at_ms
            {
                registration.updated_at_ms = existing
                    .registration
                    .updated_at_ms
                    .checked_add(1)
                    .ok_or_else(|| {
                        StorageError::Backend(
                            "push registration revision space was exhausted".to_owned(),
                        )
                    })?;
            }
            let conn = self.lock()?;
            if let Some(existing) = &existing
                && (existing.registration.platform != registration.platform
                    || existing.registration.server_pubkey_hex != registration.server_pubkey_hex)
            {
                queue_push_registration_removals_with_conn(
                    &conn,
                    &existing.registration,
                    registration.updated_at_ms,
                )?;
            }
            conn.execute_cached("DELETE FROM pending_push_registration_shares", [])
                .storage()?;
            conn.execute_cached(
                "INSERT INTO push_registration (
                        account_label, account_id_hex, platform, token_fingerprint,
                        token_bytes, server_pubkey_hex, relay_hint, created_at_ms,
                        updated_at_ms, last_shared_at_ms
                     )
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)
                     ON CONFLICT(account_label) DO UPDATE SET
                        account_id_hex = excluded.account_id_hex,
                        platform = excluded.platform,
                        token_fingerprint = excluded.token_fingerprint,
                        token_bytes = excluded.token_bytes,
                        server_pubkey_hex = excluded.server_pubkey_hex,
                        relay_hint = excluded.relay_hint,
                        updated_at_ms = excluded.updated_at_ms,
                        last_shared_at_ms = NULL",
                params![
                    &registration.account_label,
                    &registration.account_id_hex,
                    i64::from(registration.platform),
                    &registration.token_fingerprint,
                    token_bytes,
                    &registration.server_pubkey_hex,
                    &registration.relay_hint,
                    created_at_ms,
                    registration.updated_at_ms,
                ],
            )
            .storage()?;
            drop(conn);
            self.queue_push_registration_shares(
                &registration.token_fingerprint,
                registration.updated_at_ms,
                registration.updated_at_ms,
            )?;
            self.push_registration(&registration.account_label)?
                .ok_or_else(|| StorageError::Backend("push registration was not stored".to_owned()))
        })
    }

    /// Atomically persist an optional authenticated server KEM key alongside
    /// `registration`, queueing fresh group shares when either changes.
    pub fn upsert_push_registration_with_kem(
        &self,
        registration: AccountPushRegistration,
        token_bytes: Vec<u8>,
        server_kem_config: Option<&AccountPushServerKemConfig>,
    ) -> StorageResult<AccountStoredPushRegistration> {
        self.connection.with_transaction(|| {
            let account_label = registration.account_label.clone();
            let stored = self.upsert_push_registration(registration, token_bytes)?;
            if let Some(config) = server_kem_config {
                let _ = self.upsert_push_server_kem_config(config)?;
                return self.push_registration(&account_label)?.ok_or_else(|| {
                    StorageError::Backend("push registration was not stored".to_owned())
                });
            }
            Ok(stored)
        })
    }

    pub fn push_server_kem_config(
        &self,
        server_pubkey_hex: &str,
    ) -> StorageResult<Option<AccountPushServerKemConfig>> {
        let server_pubkey_hex = server_pubkey_hex.trim().to_ascii_lowercase();
        push_server_kem_config_with_conn(&*self.lock()?, &server_pubkey_hex)
    }

    /// Persist or rotate an authenticated server KEM public key. Returns `(stored,
    /// changed)`. When `changed` and the active local push registration targets the
    /// same `server_pubkey_hex`, atomically queues fresh group shares so every
    /// joined group re-encrypts under the new `server_key_id`.
    pub fn upsert_push_server_kem_config(
        &self,
        config: &AccountPushServerKemConfig,
    ) -> StorageResult<(AccountPushServerKemConfig, bool)> {
        let server_pubkey_hex = config.server_pubkey_hex.trim().to_ascii_lowercase();
        let server_key_id_hex = config.server_key_id_hex.trim().to_ascii_lowercase();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if let Some(existing) = push_server_kem_config_with_conn(&conn, &server_pubkey_hex)?
                && existing.server_kem_pk == config.server_kem_pk
                && existing.server_key_id_hex == server_key_id_hex
            {
                return Ok((existing, false));
            }
            conn.execute_cached(
                "INSERT INTO push_server_kem_configs (
                    server_pubkey_hex, server_kem_pk, server_key_id_hex, updated_at_ms
                 )
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(server_pubkey_hex) DO UPDATE SET
                    server_kem_pk = excluded.server_kem_pk,
                    server_key_id_hex = excluded.server_key_id_hex,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    &server_pubkey_hex,
                    &config.server_kem_pk,
                    &server_key_id_hex,
                    config.updated_at_ms,
                ],
            )
            .storage()?;
            let stored =
                push_server_kem_config_with_conn(&conn, &server_pubkey_hex)?.ok_or_else(|| {
                    StorageError::Backend("upserted push server KEM config missing".to_owned())
                })?;
            let reg_stamp = conn
                .query_row_cached(
                    "SELECT token_fingerprint, updated_at_ms
                     FROM push_registration
                     WHERE lower(server_pubkey_hex) = ?1
                     LIMIT 1",
                    params![&server_pubkey_hex],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()
                .storage()?;
            if let Some((token_fingerprint, updated_at_ms)) = reg_stamp {
                queue_push_registration_shares_with_conn(
                    &conn,
                    &token_fingerprint,
                    updated_at_ms,
                    unix_now_ms(),
                )?;
            }
            Ok((stored, true))
        })
    }

    /// Reconcile durable gossip intent to the currently joined group set and
    /// queue every joined group for the supplied registration version.
    pub fn queue_push_registration_shares(
        &self,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        queued_at_ms: i64,
    ) -> StorageResult<usize> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            queue_push_registration_shares_with_conn(
                &conn,
                token_fingerprint,
                registration_updated_at_ms,
                queued_at_ms,
            )
        })
    }

    /// The groups owed a share of this registration revision, the least
    /// recently attempted first, since a push pass may stop early. A share
    /// queued for an unanswered invitation is not owed until the user accepts
    /// it (mdk#4672).
    pub fn pending_push_registration_shares(
        &self,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
    ) -> StorageResult<Vec<String>> {
        let conn = self.lock()?;
        query_rows(
            &conn,
            "SELECT group_id_hex
                 FROM pending_push_registration_shares
                 JOIN account_groups USING (group_id_hex)
                 WHERE token_fingerprint = ?1
                   AND registration_updated_at_ms = ?2
                   AND pending_confirmation = 0
                 ORDER BY last_attempted_at_ms, group_id_hex",
            params![token_fingerprint, registration_updated_at_ms],
            |row| row.get(0),
        )
    }

    /// Record an attempt at a share. Returns whether it is the first since the
    /// share was last queued.
    pub fn mark_push_registration_share_attempted(
        &self,
        group_id_hex: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        attempted_at_ms: i64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let first = conn
            .query_row_cached(
                "SELECT last_attempted_at_ms IS NULL
                 FROM pending_push_registration_shares
                 WHERE group_id_hex = ?1 AND token_fingerprint = ?2
                   AND registration_updated_at_ms = ?3",
                params![
                    group_id_hex.as_ref(),
                    token_fingerprint,
                    registration_updated_at_ms
                ],
                |row| row.get(0),
            )
            .optional()
            .storage()?;
        conn.execute_cached(
            "UPDATE pending_push_registration_shares
             SET last_attempted_at_ms = ?4
             WHERE group_id_hex = ?1 AND token_fingerprint = ?2
               AND registration_updated_at_ms = ?3",
            params![
                group_id_hex.as_ref(),
                token_fingerprint,
                registration_updated_at_ms,
                attempted_at_ms
            ],
        )
        .storage()?;
        Ok(first.unwrap_or(true))
    }

    pub fn complete_push_registration_share(
        &self,
        group_id_hex: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "DELETE FROM pending_push_registration_shares
                 WHERE group_id_hex = ?1 AND token_fingerprint = ?2
                   AND registration_updated_at_ms = ?3",
                params![
                    group_id_hex.as_ref(),
                    token_fingerprint,
                    registration_updated_at_ms
                ],
            )
            .storage()?
            > 0)
    }

    pub fn mark_push_registration_shared(
        &self,
        account_label: &str,
        token_fingerprint: &str,
        registration_updated_at_ms: i64,
        shared_at_ms: i64,
    ) -> StorageResult<bool> {
        Ok(self
            .lock()?
            .execute_cached(
                "UPDATE push_registration
                 SET last_shared_at_ms = ?4
                 WHERE account_label = ?1
                   AND token_fingerprint = ?2
                   AND updated_at_ms = ?3
                   AND NOT EXISTS (
                       SELECT 1 FROM pending_push_registration_shares
                       JOIN account_groups USING (group_id_hex)
                       WHERE pending_confirmation = 0
                   )",
                params![
                    account_label,
                    token_fingerprint,
                    registration_updated_at_ms,
                    shared_at_ms
                ],
            )
            .storage()?
            > 0)
    }

    pub fn clear_push_registration(
        &self,
        account_label: &str,
    ) -> StorageResult<Option<AccountStoredPushRegistration>> {
        self.connection.with_transaction(|| {
            let existing = self.push_registration(account_label)?;
            let conn = self.lock()?;
            if let Some(existing) = &existing {
                queue_push_registration_removals_with_conn(
                    &conn,
                    &existing.registration,
                    unix_now_ms(),
                )?;
            }
            conn.execute_cached(
                "DELETE FROM push_registration WHERE account_label = ?1",
                params![account_label],
            )
            .storage()?;
            conn.execute_cached("DELETE FROM pending_push_registration_shares", [])
                .storage()?;
            Ok(existing)
        })
    }

    pub fn queue_push_registration_removals(
        &self,
        registration: &AccountPushRegistration,
        queued_at_ms: i64,
    ) -> StorageResult<usize> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "DELETE FROM pending_push_registration_shares
                 WHERE token_fingerprint = ?1 AND registration_updated_at_ms = ?2",
                params![&registration.token_fingerprint, registration.updated_at_ms],
            )
            .storage()?;
            queue_push_registration_removals_with_conn(&conn, registration, queued_at_ms)
        })
    }

    /// Queue one registration removal for one group without depending on the
    /// app-local group projection surviving until publish.
    pub fn queue_push_registration_removal_for_group(
        &self,
        group_id_hex: &str,
        registration: &AccountPushRegistration,
        queued_at_ms: i64,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "DELETE FROM pending_push_registration_shares
                 WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref()],
            )
            .storage()?;
            insert_push_registration_removal_with_conn(
                &conn,
                &group_id_hex,
                registration,
                queued_at_ms,
            )?;
            Ok(())
        })
    }

    /// Atomically queue a pre-departure push registration removal for
    /// `group_id_hex` and, when `native_push_enabled = 1` and the group is a
    /// live non-reinitialized member, queue the compensating share of
    /// `account_label`'s current registration in the same SQLite transaction.
    ///
    /// Returns `Ok(Some((registration, compensation_queued)))` when an active
    /// registration row exists for `account_label`, or `Ok(None)` when none is
    /// stored. When `compensation_queued` is `false` (for example, native push
    /// is disabled or the group is already departed or reinitialized), any
    /// stale pending share for `group_id_hex` is deleted in the same
    /// transaction so no undrainable share remains.
    pub fn queue_pre_departure_push_registration_removal(
        &self,
        account_label: &str,
        group_id_hex: &str,
        queued_at_ms: i64,
    ) -> StorageResult<Option<(AccountPushRegistration, bool)>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let Some(stored) = push_registration_with_conn(&conn, account_label)? else {
                return Ok(None);
            };
            insert_push_registration_removal_with_conn(
                &conn,
                &group_id_hex,
                &stored.registration,
                queued_at_ms,
            )?;
            let compensation_queued = queue_push_registration_share_for_group_inner_tx(
                &conn,
                Some(account_label),
                group_id_hex.as_ref(),
                queued_at_ms,
                false,
            )?;
            if !compensation_queued {
                conn.execute_cached(
                    "DELETE FROM pending_push_registration_shares
                     WHERE group_id_hex = ?1",
                    params![group_id_hex.as_ref()],
                )
                .storage()?;
            }
            Ok(Some((stored.registration, compensation_queued)))
        })
    }

    /// Queue `account_label`'s current registration for one joined group again
    /// when native push is on. A member added by a merged Commit cannot read
    /// this device's earlier share. The queue holds only unfinished work, so a
    /// revision whose share already completed is published again.
    pub fn queue_current_push_registration_share_for_group(
        &self,
        account_label: &str,
        group_id_hex: &str,
        queued_at_ms: i64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.connection.with_transaction(|| {
            queue_push_registration_share_for_group_tx(
                &*self.lock()?,
                Some(account_label),
                group_id_hex.as_ref(),
                queued_at_ms,
            )
        })
    }

    /// Run migration 0117's one-time push-token share repair again. Test
    /// support only: the migration ledger runs it once per database.
    #[cfg(any(test, feature = "test-support"))]
    pub fn rerun_push_token_reshare_repair_for_test(&self) -> StorageResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().storage()?;
        crate::base::migrations::rerun_push_token_reshare_repair(&tx)?;
        tx.commit().storage()
    }

    /// Whether a share or removal is owed now. As in
    /// [`Self::pending_push_registration_shares`], one queued for an
    /// unanswered invitation is not, so nothing polls until the user answers.
    pub fn has_pending_push_registration_work(&self) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM pending_push_registration_shares
                    JOIN account_groups USING (group_id_hex)
                    WHERE pending_confirmation = 0
                    UNION ALL
                    SELECT 1 FROM pending_push_registration_removals
                 )",
                [],
                |row| row.get(0),
            )
            .storage()
    }

    /// The removals owed, the least recently attempted first, since a push
    /// pass may stop early.
    pub fn pending_push_registration_removals(
        &self,
    ) -> StorageResult<Vec<AccountPendingPushRegistrationRemoval>> {
        let conn = self.lock()?;
        query_rows(
            &conn,
            "SELECT group_id_hex, account_label, account_id_hex, platform,
                        token_fingerprint, server_pubkey_hex, relay_hint,
                        registration_created_at_ms, registration_updated_at_ms,
                        last_attempted_at_ms
                 FROM pending_push_registration_removals
                 ORDER BY last_attempted_at_ms, queued_at_ms, group_id_hex, platform,
                          server_pubkey_hex, token_fingerprint, registration_updated_at_ms",
            [],
            |row| {
                Ok(AccountPendingPushRegistrationRemoval {
                    group_id_hex: row.get(0)?,
                    registration: AccountPushRegistration {
                        account_label: row.get(1)?,
                        account_id_hex: row.get(2)?,
                        platform: row.get(3)?,
                        token_fingerprint: row.get(4)?,
                        server_pubkey_hex: row.get(5)?,
                        relay_hint: row.get(6)?,
                        created_at_ms: row.get(7)?,
                        updated_at_ms: row.get(8)?,
                        last_shared_at_ms: None,
                    },
                    last_attempted_at_ms: row.get(9)?,
                })
            },
        )
    }

    /// Record an attempt at a removal. Returns whether it is the first since
    /// the removal was last queued.
    pub fn mark_push_registration_removal_attempted(
        &self,
        removal: &AccountPendingPushRegistrationRemoval,
        attempted_at_ms: i64,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&removal.group_id_hex);
        let conn = self.lock()?;
        let first = conn
            .query_row_cached(
                "SELECT last_attempted_at_ms IS NULL
                 FROM pending_push_registration_removals
                 WHERE group_id_hex = ?1 AND platform = ?2
                   AND server_pubkey_hex = ?3 AND token_fingerprint = ?4
                   AND registration_updated_at_ms = ?5",
                params![
                    group_id_hex.as_ref(),
                    i64::from(removal.registration.platform),
                    &removal.registration.server_pubkey_hex,
                    &removal.registration.token_fingerprint,
                    removal.registration.updated_at_ms,
                ],
                |row| row.get(0),
            )
            .optional()
            .storage()?;
        conn.execute_cached(
            "UPDATE pending_push_registration_removals
             SET last_attempted_at_ms = ?6
             WHERE group_id_hex = ?1 AND platform = ?2
               AND server_pubkey_hex = ?3 AND token_fingerprint = ?4
               AND registration_updated_at_ms = ?5",
            params![
                group_id_hex.as_ref(),
                i64::from(removal.registration.platform),
                &removal.registration.server_pubkey_hex,
                &removal.registration.token_fingerprint,
                removal.registration.updated_at_ms,
                attempted_at_ms,
            ],
        )
        .storage()?;
        Ok(first.unwrap_or(true))
    }

    pub fn complete_push_registration_removal(
        &self,
        removal: &AccountPendingPushRegistrationRemoval,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&removal.group_id_hex);
        Ok(self
            .lock()?
            .execute_cached(
                "DELETE FROM pending_push_registration_removals
                 WHERE group_id_hex = ?1 AND platform = ?2
                   AND server_pubkey_hex = ?3 AND token_fingerprint = ?4
                   AND registration_updated_at_ms = ?5",
                params![
                    group_id_hex.as_ref(),
                    i64::from(removal.registration.platform),
                    &removal.registration.server_pubkey_hex,
                    &removal.registration.token_fingerprint,
                    removal.registration.updated_at_ms,
                ],
            )
            .storage()?
            > 0)
    }
}

// A join queues the stored registration even if notification settings are
// missing or native push is off.
pub(in crate::app) fn queue_push_registration_share_on_join_tx(
    conn: &Connection,
    group_id_hex: &str,
) -> StorageResult<()> {
    let queued = conn
        .execute_cached(
            "INSERT INTO pending_push_registration_shares (
                group_id_hex, token_fingerprint, registration_updated_at_ms,
                queued_at_ms, last_attempted_at_ms
             )
             SELECT ?1, token_fingerprint, updated_at_ms, ?2, NULL
             FROM push_registration
             WHERE EXISTS (
                SELECT 1 FROM account_groups
                WHERE group_id_hex = ?1 AND self_membership = 'member' AND reinitialized = 0
             )
             LIMIT 1
             ON CONFLICT(group_id_hex) DO UPDATE SET
                token_fingerprint = excluded.token_fingerprint,
                registration_updated_at_ms = excluded.registration_updated_at_ms,
                queued_at_ms = excluded.queued_at_ms,
                last_attempted_at_ms = NULL",
            params![group_id_hex, unix_now_ms()],
        )
        .storage()?;
    if queued > 0 {
        conn.execute_cached("UPDATE push_registration SET last_shared_at_ms = NULL", [])
            .storage()?;
    }
    Ok(())
}

fn queue_push_registration_shares_with_conn(
    conn: &Connection,
    token_fingerprint: &str,
    registration_updated_at_ms: i64,
    queued_at_ms: i64,
) -> StorageResult<usize> {
    conn.execute_cached(
        "DELETE FROM pending_push_registration_shares
         WHERE group_id_hex NOT IN (
            SELECT group_id_hex FROM account_groups WHERE self_membership = 'member' AND reinitialized = 0
         )",
        [],
    )
    .storage()?;
    conn.execute_cached(
        "INSERT INTO pending_push_registration_shares (
            group_id_hex, token_fingerprint, registration_updated_at_ms,
            queued_at_ms, last_attempted_at_ms
         )
         SELECT group_id_hex, ?1, ?2, ?3, NULL
         FROM account_groups
         WHERE self_membership = 'member' AND reinitialized = 0
         ON CONFLICT(group_id_hex) DO UPDATE SET
            token_fingerprint = excluded.token_fingerprint,
            registration_updated_at_ms = excluded.registration_updated_at_ms,
            queued_at_ms = excluded.queued_at_ms,
            last_attempted_at_ms = NULL",
        params![token_fingerprint, registration_updated_at_ms, queued_at_ms],
    )
    .storage()?;
    let count = conn
        .query_row_cached(
            "SELECT COUNT(*) FROM pending_push_registration_shares
             WHERE token_fingerprint = ?1
               AND registration_updated_at_ms = ?2",
            params![token_fingerprint, registration_updated_at_ms],
            |row| row.get::<_, i64>(0),
        )
        .storage()?;
    let count = i64_to_usize(count)?;
    if count > 0 {
        conn.execute_cached("UPDATE push_registration SET last_shared_at_ms = NULL", [])
            .storage()?;
    }
    Ok(count)
}

fn queue_push_registration_removals_with_conn(
    conn: &Connection,
    registration: &AccountPushRegistration,
    queued_at_ms: i64,
) -> StorageResult<usize> {
    conn.execute_cached(
        "INSERT INTO pending_push_registration_removals (
            group_id_hex, account_label, account_id_hex, platform,
            token_fingerprint, server_pubkey_hex, relay_hint,
            registration_created_at_ms, registration_updated_at_ms,
            queued_at_ms, last_attempted_at_ms
         )
         SELECT group_id_hex, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL
         FROM account_groups
         WHERE self_membership = 'member' AND reinitialized = 0
         ON CONFLICT(
            group_id_hex, platform, server_pubkey_hex,
            token_fingerprint, registration_updated_at_ms
         ) DO UPDATE SET
            account_label = excluded.account_label,
            account_id_hex = excluded.account_id_hex,
            relay_hint = excluded.relay_hint,
            registration_created_at_ms = excluded.registration_created_at_ms,
            queued_at_ms = excluded.queued_at_ms,
            last_attempted_at_ms = NULL",
        params![
            &registration.account_label,
            &registration.account_id_hex,
            i64::from(registration.platform),
            &registration.token_fingerprint,
            &registration.server_pubkey_hex,
            &registration.relay_hint,
            registration.created_at_ms,
            registration.updated_at_ms,
            queued_at_ms,
        ],
    )
    .storage()?;
    let count = conn
        .query_row_cached(
            "SELECT COUNT(*) FROM pending_push_registration_removals
             WHERE platform = ?1 AND server_pubkey_hex = ?2
               AND token_fingerprint = ?3 AND registration_updated_at_ms = ?4",
            params![
                i64::from(registration.platform),
                &registration.server_pubkey_hex,
                &registration.token_fingerprint,
                registration.updated_at_ms,
            ],
            |row| row.get::<_, i64>(0),
        )
        .storage()?;
    i64_to_usize(count)
}

fn insert_push_registration_removal_with_conn(
    conn: &Connection,
    group_id_hex: &str,
    registration: &AccountPushRegistration,
    queued_at_ms: i64,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    conn.execute_cached(
        "INSERT INTO pending_push_registration_removals (
            group_id_hex, account_label, account_id_hex, platform,
            token_fingerprint, server_pubkey_hex, relay_hint,
            registration_created_at_ms, registration_updated_at_ms,
            queued_at_ms, last_attempted_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)
         ON CONFLICT(
            group_id_hex, platform, server_pubkey_hex,
            token_fingerprint, registration_updated_at_ms
         ) DO UPDATE SET
            account_label = excluded.account_label,
            account_id_hex = excluded.account_id_hex,
            relay_hint = excluded.relay_hint,
            registration_created_at_ms = excluded.registration_created_at_ms,
            queued_at_ms = excluded.queued_at_ms,
            last_attempted_at_ms = NULL",
        params![
            group_id_hex.as_ref(),
            &registration.account_label,
            &registration.account_id_hex,
            i64::from(registration.platform),
            &registration.token_fingerprint,
            &registration.server_pubkey_hex,
            &registration.relay_hint,
            registration.created_at_ms,
            registration.updated_at_ms,
            queued_at_ms,
        ],
    )
    .storage()?;
    Ok(())
}

fn push_registration_with_conn(
    conn: &Connection,
    account_label: &str,
) -> StorageResult<Option<AccountStoredPushRegistration>> {
    conn.query_row_cached(
        "SELECT account_label, account_id_hex, platform, token_fingerprint,
                token_bytes, server_pubkey_hex, relay_hint, created_at_ms,
                updated_at_ms, last_shared_at_ms
         FROM push_registration
         WHERE account_label = ?1",
        params![account_label],
        stored_push_registration_from_row,
    )
    .optional()
    .storage()
}

fn stored_push_registration_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountStoredPushRegistration> {
    Ok(AccountStoredPushRegistration {
        registration: AccountPushRegistration {
            account_label: row.get(0)?,
            account_id_hex: row.get(1)?,
            platform: i64_to_u8(row.get(2)?, 2)?,
            token_fingerprint: row.get(3)?,
            server_pubkey_hex: row.get(5)?,
            relay_hint: row.get(6)?,
            created_at_ms: row.get(7)?,
            updated_at_ms: row.get(8)?,
            last_shared_at_ms: row.get(9)?,
        },
        token_bytes: row.get(4)?,
    })
}

fn push_server_kem_config_with_conn(
    conn: &Connection,
    server_pubkey_hex: &str,
) -> StorageResult<Option<AccountPushServerKemConfig>> {
    conn.query_row_cached(
        "SELECT server_pubkey_hex, server_kem_pk, server_key_id_hex, updated_at_ms
         FROM push_server_kem_configs
         WHERE server_pubkey_hex = ?1",
        params![server_pubkey_hex],
        push_server_kem_config_from_row,
    )
    .optional()
    .storage()
}

fn push_server_kem_config_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<AccountPushServerKemConfig> {
    Ok(AccountPushServerKemConfig {
        server_pubkey_hex: row.get(0)?,
        server_kem_pk: row.get(1)?,
        server_key_id_hex: row.get(2)?,
        updated_at_ms: row.get(3)?,
    })
}

/// Queue the current push registration's share with `group_id_hex` when that
/// group is a live chat this account is a member of and native push is on.
/// `account_label` narrows the registration; `None` takes the database's own
/// (one account per database), for callers that run below the account layer,
/// such as a `ReInit` stitch.
pub(crate) fn queue_push_registration_share_for_group_tx(
    conn: &Connection,
    account_label: Option<&str>,
    group_id_hex: &str,
    queued_at_ms: i64,
) -> StorageResult<bool> {
    queue_push_registration_share_for_group_inner_tx(
        conn,
        account_label,
        group_id_hex,
        queued_at_ms,
        true,
    )
}

fn queue_push_registration_share_for_group_inner_tx(
    conn: &Connection,
    account_label: Option<&str>,
    group_id_hex: &str,
    queued_at_ms: i64,
    clear_last_shared: bool,
) -> StorageResult<bool> {
    let queued = conn
        .execute_cached(
            "INSERT INTO pending_push_registration_shares (
                group_id_hex, token_fingerprint, registration_updated_at_ms,
                queued_at_ms, last_attempted_at_ms
             )
             SELECT account_groups.group_id_hex,
                    push_registration.token_fingerprint,
                    push_registration.updated_at_ms, ?3, NULL
             FROM account_groups
             CROSS JOIN push_registration
             JOIN notification_settings
               ON notification_settings.account_label = push_registration.account_label
             WHERE account_groups.group_id_hex = ?2
               AND account_groups.self_membership = 'member'
               AND account_groups.reinitialized = 0
               AND (?1 IS NULL OR push_registration.account_label = ?1)
               AND notification_settings.native_push_enabled = 1
             ON CONFLICT(group_id_hex) DO UPDATE SET
                token_fingerprint = excluded.token_fingerprint,
                registration_updated_at_ms = excluded.registration_updated_at_ms,
                queued_at_ms = excluded.queued_at_ms,
                last_attempted_at_ms = NULL",
            params![account_label, group_id_hex, queued_at_ms],
        )
        .storage()?
        > 0;
    if queued && clear_last_shared {
        conn.execute_cached(
            "UPDATE push_registration SET last_shared_at_ms = NULL
             WHERE ?1 IS NULL OR account_label = ?1",
            params![account_label],
        )
        .storage()?;
    }
    Ok(queued)
}

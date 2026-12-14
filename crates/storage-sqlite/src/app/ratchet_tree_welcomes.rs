//! Durable holds, verified encrypted blob cache, and expired-invite notices
//! for receiving external ratchet-tree Welcomes by reference
//! (`marmot-protocol/mdk#3516` PR 3, migration 0245).

use crate::base::codec::usize_to_i64;
use crate::base::connection::CachedSql;
use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// Partition prefix stored in `held_ratchet_tree_welcomes.transport_sender_hex`
/// for identity-free (`kind 442`) external-ratchet-tree Welcomes so they are
/// bounded separately from sender-identified deliveries.
pub const IDENTITY_FREE_HELD_SENDER_PREFIX: &str = "kp:";
/// Default maximum held identity-free external-tree Welcomes retained per target KeyPackage.
pub const DEFAULT_MAX_HELD_IDENTITY_FREE_PER_KEY_PACKAGE: usize = 4;
/// Default maximum total held identity-free external-tree Welcomes retained per account.
pub const DEFAULT_MAX_HELD_IDENTITY_FREE_PER_ACCOUNT: usize = 16;

/// Construct the partitioned lookup key stored in
/// `held_ratchet_tree_welcomes.transport_sender_hex` for an identity-free
/// (`kind 442`) Welcome targeting `key_package_ref`.
#[must_use]
pub fn identity_free_held_partition_key(key_package_ref: &[u8]) -> String {
    format!(
        "{IDENTITY_FREE_HELD_SENDER_PREFIX}{}",
        hex::encode(key_package_ref)
    )
}

/// Whether `transport_sender_hex` belongs to the isolated identity-free
/// (`kind 442`) held-delivery sub-bound partition.
#[must_use]
pub fn is_identity_free_held_partition(transport_sender_hex: &str) -> bool {
    transport_sender_hex.starts_with(IDENTITY_FREE_HELD_SENDER_PREFIX)
}

/// Origin category for a held or expired external-ratchet-tree Welcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldRatchetTreeWelcomeKind {
    External,
    Sibling,
    Rejoin,
}

impl HeldRatchetTreeWelcomeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Sibling => "sibling",
            Self::Rejoin => "rejoin",
        }
    }
}

impl FromStr for HeldRatchetTreeWelcomeKind {
    type Err = StorageError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "external" => Ok(Self::External),
            "sibling" => Ok(Self::Sibling),
            "rejoin" => Ok(Self::Rejoin),
            other => Err(StorageError::Serialization(format!(
                "unknown held ratchet tree welcome kind: {other}"
            ))),
        }
    }
}

/// Durable external-ratchet-tree delivery awaiting Blossom fetch and
/// cryptographic verification before consuming any KeyPackage or joining.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldRatchetTreeWelcome {
    pub delivery_id_hex: String,
    pub kind: HeldRatchetTreeWelcomeKind,
    pub transport_sender_hex: String,
    pub blob_sha256_hex: String,
    pub blob_size: u32,
    pub available_until: u64,
    pub received_at: u64,
    pub next_attempt_at: u64,
    pub attempts: u32,
    pub payload_json: String,
    #[serde(default)]
    pub awaiting_consent: bool,
}

/// Counts of older held deliveries evicted under R10 per-sender and
/// per-account budgets when accepting a new held delivery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldRatchetTreeUpsertOutcome {
    pub inserted_or_updated: bool,
    pub evicted_sender: usize,
    pub evicted_account: usize,
}

/// Durable expired-invite notice emitted when a held external-tree delivery
/// outlives `available_until` without succeeding (Decision 7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiredRatchetTreeInvite {
    pub delivery_id_hex: String,
    pub kind: HeldRatchetTreeWelcomeKind,
    pub transport_sender_hex: String,
    pub available_until: u64,
    pub expired_at: u64,
    pub dismissed: bool,
}

fn decode_held_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<StorageResult<HeldRatchetTreeWelcome>> {
    let delivery_id_hex: String = row.get(0)?;
    let kind_str: String = row.get(1)?;
    let transport_sender_hex: String = row.get(2)?;
    let blob_sha256_hex: String = row.get(3)?;
    let blob_size_i64: i64 = row.get(4)?;
    let available_until_i64: i64 = row.get(5)?;
    let received_at_i64: i64 = row.get(6)?;
    let next_attempt_at_i64: i64 = row.get(7)?;
    let attempts_i64: i64 = row.get(8)?;
    let payload_json: String = row.get(9)?;
    let awaiting_consent_i64: i64 = row.get(10)?;
    Ok((|| {
        let blob_size = u32::try_from(i64_to_u64(blob_size_i64)?).map_err(|_| {
            StorageError::Serialization("held ratchet tree blob_size overflow".into())
        })?;
        let attempts = u32::try_from(i64_to_u64(attempts_i64)?).map_err(|_| {
            StorageError::Serialization("held ratchet tree attempts overflow".into())
        })?;
        Ok(HeldRatchetTreeWelcome {
            delivery_id_hex,
            kind: kind_str.parse()?,
            transport_sender_hex,
            blob_sha256_hex,
            blob_size,
            available_until: i64_to_u64(available_until_i64)?,
            received_at: i64_to_u64(received_at_i64)?,
            next_attempt_at: i64_to_u64(next_attempt_at_i64)?,
            attempts,
            payload_json,
            awaiting_consent: awaiting_consent_i64 != 0,
        })
    })())
}

fn decode_expired_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<StorageResult<ExpiredRatchetTreeInvite>> {
    let delivery_id_hex: String = row.get(0)?;
    let kind_str: String = row.get(1)?;
    let transport_sender_hex: String = row.get(2)?;
    let available_until_i64: i64 = row.get(3)?;
    let expired_at_i64: i64 = row.get(4)?;
    let dismissed_i64: i64 = row.get(5)?;
    Ok((|| {
        Ok(ExpiredRatchetTreeInvite {
            delivery_id_hex,
            kind: kind_str.parse()?,
            transport_sender_hex,
            available_until: i64_to_u64(available_until_i64)?,
            expired_at: i64_to_u64(expired_at_i64)?,
            dismissed: dismissed_i64 != 0,
        })
    })())
}

impl SqliteAppStorage {
    /// Store a newly held external-ratchet-tree Welcome while enforcing R10
    /// per-bucket (`sender` or `kp:<ref>`) and per-account-partition held caps
    /// by evicting the oldest entries first. Does not overwrite an already-held
    /// delivery with the same id.
    ///
    /// Identity-free (`kind 442`, `"kp:<ref>"`) entries are automatically
    /// partitioned from sender-identified deliveries so a flood of forged
    /// `kind 442` deliveries cannot evict sender-identified deliveries.
    pub fn upsert_held_ratchet_tree_welcome(
        &self,
        row: &HeldRatchetTreeWelcome,
        max_per_bucket: usize,
        max_per_account: usize,
    ) -> StorageResult<HeldRatchetTreeUpsertOutcome> {
        let identity_free = is_identity_free_held_partition(&row.transport_sender_hex);
        self.upsert_held_ratchet_tree_welcome_in_partition(
            row,
            max_per_bucket,
            max_per_account,
            identity_free,
        )
    }

    fn upsert_held_ratchet_tree_welcome_in_partition(
        &self,
        row: &HeldRatchetTreeWelcome,
        max_per_bucket: usize,
        max_per_account_partition: usize,
        identity_free_partition: bool,
    ) -> StorageResult<HeldRatchetTreeUpsertOutcome> {
        if max_per_bucket == 0 || max_per_account_partition == 0 {
            return Ok(HeldRatchetTreeUpsertOutcome::default());
        }
        self.with_transaction(|| {
            let conn = self.lock()?;
            let existing_awaiting_consent: Option<i64> = conn
                .query_row_cached(
                    "SELECT awaiting_consent FROM held_ratchet_tree_welcomes WHERE delivery_id_hex = ?1",
                    params![&row.delivery_id_hex],
                    |r| r.get(0),
                )
                .optional()
                .storage()?;
            if let Some(existing_consent) = existing_awaiting_consent {
                if existing_consent != 0 && !row.awaiting_consent {
                    conn.execute_cached(
                        "UPDATE held_ratchet_tree_welcomes
                         SET awaiting_consent = 0, next_attempt_at = ?2, payload_json = ?3
                         WHERE delivery_id_hex = ?1",
                        params![
                            &row.delivery_id_hex,
                            u64_to_i64(row.next_attempt_at)?,
                            &row.payload_json,
                        ],
                    )
                    .storage()?;
                    return Ok(HeldRatchetTreeUpsertOutcome {
                        inserted_or_updated: true,
                        evicted_sender: 0,
                        evicted_account: 0,
                    });
                }
                return Ok(HeldRatchetTreeUpsertOutcome::default());
            }

            conn.execute_cached(
                "INSERT INTO held_ratchet_tree_welcomes (
                    delivery_id_hex, kind, transport_sender_hex, blob_sha256_hex,
                    blob_size, available_until, received_at, next_attempt_at,
                    attempts, payload_json, awaiting_consent
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    row.delivery_id_hex,
                    row.kind.as_str(),
                    row.transport_sender_hex,
                    row.blob_sha256_hex,
                    u64_to_i64(u64::from(row.blob_size))?,
                    u64_to_i64(row.available_until)?,
                    u64_to_i64(row.received_at)?,
                    u64_to_i64(row.next_attempt_at)?,
                    u64_to_i64(u64::from(row.attempts))?,
                    row.payload_json,
                    i64::from(u8::from(row.awaiting_consent)),
                ],
            )
            .storage()?;

            let sender_count: usize = usize::try_from(i64_to_u64(
                conn.query_row_cached(
                    "SELECT COUNT(*) FROM held_ratchet_tree_welcomes
                     WHERE transport_sender_hex = ?1",
                    params![&row.transport_sender_hex],
                    |r| r.get::<_, i64>(0),
                )
                .storage()?,
            )?)
            .map_err(|_| StorageError::Serialization("sender count overflow".into()))?;

            let mut evicted_sender = 0usize;
            if sender_count > max_per_bucket {
                let excess = sender_count - max_per_bucket;
                evicted_sender = conn
                    .execute_cached(
                        "DELETE FROM held_ratchet_tree_welcomes
                         WHERE delivery_id_hex IN (
                             SELECT delivery_id_hex FROM held_ratchet_tree_welcomes
                             WHERE transport_sender_hex = ?1 AND delivery_id_hex != ?2
                             ORDER BY received_at ASC, delivery_id_hex ASC
                             LIMIT ?3
                         )",
                        params![
                            &row.transport_sender_hex,
                            &row.delivery_id_hex,
                            usize_to_i64(excess)?,
                        ],
                    )
                    .storage()?;
            }

            let (count_sql, evict_sql) = if identity_free_partition {
                (
                    "SELECT COUNT(*) FROM held_ratchet_tree_welcomes
                     WHERE transport_sender_hex GLOB 'kp:*'",
                    "DELETE FROM held_ratchet_tree_welcomes
                     WHERE delivery_id_hex IN (
                         SELECT delivery_id_hex FROM held_ratchet_tree_welcomes
                         WHERE transport_sender_hex GLOB 'kp:*' AND delivery_id_hex != ?1
                         ORDER BY received_at ASC, delivery_id_hex ASC
                         LIMIT ?2
                     )",
                )
            } else {
                (
                    "SELECT COUNT(*) FROM held_ratchet_tree_welcomes
                     WHERE transport_sender_hex NOT GLOB 'kp:*'",
                    "DELETE FROM held_ratchet_tree_welcomes
                     WHERE delivery_id_hex IN (
                         SELECT delivery_id_hex FROM held_ratchet_tree_welcomes
                         WHERE transport_sender_hex NOT GLOB 'kp:*' AND delivery_id_hex != ?1
                         ORDER BY received_at ASC, delivery_id_hex ASC
                         LIMIT ?2
                     )",
                )
            };

            let partition_count: usize = usize::try_from(i64_to_u64(
                conn.query_row_cached(count_sql, [], |r| r.get::<_, i64>(0))
                    .storage()?,
            )?)
            .map_err(|_| StorageError::Serialization("account held count overflow".into()))?;

            let mut evicted_account = 0usize;
            if partition_count > max_per_account_partition {
                let excess = partition_count - max_per_account_partition;
                evicted_account = conn
                    .execute_cached(
                        evict_sql,
                        params![&row.delivery_id_hex, usize_to_i64(excess)?],
                    )
                    .storage()?;
            }

            Ok(HeldRatchetTreeUpsertOutcome {
                inserted_or_updated: true,
                evicted_sender,
                evicted_account,
            })
        })
    }

    /// Look up one held external-ratchet-tree Welcome by delivery id.
    pub fn get_held_ratchet_tree_welcome(
        &self,
        delivery_id_hex: &str,
    ) -> StorageResult<Option<HeldRatchetTreeWelcome>> {
        let conn = self.lock()?;
        let row = conn
            .query_row_cached(
                "SELECT delivery_id_hex, kind, transport_sender_hex, blob_sha256_hex,
                        blob_size, available_until, received_at, next_attempt_at,
                        attempts, payload_json, awaiting_consent
                 FROM held_ratchet_tree_welcomes
                 WHERE delivery_id_hex = ?1",
                params![delivery_id_hex],
                decode_held_row,
            )
            .optional()
            .storage()?;
        row.transpose()
    }

    /// Return every held external-ratchet-tree Welcome ordered by due time,
    /// receipt time, then delivery id.
    pub fn list_held_ratchet_tree_welcomes(&self) -> StorageResult<Vec<HeldRatchetTreeWelcome>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT delivery_id_hex, kind, transport_sender_hex, blob_sha256_hex,
                        blob_size, available_until, received_at, next_attempt_at,
                        attempts, payload_json, awaiting_consent
                 FROM held_ratchet_tree_welcomes
                 ORDER BY next_attempt_at ASC, received_at ASC, delivery_id_hex ASC",
            )
            .storage()?;
        let rows = stmt
            .query_map([], decode_held_row)
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter().collect()
    }

    /// Return held external-ratchet-tree Welcomes awaiting explicit user consent,
    /// oldest first.
    pub fn list_consent_pending_ratchet_tree_welcomes(
        &self,
    ) -> StorageResult<Vec<HeldRatchetTreeWelcome>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT delivery_id_hex, kind, transport_sender_hex, blob_sha256_hex,
                        blob_size, available_until, received_at, next_attempt_at,
                        attempts, payload_json, awaiting_consent
                 FROM held_ratchet_tree_welcomes
                 WHERE awaiting_consent = 1
                 ORDER BY received_at ASC, delivery_id_hex ASC",
            )
            .storage()?;
        let rows = stmt
            .query_map([], decode_held_row)
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter().collect()
    }

    /// Transition a held delivery into or out of `awaiting_consent`, optionally
    /// updating its stored payload JSON.
    pub fn set_held_ratchet_tree_awaiting_consent(
        &self,
        delivery_id_hex: &str,
        awaiting_consent: bool,
        payload_json: Option<&str>,
    ) -> StorageResult<bool> {
        let updated = match payload_json {
            Some(payload) => self
                .lock()?
                .execute_cached(
                    "UPDATE held_ratchet_tree_welcomes
                     SET awaiting_consent = ?2, payload_json = ?3
                     WHERE delivery_id_hex = ?1",
                    params![
                        delivery_id_hex,
                        i64::from(u8::from(awaiting_consent)),
                        payload
                    ],
                )
                .storage()?,
            None => self
                .lock()?
                .execute_cached(
                    "UPDATE held_ratchet_tree_welcomes
                     SET awaiting_consent = ?2
                     WHERE delivery_id_hex = ?1",
                    params![delivery_id_hex, i64::from(u8::from(awaiting_consent))],
                )
                .storage()?,
        };
        Ok(updated > 0)
    }

    /// Return up to `limit` automatic-fetch held deliveries whose `next_attempt_at <= now`.
    pub fn due_held_ratchet_tree_welcomes(
        &self,
        now: u64,
        limit: usize,
    ) -> StorageResult<Vec<HeldRatchetTreeWelcome>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT delivery_id_hex, kind, transport_sender_hex, blob_sha256_hex,
                        blob_size, available_until, received_at, next_attempt_at,
                        attempts, payload_json, awaiting_consent
                 FROM held_ratchet_tree_welcomes
                 WHERE awaiting_consent = 0 AND next_attempt_at <= ?1
                 ORDER BY next_attempt_at ASC, received_at ASC, delivery_id_hex ASC
                 LIMIT ?2",
            )
            .storage()?;
        let rows = stmt
            .query_map(
                params![u64_to_i64(now)?, usize_to_i64(limit)?],
                decode_held_row,
            )
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter().collect()
    }

    /// Earliest unix-second timestamp at which an automatic-fetch held
    /// external-ratchet-tree delivery is next due for retry or expiry cleanup.
    pub fn held_ratchet_tree_next_due(&self) -> StorageResult<Option<u64>> {
        let conn = self.lock()?;
        let next: Option<i64> = conn
            .query_row_cached(
                "SELECT MIN(next_attempt_at) FROM held_ratchet_tree_welcomes
                 WHERE awaiting_consent = 0",
                [],
                |row| row.get(0),
            )
            .storage()?;
        next.map(i64_to_u64).transpose()
    }

    /// Earliest unix-second timestamp at which an automatic-fetch held
    /// external-ratchet-tree delivery not in `excluded` is next due for retry
    /// or expiry cleanup.
    pub fn held_ratchet_tree_next_due_excluding(
        &self,
        excluded: &std::collections::HashSet<String>,
    ) -> StorageResult<Option<u64>> {
        if excluded.is_empty() {
            return self.held_ratchet_tree_next_due();
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT delivery_id_hex, next_attempt_at
                 FROM held_ratchet_tree_welcomes
                 WHERE awaiting_consent = 0
                 ORDER BY next_attempt_at ASC",
            )
            .storage()?;
        let mut rows = stmt.query([]).storage()?;
        while let Some(row) = rows.next().storage()? {
            let id: String = row.get(0).storage()?;
            if excluded.contains(&id) {
                continue;
            }
            let next_i64: i64 = row.get(1).storage()?;
            return Ok(Some(i64_to_u64(next_i64)?));
        }
        Ok(None)
    }

    /// Update attempt counter and next retry timestamp after a failed fetch or
    /// rate-limit deferral.
    pub fn record_held_ratchet_tree_attempt(
        &self,
        delivery_id_hex: &str,
        attempts: u32,
        next_attempt_at: u64,
    ) -> StorageResult<bool> {
        let updated = self
            .lock()?
            .execute_cached(
                "UPDATE held_ratchet_tree_welcomes
                 SET attempts = ?2, next_attempt_at = ?3
                 WHERE delivery_id_hex = ?1",
                params![
                    delivery_id_hex,
                    u64_to_i64(u64::from(attempts))?,
                    u64_to_i64(next_attempt_at)?,
                ],
            )
            .storage()?;
        Ok(updated > 0)
    }

    /// Remove a held delivery once joined, rejected, expired, or withdrawn.
    pub fn delete_held_ratchet_tree_welcome(&self, delivery_id_hex: &str) -> StorageResult<bool> {
        let deleted = self
            .lock()?
            .execute_cached(
                "DELETE FROM held_ratchet_tree_welcomes WHERE delivery_id_hex = ?1",
                params![delivery_id_hex],
            )
            .storage()?;
        Ok(deleted > 0)
    }

    /// Look up cached encrypted blob bytes by SHA-256 hex and bump its LRU
    /// access timestamp when found.
    pub fn get_ratchet_tree_blob(
        &self,
        blob_sha256_hex: &str,
        now: u64,
    ) -> StorageResult<Option<Vec<u8>>> {
        self.with_transaction(|| {
            let conn = self.lock()?;
            let bytes: Option<Vec<u8>> = conn
                .query_row_cached(
                    "SELECT blob_bytes FROM ratchet_tree_blobs WHERE blob_sha256_hex = ?1",
                    params![blob_sha256_hex],
                    |row| row.get(0),
                )
                .optional()
                .storage()?;
            if bytes.is_some() {
                conn.execute_cached(
                    "UPDATE ratchet_tree_blobs
                     SET last_used_at = MAX(last_used_at, ?2)
                     WHERE blob_sha256_hex = ?1",
                    params![blob_sha256_hex, u64_to_i64(now)?],
                )
                .storage()?;
            }
            Ok(bytes)
        })
    }

    /// Cache a SHA-256-verified encrypted ratchet-tree blob, evicting the
    /// least-recently-used entries until total cached bytes fit within
    /// `max_total_bytes`. Returns the number of evicted blobs.
    pub fn put_ratchet_tree_blob(
        &self,
        blob_sha256_hex: &str,
        blob_bytes: &[u8],
        now: u64,
        max_total_bytes: u64,
    ) -> StorageResult<usize> {
        if blob_bytes.len() < 64 {
            return Err(StorageError::Serialization(
                "ratchet tree blob smaller than 64 bytes".into(),
            ));
        }
        let blob_size = u64::try_from(blob_bytes.len())
            .map_err(|_| StorageError::Serialization("ratchet tree blob size overflow".into()))?;
        if blob_size > max_total_bytes {
            return Ok(0);
        }
        let now_i64 = u64_to_i64(now)?;
        let size_i64 = u64_to_i64(blob_size)?;
        self.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "INSERT INTO ratchet_tree_blobs (
                    blob_sha256_hex, blob_size, blob_bytes, cached_at, last_used_at
                 ) VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT(blob_sha256_hex) DO UPDATE SET
                    blob_size = excluded.blob_size,
                    blob_bytes = excluded.blob_bytes,
                    cached_at = excluded.cached_at,
                    last_used_at = excluded.last_used_at",
                params![blob_sha256_hex, size_i64, blob_bytes, now_i64],
            )
            .storage()?;

            let mut evicted = 0usize;
            loop {
                let total_bytes: i64 = conn
                    .query_row_cached(
                        "SELECT COALESCE(SUM(blob_size), 0) FROM ratchet_tree_blobs",
                        [],
                        |row| row.get(0),
                    )
                    .storage()?;
                if i64_to_u64(total_bytes)? <= max_total_bytes {
                    break;
                }
                let deleted = conn
                    .execute_cached(
                        "DELETE FROM ratchet_tree_blobs
                         WHERE blob_sha256_hex = (
                             SELECT blob_sha256_hex FROM ratchet_tree_blobs
                             WHERE blob_sha256_hex != ?1
                             ORDER BY last_used_at ASC, cached_at ASC, blob_sha256_hex ASC
                             LIMIT 1
                         )",
                        params![blob_sha256_hex],
                    )
                    .storage()?;
                if deleted == 0 {
                    break;
                }
                evicted += deleted;
            }
            Ok(evicted)
        })
    }

    /// Remove a cached blob (for instance if a re-check detects local corruption).
    pub fn delete_ratchet_tree_blob(&self, blob_sha256_hex: &str) -> StorageResult<bool> {
        let deleted = self
            .lock()?
            .execute_cached(
                "DELETE FROM ratchet_tree_blobs WHERE blob_sha256_hex = ?1",
                params![blob_sha256_hex],
            )
            .storage()?;
        Ok(deleted > 0)
    }

    /// Atomically move a held sibling delivery from `held_ratchet_tree_welcomes`
    /// into `sibling_welcomes_received` inside one SQLite transaction.
    ///
    /// Returns `Ok(true)` once the destination holds the sibling Welcome and the
    /// held row is deleted; returns `Ok(false)` (leaving the held row intact) if
    /// `sibling_welcomes_received` is full with no held rows to evict; and
    /// propagates errors while rolling back so no pending Welcome is lost.
    pub fn transfer_held_ratchet_tree_to_sibling_stash(
        &self,
        delivery_id_hex: &str,
        welcome: &crate::app::sibling_welcomes::StashedSiblingWelcome,
    ) -> StorageResult<bool> {
        use crate::app::sibling_welcomes::{StashSiblingOutcome, stash_sibling_welcome_on_conn};
        use crate::base::connection::canonical_group_id_hex_opt;

        self.with_transaction(|| {
            let conn = self.lock()?;
            match stash_sibling_welcome_on_conn(&conn, welcome)? {
                StashSiblingOutcome::Inserted => {}
                StashSiblingOutcome::AlreadyPresent => {
                    if let Some(group_hex) =
                        canonical_group_id_hex_opt(welcome.held_group_id_hex.as_deref())
                    {
                        conn.execute_cached(
                            "UPDATE sibling_welcomes_received
                             SET held_group_id_hex = ?2
                             WHERE message_id_hex = ?1",
                            params![welcome.message_id_hex, group_hex.as_ref()],
                        )
                        .storage()?;
                    }
                }
                StashSiblingOutcome::FullUnheld => return Ok(false),
            }
            conn.execute_cached(
                "DELETE FROM held_ratchet_tree_welcomes WHERE delivery_id_hex = ?1",
                params![delivery_id_hex],
            )
            .storage()?;
            Ok(true)
        })
    }

    /// Record a Decision 7 expired-invite notice idempotently while bounding
    /// table growth by age, per sender, and per account (`dismissed` tombstones
    /// are evicted before active notices). Duplicate inserts never resurrect a
    /// dismissed notice.
    pub fn record_expired_ratchet_tree_invite(
        &self,
        notice: &ExpiredRatchetTreeInvite,
        max_per_sender: usize,
        max_per_account: usize,
        max_age_secs: u64,
    ) -> StorageResult<bool> {
        if max_per_sender == 0 || max_per_account == 0 {
            return Ok(false);
        }
        let cutoff = notice.expired_at.saturating_sub(max_age_secs);
        self.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "DELETE FROM expired_ratchet_tree_invites WHERE expired_at < ?1",
                params![u64_to_i64(cutoff)?],
            )
            .storage()?;

            let exists: bool = conn
                .query_row_cached(
                    "SELECT EXISTS(
                        SELECT 1 FROM expired_ratchet_tree_invites WHERE delivery_id_hex = ?1
                    )",
                    params![notice.delivery_id_hex],
                    |row| row.get(0),
                )
                .storage()?;
            if exists {
                return Ok(false);
            }

            let sender_count = i64_to_u64(
                conn.query_row_cached(
                    "SELECT COUNT(*) FROM expired_ratchet_tree_invites
                     WHERE transport_sender_hex = ?1",
                    params![notice.transport_sender_hex],
                    |row| row.get::<_, i64>(0),
                )
                .storage()?,
            )?;
            if sender_count >= max_per_sender as u64 {
                let to_evict = sender_count - max_per_sender as u64 + 1;
                conn.execute_cached(
                    "DELETE FROM expired_ratchet_tree_invites
                     WHERE delivery_id_hex IN (
                         SELECT delivery_id_hex FROM expired_ratchet_tree_invites
                         WHERE transport_sender_hex = ?1
                         ORDER BY dismissed DESC, expired_at ASC, delivery_id_hex ASC
                         LIMIT ?2
                     )",
                    params![notice.transport_sender_hex, u64_to_i64(to_evict)?],
                )
                .storage()?;
            }

            let account_count = i64_to_u64(
                conn.query_row_cached(
                    "SELECT COUNT(*) FROM expired_ratchet_tree_invites",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .storage()?,
            )?;
            if account_count >= max_per_account as u64 {
                let to_evict = account_count - max_per_account as u64 + 1;
                conn.execute_cached(
                    "DELETE FROM expired_ratchet_tree_invites
                     WHERE delivery_id_hex IN (
                         SELECT delivery_id_hex FROM expired_ratchet_tree_invites
                         ORDER BY dismissed DESC, expired_at ASC, delivery_id_hex ASC
                         LIMIT ?1
                     )",
                    params![u64_to_i64(to_evict)?],
                )
                .storage()?;
            }

            let inserted = conn
                .execute_cached(
                    "INSERT INTO expired_ratchet_tree_invites (
                        delivery_id_hex, kind, transport_sender_hex, available_until,
                        expired_at, dismissed
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        notice.delivery_id_hex,
                        notice.kind.as_str(),
                        notice.transport_sender_hex,
                        u64_to_i64(notice.available_until)?,
                        u64_to_i64(notice.expired_at)?,
                        i64::from(u8::from(notice.dismissed)),
                    ],
                )
                .storage()?;
            Ok(inserted > 0)
        })
    }

    /// Prune Decision 7 expired-invite notices older than `cutoff_unix`.
    pub fn prune_expired_ratchet_tree_invites(&self, cutoff_unix: u64) -> StorageResult<usize> {
        let deleted = self
            .lock()?
            .execute_cached(
                "DELETE FROM expired_ratchet_tree_invites WHERE expired_at < ?1",
                params![u64_to_i64(cutoff_unix)?],
            )
            .storage()?;
        Ok(deleted)
    }

    /// List Decision 7 expired-invite notices, oldest first.
    pub fn list_expired_ratchet_tree_invites(
        &self,
        include_dismissed: bool,
    ) -> StorageResult<Vec<ExpiredRatchetTreeInvite>> {
        let conn = self.lock()?;
        let sql = if include_dismissed {
            "SELECT delivery_id_hex, kind, transport_sender_hex, available_until,
                    expired_at, dismissed
             FROM expired_ratchet_tree_invites
             ORDER BY expired_at ASC, delivery_id_hex ASC"
        } else {
            "SELECT delivery_id_hex, kind, transport_sender_hex, available_until,
                    expired_at, dismissed
             FROM expired_ratchet_tree_invites
             WHERE dismissed = 0
             ORDER BY expired_at ASC, delivery_id_hex ASC"
        };
        let mut stmt = conn.prepare_cached(sql).storage()?;
        let rows = stmt
            .query_map([], decode_expired_row)
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter().collect()
    }

    /// Dismiss one Decision 7 expired-invite notice.
    pub fn dismiss_expired_ratchet_tree_invite(
        &self,
        delivery_id_hex: &str,
    ) -> StorageResult<bool> {
        let updated = self
            .lock()?
            .execute_cached(
                "UPDATE expired_ratchet_tree_invites SET dismissed = 1 WHERE delivery_id_hex = ?1",
                params![delivery_id_hex],
            )
            .storage()?;
        Ok(updated > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DeviceGroupMovePhase, DeviceGroupMoveRecord, DeviceGroupRecord, DeviceGroupTrust,
        FirstTrustedRoster, SqlCipherKey, SqliteAccountStorage,
    };
    use cgka_traits::GroupId;
    use cgka_traits::app_components::{DeviceEntryV1, DeviceRosterV1};
    use cgka_traits::storage::{
        DeviceGroupWelcomeExpectation, DeviceGroupWelcomeStorage as _, GroupStorage as _,
    };

    fn held_row(
        id: usize,
        sender: &str,
        received_at: u64,
        next_attempt_at: u64,
        kind: HeldRatchetTreeWelcomeKind,
    ) -> HeldRatchetTreeWelcome {
        HeldRatchetTreeWelcome {
            delivery_id_hex: format!("{id:064x}"),
            kind,
            transport_sender_hex: sender.to_owned(),
            blob_sha256_hex: format!("{:064x}", id + 1),
            blob_size: 128,
            available_until: 10_000,
            received_at,
            next_attempt_at,
            attempts: 0,
            payload_json: format!("{{\"id\":{id}}}"),
            awaiting_consent: false,
        }
    }

    #[test]
    fn held_ratchet_tree_welcomes_evict_oldest_per_sender_and_account_and_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held_ratchet.sqlite");
        let key = SqlCipherKey::raw([9; 32]);
        let alice = "aa".repeat(32);
        let bob = "bb".repeat(32);

        {
            let store = SqliteAccountStorage::open_encrypted(&path, &key)
                .unwrap()
                .app_storage();

            // Per-sender limit = 2, per-account limit = 3.
            let a1 = held_row(1, &alice, 10, 50, HeldRatchetTreeWelcomeKind::External);
            let a2 = held_row(2, &alice, 20, 40, HeldRatchetTreeWelcomeKind::External);
            let a3 = held_row(3, &alice, 30, 30, HeldRatchetTreeWelcomeKind::Sibling);
            assert!(
                store
                    .upsert_held_ratchet_tree_welcome(&a1, 2, 3)
                    .unwrap()
                    .inserted_or_updated
            );
            // Duplicate insert does not modify or evict.
            assert!(
                !store
                    .upsert_held_ratchet_tree_welcome(&a1, 2, 3)
                    .unwrap()
                    .inserted_or_updated
            );
            assert!(
                store
                    .upsert_held_ratchet_tree_welcome(&a2, 2, 3)
                    .unwrap()
                    .inserted_or_updated
            );
            let third = store.upsert_held_ratchet_tree_welcome(&a3, 2, 3).unwrap();
            assert!(third.inserted_or_updated);
            assert_eq!(third.evicted_sender, 1);
            assert_eq!(third.evicted_account, 0);

            // Adding two from bob reaches 4 -> account cap 3 evicts oldest overall (a2).
            let b1 = held_row(4, &bob, 40, 20, HeldRatchetTreeWelcomeKind::External);
            let b2 = held_row(5, &bob, 50, 10, HeldRatchetTreeWelcomeKind::Rejoin);
            assert!(
                store
                    .upsert_held_ratchet_tree_welcome(&b1, 2, 3)
                    .unwrap()
                    .inserted_or_updated
            );
            let fifth = store.upsert_held_ratchet_tree_welcome(&b2, 2, 3).unwrap();
            assert_eq!(fifth.evicted_sender, 0);
            assert_eq!(fifth.evicted_account, 1);

            let kept_ids: Vec<_> = store
                .list_held_ratchet_tree_welcomes()
                .unwrap()
                .into_iter()
                .map(|r| r.delivery_id_hex)
                .collect();
            assert_eq!(
                kept_ids,
                vec![
                    b2.delivery_id_hex.clone(),
                    b1.delivery_id_hex,
                    a3.delivery_id_hex
                ]
            );
            assert_eq!(store.held_ratchet_tree_next_due().unwrap(), Some(10));
            assert_eq!(
                store.due_held_ratchet_tree_welcomes(20, 10).unwrap().len(),
                2
            );
            assert!(
                store
                    .record_held_ratchet_tree_attempt(&b2.delivery_id_hex, 2, 99)
                    .unwrap()
            );
            assert_eq!(store.held_ratchet_tree_next_due().unwrap(), Some(20));
        }

        let reopened = SqliteAccountStorage::open_encrypted(&path, &key)
            .unwrap()
            .app_storage();
        let row5 = reopened
            .get_held_ratchet_tree_welcome(&format!("{:064x}", 5))
            .unwrap()
            .unwrap();
        assert_eq!(row5.attempts, 2);
        assert_eq!(row5.next_attempt_at, 99);
        assert_eq!(row5.kind, HeldRatchetTreeWelcomeKind::Rejoin);
        assert!(
            reopened
                .delete_held_ratchet_tree_welcome(&row5.delivery_id_hex)
                .unwrap()
        );
        assert!(
            reopened
                .get_held_ratchet_tree_welcome(&row5.delivery_id_hex)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn blob_cache_evicts_lru_and_expired_notices_stay_idempotent_until_dismissed() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let h1 = "11".repeat(32);
        let h2 = "22".repeat(32);
        let h3 = "33".repeat(32);
        let b1 = vec![0x11; 64];
        let b2 = vec![0x22; 64];
        let b3 = vec![0x33; 64];

        // Cap = 128 bytes: insert b1 (t=10), b2 (t=20), touch b1 at t=30 -> b2 becomes LRU!
        assert_eq!(store.put_ratchet_tree_blob(&h1, &b1, 10, 128).unwrap(), 0);
        assert_eq!(store.put_ratchet_tree_blob(&h2, &b2, 20, 128).unwrap(), 0);
        assert_eq!(
            store.get_ratchet_tree_blob(&h1, 30).unwrap(),
            Some(b1.clone())
        );
        assert_eq!(store.put_ratchet_tree_blob(&h3, &b3, 40, 128).unwrap(), 1);
        assert_eq!(store.get_ratchet_tree_blob(&h1, 41).unwrap(), Some(b1));
        assert_eq!(store.get_ratchet_tree_blob(&h2, 41).unwrap(), None);
        assert_eq!(store.get_ratchet_tree_blob(&h3, 41).unwrap(), Some(b3));
        assert!(store.delete_ratchet_tree_blob(&h1).unwrap());
        assert_eq!(store.get_ratchet_tree_blob(&h1, 42).unwrap(), None);

        // Over-cap blob is skipped without evicting existing entries.
        assert_eq!(
            store
                .put_ratchet_tree_blob(&h2, &[0x99; 200], 50, 128)
                .unwrap(),
            0
        );

        let notice = ExpiredRatchetTreeInvite {
            delivery_id_hex: "aa".repeat(32),
            kind: HeldRatchetTreeWelcomeKind::External,
            transport_sender_hex: "cc".repeat(32),
            available_until: 500,
            expired_at: 850,
            dismissed: false,
        };
        assert!(
            store
                .record_expired_ratchet_tree_invite(&notice, 8, 64, 30 * 86_400)
                .unwrap()
        );
        assert!(
            !store
                .record_expired_ratchet_tree_invite(&notice, 8, 64, 30 * 86_400)
                .unwrap()
        );
        assert_eq!(
            store.list_expired_ratchet_tree_invites(false).unwrap(),
            vec![notice.clone()]
        );
        assert!(
            store
                .dismiss_expired_ratchet_tree_invite(&notice.delivery_id_hex)
                .unwrap()
        );
        assert!(
            store
                .list_expired_ratchet_tree_invites(false)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.list_expired_ratchet_tree_invites(true).unwrap().len(),
            1
        );
        // Re-recording the same delivery does not resurrect a dismissed notice.
        assert!(
            !store
                .record_expired_ratchet_tree_invite(&notice, 8, 64, 30 * 86_400)
                .unwrap()
        );
        assert!(
            store
                .list_expired_ratchet_tree_invites(false)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn atomic_transfer_preserves_held_row_on_full_stash_and_sqlite_abort() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("atomic_sibling_transfer.sqlite");
        let key = SqlCipherKey::raw([11; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key)
            .unwrap()
            .app_storage();

        let held = held_row(
            1,
            &"aa".repeat(32),
            100,
            100,
            HeldRatchetTreeWelcomeKind::Sibling,
        );
        store
            .upsert_held_ratchet_tree_welcome(&held, 8, 64)
            .unwrap();

        let stash_entry = crate::StashedSiblingWelcome {
            message_id_hex: held.delivery_id_hex.clone(),
            content: vec![4, 1, 2, 3],
            created_at: 99,
            received_at: 100,
            held_group_id_hex: Some("bb".repeat(16)),
        };

        // Case 1: Inject a SQLite INSERT failure via trigger and verify held row survives.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_sibling_insert
                 BEFORE INSERT ON sibling_welcomes_received
                 BEGIN
                     SELECT RAISE(ABORT, 'injected stash insert failure');
                 END;",
            )
            .unwrap();
        assert!(
            store
                .transfer_held_ratchet_tree_to_sibling_stash(&held.delivery_id_hex, &stash_entry)
                .is_err()
        );
        assert_eq!(store.list_held_ratchet_tree_welcomes().unwrap().len(), 1);
        assert!(store.stashed_sibling_welcomes().unwrap().is_empty());
        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_sibling_insert;")
            .unwrap();

        // Case 2: Happy atomic transfer moves row cleanly.
        assert!(
            store
                .transfer_held_ratchet_tree_to_sibling_stash(&held.delivery_id_hex, &stash_entry)
                .unwrap()
        );
        assert!(store.list_held_ratchet_tree_welcomes().unwrap().is_empty());
        assert_eq!(store.stashed_sibling_welcomes().unwrap(), vec![stash_entry]);

        // Case 3: Full stash with only unheld rows returns Ok(false) and preserves held row.
        for i in 10..73 {
            assert!(
                store
                    .stash_sibling_welcome(&crate::StashedSiblingWelcome {
                        message_id_hex: format!("{i:064x}"),
                        content: vec![1, 2, 3],
                        created_at: i as u64,
                        received_at: i as u64,
                        held_group_id_hex: None,
                    })
                    .unwrap()
            );
        }
        // Ensure held row still has only unheld entries in sibling stash (clear held_group_id on row 1).
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE sibling_welcomes_received SET held_group_id_hex = NULL",
                [],
            )
            .unwrap();
        let held2 = held_row(
            200,
            &"aa".repeat(32),
            200,
            200,
            HeldRatchetTreeWelcomeKind::Sibling,
        );
        store
            .upsert_held_ratchet_tree_welcome(&held2, 8, 64)
            .unwrap();
        let stash2 = crate::StashedSiblingWelcome {
            message_id_hex: held2.delivery_id_hex.clone(),
            content: vec![4, 5, 6],
            created_at: 200,
            received_at: 200,
            held_group_id_hex: Some("cc".repeat(16)),
        };
        assert!(
            !store
                .transfer_held_ratchet_tree_to_sibling_stash(&held2.delivery_id_hex, &stash2)
                .unwrap()
        );
        assert_eq!(store.list_held_ratchet_tree_welcomes().unwrap().len(), 1);
    }

    #[test]
    fn expired_ratchet_tree_invites_enforce_per_sender_account_and_age_bounds() {
        let store = SqliteAccountStorage::in_memory_for_test()
            .unwrap()
            .app_storage();
        let alice = "aa".repeat(32);
        let bob = "bb".repeat(32);
        let make = |id: usize, sender: &str, expired_at: u64| ExpiredRatchetTreeInvite {
            delivery_id_hex: format!("{id:064x}"),
            kind: HeldRatchetTreeWelcomeKind::External,
            transport_sender_hex: sender.to_owned(),
            available_until: expired_at,
            expired_at,
            dismissed: false,
        };

        // Per-sender cap = 2, per-account cap = 3, max_age = 100.
        assert!(
            store
                .record_expired_ratchet_tree_invite(&make(1, &alice, 100), 2, 3, 100)
                .unwrap()
        );
        assert!(
            store
                .record_expired_ratchet_tree_invite(&make(2, &alice, 110), 2, 3, 100)
                .unwrap()
        );
        assert!(
            store
                .dismiss_expired_ratchet_tree_invite(&format!("{:064x}", 2))
                .unwrap()
        );
        // Adding a 3rd from alice evicts dismissed row 2 before active row 1.
        assert!(
            store
                .record_expired_ratchet_tree_invite(&make(3, &alice, 120), 2, 3, 100)
                .unwrap()
        );
        let all = store.list_expired_ratchet_tree_invites(true).unwrap();
        assert_eq!(
            all.iter()
                .map(|r| r.delivery_id_hex.clone())
                .collect::<Vec<_>>(),
            vec![format!("{:064x}", 1), format!("{:064x}", 3)]
        );

        // Two from bob hit per-account cap 3, evicting oldest alice row 1.
        assert!(
            store
                .record_expired_ratchet_tree_invite(&make(4, &bob, 130), 2, 3, 100)
                .unwrap()
        );
        assert!(
            store
                .record_expired_ratchet_tree_invite(&make(5, &bob, 140), 2, 3, 100)
                .unwrap()
        );
        let all = store.list_expired_ratchet_tree_invites(true).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(
            all.iter()
                .map(|r| r.delivery_id_hex.clone())
                .collect::<Vec<_>>(),
            vec![
                format!("{:064x}", 3),
                format!("{:064x}", 4),
                format!("{:064x}", 5),
            ]
        );

        // Age pruning removes rows with expired_at < now - 100 when a newer notice arrives.
        assert!(
            store
                .record_expired_ratchet_tree_invite(&make(6, &bob, 235), 2, 3, 100)
                .unwrap()
        );
        let all = store.list_expired_ratchet_tree_invites(true).unwrap();
        assert_eq!(
            all.iter()
                .map(|r| r.delivery_id_hex.clone())
                .collect::<Vec<_>>(),
            vec![format!("{:064x}", 5), format!("{:064x}", 6)]
        );
    }

    #[test]
    fn sibling_wipe_and_device_group_move_clear_only_sibling_ratchet_rows() {
        let store = SqliteAccountStorage::in_memory_for_test().unwrap();
        let app = store.app_storage();

        let seed_rows = || {
            app.upsert_held_ratchet_tree_welcome(
                &held_row(
                    1,
                    &"aa".repeat(32),
                    10,
                    10,
                    HeldRatchetTreeWelcomeKind::Sibling,
                ),
                10,
                10,
            )
            .unwrap();
            app.upsert_held_ratchet_tree_welcome(
                &held_row(
                    2,
                    &"aa".repeat(32),
                    11,
                    11,
                    HeldRatchetTreeWelcomeKind::External,
                ),
                10,
                10,
            )
            .unwrap();
            app.record_expired_ratchet_tree_invite(
                &ExpiredRatchetTreeInvite {
                    delivery_id_hex: format!("{:064x}", 10),
                    kind: HeldRatchetTreeWelcomeKind::Sibling,
                    transport_sender_hex: "aa".repeat(32),
                    available_until: 1,
                    expired_at: 2,
                    dismissed: false,
                },
                8,
                64,
                30 * 86_400,
            )
            .unwrap();
            app.record_expired_ratchet_tree_invite(
                &ExpiredRatchetTreeInvite {
                    delivery_id_hex: format!("{:064x}", 11),
                    kind: HeldRatchetTreeWelcomeKind::External,
                    transport_sender_hex: "aa".repeat(32),
                    available_until: 1,
                    expired_at: 2,
                    dismissed: false,
                },
                8,
                64,
                30 * 86_400,
            )
            .unwrap();
        };

        // Case 1: forgetting an active trusted device group retires only sibling rows.
        seed_rows();
        let dg1 = GroupId::new(vec![1; 16]);
        let dg1_hex = hex::encode(dg1.as_slice());
        store
            .put_group(&crate::base::test_support::sample_group(dg1.clone(), 1, 0))
            .unwrap();
        app.insert_device_group(&DeviceGroupRecord {
            group_id_hex: dg1_hex.clone(),
            trust: DeviceGroupTrust::Creating,
            key_package_ref_hex: Some("01".into()),
            recorded_at: 1,
        })
        .unwrap();
        app.trust_device_group(
            &dg1_hex,
            DeviceGroupTrust::Creating,
            DeviceGroupTrust::Created,
            None,
            1,
            &FirstTrustedRoster {
                own: &[],
                roster: &[],
                now: 1,
            },
        )
        .unwrap();
        store
            .forget_group_local(&dg1, cgka_traits::Timestamp(100))
            .unwrap();
        assert_eq!(
            app.list_held_ratchet_tree_welcomes()
                .unwrap()
                .into_iter()
                .map(|r| r.kind)
                .collect::<Vec<_>>(),
            vec![HeldRatchetTreeWelcomeKind::External]
        );
        assert_eq!(
            app.list_expired_ratchet_tree_invites(false)
                .unwrap()
                .into_iter()
                .map(|r| r.kind)
                .collect::<Vec<_>>(),
            vec![HeldRatchetTreeWelcomeKind::External]
        );

        // Case 2: committing a device-group move clears only sibling rows.
        app.upsert_held_ratchet_tree_welcome(
            &held_row(
                21,
                &"bb".repeat(32),
                20,
                20,
                HeldRatchetTreeWelcomeKind::Sibling,
            ),
            10,
            10,
        )
        .unwrap();
        app.record_expired_ratchet_tree_invite(
            &ExpiredRatchetTreeInvite {
                delivery_id_hex: format!("{:064x}", 22),
                kind: HeldRatchetTreeWelcomeKind::Sibling,
                transport_sender_hex: "bb".repeat(32),
                available_until: 1,
                expired_at: 2,
                dismissed: false,
            },
            8,
            64,
            30 * 86_400,
        )
        .unwrap();
        let dg2 = GroupId::new(vec![2; 16]);
        let dg2_hex = hex::encode(dg2.as_slice());
        app.insert_device_group(&DeviceGroupRecord {
            group_id_hex: dg2_hex.clone(),
            trust: DeviceGroupTrust::Creating,
            key_package_ref_hex: Some("02".into()),
            recorded_at: 2,
        })
        .unwrap();
        app.trust_device_group(
            &dg2_hex,
            DeviceGroupTrust::Creating,
            DeviceGroupTrust::Created,
            None,
            2,
            &FirstTrustedRoster {
                own: &[],
                roster: &[],
                now: 2,
            },
        )
        .unwrap();
        let expected = DeviceGroupWelcomeExpectation {
            group_id: GroupId::new(vec![3; 16]),
            sender_signature_key: vec![3; 32],
            key_package_ref: vec![4; 32],
            expires_at: 600,
        };
        app.prepare_device_group_move(&expected, &[5; 32], 3)
            .unwrap();
        store
            .put_device_group_welcome_expectation(&expected)
            .unwrap();
        store
            .accept_device_group_welcome(&expected, cgka_traits::Timestamp(4))
            .unwrap();
        let movement: DeviceGroupMoveRecord =
            app.device_group_move(&expected.group_id).unwrap().unwrap();
        assert_eq!(movement.phase, DeviceGroupMovePhase::Joined);
        let roster = DeviceRosterV1 {
            devices: [([5; 32], DeviceEntryV1::default())].into(),
            ..Default::default()
        };
        assert!(
            store
                .commit_device_group_move_made(&movement, &roster, &roster, 5)
                .unwrap()
        );
        assert_eq!(
            app.list_held_ratchet_tree_welcomes()
                .unwrap()
                .into_iter()
                .map(|r| r.kind)
                .collect::<Vec<_>>(),
            vec![HeldRatchetTreeWelcomeKind::External]
        );
        assert_eq!(
            app.list_expired_ratchet_tree_invites(false)
                .unwrap()
                .into_iter()
                .map(|r| r.kind)
                .collect::<Vec<_>>(),
            vec![HeldRatchetTreeWelcomeKind::External]
        );
    }

    #[test]
    fn identity_free_held_sub_bound_isolates_floods_from_sender_identified_welcomes() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();

        // Fill two sender-identified held rows at full sender-identified cap (= 2).
        for idx in 1..=2 {
            let outcome = app
                .upsert_held_ratchet_tree_welcome(
                    &held_row(
                        idx,
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        100 + idx as u64,
                        200,
                        HeldRatchetTreeWelcomeKind::External,
                    ),
                    2,
                    2,
                )
                .unwrap();
            assert!(outcome.inserted_or_updated);
            assert_eq!(outcome.evicted_sender, 0);
            assert_eq!(outcome.evicted_account, 0);
        }

        // Flood identity-free `kind 442` holds across distinct KeyPackageRefs with
        // per-KP cap = 2 and identity-free per-account cap = 3.
        let kp_a = identity_free_held_partition_key(&[0x11; 32]);
        let kp_b = identity_free_held_partition_key(&[0x22; 32]);
        for idx in 10..=12 {
            app.upsert_held_ratchet_tree_welcome(
                &held_row(
                    idx,
                    &kp_a,
                    300 + idx as u64,
                    400,
                    HeldRatchetTreeWelcomeKind::External,
                ),
                2,
                3,
            )
            .unwrap();
        }
        // Only the 2 newest rows for kp_a should remain.
        assert!(
            app.get_held_ratchet_tree_welcome(&format!("{:064x}", 10))
                .unwrap()
                .is_none()
        );
        for idx in 13..=14 {
            app.upsert_held_ratchet_tree_welcome(
                &held_row(
                    idx,
                    &kp_b,
                    500 + idx as u64,
                    600,
                    HeldRatchetTreeWelcomeKind::External,
                ),
                2,
                3,
            )
            .unwrap();
        }

        // Sender-identified rows must remain untouched! Identity-free partition has 3 rows.
        let held = app.list_held_ratchet_tree_welcomes().unwrap();
        let sender_rows: Vec<_> = held
            .iter()
            .filter(|r| !is_identity_free_held_partition(&r.transport_sender_hex))
            .map(|r| r.delivery_id_hex.as_str())
            .collect();
        let kp_rows: Vec<_> = held
            .iter()
            .filter(|r| is_identity_free_held_partition(&r.transport_sender_hex))
            .map(|r| r.delivery_id_hex.as_str())
            .collect();
        assert_eq!(sender_rows.len(), 2);
        assert_eq!(kp_rows.len(), 3);
        assert!(
            held.iter()
                .any(|r| r.delivery_id_hex == format!("{:064x}", 1))
        );
        assert!(
            held.iter()
                .any(|r| r.delivery_id_hex == format!("{:064x}", 2))
        );
        assert!(
            app.get_held_ratchet_tree_welcome(&format!("{:064x}", 11))
                .unwrap()
                .is_none(),
            "oldest remaining identity-free row should be evicted by kp_b flood"
        );
    }

    #[test]
    fn consent_pending_rows_are_excluded_from_due_queries_survive_reopen_and_promote_to_automatic()
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("consent_pending.sqlite");
        let key = SqlCipherKey::raw([7; 32]);
        let alice = "aa".repeat(32);

        let mut consent_row = held_row(1, &alice, 100, 100, HeldRatchetTreeWelcomeKind::External);
        consent_row.awaiting_consent = true;

        {
            let store = SqliteAccountStorage::open_encrypted(&path, &key)
                .unwrap()
                .app_storage();
            let outcome = store
                .upsert_held_ratchet_tree_welcome(&consent_row, 8, 64)
                .unwrap();
            assert!(outcome.inserted_or_updated);
            assert!(
                store
                    .due_held_ratchet_tree_welcomes(10_000, 16)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(store.held_ratchet_tree_next_due().unwrap(), None);
            assert_eq!(
                store
                    .held_ratchet_tree_next_due_excluding(&std::collections::HashSet::new())
                    .unwrap(),
                None
            );
            let pending = store.list_consent_pending_ratchet_tree_welcomes().unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].delivery_id_hex, consent_row.delivery_id_hex);
            assert!(pending[0].awaiting_consent);
        }

        // Survives reopen and promotes cleanly when re-upserted as automatic.
        {
            let store = SqliteAccountStorage::open_encrypted(&path, &key)
                .unwrap()
                .app_storage();
            let pending = store.list_consent_pending_ratchet_tree_welcomes().unwrap();
            assert_eq!(pending.len(), 1);
            assert!(
                store
                    .due_held_ratchet_tree_welcomes(10_000, 16)
                    .unwrap()
                    .is_empty()
            );

            let mut promoted = consent_row.clone();
            promoted.awaiting_consent = false;
            promoted.next_attempt_at = 150;
            let outcome = store
                .upsert_held_ratchet_tree_welcome(&promoted, 8, 64)
                .unwrap();
            assert!(outcome.inserted_or_updated);
            assert!(
                store
                    .list_consent_pending_ratchet_tree_welcomes()
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(store.held_ratchet_tree_next_due().unwrap(), Some(150));
            assert_eq!(
                store.due_held_ratchet_tree_welcomes(200, 16).unwrap().len(),
                1
            );
        }
    }
}

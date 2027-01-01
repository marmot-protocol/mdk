//! The private KeyPackages this device's siblings handed it, and what it still
//! needs from each (mdk#2628 item 3.4b). See migration 0140.

use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::{StorageError, StorageResult, private_key_package_halfway};
use rusqlite::{OptionalExtension, params};
use std::collections::HashSet;

const MAX_DEFERRED_PRIVATE_KEY_PACKAGE_REQUESTS: i64 = 128;
const MAX_DEFERRED_PRIVATE_KEY_PACKAGE_WANT: u32 = 100;

/// A single-use KeyPackage a sibling handed this device, for adding that
/// sibling to a chat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedPrivateKeyPackage {
    pub key_package_ref_hex: String,
    /// The issuing sibling's KeyPackage slot, 64 lowercase hex characters.
    pub issuer_slot_hex: String,
    pub not_before: u64,
    pub not_after: u64,
    /// The KeyPackage as an `mls_key_package` MLSMessage.
    pub key_package: Vec<u8>,
    pub received_at: u64,
}

impl ReceivedPrivateKeyPackage {
    /// Whether it still counts as usable stock at `now`: before halfway.
    pub fn usable_at(&self, now: u64) -> bool {
        now < private_key_package_halfway(self.not_before, self.not_after)
    }
}

/// How many usable KeyPackages this device needs from one sibling, and when
/// it last asked for them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateKeyPackageNeed {
    pub issuer_slot_hex: String,
    /// 1 to 100.
    pub need: u32,
    /// `None` until a request is sent for this need.
    pub requested_at: Option<u64>,
}

/// An inbound `kind:459` private KeyPackage request persisted while this
/// device is untagged or waiting on `account_pq_seed_hold` (mdk#5230).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredPrivateKeyPackageRequest {
    pub group_id_hex: String,
    pub from_slot_hex: String,
    pub ciphersuite: u16,
    /// 1 to 100.
    pub want: u32,
    pub message_id_hex: String,
}

impl SqliteAppStorage {
    /// Keep handed-over KeyPackages, skipping any already held and any this
    /// device has used (mdk#2628 D42). Returns how many were new.
    pub fn insert_received_private_key_packages(
        &self,
        records: &[ReceivedPrivateKeyPackage],
    ) -> StorageResult<usize> {
        self.with_write_tx(|tx| {
            let mut inserted = 0;
            for record in records {
                inserted += tx
                    .execute_cached(
                        "INSERT OR IGNORE INTO private_key_packages_received
                         (key_package_ref_hex, issuer_slot_hex, not_before, not_after,
                          key_package, received_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            record.key_package_ref_hex,
                            record.issuer_slot_hex,
                            u64_to_i64(record.not_before)?,
                            u64_to_i64(record.not_after)?,
                            record.key_package,
                            u64_to_i64(record.received_at)?
                        ],
                    )
                    .storage()?;
            }
            Ok(inserted)
        })
    }

    /// Every handed-over KeyPackage this device has not used, by issuer, then
    /// expiry.
    pub fn received_private_key_packages(&self) -> StorageResult<Vec<ReceivedPrivateKeyPackage>> {
        let conn = self.lock()?;
        let rows = crate::app::query_rows(
            &conn,
            &format!(
                "SELECT {RECEIVED_COLUMNS} FROM private_key_packages_received
                 WHERE taken_at IS NULL
                 ORDER BY issuer_slot_hex, not_after, key_package_ref_hex"
            ),
            [],
            |row| ReceivedRow::try_from(row),
        )?;
        rows.into_iter().map(received_record).collect()
    }

    /// Unused, unexpired received stock from one issuer, in expiry/ref order.
    /// Capability and admission checks belong to the caller, after this read
    /// has released the SQLite lock.
    pub fn received_private_key_packages_from(
        &self,
        issuer_slot_hex: &str,
        now: u64,
    ) -> StorageResult<Vec<ReceivedPrivateKeyPackage>> {
        let conn = self.lock()?;
        received_from(&conn, issuer_slot_hex, now)
    }

    /// Hand back exactly a record `take_received_private_key_package_exact`
    /// claimed, when what claimed it was refused before any Commit could carry
    /// it. Only that claimed, still unexpired row comes back.
    pub fn return_received_private_key_package(
        &self,
        candidate: &ReceivedPrivateKeyPackage,
        now: u64,
    ) -> StorageResult<bool> {
        let returned = self
            .lock()?
            .execute_cached(
                "UPDATE private_key_packages_received SET taken_at = NULL, key_package = ?5
             WHERE key_package_ref_hex = ?1 AND issuer_slot_hex = ?2
               AND not_before = ?3 AND not_after = ?4 AND key_package = X''
               AND received_at = ?6 AND taken_at IS NOT NULL AND not_after > ?7",
                params![
                    candidate.key_package_ref_hex,
                    candidate.issuer_slot_hex,
                    u64_to_i64(candidate.not_before)?,
                    u64_to_i64(candidate.not_after)?,
                    candidate.key_package,
                    u64_to_i64(candidate.received_at)?,
                    u64_to_i64(now)?,
                ],
            )
            .storage()?;
        Ok(returned == 1)
    }

    /// Claim exactly the received record the caller validated, if it is still
    /// held, unchanged and unexpired at `now`. Never substitute another row
    /// when ranking changes or the selected record is no longer eligible.
    /// The single atomic update erases its bytes and keeps the used ref until
    /// the record expires, so a repeated hand-off cannot make it usable again.
    pub fn take_received_private_key_package_exact(
        &self,
        candidate: &ReceivedPrivateKeyPackage,
        now: u64,
    ) -> StorageResult<bool> {
        let now_i64 = u64_to_i64(now)?;
        let conn = self.lock()?;
        execute_take_received_private_key_package_exact(&conn, candidate, now_i64)
    }

    /// Atomically take all exact `candidates` in a single SQLite transaction, or
    /// roll back every update and return `Some(failed_index)` for the first
    /// candidate that is missing, changed, already taken, or expired at `now`.
    pub fn take_received_private_key_packages_exact_all(
        &self,
        candidates: &[&ReceivedPrivateKeyPackage],
        now: u64,
    ) -> StorageResult<Option<usize>> {
        if candidates.is_empty() {
            return Ok(None);
        }
        let now_i64 = u64_to_i64(now)?;
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let tx = conn.savepoint().storage()?;
            for (idx, candidate) in candidates.iter().enumerate() {
                if !execute_take_received_private_key_package_exact(&tx, candidate, now_i64)? {
                    return Ok(Some(idx));
                }
            }
            tx.commit().storage()?;
            Ok(None)
        })
    }

    /// When the earliest handed-over KeyPackage expires, so maintenance can
    /// wake to discard it (mdk#3265). `None` with none held.
    pub fn received_private_key_packages_next_expiry(&self) -> StorageResult<Option<u64>> {
        let conn = self.lock()?;
        let earliest: Option<i64> = conn
            .query_row_cached(
                "SELECT MIN(not_after) FROM private_key_packages_received",
                [],
                |row| row.get(0),
            )
            .storage()?;
        Ok(earliest.map(|at| u64::try_from(at).unwrap_or(0)))
    }

    /// Discard every handed-over KeyPackage that expired by `now`. Returns
    /// how many went. With none expired it only reads (mdk#2923).
    pub fn delete_expired_received_private_key_packages(&self, now: u64) -> StorageResult<usize> {
        let conn = self.lock()?;
        let expired: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM private_key_packages_received WHERE not_after <= ?1)",
                params![u64_to_i64(now)?],
                |row| row.get(0),
            )
            .storage()?;
        if !expired {
            return Ok(0);
        }
        conn.execute_cached(
            "DELETE FROM private_key_packages_received WHERE not_after <= ?1",
            params![u64_to_i64(now)?],
        )
        .storage()
    }

    /// Discard everything `issuer_slot_hex` handed over, and all
    /// ciphersuite-scoped needs from it. Returns how many KeyPackages went.
    pub fn delete_received_private_key_packages_from(
        &self,
        issuer_slot_hex: &str,
    ) -> StorageResult<usize> {
        self.with_write_tx(|tx| {
            let deleted = tx
                .execute_cached(
                    "DELETE FROM private_key_packages_received WHERE issuer_slot_hex = ?1",
                    params![issuer_slot_hex],
                )
                .storage()?;
            tx.execute_cached(
                "DELETE FROM private_key_package_requests
             WHERE issuer_slot_hex = ?1
                OR (length(issuer_slot_hex) > length(?1)
                    AND substr(issuer_slot_hex, 1, length(?1) + 1) = (?1 || ':'))",
                params![issuer_slot_hex],
            )
            .storage()?;
            tx.execute_cached(
                "DELETE FROM private_key_package_deferred_requests
                 WHERE from_slot_hex = ?1",
                params![issuer_slot_hex],
            )
            .storage()?;
            Ok(deleted)
        })
    }

    pub fn private_key_package_need(
        &self,
        issuer_slot_hex: &str,
    ) -> StorageResult<Option<PrivateKeyPackageNeed>> {
        self.private_key_package_need_for_ciphersuite(
            issuer_slot_hex,
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
        )
    }

    pub fn private_key_package_need_for_ciphersuite(
        &self,
        issuer_slot_hex: &str,
        ciphersuite: u16,
    ) -> StorageResult<Option<PrivateKeyPackageNeed>> {
        let key = need_storage_key(issuer_slot_hex, ciphersuite);
        self.lock()?
            .query_row_cached(
                "SELECT issuer_slot_hex, need, requested_at FROM private_key_package_requests
                 WHERE issuer_slot_hex = ?1",
                params![key],
                |row| NeedRow::try_from(row),
            )
            .optional()
            .storage()?
            .map(need_record)
            .transpose()
    }

    pub fn put_private_key_package_need(&self, need: &PrivateKeyPackageNeed) -> StorageResult<()> {
        self.put_private_key_package_need_for_ciphersuite(
            &need.issuer_slot_hex,
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            need.need,
            need.requested_at,
        )
    }

    pub fn put_private_key_package_need_for_ciphersuite(
        &self,
        issuer_slot_hex: &str,
        ciphersuite: u16,
        need: u32,
        requested_at: Option<u64>,
    ) -> StorageResult<()> {
        self.put_private_key_package_need_for_ciphersuite_with_event(
            issuer_slot_hex,
            ciphersuite,
            need,
            requested_at,
            None,
        )
    }

    /// Store a ciphersuite-scoped private KeyPackage need alongside the exact
    /// `kind:459` `last_request_event_id` that armed `requested_at`, so
    /// withdrawal or send failure clears only that exact request across reopen
    /// instead of correlating by wall-clock timestamp (mdk#5230).
    pub fn put_private_key_package_need_for_ciphersuite_with_event(
        &self,
        issuer_slot_hex: &str,
        ciphersuite: u16,
        need: u32,
        requested_at: Option<u64>,
        last_request_event_id: Option<&str>,
    ) -> StorageResult<()> {
        let key = need_storage_key(issuer_slot_hex, ciphersuite);
        self.lock()?
            .execute_cached(
                "INSERT OR REPLACE INTO private_key_package_requests
                     (issuer_slot_hex, need, requested_at, last_request_event_id)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    key,
                    need,
                    requested_at.map(u64_to_i64).transpose()?,
                    last_request_event_id,
                ],
            )
            .storage()?;
        Ok(())
    }

    pub fn delete_private_key_package_need(&self, issuer_slot_hex: &str) -> StorageResult<()> {
        self.delete_private_key_package_need_for_ciphersuite(
            issuer_slot_hex,
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
        )
    }

    pub fn delete_private_key_package_need_for_ciphersuite(
        &self,
        issuer_slot_hex: &str,
        ciphersuite: u16,
    ) -> StorageResult<()> {
        let key = need_storage_key(issuer_slot_hex, ciphersuite);
        self.lock()?
            .execute_cached(
                "DELETE FROM private_key_package_requests WHERE issuer_slot_hex = ?1",
                params![key],
            )
            .storage()?;
        Ok(())
    }

    /// List all ciphersuite-scoped needs stored for `issuer_slot_hex`.
    pub fn list_private_key_package_needs_for_issuer(
        &self,
        issuer_slot_hex: &str,
    ) -> StorageResult<Vec<(u16, PrivateKeyPackageNeed)>> {
        let conn = self.lock()?;
        let rows = crate::app::query_rows(
            &conn,
            "SELECT issuer_slot_hex, need, requested_at FROM private_key_package_requests
                 WHERE issuer_slot_hex = ?1
                    OR (length(issuer_slot_hex) > length(?1)
                        AND substr(issuer_slot_hex, 1, length(?1) + 1) = (?1 || ':'))
                 ORDER BY issuer_slot_hex",
            params![issuer_slot_hex],
            |row| NeedRow::try_from(row),
        )?;
        rows.into_iter()
            .map(|row| {
                let (_, ciphersuite) = parse_need_storage_key(&row.0);
                Ok((ciphersuite, need_record(row)?))
            })
            .collect()
    }

    /// Clear `requested_at` and `last_request_event_id` on any stored private
    /// KeyPackage request row whose `last_request_event_id` matches
    /// `app_event_id`, returning whether at least one row was updated.
    pub fn clear_private_key_package_request_by_event(
        &self,
        app_event_id: &str,
    ) -> StorageResult<bool> {
        let updated = self
            .lock()?
            .execute_cached(
                "UPDATE private_key_package_requests
                 SET requested_at = NULL,
                     last_request_event_id = NULL
                 WHERE last_request_event_id = ?1",
                params![app_event_id],
            )
            .storage()?;
        Ok(updated > 0)
    }

    /// Persist or merge an inbound deferred `kind:459` request scoped by
    /// `(group_id_hex, from_slot_hex, ciphersuite)`, keeping the maximum `want`
    /// (clamped to `1..=100`) and newest `message_id_hex`. Bounded to 128
    /// distinct keys so untrusted bursts cannot grow storage unboundedly.
    pub fn upsert_deferred_private_key_package_request(
        &self,
        group_id_hex: &str,
        from_slot_hex: &str,
        ciphersuite: u16,
        want: u32,
        message_id_hex: &str,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let clamped = i64::from(want.clamp(1, MAX_DEFERRED_PRIVATE_KEY_PACKAGE_WANT));
        let ciphersuite_i64 = i64::from(ciphersuite);
        self.with_write_tx(|tx| {
            let updated = tx
                .execute_cached(
                    "UPDATE private_key_package_deferred_requests
                     SET want = MAX(want, ?4),
                         message_id_hex = ?5
                     WHERE group_id_hex = ?1
                       AND from_slot_hex = ?2
                       AND ciphersuite = ?3",
                    params![
                        group_id_hex.as_ref(),
                        from_slot_hex,
                        ciphersuite_i64,
                        clamped,
                        message_id_hex,
                    ],
                )
                .storage()?;
            if updated > 0 {
                return Ok(());
            }
            let count: i64 = tx
                .query_row_cached(
                    "SELECT COUNT(*) FROM private_key_package_deferred_requests",
                    [],
                    |row| row.get(0),
                )
                .storage()?;
            if count >= MAX_DEFERRED_PRIVATE_KEY_PACKAGE_REQUESTS {
                return Ok(());
            }
            tx.execute_cached(
                "INSERT INTO private_key_package_deferred_requests
                     (group_id_hex, from_slot_hex, ciphersuite, want, message_id_hex)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    group_id_hex.as_ref(),
                    from_slot_hex,
                    ciphersuite_i64,
                    clamped,
                    message_id_hex,
                ],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Read one persisted deferred `kind:459` request for `(group_id_hex,
    /// from_slot_hex, ciphersuite)`.
    pub fn deferred_private_key_package_request(
        &self,
        group_id_hex: &str,
        from_slot_hex: &str,
        ciphersuite: u16,
    ) -> StorageResult<Option<DeferredPrivateKeyPackageRequest>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT group_id_hex, from_slot_hex, ciphersuite, want, message_id_hex
                 FROM private_key_package_deferred_requests
                 WHERE group_id_hex = ?1 AND from_slot_hex = ?2 AND ciphersuite = ?3",
                params![group_id_hex.as_ref(), from_slot_hex, i64::from(ciphersuite)],
                |row| DeferredRequestRow::try_from(row),
            )
            .optional()
            .storage()?
            .map(deferred_request_record)
            .transpose()
    }

    /// List every persisted deferred `kind:459` request for `group_id_hex`,
    /// ordered deterministically by `(from_slot_hex, ciphersuite)`.
    pub fn list_deferred_private_key_package_requests(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<DeferredPrivateKeyPackageRequest>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let rows = crate::app::query_rows(
            &conn,
            "SELECT group_id_hex, from_slot_hex, ciphersuite, want, message_id_hex
             FROM private_key_package_deferred_requests
             WHERE group_id_hex = ?1
             ORDER BY from_slot_hex, ciphersuite",
            params![group_id_hex.as_ref()],
            |row| DeferredRequestRow::try_from(row),
        )?;
        rows.into_iter().map(deferred_request_record).collect()
    }

    /// Remove one persisted deferred `kind:459` request.
    pub fn delete_deferred_private_key_package_request(
        &self,
        group_id_hex: &str,
        from_slot_hex: &str,
        ciphersuite: u16,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let deleted = self
            .lock()?
            .execute_cached(
                "DELETE FROM private_key_package_deferred_requests
                 WHERE group_id_hex = ?1 AND from_slot_hex = ?2 AND ciphersuite = ?3",
                params![group_id_hex.as_ref(), from_slot_hex, i64::from(ciphersuite)],
            )
            .storage()?;
        Ok(deleted > 0)
    }

    /// Remove any persisted deferred `kind:459` requests belonging to other
    /// device groups. Read-only when none exist.
    pub fn delete_deferred_private_key_package_requests_except_group(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<usize> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let has_other: bool = conn
            .query_row_cached(
                "SELECT EXISTS(
                     SELECT 1 FROM private_key_package_deferred_requests
                     WHERE group_id_hex != ?1
                 )",
                params![group_id_hex.as_ref()],
                |row| row.get(0),
            )
            .storage()?;
        if !has_other {
            return Ok(0);
        }
        conn.execute_cached(
            "DELETE FROM private_key_package_deferred_requests WHERE group_id_hex != ?1",
            params![group_id_hex.as_ref()],
        )
        .storage()
    }

    /// Clear all persisted deferred `kind:459` requests. Read-only when empty.
    pub fn clear_deferred_private_key_package_requests(&self) -> StorageResult<usize> {
        let conn = self.lock()?;
        let has_any: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM private_key_package_deferred_requests)",
                [],
                |row| row.get(0),
            )
            .storage()?;
        if !has_any {
            return Ok(0);
        }
        conn.execute_cached("DELETE FROM private_key_package_deferred_requests", [])
            .storage()
    }

    /// Persist ownership mapping each issued KeyPackage ref in
    /// `key_package_ref_hexes` to the `kind:460` hand-off `(group_id_hex,
    /// app_event_id)` that queued it.
    pub fn record_private_key_package_hand_off_events(
        &self,
        group_id_hex: &str,
        app_event_id: &str,
        key_package_ref_hexes: &[String],
    ) -> StorageResult<()> {
        if key_package_ref_hexes.is_empty() {
            return Ok(());
        }
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.with_write_tx(|tx| {
            for ref_hex in key_package_ref_hexes {
                tx.execute_cached(
                    "INSERT OR REPLACE INTO private_key_package_hand_off_events
                         (key_package_ref_hex, group_id_hex, app_event_id)
                     VALUES (?1, ?2, ?3)",
                    params![ref_hex, group_id_hex.as_ref(), app_event_id],
                )
                .storage()?;
            }
            Ok(())
        })
    }

    /// List every issued KeyPackage ref hex currently owned by the `kind:460`
    /// hand-off `(group_id_hex, app_event_id)`.
    pub fn private_key_package_hand_off_refs_for_event(
        &self,
        group_id_hex: &str,
        app_event_id: &str,
    ) -> StorageResult<Vec<String>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        crate::app::query_rows(
            &conn,
            "SELECT key_package_ref_hex
             FROM private_key_package_hand_off_events
             WHERE group_id_hex = ?1 AND app_event_id = ?2
             ORDER BY key_package_ref_hex",
            params![group_id_hex.as_ref(), app_event_id],
            |row| row.get::<_, String>(0),
        )
    }

    /// Delete every hand-off ownership row belonging to `(group_id_hex,
    /// app_event_id)`.
    pub fn delete_private_key_package_hand_off_events_for_event(
        &self,
        group_id_hex: &str,
        app_event_id: &str,
    ) -> StorageResult<usize> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .execute_cached(
                "DELETE FROM private_key_package_hand_off_events
                 WHERE group_id_hex = ?1 AND app_event_id = ?2",
                params![group_id_hex.as_ref(), app_event_id],
            )
            .storage()
    }

    /// Prune hand-off ownership rows whose `key_package_ref_hex` is no longer
    /// in `live_ref_hexes`. Takes no write transaction when already clean.
    pub fn retain_private_key_package_hand_off_events(
        &self,
        live_ref_hexes: &HashSet<String>,
    ) -> StorageResult<usize> {
        let stale: Vec<String> = {
            let conn = self.lock()?;
            let stored = crate::app::query_rows(
                &conn,
                "SELECT key_package_ref_hex FROM private_key_package_hand_off_events",
                [],
                |row| row.get::<_, String>(0),
            )?;
            stored
                .into_iter()
                .filter(|ref_hex| !live_ref_hexes.contains(ref_hex))
                .collect()
        };
        if stale.is_empty() {
            return Ok(0);
        }
        self.with_write_tx(|tx| {
            let mut deleted = 0usize;
            for ref_hex in &stale {
                deleted += tx
                    .execute_cached(
                        "DELETE FROM private_key_package_hand_off_events
                         WHERE key_package_ref_hex = ?1",
                        params![ref_hex],
                    )
                    .storage()?;
            }
            Ok(deleted)
        })
    }

    /// Clear all persisted `kind:460` hand-off ownership rows. Read-only when
    /// empty.
    pub fn clear_private_key_package_hand_off_events(&self) -> StorageResult<usize> {
        let conn = self.lock()?;
        let has_any: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM private_key_package_hand_off_events)",
                [],
                |row| row.get(0),
            )
            .storage()?;
        if !has_any {
            return Ok(0);
        }
        conn.execute_cached("DELETE FROM private_key_package_hand_off_events", [])
            .storage()
    }
}

type DeferredRequestRow = (String, String, i64, i64, String);

fn deferred_request_record(
    (group_id_hex, from_slot_hex, ciphersuite, want, message_id_hex): DeferredRequestRow,
) -> StorageResult<DeferredPrivateKeyPackageRequest> {
    let ciphersuite = u16::try_from(ciphersuite).map_err(|_| {
        StorageError::Corruption("deferred request ciphersuite out of range".into())
    })?;
    let want = u32::try_from(want)
        .map_err(|_| StorageError::Corruption("deferred request want out of range".into()))?;
    Ok(DeferredPrivateKeyPackageRequest {
        group_id_hex,
        from_slot_hex,
        ciphersuite,
        want,
        message_id_hex,
    })
}

fn need_storage_key(issuer_slot_hex: &str, ciphersuite: u16) -> String {
    if ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID {
        issuer_slot_hex.to_owned()
    } else {
        format!("{issuer_slot_hex}:{ciphersuite:04x}")
    }
}

fn parse_need_storage_key(key: &str) -> (&str, u16) {
    if let Some((issuer, suffix)) = key.rsplit_once(':')
        && suffix.len() == 4
        && suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && let Ok(ciphersuite) = u16::from_str_radix(suffix, 16)
    {
        return (issuer, ciphersuite);
    }
    (key, cgka_traits::DEFAULT_CIPHERSUITE_ID)
}

fn execute_take_received_private_key_package_exact(
    conn: &rusqlite::Connection,
    candidate: &ReceivedPrivateKeyPackage,
    now_i64: i64,
) -> StorageResult<bool> {
    let taken = conn
        .execute_cached(
            "UPDATE private_key_packages_received SET taken_at = ?7, key_package = X''
         WHERE key_package_ref_hex = ?1 AND issuer_slot_hex = ?2
           AND not_before = ?3 AND not_after = ?4 AND key_package = ?5
           AND received_at = ?6 AND taken_at IS NULL AND not_after > ?7",
            params![
                candidate.key_package_ref_hex,
                candidate.issuer_slot_hex,
                u64_to_i64(candidate.not_before)?,
                u64_to_i64(candidate.not_after)?,
                candidate.key_package,
                u64_to_i64(candidate.received_at)?,
                now_i64,
            ],
        )
        .storage()?;
    Ok(taken == 1)
}

fn received_from(
    conn: &rusqlite::Connection,
    issuer_slot_hex: &str,
    now: u64,
) -> StorageResult<Vec<ReceivedPrivateKeyPackage>> {
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {RECEIVED_COLUMNS} FROM private_key_packages_received
         WHERE issuer_slot_hex = ?1 AND not_after > ?2 AND taken_at IS NULL
         ORDER BY not_after, key_package_ref_hex"
        ))
        .storage()?;
    stmt.query_map(params![issuer_slot_hex, u64_to_i64(now)?], |row| {
        ReceivedRow::try_from(row)
    })
    .storage()?
    .collect::<Result<Vec<_>, _>>()
    .storage()?
    .into_iter()
    .map(received_record)
    .collect()
}

const RECEIVED_COLUMNS: &str =
    "key_package_ref_hex, issuer_slot_hex, not_before, not_after, key_package, received_at";

type ReceivedRow = (String, String, i64, i64, Vec<u8>, i64);

fn received_record(
    (key_package_ref_hex, issuer_slot_hex, not_before, not_after, key_package, received_at): ReceivedRow,
) -> StorageResult<ReceivedPrivateKeyPackage> {
    Ok(ReceivedPrivateKeyPackage {
        key_package_ref_hex,
        issuer_slot_hex,
        not_before: i64_to_u64(not_before)?,
        not_after: i64_to_u64(not_after)?,
        key_package,
        received_at: i64_to_u64(received_at)?,
    })
}

type NeedRow = (String, u32, Option<i64>);

fn need_record((stored_key, need, requested_at): NeedRow) -> StorageResult<PrivateKeyPackageNeed> {
    let (issuer_slot_hex, _) = parse_need_storage_key(&stored_key);
    Ok(PrivateKeyPackageNeed {
        issuer_slot_hex: issuer_slot_hex.to_owned(),
        need,
        requested_at: requested_at.map(i64_to_u64).transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SqlCipherKey, SqliteAccountStorage};

    fn received(reference: &str, issuer: &str, not_before: u64) -> ReceivedPrivateKeyPackage {
        ReceivedPrivateKeyPackage {
            key_package_ref_hex: reference.into(),
            issuer_slot_hex: issuer.into(),
            not_before,
            not_after: not_before + 100,
            key_package: vec![1, 2, 3],
            received_at: not_before,
        }
    }

    fn need(issuer: &str, need: u32, requested_at: Option<u64>) -> PrivateKeyPackageNeed {
        PrivateKeyPackageNeed {
            issuer_slot_hex: issuer.into(),
            need,
            requested_at,
        }
    }

    #[test]
    fn handed_over_key_packages_survive_reopen_and_are_kept_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let key = SqlCipherKey::raw([7; 32]);
        let batch = [received("a1", "aa", 0), received("a2", "aa", 10)];
        {
            let store = SqliteAccountStorage::open_encrypted(&path, &key)
                .unwrap()
                .app_storage();
            assert_eq!(
                store.insert_received_private_key_packages(&batch).unwrap(),
                2
            );
            assert_eq!(
                store.insert_received_private_key_packages(&batch).unwrap(),
                0
            );
            store
                .put_private_key_package_need(&need("aa", 40, Some(7)))
                .unwrap();
        }
        let store = SqliteAccountStorage::open_encrypted(&path, &key)
            .unwrap()
            .app_storage();
        assert_eq!(store.received_private_key_packages().unwrap(), batch);
        assert_eq!(
            store.private_key_package_need("aa").unwrap(),
            Some(need("aa", 40, Some(7)))
        );
    }

    /// Selection may cross halfway while its candidate is checked. Claiming
    /// that candidate must not spend the newly preferred allocation instead.
    #[test]
    fn exact_claim_does_not_rerank_across_halfway() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let a = received("a", "aa", 0);
        let b = received("b", "aa", 10);
        store
            .insert_received_private_key_packages(&[a.clone(), b.clone()])
            .unwrap();
        let candidate = store
            .received_private_key_packages_from("aa", 49)
            .unwrap()
            .remove(0);
        assert_eq!(candidate, a);
        assert!(
            store
                .take_received_private_key_package_exact(&candidate, 50)
                .unwrap()
        );
        assert!(
            !store
                .take_received_private_key_package_exact(&candidate, 50)
                .unwrap()
        );
        assert_eq!(store.received_private_key_packages().unwrap(), vec![b]);
    }

    /// An exact claim is fenced on the complete received record, expiry and
    /// unused state. A failed or repeated claim never consumes other stock.
    #[test]
    fn exact_claim_refuses_stale_records_without_spending_other_stock() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let a = received("a", "aa", 0);
        let b = received("b", "aa", 10);
        let held = vec![a.clone(), b.clone()];
        store.insert_received_private_key_packages(&held).unwrap();
        let mut mismatches = vec![a.clone(); 6];
        mismatches[0].key_package_ref_hex = "b".into();
        mismatches[1].issuer_slot_hex = "bb".into();
        mismatches[2].not_before = 1;
        mismatches[3].not_after = 101;
        mismatches[4].key_package.push(4);
        mismatches[5].received_at = 1;
        for candidate in mismatches {
            assert!(
                !store
                    .take_received_private_key_package_exact(&candidate, 20)
                    .unwrap()
            );
            assert_eq!(store.received_private_key_packages().unwrap(), held);
        }
        assert!(
            !store
                .take_received_private_key_package_exact(&a, 100)
                .unwrap()
        );
        assert_eq!(store.received_private_key_packages().unwrap(), held);
        // A failed write is atomic too: the candidate and every other row
        // remain available, rather than falling back after the failure.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER refuse_exact_take AFTER UPDATE ON private_key_packages_received
             BEGIN SELECT RAISE(ABORT, 'exact claim refused'); END;",
            )
            .unwrap();
        let error = store
            .take_received_private_key_package_exact(&b, 100)
            .unwrap_err();
        assert!(
            matches!(error, cgka_traits::storage::StorageError::Backend(ref message)
            if message.contains("exact claim refused")),
            "{error}"
        );
        assert_eq!(store.received_private_key_packages().unwrap(), held);
        store
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER refuse_exact_take")
            .unwrap();
        assert!(
            store
                .take_received_private_key_package_exact(&b, 100)
                .unwrap()
        );
        assert!(
            !store
                .take_received_private_key_package_exact(&b, 100)
                .unwrap()
        );
        assert_eq!(store.received_private_key_packages().unwrap(), vec![a]);
        assert_eq!(store.insert_received_private_key_packages(&[b]).unwrap(), 0);
        let remaining_bytes: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT length(key_package) FROM private_key_packages_received
             WHERE key_package_ref_hex = 'b'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining_bytes, 0);
    }

    /// An issuer-local batch excludes expired/used rows and never decodes
    /// another issuer's record, even if that unrelated row is corrupt.
    #[test]
    fn issuer_batch_reads_only_its_own_unexpired_unused_records() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let used = received("used", "aa", 1);
        let expired = received("expired", "aa", 0);
        let held = received("held", "aa", 10);
        store
            .insert_received_private_key_packages(&[
                used.clone(),
                expired,
                held.clone(),
                received("other", "bb", 0),
            ])
            .unwrap();
        let before = store.received_private_key_packages_from("aa", 100).unwrap();
        assert_eq!(before.len(), 2);
        assert_eq!(before[0], used);
        assert_eq!(before[1], held);
        assert!(
            store
                .take_received_private_key_package_exact(&used, 1)
                .unwrap()
        );
        // SQLite's scalar affinity permits this corrupt record; a whole-table
        // decode would fail before an app could filter by issuer in Rust.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "UPDATE private_key_packages_received SET not_before = 'unreadable',
             not_after = 'unreadable' WHERE issuer_slot_hex = 'bb'",
            )
            .unwrap();
        assert_eq!(
            store.received_private_key_packages_from("aa", 100).unwrap(),
            vec![held]
        );
        assert!(
            store
                .received_private_key_packages_from("missing", 100)
                .unwrap()
                .is_empty()
        );
    }

    /// A KeyPackage this device used is not kept again when it is handed over
    /// again, and its ref goes when it expires (mdk#2628 D42).
    #[test]
    fn a_used_key_package_is_not_kept_again() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let batch = [received("a1", "aa", 0)];
        store.insert_received_private_key_packages(&batch).unwrap();
        assert!(
            store
                .take_received_private_key_package_exact(&batch[0], 10)
                .unwrap()
        );
        // The taken private bytes are gone, not only hidden.
        let kept: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT length(key_package) FROM private_key_packages_received
                 WHERE key_package_ref_hex = 'a1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kept, 0);
        assert_eq!(
            store.insert_received_private_key_packages(&batch).unwrap(),
            0
        );
        assert!(store.received_private_key_packages().unwrap().is_empty());
        assert!(
            !store
                .take_received_private_key_package_exact(&batch[0], 10)
                .unwrap()
        );
        assert_eq!(
            store
                .delete_expired_received_private_key_packages(100)
                .unwrap(),
            1
        );
        assert_eq!(
            store.insert_received_private_key_packages(&batch).unwrap(),
            1
        );
    }

    #[test]
    fn discarding_a_sibling_drops_its_key_packages_and_need() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .insert_received_private_key_packages(&[
                received("a1", "aa", 0),
                received("b1", "bb", 0),
            ])
            .unwrap();
        store
            .put_private_key_package_need(&need("aa", 1, None))
            .unwrap();
        assert_eq!(
            store
                .delete_received_private_key_packages_from("aa")
                .unwrap(),
            1
        );
        assert_eq!(store.private_key_package_need("aa").unwrap(), None);
        let left = store.received_private_key_packages().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].issuer_slot_hex, "bb");
    }

    #[test]
    fn received_private_key_packages_preserve_96_hex_sha384_key_package_ref() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let sha384_ref_hex = "ab".repeat(48);
        let candidate = received(&sha384_ref_hex, "aa", 10);
        assert_eq!(
            store
                .insert_received_private_key_packages(std::slice::from_ref(&candidate))
                .unwrap(),
            1
        );
        let listed = store.received_private_key_packages().unwrap();
        assert_eq!(listed, vec![candidate.clone()]);
        assert!(
            store
                .take_received_private_key_package_exact(&candidate, 20)
                .unwrap()
        );
        assert!(store.received_private_key_packages().unwrap().is_empty());
        assert!(
            store
                .return_received_private_key_package(&candidate, 21)
                .unwrap()
        );
        assert_eq!(
            store.received_private_key_packages().unwrap(),
            vec![candidate]
        );
    }

    #[test]
    fn ciphersuite_scoped_needs_are_isolated_survive_reopen_and_clear_on_sibling_discard() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("needs.sqlite");
        let key = SqlCipherKey::raw([9; 32]);
        {
            let store = SqliteAccountStorage::open_encrypted(&path, &key)
                .unwrap()
                .app_storage();
            store
                .put_private_key_package_need_for_ciphersuite("aa", 0x0001, 10, Some(100))
                .unwrap();
            store
                .put_private_key_package_need_for_ciphersuite("aa", 0x0020, 25, None)
                .unwrap();
            store
                .put_private_key_package_need_for_ciphersuite("aa2", 0x0020, 5, Some(50))
                .unwrap();
            assert!(store.device_group_work_owed(0).unwrap());
            assert_eq!(
                store.private_key_package_earliest_request().unwrap(),
                Some(50)
            );
        }
        let store = SqliteAccountStorage::open_encrypted(&path, &key)
            .unwrap()
            .app_storage();
        assert_eq!(
            store.private_key_package_need("aa").unwrap(),
            Some(need("aa", 10, Some(100)))
        );
        assert_eq!(
            store
                .private_key_package_need_for_ciphersuite("aa", 0x0020)
                .unwrap(),
            Some(need("aa", 25, None))
        );
        assert_eq!(
            store
                .list_private_key_package_needs_for_issuer("aa")
                .unwrap(),
            vec![
                (0x0001, need("aa", 10, Some(100))),
                (0x0020, need("aa", 25, None)),
            ]
        );
        // Deleting only 0x0001 leaves 0x0020 intact.
        store
            .delete_private_key_package_need_for_ciphersuite("aa", 0x0001)
            .unwrap();
        assert_eq!(store.private_key_package_need("aa").unwrap(), None);
        assert!(
            store
                .private_key_package_need_for_ciphersuite("aa", 0x0020)
                .unwrap()
                .is_some()
        );
        // Discarding sibling "aa" removes all suites for "aa" without touching "aa2".
        store
            .delete_received_private_key_packages_from("aa")
            .unwrap();
        assert!(
            store
                .list_private_key_package_needs_for_issuer("aa")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .private_key_package_need_for_ciphersuite("aa2", 0x0020)
                .unwrap(),
            Some(need("aa2", 5, Some(50)))
        );
    }

    #[test]
    fn take_received_private_key_packages_exact_all_is_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marmot.sqlite");
        let key = SqlCipherKey::raw([9; 32]);
        let store = SqliteAccountStorage::open_encrypted(&path, &key)
            .unwrap()
            .app_storage();
        let pkg1 = received("r1", "aa", 0);
        let pkg2 = received("r2", "bb", 50); // not_after = 150
        store
            .insert_received_private_key_packages(&[pkg1.clone(), pkg2.clone()])
            .unwrap();
        let missing = received("missing", "cc", 0);

        // Missing second candidate rolls back claim of pkg1.
        assert_eq!(
            store
                .take_received_private_key_packages_exact_all(&[&pkg1, &missing], 60)
                .unwrap(),
            Some(1)
        );
        assert_eq!(
            store.received_private_key_packages().unwrap(),
            vec![pkg1.clone(), pkg2.clone()]
        );

        // Expired pkg1 at now=100 rolls back without altering pkg2; expired pkg2 at now=150 rolls back pkg1.
        assert_eq!(
            store
                .take_received_private_key_packages_exact_all(&[&pkg2, &pkg1], 100)
                .unwrap(),
            Some(1)
        );
        assert_eq!(
            store.received_private_key_packages().unwrap(),
            vec![pkg1.clone(), pkg2.clone()]
        );

        // Unexpired valid pair commits atomically.
        assert_eq!(
            store
                .take_received_private_key_packages_exact_all(&[&pkg1, &pkg2], 60)
                .unwrap(),
            None
        );
        assert!(store.received_private_key_packages().unwrap().is_empty());
    }

    #[test]
    fn clear_request_by_event_matches_exact_event_id_even_with_same_timestamp() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .put_private_key_package_need_for_ciphersuite_with_event(
                "aa",
                0x0001,
                10,
                Some(100),
                Some("ev-aa-0001"),
            )
            .unwrap();
        store
            .put_private_key_package_need_for_ciphersuite_with_event(
                "aa",
                0x0020,
                25,
                Some(100),
                Some("ev-aa-0020"),
            )
            .unwrap();
        store
            .put_private_key_package_need_for_ciphersuite_with_event(
                "bb",
                0x0020,
                15,
                Some(100),
                Some("ev-bb-0020"),
            )
            .unwrap();
        store
            .put_private_key_package_need_for_ciphersuite("cc", 0x0001, 5, None)
            .unwrap();

        // Clearing `ev-aa-0020` updates only ("aa", 0x0020) despite matching
        // `requested_at = 100` on other rows, and preserves its need count.
        assert!(
            store
                .clear_private_key_package_request_by_event("ev-aa-0020")
                .unwrap()
        );
        assert_eq!(
            store
                .private_key_package_need_for_ciphersuite("aa", 0x0020)
                .unwrap(),
            Some(need("aa", 25, None))
        );
        assert_eq!(
            store
                .private_key_package_need_for_ciphersuite("aa", 0x0001)
                .unwrap(),
            Some(need("aa", 10, Some(100)))
        );
        assert_eq!(
            store
                .private_key_package_need_for_ciphersuite("bb", 0x0020)
                .unwrap(),
            Some(need("bb", 15, Some(100)))
        );
        assert_eq!(
            store
                .private_key_package_need_for_ciphersuite("cc", 0x0001)
                .unwrap(),
            Some(need("cc", 5, None))
        );

        // Superseding `ev-aa-0001` with a newer event means a stale withdrawal
        // of `ev-aa-0001` leaves the newer request intact.
        store
            .put_private_key_package_need_for_ciphersuite_with_event(
                "aa",
                0x0001,
                10,
                Some(200),
                Some("ev-aa-0001-new"),
            )
            .unwrap();
        assert!(
            !store
                .clear_private_key_package_request_by_event("ev-aa-0001")
                .unwrap()
        );
        assert_eq!(
            store
                .private_key_package_need_for_ciphersuite("aa", 0x0001)
                .unwrap(),
            Some(need("aa", 10, Some(200)))
        );

        // Idempotent when already cleared or absent.
        assert!(
            !store
                .clear_private_key_package_request_by_event("ev-aa-0020")
                .unwrap()
        );
        assert!(
            !store
                .clear_private_key_package_request_by_event("missing")
                .unwrap()
        );
    }

    #[test]
    fn deferred_requests_persist_merge_cap_and_prune_by_group_and_sibling() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        assert!(
            store
                .list_deferred_private_key_package_requests("aa")
                .unwrap()
                .is_empty()
        );

        store
            .upsert_deferred_private_key_package_request("AA", "slot1", 0x0020, 10, "msg1")
            .unwrap();
        // Merging a larger burst upgrades `want` and records the newest message id.
        store
            .upsert_deferred_private_key_package_request("aa", "slot1", 0x0020, 35, "msg2")
            .unwrap();
        // Merging a smaller burst preserves the larger `want` while advancing message id.
        store
            .upsert_deferred_private_key_package_request("aa", "slot1", 0x0020, 15, "msg3")
            .unwrap();
        store
            .upsert_deferred_private_key_package_request("aa", "slot2", 0x0001, 200, "msg4")
            .unwrap();
        store
            .upsert_deferred_private_key_package_request("bb", "slot1", 0x0001, 5, "msg5")
            .unwrap();

        assert_eq!(
            store
                .deferred_private_key_package_request("aa", "slot1", 0x0020)
                .unwrap(),
            Some(DeferredPrivateKeyPackageRequest {
                group_id_hex: "aa".into(),
                from_slot_hex: "slot1".into(),
                ciphersuite: 0x0020,
                want: 35,
                message_id_hex: "msg3".into(),
            })
        );
        assert_eq!(
            store
                .list_deferred_private_key_package_requests("aa")
                .unwrap(),
            vec![
                DeferredPrivateKeyPackageRequest {
                    group_id_hex: "aa".into(),
                    from_slot_hex: "slot1".into(),
                    ciphersuite: 0x0020,
                    want: 35,
                    message_id_hex: "msg3".into(),
                },
                DeferredPrivateKeyPackageRequest {
                    group_id_hex: "aa".into(),
                    from_slot_hex: "slot2".into(),
                    ciphersuite: 0x0001,
                    want: 100,
                    message_id_hex: "msg4".into(),
                },
            ]
        );

        // Removing sibling `slot2` clears its deferred requests too.
        store
            .delete_received_private_key_packages_from("slot2")
            .unwrap();
        assert_eq!(
            store
                .deferred_private_key_package_request("aa", "slot2", 0x0001)
                .unwrap(),
            None
        );

        // Pruning other device groups removes `bb` while preserving `aa`.
        assert_eq!(
            store
                .delete_deferred_private_key_package_requests_except_group("aa")
                .unwrap(),
            1
        );
        assert!(
            store
                .list_deferred_private_key_package_requests("bb")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .list_deferred_private_key_package_requests("aa")
                .unwrap()
                .len(),
            1
        );

        assert!(
            store
                .delete_deferred_private_key_package_request("aa", "slot1", 0x0020)
                .unwrap()
        );
        assert!(
            store
                .list_deferred_private_key_package_requests("aa")
                .unwrap()
                .is_empty()
        );

        // Cap enforcement: 128 distinct keys stored; 129th ignored, existing still merges.
        for idx in 0..130u16 {
            store
                .upsert_deferred_private_key_package_request(
                    "aa",
                    "slot-cap",
                    idx,
                    5,
                    &format!("m{idx}"),
                )
                .unwrap();
        }
        assert_eq!(
            store
                .list_deferred_private_key_package_requests("aa")
                .unwrap()
                .len(),
            128
        );
        store
            .upsert_deferred_private_key_package_request("aa", "slot-cap", 0, 42, "m-merged")
            .unwrap();
        assert_eq!(
            store
                .deferred_private_key_package_request("aa", "slot-cap", 0)
                .unwrap()
                .unwrap()
                .want,
            42
        );
        assert_eq!(
            store.clear_deferred_private_key_package_requests().unwrap(),
            128
        );
        assert_eq!(
            store.clear_deferred_private_key_package_requests().unwrap(),
            0
        );
    }

    #[test]
    fn hand_off_event_ownership_tracks_exact_batch_reassigns_and_prunes() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .record_private_key_package_hand_off_events("AA", "ev1", &["r1".into(), "r2".into()])
            .unwrap();
        store
            .record_private_key_package_hand_off_events("aa", "ev2", &["r3".into()])
            .unwrap();

        assert_eq!(
            store
                .private_key_package_hand_off_refs_for_event("aa", "ev1")
                .unwrap(),
            vec!["r1".to_owned(), "r2".to_owned()]
        );
        assert_eq!(
            store
                .private_key_package_hand_off_refs_for_event("aa", "ev2")
                .unwrap(),
            vec!["r3".to_owned()]
        );

        // Re-queueing `r2` under a newer `ev3` transfers ownership away from `ev1`.
        store
            .record_private_key_package_hand_off_events("aa", "ev3", &["r2".into()])
            .unwrap();
        assert_eq!(
            store
                .private_key_package_hand_off_refs_for_event("aa", "ev1")
                .unwrap(),
            vec!["r1".to_owned()]
        );
        assert_eq!(
            store
                .private_key_package_hand_off_refs_for_event("aa", "ev3")
                .unwrap(),
            vec!["r2".to_owned()]
        );

        // Deleting `ev1` removes only `r1`, preserving `ev2` and `ev3`.
        assert_eq!(
            store
                .delete_private_key_package_hand_off_events_for_event("aa", "ev1")
                .unwrap(),
            1
        );
        assert!(
            store
                .private_key_package_hand_off_refs_for_event("aa", "ev1")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .private_key_package_hand_off_refs_for_event("aa", "ev2")
                .unwrap(),
            vec!["r3".to_owned()]
        );

        // Retaining against live issued refs drops only stale refs.
        let live: HashSet<String> = ["r2".to_owned()].into_iter().collect();
        assert_eq!(
            store
                .retain_private_key_package_hand_off_events(&live)
                .unwrap(),
            1
        );
        assert!(
            store
                .private_key_package_hand_off_refs_for_event("aa", "ev2")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .private_key_package_hand_off_refs_for_event("aa", "ev3")
                .unwrap(),
            vec!["r2".to_owned()]
        );
        assert_eq!(
            store.clear_private_key_package_hand_off_events().unwrap(),
            1
        );
        assert_eq!(
            store.clear_private_key_package_hand_off_events().unwrap(),
            0
        );
    }
}

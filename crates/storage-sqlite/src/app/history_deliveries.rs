//! Sealed history deliveries between this account's devices (mdk#2628 items
//! 4.2b and 4.2c): the histories this device owes its siblings, and the
//! deliveries it read before it held their chat or fetched their bundle. See
//! migrations 0149 and 0166.

use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::StorageResult;
use rusqlite::{OptionalExtension as _, params};

/// How long an owed or parked delivery is kept, in seconds.
pub const HISTORY_DELIVERY_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;
/// Cutoff timestamp before which a history delivery timestamp has expired
/// at `now`: timestamps strictly earlier than this cutoff are expired.
const fn history_delivery_expired_before(now: u64) -> u64 {
    now.saturating_sub(HISTORY_DELIVERY_RETENTION_SECS)
}

/// Whether a history delivery timestamp (`owed_at`, `added_at`, `recorded_at`,
/// `received_at`) has expired at `now`.
pub const fn history_delivery_is_expired(at: u64, now: u64) -> bool {
    at < history_delivery_expired_before(now)
}

/// First wall-clock second at which a delivery stamped `at` is expired.
pub const fn history_delivery_expires_at(at: u64) -> u64 {
    at.saturating_add(HISTORY_DELIVERY_RETENTION_SECS)
        .saturating_add(1)
}

/// The most parked deliveries kept; the oldest go first.
const MAX_PARKED_HISTORY_DELIVERIES: i64 = 1_024;

/// Sentinel stored in `history_delivery_sends.owed_at` once the owed row a
/// send belonged to has expired, been forgotten, or been replaced while the
/// send row is kept for an in-flight carrier. Real `owed_at` timestamps are
/// non-negative, so `-1` (with `owed_revision = NULL`) can never match a later
/// replacement owed row (even under backwards clock skew); migration 0281
/// backfills or detaches all pre-0281 rows so `NULL` is never matched.
const DETACHED_SEND_OWED_AT: i64 = -1;

/// Outcome of [`SqliteAppStorage::owe_history_delivery_again_if_unexpired`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HistoryDeliveryReoweOutcome {
    /// No recorded history-delivery send matched `app_event_id`.
    NotTracked,
    /// The tracked delivery was still within the shared retention window and
    /// its owed row was restored (`sent_at = NULL`, `revision += 1`).
    Restored(OwedHistoryDelivery),
    /// The tracked delivery was past the retention boundary (or its owed row
    /// was already gone); any expired owed row was deleted rather than
    /// restored.
    Expired,
}

/// A chat's history this device owes a sibling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwedHistoryDelivery {
    pub group_id_hex: String,
    pub receiver_slot_hex: String,
    pub owed_at: u64,
    /// How many times it was owed again; a later one is a newer obligation.
    pub revision: u64,
    /// When it next goes through Blossom, once it is too long to go inline.
    pub blossom_due_at: Option<u64>,
    /// How many of its Blossom uploads failed.
    pub blossom_attempts: u64,
    /// Optional lower-bound MLS epoch for a scoped delta history delivery
    /// (set by sibling recovery `kind 479`; `None` exports full history).
    pub from_epoch: Option<u64>,
    /// Optional lower-bound timestamp paired with `from_epoch` for scoped
    /// delta history export (`None` exports full history).
    pub from_timestamp: Option<u64>,
}

/// A delivery read before this device held its chat or fetched its bundle,
/// as received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParkedHistoryDelivery {
    pub app_event_id: String,
    pub group_id_hex: String,
    pub sender_slot_hex: String,
    /// The sealed key and hash, opened again at import.
    pub sealed: Vec<u8>,
    pub bundle: ParkedBundle,
    pub received_at: u64,
}

/// A chat that parked deliveries name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParkedHistoryChat {
    pub group_id_hex: String,
    /// An attempt to fetch one of its Blossom deliveries failed or was put
    /// off, and it waits to be tried again.
    pub retrying: bool,
}

/// What a parked delivery carries of its bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParkedBundle {
    /// The bundle ciphertext.
    Inline(Vec<u8>),
    /// The Blossom servers that hold it, fetched from `fetch_due_at`;
    /// `fetch_attempts` fetches failed.
    Blossom {
        servers: Vec<String>,
        fetch_due_at: u64,
        fetch_attempts: u64,
    },
}

const OWED_COLUMNS: &str = "group_id_hex, receiver_slot_hex, owed_at, revision, blossom_due_at, \
     blossom_attempts, from_epoch, from_timestamp";
const PARKED_COLUMNS: &str = "app_event_id, group_id_hex, sender_slot_hex, sealed, bundle, \
     blossom, received_at, fetch_due_at, fetch_attempts";

type OwedRow = (
    String,
    String,
    i64,
    i64,
    Option<i64>,
    i64,
    Option<i64>,
    Option<i64>,
);

fn owed_delivery(
    (
        group_id_hex,
        receiver_slot_hex,
        owed_at,
        revision,
        blossom_due_at,
        blossom_attempts,
        from_epoch,
        from_timestamp,
    ): OwedRow,
) -> StorageResult<OwedHistoryDelivery> {
    Ok(OwedHistoryDelivery {
        group_id_hex,
        receiver_slot_hex,
        owed_at: i64_to_u64(owed_at)?,
        revision: i64_to_u64(revision)?,
        blossom_due_at: blossom_due_at.map(i64_to_u64).transpose()?,
        blossom_attempts: i64_to_u64(blossom_attempts)?,
        from_epoch: from_epoch.map(i64_to_u64).transpose()?,
        from_timestamp: from_timestamp.map(i64_to_u64).transpose()?,
    })
}

type ParkedRow = (
    String,
    String,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<String>,
    i64,
    Option<i64>,
    i64,
);

fn parked_delivery(
    (
        app_event_id,
        group_id_hex,
        sender_slot_hex,
        sealed,
        bundle,
        blossom,
        received_at,
        fetch_due_at,
        fetch_attempts,
    ): ParkedRow,
) -> StorageResult<ParkedHistoryDelivery> {
    let bundle = match (bundle, blossom, fetch_due_at) {
        (Some(bundle), None, None) => ParkedBundle::Inline(bundle),
        (None, Some(servers), Some(fetch_due_at)) => ParkedBundle::Blossom {
            servers: servers.split('\n').map(str::to_owned).collect(),
            fetch_due_at: i64_to_u64(fetch_due_at)?,
            fetch_attempts: i64_to_u64(fetch_attempts)?,
        },
        _ => {
            return Err(cgka_traits::storage::StorageError::Backend(
                "parked history delivery carries no bundle".into(),
            ));
        }
    };
    Ok(ParkedHistoryDelivery {
        app_event_id,
        group_id_hex,
        sender_slot_hex,
        sealed,
        bundle,
        received_at: i64_to_u64(received_at)?,
    })
}

impl SqliteAppStorage {
    /// Whether this exact unsent obligation still owns a detached upload.
    /// A newer add, withdrawal, or post-expiry replacement has a different
    /// `(owed_at, revision)`.
    pub fn history_delivery_is_current(&self, owed: &OwedHistoryDelivery) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&owed.group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM history_deliveries_owed
             WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2
               AND revision = ?3 AND owed_at = ?4 AND sent_at IS NULL)",
                params![
                    group_id_hex.as_ref(),
                    owed.receiver_slot_hex,
                    u64_to_i64(owed.revision)?,
                    u64_to_i64(owed.owed_at)?
                ],
                |row| row.get(0),
            )
            .storage()
    }

    /// Whether the immutable received delivery still owns a detached fetch.
    /// Retry timing is not part of its identity.
    pub fn parked_history_delivery_is_current(
        &self,
        parked: &ParkedHistoryDelivery,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&parked.group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM history_deliveries_parked
             WHERE app_event_id = ?1 AND group_id_hex = ?2 AND sender_slot_hex = ?3
               AND sealed = ?4 AND received_at = ?5)",
                params![
                    parked.app_event_id,
                    group_id_hex.as_ref(),
                    parked.sender_slot_hex,
                    parked.sealed,
                    u64_to_i64(parked.received_at)?
                ],
                |row| row.get(0),
            )
            .storage()
    }

    /// Owe the sibling at `receiver_slot_hex` the history of the chat
    /// `group_id_hex` from `now`, whether or not it was owed or sent before,
    /// inline until it is found too long. Detaches any prior send mappings for
    /// this `(group, receiver)` so a late failure of an older send cannot
    /// mutate the replacement obligation.
    pub fn owe_history_delivery(
        &self,
        group_id_hex: &str,
        receiver_slot_hex: &str,
        now: u64,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let now_i64 = u64_to_i64(now)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "UPDATE history_delivery_sends
                 SET owed_at = ?3, owed_revision = NULL
                 WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2",
                params![
                    group_id_hex.as_ref(),
                    receiver_slot_hex,
                    DETACHED_SEND_OWED_AT
                ],
            )
            .storage()?;
            conn.execute_cached(
                "INSERT INTO history_deliveries_owed
                     (group_id_hex, receiver_slot_hex, owed_at, sent_at, from_epoch, from_timestamp)
                 VALUES (?1, ?2, ?3, NULL, NULL, NULL)
                 ON CONFLICT(group_id_hex, receiver_slot_hex) DO UPDATE SET
                     owed_at = excluded.owed_at,
                     sent_at = NULL,
                     revision = revision + 1,
                     blossom_due_at = NULL,
                     blossom_attempts = 0,
                     from_epoch = NULL,
                     from_timestamp = NULL",
                params![group_id_hex.as_ref(), receiver_slot_hex, now_i64],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Owe the sibling at `receiver_slot_hex` a scoped delta of `group_id_hex`'s
    /// history starting from `(from_epoch, from_timestamp)` (used after a
    /// `kind 479` sibling recovery `RecoverMembers` commit confirms). If an
    /// unsent full-history delivery is already owed for this `(group, receiver)`,
    /// it stays full (`NULL`) so a sibling add's full backfill is never narrowed.
    /// Detaches any prior send mappings for this `(group, receiver)` so a late
    /// failure of an older send cannot mutate the replacement obligation.
    pub fn owe_delta_history_delivery(
        &self,
        group_id_hex: &str,
        receiver_slot_hex: &str,
        now: u64,
        from_epoch: u64,
        from_timestamp: u64,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let now_i64 = u64_to_i64(now)?;
        let from_epoch_i64 = u64_to_i64(from_epoch)?;
        let from_timestamp_i64 = u64_to_i64(from_timestamp)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "UPDATE history_delivery_sends
                 SET owed_at = ?3, owed_revision = NULL
                 WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2",
                params![
                    group_id_hex.as_ref(),
                    receiver_slot_hex,
                    DETACHED_SEND_OWED_AT
                ],
            )
            .storage()?;
            conn.execute_cached(
                "INSERT INTO history_deliveries_owed
                     (group_id_hex, receiver_slot_hex, owed_at, sent_at, from_epoch, from_timestamp)
                 VALUES (?1, ?2, ?3, NULL, ?4, ?5)
                 ON CONFLICT(group_id_hex, receiver_slot_hex) DO UPDATE SET
                     owed_at = excluded.owed_at,
                     sent_at = NULL,
                     revision = revision + 1,
                     blossom_due_at = NULL,
                     blossom_attempts = 0,
                     from_epoch = CASE
                         WHEN history_deliveries_owed.sent_at IS NULL
                              AND history_deliveries_owed.from_epoch IS NULL
                             THEN NULL
                         WHEN history_deliveries_owed.sent_at IS NULL
                              AND history_deliveries_owed.from_epoch < excluded.from_epoch
                             THEN history_deliveries_owed.from_epoch
                         ELSE excluded.from_epoch
                     END,
                     from_timestamp = CASE
                         WHEN history_deliveries_owed.sent_at IS NULL
                              AND history_deliveries_owed.from_epoch IS NULL
                             THEN NULL
                         WHEN history_deliveries_owed.sent_at IS NULL
                              AND history_deliveries_owed.from_epoch < excluded.from_epoch
                             THEN history_deliveries_owed.from_timestamp
                         WHEN history_deliveries_owed.sent_at IS NULL
                              AND history_deliveries_owed.from_epoch = excluded.from_epoch
                              AND ifnull(history_deliveries_owed.from_timestamp, 0) < excluded.from_timestamp
                             THEN history_deliveries_owed.from_timestamp
                         ELSE excluded.from_timestamp
                     END",
                params![
                    group_id_hex.as_ref(),
                    receiver_slot_hex,
                    now_i64,
                    from_epoch_i64,
                    from_timestamp_i64,
                ],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Remember that the delivery `app_event_id` carries the history of the
    /// chat `group_id_hex` to the sibling at `receiver_slot_hex`, before it is
    /// sent. Binds to the current owed row (`owed_at <= now`) when one exists
    /// and detaches (`DETACHED_SEND_OWED_AT`) otherwise so unrestricted unbound
    /// mappings are never written. Prefer
    /// [`Self::record_history_delivery_send_for_owed`] when the exact owed row
    /// is already loaded.
    pub fn record_history_delivery_send(
        &self,
        app_event_id: &str,
        group_id_hex: &str,
        receiver_slot_hex: &str,
        now: u64,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let now_i64 = u64_to_i64(now)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let binding: Option<(i64, i64)> = conn
                .query_row_cached(
                    "SELECT owed_at, revision FROM history_deliveries_owed
                     WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2 AND owed_at <= ?3",
                    params![group_id_hex.as_ref(), receiver_slot_hex, now_i64],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .storage()?;
            let (bound_owed_at, bound_revision) = match binding {
                Some((owed_at, revision)) => (owed_at, Some(revision)),
                None => (DETACHED_SEND_OWED_AT, None),
            };
            conn.execute_cached(
                "INSERT OR REPLACE INTO history_delivery_sends
                     (app_event_id, group_id_hex, receiver_slot_hex, recorded_at, owed_at, owed_revision)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    app_event_id,
                    group_id_hex.as_ref(),
                    receiver_slot_hex,
                    now_i64,
                    bound_owed_at,
                    bound_revision,
                ],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Remember that the delivery `app_event_id` carries the specific owed row
    /// `owed` (`owed_at`, `revision`), before it is sent, so a stale failure
    /// cannot mutate or be attributed to a newer replacement owed row.
    pub fn record_history_delivery_send_for_owed(
        &self,
        app_event_id: &str,
        owed: &OwedHistoryDelivery,
        now: u64,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&owed.group_id_hex);
        self.lock()?
            .execute_cached(
                "INSERT OR REPLACE INTO history_delivery_sends
                     (app_event_id, group_id_hex, receiver_slot_hex, recorded_at, owed_at, owed_revision)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    app_event_id,
                    group_id_hex.as_ref(),
                    owed.receiver_slot_hex,
                    u64_to_i64(now)?,
                    u64_to_i64(owed.owed_at)?,
                    u64_to_i64(owed.revision)?,
                ],
            )
            .storage()?;
        Ok(())
    }

    /// Whether any outbound history-delivery send mappings exist.
    pub fn has_history_delivery_sends(&self) -> StorageResult<bool> {
        self.lock()?
            .query_row_cached("SELECT 1 FROM history_delivery_sends LIMIT 1", [], |_| {
                Ok(())
            })
            .optional()
            .storage()
            .map(|row| row.is_some())
    }

    /// Recorded `(group_id_hex, receiver_slot_hex)` destination for a sent
    /// history delivery `app_event_id`, if this device recorded sending it.
    pub fn history_delivery_send_destination(
        &self,
        app_event_id: &str,
    ) -> StorageResult<Option<(String, String)>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT group_id_hex, receiver_slot_hex FROM history_delivery_sends
                 WHERE app_event_id = ?1",
            )
            .storage()?;
        stmt.query_row(params![app_event_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()
            .storage()
    }

    /// Recorded `(group_id_hex, receiver_slot_hex, owed_at)` for a sent history
    /// delivery `app_event_id` whose bound `history_deliveries_owed` row
    /// still exists.
    pub fn history_delivery_send_owed_row(
        &self,
        app_event_id: &str,
    ) -> StorageResult<Option<(String, String, u64)>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT o.group_id_hex, o.receiver_slot_hex, o.owed_at
                 FROM history_delivery_sends s
                 JOIN history_deliveries_owed o
                   ON o.group_id_hex = s.group_id_hex
                  AND o.receiver_slot_hex = s.receiver_slot_hex
                  AND s.owed_at >= 0
                  AND s.owed_revision IS NOT NULL
                  AND o.owed_at = s.owed_at
                  AND o.revision = s.owed_revision
                 WHERE s.app_event_id = ?1",
            )
            .storage()?;
        let row: Option<(String, String, i64)> = stmt
            .query_row(params![app_event_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()
            .storage()?;
        row.map(|(group_id_hex, receiver_slot_hex, owed_at)| {
            Ok((group_id_hex, receiver_slot_hex, i64_to_u64(owed_at)?))
        })
        .transpose()
    }

    /// The delivery `app_event_id` reaches no one, because branch selection
    /// withdrew it or its publish failed for good: if this device recorded
    /// sending it, restore its owed row (`sent_at = NULL`, `revision += 1`)
    /// when `owed_at` is still within the shared retention window at `now`, or
    /// delete the expired owed row otherwise, and consume `app_event_id` from
    /// `history_delivery_sends` in the same transaction so a replayed failure
    /// notification is an idempotent no-op.
    ///
    /// When the restored row goes through Blossom (`blossom_due_at IS NOT NULL`)
    /// and `blossom_retry_at(blossom_attempts)` returns `Some(until)`, the
    /// backoff update (`blossom_due_at = until`, `blossom_attempts += 1`) runs
    /// inside the same transaction so a failed backoff write rolls back both
    /// the restore and the send-mapping deletion.
    pub fn owe_history_delivery_again_if_unexpired(
        &self,
        app_event_id: &str,
        now: u64,
        blossom_retry_at: impl FnOnce(u64) -> Option<u64>,
    ) -> StorageResult<HistoryDeliveryReoweOutcome> {
        if self
            .history_delivery_send_destination(app_event_id)?
            .is_none()
        {
            return Ok(HistoryDeliveryReoweOutcome::NotTracked);
        }
        let before = u64_to_i64(history_delivery_expired_before(now))?;
        self.connection.with_transaction(|| {
            let mut conn = self.lock()?;
            let Some((group_id_hex, receiver_slot_hex, bound_owed_at, bound_revision)): Option<(
                String,
                String,
                Option<i64>,
                Option<i64>,
            )> = conn
                .query_row_cached(
                    "SELECT group_id_hex, receiver_slot_hex, owed_at, owed_revision
                     FROM history_delivery_sends
                     WHERE app_event_id = ?1",
                    params![app_event_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()
                .storage()?
            else {
                return Ok(HistoryDeliveryReoweOutcome::NotTracked);
            };
            let outcome = if let (Some(owed_at), Some(owed_revision)) =
                (bound_owed_at.filter(|&ts| ts >= 0), bound_revision)
            {
                let mut stmt = conn
                    .prepare_cached(&format!(
                        "UPDATE history_deliveries_owed
                         SET sent_at = NULL, revision = revision + 1
                         WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2
                           AND owed_at = ?3 AND revision = ?4 AND owed_at >= ?5
                         RETURNING {OWED_COLUMNS}"
                    ))
                    .storage()?;
                let row: Option<OwedRow> = stmt
                    .query_row(
                        params![
                            group_id_hex,
                            receiver_slot_hex,
                            owed_at,
                            owed_revision,
                            before
                        ],
                        |row| row.try_into(),
                    )
                    .optional()
                    .storage()?;
                drop(stmt);
                if let Some(row) = row {
                    let mut owed = owed_delivery(row)?;
                    if owed.blossom_due_at.is_some() {
                        drop(conn);
                        let retry_at = blossom_retry_at(owed.blossom_attempts);
                        conn = self.lock()?;
                        if let Some(due_at) = retry_at {
                            conn.execute_cached(
                                "UPDATE history_deliveries_owed
                                 SET blossom_due_at = ?4, blossom_attempts = blossom_attempts + 1
                                 WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2
                                   AND revision = ?3 AND owed_at = ?5
                                   AND sent_at IS NULL AND blossom_due_at IS NOT NULL",
                                params![
                                    group_id_hex,
                                    receiver_slot_hex,
                                    u64_to_i64(owed.revision)?,
                                    u64_to_i64(due_at)?,
                                    owed_at,
                                ],
                            )
                            .storage()?;
                            owed.blossom_due_at = Some(due_at);
                            owed.blossom_attempts = owed.blossom_attempts.saturating_add(1);
                        }
                    }
                    HistoryDeliveryReoweOutcome::Restored(owed)
                } else {
                    let deleted = conn
                        .execute_cached(
                            "DELETE FROM history_deliveries_owed
                             WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2
                               AND owed_at = ?3 AND revision = ?4 AND owed_at < ?5",
                            params![
                                group_id_hex,
                                receiver_slot_hex,
                                owed_at,
                                owed_revision,
                                before
                            ],
                        )
                        .storage()?;
                    if deleted > 0 {
                        conn.execute_cached(
                            "UPDATE history_delivery_sends
                             SET owed_at = ?3, owed_revision = NULL
                             WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2",
                            params![group_id_hex, receiver_slot_hex, DETACHED_SEND_OWED_AT],
                        )
                        .storage()?;
                    }
                    HistoryDeliveryReoweOutcome::Expired
                }
            } else {
                HistoryDeliveryReoweOutcome::Expired
            };
            conn.execute_cached(
                "DELETE FROM history_delivery_sends WHERE app_event_id = ?1",
                params![app_event_id],
            )
            .storage()?;
            Ok(outcome)
        })
    }

    /// Every history still to be sent, oldest first.
    pub fn unsent_history_deliveries(&self) -> StorageResult<Vec<OwedHistoryDelivery>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {OWED_COLUMNS} FROM history_deliveries_owed WHERE sent_at IS NULL
                 ORDER BY owed_at, group_id_hex, receiver_slot_hex"
            ))
            .storage()?;
        let rows = stmt
            .query_map([], |row| row.try_into())
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter().map(owed_delivery).collect()
    }

    fn update_owed_delivery(
        &self,
        owed: &OwedHistoryDelivery,
        at: u64,
        sql: &str,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&owed.group_id_hex);
        self.lock()?
            .execute_cached(
                sql,
                params![
                    group_id_hex.as_ref(),
                    owed.receiver_slot_hex,
                    u64_to_i64(owed.revision)?,
                    u64_to_i64(at)?,
                    u64_to_i64(owed.owed_at)?
                ],
            )
            .storage()?;
        Ok(())
    }

    /// Send `owed` through Blossom from `now`, if it is still owed as it was
    /// read and goes inline.
    pub fn send_history_delivery_by_blossom(
        &self,
        owed: &OwedHistoryDelivery,
        now: u64,
    ) -> StorageResult<()> {
        self.update_owed_delivery(
            owed,
            now,
            "UPDATE history_deliveries_owed SET blossom_due_at = ?4
                 WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2
                   AND revision = ?3 AND owed_at = ?5
                   AND sent_at IS NULL AND blossom_due_at IS NULL",
        )
    }

    /// The histories to send through Blossom whose upload is due at `now`,
    /// soonest due first.
    pub fn due_blossom_history_deliveries(
        &self,
        now: u64,
    ) -> StorageResult<Vec<OwedHistoryDelivery>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {OWED_COLUMNS} FROM history_deliveries_owed
                 WHERE sent_at IS NULL AND blossom_due_at IS NOT NULL AND blossom_due_at <= ?1
                 ORDER BY blossom_due_at, owed_at, group_id_hex, receiver_slot_hex"
            ))
            .storage()?;
        let rows = stmt
            .query_map(params![u64_to_i64(now)?], |row| row.try_into())
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter().map(owed_delivery).collect()
    }

    /// A Blossom upload of `owed` failed: try again from `until`, if it is
    /// still owed as it was read.
    pub fn defer_blossom_history_delivery(
        &self,
        owed: &OwedHistoryDelivery,
        until: u64,
    ) -> StorageResult<()> {
        self.update_owed_delivery(
            owed,
            until,
            "UPDATE history_deliveries_owed
                 SET blossom_due_at = ?4, blossom_attempts = blossom_attempts + 1
                 WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2
                   AND revision = ?3 AND owed_at = ?5
                   AND sent_at IS NULL AND blossom_due_at IS NOT NULL",
        )
    }

    /// Mark `owed` sent at `now`, if it is still owed as it was read: a
    /// history owed again since, even while its deliveries went out, stays
    /// owed.
    pub fn mark_history_delivery_sent(
        &self,
        owed: &OwedHistoryDelivery,
        now: u64,
    ) -> StorageResult<()> {
        self.update_owed_delivery(
            owed,
            now,
            "UPDATE history_deliveries_owed SET sent_at = ?4
                 WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2
                   AND revision = ?3 AND owed_at = ?5 AND sent_at IS NULL",
        )
    }

    /// Forget `owed`, if it is still owed as it was read (`owed_at`,
    /// `revision`), once it can no longer be sent, and detach any send
    /// mappings for this `(group, receiver)` so a stale send cannot match a
    /// later replacement owed row.
    pub fn forget_history_delivery(&self, owed: &OwedHistoryDelivery) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&owed.group_id_hex);
        let revision_i64 = u64_to_i64(owed.revision)?;
        let owed_at_i64 = u64_to_i64(owed.owed_at)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let deleted = conn
                .execute_cached(
                    "DELETE FROM history_deliveries_owed
                     WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2
                       AND revision = ?3 AND owed_at = ?4 AND sent_at IS NULL",
                    params![
                        group_id_hex.as_ref(),
                        owed.receiver_slot_hex,
                        revision_i64,
                        owed_at_i64
                    ],
                )
                .storage()?;
            if deleted > 0 {
                conn.execute_cached(
                    "UPDATE history_delivery_sends
                     SET owed_at = ?3, owed_revision = NULL
                     WHERE group_id_hex = ?1 AND receiver_slot_hex = ?2",
                    params![
                        group_id_hex.as_ref(),
                        owed.receiver_slot_hex,
                        DETACHED_SEND_OWED_AT
                    ],
                )
                .storage()?;
            }
            Ok(())
        })
    }

    /// Keep a delivery until this device holds its chat and its bundle. One
    /// already parked is kept as it was. All but the newest 1,024 go.
    pub fn park_history_delivery(&self, delivery: &ParkedHistoryDelivery) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&delivery.group_id_hex);
        let (bundle, blossom, fetch_due_at, fetch_attempts) = match &delivery.bundle {
            ParkedBundle::Inline(bundle) => (Some(bundle.as_slice()), None, None, 0),
            ParkedBundle::Blossom {
                servers,
                fetch_due_at,
                fetch_attempts,
            } => (
                None,
                Some(servers.join("\n")),
                Some(u64_to_i64(*fetch_due_at)?),
                u64_to_i64(*fetch_attempts)?,
            ),
        };
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                &format!(
                    "INSERT OR IGNORE INTO history_deliveries_parked ({PARKED_COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
                ),
                params![
                    delivery.app_event_id,
                    group_id_hex.as_ref(),
                    delivery.sender_slot_hex,
                    delivery.sealed,
                    bundle,
                    blossom,
                    u64_to_i64(delivery.received_at)?,
                    fetch_due_at,
                    fetch_attempts
                ],
            )
            .storage()?;
            conn.execute_cached(
                "DELETE FROM history_deliveries_parked WHERE rowid IN (
                     SELECT rowid FROM history_deliveries_parked
                     ORDER BY received_at DESC, rowid DESC
                     LIMIT -1 OFFSET ?1
                 )",
                params![MAX_PARKED_HISTORY_DELIVERIES],
            )
            .storage()?;
            Ok(())
        })
    }

    /// The chats that parked deliveries name.
    pub fn parked_history_delivery_chats(&self) -> StorageResult<Vec<String>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT DISTINCT group_id_hex FROM history_deliveries_parked
                 ORDER BY group_id_hex",
            )
            .storage()?;
        stmt.query_map([], |row| row.get::<_, String>(0))
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()
    }

    /// Each chat parked deliveries name, and whether a fetch for one of them
    /// failed.
    pub fn parked_history_chats(&self) -> StorageResult<Vec<ParkedHistoryChat>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT group_id_hex, MAX(fetch_attempts > 0) FROM history_deliveries_parked
                 GROUP BY group_id_hex ORDER BY group_id_hex",
            )
            .storage()?;
        stmt.query_map([], |row| {
            Ok(ParkedHistoryChat {
                group_id_hex: row.get(0)?,
                retrying: row.get(1)?,
            })
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()
    }

    /// The deliveries parked for the chat `group_id_hex`, oldest first.
    pub fn parked_history_deliveries(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<ParkedHistoryDelivery>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {PARKED_COLUMNS} FROM history_deliveries_parked WHERE group_id_hex = ?1
                 ORDER BY received_at, rowid"
            ))
            .storage()?;
        let rows = stmt
            .query_map(params![group_id_hex.as_ref()], |row| row.try_into())
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter().map(parked_delivery).collect()
    }

    /// Up to `limit` parked Blossom deliveries whose fetch is due at `now`,
    /// soonest due first.
    pub fn due_parked_history_fetches(
        &self,
        now: u64,
        limit: usize,
    ) -> StorageResult<Vec<ParkedHistoryDelivery>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {PARKED_COLUMNS} FROM history_deliveries_parked
                 WHERE fetch_due_at IS NOT NULL AND fetch_due_at <= ?1
                 ORDER BY fetch_due_at, rowid LIMIT ?2"
            ))
            .storage()?;
        let rows = stmt
            .query_map(
                params![u64_to_i64(now)?, i64::try_from(limit).unwrap_or(i64::MAX)],
                |row| row.try_into(),
            )
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter().map(parked_delivery).collect()
    }

    /// A fetch of the parked delivery `app_event_id` failed: try again from
    /// `until`.
    pub fn defer_parked_history_fetch(&self, app_event_id: &str, until: u64) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "UPDATE history_deliveries_parked
                 SET fetch_due_at = ?2, fetch_attempts = fetch_attempts + 1
                 WHERE app_event_id = ?1 AND fetch_due_at IS NOT NULL",
                params![app_event_id, u64_to_i64(until)?],
            )
            .storage()?;
        Ok(())
    }

    /// Forget a parked delivery once it was imported or refused.
    pub fn drop_parked_history_delivery(&self, app_event_id: &str) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "DELETE FROM history_deliveries_parked WHERE app_event_id = ?1",
                params![app_event_id],
            )
            .storage()?;
        Ok(())
    }

    /// Drop owed, sent and parked deliveries past the shared retention boundary
    /// at `now`, preserving any `history_delivery_sends` mapping listed in
    /// `keep_send_event_ids` so still-retrying or un-handed-off carriers keep
    /// their destination mapping until they settle. Returns how many rows went.
    pub fn expire_history_deliveries_keeping_sends(
        &self,
        now: u64,
        keep_send_event_ids: &[String],
    ) -> StorageResult<usize> {
        self.expire_history_deliveries_inner(now, Some(keep_send_event_ids))
    }

    /// Drop owed and parked deliveries past the shared retention boundary at
    /// `now` while preserving every `history_delivery_sends` row (used when
    /// device-group outbound fanouts cannot be decoded so send liveness is
    /// unknown). Any send rows pointing at newly expired owed rows are
    /// detached so they cannot later mutate a fresh replacement owed row.
    pub fn expire_history_deliveries_preserving_all_sends(&self, now: u64) -> StorageResult<usize> {
        self.expire_history_deliveries_inner(now, None)
    }

    fn expire_history_deliveries_inner(
        &self,
        now: u64,
        keep_send_event_ids: Option<&[String]>,
    ) -> StorageResult<usize> {
        let before = u64_to_i64(history_delivery_expired_before(now))?;
        let keep_set: Option<std::collections::HashSet<&str>> =
            keep_send_event_ids.map(|ids| ids.iter().map(String::as_str).collect());
        // Every maintenance tick asks: read first, so nothing to expire takes
        // no writer transaction (mdk#2923, mdk#3479).
        let (expired_owed_or_parked, has_deletable_sends) = {
            let conn = self.lock()?;
            let owed_or_parked: bool = conn
                .query_row_cached(
                    "SELECT EXISTS(SELECT 1 FROM history_deliveries_owed WHERE owed_at < ?1)
                         OR EXISTS(SELECT 1 FROM history_deliveries_parked WHERE received_at < ?1)",
                    params![before],
                    |row| row.get(0),
                )
                .storage()?;
            let deletable_sends = match &keep_set {
                None => false,
                Some(keep_set) if keep_set.is_empty() => conn
                    .query_row_cached(
                        "SELECT EXISTS(SELECT 1 FROM history_delivery_sends WHERE recorded_at < ?1)",
                        params![before],
                        |row| row.get::<_, bool>(0),
                    )
                    .storage()?,
                Some(keep_set) => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT app_event_id FROM history_delivery_sends WHERE recorded_at < ?1",
                        )
                        .storage()?;
                    let ids = stmt
                        .query_map(params![before], |row| row.get::<_, String>(0))
                        .storage()?
                        .collect::<Result<Vec<_>, _>>()
                        .storage()?;
                    ids.iter().any(|id| !keep_set.contains(id.as_str()))
                }
            };
            (owed_or_parked, deletable_sends)
        };
        if !expired_owed_or_parked && !has_deletable_sends {
            return Ok(0);
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            // Detach any send mappings belonging to owed rows about to expire
            // so kept send rows cannot match a later replacement owed row.
            conn.execute_cached(
                "UPDATE history_delivery_sends
                 SET owed_at = ?2, owed_revision = NULL
                 WHERE EXISTS (
                     SELECT 1 FROM history_deliveries_owed o
                     WHERE o.group_id_hex = history_delivery_sends.group_id_hex
                       AND o.receiver_slot_hex = history_delivery_sends.receiver_slot_hex
                       AND o.owed_at < ?1
                 )",
                params![before, DETACHED_SEND_OWED_AT],
            )
            .storage()?;
            let owed = conn
                .execute_cached(
                    "DELETE FROM history_deliveries_owed WHERE owed_at < ?1",
                    params![before],
                )
                .storage()?;
            let sent = match &keep_set {
                None => 0,
                Some(keep_set) if keep_set.is_empty() => conn
                    .execute_cached(
                        "DELETE FROM history_delivery_sends WHERE recorded_at < ?1",
                        params![before],
                    )
                    .storage()?,
                Some(keep_set) => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT app_event_id FROM history_delivery_sends WHERE recorded_at < ?1",
                        )
                        .storage()?;
                    let expired_ids = stmt
                        .query_map(params![before], |row| row.get::<_, String>(0))
                        .storage()?
                        .collect::<Result<Vec<_>, _>>()
                        .storage()?;
                    drop(stmt);
                    let mut deleted = 0;
                    for id in expired_ids {
                        if !keep_set.contains(id.as_str()) {
                            deleted += conn
                                .execute_cached(
                                    "DELETE FROM history_delivery_sends
                                     WHERE app_event_id = ?1 AND recorded_at < ?2",
                                    params![id, before],
                                )
                                .storage()?;
                        }
                    }
                    deleted
                }
            };
            let parked = conn
                .execute_cached(
                    "DELETE FROM history_deliveries_parked WHERE received_at < ?1",
                    params![before],
                )
                .storage()?;
            Ok(owed + sent + parked)
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SqliteAppStorage {
    /// Runs `sql` on the account connection, to break and then mend the
    /// schema under a test. Test support only.
    pub fn execute_batch_for_test(&self, sql: &str) -> StorageResult<()> {
        self.lock()?.execute_batch(sql).storage()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    const DAY: u64 = 24 * 60 * 60;

    #[track_caller]
    fn park(store: &SqliteAppStorage, delivery: ParkedHistoryDelivery) {
        store.park_history_delivery(&delivery).unwrap();
    }

    fn parked(id: &str, chat: &str, at: u64) -> ParkedHistoryDelivery {
        ParkedHistoryDelivery {
            app_event_id: id.into(),
            group_id_hex: chat.into(),
            sender_slot_hex: "11".repeat(32),
            sealed: vec![1, 2],
            bundle: ParkedBundle::Inline(vec![3, 4]),
            received_at: at,
        }
    }

    fn located(id: &str, chat: &str, at: u64) -> ParkedHistoryDelivery {
        ParkedHistoryDelivery {
            bundle: ParkedBundle::Blossom {
                servers: vec!["https://a.example/".into(), "https://b.example/".into()],
                fetch_due_at: at,
                fetch_attempts: 0,
            },
            ..parked(id, chat, at)
        }
    }

    #[test]
    fn an_owed_history_stays_owed_until_sent_and_is_owed_again_on_withdrawal() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store.owe_history_delivery("bb", "s2", 20).unwrap();
        store.owe_history_delivery("aa", "s1", 10).unwrap();
        let owed = store.unsent_history_deliveries().unwrap();
        assert_eq!(
            owed.iter()
                .map(|owed| (owed.group_id_hex.as_str(), owed.owed_at))
                .collect::<Vec<_>>(),
            [("aa", 10), ("bb", 20)]
        );

        store.mark_history_delivery_sent(&owed[0], 30).unwrap();
        assert_eq!(
            store.unsent_history_deliveries().unwrap(),
            [owed[1].clone()]
        );
        // Sent, so not forgotten.
        store.forget_history_delivery(&owed[0]).unwrap();

        // Owed again by a new add while its send was out: it stays owed.
        store.owe_history_delivery("bb", "s2", 40).unwrap();
        store.mark_history_delivery_sent(&owed[1], 41).unwrap();
        assert_eq!(store.unsent_history_deliveries().unwrap()[0].owed_at, 40);

        assert_eq!(store.history_delivery_send_destination("e1").unwrap(), None);
        store
            .record_history_delivery_send("e1", "aa", "s1", 30)
            .unwrap();
        assert_eq!(
            store.history_delivery_send_destination("e1").unwrap(),
            Some(("aa".to_owned(), "s1".to_owned()))
        );
        assert_eq!(store.history_delivery_send_destination("e9").unwrap(), None);
        assert!(matches!(
            store
                .owe_history_delivery_again_if_unexpired("e1", 40, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Restored(_)
        ));
        // Consumed on first re-owe so a replayed failure is an idempotent no-op.
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("e1", 40, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::NotTracked
        );
        let again = store.unsent_history_deliveries().unwrap();
        assert_eq!(
            (again[0].group_id_hex.as_str(), again[0].owed_at),
            ("aa", 10),
            "owed again from the add"
        );
        // Owed again while its deliveries went out, as a withdrawal or
        // failure drained mid-send does: the send's mark leaves it owed.
        store
            .record_history_delivery_send("e2", "aa", "s1", 41)
            .unwrap();
        assert!(matches!(
            store
                .owe_history_delivery_again_if_unexpired("e2", 41, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Restored(_)
        ));
        store.mark_history_delivery_sent(&again[0], 42).unwrap();
        let again = store.unsent_history_deliveries().unwrap();
        assert_eq!(again[0].group_id_hex, "aa");
        // Not a delivery this device sent: nothing to owe again.
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("e9", 42, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::NotTracked
        );
        assert_eq!(store.unsent_history_deliveries().unwrap().len(), 2);

        store.forget_history_delivery(&again[0]).unwrap();
        assert_eq!(store.unsent_history_deliveries().unwrap().len(), 1);
        store
            .record_history_delivery_send("e3", "aa", "s1", 43)
            .unwrap();
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("e3", 43, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
    }

    #[test]
    fn a_history_too_long_for_inline_goes_through_blossom_until_owed_afresh() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store.owe_history_delivery("aa", "s1", 10).unwrap();
        let owed = store.unsent_history_deliveries().unwrap().remove(0);
        assert_eq!((owed.blossom_due_at, owed.blossom_attempts), (None, 0));
        assert!(
            store
                .due_blossom_history_deliveries(100)
                .unwrap()
                .is_empty()
        );
        // Deferring goes only for a history that goes through Blossom.
        store.defer_blossom_history_delivery(&owed, 50).unwrap();
        assert_eq!(store.unsent_history_deliveries().unwrap()[0], owed);

        store.send_history_delivery_by_blossom(&owed, 20).unwrap();
        let blossom = store.due_blossom_history_deliveries(20).unwrap().remove(0);
        assert_eq!(blossom.blossom_due_at, Some(20));
        // Once by Blossom, it stays so.
        store
            .send_history_delivery_by_blossom(&blossom, 30)
            .unwrap();
        store.defer_blossom_history_delivery(&blossom, 90).unwrap();
        assert!(store.due_blossom_history_deliveries(89).unwrap().is_empty());
        let deferred = store.due_blossom_history_deliveries(90).unwrap().remove(0);
        assert_eq!(
            (deferred.blossom_due_at, deferred.blossom_attempts),
            (Some(90), 1)
        );

        // Owed again by a withdrawal, it still goes through Blossom; a defer
        // read before that leaves the newer obligation due.
        store
            .record_history_delivery_send("e1", "aa", "s1", 40)
            .unwrap();
        assert!(matches!(
            store
                .owe_history_delivery_again_if_unexpired("e1", 40, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Restored(_)
        ));
        store
            .defer_blossom_history_delivery(&deferred, 500)
            .unwrap();
        let again = store.due_blossom_history_deliveries(90).unwrap().remove(0);
        assert_eq!(again.revision, deferred.revision + 1);
        assert!(
            !store.history_delivery_is_current(&deferred).unwrap(),
            "a detached upload cannot take a newer obligation"
        );
        assert!(store.history_delivery_is_current(&again).unwrap());
        store.mark_history_delivery_sent(&again, 95).unwrap();
        assert!(!store.history_delivery_is_current(&again).unwrap());
        assert!(
            store
                .due_blossom_history_deliveries(1_000)
                .unwrap()
                .is_empty()
        );

        // Owed afresh by a new add, it goes inline until found too long.
        store.owe_history_delivery("aa", "s1", 100).unwrap();
        let fresh = store.unsent_history_deliveries().unwrap().remove(0);
        assert_eq!((fresh.blossom_due_at, fresh.blossom_attempts), (None, 0));
        assert!(store.history_delivery_is_current(&fresh).unwrap());
        assert!(!store.history_delivery_is_current(&again).unwrap());
    }

    #[test]
    fn a_parked_blossom_delivery_is_fetched_when_due_and_deferred_on_failure() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        park(&store, parked("e1", "aa", 10));
        park(&store, located("e2", "aa", 12));
        park(&store, located("e3", "bb", 11));
        assert_eq!(
            store.parked_history_deliveries("aa").unwrap(),
            [parked("e1", "aa", 10), located("e2", "aa", 12)]
        );
        assert_eq!(
            store.due_parked_history_fetches(12, 8).unwrap(),
            [located("e3", "bb", 11), located("e2", "aa", 12)]
        );
        assert_eq!(store.due_parked_history_fetches(12, 1).unwrap().len(), 1);
        assert!(store.due_parked_history_fetches(10, 8).unwrap().is_empty());
        let chats = |retrying: [bool; 2]| {
            [("aa", retrying[0]), ("bb", retrying[1])].map(|(chat, retrying)| ParkedHistoryChat {
                group_id_hex: chat.into(),
                retrying,
            })
        };
        assert_eq!(store.parked_history_chats().unwrap(), chats([false; 2]));

        let prepared = located("e2", "aa", 12);
        assert!(store.parked_history_delivery_is_current(&prepared).unwrap());
        store.defer_parked_history_fetch("e2", 70).unwrap();
        assert!(
            store.parked_history_delivery_is_current(&prepared).unwrap(),
            "retry timing does not replace the received delivery"
        );
        // An inline delivery has no fetch to defer.
        store.defer_parked_history_fetch("e1", 70).unwrap();
        // One deferred fetch marks its chat as retrying.
        assert_eq!(store.parked_history_chats().unwrap(), chats([true, false]));
        assert_eq!(
            store.due_parked_history_fetches(69, 8).unwrap(),
            [located("e3", "bb", 11)]
        );
        let ParkedBundle::Blossom {
            fetch_due_at,
            fetch_attempts,
            ..
        } = &store.due_parked_history_fetches(70, 8).unwrap()[1].bundle
        else {
            panic!("a Blossom delivery");
        };
        assert_eq!((*fetch_due_at, *fetch_attempts), (70, 1));
        assert_eq!(
            store.parked_history_deliveries("aa").unwrap()[0],
            parked("e1", "aa", 10)
        );
    }

    #[test]
    fn a_parked_delivery_is_kept_once_per_event_and_found_by_its_chat() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        park(&store, parked("e1", "aa", 10));
        let mut duplicate = parked("e1", "aa", 11);
        duplicate.bundle = ParkedBundle::Inline(vec![9]);
        store.park_history_delivery(&duplicate).unwrap();
        park(&store, parked("e2", "bb", 12));
        park(&store, parked("e3", "aa", 13));

        assert_eq!(store.parked_history_delivery_chats().unwrap(), ["aa", "bb"]);
        assert_eq!(
            store.parked_history_deliveries("aa").unwrap(),
            [parked("e1", "aa", 10), parked("e3", "aa", 13)]
        );
        assert!(
            store
                .parked_history_delivery_is_current(&parked("e1", "aa", 10))
                .unwrap()
        );
        assert!(
            !store
                .parked_history_delivery_is_current(&duplicate)
                .unwrap()
        );
        store.drop_parked_history_delivery("e1").unwrap();
        assert!(
            !store
                .parked_history_delivery_is_current(&parked("e1", "aa", 10))
                .unwrap()
        );
        assert_eq!(
            store.parked_history_deliveries("aa").unwrap(),
            [parked("e3", "aa", 13)]
        );
    }

    #[test]
    fn deliveries_go_after_a_week_and_parked_ones_beyond_the_cap() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store.owe_history_delivery("aa", "s1", DAY).unwrap();
        store.owe_history_delivery("bb", "s1", 2 * DAY).unwrap();
        park(&store, parked("old", "aa", DAY));
        park(&store, parked("kept", "aa", 2 * DAY));
        store
            .record_history_delivery_send("e1", "aa", "s1", DAY)
            .unwrap();
        assert_eq!(
            store
                .expire_history_deliveries_keeping_sends(8 * DAY + 1, &[])
                .unwrap(),
            3
        );
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("e1", 8 * DAY + 1, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::NotTracked
        );
        assert_eq!(
            store.unsent_history_deliveries().unwrap()[0].group_id_hex,
            "bb"
        );
        assert_eq!(
            store.parked_history_deliveries("aa").unwrap(),
            [parked("kept", "aa", 2 * DAY)]
        );

        for index in 0..MAX_PARKED_HISTORY_DELIVERIES {
            park(&store, parked(&format!("e{index}"), "cc", 3 * DAY));
        }
        assert!(store.parked_history_deliveries("aa").unwrap().is_empty());
        assert_eq!(
            store.parked_history_deliveries("cc").unwrap().len() as i64,
            MAX_PARKED_HISTORY_DELIVERIES
        );
    }

    #[test]
    fn expire_keeping_sends_preserves_live_mappings_and_unexpired_reowe_enforces_boundary() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store.owe_history_delivery("aa", "s1", DAY).unwrap();
        let owed_aa = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .mark_history_delivery_sent(&owed_aa, DAY + 10)
            .unwrap();
        store
            .record_history_delivery_send("reowed", "aa", "s1", DAY)
            .unwrap();
        store
            .record_history_delivery_send("live", "aa", "s1", DAY)
            .unwrap();
        store
            .record_history_delivery_send("settled", "aa", "s1", DAY)
            .unwrap();

        assert_eq!(
            store.history_delivery_send_owed_row("reowed").unwrap(),
            Some(("aa".to_owned(), "s1".to_owned(), DAY))
        );
        assert!(
            !history_delivery_is_expired(DAY, 8 * DAY),
            "exact retention boundary is still unexpired"
        );
        assert!(
            history_delivery_is_expired(DAY, history_delivery_expires_at(DAY)),
            "first second past retention boundary is expired"
        );

        // Before expiry, `owe_history_delivery_again_if_unexpired` restores `sent_at = NULL`
        // and consumes the handled send mapping.
        assert!(matches!(
            store
                .owe_history_delivery_again_if_unexpired("reowed", 8 * DAY, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Restored(_)
        ));
        assert_eq!(
            store.history_delivery_send_destination("reowed").unwrap(),
            None
        );
        let restored = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .record_history_delivery_send_for_owed("expired_fail", &restored, 8 * DAY)
            .unwrap();
        store
            .mark_history_delivery_sent(&restored, 8 * DAY)
            .unwrap();

        // Past expiry, `owe_history_delivery_again_if_unexpired` deletes the expired owed row
        // instead of restoring it and consumes the handled send mapping.
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("expired_fail", 8 * DAY + 1, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert_eq!(
            store
                .history_delivery_send_destination("expired_fail")
                .unwrap(),
            None
        );
        assert!(store.unsent_history_deliveries().unwrap().is_empty());
        assert_eq!(store.history_delivery_send_owed_row("live").unwrap(), None);

        // Retention cleanup keeps `live` while dropping `settled`, and is a no-op once only
        // `live` remains.
        assert_eq!(
            store
                .expire_history_deliveries_keeping_sends(8 * DAY + 1, &["live".to_owned()])
                .unwrap(),
            1
        );
        assert_eq!(
            store.history_delivery_send_destination("live").unwrap(),
            Some(("aa".to_owned(), "s1".to_owned()))
        );
        assert_eq!(
            store.history_delivery_send_destination("settled").unwrap(),
            None
        );
        assert_eq!(
            store
                .expire_history_deliveries_keeping_sends(8 * DAY + 1, &["live".to_owned()])
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .expire_history_deliveries_keeping_sends(8 * DAY + 1, &[])
                .unwrap(),
            1
        );
        assert_eq!(
            store.history_delivery_send_destination("live").unwrap(),
            None
        );
    }

    #[test]
    fn blossom_reowe_applies_backoff_atomically_and_rolls_back_on_backoff_error() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store.owe_history_delivery("aa", "s1", DAY).unwrap();
        let owed = store.unsent_history_deliveries().unwrap().remove(0);
        store.send_history_delivery_by_blossom(&owed, DAY).unwrap();
        let blossom = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .mark_history_delivery_sent(&blossom, DAY + 10)
            .unwrap();
        store
            .record_history_delivery_send("b1", "aa", "s1", DAY + 10)
            .unwrap();

        // Fail ONLY the second UPDATE (the Blossom backoff write) while
        // letting the first UPDATE (restoring `sent_at = NULL`) succeed.
        store
            .execute_batch_for_test(
                "CREATE TRIGGER fail_blossom_backoff BEFORE UPDATE OF blossom_due_at ON history_deliveries_owed
                 BEGIN SELECT RAISE(FAIL, 'injected blossom backoff failure'); END;",
            )
            .unwrap();
        let err = store
            .owe_history_delivery_again_if_unexpired("b1", DAY + 20, |attempts| {
                Some(DAY + 20 + 60 * (attempts + 1))
            })
            .unwrap_err();
        assert!(
            matches!(err, cgka_traits::storage::StorageError::Backend(msg) if msg.contains("injected blossom backoff failure"))
        );
        // Rollback must preserve BOTH `sent_at` (row stays sent) and the
        // `history_delivery_sends` mapping so retry restores and backs off.
        assert!(store.unsent_history_deliveries().unwrap().is_empty());
        assert_eq!(
            store.history_delivery_send_destination("b1").unwrap(),
            Some(("aa".to_owned(), "s1".to_owned()))
        );

        store
            .execute_batch_for_test("DROP TRIGGER fail_blossom_backoff;")
            .unwrap();
        let outcome = store
            .owe_history_delivery_again_if_unexpired("b1", DAY + 20, |attempts| {
                // Re-entering storage from the callback must not deadlock on
                // the connection mutex guard.
                assert_eq!(store.unsent_history_deliveries().unwrap().len(), 1);
                assert_eq!(
                    store.history_delivery_send_destination("b1").unwrap(),
                    Some(("aa".to_owned(), "s1".to_owned()))
                );
                Some(DAY + 20 + 60 * (attempts + 1))
            })
            .unwrap();
        let HistoryDeliveryReoweOutcome::Restored(restored) = outcome else {
            panic!("expected Restored, got {outcome:?}");
        };
        assert_eq!(restored.blossom_due_at, Some(DAY + 80));
        assert_eq!(restored.blossom_attempts, 1);
        assert_eq!(store.history_delivery_send_destination("b1").unwrap(), None);
        assert!(
            store
                .due_blossom_history_deliveries(DAY + 79)
                .unwrap()
                .is_empty()
        );
        let due = store.due_blossom_history_deliveries(DAY + 80).unwrap();
        assert_eq!(due, vec![restored]);
    }

    #[test]
    fn stale_send_mapping_does_not_mutate_or_match_fresh_replacement_owed_row() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();

        // 1. Original owed row is sent and marked sent, then expires while its
        //    send mapping is preserved for an in-flight carrier.
        store.owe_history_delivery("aa", "s1", DAY).unwrap();
        let original = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .record_history_delivery_send_for_owed("old-send", &original, DAY + 10)
            .unwrap();
        store
            .mark_history_delivery_sent(&original, DAY + 10)
            .unwrap();

        assert_eq!(
            store
                .expire_history_deliveries_keeping_sends(8 * DAY + 1, &["old-send".to_owned()])
                .unwrap(),
            1
        );
        assert_eq!(
            store.history_delivery_send_destination("old-send").unwrap(),
            Some(("aa".to_owned(), "s1".to_owned()))
        );

        // 2. A fresh replacement owed row is created for the same (group, slot)
        //    and marked sent (even at a Blossom delivery with a new timestamp).
        store
            .owe_delta_history_delivery("aa", "s1", 8 * DAY + 5, 12, 8 * DAY + 4)
            .unwrap();
        let replacement = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .send_history_delivery_by_blossom(&replacement, 8 * DAY + 5)
            .unwrap();
        let replacement = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .record_history_delivery_send_for_owed("new-send", &replacement, 8 * DAY + 6)
            .unwrap();
        store
            .mark_history_delivery_sent(&replacement, 8 * DAY + 6)
            .unwrap();

        // Stale `old-send` must NOT inspect or mutate `replacement`.
        assert_eq!(
            store.history_delivery_send_owed_row("old-send").unwrap(),
            None
        );
        assert_eq!(
            store.history_delivery_send_owed_row("new-send").unwrap(),
            Some(("aa".to_owned(), "s1".to_owned(), 8 * DAY + 5))
        );
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("old-send", 8 * DAY + 10, |_| {
                    panic!("stale send must not invoke Blossom retry backoff for replacement row");
                })
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert_eq!(
            store.history_delivery_send_destination("old-send").unwrap(),
            None
        );
        assert!(
            store.unsent_history_deliveries().unwrap().is_empty(),
            "replacement row must stay sent (not reset to unsent)"
        );

        // 3. Even under backwards clock skew where a replacement row reuses the
        //    exact same `owed_at` as an expired row, the detached sentinel
        //    prevents a stale kept send from matching it.
        store.owe_history_delivery("bb", "s2", DAY).unwrap();
        let orig_bb = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .record_history_delivery_send_for_owed("old-bb", &orig_bb, DAY)
            .unwrap();
        store.mark_history_delivery_sent(&orig_bb, DAY).unwrap();
        assert_eq!(
            store
                .expire_history_deliveries_preserving_all_sends(8 * DAY + 1)
                .unwrap(),
            1
        );
        assert_eq!(
            store.history_delivery_send_destination("old-bb").unwrap(),
            Some(("bb".to_owned(), "s2".to_owned()))
        );
        store.owe_history_delivery("bb", "s2", DAY).unwrap();
        let repl_bb = store.unsent_history_deliveries().unwrap().remove(0);
        store.mark_history_delivery_sent(&repl_bb, DAY + 1).unwrap();
        assert_eq!(
            store.history_delivery_send_owed_row("old-bb").unwrap(),
            None
        );
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("old-bb", DAY + 2, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert!(store.unsent_history_deliveries().unwrap().is_empty());
    }

    #[test]
    fn expired_detached_upload_cannot_match_or_delete_fresh_replacement_owed_row() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store.owe_history_delivery("aa", "s1", DAY).unwrap();
        let orig = store.unsent_history_deliveries().unwrap().remove(0);
        assert_eq!(orig.revision, 0);

        // Expire the original row, then create a fresh replacement row (which
        // also starts at revision 0 for the now-empty primary key).
        assert_eq!(
            store
                .expire_history_deliveries_keeping_sends(8 * DAY + 1, &[])
                .unwrap(),
            1
        );
        store
            .owe_delta_history_delivery("aa", "s1", 8 * DAY + 5, 4, 8 * DAY + 4)
            .unwrap();
        let replacement = store.unsent_history_deliveries().unwrap().remove(0);
        assert_eq!(replacement.revision, 0);
        assert_ne!(replacement.owed_at, orig.owed_at);

        // Stale `orig` must not be current and must not delete or mutate `replacement`.
        assert!(!store.history_delivery_is_current(&orig).unwrap());
        assert!(store.history_delivery_is_current(&replacement).unwrap());
        store.forget_history_delivery(&orig).unwrap();
        store
            .mark_history_delivery_sent(&orig, 8 * DAY + 6)
            .unwrap();
        store
            .send_history_delivery_by_blossom(&orig, 8 * DAY + 6)
            .unwrap();
        assert_eq!(
            store.unsent_history_deliveries().unwrap(),
            vec![replacement]
        );
    }

    #[test]
    fn forget_and_upsert_replacement_detach_prior_send_mappings() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();

        // 1. Multi-bundle send records bundle 1, then bundle 2 hits refusal/expiry
        //    and calls `forget_history_delivery`. A fresh replacement row at the
        //    same timestamp (revision 0) must not be matched or mutated by bundle 1.
        store.owe_history_delivery("cc", "s3", DAY).unwrap();
        let orig = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .record_history_delivery_send_for_owed("bundle-1", &orig, DAY)
            .unwrap();
        store.forget_history_delivery(&orig).unwrap();

        store.owe_history_delivery("cc", "s3", DAY).unwrap();
        let repl = store.unsent_history_deliveries().unwrap().remove(0);
        store.mark_history_delivery_sent(&repl, DAY + 1).unwrap();
        assert_eq!(
            store.history_delivery_send_owed_row("bundle-1").unwrap(),
            None
        );
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("bundle-1", DAY + 2, |_| {
                    panic!("forgotten send must not apply Blossom retry backoff to replacement");
                })
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert!(store.unsent_history_deliveries().unwrap().is_empty());

        // 2. Replacing an owed row via `owe_delta_history_delivery` detaches any
        //    prior send mapping so its late failure cannot mutate the replacement.
        store.owe_history_delivery("dd", "s4", DAY).unwrap();
        store
            .record_history_delivery_send("pre-send", "dd", "s4", DAY + 1)
            .unwrap();
        store
            .owe_delta_history_delivery("dd", "s4", DAY + 50, 7, DAY + 40)
            .unwrap();
        let repl_dd = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .send_history_delivery_by_blossom(&repl_dd, DAY + 50)
            .unwrap();
        let repl_dd = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .mark_history_delivery_sent(&repl_dd, DAY + 51)
            .unwrap();
        assert_eq!(
            store.history_delivery_send_owed_row("pre-send").unwrap(),
            None
        );
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("pre-send", DAY + 52, |_| {
                    panic!("detached send must not apply Blossom retry backoff to replacement");
                })
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert!(store.unsent_history_deliveries().unwrap().is_empty());

        // 3. `record_history_delivery_send` without a matching owed row writes a
        //    detached mapping (never unrestricted NULL) so a future owed row is immune.
        store
            .record_history_delivery_send("orphan-send", "ee", "s5", DAY)
            .unwrap();
        store.owe_history_delivery("ee", "s5", DAY + 10).unwrap();
        let repl_ee = store.unsent_history_deliveries().unwrap().remove(0);
        store
            .mark_history_delivery_sent(&repl_ee, DAY + 11)
            .unwrap();
        assert_eq!(
            store.history_delivery_send_owed_row("orphan-send").unwrap(),
            None
        );
        assert_eq!(
            store
                .owe_history_delivery_again_if_unexpired("orphan-send", DAY + 12, |_| None)
                .unwrap(),
            HistoryDeliveryReoweOutcome::Expired
        );
        assert!(store.unsent_history_deliveries().unwrap().is_empty());
    }
}

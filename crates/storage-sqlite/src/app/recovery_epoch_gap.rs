//! Gen-3 durable owner for unresolved MLS epoch gaps (`account_recovery_epoch_gaps`).
//!
//! One row per group holds the stalled epoch, arrival-epoch evidence floor,
//! first-opened timestamp, visit budget, durable pacing, exhaustion/parking,
//! and user retirement. Coverage is the intra-visit cursor; finishing a sweep
//! never resolves MLS debt.

use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension, params};

use super::account_recovery::{
    ParkedRecoveryObligation, RecoveryCause, RecoveryDemand, RecoveryDemandTicket,
    RecoveryEligibility, RecoveryPredicate,
};
use crate::app::recovery_coverage::uncover_route_relays_tx;
use crate::base::connection::CachedSql;
use crate::{
    CopyFloorReason, SqliteAppStorage, SqliteResultExt, TransportReconciliationRoute, i64_to_u64,
};

/// One group's durable Gen-3 epoch-gap state. Not `Debug`: carries `group_id`.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryEpochGap {
    pub group_id: Vec<u8>,
    pub ticket: RecoveryDemandTicket,
    pub stalled_epoch: u64,
    pub evidence_floor_epoch: u64,
    pub opened_at_ms: u64,
    pub updated_at_ms: u64,
    pub visits: u64,
    pub in_progress: bool,
    pub visit_until_seconds: u64,
    pub next_retry_at_seconds: u64,
    pub exhausted: bool,
    pub parked_at_ms: Option<u64>,
    pub retired: bool,
}

/// One group's unresolved epoch-gap stall boundary and episode open timestamp
/// (`account_recovery_epoch_gaps`). Not `Debug`: carries `group_id`.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryEpochGapOpenSince {
    pub group_id: Vec<u8>,
    pub stalled_epoch: u64,
    pub opened_at_ms: u64,
}

/// The current missing epoch's return-visit state. No identities for logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryEpochGapRetry {
    /// Visits begun, including an unfinished visit resumed after restart.
    pub visits: u64,
    /// Its uncovered ledger ranges are still being swept/admitted.
    pub in_progress: bool,
    /// Last history second this visit was opened to check.
    pub visit_until_seconds: u64,
    /// No more automatic visits at this epoch without explicit repair.
    pub exhausted: bool,
    /// The next visit's durable earliest start; zero during a visit.
    pub next_retry_at_seconds: u64,
}

/// One route's bounded uncover scope for an epoch-gap return visit. When
/// `relays` is non-empty, only those relays' stored coverage is removed (sparing
/// best-effort relays). Not `Debug`: carries route and relays.
#[derive(Clone, Copy)]
pub struct RecoveryEpochGapScope<'a> {
    pub route: &'a TransportReconciliationRoute,
    pub since_seconds: u64,
    pub relays: &'a [String],
}

fn integer(value: u64) -> StorageResult<i64> {
    i64::try_from(value)
        .map_err(|_| StorageError::Serialization("epoch-gap retry value outside range".into()))
}

fn milliseconds(seconds: i64) -> StorageResult<i64> {
    seconds
        .checked_mul(1000)
        .filter(|value| *value >= 0)
        .ok_or_else(|| {
            StorageError::Serialization("recovery timestamp outside supported range".into())
        })
}

fn invalid_gap() -> StorageError {
    StorageError::Serialization("invalid epoch-gap recovery row".into())
}

type RawGapRow = (
    Vec<u8>,
    Vec<u8>,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    bool,
    i64,
    i64,
    bool,
    Option<i64>,
    bool,
);

fn decode_gap(raw: RawGapRow) -> StorageResult<RecoveryEpochGap> {
    let (
        group_id,
        id,
        revision,
        stalled_epoch,
        evidence_floor_epoch,
        opened_at_ms,
        updated_at_ms,
        visits,
        in_progress,
        visit_until_seconds,
        next_retry_at_seconds,
        exhausted,
        parked_at_ms,
        retired,
    ) = raw;
    Ok(RecoveryEpochGap {
        group_id,
        ticket: RecoveryDemandTicket {
            id: id.try_into().map_err(|_| invalid_gap())?,
            revision: i64_to_u64(revision)?,
        },
        stalled_epoch: i64_to_u64(stalled_epoch)?,
        evidence_floor_epoch: i64_to_u64(evidence_floor_epoch)?,
        opened_at_ms: i64_to_u64(opened_at_ms)?,
        updated_at_ms: i64_to_u64(updated_at_ms)?,
        visits: i64_to_u64(visits)?,
        in_progress,
        visit_until_seconds: i64_to_u64(visit_until_seconds)?,
        next_retry_at_seconds: i64_to_u64(next_retry_at_seconds)?,
        exhausted,
        parked_at_ms: parked_at_ms.map(i64_to_u64).transpose()?,
        retired,
    })
}

pub(crate) fn arm_epoch_tx(
    conn: &Connection,
    group: &[u8],
    epoch: i64,
    now: i64,
) -> StorageResult<()> {
    join_epoch_tx(conn, group, epoch, now, false)
}

pub(crate) fn arm_released_epoch_tx(
    conn: &Connection,
    group: &[u8],
    epoch: i64,
    now: i64,
) -> StorageResult<()> {
    join_epoch_tx(conn, group, epoch, now, true)
}

/// Upsert one group's epoch-gap row inside the caller's transaction.
///
/// - A higher `stalled_epoch` opens a fresh visit budget at that epoch,
///   keeping `opened_at_ms` and `evidence_floor_epoch` across active partial
///   advances (`retired = 0 AND exhausted = 0`) so one continuous stall episode
///   stays bounded, while resetting both `opened_at_ms` and
///   `evidence_floor_epoch` when reopening a previously parked (`exhausted = 1`)
///   or dismissed (`retired = 1`) gap so the fresh gap gets a full hold window.
/// - Same-epoch or older ordinary arms are no-ops, preserving quiescence.
/// - Same-epoch or older released-receipt arms revise an *active, idle* gap
///   (`retired = 0 AND exhausted = 0 AND in_progress = 0`) without resetting
///   its visit pacing. Already-exhausted/parked or retired gaps stay untouched
///   so `HistoryNotice` never flickers park -> unpark -> re-park, and an
///   in-flight visit keeps its `revision` so `finish_recovery_epoch_gap_retry`
///   can settle it (its newly uncovered event second is already visible in
///   `recovery_coverage`).
fn join_epoch_tx(
    conn: &Connection,
    group: &[u8],
    epoch: i64,
    now: i64,
    released_input: bool,
) -> StorageResult<()> {
    let now_ms = milliseconds(now)?;
    conn.execute_cached(
        "INSERT INTO account_recovery_epoch_gaps
         (group_id, stalled_epoch, evidence_floor_epoch, opened_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?2, ?3, ?3)
         ON CONFLICT(group_id) DO UPDATE SET
             evidence_floor_epoch = CASE
                 WHEN excluded.stalled_epoch > stalled_epoch AND retired = 0 AND exhausted = 0
                     THEN MIN(evidence_floor_epoch, excluded.stalled_epoch)
                 WHEN excluded.stalled_epoch > stalled_epoch
                     THEN excluded.stalled_epoch
                 ELSE evidence_floor_epoch
             END,
             opened_at_ms = CASE
                 WHEN excluded.stalled_epoch > stalled_epoch AND (retired = 1 OR exhausted = 1)
                     THEN excluded.opened_at_ms
                 ELSE opened_at_ms
             END,
             stalled_epoch = MAX(stalled_epoch, excluded.stalled_epoch),
             revision = revision + 1,
             updated_at_ms = excluded.updated_at_ms,
             visits = CASE WHEN excluded.stalled_epoch > stalled_epoch THEN 0 ELSE visits END,
             in_progress = CASE WHEN excluded.stalled_epoch > stalled_epoch THEN 0 ELSE in_progress END,
             visit_until_seconds = CASE WHEN excluded.stalled_epoch > stalled_epoch THEN 0 ELSE visit_until_seconds END,
             next_retry_at_seconds = CASE WHEN excluded.stalled_epoch > stalled_epoch THEN 0 ELSE next_retry_at_seconds END,
             exhausted = CASE WHEN excluded.stalled_epoch > stalled_epoch THEN 0 ELSE exhausted END,
             parked_at_ms = CASE WHEN excluded.stalled_epoch > stalled_epoch THEN NULL ELSE parked_at_ms END,
             retired = CASE WHEN excluded.stalled_epoch > stalled_epoch THEN 0 ELSE retired END
         WHERE excluded.stalled_epoch > stalled_epoch
            OR (?4 AND retired = 0 AND exhausted = 0 AND in_progress = 0)",
        params![group, epoch, now_ms, released_input],
    )
    .storage()?;
    Ok(())
}

/// Remove a group's Gen-3 epoch-gap state inside a group deletion/forget
/// transaction.
pub(crate) fn delete_group_epoch_gaps_tx(
    conn: &Connection,
    group_id: &[u8],
) -> StorageResult<usize> {
    conn.execute_cached(
        "DELETE FROM account_recovery_epoch_gaps WHERE group_id = ?1",
        [group_id],
    )
    .storage()
}

/// Explicit repair grants every non-retired epoch gap a fresh visit budget and
/// unparks parked gaps, resetting their evidence floor to `stalled_epoch`.
pub(crate) fn rearm_all_epoch_gaps_tx(conn: &Connection) -> StorageResult<()> {
    conn.execute_cached(
        "UPDATE account_recovery_epoch_gaps
         SET visits = 0,
             in_progress = 0,
             visit_until_seconds = 0,
             next_retry_at_seconds = 0,
             exhausted = 0,
             parked_at_ms = NULL,
             evidence_floor_epoch = CASE WHEN exhausted = 1 THEN stalled_epoch ELSE evidence_floor_epoch END,
             revision = revision + 1
         WHERE retired = 0",
        [],
    )
    .storage()?;
    Ok(())
}

fn active_gap_rows(conn: &Connection) -> StorageResult<Vec<RawGapRow>> {
    crate::app::query_rows(
        conn,
        "SELECT group_id, id, revision, stalled_epoch, evidence_floor_epoch,
                    opened_at_ms, updated_at_ms, visits, in_progress,
                    visit_until_seconds, next_retry_at_seconds, exhausted,
                    parked_at_ms, retired
             FROM account_recovery_epoch_gaps
             WHERE retired = 0
             ORDER BY id",
        [],
        |row| RawGapRow::try_from(row),
    )
}

pub(crate) fn pending_epoch_gap_demands_tx(
    conn: &Connection,
) -> StorageResult<Vec<RecoveryDemand>> {
    let rows = active_gap_rows(conn)?;
    rows.into_iter()
        .map(|raw| {
            let gap = decode_gap(raw)?;
            Ok(RecoveryDemand {
                ticket: gap.ticket,
                cause: RecoveryCause::EpochGap,
                predicate: RecoveryPredicate::AllEndpoints,
                eligibility: if gap.exhausted {
                    RecoveryEligibility::NeedsDeepRepair
                } else {
                    RecoveryEligibility::Ready
                },
                group_id: Some(gap.group_id),
                stalled_epoch: Some(gap.stalled_epoch),
                marker_token: None,
                known_event_id: None,
                requested_at_ms: gap.updated_at_ms,
                caller_waiting: false,
            })
        })
        .collect()
}

pub(crate) fn parked_epoch_gap_notices_tx(
    conn: &Connection,
    group_id: Option<&[u8]>,
) -> StorageResult<Vec<ParkedRecoveryObligation>> {
    struct ParkedRow {
        id: Vec<u8>,
        revision: i64,
        group_id: Vec<u8>,
        parked_at: Option<i64>,
    }
    let read_row = |row: &rusqlite::Row<'_>| {
        Ok(ParkedRow {
            id: row.get(0)?,
            revision: row.get(1)?,
            group_id: row.get(2)?,
            parked_at: row.get(3)?,
        })
    };
    let rows = match group_id {
        Some(group) => crate::app::query_rows(
            conn,
            "SELECT id, revision, group_id, parked_at_ms
                 FROM account_recovery_epoch_gaps
                 WHERE retired = 0 AND exhausted = 1 AND group_id = ?1
                 ORDER BY parked_at_ms, id",
            [group],
            read_row,
        )?,
        None => crate::app::query_rows(
            conn,
            "SELECT id, revision, group_id, parked_at_ms
                 FROM account_recovery_epoch_gaps
                 WHERE retired = 0 AND exhausted = 1
                 ORDER BY parked_at_ms, id",
            [],
            read_row,
        )?,
    };
    rows.into_iter()
        .map(|row| {
            Ok(ParkedRecoveryObligation {
                ticket: RecoveryDemandTicket {
                    id: row.id.try_into().map_err(|_| invalid_gap())?,
                    revision: i64_to_u64(row.revision)?,
                },
                cause: RecoveryCause::EpochGap,
                group_id: Some(row.group_id),
                parked_at_ms: row.parked_at.map(i64_to_u64).transpose()?,
            })
        })
        .collect()
}

pub(crate) fn retire_parked_epoch_gap_tx(
    conn: &Connection,
    id: [u8; 16],
    revision: i64,
    now_ms: i64,
) -> StorageResult<bool> {
    let updated = conn
        .execute_cached(
            "UPDATE account_recovery_epoch_gaps
             SET retired = 1,
                 in_progress = 0,
                 revision = revision + 1,
                 updated_at_ms = MAX(updated_at_ms, ?3)
             WHERE id = ?1 AND revision = ?2 AND retired = 0 AND exhausted = 1",
            params![id.as_slice(), revision, now_ms],
        )
        .storage()?;
    Ok(updated == 1)
}

impl SqliteAppStorage {
    /// Every non-retired Gen-3 epoch gap, ordered by notice id.
    pub fn recovery_epoch_gaps(&self) -> StorageResult<Vec<RecoveryEpochGap>> {
        let conn = self.lock()?;
        let rows = active_gap_rows(&conn)?;
        rows.into_iter().map(decode_gap).collect()
    }

    /// Bulk-read every unresolved epoch gap's `(group_id, stalled_epoch,
    /// opened_at_ms)` in one cached query, ordered by `group_id`. Includes
    /// pending, parked (`exhausted = 1`), and user-retired (`retired = 1`)
    /// rows, matching [`Self::epoch_gap_recovery_open_since`]: callers compare
    /// `stalled_epoch >= local_epoch` against each live group's current epoch.
    pub fn epoch_gap_recovery_open_sinces(&self) -> StorageResult<Vec<RecoveryEpochGapOpenSince>> {
        let conn = self.lock()?;
        let rows = crate::app::query_rows::<(Vec<u8>, i64, i64)>(
            &conn,
            "SELECT group_id, stalled_epoch, opened_at_ms
                 FROM account_recovery_epoch_gaps
                 ORDER BY group_id",
            [],
            |row| row.try_into(),
        )?;
        rows.into_iter()
            .map(|(group_id, stalled_epoch, opened_at_ms)| {
                Ok(RecoveryEpochGapOpenSince {
                    group_id,
                    stalled_epoch: i64_to_u64(stalled_epoch)?,
                    opened_at_ms: i64_to_u64(opened_at_ms)?,
                })
            })
            .collect()
    }

    /// Bulk-read every group whose epoch gap is parked (`exhausted = 1` or
    /// `parked_at_ms IS NOT NULL`) or user-dismissed (`retired = 1`), returning
    /// `(group_id, stalled_epoch)` in one query. Callers compare `stalled_epoch`
    /// against each group's current local epoch so a group that has advanced
    /// past `stalled_epoch` never stays quiesced.
    pub fn recovery_given_up_epoch_gaps(&self) -> StorageResult<Vec<(Vec<u8>, u64)>> {
        let conn = self.lock()?;
        let rows = crate::app::query_rows::<(Vec<u8>, i64)>(
            &conn,
            "SELECT group_id, stalled_epoch
                 FROM account_recovery_epoch_gaps
                 WHERE exhausted = 1 OR parked_at_ms IS NOT NULL OR retired = 1
                 ORDER BY group_id",
            [],
            |row| row.try_into(),
        )?;
        rows.into_iter()
            .map(|(group_id, stalled_epoch)| Ok((group_id, i64_to_u64(stalled_epoch)?)))
            .collect()
    }

    /// Whether `group_id` has a parked (`exhausted = 1` or
    /// `parked_at_ms IS NOT NULL`) or user-dismissed (`retired = 1`) epoch gap
    /// still covering `local_epoch` (or any epoch when `local_epoch` is `None`).
    pub fn recovery_epoch_gap_given_up(
        &self,
        group_id: &[u8],
        local_epoch: Option<u64>,
    ) -> StorageResult<bool> {
        let min_epoch = integer(local_epoch.unwrap_or(0))?;
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(
                     SELECT 1 FROM account_recovery_epoch_gaps
                     WHERE group_id = ?1
                       AND stalled_epoch >= ?2
                       AND (exhausted = 1 OR parked_at_ms IS NOT NULL OR retired = 1)
                 )",
                params![group_id, min_epoch],
                |row| row.get(0),
            )
            .storage()
    }

    /// One group's non-retired Gen-3 epoch gap, if any.
    pub fn recovery_epoch_gap(&self, group_id: &[u8]) -> StorageResult<Option<RecoveryEpochGap>> {
        let row = self
            .lock()?
            .query_row_cached(
                "SELECT group_id, id, revision, stalled_epoch, evidence_floor_epoch,
                        opened_at_ms, updated_at_ms, visits, in_progress,
                        visit_until_seconds, next_retry_at_seconds, exhausted,
                        parked_at_ms, retired
                 FROM account_recovery_epoch_gaps
                 WHERE group_id = ?1 AND retired = 0",
                [group_id],
                |row| RawGapRow::try_from(row),
            )
            .optional()
            .storage()?;
        row.map(decode_gap).transpose()
    }

    /// Read only this ticket's retry state; an older revision grants no
    /// authority, and a newly armed gap with no visit begun yet returns `None`.
    pub fn recovery_epoch_gap_retry(
        &self,
        ticket: RecoveryDemandTicket,
    ) -> StorageResult<Option<RecoveryEpochGapRetry>> {
        let row = self
            .lock()?
            .query_row_cached(
                "SELECT visits, in_progress, next_retry_at_seconds, exhausted, visit_until_seconds
                 FROM account_recovery_epoch_gaps
                 WHERE id = ?1 AND revision = ?2 AND retired = 0",
                params![ticket.id.as_slice(), integer(ticket.revision)?],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, bool>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()
            .storage()?;
        let Some((visits, in_progress, next, exhausted, until)) = row else {
            return Ok(None);
        };
        let visits = i64_to_u64(visits)?;
        let next_retry_at_seconds = i64_to_u64(next)?;
        let visit_until_seconds = i64_to_u64(until)?;
        if visits == 0
            && !in_progress
            && !exhausted
            && next_retry_at_seconds == 0
            && visit_until_seconds == 0
        {
            return Ok(None);
        }
        Ok(Some(RecoveryEpochGapRetry {
            visits,
            in_progress,
            visit_until_seconds,
            exhausted,
            next_retry_at_seconds,
        }))
    }

    /// Begin one due visit and un-cover its bounded route windows atomically
    /// across all relays on each supplied route. Test convenience wrapper over
    /// [`Self::begin_recovery_epoch_gap_retry_scoped`].
    #[cfg(test)]
    pub fn begin_recovery_epoch_gap_retry(
        &self,
        ticket: RecoveryDemandTicket,
        floors: &[(TransportReconciliationRoute, u64)],
        now_seconds: u64,
    ) -> StorageResult<bool> {
        let scopes = floors
            .iter()
            .map(|(route, since)| RecoveryEpochGapScope {
                route,
                since_seconds: *since,
                relays: &[],
            })
            .collect::<Vec<_>>();
        self.begin_recovery_epoch_gap_retry_scoped(ticket, &scopes, now_seconds)
    }

    /// Begin one due visit and un-cover its bounded route scopes atomically. A
    /// duplicate begin, stale ticket, parked/retired demand, or early retry
    /// does nothing. The un-cover is clamped ([`CopyFloorReason::Clamp`]): a
    /// rejoined group's gap is in its new copy's epochs, so no visit reopens
    /// what lay before the copy (mdk#2660 row 11). When a scope names required
    /// relays, only those relays' stored coverage is removed, sparing
    /// best-effort relays.
    pub fn begin_recovery_epoch_gap_retry_scoped(
        &self,
        ticket: RecoveryDemandTicket,
        scopes: &[RecoveryEpochGapScope<'_>],
        now_seconds: u64,
    ) -> StorageResult<bool> {
        if scopes.is_empty()
            || scopes
                .iter()
                .any(|scope| matches!(scope.route, TransportReconciliationRoute::Inbox))
        {
            return Err(StorageError::Serialization(
                "epoch-gap retry requires group routes".into(),
            ));
        }
        let uncover_now = i64_to_u64(crate::base::codec::unix_now_seconds_i64())?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let current: Option<(i64, bool, bool, i64)> = conn
                .query_row_cached(
                    "SELECT visits, in_progress, exhausted, next_retry_at_seconds
                     FROM account_recovery_epoch_gaps
                     WHERE id = ?1 AND revision = ?2 AND retired = 0",
                    params![ticket.id.as_slice(), integer(ticket.revision)?],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()
                .storage()?;
            let Some((visits, in_progress, exhausted, next_retry)) = current else {
                return Ok(false);
            };
            if exhausted || in_progress || i64_to_u64(next_retry)? > now_seconds {
                return Ok(false);
            }
            let next_visits = i64_to_u64(visits)?.saturating_add(1);
            let changed = conn
                .execute_cached(
                    "UPDATE account_recovery_epoch_gaps
                     SET visits = ?3,
                         in_progress = 1,
                         exhausted = 0,
                         next_retry_at_seconds = 0,
                         visit_until_seconds = ?4
                     WHERE id = ?1 AND revision = ?2 AND retired = 0
                       AND exhausted = 0 AND in_progress = 0",
                    params![
                        ticket.id.as_slice(),
                        integer(ticket.revision)?,
                        integer(next_visits)?,
                        integer(now_seconds)?
                    ],
                )
                .storage()?;
            if changed == 0 {
                return Ok(false);
            }
            for scope in scopes {
                uncover_route_relays_tx(
                    &conn,
                    scope.route,
                    scope.relays,
                    scope.since_seconds,
                    CopyFloorReason::Clamp,
                    uncover_now,
                )?;
            }
            Ok(true)
        })
    }

    /// Un-cover `scopes` for a caller-triggered single-group catch-up
    /// (mdk#2283) while the epoch-gap ticket is still active (`retired = 0`,
    /// `exhausted = 0`, `parked_at_ms IS NULL`).
    ///
    /// Leaves the automatic return-visit budget and schedule (`visits`,
    /// `in_progress`, `next_retry_at_seconds`, `visit_until_seconds`,
    /// `exhausted`, `parked_at_ms`) completely untouched so repeated caller
    /// catch-up calls can never exhaust the automatic visit budget, park the
    /// gap, lift `GroupCatchingUp`, or push back the background schedule.
    pub fn uncover_recovery_epoch_gap_for_catch_up_scoped(
        &self,
        ticket: RecoveryDemandTicket,
        scopes: &[RecoveryEpochGapScope<'_>],
    ) -> StorageResult<bool> {
        if scopes.is_empty()
            || scopes
                .iter()
                .any(|scope| matches!(scope.route, TransportReconciliationRoute::Inbox))
        {
            return Err(StorageError::Serialization(
                "epoch-gap retry requires group routes".into(),
            ));
        }
        let uncover_now = i64_to_u64(crate::base::codec::unix_now_seconds_i64())?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let active: Option<i64> = conn
                .query_row_cached(
                    "SELECT 1
                     FROM account_recovery_epoch_gaps
                     WHERE id = ?1 AND revision = ?2 AND retired = 0
                       AND exhausted = 0 AND parked_at_ms IS NULL",
                    params![ticket.id.as_slice(), integer(ticket.revision)?],
                    |row| row.get(0),
                )
                .optional()
                .storage()?;
            if active.is_none() {
                return Ok(false);
            }
            for scope in scopes {
                uncover_route_relays_tx(
                    &conn,
                    scope.route,
                    scope.relays,
                    scope.since_seconds,
                    CopyFloorReason::Clamp,
                    uncover_now,
                )?;
            }
            Ok(true)
        })
    }

    /// A complete visit left the epoch unresolved. Persist its next due time,
    /// or park the gap visibly. A stale/duplicate settlement does nothing.
    /// This records neither history coverage nor successful epoch recovery.
    pub fn finish_recovery_epoch_gap_retry(
        &self,
        ticket: RecoveryDemandTicket,
        visits: u64,
        now_seconds: u64,
        delay_seconds: u64,
        exhausted: bool,
    ) -> StorageResult<bool> {
        let parked_at_ms = exhausted
            .then(|| integer(now_seconds.saturating_mul(1000)))
            .transpose()?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let changed = conn
                .execute_cached(
                    "UPDATE account_recovery_epoch_gaps
                     SET in_progress = 0,
                         next_retry_at_seconds = ?4,
                         exhausted = ?5,
                         parked_at_ms = CASE
                             WHEN ?5 != 0 THEN COALESCE(parked_at_ms, ?6)
                             ELSE parked_at_ms
                         END
                     WHERE id = ?1 AND revision = ?2 AND retired = 0
                       AND exhausted = 0 AND visits = ?3 AND in_progress = 1",
                    params![
                        ticket.id.as_slice(),
                        integer(ticket.revision)?,
                        integer(visits)?,
                        integer(now_seconds.saturating_add(delay_seconds))?,
                        exhausted,
                        parked_at_ms,
                    ],
                )
                .storage()?;
            Ok(changed == 1)
        })
    }
}

#[cfg(test)]
mod tests;

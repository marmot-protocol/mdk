//! The recovery coverage ledger (mdk#2660): per route and relay, the
//! `created_at` ranges proved complete, and each route's goal floor.
//!
//! Debt is the goal minus what is covered. A loss un-covers only the routes it
//! could have affected, from its floor upward; nothing is invalidated
//! account-wide. Ranges are inclusive whole seconds.
//!
//! Every write that takes coverage away also appends what it took to the
//! un-cover log under a new generation. A fetch keeps the generation it
//! started at ([`RecoveryCoverageMark`]), and its coverage write subtracts
//! every range un-covered after that, so loss or a released receipt that lands
//! mid-fetch keeps its debt. Retention pruning is not an un-cover.
//!
//! A released receipt's second also stays owed against live boundaries: the
//! REQ that delivered the event will not deliver it again, so only a fetch
//! (a comparison, sweep slice or re-check) on each relay can prove that
//! second again there. Live boundaries leave it out until retention pruning
//! passes it.
//!
//! On a rejoined group's routes nothing below the new copy's floor is owed
//! again except by loss, explicit repair or evidence (mdk#2660 row 11). Every
//! goal or coverage write here names a [`CopyFloorReason`], and one clamp
//! ([`copy_floor_tx`]) keeps it at or above the floor unless the reason is an
//! exemption; evidence is the one-second un-cover alone ([`UncoverSpan::EvidenceSecond`]).
//!
//! The recovery runner schedules, retries, and fences on this ledger. Route ids
//! and relay URLs are account-private and must never be logged.
#[cfg(test)]
use crate::SqliteAccountStorage;
use crate::app::recovery_copies::{CopyFloorReason, copy_floor_tx};
use crate::app::recovery_units::{retire_opened_before_copy_tx, trim_spans_tx};
use crate::base::codec::i64_to_u64;
use crate::base::connection::CachedSql;
use crate::{SqliteAppStorage, SqliteResultExt, TransportReconciliationRoute};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};

/// How long the un-cover log keeps a range. A coverage write whose fetch
/// started before the oldest pruned range records nothing, so this outlasts
/// any fetch.
const UNCOVER_LOG_RETENTION_SECS: u64 = 3_600;

/// At most this many un-cover rows are kept; the oldest go first, with the
/// same effect on older fetches as age.
const UNCOVER_LOG_MAX_ROWS: i64 = 4_096;

/// How a range was proved complete for one relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i64)]
pub enum RecoveryCoverageProof {
    /// A live REQ's stored history ended and was admitted and placed for its
    /// whole original window.
    LiveBoundary = 1,
    /// A NIP-77 comparison certified the window and every difference was
    /// admitted.
    Comparison = 2,
    /// A time-sliced sweep read a slice below the relay's cap.
    SweepSlice = 3,
    /// A NIP-77 re-check of an already covered range found nothing missing.
    Recheck = 4,
}

impl RecoveryCoverageProof {
    fn from_i64(value: i64) -> StorageResult<Self> {
        Ok(match value {
            1 => Self::LiveBoundary,
            2 => Self::Comparison,
            3 => Self::SweepSlice,
            4 => Self::Recheck,
            _ => return Err(invalid()),
        })
    }
}

/// An inclusive `created_at` range in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecoveryCoverageRange {
    pub since_seconds: u64,
    pub until_seconds: u64,
}

/// One proved range as stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryCoverageProved {
    pub range: RecoveryCoverageRange,
    pub proof: RecoveryCoverageProof,
    /// The oldest proof time among the ranges merged into this one.
    pub recorded_at_seconds: u64,
}

/// A covered slice to record: `(route, relay, since, until, proof)`. Not
/// `Debug`: it carries the route and the relay.
#[derive(Clone, Copy)]
pub struct RecoveryCoverageSlice<'a> {
    pub route: &'a TransportReconciliationRoute,
    pub relay: &'a str,
    pub since_seconds: u64,
    pub until_seconds: u64,
    pub proof: RecoveryCoverageProof,
}

/// The un-cover generation a fetch started at. A coverage write made with it
/// subtracts every range un-covered since.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecoveryCoverageMark(u64);

pub(crate) fn invalid() -> StorageError {
    StorageError::Serialization("invalid recovery coverage".into())
}

pub(crate) fn integer(value: u64) -> StorageResult<i64> {
    i64::try_from(value).map_err(|_| invalid())
}

pub(crate) fn route_from(kind: i64, id: &[u8]) -> StorageResult<TransportReconciliationRoute> {
    match (kind, id.len()) {
        (0, 0) => Ok(TransportReconciliationRoute::Inbox),
        (1, 32) => Ok(TransportReconciliationRoute::Group(
            id.try_into().map_err(|_| invalid())?,
        )),
        _ => Err(invalid()),
    }
}

/// Sort and merge overlapping or touching ranges.
pub(crate) fn union(mut ranges: Vec<RecoveryCoverageRange>) -> Vec<RecoveryCoverageRange> {
    ranges.sort();
    ranges.dedup_by(|next, previous| {
        if next.since_seconds > previous.until_seconds.saturating_add(1) {
            return false;
        }
        previous.until_seconds = previous.until_seconds.max(next.until_seconds);
        true
    });
    ranges
}

/// The parts of two merged, sorted range lists that both cover.
fn intersect(
    mut left: &[RecoveryCoverageRange],
    mut right: &[RecoveryCoverageRange],
) -> Vec<RecoveryCoverageRange> {
    let mut out = Vec::new();
    while let ([head_l, rest_l @ ..], [head_r, rest_r @ ..]) = (left, right) {
        let since = head_l.since_seconds.max(head_r.since_seconds);
        let until = head_l.until_seconds.min(head_r.until_seconds);
        if since <= until {
            out.push(RecoveryCoverageRange {
                since_seconds: since,
                until_seconds: until,
            });
        }
        // When `until_seconds` match on merged disjoint ranges, advancing either
        // slice reaches the same result; `<=` avoids an equivalent `< -> <=`
        // mutant while non-equivalent `<= -> >` is caught by equal-end tests.
        if head_l.until_seconds <= head_r.until_seconds {
            left = rest_l;
        } else {
            right = rest_r;
        }
    }
    out
}

/// `goal` minus a merged, sorted `covered` list.
pub(crate) fn subtract(
    goal: RecoveryCoverageRange,
    covered: &[RecoveryCoverageRange],
) -> Vec<RecoveryCoverageRange> {
    let mut debt = Vec::new();
    let mut cursor = goal.since_seconds;
    for range in covered {
        if range.until_seconds < cursor {
            continue;
        }
        if range.since_seconds > goal.until_seconds {
            break;
        }
        if range.since_seconds > cursor {
            debt.push(RecoveryCoverageRange {
                since_seconds: cursor,
                until_seconds: range.since_seconds - 1,
            });
        }
        if range.until_seconds >= goal.until_seconds {
            return debt;
        }
        cursor = range.until_seconds + 1;
    }
    if cursor <= goal.until_seconds {
        debt.push(RecoveryCoverageRange {
            since_seconds: cursor,
            until_seconds: goal.until_seconds,
        });
    }
    debt
}

/// Seconds on `route` inside `[since, until]` released for replay, as
/// one-second ranges, oldest first.
fn released_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    since_seconds: u64,
    until_seconds: u64,
) -> StorageResult<Vec<RecoveryCoverageRange>> {
    let (kind, id) = route.storage_key();
    conn.prepare_cached(
        "SELECT second FROM account_recovery_coverage_released
         WHERE route_kind = ?1 AND route_id = ?2 AND second BETWEEN ?3 AND ?4 ORDER BY second",
    )
    .storage()?
    .query_map(
        params![kind, id, integer(since_seconds)?, integer(until_seconds)?],
        |row| row.get::<_, i64>(0),
    )
    .storage()?
    .map(|second| {
        let second = i64_to_u64(second.storage()?)?;
        Ok(RecoveryCoverageRange {
            since_seconds: second,
            until_seconds: second,
        })
    })
    .collect()
}

/// Record a slice. A live boundary never covers a second released for
/// replay: the REQ that delivered the event will not deliver it again, and a
/// live boundary on another relay says nothing about it either. Only a fetch
/// proof (comparison, sweep slice, re-check) covers that second, on its own
/// relay. The hold ends only when retention pruning passes the second.
fn record_slice(
    conn: &Connection,
    slice: &RecoveryCoverageSlice<'_>,
    now_seconds: u64,
) -> StorageResult<()> {
    if slice.since_seconds > slice.until_seconds || slice.relay.is_empty() {
        return Err(invalid());
    }
    let range = RecoveryCoverageRange {
        since_seconds: slice.since_seconds,
        until_seconds: slice.until_seconds,
    };
    if slice.proof == RecoveryCoverageProof::LiveBoundary {
        let released = released_tx(conn, slice.route, range.since_seconds, range.until_seconds)?;
        for kept in subtract(range, &released) {
            record_range(
                conn,
                &RecoveryCoverageSlice {
                    since_seconds: kept.since_seconds,
                    until_seconds: kept.until_seconds,
                    ..*slice
                },
                now_seconds,
            )?;
        }
        return trim_spans_tx(conn, slice.route, slice.relay);
    }
    record_range(conn, slice, now_seconds)?;
    trim_spans_tx(conn, slice.route, slice.relay)
}

/// Record a validated slice, merging it with the same proof's ranges it
/// touches.
fn record_range(
    conn: &Connection,
    slice: &RecoveryCoverageSlice<'_>,
    now_seconds: u64,
) -> StorageResult<()> {
    let (kind, id) = slice.route.storage_key();
    let proof = slice.proof as i64;
    let since = integer(slice.since_seconds)?;
    let until = integer(slice.until_seconds)?;
    let mut merged = RecoveryCoverageRange {
        since_seconds: slice.since_seconds,
        until_seconds: slice.until_seconds,
    };
    let mut recorded = integer(now_seconds)?;
    let touch_until = until.saturating_add(1);
    let touch_since = since.saturating_sub(1);
    let touching = crate::app::query_rows::<(i64, i64, i64)>(
        conn,
        "SELECT since_seconds, until_seconds, recorded_at_seconds
             FROM account_recovery_coverage
             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3 AND proof = ?4
               AND since_seconds <= ?5 AND until_seconds >= ?6",
        params![kind, id, slice.relay, proof, touch_until, touch_since],
        |row| row.try_into(),
    )?;
    for (old_since, old_until, old_recorded) in touching {
        merged.since_seconds = merged.since_seconds.min(i64_to_u64(old_since)?);
        merged.until_seconds = merged.until_seconds.max(i64_to_u64(old_until)?);
        recorded = recorded.min(old_recorded);
        conn.execute_cached(
            "DELETE FROM account_recovery_coverage
             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3 AND proof = ?4
               AND since_seconds = ?5",
            params![kind, id, slice.relay, proof, old_since],
        )
        .storage()?;
    }
    conn.execute_cached(
        "INSERT INTO account_recovery_coverage
         (route_kind, route_id, relay, proof, since_seconds, until_seconds, recorded_at_seconds)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            kind,
            id,
            slice.relay,
            proof,
            integer(merged.since_seconds)?,
            integer(merged.until_seconds)?,
            recorded
        ],
    )
    .storage()?;
    Ok(())
}

/// Which seconds an un-cover touches on a route, and whether it respects the
/// copy floor or reaches below it as single-second evidence.
#[derive(Clone, Copy)]
enum UncoverSpan {
    /// A range from `since_seconds` through `until_seconds` (to the top when
    /// `None`), clamped no lower than `reason` allows ([`copy_floor_tx`]).
    /// With `reopen_settled`, settled history down to the clamped floor
    /// reopens too.
    Range {
        since_seconds: u64,
        until_seconds: Option<u64>,
        reason: CopyFloorReason,
        reopen_settled: bool,
    },
    /// Evidence (mdk#2660 row 11): exactly one second, for an event this
    /// device held or a relay showed it: a released receipt, or a staged row
    /// given back, which is how the re-check's findings come back. It reaches
    /// below a rejoined copy's floor on purpose, so a message from before the
    /// rejoin that the re-check finds is still fetched. Never a range and
    /// never reopens settled history.
    EvidenceSecond(u64),
}

/// Lower `route`'s goal to `since_seconds`; a lower goal stays. With
/// `reopen_settled`, settled history down to it reopens too. Callers have
/// applied their copy-floor clamp.
fn goal_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    since_seconds: u64,
    reopen_settled: bool,
) -> StorageResult<()> {
    let (kind, id) = route.storage_key();
    let sql = if reopen_settled {
        "INSERT INTO account_recovery_coverage_goals (route_kind, route_id, since_seconds)
         VALUES (?1, ?2, ?3)
         ON CONFLICT (route_kind, route_id)
         DO UPDATE SET since_seconds = MIN(since_seconds, excluded.since_seconds),
                       settled_below_seconds = MIN(settled_below_seconds, excluded.since_seconds)"
    } else {
        "INSERT INTO account_recovery_coverage_goals (route_kind, route_id, since_seconds)
         VALUES (?1, ?2, ?3)
         ON CONFLICT (route_kind, route_id)
         DO UPDATE SET since_seconds = MIN(since_seconds, excluded.since_seconds)"
    };
    conn.execute_cached(sql, params![kind, id, integer(since_seconds)?])
        .storage()?;
    Ok(())
}

/// The route's goal widens to `since_seconds`, no lower than `reason` allows
/// ([`copy_floor_tx`]). A goal only widens.
pub(crate) fn widen_goal(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    since_seconds: u64,
    reason: CopyFloorReason,
) -> StorageResult<()> {
    let since = since_seconds.max(copy_floor_tx(conn, route, reason)?);
    goal_tx(conn, route, since, false)
}

/// Loss widens the route's goal to its floor and reopens settled history down
/// to it: deliveries from the floor up were lost, so the next prune parks
/// what is still owed below the retention floor again. No lower than
/// `reason` allows ([`copy_floor_tx`]).
pub(crate) fn reopen_goal(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    floor_seconds: u64,
    reason: CopyFloorReason,
) -> StorageResult<()> {
    let floor = floor_seconds.max(copy_floor_tx(conn, route, reason)?);
    goal_tx(conn, route, floor, true)
}

/// Un-cover `span` on `route`: its coverage there goes, its goal widens to it
/// (reopening settled history for ranges that ask for it), and the un-cover
/// log records it, which reopens retired spans it overlaps
/// ([`crate::app::recovery_units::probe_on_uncover_tx`]). Writes nothing when
/// clamping a range leaves no seconds. Evidence is one second, never a range:
/// when that second lies below a rejoined copy's floor and below the route's
/// goal, the widening also opens the seconds between it and the lower of the
/// two, which lay outside the goal and were never owed, so they retire as
/// before the copy ([`retire_opened_before_copy_tx`]) and only the second is
/// owed.
fn uncover_on_route_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relays: Option<&[String]>,
    span: UncoverSpan,
    now_seconds: u64,
) -> StorageResult<()> {
    let (since, until_seconds, reopen_settled, opened) = match span {
        UncoverSpan::Range {
            since_seconds,
            until_seconds,
            reason,
            reopen_settled,
        } => {
            let since = since_seconds.max(copy_floor_tx(conn, route, reason)?);
            if until_seconds.is_some_and(|until| until < since) {
                return Ok(());
            }
            (since, until_seconds, reopen_settled, None)
        }
        UncoverSpan::EvidenceSecond(second) => {
            let opened = evidence_opens_tx(conn, route, second)?;
            (second, Some(second), false, opened)
        }
    };
    let _route_local_uncover = crate::cross::handles::enter_route_local_uncover();
    remove_coverage_tx(conn, Some(route), relays, since, until_seconds)?;
    goal_tx(conn, route, since, reopen_settled)?;
    log_uncover_tx(
        conn,
        Some(route),
        relays,
        &[(since, until_seconds)],
        now_seconds,
    )?;
    match opened {
        Some(gap) => retire_opened_before_copy_tx(conn, route, gap),
        None => Ok(()),
    }
}

/// The route's goal, if it has one.
pub(super) fn route_goal_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
) -> StorageResult<Option<u64>> {
    let (kind, id) = route.storage_key();
    conn.query_row_cached(
        "SELECT since_seconds FROM account_recovery_coverage_goals
         WHERE route_kind = ?1 AND route_id = ?2",
        params![kind, id],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .storage()?
    .map(i64_to_u64)
    .transpose()
}

/// The seconds an evidence un-cover of `second` opens below `route`'s
/// rejoined copy's floor: those after it and below both the floor and the
/// route's goal (the floor alone when it has none). `None` on a route no
/// rejoin floors, or when the second is not below both.
fn evidence_opens_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    second: u64,
) -> StorageResult<Option<RecoveryCoverageRange>> {
    let floor = copy_floor_tx(conn, route, CopyFloorReason::Clamp)?;
    let goal = route_goal_tx(conn, route)?;
    let below = goal.map_or(floor, |goal| goal.min(floor));
    Ok(match (second.checked_add(1), below.checked_sub(1)) {
        (Some(since), Some(until)) if since <= until => Some(RecoveryCoverageRange {
            since_seconds: since,
            until_seconds: until,
        }),
        _ => None,
    })
}

/// Remove `[since, until]` (`until` open to the top when `None`) from the
/// coverage of `route`, or of every route, optionally limited to `relays`. A
/// range straddling either edge keeps its outer part with its proof time.
fn remove_coverage_tx(
    conn: &Connection,
    route: Option<&TransportReconciliationRoute>,
    relays: Option<&[String]>,
    since_seconds: u64,
    until_seconds: Option<u64>,
) -> StorageResult<()> {
    let since = integer(since_seconds)?;
    let until = until_seconds.map(integer).transpose()?;
    // Dispatch on `route` so single-route un-covers seek the primary key
    // `(route_kind, route_id)` instead of walking every route in
    // `account_recovery_coverage_until`.
    let overlapping = match route {
        Some(route) => {
            let (kind, id) = route.storage_key();
            crate::app::query_rows::<(i64, Vec<u8>, String, i64, i64, i64, i64)>(
                conn,
                "SELECT route_kind, route_id, relay, proof, since_seconds, until_seconds,
                        recorded_at_seconds
                 FROM account_recovery_coverage
                 WHERE route_kind = ?1 AND route_id = ?2
                   AND until_seconds >= ?3 AND (?4 IS NULL OR since_seconds <= ?4)",
                params![kind, id, since, until],
                |row| row.try_into(),
            )?
        }
        None => crate::app::query_rows::<(i64, Vec<u8>, String, i64, i64, i64, i64)>(
            conn,
            "SELECT route_kind, route_id, relay, proof, since_seconds, until_seconds,
                    recorded_at_seconds
             FROM account_recovery_coverage
             WHERE until_seconds >= ?1 AND (?2 IS NULL OR since_seconds <= ?2)",
            params![since, until],
            |row| row.try_into(),
        )?,
    };
    for (kind, id, relay, proof, old_since, old_until, recorded) in overlapping {
        if relays.is_some_and(|allowed| !allowed.iter().any(|item| item == &relay)) {
            continue;
        }
        conn.execute_cached(
            "DELETE FROM account_recovery_coverage
             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3 AND proof = ?4
               AND since_seconds = ?5",
            params![kind, id, relay, proof, old_since],
        )
        .storage()?;
        // Ranges of one route, relay and proof never touch, so neither
        // remainder can collide with another range.
        let mut keep = Vec::with_capacity(2);
        if old_since < since {
            keep.push((old_since, since - 1));
        }
        if let Some(until) = until
            && old_until > until
        {
            keep.push((until + 1, old_until));
        }
        for (keep_since, keep_until) in keep {
            conn.execute_cached(
                "INSERT INTO account_recovery_coverage
                 (route_kind, route_id, relay, proof, since_seconds, until_seconds,
                  recorded_at_seconds)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![kind, id, relay, proof, keep_since, keep_until, recorded],
            )
            .storage()?;
        }
    }
    Ok(())
}

/// Append un-covered ranges on `route` (every route when `None`) under the
/// account's next generation, then prune the log to its row bound.
///
/// The uncover log is intentionally route-scoped rather than relay-scoped: for
/// a relay-filtered uncover ([`uncover_route_relays_tx`]), stored best-effort
/// coverage is spared while any concurrent in-flight slice on that route whose
/// mark predates the uncover conservatively subtracts the range, and
/// `probe_on_uncover_tx` only affects broken required units.
fn log_uncover_tx(
    conn: &Connection,
    route: Option<&TransportReconciliationRoute>,
    relays: Option<&[String]>,
    ranges: &[(u64, Option<u64>)],
    now_seconds: u64,
) -> StorageResult<()> {
    if ranges.is_empty() {
        return Ok(());
    }
    let generation: i64 = conn
        .query_row_cached(
            "UPDATE account_recovery_coverage_uncover_state SET generation = generation + 1
             WHERE singleton = 1 RETURNING generation",
            [],
            |row| row.get(0),
        )
        .storage()?;
    let (kind, id) = route.map_or((None, None), |route| {
        let (kind, id) = route.storage_key();
        (Some(kind), Some(id))
    });
    for (since, until) in ranges {
        conn.execute_cached(
            "INSERT INTO account_recovery_coverage_uncovers
             (generation, route_kind, route_id, since_seconds, until_seconds, recorded_at_seconds)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                generation,
                kind,
                id,
                integer(*since)?,
                until.map(integer).transpose()?,
                integer(now_seconds)?
            ],
        )
        .storage()?;
    }
    crate::app::recovery_units::probe_on_uncover_tx(conn, route, relays, ranges, now_seconds)?;
    prune_uncover_log_tx(conn, None)
}

/// Drop un-cover rows past the row bound, and those older than the log's
/// retention when `now_seconds` is given, remembering the highest generation
/// dropped so a write from before it records nothing.
fn prune_uncover_log_tx(conn: &Connection, now_seconds: Option<u64>) -> StorageResult<()> {
    let mut dropped: Option<i64> = conn
        .query_row_cached(
            "SELECT MAX(generation) FROM (SELECT generation FROM account_recovery_coverage_uncovers
             ORDER BY generation DESC, rowid DESC LIMIT -1 OFFSET ?1)",
            [UNCOVER_LOG_MAX_ROWS],
            |row| row.get(0),
        )
        .storage()?;
    if let Some(now) = now_seconds {
        let oldest_kept = integer(now.saturating_sub(UNCOVER_LOG_RETENTION_SECS))?;
        let aged: Option<i64> = conn
            .query_row_cached(
                "SELECT MAX(generation) FROM account_recovery_coverage_uncovers
                 WHERE recorded_at_seconds < ?1",
                [oldest_kept],
                |row| row.get(0),
            )
            .storage()?;
        dropped = dropped.max(aged);
    }
    let Some(dropped) = dropped else {
        return Ok(());
    };
    // Whole generations go, so a kept generation is never half there.
    conn.execute_cached(
        "DELETE FROM account_recovery_coverage_uncovers WHERE generation <= ?1",
        [dropped],
    )
    .storage()?;
    conn.execute_cached(
        "UPDATE account_recovery_coverage_uncover_state
         SET pruned_through = MAX(pruned_through, ?1) WHERE singleton = 1",
        [dropped],
    )
    .storage()?;
    Ok(())
}

/// Account-wide loss from `floor_seconds` upward, inside the transaction that
/// imports it. Loss is its reason ([`CopyFloorReason::Loss`]), so it reaches
/// below a rejoined copy's floor: every route the ledger holds loses its coverage from the floor
/// up, and its goal widens to the floor and reopens settled history down to
/// it. Routes the ledger does not hold yet have no coverage to lose; the owner
/// widens their goals afterwards. The log
/// records the loss for every route, so a fetch already running on any route
/// keeps the debt too.
pub(crate) fn uncover_loss_tx(
    conn: &Connection,
    floor_seconds: u64,
    now_seconds: u64,
) -> StorageResult<()> {
    let floor = integer(floor_seconds)?;
    conn.execute_cached(
        "INSERT INTO account_recovery_coverage_goals (route_kind, route_id, since_seconds)
         SELECT DISTINCT route_kind, route_id, ?1 FROM account_recovery_coverage WHERE true
         ON CONFLICT (route_kind, route_id)
         DO UPDATE SET since_seconds = MIN(since_seconds, excluded.since_seconds)",
        [floor],
    )
    .storage()?;
    conn.execute_cached(
        "UPDATE account_recovery_coverage_goals
         SET since_seconds = MIN(since_seconds, ?1),
             settled_below_seconds = MIN(settled_below_seconds, ?1)
         WHERE since_seconds > ?1 OR settled_below_seconds > ?1",
        [floor],
    )
    .storage()?;
    remove_coverage_tx(conn, None, None, floor_seconds, None)?;
    log_uncover_tx(conn, None, None, &[(floor_seconds, None)], now_seconds)
}

/// Every route is settled below `floor_seconds`: its goal starts no lower,
/// and a later prune parks only from there up. Whatever is still owed below
/// the floor and must stay owed is parked first: the prune parks what current
/// routes owe there, and the upgrade conversion what live loss reached.
pub(crate) fn settle_goals_tx(conn: &Connection, floor_seconds: u64) -> StorageResult<()> {
    conn.execute_cached(
        "UPDATE account_recovery_coverage_goals
         SET since_seconds = MAX(since_seconds, ?1),
             settled_below_seconds = MAX(settled_below_seconds, ?1)
         WHERE since_seconds < ?1 OR settled_below_seconds < ?1",
        [integer(floor_seconds)?],
    )
    .storage()?;
    Ok(())
}

/// One route owes from `floor_seconds` upward again (loss, post-join, an
/// epoch-gap visit), inside the caller's transaction and no lower than
/// `reason` allows ([`copy_floor_tx`]): the route loses its coverage from the
/// floor up, its goal widens to the floor and reopens settled history down
/// to it, and the log records it, so a fetch already running on that route
/// keeps the debt. Other routes keep everything.
pub(crate) fn uncover_route_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    floor_seconds: u64,
    reason: CopyFloorReason,
    now_seconds: u64,
) -> StorageResult<()> {
    uncover_route_relays_tx(conn, route, &[], floor_seconds, reason, now_seconds)
}

/// Like [`uncover_route_tx`], but removes stored coverage only for `relays`
/// (when non-empty), sparing best-effort relays that do not certify epoch-gap
/// visits. The uncover log remains route-scoped (see [`log_uncover_tx`]), so
/// already-stored best-effort coverage stays intact while concurrent in-flight
/// slices on the route conservatively honor the uncover mark.
pub(crate) fn uncover_route_relays_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relays: &[String],
    floor_seconds: u64,
    reason: CopyFloorReason,
    now_seconds: u64,
) -> StorageResult<()> {
    let filter = (!relays.is_empty()).then_some(relays);
    uncover_on_route_tx(
        conn,
        route,
        filter,
        UncoverSpan::Range {
            since_seconds: floor_seconds,
            until_seconds: None,
            reason,
            reopen_settled: true,
        },
        now_seconds,
    )
}

/// A released receipt lets its event be delivered and admitted again, so the
/// second it was sent in is no longer covered on the routes the inventory
/// placed it on, and those routes owe it on each relay until a fetch proves it
/// there; a live boundary never does. Runs in the release's transaction, before the inventory
/// rows go. A release without inventory rows has no
/// trustworthy route or time; the epoch gap it arms keeps that debt.
pub(crate) fn uncover_released_event_tx(conn: &Connection, event_id: &[u8]) -> StorageResult<()> {
    let placed = crate::app::query_rows::<(i64, Vec<u8>, i64)>(
        conn,
        "SELECT route_kind, route_id, created_at FROM transport_reconciliation_items
             WHERE event_id = ?1",
        [event_id],
        |row| row.try_into(),
    )?;
    for (kind, id, created_at) in placed {
        uncover_second_tx(conn, &route_from(kind, &id)?, i64_to_u64(created_at)?)?;
    }
    Ok(())
}

/// The device no longer holds an event it had on `route` at `second`: that
/// second's coverage goes, the route's goal widens to it, live boundaries
/// leave it out until a fetch proves it again, and the un-cover log records
/// it. Below the retention window nothing is owed, so there the release
/// changes nothing: its coverage stays until the prune drops it, so the prune
/// parks no hole, and no goal widens and no parked or retired span reopens.
/// Only loss parks debt from below the window. The second is evidence
/// ([`UncoverSpan::EvidenceSecond`]), so it is owed again below a rejoined
/// copy's floor too.
pub(crate) fn uncover_second_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    second: u64,
) -> StorageResult<()> {
    let now = i64_to_u64(crate::base::codec::unix_now_seconds_i64())?;
    if second < now.saturating_sub(crate::TRANSPORT_RECONCILIATION_RETENTION_SECS) {
        return Ok(());
    }
    let (kind, id) = route.storage_key();
    conn.execute_cached(
        "INSERT OR IGNORE INTO account_recovery_coverage_released (route_kind, route_id, second)
         VALUES (?1, ?2, ?3)",
        params![kind, id, integer(second)?],
    )
    .storage()?;
    uncover_on_route_tx(conn, route, None, UncoverSpan::EvidenceSecond(second), now)
}

fn pruned_through_tx(conn: &Connection) -> StorageResult<i64> {
    conn.query_row_cached(
        "SELECT pruned_through FROM account_recovery_coverage_uncover_state
                 WHERE singleton = 1",
        [],
        |row| row.get(0),
    )
    .storage()
}

/// Post-mark un-covered ranges affecting `route` (both account-wide and
/// route-scoped rows newer than `mark`), merged and sorted.
fn route_uncovered_since_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    mark: i64,
) -> StorageResult<Vec<RecoveryCoverageRange>> {
    let (kind, id) = route.storage_key();
    let rows = crate::app::query_rows::<(i64, Option<i64>)>(
        conn,
        "SELECT since_seconds, until_seconds
         FROM account_recovery_coverage_uncovers
         WHERE route_kind IS NULL AND route_id IS NULL AND generation > ?1
         UNION ALL
         SELECT since_seconds, until_seconds
         FROM account_recovery_coverage_uncovers
         WHERE route_kind = ?2 AND route_id = ?3 AND generation > ?1",
        params![mark, kind, id],
        |row| row.try_into(),
    )?;
    let mut ranges = Vec::with_capacity(rows.len());
    for (since, until) in rows {
        ranges.push(RecoveryCoverageRange {
            since_seconds: i64_to_u64(since)?,
            until_seconds: until.map_or(Ok(u64::MAX), i64_to_u64)?,
        });
    }
    Ok(union(ranges))
}

/// [`SqliteAppStorage::record_recovery_coverage_since`] inside the caller's
/// transaction.
pub(crate) fn record_coverage_since_tx(
    conn: &Connection,
    slices: &[RecoveryCoverageSlice<'_>],
    now_seconds: u64,
    mark: RecoveryCoverageMark,
) -> StorageResult<bool> {
    if slices
        .iter()
        .any(|slice| slice.since_seconds > slice.until_seconds || slice.relay.is_empty())
    {
        return Err(invalid());
    }
    if slices.is_empty() {
        return Ok(true);
    }
    let mark = integer(mark.0)?;
    if pruned_through_tx(conn)? > mark {
        return Ok(false);
    }
    let mut taken_by_route: BTreeMap<&TransportReconciliationRoute, Vec<RecoveryCoverageRange>> =
        BTreeMap::new();
    for slice in slices {
        let taken = match taken_by_route.entry(slice.route) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(route_uncovered_since_tx(conn, slice.route, mark)?)
            }
        };
        let kept = subtract(
            RecoveryCoverageRange {
                since_seconds: slice.since_seconds,
                until_seconds: slice.until_seconds,
            },
            taken,
        );
        for range in kept {
            record_slice(
                conn,
                &RecoveryCoverageSlice {
                    since_seconds: range.since_seconds,
                    until_seconds: range.until_seconds,
                    ..*slice
                },
                now_seconds,
            )?;
        }
    }
    Ok(true)
}

impl SqliteAppStorage {
    /// Record covered slices in one transaction. This is the entry point for
    /// every proof, sweep slices included: each slice merges with the same
    /// route, relay and proof's overlapping or touching ranges. A live
    /// boundary leaves out the seconds released for replay that no fetch has
    /// proved since.
    pub fn record_recovery_coverage(
        &self,
        slices: &[RecoveryCoverageSlice<'_>],
        now_seconds: u64,
    ) -> StorageResult<()> {
        if slices.is_empty() {
            return Ok(());
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for slice in slices {
                record_slice(&conn, slice, now_seconds)?;
            }
            Ok(())
        })
    }

    /// The un-cover generation now: what a fetch starting now remembers.
    pub fn recovery_coverage_mark(&self) -> StorageResult<RecoveryCoverageMark> {
        let generation: i64 = self
            .lock()?
            .query_row_cached(
                "SELECT generation FROM account_recovery_coverage_uncover_state
                 WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .storage()?;
        Ok(RecoveryCoverageMark(i64_to_u64(generation)?))
    }

    /// Record slices proved by a fetch that started at `mark`, less every
    /// range un-covered on their routes since: a loss or release that landed
    /// during the fetch may lie inside a slice, so its debt stays. Returns
    /// `false`, recording nothing, when the log no longer reaches back to
    /// `mark`.
    pub fn record_recovery_coverage_since(
        &self,
        slices: &[RecoveryCoverageSlice<'_>],
        now_seconds: u64,
        mark: RecoveryCoverageMark,
    ) -> StorageResult<bool> {
        // Every maintenance pass re-observes live coverage, and a settled
        // observation has no slice: that takes no writer (mdk#3479).
        if slices.is_empty() {
            return Ok(true);
        }
        self.connection.with_transaction(|| {
            record_coverage_since_tx(&*self.lock()?, slices, now_seconds, mark)
        })
    }

    /// The routes that lost coverage after `mark` other than by a released
    /// second: loss un-covers from a floor upward. `None` when every route may
    /// have: an account-wide un-cover, or a log that no longer reaches back to
    /// `mark`. A released second is left out because no live boundary covers
    /// it anyway.
    pub fn recovery_coverage_lost_since(
        &self,
        mark: RecoveryCoverageMark,
    ) -> StorageResult<Option<Vec<TransportReconciliationRoute>>> {
        self.uncovered_routes_since(mark, false)
    }

    /// Every route uncovered after `mark`, including single-second receipt
    /// releases (`until_seconds = since_seconds`). Returns `None` on an
    /// account-wide uncover or when the uncover log has been pruned past `mark`.
    pub fn recovery_coverage_uncovered_routes_since(
        &self,
        mark: RecoveryCoverageMark,
    ) -> StorageResult<Option<Vec<TransportReconciliationRoute>>> {
        self.uncovered_routes_since(mark, true)
    }

    fn uncovered_routes_since(
        &self,
        mark: RecoveryCoverageMark,
        include_single_second: bool,
    ) -> StorageResult<Option<Vec<TransportReconciliationRoute>>> {
        let conn = self.lock()?;
        let mark = integer(mark.0)?;
        let read = |db: &Connection| -> StorageResult<Option<Vec<TransportReconciliationRoute>>> {
            if pruned_through_tx(db)? > mark {
                return Ok(None);
            }
            let sql = if include_single_second {
                "SELECT DISTINCT route_kind, route_id FROM account_recovery_coverage_uncovers
                     WHERE generation > ?1"
            } else {
                "SELECT DISTINCT route_kind, route_id FROM account_recovery_coverage_uncovers
                     WHERE generation > ?1
                       AND (until_seconds IS NULL OR until_seconds <> since_seconds)"
            };
            let rows =
                crate::app::query_rows::<(Option<i64>, Option<Vec<u8>>)>(db, sql, [mark], |row| {
                    row.try_into()
                })?;
            let mut routes = Vec::with_capacity(rows.len());
            for row in rows {
                match row {
                    (Some(kind), Some(id)) => routes.push(route_from(kind, &id)?),
                    _ => return Ok(None),
                }
            }
            Ok(Some(routes))
        };
        if conn.is_autocommit() {
            // Read the pruning watermark and uncover rows in one DEFERRED
            // snapshot so a concurrent sibling prune between the two queries
            // cannot evict an uncover row after the watermark check passed.
            let tx = conn.unchecked_transaction().storage()?;
            let out = read(&tx)?;
            tx.commit().storage()?;
            Ok(out)
        } else {
            read(&conn)
        }
    }

    /// The routes need everything from `since_seconds` up to now, no lower
    /// than `reason` allows: [`CopyFloorReason::Clamp`] stops at a rejoined
    /// copy's floor. A goal only widens; an existing lower floor stays.
    pub fn widen_recovery_coverage_goals(
        &self,
        routes: &[TransportReconciliationRoute],
        since_seconds: u64,
        reason: CopyFloorReason,
    ) -> StorageResult<()> {
        if routes.is_empty() {
            return Ok(());
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for route in routes {
                widen_goal(&conn, route, since_seconds, reason)?;
            }
            Ok(())
        })
    }

    /// `routes` owe from `floor_seconds` upward again, no lower than `reason`
    /// allows ([`CopyFloorReason::Clamp`] stops at a rejoined copy's floor):
    /// their coverage there is dropped, and their goals widen to it. Other
    /// routes keep everything.
    pub fn uncover_recovery_coverage(
        &self,
        routes: &[TransportReconciliationRoute],
        floor_seconds: u64,
        reason: CopyFloorReason,
    ) -> StorageResult<()> {
        if routes.is_empty() {
            return Ok(());
        }
        let now = i64_to_u64(crate::base::codec::unix_now_seconds_i64())?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for route in routes {
                uncover_route_tx(&conn, route, floor_seconds, reason, now)?;
            }
            Ok(())
        })
    }

    /// Drop coverage older than the retention floor and raise goals to it, and
    /// age the un-cover log. Returns how many ranges were deleted. Pruning
    /// un-covers nothing, and no debt vanishes: what `routes` (each with the
    /// relays that certify it) still owe below the floor joins their parked
    /// remainders first. A route left out parks nothing. Every route is then
    /// settled below the floor, so only loss reopens that history.
    pub fn prune_recovery_coverage(
        &self,
        floor_seconds: u64,
        routes: &[(TransportReconciliationRoute, Vec<String>)],
    ) -> StorageResult<usize> {
        let floor = integer(floor_seconds)?;
        let now = i64_to_u64(crate::base::codec::unix_now_seconds_i64())?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            crate::app::recovery_units::park_overtaken_tx(&conn, floor_seconds, routes, now)?;
            prune_uncover_log_tx(&conn, Some(now))?;
            conn.execute_cached(
                "DELETE FROM account_recovery_coverage_released WHERE second < ?1",
                [floor],
            )
            .storage()?;
            let deleted = conn
                .execute_cached(
                    "DELETE FROM account_recovery_coverage WHERE until_seconds < ?1",
                    [floor],
                )
                .storage()?;
            // Ranges of one route, relay and proof never touch, so at most one
            // straddles the floor and raising it cannot collide.
            conn.execute_cached(
                "UPDATE account_recovery_coverage SET since_seconds = ?1 WHERE since_seconds < ?1",
                [floor],
            )
            .storage()?;
            // Every route is now settled below the floor: a current route
            // parked what it owed there, and the rest keep nothing below it.
            settle_goals_tx(&conn, floor_seconds)?;
            let live_relays = routes
                .iter()
                .flat_map(|(_, relays)| relays.iter().map(String::as_str))
                .collect::<BTreeSet<_>>();
            crate::app::recovery_units::prune_spans_tx(&conn, floor, &live_relays)?;
            Ok(deleted)
        })
    }

    /// One relay's proved ranges on a route, oldest first.
    pub fn recovery_coverage_ranges(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
    ) -> StorageResult<Vec<RecoveryCoverageProved>> {
        let (kind, id) = route.storage_key();
        let conn = self.lock()?;
        let rows = crate::app::query_rows::<(i64, i64, i64, i64)>(
            &conn,
            "SELECT since_seconds, until_seconds, proof, recorded_at_seconds
                 FROM account_recovery_coverage
                 WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3
                 ORDER BY since_seconds, proof",
            params![kind, id, relay],
            |row| row.try_into(),
        )?;
        rows.into_iter()
            .map(|(since, until, proof, recorded)| {
                Ok(RecoveryCoverageProved {
                    range: RecoveryCoverageRange {
                        since_seconds: i64_to_u64(since)?,
                        until_seconds: i64_to_u64(until)?,
                    },
                    proof: RecoveryCoverageProof::from_i64(proof)?,
                    recorded_at_seconds: i64_to_u64(recorded)?,
                })
            })
            .collect()
    }

    /// The route's goal floor, if it has a goal.
    pub fn recovery_coverage_goal(
        &self,
        route: &TransportReconciliationRoute,
    ) -> StorageResult<Option<u64>> {
        route_goal_tx(&*self.lock()?, route)
    }

    /// Every route with a goal.
    pub fn recovery_coverage_goal_routes(
        &self,
    ) -> StorageResult<Vec<TransportReconciliationRoute>> {
        let conn = self.lock()?;
        let rows = crate::app::query_rows::<(i64, Vec<u8>)>(
            &conn,
            "SELECT route_kind, route_id FROM account_recovery_coverage_goals
                 ORDER BY route_kind, route_id",
            [],
            |row| row.try_into(),
        )?;
        rows.into_iter()
            .map(|(kind, id)| route_from(kind, &id))
            .collect()
    }

    /// What every one of `relays` covers on the route, merged across proofs.
    /// No relays cover nothing.
    pub fn recovery_coverage_covered(
        &self,
        route: &TransportReconciliationRoute,
        relays: &[String],
    ) -> StorageResult<Vec<RecoveryCoverageRange>> {
        if relays.is_empty() {
            return Ok(Vec::new());
        }
        let (kind, id) = route.storage_key();
        let conn = self.lock()?;
        let rows = crate::app::query_rows::<(String, i64, i64)>(
            &conn,
            "SELECT relay, since_seconds, until_seconds FROM account_recovery_coverage
                 WHERE route_kind = ?1 AND route_id = ?2",
            params![kind, id],
            |row| row.try_into(),
        )?;
        drop(conn);
        let mut by_relay: BTreeMap<&str, Vec<RecoveryCoverageRange>> = relays
            .iter()
            .map(|relay| (relay.as_str(), Vec::new()))
            .collect();
        for (relay, since, until) in &rows {
            if let Some(ranges) = by_relay.get_mut(relay.as_str()) {
                ranges.push(RecoveryCoverageRange {
                    since_seconds: i64_to_u64(*since)?,
                    until_seconds: i64_to_u64(*until)?,
                });
            }
        }
        let mut covered: Option<Vec<RecoveryCoverageRange>> = None;
        for ranges in by_relay.into_values() {
            let ranges = union(ranges);
            covered = Some(match covered {
                None => ranges,
                Some(previous) => intersect(&previous, &ranges),
            });
        }
        Ok(covered.unwrap_or_default())
    }

    /// Each of `routes`' newest second released for replay and still held
    /// out of live boundaries, from one look at the ledger. A route with none
    /// is left out.
    pub fn recovery_coverage_newest_released<'r>(
        &self,
        routes: impl IntoIterator<Item = &'r TransportReconciliationRoute>,
    ) -> StorageResult<BTreeMap<TransportReconciliationRoute, u64>> {
        let conn = self.lock()?;
        let any_released: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM account_recovery_coverage_released)",
                [],
                |row| row.get(0),
            )
            .storage()?;
        if !any_released {
            return Ok(BTreeMap::new());
        }
        let mut read = BTreeSet::new();
        let mut newest = BTreeMap::new();
        for route in routes {
            if !read.insert(route) {
                continue;
            }
            let (kind, id) = route.storage_key();
            let second: Option<i64> = conn
                .query_row_cached(
                    "SELECT MAX(second) FROM account_recovery_coverage_released
                     WHERE route_kind = ?1 AND route_id = ?2",
                    params![kind, id],
                    |row| row.get(0),
                )
                .storage()?;
            if let Some(second) = second {
                newest.insert(route.clone(), i64_to_u64(second)?);
            }
        }
        Ok(newest)
    }

    /// Whether every one of `relays` covers `[since, until]` on the route.
    pub fn recovery_coverage_covers(
        &self,
        route: &TransportReconciliationRoute,
        relays: &[String],
        since_seconds: u64,
        until_seconds: u64,
    ) -> StorageResult<bool> {
        if since_seconds > until_seconds {
            return Ok(true);
        }
        let covered = self.recovery_coverage_covered(route, relays)?;
        Ok(subtract(
            RecoveryCoverageRange {
                since_seconds,
                until_seconds,
            },
            &covered,
        )
        .is_empty()
            && !relays.is_empty())
    }

    /// The route's debt up to `until_seconds` on `relays`: its goal minus what
    /// every relay covers. A route without a goal owes nothing.
    pub fn recovery_coverage_debt(
        &self,
        route: &TransportReconciliationRoute,
        relays: &[String],
        until_seconds: u64,
    ) -> StorageResult<Vec<RecoveryCoverageRange>> {
        let Some(since) = self.recovery_coverage_goal(route)? else {
            return Ok(Vec::new());
        };
        if since > until_seconds {
            return Ok(Vec::new());
        }
        let covered = self.recovery_coverage_covered(route, relays)?;
        Ok(subtract(
            RecoveryCoverageRange {
                since_seconds: since,
                until_seconds,
            },
            &covered,
        ))
    }
}

#[cfg(test)]
pub(super) mod fixtures {
    use super::*;

    pub(in crate::app) fn range(since: u64, until: u64) -> RecoveryCoverageRange {
        RecoveryCoverageRange {
            since_seconds: since,
            until_seconds: until,
        }
    }

    pub(in crate::app) fn group(byte: u8) -> TransportReconciliationRoute {
        TransportReconciliationRoute::Group([byte; 32])
    }

    pub(in crate::app) fn record(
        app: &SqliteAppStorage,
        route: &TransportReconciliationRoute,
        relay: &str,
        since: u64,
        until: u64,
        proof: RecoveryCoverageProof,
        now: u64,
    ) {
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route,
                relay,
                since_seconds: since,
                until_seconds: until,
                proof,
            }],
            now,
        )
        .unwrap();
    }

    pub(in crate::app) fn widen(
        app: &SqliteAppStorage,
        route: &TransportReconciliationRoute,
        since: u64,
    ) {
        app.widen_recovery_coverage_goals(
            std::slice::from_ref(route),
            since,
            CopyFloorReason::Clamp,
        )
        .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY_A: &str = "wss://a.example";
    const RELAY_B: &str = "wss://b.example";

    use super::fixtures::{group, range, record, widen};

    fn prune_expired_log(storage: &SqliteAccountStorage) {
        let later = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap()
            + UNCOVER_LOG_RETENTION_SECS
            + 1;
        storage
            .connection
            .with_transaction(|| prune_uncover_log_tx(&*storage.lock()?, Some(later)))
            .unwrap();
    }

    fn release(storage: &SqliteAccountStorage, event_id: [u8; 32]) {
        storage
            .connection
            .with_transaction(|| {
                crate::cross::release::retire_transport_receipts(
                    &*storage.lock()?,
                    &cgka_traits::types::MessageId::new(event_id.to_vec()),
                )
            })
            .unwrap();
    }

    fn ranges(
        app: &SqliteAppStorage,
        route: &TransportReconciliationRoute,
        relay: &str,
    ) -> Vec<(u64, u64, RecoveryCoverageProof)> {
        app.recovery_coverage_ranges(route, relay)
            .unwrap()
            .into_iter()
            .map(|proved| {
                (
                    proved.range.since_seconds,
                    proved.range.until_seconds,
                    proved.proof,
                )
            })
            .collect()
    }

    /// A fresh account for alice ready for Gen-3 loss imports.
    fn converted() -> SqliteAccountStorage {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        app.ensure_account_projection("alice").unwrap();
        storage
    }

    /// Import alice's new loss into ledger debt, as the runner does.
    fn import(app: &SqliteAppStorage) -> StorageResult<bool> {
        crate::app::account_recovery::import_loss_for_test(app, 1_000)
    }

    /// Whether any of alice's loss generations is account-wide.
    fn account_wide(storage: &SqliteAccountStorage) -> bool {
        storage
            .lock()
            .unwrap()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM account_delivery_loss_evidence WHERE route_state = 0)",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    fn range_algebra_merges_intersects_and_subtracts() {
        assert_eq!(
            union(vec![
                range(10, 20),
                range(21, 30),
                range(40, 50),
                range(5, 12)
            ]),
            vec![range(5, 30), range(40, 50)]
        );
        assert_eq!(
            intersect(&[range(0, 10), range(20, 30)], &[range(5, 25)]),
            vec![range(5, 10), range(20, 25)]
        );
        // Symmetric exhaustion where `left` finishes before `right`.
        assert_eq!(
            intersect(&[range(5, 25)], &[range(0, 10), range(20, 30)]),
            vec![range(5, 10), range(20, 25)]
        );
        // Equal `until_seconds` with trailing ranges on both sides catches `<= -> >`.
        assert_eq!(
            intersect(
                &[range(0, 10), range(12, 20)],
                &[range(5, 10), range(12, 15)],
            ),
            vec![range(5, 10), range(12, 15)]
        );
        assert_eq!(intersect(&[], &[range(0, 10)]), vec![]);
        assert_eq!(intersect(&[range(0, 10)], &[]), vec![]);
        assert_eq!(
            subtract(range(0, 100), &[range(10, 20), range(50, 200)]),
            vec![range(0, 9), range(21, 49)]
        );
        assert_eq!(subtract(range(10, 20), &[range(0, 30)]), vec![]);
        assert_eq!(subtract(range(10, 20), &[]), vec![range(10, 20)]);
        assert_eq!(
            subtract(range(10, 20), &[range(0, 10), range(15, 18)]),
            vec![range(11, 14), range(19, 20)]
        );
        assert_eq!(
            subtract(range(10, 20), &[range(20, 25)]),
            vec![range(10, 19)]
        );
        assert_eq!(
            subtract(range(10, 20), &[range(25, 30)]),
            vec![range(10, 20)]
        );
    }

    #[test]
    fn slices_merge_with_touching_ranges_of_the_same_proof_only() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        let proof = RecoveryCoverageProof::SweepSlice;
        record(&app, &route, RELAY_A, 100, 199, proof, 1_000);
        record(&app, &route, RELAY_A, 300, 399, proof, 1_001);
        // Touches the first and overlaps the second: all three merge.
        record(&app, &route, RELAY_A, 200, 310, proof, 1_002);
        assert_eq!(ranges(&app, &route, RELAY_A), vec![(100, 399, proof)]);
        let merged = app.recovery_coverage_ranges(&route, RELAY_A).unwrap();
        assert_eq!(merged[0].recorded_at_seconds, 1_000, "oldest proof time");
        // Every proof variant round-trips cleanly and merges independently.
        record(
            &app,
            &route,
            RELAY_A,
            400,
            500,
            RecoveryCoverageProof::Comparison,
            1_003,
        );
        record(
            &app,
            &route,
            RELAY_A,
            501,
            550,
            RecoveryCoverageProof::LiveBoundary,
            1_004,
        );
        record(
            &app,
            &route,
            RELAY_A,
            551,
            600,
            RecoveryCoverageProof::Recheck,
            1_005,
        );
        assert_eq!(
            ranges(&app, &route, RELAY_A),
            vec![
                (100, 399, RecoveryCoverageProof::SweepSlice),
                (400, 500, RecoveryCoverageProof::Comparison),
                (501, 550, RecoveryCoverageProof::LiveBoundary),
                (551, 600, RecoveryCoverageProof::Recheck),
            ]
        );
        let relays = vec![RELAY_A.to_owned()];
        assert!(
            app.recovery_coverage_covers(&route, &relays, 100, 600)
                .unwrap()
        );
        assert!(
            !app.recovery_coverage_covers(&route, &relays, 99, 600)
                .unwrap()
        );
        assert!(matches!(
            RecoveryCoverageProof::from_i64(5),
            Err(StorageError::Serialization(message)) if message == "invalid recovery coverage"
        ));
        // A slice strictly inside an existing range changes nothing.
        record(&app, &route, RELAY_A, 150, 160, proof, 2_000);
        assert_eq!(
            app.recovery_coverage_ranges(&route, RELAY_A).unwrap()[0],
            RecoveryCoverageProved {
                range: range(100, 399),
                proof,
                recorded_at_seconds: 1_000,
            }
        );
    }

    #[test]
    fn coverage_needs_every_relay_and_debt_is_goal_minus_covered() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = TransportReconciliationRoute::Inbox;
        let both = vec![RELAY_A.to_owned(), RELAY_B.to_owned()];
        assert!(
            app.recovery_coverage_debt(&route, &both, 1_000)
                .unwrap()
                .is_empty()
        );
        widen(&app, &route, 100);
        widen(&app, &route, 500);
        assert_eq!(app.recovery_coverage_goal(&route).unwrap(), Some(100));
        assert!(
            app.recovery_coverage_debt(&route, &both, 99)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            app.recovery_coverage_debt(&route, &both, 100).unwrap(),
            vec![range(100, 100)]
        );
        record(
            &app,
            &route,
            RELAY_A,
            100,
            1_000,
            RecoveryCoverageProof::LiveBoundary,
            1,
        );
        record(
            &app,
            &route,
            RELAY_B,
            300,
            600,
            RecoveryCoverageProof::Comparison,
            1,
        );
        assert_eq!(
            app.recovery_coverage_debt(&route, &both, 1_000).unwrap(),
            vec![range(100, 299), range(601, 1_000)]
        );
        assert!(
            app.recovery_coverage_debt(&route, &[RELAY_A.to_owned()], 1_000)
                .unwrap()
                .is_empty()
        );
        assert!(!app.recovery_coverage_covers(&route, &[], 0, 0).unwrap());
    }

    #[test]
    fn loss_uncovers_only_the_affected_routes_from_its_floor() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let (lost, kept) = (group(1), group(2));
        for route in [&lost, &kept] {
            for relay in [RELAY_A, RELAY_B] {
                record(
                    &app,
                    route,
                    relay,
                    100,
                    199,
                    RecoveryCoverageProof::Comparison,
                    1,
                );
                record(
                    &app,
                    route,
                    relay,
                    300,
                    999,
                    RecoveryCoverageProof::Comparison,
                    1,
                );
            }
        }
        app.widen_recovery_coverage_goals(
            &[lost.clone(), kept.clone()],
            100,
            crate::CopyFloorReason::Clamp,
        )
        .unwrap();
        app.uncover_recovery_coverage(
            std::slice::from_ref(&lost),
            500,
            crate::CopyFloorReason::Loss,
        )
        .unwrap();
        for relay in [RELAY_A, RELAY_B] {
            assert_eq!(
                ranges(&app, &lost, relay),
                vec![
                    (100, 199, RecoveryCoverageProof::Comparison),
                    (300, 499, RecoveryCoverageProof::Comparison)
                ]
            );
            assert_eq!(ranges(&app, &kept, relay).len(), 2, "unaffected route");
        }
        let both = vec![RELAY_A.to_owned(), RELAY_B.to_owned()];
        assert_eq!(
            app.recovery_coverage_debt(&lost, &both, 999).unwrap(),
            vec![range(200, 299), range(500, 999)]
        );
        // A loss below every range drops all of the route's coverage and
        // widens its goal to the floor.
        app.uncover_recovery_coverage(
            std::slice::from_ref(&lost),
            50,
            crate::CopyFloorReason::Loss,
        )
        .unwrap();
        assert!(ranges(&app, &lost, RELAY_A).is_empty());
        assert_eq!(app.recovery_coverage_goal(&lost).unwrap(), Some(50));
        assert_eq!(app.recovery_coverage_goal(&kept).unwrap(), Some(100));
        // A loss on a route with no goal gives it one.
        let fresh = group(3);
        app.uncover_recovery_coverage(
            std::slice::from_ref(&fresh),
            700,
            crate::CopyFloorReason::Loss,
        )
        .unwrap();
        assert_eq!(app.recovery_coverage_goal(&fresh).unwrap(), Some(700));
    }

    #[test]
    fn pruning_drops_ranges_below_the_retention_floor_and_raises_goals() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        let proof = RecoveryCoverageProof::LiveBoundary;
        record(&app, &route, RELAY_A, 0, 99, proof, 1);
        record(&app, &route, RELAY_A, 150, 400, proof, 1);
        record(&app, &route, RELAY_A, 500, 600, proof, 1);
        widen(&app, &route, 0);
        assert_eq!(app.prune_recovery_coverage(200, &[]).unwrap(), 1);
        assert_eq!(
            ranges(&app, &route, RELAY_A),
            vec![(200, 400, proof), (500, 600, proof)]
        );
        assert_eq!(app.recovery_coverage_goal(&route).unwrap(), Some(200));
        assert_eq!(app.recovery_coverage_goal_routes().unwrap(), vec![route]);
    }

    #[test]
    fn importing_loss_uncovers_every_ledger_route_in_its_own_transaction() {
        let storage = converted();
        let app = storage.app_storage();
        let (inbox, group) = (TransportReconciliationRoute::Inbox, group(1));
        for route in [&inbox, &group] {
            record(
                &app,
                route,
                RELAY_A,
                100,
                900,
                RecoveryCoverageProof::Comparison,
                1,
            );
        }
        widen(&app, &inbox, 100);
        app.record_account_recovery_loss_bounded(
            "alice",
            crate::RecoveryLossCause::Queue,
            41,
            3,
            1_000,
            Some(500),
        )
        .unwrap();
        // The un-cover commits with the import: a failure logging it keeps
        // every range and leaves the generation unimported.
        storage
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER reject_uncover BEFORE INSERT ON account_recovery_coverage_uncovers
                 BEGIN SELECT RAISE(ABORT, 'injected'); END",
            )
            .unwrap();
        assert!(matches!(
            import(&app),
            Err(StorageError::Backend(message)) if message.contains("injected")
        ));
        for route in [&inbox, &group] {
            assert_eq!(
                ranges(&app, route, RELAY_A),
                vec![(100, 900, RecoveryCoverageProof::Comparison)]
            );
        }
        let imported: Option<i64> = storage
            .lock()
            .unwrap()
            .query_row(
                "SELECT imported_count FROM account_delivery_loss_evidence",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(imported, None);
        storage
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_uncover")
            .unwrap();
        assert!(import(&app).unwrap());
        for route in [&inbox, &group] {
            assert_eq!(
                ranges(&app, route, RELAY_A),
                vec![(100, 499, RecoveryCoverageProof::Comparison)]
            );
        }
        assert_eq!(app.recovery_coverage_goal(&inbox).unwrap(), Some(100));
        assert_eq!(app.recovery_coverage_goal(&group).unwrap(), Some(500));
        // A generation with an unknown floor un-covers everything.
        app.record_account_recovery_loss("alice", crate::RecoveryLossCause::Queue, 42, 1, 1_000)
            .unwrap();
        assert!(import(&app).unwrap());
        for route in [&inbox, &group] {
            assert!(ranges(&app, route, RELAY_A).is_empty());
            assert_eq!(app.recovery_coverage_goal(route).unwrap(), Some(0));
        }
    }

    /// One queue-loss marker write: token, count, bound, and the routes it
    /// names (`None` for none).
    type LossWrite = (
        u64,
        u64,
        u64,
        Option<Vec<(TransportReconciliationRoute, u64)>>,
    );

    /// An import un-covers what each generation it charged reached: a
    /// generation that names its routes un-covers only those, each from its
    /// own bound, and widens their goals itself, while other routes keep
    /// everything; a generation that names none, too many or an empty list
    /// is account-wide.
    #[test]
    fn loss_imports_uncover_what_each_generation_reached() {
        struct Row {
            name: &'static str,
            proved: Vec<TransportReconciliationRoute>,
            writes: Vec<LossWrite>,
            every_route: bool,
            /// The comparison range from 100 each route keeps, by its last
            /// second.
            covered: Vec<(TransportReconciliationRoute, u64)>,
            goals: Vec<(TransportReconciliationRoute, Option<u64>)>,
        }
        let numbered = |i: u64| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&i.to_be_bytes());
            TransportReconciliationRoute::Group(id)
        };
        let inbox = TransportReconciliationRoute::Inbox;
        let past_cap = (0..=crate::MAX_LOSS_ROUTES as u64)
            .map(|i| (numbered(i), 500))
            .collect::<Vec<_>>();
        let named = (0..crate::MAX_LOSS_ROUTES as u64 + 10)
            .map(|i| (numbered(i), 500 + i))
            .collect::<Vec<_>>();
        let (first, last) = (&named[0], &named[named.len() - 1]);
        let rows = vec![
            Row {
                name: "a routed generation",
                proved: vec![inbox.clone(), group(1), group(2)],
                writes: vec![(
                    41,
                    3,
                    400,
                    Some(vec![(inbox.clone(), 600), (group(1), 400)]),
                )],
                every_route: false,
                covered: vec![(inbox.clone(), 599), (group(1), 399), (group(2), 900)],
                goals: vec![
                    (inbox.clone(), Some(600)),
                    (group(1), Some(400)),
                    (group(2), None),
                ],
            },
            // One unrouted charge makes its generation account-wide, and a
            // routed generation below that floor still reaches its route
            // from its own bound.
            Row {
                name: "an unrouted charge",
                proved: vec![group(1), group(2)],
                writes: vec![
                    (41, 1, 700, Some(vec![(group(1), 700)])),
                    (41, 2, 700, None),
                    (42, 1, 300, Some(vec![(group(2), 300)])),
                ],
                every_route: true,
                covered: vec![(group(1), 699), (group(2), 299)],
                goals: vec![],
            },
            // A named route the ledger does not hold yet still gets its goal
            // from the account-wide floor below its bound.
            Row {
                name: "a mixed import",
                proved: vec![group(1)],
                writes: vec![
                    (41, 1, 700, Some(vec![(group(2), 700)])),
                    (42, 1, 500, None),
                ],
                every_route: true,
                covered: vec![(group(1), 499)],
                goals: vec![(group(2), Some(500)), (group(1), Some(500))],
            },
            // Two writes under one token, so the cap trips where the
            // generation's routes merge, not in one write's list.
            Row {
                name: "a generation past the route cap",
                proved: vec![group(255)],
                writes: past_cap
                    .chunks(crate::MAX_LOSS_ROUTES / 2 + 1)
                    .map(|chunk| (41, 1, 500, Some(chunk.to_vec())))
                    .collect(),
                every_route: true,
                covered: vec![(group(255), 499)],
                goals: vec![],
            },
            Row {
                name: "an empty route list",
                proved: vec![group(1)],
                writes: vec![(41, 1, 500, Some(vec![]))],
                every_route: true,
                covered: vec![(group(1), 499)],
                goals: vec![],
            },
            // One import can charge more generations, naming more distinct
            // routes, than one generation may list.
            Row {
                name: "many routed generations",
                proved: vec![group(255), first.0.clone(), last.0.clone()],
                writes: named
                    .iter()
                    .enumerate()
                    .map(|(i, lost)| (1_000 + i as u64, 1, lost.1, Some(vec![lost.clone()])))
                    .collect(),
                every_route: false,
                covered: vec![
                    (first.0.clone(), first.1 - 1),
                    (last.0.clone(), last.1 - 1),
                    (group(255), 900),
                ],
                goals: named
                    .iter()
                    .map(|(route, bound)| (route.clone(), Some(*bound)))
                    .collect(),
            },
        ];
        for row in rows {
            let storage = converted();
            let app = storage.app_storage();
            prove(&app, &row.proved.iter().collect::<Vec<_>>(), 1);
            for (token, count, bound, routes) in &row.writes {
                lose(&app, *token, *count, *bound, routes.as_deref());
            }
            assert!(import(&app).unwrap(), "{}", row.name);
            assert_eq!(account_wide(&storage), row.every_route, "{}", row.name);
            for (route, until) in &row.covered {
                assert_eq!(
                    ranges(&app, route, RELAY_A),
                    vec![(100, *until, RecoveryCoverageProof::Comparison)],
                    "{}",
                    row.name
                );
            }
            for (route, goal) in &row.goals {
                assert_eq!(
                    app.recovery_coverage_goal(route).unwrap(),
                    *goal,
                    "{}",
                    row.name
                );
            }
        }
    }

    /// Shorthand for a queue-loss marker write.
    fn lose(
        app: &SqliteAppStorage,
        token: u64,
        count: u64,
        bound: u64,
        routes: Option<&[(TransportReconciliationRoute, u64)]>,
    ) {
        app.record_account_recovery_loss_routed(
            "alice",
            crate::RecoveryLossCause::Queue,
            token,
            count,
            1_000,
            Some(bound),
            routes,
        )
        .unwrap();
    }

    fn prove(app: &SqliteAppStorage, routes: &[&TransportReconciliationRoute], now: u64) {
        for route in routes {
            record(
                app,
                route,
                RELAY_A,
                100,
                900,
                RecoveryCoverageProof::Comparison,
                now,
            );
        }
    }

    /// Account-wide loss below a route's settled floor lowers that floor with
    /// its goal, so the next prune parks what the route owes from the loss
    /// up, not only from the old floor.
    #[test]
    fn account_wide_loss_lowers_the_floor_the_next_prune_parks_from() {
        let storage = converted();
        let app = storage.app_storage();
        let route = group(1);
        let routes = [(route.clone(), vec![RELAY_A.to_owned()])];
        widen(&app, &route, 100);
        prove(&app, &[&route], 1);
        app.prune_recovery_coverage(500, &routes).unwrap();
        assert!(app.recovery_coverage_remainders().unwrap().is_empty());
        lose(&app, 41, 1, 200, None);
        assert!(import(&app).unwrap());
        assert_eq!(app.recovery_coverage_goal(&route).unwrap(), Some(200));
        app.prune_recovery_coverage(600, &routes).unwrap();
        let parked = app.recovery_coverage_remainders().unwrap();
        assert_eq!(parked.len(), 1);
        assert!(parked[0].route == route);
        assert_eq!(parked[0].range, range(200, 599));
    }

    /// A restored generation's new drops arrive under a fresh token, so they
    /// import as new loss: only the routes they name lose coverage until one
    /// names none.
    #[test]
    fn new_loss_after_a_restore_imports_under_its_own_token() {
        let storage = converted();
        let app = storage.app_storage();
        let (first, second, third) = (group(1), group(2), group(3));
        prove(&app, &[&first, &second, &third], 1);
        lose(&app, 41, 50, 700, Some(&[(first.clone(), 700)]));
        assert!(import(&app).unwrap());
        prove(&app, &[&first], 2);

        lose(&app, 42, 1, 500, Some(&[(second.clone(), 500)]));
        assert!(import(&app).unwrap());
        assert!(!account_wide(&storage));
        assert_eq!(
            ranges(&app, &first, RELAY_A),
            vec![(100, 900, RecoveryCoverageProof::Comparison)]
        );
        assert_eq!(
            ranges(&app, &second, RELAY_A),
            vec![(100, 499, RecoveryCoverageProof::Comparison)]
        );
        assert_eq!(app.recovery_coverage_goal(&second).unwrap(), Some(500));

        lose(&app, 42, 2, 300, None);
        assert!(import(&app).unwrap());
        assert!(account_wide(&storage));
        for route in [&first, &second, &third] {
            assert_eq!(
                ranges(&app, route, RELAY_A),
                vec![(100, 299, RecoveryCoverageProof::Comparison)]
            );
        }
    }

    /// A worker observation past the durable count records drops whose
    /// routes no marker write has named. Without the relay plane's route map
    /// the import un-covers every route; the delayed write that names them
    /// later leaves nothing covered.
    #[test]
    fn an_observation_past_the_durable_count_uncovers_every_route() {
        let storage = converted();
        let app = storage.app_storage();
        let (first, second) = (group(1), group(2));
        prove(&app, &[&first, &second], 1);
        lose(&app, 41, 1, 700, Some(&[(first.clone(), 700)]));
        assert!(import(&app).unwrap());
        prove(&app, &[&first], 2);

        lose(&app, 41, 2, 500, None);
        assert!(import(&app).unwrap());
        assert!(account_wide(&storage));
        for route in [&first, &second] {
            assert_eq!(
                ranges(&app, route, RELAY_A),
                vec![(100, 499, RecoveryCoverageProof::Comparison)]
            );
        }
        // A later routed write cannot route the generation again.
        lose(
            &app,
            41,
            2,
            500,
            Some(&[(first.clone(), 700), (second.clone(), 500)]),
        );
        assert!(
            !import(&app).unwrap(),
            "the generation's count did not grow"
        );
        let reach = app
            .recovery_loss_reach("alice", crate::RecoveryLossCause::Queue)
            .unwrap();
        assert_eq!(reach.every_route_from, Some(500));
        assert!(reach.routes.is_empty());
    }

    /// With the relay plane's route map, an observation past the durable
    /// count merges as a marker write would: the generation keeps its routes,
    /// each at its lowest bound, and a route no drop reached keeps its
    /// coverage. The map is read after the worker's snapshot, so it can name
    /// a drop older than the snapshot's floor; that route is un-covered from
    /// its own bound. A generation no marker write has reached yet starts
    /// routed.
    #[test]
    fn an_observation_past_the_durable_count_keeps_the_routes_it_names() {
        let storage = converted();
        let app = storage.app_storage();
        let (first, second, kept) = (group(1), group(2), group(3));
        prove(&app, &[&first, &second, &kept], 1);
        lose(&app, 41, 1, 700, Some(&[(first.clone(), 700)]));
        assert!(import(&app).unwrap());
        prove(&app, &[&first], 2);

        lose(
            &app,
            41,
            2,
            550,
            Some(&[(first.clone(), 600), (second.clone(), 500)]),
        );
        assert!(import(&app).unwrap());
        assert!(!account_wide(&storage));
        assert_eq!(
            ranges(&app, &first, RELAY_A),
            vec![(100, 599, RecoveryCoverageProof::Comparison)]
        );
        assert_eq!(
            ranges(&app, &second, RELAY_A),
            vec![(100, 499, RecoveryCoverageProof::Comparison)]
        );
        assert_eq!(
            ranges(&app, &kept, RELAY_A),
            vec![(100, 900, RecoveryCoverageProof::Comparison)]
        );
        let reach = app
            .recovery_loss_reach("alice", crate::RecoveryLossCause::Queue)
            .unwrap();
        assert_eq!(reach.every_route_from, None);
        assert_eq!(
            reach.routes,
            [(first.clone(), 600), (second.clone(), 500)].into()
        );

        lose(&app, 42, 1, 800, Some(&[(kept.clone(), 800)]));
        assert!(import(&app).unwrap());
        assert!(!account_wide(&storage));
        assert_eq!(
            ranges(&app, &kept, RELAY_A),
            vec![(100, 799, RecoveryCoverageProof::Comparison)]
        );
        assert_eq!(
            app.recovery_loss_reach("alice", crate::RecoveryLossCause::Queue)
                .unwrap()
                .routes,
            [(first, 600), (second, 500), (kept, 800)].into()
        );
    }

    /// A route proved again after its loss loses coverage again when a later
    /// drop lands on it, from the route's bound.
    #[test]
    fn a_new_drop_on_a_proven_route_uncovers_it_again() {
        let storage = converted();
        let app = storage.app_storage();
        let route = group(1);
        prove(&app, &[&route], 1);
        lose(&app, 41, 1, 600, Some(&[(route.clone(), 600)]));
        assert!(import(&app).unwrap());
        prove(&app, &[&route], 2);
        assert_eq!(
            ranges(&app, &route, RELAY_A),
            vec![(100, 900, RecoveryCoverageProof::Comparison)]
        );
        lose(&app, 41, 2, 600, Some(&[(route.clone(), 600)]));
        assert!(import(&app).unwrap());
        assert_eq!(
            ranges(&app, &route, RELAY_A),
            vec![(100, 599, RecoveryCoverageProof::Comparison)]
        );
    }

    fn slice<'a>(
        route: &'a TransportReconciliationRoute,
        since: u64,
        until: u64,
    ) -> RecoveryCoverageSlice<'a> {
        RecoveryCoverageSlice {
            route,
            relay: RELAY_A,
            since_seconds: since,
            until_seconds: until,
            proof: RecoveryCoverageProof::Comparison,
        }
    }

    /// Losses with rising and falling floors on different routes land while
    /// one fetch runs: its write keeps only what lies below the lowest floor
    /// on each route, and a route no loss touched keeps the whole slice.
    #[test]
    fn a_write_subtracts_every_loss_imported_during_its_fetch() {
        let storage = converted();
        let app = storage.app_storage();
        let (a, b, c) = (group(1), group(2), group(3));
        // Loss before the fetch started is not subtracted again.
        app.uncover_recovery_coverage(std::slice::from_ref(&c), 200, crate::CopyFloorReason::Loss)
            .unwrap();
        let mark = app.recovery_coverage_mark().unwrap();
        app.uncover_recovery_coverage(std::slice::from_ref(&a), 600, crate::CopyFloorReason::Loss)
            .unwrap();
        app.uncover_recovery_coverage(std::slice::from_ref(&b), 300, crate::CopyFloorReason::Loss)
            .unwrap();
        app.uncover_recovery_coverage(std::slice::from_ref(&a), 800, crate::CopyFloorReason::Loss)
            .unwrap();
        app.uncover_recovery_coverage(std::slice::from_ref(&a), 450, crate::CopyFloorReason::Loss)
            .unwrap();
        assert!(
            app.record_recovery_coverage_since(
                &[
                    slice(&a, 100, 900),
                    slice(&b, 100, 900),
                    slice(&c, 100, 900)
                ],
                1_000,
                mark,
            )
            .unwrap()
        );
        let comparison = RecoveryCoverageProof::Comparison;
        assert_eq!(ranges(&app, &a, RELAY_A), vec![(100, 449, comparison)]);
        assert_eq!(ranges(&app, &b, RELAY_A), vec![(100, 299, comparison)]);
        assert_eq!(ranges(&app, &c, RELAY_A), vec![(100, 900, comparison)]);

        // An imported loss un-covers every route, including one the ledger
        // did not hold when the fetch started.
        let mark = app.recovery_coverage_mark().unwrap();
        lose(&app, 41, 3, 700, None);
        assert!(import(&app).unwrap());
        let fresh = group(4);
        assert!(
            app.record_recovery_coverage_since(&[slice(&fresh, 100, 900)], 1_000, mark)
                .unwrap()
        );
        assert_eq!(ranges(&app, &fresh, RELAY_A), vec![(100, 699, comparison)]);
        // A fetch that started after every loss records its whole slice.
        let mark = app.recovery_coverage_mark().unwrap();
        assert!(
            app.record_recovery_coverage_since(&[slice(&a, 450, 900)], 1_000, mark)
                .unwrap()
        );
        assert_eq!(ranges(&app, &a, RELAY_A), vec![(100, 900, comparison)]);
    }

    /// Imports un-cover from each newly charged generation's own bound, not
    /// from the lowest of every unresolved one: a fetch that started after an
    /// older loss keeps what it proved below a newer loss's floor, and a
    /// falling floor still takes back everything from itself up.
    #[test]
    fn imports_with_rising_and_falling_floors_during_one_fetch() {
        let storage = converted();
        let app = storage.app_storage();
        let route = group(1);
        let comparison = RecoveryCoverageProof::Comparison;
        lose(&app, 41, 3, 200, None);
        assert!(import(&app).unwrap());
        let mark = app.recovery_coverage_mark().unwrap();
        // A newer generation with a higher floor, then a notification lag
        // with a still higher one, while the fetch runs.
        lose(&app, 42, 2, 600, None);
        app.record_account_recovery_loss_bounded(
            "alice",
            super::super::account_recovery::RecoveryLossCause::NotificationConsumer,
            7,
            0,
            1_000,
            Some(800),
        )
        .unwrap();
        assert!(import(&app).unwrap());
        assert!(
            app.record_recovery_coverage_since(&[slice(&route, 100, 900)], 1_000, mark)
                .unwrap()
        );
        assert_eq!(ranges(&app, &route, RELAY_A), vec![(100, 599, comparison)]);
        // A falling floor: an older delivery joins the newest generation.
        let mark = app.recovery_coverage_mark().unwrap();
        lose(&app, 42, 3, 300, None);
        assert!(import(&app).unwrap());
        assert_eq!(ranges(&app, &route, RELAY_A), vec![(100, 299, comparison)]);
        assert!(
            app.record_recovery_coverage_since(&[slice(&route, 100, 900)], 1_000, mark)
                .unwrap()
        );
        assert_eq!(ranges(&app, &route, RELAY_A), vec![(100, 299, comparison)]);
    }

    /// A receipt released while a comparison runs: the release un-covers the
    /// event's second on its route, and the comparison's write leaves that
    /// second owed.
    #[test]
    fn a_receipt_released_during_a_fetch_keeps_its_second_owed() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let (route, other) = (group(1), group(2));
        let now = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap();
        let (since, until, sent) = (now - 1_000, now - 100, now - 500);
        for route in [&route, &other] {
            record(
                &app,
                route,
                RELAY_A,
                since,
                until,
                RecoveryCoverageProof::LiveBoundary,
                1,
            );
        }
        app.widen_recovery_coverage_goals(
            &[route.clone(), other.clone()],
            since,
            crate::CopyFloorReason::Clamp,
        )
        .unwrap();
        let released = crate::TransportReconciliationItem {
            event_id: [9; 32],
            created_at: sent,
        };
        app.record_reconciliation_items(std::iter::once((&route, &released)))
            .unwrap();
        let mark = app.recovery_coverage_mark().unwrap();
        release(&storage, released.event_id);
        // The release split the live boundary around the event's second.
        let live = RecoveryCoverageProof::LiveBoundary;
        assert_eq!(
            ranges(&app, &route, RELAY_A),
            vec![(since, sent - 1, live), (sent + 1, until, live)]
        );
        assert_eq!(
            ranges(&app, &other, RELAY_A),
            vec![(since, until, live)],
            "another route keeps its coverage"
        );
        assert!(
            app.record_recovery_coverage_since(
                &[slice(&route, since, until), slice(&other, since, until)],
                now,
                mark,
            )
            .unwrap()
        );
        let relays = vec![RELAY_A.to_owned()];
        assert_eq!(
            app.recovery_coverage_debt(&route, &relays, until).unwrap(),
            vec![range(sent, sent)]
        );
        assert!(
            app.recovery_coverage_debt(&other, &relays, until)
                .unwrap()
                .is_empty()
        );
        // A release with no inventory row has no trustworthy second: the
        // epoch gap it arms keeps that debt, and the ledger keeps its ranges.
        let before = app.recovery_coverage_mark().unwrap();
        release(&storage, [7; 32]);
        assert_eq!(app.recovery_coverage_mark().unwrap(), before);
    }

    /// Nothing below the retained window is owed, so an event released from
    /// there (the inventory keeps none, but staging can) widens no goal and
    /// parks nothing at the next prune; one inside the window widens the goal
    /// to its second.
    #[test]
    fn a_release_below_the_window_widens_no_goal() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        let now = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap();
        let floor = now - crate::TRANSPORT_RECONCILIATION_RETENTION_SECS;
        widen(&app, &route, floor + 1_000);
        for (second, goal) in [(floor - 1_000, floor + 1_000), (floor + 500, floor + 500)] {
            storage
                .connection
                .with_transaction(|| uncover_second_tx(&*storage.lock()?, &route, second))
                .unwrap();
            assert_eq!(app.recovery_coverage_goal(&route).unwrap(), Some(goal));
        }
        app.prune_recovery_coverage(floor, &[(route.clone(), vec![RELAY_A.to_owned()])])
            .unwrap();
        assert!(app.recovery_coverage_remainders().unwrap().is_empty());
    }

    /// Between a route's settled floor and the moving retention floor, its
    /// coverage stays until the next prune. A release there keeps that
    /// coverage, so the prune parks no one-second hole.
    #[test]
    fn a_release_below_the_window_parks_no_hole() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        let now = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap();
        let floor = now - crate::TRANSPORT_RECONCILIATION_RETENTION_SECS;
        let routes = [(route.clone(), vec![RELAY_A.to_owned()])];
        widen(&app, &route, floor - 1_000);
        record(
            &app,
            &route,
            RELAY_A,
            floor - 1_000,
            now,
            RecoveryCoverageProof::SweepSlice,
            now,
        );
        app.prune_recovery_coverage(floor - 1_000, &routes).unwrap();
        storage
            .connection
            .with_transaction(|| uncover_second_tx(&*storage.lock()?, &route, floor - 500))
            .unwrap();
        assert!(
            app.recovery_coverage_covers(&route, &[RELAY_A.to_owned()], floor - 1_000, now)
                .unwrap()
        );
        app.prune_recovery_coverage(floor, &routes).unwrap();
        assert!(app.recovery_coverage_remainders().unwrap().is_empty());
    }

    /// The live REQ that delivered a released event will not deliver it again,
    /// so rewriting its unchanged boundary leaves that second owed. A fetch
    /// that started before the release does not prove it either; one that
    /// started after does, on its own relay, and the live boundary still
    /// leaves it out. Pruning below the retention floor forgets it.
    #[test]
    fn a_live_boundary_leaves_a_released_second_owed_until_a_fetch_proves_it() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        let live = RecoveryCoverageProof::LiveBoundary;
        let now = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap();
        let (since, sent) = (now - 1_000, now - 500);
        record(&app, &route, RELAY_A, since, now - 100, live, 1);
        record(&app, &route, RELAY_B, since, now, live, 1);
        let released = crate::TransportReconciliationItem {
            event_id: [9; 32],
            created_at: sent,
        };
        app.record_reconciliation_items(std::iter::once((&route, &released)))
            .unwrap();
        let before_release = app.recovery_coverage_mark().unwrap();
        release(&storage, released.event_id);
        record(&app, &route, RELAY_A, since, now, live, 2);
        assert_eq!(
            ranges(&app, &route, RELAY_A),
            vec![(since, sent - 1, live), (sent + 1, now, live)],
            "the unchanged boundary leaves the released second out"
        );
        assert!(
            app.record_recovery_coverage_since(
                &[slice(&route, sent - 10, sent + 10)],
                now,
                before_release
            )
            .unwrap()
        );
        record(&app, &route, RELAY_A, since, now, live, 3);
        let relays = vec![RELAY_A.to_owned()];
        assert_eq!(
            app.recovery_coverage_debt(&route, &relays, now).unwrap(),
            vec![range(sent, sent)],
            "a fetch from before the release does not prove it"
        );
        let after_release = app.recovery_coverage_mark().unwrap();
        assert!(
            app.record_recovery_coverage_since(
                &[slice(&route, sent - 10, sent + 10)],
                now,
                after_release
            )
            .unwrap()
        );
        assert!(
            app.recovery_coverage_debt(&route, &relays, now)
                .unwrap()
                .is_empty()
        );
        // A's fetch proves the second on A only: B's live REQ delivered the
        // event before the release and its unchanged boundary will not again.
        record(&app, &route, RELAY_B, since, now, live, 2);
        assert!(
            !app.recovery_coverage_covers(&route, &[RELAY_B.to_owned()], sent, sent)
                .unwrap(),
            "B's live boundary never covers the released second"
        );
        let both = vec![RELAY_A.to_owned(), RELAY_B.to_owned()];
        assert_eq!(
            app.recovery_coverage_debt(&route, &both, now).unwrap(),
            vec![range(sent, sent)]
        );
        record(&app, &route, RELAY_A, since, now, live, 4);
        assert_eq!(
            ranges(&app, &route, RELAY_A)
                .into_iter()
                .filter(|(_, _, proof)| *proof == live)
                .collect::<Vec<_>>(),
            vec![(since, sent - 1, live), (sent + 1, now, live)],
            "a live boundary never covers a released second, even once a fetch proved it"
        );

        // A second release, then retention passes it: nothing is left owed.
        let again = crate::TransportReconciliationItem {
            event_id: [8; 32],
            created_at: sent,
        };
        app.record_reconciliation_items(std::iter::once((&route, &again)))
            .unwrap();
        release(&storage, again.event_id);
        assert_eq!(
            app.recovery_coverage_newest_released([&route]).unwrap(),
            BTreeMap::from([(route.clone(), sent)])
        );
        app.prune_recovery_coverage(sent + 1, &[]).unwrap();
        assert!(
            app.recovery_coverage_newest_released([&route])
                .unwrap()
                .is_empty()
        );
        record(&app, &route, RELAY_A, sent - 10, now, live, 5);
        assert_eq!(
            ranges(&app, &route, RELAY_A)
                .into_iter()
                .filter(|(_, _, proof)| *proof == live)
                .collect::<Vec<_>>(),
            vec![(sent - 10, now, live)],
            "a pruned release no longer holds the boundary back"
        );
    }

    /// Loss since a mark names its routes, an account-wide loss or a pruned
    /// log names every route, and a released second names none.
    #[test]
    fn loss_since_a_mark_names_its_routes_but_not_released_seconds() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let (lost, released) = (group(1), group(2));
        let start = app.recovery_coverage_mark().unwrap();
        assert_eq!(
            app.recovery_coverage_lost_since(start).unwrap(),
            Some(vec![])
        );

        // A second inside the retained window, so the release is logged.
        let second = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap() - 60;
        storage
            .connection
            .with_transaction(|| uncover_second_tx(&*storage.lock()?, &released, second))
            .unwrap();
        assert!(
            app.recovery_coverage_mark().unwrap() > start,
            "the release is in the log"
        );
        assert_eq!(
            app.recovery_coverage_lost_since(start).unwrap(),
            Some(vec![]),
            "a released second is no loss"
        );
        app.uncover_recovery_coverage(
            std::slice::from_ref(&lost),
            600,
            crate::CopyFloorReason::Loss,
        )
        .unwrap();
        assert_eq!(
            app.recovery_coverage_lost_since(start).unwrap(),
            Some(vec![lost.clone()])
        );
        let after = app.recovery_coverage_mark().unwrap();
        assert_eq!(
            app.recovery_coverage_lost_since(after).unwrap(),
            Some(vec![])
        );

        storage
            .connection
            .with_transaction(|| {
                uncover_loss_tx(
                    &*storage.lock()?,
                    700,
                    i64_to_u64(crate::base::codec::unix_now_seconds_i64())?,
                )
            })
            .unwrap();
        assert_eq!(
            app.recovery_coverage_lost_since(after).unwrap(),
            None,
            "account-wide loss names every route"
        );
        let current = app.recovery_coverage_mark().unwrap();
        prune_expired_log(&storage);
        assert_eq!(
            app.recovery_coverage_lost_since(start).unwrap(),
            None,
            "a pruned log cannot say what it held"
        );
        assert_eq!(
            app.recovery_coverage_lost_since(current).unwrap(),
            Some(vec![]),
            "nothing was logged after the current mark"
        );
    }

    /// Once the log has pruned past a fetch's start, its write cannot know
    /// what was un-covered since, so it records nothing.
    #[test]
    fn a_write_older_than_the_pruned_log_records_nothing() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        let stale = app.recovery_coverage_mark().unwrap();
        app.uncover_recovery_coverage(
            std::slice::from_ref(&route),
            600,
            crate::CopyFloorReason::Loss,
        )
        .unwrap();
        let current = app.recovery_coverage_mark().unwrap();
        prune_expired_log(&storage);
        assert!(
            !app.record_recovery_coverage_since(&[slice(&route, 100, 900)], 1_000, stale)
                .unwrap()
        );
        assert!(ranges(&app, &route, RELAY_A).is_empty());
        assert!(
            app.record_recovery_coverage_since(&[slice(&route, 100, 900)], 1_000, current)
                .unwrap()
        );
        assert_eq!(ranges(&app, &route, RELAY_A).len(), 1);
    }

    /// The log keeps at most its row bound, dropping whole generations, and
    /// a fetch from before a dropped generation records nothing.
    #[test]
    fn the_log_drops_its_oldest_generations_past_the_row_bound() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        let stale = app.recovery_coverage_mark().unwrap();
        let routes = (0..=UNCOVER_LOG_MAX_ROWS)
            .map(|byte| group(u8::try_from(byte % 251).unwrap()))
            .collect::<Vec<_>>();
        let mut chunks = routes.chunks(64);
        app.uncover_recovery_coverage(chunks.next().unwrap(), 10, crate::CopyFloorReason::Loss)
            .unwrap();
        // A mark taken after the generation the bound will drop.
        let first = app.recovery_coverage_mark().unwrap();
        for chunk in chunks {
            app.uncover_recovery_coverage(chunk, 10, crate::CopyFloorReason::Loss)
                .unwrap();
        }
        let rows: i64 = storage
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM account_recovery_coverage_uncovers",
                [],
                |row| row.get(0),
            )
            .unwrap();
        // Each route un-covers under its own generation, so the 4,097th row
        // drops the oldest one and nothing more.
        assert_eq!(rows, UNCOVER_LOG_MAX_ROWS);
        assert!(
            !app.record_recovery_coverage_since(&[slice(&route, 0, 5)], 1_000, stale)
                .unwrap()
        );
        assert!(
            app.record_recovery_coverage_since(&[slice(&route, 0, 5)], 1_000, first)
                .unwrap(),
            "the log still reaches back to the first generation's mark"
        );
        let current = app.recovery_coverage_mark().unwrap();
        assert!(
            app.record_recovery_coverage_since(&[slice(&route, 0, 5)], 1_000, current)
                .unwrap()
        );
    }

    /// Removing a bounded range splits a straddling range on every relay and
    /// proof and keeps each part's proof time.
    #[test]
    fn removing_a_bounded_range_splits_straddling_ranges() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        let live = RecoveryCoverageProof::LiveBoundary;
        let comparison = RecoveryCoverageProof::Comparison;
        record(&app, &route, RELAY_A, 100, 900, live, 5);
        record(&app, &route, RELAY_B, 400, 600, comparison, 6);
        record(&app, &route, RELAY_B, 700, 800, comparison, 7);
        storage
            .connection
            .with_transaction(|| {
                remove_coverage_tx(&*storage.lock()?, Some(&route), None, 500, Some(700))
            })
            .unwrap();
        assert_eq!(
            ranges(&app, &route, RELAY_A),
            vec![(100, 499, live), (701, 900, live)]
        );
        assert_eq!(
            ranges(&app, &route, RELAY_B),
            vec![(400, 499, comparison), (701, 800, comparison)]
        );
        let times = app
            .recovery_coverage_ranges(&route, RELAY_A)
            .unwrap()
            .iter()
            .map(|proved| proved.recorded_at_seconds)
            .collect::<Vec<_>>();
        assert_eq!(times, vec![5, 5]);
    }

    /// A batch holding an inverted slice or one with no relay is refused,
    /// through either write, and writes nothing.
    #[test]
    fn invalid_slices_are_refused_without_partial_writes() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        let valid = RecoveryCoverageSlice {
            route: &route,
            relay: RELAY_A,
            since_seconds: 1,
            until_seconds: 2,
            proof: RecoveryCoverageProof::SweepSlice,
        };
        let inverted = RecoveryCoverageSlice {
            since_seconds: 9,
            until_seconds: 3,
            ..valid
        };
        let no_relay = RecoveryCoverageSlice { relay: "", ..valid };
        for bad in [inverted, no_relay] {
            let slices = [valid, bad];
            let invalid = |result: StorageResult<()>| matches!(result, Err(StorageError::Serialization(message)) if message == "invalid recovery coverage");
            assert!(invalid(app.record_recovery_coverage(&slices, 1)));
            let mark = app.recovery_coverage_mark().unwrap();
            assert!(invalid(
                app.record_recovery_coverage_since(&slices, 1, mark)
                    .map(|_| ())
            ));
            assert!(ranges(&app, &route, RELAY_A).is_empty());
            assert!(ranges(&app, &route, "").is_empty());
        }
    }

    /// Regression for #3798: `record_range` must compute touching bounds in
    /// Rust with saturating arithmetic so `until == i64::MAX` never overflows
    /// `?5 + 1` into a SQLite `REAL`.
    #[test]
    fn record_range_at_i64_max_avoids_sqlite_real_promotion() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::RefCell;

        thread_local! {
            static COVERAGE_SQL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        }
        fn trace_coverage_sql(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(stmt, _) = event
                && let Some(expanded) = stmt.expanded_sql()
                && expanded.contains("account_recovery_coverage")
            {
                COVERAGE_SQL.with_borrow_mut(|sqls| sqls.push(expanded));
            }
        }

        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        let max_ts = i64::MAX as u64;
        record(
            &app,
            &route,
            RELAY_A,
            max_ts - 10,
            max_ts - 2,
            RecoveryCoverageProof::SweepSlice,
            1,
        );

        COVERAGE_SQL.with_borrow_mut(Vec::clear);
        storage
            .lock()
            .unwrap()
            .trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(trace_coverage_sql))
            .unwrap();
        record(
            &app,
            &route,
            RELAY_A,
            max_ts - 1,
            max_ts,
            RecoveryCoverageProof::SweepSlice,
            2,
        );
        storage
            .lock()
            .unwrap()
            .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
            .unwrap();

        assert_eq!(
            ranges(&app, &route, RELAY_A),
            vec![(max_ts - 10, max_ts, RecoveryCoverageProof::SweepSlice)]
        );
        let sqls = COVERAGE_SQL.take();
        let bounds = format!("since_seconds<={max_ts}ANDuntil_seconds>={}", max_ts - 2);
        assert!(
            sqls.iter().any(|sql| sql.trim_start().starts_with("SELECT")
                && sql.split_whitespace().collect::<String>().contains(&bounds)),
            "missing touching SELECT with saturated bounds: {sqls:?}"
        );
        assert!(
            sqls.iter().all(|sql| !sql.contains('+')),
            "record_range must not compute `?5 + 1` in SQL where i64::MAX promotes to REAL: {sqls:?}"
        );
    }

    #[test]
    fn bounded_uncover_and_evidence_opens_respect_rejoin_floor() {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        app.settle_recovery_rejoin(&crate::RecoveryRejoin {
            group_id: b"g1",
            install_epoch: 1,
            routes: &[(route.clone(), vec![RELAY_A.to_owned()])],
            floor_seconds: 500,
            now_seconds: 1_000,
        })
        .unwrap();

        storage
            .connection
            .with_transaction(|| {
                let conn = storage.lock()?;
                assert_eq!(
                    evidence_opens_tx(&conn, &route, 498)?,
                    Some(range(499, 499))
                );
                assert_eq!(evidence_opens_tx(&conn, &route, 499)?, None);
                assert_eq!(evidence_opens_tx(&conn, &route, 500)?, None);
                StorageResult::Ok(())
            })
            .unwrap();

        record(
            &app,
            &route,
            RELAY_A,
            450,
            700,
            RecoveryCoverageProof::Comparison,
            1_000,
        );
        let mark_before = app.recovery_coverage_mark().unwrap();
        storage
            .connection
            .with_transaction(|| {
                uncover_on_route_tx(
                    &*storage.lock()?,
                    &route,
                    None,
                    UncoverSpan::Range {
                        since_seconds: 100,
                        until_seconds: Some(400),
                        reason: CopyFloorReason::Clamp,
                        reopen_settled: false,
                    },
                    1_000,
                )
            })
            .unwrap();
        assert_eq!(app.recovery_coverage_goal(&route).unwrap(), None);
        assert_eq!(app.recovery_coverage_mark().unwrap(), mark_before);
        assert_eq!(
            ranges(&app, &route, RELAY_A),
            vec![(450, 700, RecoveryCoverageProof::Comparison)]
        );

        storage
            .connection
            .with_transaction(|| {
                uncover_on_route_tx(
                    &*storage.lock()?,
                    &route,
                    None,
                    UncoverSpan::Range {
                        since_seconds: 400,
                        until_seconds: Some(600),
                        reason: CopyFloorReason::Clamp,
                        reopen_settled: false,
                    },
                    1_000,
                )
            })
            .unwrap();
        assert_eq!(app.recovery_coverage_goal(&route).unwrap(), Some(500));
        assert_eq!(
            ranges(&app, &route, RELAY_A),
            vec![
                (450, 499, RecoveryCoverageProof::Comparison),
                (601, 700, RecoveryCoverageProof::Comparison),
            ]
        );
    }

    #[test]
    fn uncover_second_includes_exact_retention_boundary() {
        let route = group(1);
        for _ in 0..3 {
            let storage = SqliteAccountStorage::in_memory().unwrap();
            let app = storage.app_storage();
            let before = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap();
            let boundary = before.saturating_sub(crate::TRANSPORT_RECONCILIATION_RETENTION_SECS);
            storage
                .connection
                .with_transaction(|| uncover_second_tx(&*storage.lock()?, &route, boundary))
                .unwrap();
            let after = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap();
            if before == after {
                assert_eq!(app.recovery_coverage_goal(&route).unwrap(), Some(boundary));
                return;
            }
        }
        panic!("wall clock kept ticking across second boundary during uncover_second_tx check");
    }

    #[test]
    fn recovery_coverage_uncovered_routes_since_includes_single_second_releases_and_account_wide_loss()
     {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route_a = group(1);
        let route_b = group(2);
        let now = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap();

        let mark0 = app.recovery_coverage_mark().unwrap();
        assert_eq!(
            app.recovery_coverage_uncovered_routes_since(mark0).unwrap(),
            Some(Vec::new())
        );

        // Single-second receipt release is omitted from `lost_since` (live
        // boundaries do not cover released seconds) but MUST appear in
        // `uncovered_routes_since` so paused admission reconciles only `route_a`.
        storage
            .connection
            .with_transaction(|| uncover_second_tx(&*storage.lock()?, &route_a, now))
            .unwrap();
        assert_eq!(
            app.recovery_coverage_lost_since(mark0).unwrap(),
            Some(Vec::new())
        );
        assert_eq!(
            app.recovery_coverage_uncovered_routes_since(mark0).unwrap(),
            Some(vec![route_a.clone()])
        );

        let mark1 = app.recovery_coverage_mark().unwrap();
        app.uncover_recovery_coverage(
            std::slice::from_ref(&route_b),
            now.saturating_sub(60),
            CopyFloorReason::Loss,
        )
        .unwrap();
        assert_eq!(
            app.recovery_coverage_uncovered_routes_since(mark1).unwrap(),
            Some(vec![route_b.clone()])
        );

        // Account-wide uncover returns `None` so callers invalidate all routes.
        let mark2 = app.recovery_coverage_mark().unwrap();
        storage
            .connection
            .with_transaction(|| {
                log_uncover_tx(
                    &*storage.lock()?,
                    None,
                    None,
                    &[(now.saturating_sub(120), None)],
                    now,
                )
            })
            .unwrap();
        assert_eq!(
            app.recovery_coverage_uncovered_routes_since(mark2).unwrap(),
            None
        );
    }

    /// Regression: `uncovered_routes_since` must read `pruned_through` and the
    /// uncover log rows in one SQLite snapshot so a sibling connection pruning
    /// the oldest uncover entry between the two statements cannot hide a
    /// released receipt on `route_a` (`mdk#4625`).
    #[test]
    fn uncovered_routes_since_reads_pruned_watermark_and_rows_in_one_snapshot() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::RefCell;

        struct PruneInterleave {
            sibling_app: SqliteAppStorage,
            route_b: TransportReconciliationRoute,
            now: u64,
            fired: bool,
        }

        thread_local! {
            static PRUNE_HOOK: RefCell<Option<PruneInterleave>> = const { RefCell::new(None) };
        }

        fn prune_before_uncover_scan(event: TraceEvent<'_>) {
            let TraceEvent::Stmt(_, sql) = event else {
                return;
            };
            if sql.contains("FROM account_recovery_coverage_uncovers")
                && sql.contains("WHERE generation > ?1")
            {
                PRUNE_HOOK.with(|slot| {
                    let mut slot = slot.borrow_mut();
                    if let Some(state) = slot.as_mut()
                        && !state.fired
                    {
                        state.fired = true;
                        state
                            .sibling_app
                            .uncover_recovery_coverage(
                                std::slice::from_ref(&state.route_b),
                                state.now.saturating_sub(60),
                                CopyFloorReason::Loss,
                            )
                            .unwrap();
                    }
                });
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("uncover-prune-snapshot.sqlite");
        let key = crate::SqlCipherKey::raw([0x47; 32]);
        let app_storage = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
        let sibling_storage = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
        let app = app_storage.app_storage();
        let sibling_app = sibling_storage.app_storage();

        let route_a = group(1);
        let route_b = group(2);
        let now = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap();
        let mark0 = app.recovery_coverage_mark().unwrap();

        // Generation 1: release a receipt on `route_a`.
        sibling_storage
            .connection
            .with_transaction(|| uncover_second_tx(&*sibling_storage.lock()?, &route_a, now))
            .unwrap();
        // Fill the remaining slots up to `UNCOVER_LOG_MAX_ROWS` (generations
        // 2..=UNCOVER_LOG_MAX_ROWS) with `route_b` uncovers so the very next
        // sibling uncover evicts generation 1 (`route_a`) and advances
        // `pruned_through` past `mark0`.
        sibling_storage
            .connection
            .with_transaction(|| {
                let conn = sibling_storage.lock()?;
                let (kind_b, id_b) = route_b.storage_key();
                let mut stmt = conn
                    .prepare(
                        "INSERT INTO account_recovery_coverage_uncovers
                         (generation, route_kind, route_id, since_seconds, until_seconds, recorded_at_seconds)
                         VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
                    )
                    .storage()?;
                for generation in 2..=UNCOVER_LOG_MAX_ROWS {
                    stmt.execute(params![
                        generation,
                        kind_b,
                        &id_b,
                        integer(now.saturating_sub(60))?,
                        integer(now)?
                    ])
                    .storage()?;
                }
                conn.execute(
                    "UPDATE account_recovery_coverage_uncover_state
                     SET generation = ?1 WHERE singleton = 1",
                    [UNCOVER_LOG_MAX_ROWS],
                )
                .storage()?;
                Ok::<_, cgka_traits::storage::StorageError>(())
            })
            .unwrap();

        PRUNE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(PruneInterleave {
                sibling_app: sibling_app.clone(),
                route_b: route_b.clone(),
                now,
                fired: false,
            });
        });
        app_storage
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(prune_before_uncover_scan),
            )
            .unwrap();

        let affected = app.recovery_coverage_uncovered_routes_since(mark0).unwrap();

        app_storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        let fired = PRUNE_HOOK.with(|slot| slot.borrow_mut().take().is_some_and(|s| s.fired));

        assert!(
            fired,
            "sibling prune hook must have fired before scanning account_recovery_coverage_uncovers"
        );
        assert!(
            affected
                .as_ref()
                .is_none_or(|routes| routes.contains(&route_a)),
            "single-snapshot uncover read must either include route_a or return None, got {affected:?}"
        );
        assert_eq!(
            sibling_app
                .recovery_coverage_uncovered_routes_since(mark0)
                .unwrap(),
            None,
            "sibling's post-prune view confirms generation 1 was evicted past mark0"
        );

        sibling_storage.close().unwrap();
        app_storage.close().unwrap();
    }

    /// Multi-slice `record_recovery_coverage_since` executes at most one
    /// uncover lookup per distinct route in the batch while preserving pre-mark
    /// exclusion, overlapping/non-overlapping slice subtraction, account-wide
    /// loss, unrelated-route isolation, per-relay released-second rules, and
    /// stale-mark rejection (`mdk#5211`).
    #[test]
    fn record_recovery_coverage_since_reuses_per_route_lookups_and_preserves_semantics() {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::Cell;

        thread_local! {
            static UNCOVER_QUERIES: Cell<usize> = const { Cell::new(0) };
        }
        fn count_uncover_queries(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(_, sql) = event
                && sql.contains("FROM account_recovery_coverage_uncovers")
            {
                UNCOVER_QUERIES.set(UNCOVER_QUERIES.get() + 1);
            }
        }

        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route_a = group(1);
        let route_b = group(2);
        let unrelated = group(3);
        let inbox = TransportReconciliationRoute::Inbox;
        let now = i64_to_u64(crate::base::codec::unix_now_seconds_i64()).unwrap();
        let base = now - 2_000;

        // Pre-mark account-wide and route-scoped uncovers must NOT be subtracted
        // from a fetch that starts after them.
        storage
            .connection
            .with_transaction(|| {
                let conn = storage.lock()?;
                log_uncover_tx(&conn, None, None, &[(base + 50, Some(base + 80))], now)?;
                log_uncover_tx(
                    &conn,
                    Some(&route_a),
                    None,
                    &[(base + 100, Some(base + 140))],
                    now,
                )
            })
            .unwrap();
        let mark = app.recovery_coverage_mark().unwrap();

        // Post-mark uncovers:
        // - route_a: interior bounded range [base + 250, base + 299]
        // - route_b: open range [base + 400, ∞)
        // - unrelated: wide range [base, base + 1_500] (must not affect a, b, inbox)
        // - account-wide: bounded [base + 600, base + 649]
        // - route_a released second at base + 120 (live boundary must skip it on all relays,
        //   while fetch proofs cover it on their own relay after the release mark).
        storage
            .connection
            .with_transaction(|| {
                let conn = storage.lock()?;
                log_uncover_tx(
                    &conn,
                    Some(&route_a),
                    None,
                    &[(base + 250, Some(base + 299))],
                    now,
                )?;
                log_uncover_tx(&conn, Some(&route_b), None, &[(base + 400, None)], now)?;
                log_uncover_tx(
                    &conn,
                    Some(&unrelated),
                    None,
                    &[(base, Some(base + 1_500))],
                    now,
                )?;
                log_uncover_tx(&conn, None, None, &[(base + 600, Some(base + 649))], now)?;
                uncover_second_tx(&conn, &route_a, base + 120)
            })
            .unwrap();

        // Interleaved multi-slice call spanning 3 distinct routes across 6 slices
        // (repeated route_a on two relays and multiple ranges, plus route_b and inbox).
        let slices = [
            RecoveryCoverageSlice {
                route: &route_a,
                relay: RELAY_A,
                since_seconds: base + 50,
                until_seconds: base + 150,
                proof: RecoveryCoverageProof::LiveBoundary,
            },
            RecoveryCoverageSlice {
                route: &route_b,
                relay: RELAY_A,
                since_seconds: base + 200,
                until_seconds: base + 700,
                proof: RecoveryCoverageProof::Comparison,
            },
            RecoveryCoverageSlice {
                route: &route_a,
                relay: RELAY_B,
                since_seconds: base + 200,
                until_seconds: base + 700,
                proof: RecoveryCoverageProof::SweepSlice,
            },
            RecoveryCoverageSlice {
                route: &inbox,
                relay: RELAY_A,
                since_seconds: base + 50,
                until_seconds: base + 700,
                proof: RecoveryCoverageProof::Comparison,
            },
            RecoveryCoverageSlice {
                route: &route_a,
                relay: RELAY_A,
                since_seconds: base + 800,
                until_seconds: base + 900,
                proof: RecoveryCoverageProof::SweepSlice,
            },
            RecoveryCoverageSlice {
                route: &route_b,
                relay: RELAY_B,
                since_seconds: base + 100,
                until_seconds: base + 150,
                proof: RecoveryCoverageProof::SweepSlice,
            },
        ];

        UNCOVER_QUERIES.set(0);
        storage
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(count_uncover_queries),
            )
            .unwrap();
        let recorded = app
            .record_recovery_coverage_since(&slices, now, mark)
            .unwrap();
        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();

        assert!(recorded);
        assert_eq!(
            UNCOVER_QUERIES.get(),
            3,
            "6 interleaved slices over 3 distinct routes must execute exactly 3 uncover queries"
        );

        let live = RecoveryCoverageProof::LiveBoundary;
        let comparison = RecoveryCoverageProof::Comparison;
        let sweep = RecoveryCoverageProof::SweepSlice;
        // route_a on RELAY_A: [base+50..base+150] kept pre-mark uncovers, subtracted
        // released second base+120 (both post-mark uncover and live-boundary hold),
        // plus non-overlapping sweep [base+800..base+900].
        assert_eq!(
            ranges(&app, &route_a, RELAY_A),
            vec![
                (base + 50, base + 119, live),
                (base + 121, base + 150, live),
                (base + 800, base + 900, sweep),
            ]
        );
        // route_a on RELAY_B: [base+200..base+700] minus route_a [250..299] and
        // account-wide [600..649].
        assert_eq!(
            ranges(&app, &route_a, RELAY_B),
            vec![
                (base + 200, base + 249, sweep),
                (base + 300, base + 599, sweep),
                (base + 650, base + 700, sweep),
            ]
        );
        // route_b on RELAY_A: [base+200..base+700] minus open [base+400..∞).
        assert_eq!(
            ranges(&app, &route_b, RELAY_A),
            vec![(base + 200, base + 399, comparison)]
        );
        // route_b on RELAY_B: non-overlapping [base+100..base+150] kept whole.
        assert_eq!(
            ranges(&app, &route_b, RELAY_B),
            vec![(base + 100, base + 150, sweep)]
        );
        // inbox on RELAY_A: [base+50..base+700] minus account-wide [600..649] only.
        assert_eq!(
            ranges(&app, &inbox, RELAY_A),
            vec![
                (base + 50, base + 599, comparison),
                (base + 650, base + 700, comparison),
            ]
        );

        // Per-relay evidence semantics: a fetch started AFTER the release covers
        // the released second on RELAY_A only, while RELAY_B's live boundary still
        // omits it.
        let after_release = app.recovery_coverage_mark().unwrap();
        assert!(
            app.record_recovery_coverage_since(
                &[
                    RecoveryCoverageSlice {
                        route: &route_a,
                        relay: RELAY_A,
                        since_seconds: base + 115,
                        until_seconds: base + 125,
                        proof: comparison,
                    },
                    RecoveryCoverageSlice {
                        route: &route_a,
                        relay: RELAY_B,
                        since_seconds: base + 115,
                        until_seconds: base + 125,
                        proof: live,
                    },
                ],
                now,
                after_release,
            )
            .unwrap()
        );
        assert!(
            app.recovery_coverage_covers(&route_a, &[RELAY_A.to_owned()], base + 120, base + 120)
                .unwrap()
        );
        assert!(
            !app.recovery_coverage_covers(&route_a, &[RELAY_B.to_owned()], base + 120, base + 120)
                .unwrap()
        );

        // Expired invalidation history: once `pruned_through > mark`, a write
        // returns `false` and skips even querying the uncover log; exact
        // equality `pruned_through == after_release` still succeeds.
        prune_expired_log(&storage);
        UNCOVER_QUERIES.set(0);
        storage
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(count_uncover_queries),
            )
            .unwrap();
        assert!(
            !app.record_recovery_coverage_since(
                &[slice(&unrelated, base + 10, base + 20)],
                now,
                mark,
            )
            .unwrap()
        );
        let stale_staged = app
            .stage_recovery_slice(
                &crate::RecoveryStagedSlice {
                    route: &unrelated,
                    relay: RELAY_A,
                    events: &[],
                    fetched_bytes: 0,
                    covered: &[range(base + 10, base + 20)],
                    proof: sweep,
                    mark,
                },
                now,
            )
            .unwrap();
        storage
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        assert!(!stale_staged.covered);
        assert_eq!(stale_staged.newly_covered_seconds, 0);
        assert_eq!(UNCOVER_QUERIES.get(), 0);
        assert!(ranges(&app, &unrelated, RELAY_A).is_empty());

        // `pruned_through == after_release` still records cleanly.
        assert!(
            app.record_recovery_coverage_since(
                &[slice(&unrelated, base + 10, base + 20)],
                now,
                after_release,
            )
            .unwrap()
        );
        assert_eq!(
            ranges(&app, &unrelated, RELAY_A),
            vec![(base + 10, base + 20, comparison)]
        );
    }
}

//! The recovery runner's durable retry state (mdk#2660 phase 4): one row per
//! (route, relay) unit, each relay's health, the account's rolling-hour
//! budget, and the parked and retired spans, which are never coverage.
//!
//! Each quantum's outcome and each re-arm rule is one transaction. The
//! policy values come from the caller. Whether an active unit is caught up,
//! owed or backing off is not stored: it follows from the unit's debt in the
//! coverage ledger and from its next attempt time.
//! "Sweeping" is the runner's in-memory lease, so a restart reads it as owed.
//!
//! An attempt is charged to the account when it begins, so a process that
//! dies mid-quantum still counts it; the outcomes the account is not charged
//! for refund it at settlement.
//!
//! The recovery runner schedules and settles on this state. Route ids and relay
//! URLs are account-private and must never be logged.
#[cfg(test)]
mod tests;

const OBSERVED_CAPS_CACHE_MAX_ENTRIES: usize = 4096;

#[derive(Default)]
pub(crate) struct ObservedCapsCache {
    data_version: i64,
    observed_cap_mark: crate::RecoveryStatusMark,
    entries: BTreeMap<(TransportReconciliationRoute, String), Option<u32>>,
}

fn read_unit_observed_cap_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
) -> StorageResult<Option<u32>> {
    let (kind, id) = route.storage_key();
    let cap: Option<Option<i64>> = conn
        .query_row_cached(
            "SELECT observed_cap FROM account_recovery_units
             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
            params![kind, id, relay],
            |row| row.get(0),
        )
        .optional()
        .storage()?;
    cap.flatten()
        .map(|cap| u32::try_from(cap).map_err(|_| invalid()))
        .transpose()
}

#[cfg(test)]
pub(super) const TEST_POLICY: RecoveryUnitPolicy = RecoveryUnitPolicy {
    backoff_base_seconds: 30,
    backoff_cap_seconds: 3_600,
    break_after_no_progress: 2,
    unreachable_retry_seconds: 30,
    cooldown_after_unreachable: 3,
    cooldown_base_seconds: 60,
    cooldown_cap_seconds: 3_600,
    max_attempts_per_hour: 720,
    max_event_bytes_per_hour: 256 << 20,
    recheck_interval_seconds: 86_400,
    recheck_after_cooldown_seconds: 3_600,
    recheck_cooldown_skew_seconds: 900,
    probe_base_seconds: 3_600,
    probe_cap_seconds: 86_400,
    max_broken_probes: 10,
    slow_route_demote_streak: 2,
    slow_route_backoff_streak: 4,
    slow_route_backoff_base_seconds: 30,
    slow_route_backoff_cap_seconds: 1_800,
    max_route_attempts_per_hour: 600,
    max_route_event_bytes_per_hour: 128 << 20,
};

use crate::app::recovery_copies::{CopyFloorReason, copy_floor_tx};
use crate::app::recovery_coverage::{
    RecoveryCoverageRange, integer, invalid, route_from, route_goal_tx, subtract, union,
};
use crate::base::codec::i64_to_u64;
use crate::base::connection::CachedSql;
use crate::{SqliteAppStorage, SqliteResultExt, TransportReconciliationRoute};
use cgka_traits::storage::StorageResult;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const ACTIVE: i64 = 0;
const BROKEN: i64 = 1;
const RETIRED: i64 = 2;
const PARKED_SPAN: i64 = 0;
const RETIRED_SPAN: i64 = 1;
const BUDGET_WINDOW_SECS: u64 = 3_600;

/// What a relay says about its own limits, from its NIP-11 document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryRelayCaps {
    /// The most events one filter returns.
    pub max_limit: Option<u32>,
    /// The relay supports NIP-77.
    pub negentropy: bool,
}

/// Why a unit stopped being retried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryUnitBreak {
    /// It answered without progress until its budget ran out.
    NoProgress,
    /// The relay refused the request.
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryUnitState {
    /// Retried as its debt and backoff allow.
    Active,
    /// Not retried until new evidence or its next timed probe re-arms it;
    /// its remaining debt is parked.
    Broken(RecoveryUnitBreak),
    /// Its parked debt was retired: its relay left the route, or a dismissal
    /// under the old recovery owner was converted. Any debt it owes besides
    /// its retired spans is served as for an active unit, with a fresh budget, until
    /// progress makes it active or its budget breaks it again; its retired
    /// spans stay retired either way.
    Retired,
}

/// Why a span was retired. A retired span is never coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverySpanRetirement {
    Dismissed,
    RouteGone,
    BeforeThisCopy,
}

/// The result of one quantum on a unit, as the runner classifies it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryUnitOutcome {
    /// Newly covered seconds on the unit's own (route, relay), including a cut
    /// or cancellation after progress.
    Advanced,
    /// The requested range was already covered.
    NothingOwed,
    /// The relay answered and nothing was newly covered.
    NoProgress,
    /// The relay answered and nothing was newly covered, but the next request
    /// asks for less: at most half the span, or, comparing, only the events
    /// this one did not bring. When it can ask for no less, as a sweep of one
    /// second cannot, the caller must report [`Self::NoProgress`] instead. It
    /// adds no strike and no backoff, and the relay answered: the unit's retry
    /// state stays as it was.
    Narrowed,
    /// The relay could not be reached or timed out.
    Unreachable,
    /// The relay kept rate-limiting.
    RateLimited,
    /// The relay refused: auth required, restricted, blocked or unsupported.
    Refused,
    /// The runner preempted the call.
    Unanswered,
    /// Staging or the ledger write failed; the runner backs off in memory.
    LocalFailure,
}

/// The retry policy's values, owned by the runner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryUnitPolicy {
    /// The first no-progress backoff; each further one doubles it.
    pub backoff_base_seconds: u64,
    pub backoff_cap_seconds: u64,
    /// No-progress answers before a unit breaks.
    pub break_after_no_progress: u32,
    /// How long an unreachable unit waits before its next attempt.
    pub unreachable_retry_seconds: u64,
    /// Unreachable results in a row before the relay cools down.
    pub cooldown_after_unreachable: u32,
    /// The first relay cooldown; each further one doubles it.
    pub cooldown_base_seconds: u64,
    pub cooldown_cap_seconds: u64,
    /// Attempts per rolling hour before the account breaker pauses.
    pub max_attempts_per_hour: u64,
    /// Fetched event bytes per rolling hour before the account breaker pauses.
    pub max_event_bytes_per_hour: u64,
    /// How often a unit's full periodic re-check pass falls due after its last
    /// full pass (or initial baseline). When a long relay cooldown ends, a
    /// unit whose periodic full pass is already overdue is promoted to a full
    /// pass from the window floor rather than narrowed to the outage window.
    pub recheck_interval_seconds: u64,
    /// A relay cooldown spell longer than this makes every re-check on the
    /// relay due when the spell ends, starting from `cooldown_since -
    /// recheck_cooldown_skew_seconds` while preserving the full-pass schedule.
    pub recheck_after_cooldown_seconds: u64,
    /// Clock-skew margin subtracted from `cooldown_since` when a long relay
    /// cooldown ends and scopes the relay's re-checks to the outage window.
    pub recheck_cooldown_skew_seconds: u64,
    /// How long a newly broken unit waits before its first timed probe
    /// ([`SqliteAppStorage::arm_due_recovery_probes`]); each failed probe
    /// doubles the wait.
    pub probe_base_seconds: u64,
    pub probe_cap_seconds: u64,
    /// Maximum failed timed probes on a broken unit before timed probing stops
    /// until fresh loss, explicit full-history repair, or retention pruning.
    pub max_broken_probes: u32,
    /// Consecutive slow/low-yield settled quanta on a group route before the
    /// runner demotes it behind healthy background routes and caps it to 1 lane.
    pub slow_route_demote_streak: u32,
    /// Consecutive slow/low-yield settled quanta on a group route before
    /// durable exponential route backoff begins.
    pub slow_route_backoff_streak: u32,
    /// First durable slow-route backoff; each further slow quantum doubles it.
    pub slow_route_backoff_base_seconds: u64,
    pub slow_route_backoff_cap_seconds: u64,
    /// Attempts per rolling hour on a single group route before that route
    /// pauses itself (`Inbox` is exempt).
    pub max_route_attempts_per_hour: u64,
    /// Fetched event bytes per rolling hour on a single group route before
    /// that route pauses itself (`Inbox` is exempt).
    pub max_route_event_bytes_per_hour: u64,
}

/// How one settled quantum updates its route's durable slow-route pacing state
/// (`account_recovery_route_pacing`). `Inbox` routes are always exempt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecoveryRoutePacingUpdate {
    /// Leave slow-route pacing unchanged (relay/local faults, preemptions,
    /// refusals, or exempt routes).
    #[default]
    Unchanged,
    /// The quantum hit its deadline while still making healthy forward
    /// progress (not low-yield): increment `slow_streak` so the route demotes
    /// behind smaller healthy groups and caps to one concurrent relay lane,
    /// without engaging exponential sleep backoff (clears any prior sleep
    /// backoff so a recovering backfill drains at full speed when nothing else
    /// is waiting).
    DemoteOnly,
    /// The quantum made no progress or was low-yield: increment `slow_streak`
    /// and advance exponential route backoff once `slow_route_backoff_streak`
    /// is reached.
    Slow,
    /// The quantum finished cleanly with healthy progress or nothing owed:
    /// clear `slow_streak`, `backoff_step`, and `next_attempt_at_seconds`.
    Reset,
}

/// Durable slow-route pacing state for one group route.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryRoutePacing {
    pub slow_streak: u32,
    pub backoff_step: u32,
    pub next_attempt_at_seconds: u64,
}

/// Combined durable pacing and rolling-hour route pause deadline for one group
/// route, read in bulk by the recovery runner's survey.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryRouteSchedule {
    pub pacing: RecoveryRoutePacing,
    /// Earliest second the route's rolling-hour quota allows another attempt
    /// (`None` when under both route caps; `Some(u64::MAX)` when a cap is zero).
    pub paused_until_seconds: Option<u64>,
}

impl RecoveryRouteSchedule {
    /// Earliest second the route itself may run (max of slow-route backoff and
    /// rolling-hour route quota pause).
    pub fn route_due_at(&self) -> u64 {
        self.pacing
            .next_attempt_at_seconds
            .max(self.paused_until_seconds.unwrap_or(0))
    }

    /// Whether the route is demoted behind healthy background routes.
    pub fn is_demoted(&self, policy: &RecoveryUnitPolicy) -> bool {
        policy.slow_route_demote_streak > 0
            && self.pacing.slow_streak >= policy.slow_route_demote_streak
    }
}

/// A broken unit's park. Its revision identifies the occurrence: a failed
/// probe keeps it, and a later park after the unit recovers is a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryUnitPark {
    pub revision: u64,
    pub parked_at_seconds: u64,
}

/// A resumable re-check pass over the unit's covered and retired ranges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryRecheckPass {
    /// Where a running full pass resumes, or where a scoped pass starts/resumes
    /// when paired with `completed_at_seconds: Some(_)`; `None` starts a full
    /// pass from the window floor.
    pub position_seconds: Option<u64>,
    /// When the last full pass completed (or initial baseline was seeded);
    /// `None` means a full pass is due or running. Completing a scoped pass
    /// (`position_seconds.is_some()` and `completed_at_seconds.is_some()`)
    /// clears `position_seconds` while preserving this timestamp so repeated
    /// scoped passes never postpone the next full periodic pass.
    pub completed_at_seconds: Option<u64>,
    /// Bumped by every request that makes the pass due. Progress is recorded
    /// only under the revision its quantum began on
    /// ([`SqliteAppStorage::record_recovery_recheck`]).
    pub revision: u64,
}

/// One (route, relay) unit's durable state. Not `Debug`: it carries the route
/// and the relay.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryUnit {
    pub route: TransportReconciliationRoute,
    pub relay: String,
    pub state: RecoveryUnitState,
    /// A broken unit holds one probe attempt, earned by new loss over its
    /// park or armed once its next probe time passes.
    pub probe: bool,
    pub no_progress: u32,
    /// An active unit's no-progress backoff, or a broken unit's failed
    /// probes since it parked.
    pub backoff_step: u32,
    /// An active unit's next retry, or a broken unit's next timed probe.
    pub next_attempt_at_seconds: u64,
    pub slice_width_seconds: Option<u64>,
    pub observed_cap: Option<u32>,
    /// The caps its last attempt was planned with; `None` when unknown.
    pub planned_caps: Option<RecoveryRelayCaps>,
    /// Set while the unit is broken.
    pub park: Option<RecoveryUnitPark>,
    pub recheck: RecoveryRecheckPass,
    pub last_served_at_seconds: Option<u64>,
    /// The second its last answered quantum stopped on because its relay
    /// cannot prove it (no negentropy proof, and a reply as large as the
    /// relay's cap): asking again stops there too while it is still the
    /// first second the unit owes and the relay's caps are unchanged. Set
    /// and cleared by an answered quantum; a change in the relay's recorded
    /// caps clears it on a unit planned with other caps.
    pub saturated_second: Option<u64>,
}

/// One relay's health. Not `Debug`: it carries the relay.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryRelayHealth {
    pub relay: String,
    pub unreachable_streak: u32,
    /// Cooldowns since the relay last answered; the next one lasts longer.
    pub cooldown_step: u32,
    /// The current cooldown spell: when it began and when it ends.
    pub cooldown: Option<(u64, u64)>,
    /// The last known caps; an unknown read never replaces them.
    pub caps: Option<RecoveryRelayCaps>,
    pub caps_fetched_at_seconds: Option<u64>,
}

impl RecoveryRelayHealth {
    /// When the attempt that set the current cooldown failed.
    pub fn cooled_at(&self, policy: &RecoveryUnitPolicy) -> Option<u64> {
        let (_, until) = self.cooldown?;
        Some(until.saturating_sub(doubling(
            policy.cooldown_base_seconds,
            self.cooldown_step.saturating_sub(1),
            policy.cooldown_cap_seconds,
        )))
    }
}

/// What the account spent in the rolling hour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryAccountUsage {
    pub attempts: u64,
    pub event_bytes: u64,
}

/// One range of capture debt a unit fences: the part of a live REQ's range
/// its relay's non-empty count left unproven. Not `Debug`: it carries the
/// route and the relay.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryUnitFence {
    pub route: TransportReconciliationRoute,
    pub relay: String,
    pub range: RecoveryCoverageRange,
}

/// A parked or retired range on one unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryUnitSpan {
    pub range: RecoveryCoverageRange,
    /// `None` for a parked span.
    pub retired: Option<RecoverySpanRetirement>,
}

/// A route with at least one broken unit, whose revision is the newest park
/// among them and the route's remainder. Not `Debug`: it carries the route
/// and relays.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryParkedRoute {
    pub route: TransportReconciliationRoute,
    pub revision: u64,
    /// The oldest park among its broken units.
    pub parked_at_seconds: u64,
    pub relays: Vec<String>,
}

/// Debt the retention floor overtook on a route while some relay still owed
/// it: the earliest and latest such second. It is never fetched and never
/// coverage, and raises no notice; only a rejoin or the route's end clears it.
/// Not `Debug`: it carries the route.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryRouteRemainder {
    pub route: TransportReconciliationRoute,
    pub range: RecoveryCoverageRange,
    pub revision: u64,
    /// When the route's remainder was first parked.
    pub parked_at_seconds: u64,
}

fn retirement_code(reason: RecoverySpanRetirement) -> i64 {
    match reason {
        RecoverySpanRetirement::Dismissed => 0,
        RecoverySpanRetirement::RouteGone => 1,
        RecoverySpanRetirement::BeforeThisCopy => 2,
    }
}

fn retirement(code: i64) -> StorageResult<RecoverySpanRetirement> {
    Ok(match code {
        0 => RecoverySpanRetirement::Dismissed,
        1 => RecoverySpanRetirement::RouteGone,
        2 => RecoverySpanRetirement::BeforeThisCopy,
        _ => return Err(invalid()),
    })
}

fn break_code(reason: RecoveryUnitBreak) -> i64 {
    match reason {
        RecoveryUnitBreak::NoProgress => 0,
        RecoveryUnitBreak::Refused => 1,
    }
}

fn count(value: i64) -> StorageResult<u32> {
    u32::try_from(value).map_err(|_| invalid())
}

fn optional(value: Option<i64>) -> StorageResult<Option<u64>> {
    value.map(i64_to_u64).transpose()
}

/// `base` doubled `step` times, capped.
fn doubling(base: u64, step: u32, cap: u64) -> u64 {
    base.saturating_mul(1u64.checked_shl(step).unwrap_or(u64::MAX))
        .min(cap)
}

fn caps(
    known: i64,
    max_limit: Option<i64>,
    negentropy: i64,
) -> StorageResult<Option<RecoveryRelayCaps>> {
    if known == 0 {
        return Ok(None);
    }
    Ok(Some(RecoveryRelayCaps {
        max_limit: max_limit
            .map(|limit| u32::try_from(limit).map_err(|_| invalid()))
            .transpose()?,
        negentropy: negentropy == 1,
    }))
}

fn caps_columns(caps: Option<RecoveryRelayCaps>) -> (i64, Option<i64>, i64) {
    match caps {
        None => (0, None, 0),
        Some(caps) => (1, caps.max_limit.map(i64::from), i64::from(caps.negentropy)),
    }
}

const UNIT_COLUMNS: &str = "route_kind, route_id, relay, state, broken_reason, probe, no_progress,
    backoff_step, next_attempt_at_seconds, slice_width_seconds, observed_cap, planned_caps_known,
    planned_max_limit, planned_negentropy, park_revision, parked_at_seconds,
    recheck_position_seconds, recheck_completed_at_seconds, last_served_at_seconds, recheck_revision,
    saturated_second";

fn unit_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<UnitRow> {
    Ok(UnitRow {
        route_kind: row.get(0)?,
        route_id: row.get(1)?,
        relay: row.get(2)?,
        state: row.get(3)?,
        broken_reason: row.get(4)?,
        probe: row.get(5)?,
        no_progress: row.get(6)?,
        backoff_step: row.get(7)?,
        next_attempt_at: row.get(8)?,
        slice_width: row.get(9)?,
        observed_cap: row.get(10)?,
        planned_known: row.get(11)?,
        planned_max_limit: row.get(12)?,
        planned_negentropy: row.get(13)?,
        park_revision: row.get(14)?,
        parked_at: row.get(15)?,
        recheck_position: row.get(16)?,
        recheck_completed_at: row.get(17)?,
        last_served_at: row.get(18)?,
        recheck_revision: row.get(19)?,
        saturated_second: row.get(20)?,
    })
}

struct UnitRow {
    route_kind: i64,
    route_id: Vec<u8>,
    relay: String,
    state: i64,
    broken_reason: Option<i64>,
    probe: i64,
    no_progress: i64,
    backoff_step: i64,
    next_attempt_at: i64,
    slice_width: Option<i64>,
    observed_cap: Option<i64>,
    planned_known: i64,
    planned_max_limit: Option<i64>,
    planned_negentropy: i64,
    park_revision: i64,
    parked_at: Option<i64>,
    recheck_position: Option<i64>,
    recheck_completed_at: Option<i64>,
    last_served_at: Option<i64>,
    recheck_revision: i64,
    saturated_second: Option<i64>,
}

impl UnitRow {
    fn decode(self) -> StorageResult<RecoveryUnit> {
        let state = match (self.state, self.broken_reason) {
            (ACTIVE, None) => RecoveryUnitState::Active,
            (BROKEN, Some(0)) => RecoveryUnitState::Broken(RecoveryUnitBreak::NoProgress),
            (BROKEN, Some(1)) => RecoveryUnitState::Broken(RecoveryUnitBreak::Refused),
            (RETIRED, None) => RecoveryUnitState::Retired,
            _ => return Err(invalid()),
        };
        let park = match (state, self.parked_at) {
            (RecoveryUnitState::Broken(_), Some(parked_at)) => Some(RecoveryUnitPark {
                revision: i64_to_u64(self.park_revision)?,
                parked_at_seconds: i64_to_u64(parked_at)?,
            }),
            (RecoveryUnitState::Broken(_), None) => return Err(invalid()),
            _ => None,
        };
        Ok(RecoveryUnit {
            route: route_from(self.route_kind, &self.route_id)?,
            relay: self.relay,
            state,
            probe: self.probe == 1,
            no_progress: count(self.no_progress)?,
            backoff_step: count(self.backoff_step)?,
            next_attempt_at_seconds: i64_to_u64(self.next_attempt_at)?,
            slice_width_seconds: optional(self.slice_width)?,
            observed_cap: self
                .observed_cap
                .map(|cap| u32::try_from(cap).map_err(|_| invalid()))
                .transpose()?,
            planned_caps: caps(
                self.planned_known,
                self.planned_max_limit,
                self.planned_negentropy,
            )?,
            park,
            recheck: RecoveryRecheckPass {
                position_seconds: optional(self.recheck_position)?,
                completed_at_seconds: optional(self.recheck_completed_at)?,
                revision: i64_to_u64(self.recheck_revision)?,
            },
            last_served_at_seconds: optional(self.last_served_at)?,
            saturated_second: optional(self.saturated_second)?,
        })
    }
}

fn ensure_unit_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
    initial_recheck_completed_at: Option<u64>,
) -> StorageResult<()> {
    if relay.is_empty() {
        return Err(invalid());
    }
    let (kind, id) = route.storage_key();
    let initial_recheck_completed_at = initial_recheck_completed_at.map(integer).transpose()?;
    conn.execute_cached(
        "INSERT OR IGNORE INTO account_recovery_units
         (route_kind, route_id, relay, recheck_completed_at_seconds)
         VALUES (?1, ?2, ?3, ?4)",
        params![kind, id, relay, initial_recheck_completed_at],
    )
    .storage()?;
    Ok(())
}

fn ensure_relay_tx(conn: &Connection, relay: &str) -> StorageResult<()> {
    if relay.is_empty() {
        return Err(invalid());
    }
    conn.execute_cached(
        "INSERT OR IGNORE INTO account_recovery_relays (relay) VALUES (?1)",
        [relay],
    )
    .storage()?;
    Ok(())
}

fn unit_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
) -> StorageResult<Option<RecoveryUnit>> {
    let (kind, id) = route.storage_key();
    conn.query_row_cached(
        &format!(
            "SELECT {UNIT_COLUMNS} FROM account_recovery_units
             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3"
        ),
        params![kind, id, relay],
        unit_from_row,
    )
    .optional()
    .storage()?
    .map(UnitRow::decode)
    .transpose()
}

fn units_tx(
    conn: &Connection,
    filter: &str,
    args: impl rusqlite::Params,
) -> StorageResult<Vec<RecoveryUnit>> {
    crate::app::query_rows(
        conn,
        &format!(
            "SELECT {UNIT_COLUMNS} FROM account_recovery_units {filter}
         ORDER BY route_kind, route_id, relay"
        ),
        args,
        unit_from_row,
    )?
    .into_iter()
    .map(UnitRow::decode)
    .collect()
}

fn spans_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
    kind: i64,
) -> StorageResult<Vec<RecoveryUnitSpan>> {
    let (route_kind, id) = route.storage_key();
    crate::app::query_rows::<(i64, i64, Option<i64>)>(
        conn,
        "SELECT since_seconds, until_seconds, reason FROM account_recovery_unit_spans
         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3 AND kind = ?4
         ORDER BY since_seconds",
        params![route_kind, id, relay, kind],
        |row| row.try_into(),
    )?
    .into_iter()
    .map(|(since, until, reason)| {
        Ok(RecoveryUnitSpan {
            range: RecoveryCoverageRange {
                since_seconds: i64_to_u64(since)?,
                until_seconds: i64_to_u64(until)?,
            },
            retired: reason.map(retirement).transpose()?,
        })
    })
    .collect()
}

/// Replace a unit's spans of one kind. Retired spans keep each range's
/// reason; `ranges` must not overlap.
fn replace_spans_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
    kind: i64,
    spans: &[RecoveryUnitSpan],
) -> StorageResult<()> {
    let (route_kind, id) = route.storage_key();
    conn.execute_cached(
        "DELETE FROM account_recovery_unit_spans
         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3 AND kind = ?4",
        params![route_kind, id, relay, kind],
    )
    .storage()?;
    for span in spans {
        conn.execute_cached(
            "INSERT INTO account_recovery_unit_spans
             (route_kind, route_id, relay, kind, since_seconds, until_seconds, reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                route_kind,
                id,
                relay,
                kind,
                integer(span.range.since_seconds)?,
                integer(span.range.until_seconds)?,
                span.retired.map(retirement_code)
            ],
        )
        .storage()?;
    }
    Ok(())
}

/// What one relay covers on a route, merged.
fn relay_covered_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
) -> StorageResult<Vec<RecoveryCoverageRange>> {
    let (kind, id) = route.storage_key();
    let rows = crate::app::query_rows::<(i64, i64)>(
        conn,
        "SELECT since_seconds, until_seconds FROM account_recovery_coverage
             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
        params![kind, id, relay],
        |row| row.try_into(),
    )?;
    Ok(union(
        rows.into_iter()
            .map(|(since, until)| {
                Ok(RecoveryCoverageRange {
                    since_seconds: i64_to_u64(since)?,
                    until_seconds: i64_to_u64(until)?,
                })
            })
            .collect::<StorageResult<_>>()?,
    ))
}

/// Every range in `ranges` minus a merged, sorted `taken` list.
fn subtract_all(
    ranges: &[RecoveryCoverageRange],
    taken: &[RecoveryCoverageRange],
) -> Vec<RecoveryCoverageRange> {
    ranges
        .iter()
        .flat_map(|range| subtract(*range, taken))
        .collect()
}

/// The unit's debt up to `until_seconds`: its route's goal minus what this
/// relay covers and its retired spans, and minus its parked spans unless it
/// holds a probe.
fn unit_debt_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
    until_seconds: u64,
) -> StorageResult<Vec<RecoveryCoverageRange>> {
    let Some(goal) = route_goal_tx(conn, route)?.filter(|goal| *goal <= until_seconds) else {
        return Ok(Vec::new());
    };
    let probing = unit_tx(conn, route, relay)?.is_some_and(|unit| unit.probe);
    debt_from_goal_tx(conn, route, relay, goal, until_seconds, probing)
}

/// [`unit_debt_tx`] from `goal`, at or before `until_seconds`.
fn debt_from_goal_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
    goal: u64,
    until_seconds: u64,
    probing: bool,
) -> StorageResult<Vec<RecoveryCoverageRange>> {
    let mut taken = relay_covered_tx(conn, route, relay)?;
    taken.extend(
        spans_tx(conn, route, relay, RETIRED_SPAN)?
            .iter()
            .map(|span| span.range),
    );
    if !probing {
        taken.extend(
            spans_tx(conn, route, relay, PARKED_SPAN)?
                .iter()
                .map(|span| span.range),
        );
    }
    Ok(subtract(
        RecoveryCoverageRange {
            since_seconds: goal,
            until_seconds,
        },
        &union(taken),
    ))
}

pub(crate) fn next_park_revision_tx(conn: &Connection) -> StorageResult<i64> {
    conn.query_row_cached(
        "UPDATE account_recovery_park_revision SET revision = revision + 1
         WHERE singleton = 1 RETURNING revision",
        [],
        |row| row.get(0),
    )
    .storage()
}

/// Break the unit and park its remaining debt. `revision` keeps an existing
/// park's identity (a failed probe); `None` starts a new park.
///
/// It also schedules the unit's next timed probe. A new park waits the
/// policy's probe base; a kept one (a failed probe) waits the base doubled
/// once per probe failed since it parked, up to the cap. Without a policy
/// (the upgrade conversion) the probe is due at once, and its failure waits
/// the base.
fn park_tx(
    conn: &Connection,
    unit: &RecoveryUnit,
    reason: RecoveryUnitBreak,
    keep: Option<RecoveryUnitPark>,
    policy: Option<&RecoveryUnitPolicy>,
    now_seconds: u64,
) -> StorageResult<()> {
    let (revision, parked_at) = match keep {
        Some(park) => (integer(park.revision)?, integer(park.parked_at_seconds)?),
        None => (next_park_revision_tx(conn)?, integer(now_seconds)?),
    };
    let (step, next_probe) = match policy {
        None => (0, 0),
        Some(policy) => {
            let step = if keep.is_some() { unit.backoff_step } else { 0 };
            (
                step.saturating_add(1),
                now_seconds.saturating_add(doubling(
                    policy.probe_base_seconds,
                    step,
                    policy.probe_cap_seconds,
                )),
            )
        }
    };
    let (kind, id) = unit.route.storage_key();
    conn.execute_cached(
        "UPDATE account_recovery_units SET state = ?4, broken_reason = ?5, probe = 0,
         park_revision = ?6, parked_at_seconds = ?7, backoff_step = ?8,
         next_attempt_at_seconds = ?9
         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
        params![
            kind,
            id,
            unit.relay,
            BROKEN,
            break_code(reason),
            revision,
            parked_at,
            i64::from(step),
            integer(next_probe)?
        ],
    )
    .storage()?;
    // A re-park keeps every parked second this relay still does not cover.
    // With the old park cleared and the probe flag clear, the debt adds
    // whatever else is owed now.
    let covered = relay_covered_tx(conn, &unit.route, &unit.relay)?;
    let mut parked = subtract_all(
        &spans_tx(conn, &unit.route, &unit.relay, PARKED_SPAN)?
            .iter()
            .map(|span| span.range)
            .collect::<Vec<_>>(),
        &covered,
    );
    replace_spans_tx(conn, &unit.route, &unit.relay, PARKED_SPAN, &[])?;
    parked.extend(unit_debt_tx(conn, &unit.route, &unit.relay, now_seconds)?);
    let parked = union(parked)
        .into_iter()
        .map(|range| RecoveryUnitSpan {
            range,
            retired: None,
        })
        .collect::<Vec<_>>();
    replace_spans_tx(conn, &unit.route, &unit.relay, PARKED_SPAN, &parked)
}

/// Make the unit active with a fresh budget, dropping any park.
fn rearm_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
) -> StorageResult<()> {
    let (kind, id) = route.storage_key();
    conn.execute_cached(
        "UPDATE account_recovery_units SET state = ?4, broken_reason = NULL, probe = 0,
         no_progress = 0, backoff_step = 0, next_attempt_at_seconds = 0, parked_at_seconds = NULL
         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
        params![kind, id, relay, ACTIVE],
    )
    .storage()?;
    replace_spans_tx(conn, route, relay, PARKED_SPAN, &[])
}

/// Retire one gone unit: every span it retired, its parked spans and its
/// debt through `now_seconds` become route gone, and it retires with a fresh
/// budget and no fences. What a rejoin retired as before this copy, and
/// anything else retired below a rejoined copy's floor ([`copy_floor_tx`]),
/// stays as it is with its own reason: it belongs to the group's copy, not
/// to the route's relays, so the relay's return owes none of it (mdk#2660 row
/// 11). Debt and parked spans below the floor, which only loss, repair or
/// evidence can reopen there, still become route gone, so the return owes
/// them again. Returns whether it newly retired the unit as route gone: it
/// held any other span or owed anything, and was not already retired as
/// route gone (a retried settlement retires it again, newly owed seconds
/// included, but does not count it twice).
fn retire_gone_unit_tx(
    conn: &Connection,
    unit: &RecoveryUnit,
    now_seconds: u64,
) -> StorageResult<bool> {
    let (kind, id) = unit.route.storage_key();
    conn.execute_cached(
        "DELETE FROM account_recovery_unit_fences
         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
        params![kind, id, unit.relay],
    )
    .storage()?;
    let floor = copy_floor_tx(conn, &unit.route, CopyFloorReason::Clamp)?;
    let mut retired = Vec::new();
    let mut gone = unit_debt_tx(conn, &unit.route, &unit.relay, now_seconds)?;
    let held = spans_tx(conn, &unit.route, &unit.relay, RETIRED_SPAN)?;
    let already_gone = unit.state == RecoveryUnitState::Retired
        && held
            .iter()
            .any(|span| span.retired == Some(RecoverySpanRetirement::RouteGone));
    for span in held {
        let range = span.range;
        if span.retired == Some(RecoverySpanRetirement::BeforeThisCopy)
            || range.until_seconds < floor
        {
            retired.push(span);
        } else if range.since_seconds < floor {
            retired.push(RecoveryUnitSpan {
                range: RecoveryCoverageRange {
                    since_seconds: range.since_seconds,
                    until_seconds: floor - 1,
                },
                retired: span.retired,
            });
            gone.push(RecoveryCoverageRange {
                since_seconds: floor,
                until_seconds: range.until_seconds,
            });
        } else {
            gone.push(range);
        }
    }
    gone.extend(
        spans_tx(conn, &unit.route, &unit.relay, PARKED_SPAN)?
            .iter()
            .map(|span| span.range),
    );
    let gone = union(gone);
    if gone.is_empty() {
        return Ok(false);
    }
    retired.extend(gone.into_iter().map(|range| RecoveryUnitSpan {
        range,
        retired: Some(RecoverySpanRetirement::RouteGone),
    }));
    retired.sort_by_key(|span| span.range.since_seconds);
    replace_spans_tx(conn, &unit.route, &unit.relay, PARKED_SPAN, &[])?;
    replace_spans_tx(conn, &unit.route, &unit.relay, RETIRED_SPAN, &retired)?;
    conn.execute_cached(
        "UPDATE account_recovery_units SET state = ?4, broken_reason = NULL, probe = 0,
         no_progress = 0, backoff_step = 0, next_attempt_at_seconds = 0, parked_at_seconds = NULL
         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
        params![kind, id, unit.relay, RETIRED],
    )
    .storage()?;
    Ok(!already_gone)
}

/// Retire as before this copy what each unit on `route` owes in `gap`
/// (mdk#2660 row 11): the seconds an evidence un-cover's goal widening opened
/// below a rejoined copy's floor
/// ([`crate::app::recovery_coverage::uncover_second_tx`]). Before the widening
/// the gap lay outside the goal, so nothing there was owed, retired or
/// reopened by loss, and nothing else is touched.
pub(crate) fn retire_opened_before_copy_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    gap: RecoveryCoverageRange,
) -> StorageResult<()> {
    let (kind, id) = route.storage_key();
    for unit in units_tx(
        conn,
        "WHERE route_kind = ?1 AND route_id = ?2",
        params![kind, id],
    )? {
        let opened = unit_debt_tx(conn, route, &unit.relay, gap.until_seconds)?
            .into_iter()
            .filter_map(|range| {
                let since = range.since_seconds.max(gap.since_seconds);
                (since <= range.until_seconds).then_some(RecoveryCoverageRange {
                    since_seconds: since,
                    until_seconds: range.until_seconds,
                })
            })
            .collect::<Vec<_>>();
        if opened.is_empty() {
            continue;
        }
        let mut retired = spans_tx(conn, route, &unit.relay, RETIRED_SPAN)?;
        retired.extend(opened.into_iter().map(|range| RecoveryUnitSpan {
            range,
            retired: Some(RecoverySpanRetirement::BeforeThisCopy),
        }));
        retired.sort_by_key(|span| span.range);
        replace_spans_tx(conn, route, &unit.relay, RETIRED_SPAN, &retired)?;
    }
    Ok(())
}

/// Settle one unit for its group's new copy (mdk#2660 row 11): what it owes
/// or parked below `floor_seconds` is retired as before this copy, never
/// covered, and it starts over active with a fresh budget, so what it parked
/// at or above the floor is owed again. Its retired spans keep their reasons,
/// and its fences below the floor drop. A relay with no unit yet gets one,
/// to hold what it retires.
pub(crate) fn retire_before_copy_unit_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
    floor_seconds: u64,
) -> StorageResult<()> {
    // Rejoin replacement copies intentionally start with `NULL` completion so
    // the new copy earns a full pass above its copy floor.
    ensure_unit_tx(conn, route, relay, None)?;
    if let Some(below) = floor_seconds.checked_sub(1) {
        let clip = |range: RecoveryCoverageRange| {
            (range.since_seconds <= below).then_some(RecoveryCoverageRange {
                since_seconds: range.since_seconds,
                until_seconds: range.until_seconds.min(below),
            })
        };
        let mut owed = unit_debt_tx(conn, route, relay, below)?;
        owed.extend(
            spans_tx(conn, route, relay, PARKED_SPAN)?
                .iter()
                .filter_map(|span| clip(span.range)),
        );
        let mut retired = spans_tx(conn, route, relay, RETIRED_SPAN)?;
        let held = union(retired.iter().map(|span| span.range).collect());
        let before = subtract_all(&union(owed), &held);
        if !before.is_empty() {
            retired.extend(before.into_iter().map(|range| RecoveryUnitSpan {
                range,
                retired: Some(RecoverySpanRetirement::BeforeThisCopy),
            }));
            retired.sort_by_key(|span| span.range);
            replace_spans_tx(conn, route, relay, RETIRED_SPAN, &retired)?;
        }
        let (kind, id) = route.storage_key();
        let floor = integer(floor_seconds)?;
        conn.execute_cached(
            "DELETE FROM account_recovery_unit_fences
             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3 AND until_seconds < ?4",
            params![kind, id, relay, floor],
        )
        .storage()?;
        conn.execute_cached(
            "UPDATE account_recovery_unit_fences SET since_seconds = ?4
             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3 AND since_seconds < ?4",
            params![kind, id, relay, floor],
        )
        .storage()?;
    }
    rearm_tx(conn, route, relay)
}

/// Read one group route's durable slow-route pacing and rolling-hour pause
/// deadline on an already-locked connection. `Inbox` is exempt and returns
/// default (eligible now).
fn route_schedule_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    policy: &RecoveryUnitPolicy,
    now_seconds: u64,
) -> StorageResult<RecoveryRouteSchedule> {
    if matches!(route, TransportReconciliationRoute::Inbox) {
        return Ok(RecoveryRouteSchedule::default());
    }
    let (kind, id) = route.storage_key();
    let pacing = conn
        .query_row_cached(
            "SELECT slow_streak, backoff_step, next_attempt_at_seconds
             FROM account_recovery_route_pacing
             WHERE route_kind = ?1 AND route_id = ?2",
            params![kind, id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()
        .storage()?
        .map(|(streak, step, next_at)| {
            Ok::<_, cgka_traits::storage::StorageError>(RecoveryRoutePacing {
                slow_streak: count(streak)?,
                backoff_step: count(step)?,
                next_attempt_at_seconds: i64_to_u64(next_at)?,
            })
        })
        .transpose()?
        .unwrap_or_default();
    let first = integer(now_seconds.saturating_sub(BUDGET_WINDOW_SECS) / 60)?;
    let rows = crate::app::query_rows::<(i64, i64, i64)>(
        conn,
        "SELECT minute, attempts, event_bytes
             FROM account_recovery_route_budget
             WHERE route_kind = ?1 AND route_id = ?2 AND minute >= ?3
             ORDER BY minute",
        params![kind, id, first],
        |row| row.try_into(),
    )?
    .into_iter()
    .map(decode_budget)
    .collect::<StorageResult<Vec<_>>>()?;
    let paused_until_seconds = paused_until_for_budget_rows(
        &rows,
        policy.max_route_attempts_per_hour,
        policy.max_route_event_bytes_per_hour,
    );
    Ok(RecoveryRouteSchedule {
        pacing,
        paused_until_seconds,
    })
}

/// [`SqliteAppStorage::rearm_all_recovery_units`] inside the caller's
/// transaction. Explicit repair is its reason ([`CopyFloorReason::Repair`]):
/// it re-arms what a rejoin retired below its floor too.
pub(crate) fn rearm_all_units_tx(conn: &Connection) -> StorageResult<usize> {
    let rearmed = conn
        .execute_cached(
            "UPDATE account_recovery_units SET state = 0, broken_reason = NULL, probe = 0,
             no_progress = 0, backoff_step = 0, next_attempt_at_seconds = 0,
             parked_at_seconds = NULL WHERE state != 0",
            [],
        )
        .storage()?;
    // An active unit backing off is due again too, with no streak.
    conn.execute_cached(
        "UPDATE account_recovery_units SET no_progress = 0, backoff_step = 0,
         next_attempt_at_seconds = 0 WHERE state = 0",
        [],
    )
    .storage()?;
    conn.execute_cached("DELETE FROM account_recovery_unit_spans", [])
        .storage()?;
    conn.execute_cached(
        "UPDATE account_recovery_units SET recheck_position_seconds = NULL,
         recheck_completed_at_seconds = NULL, recheck_revision = recheck_revision + 1",
        [],
    )
    .storage()?;
    conn.execute_cached("DELETE FROM account_recovery_route_pacing", [])
        .storage()?;
    conn.execute_cached("DELETE FROM account_recovery_route_budget", [])
        .storage()?;
    Ok(rearmed)
}

fn budget_add_tx(conn: &Connection, minute: u64, attempts: i64, bytes: u64) -> StorageResult<()> {
    let cutoff = integer(minute.saturating_sub(BUDGET_WINDOW_SECS / 60))?;
    conn.execute_cached(
        "DELETE FROM account_recovery_budget WHERE minute < ?1",
        [cutoff],
    )
    .storage()?;
    conn.execute_cached(
        "DELETE FROM account_recovery_route_budget WHERE minute < ?1",
        [cutoff],
    )
    .storage()?;
    conn.execute_cached(
        "INSERT INTO account_recovery_budget (minute, attempts, event_bytes) VALUES (?1, MAX(?2, 0), ?3)
         ON CONFLICT (minute) DO UPDATE SET attempts = MAX(attempts + ?2, 0),
         event_bytes = event_bytes + ?3",
        params![integer(minute)?, attempts, integer(bytes)?],
    )
    .storage()?;
    Ok(())
}

/// Update one group route's rolling-hour budget bucket inside the caller's
/// transaction. `Inbox` routes are exempt and never charged or throttled.
/// Negative refunds update existing rows only so cleared/ended routes never
/// resurrect empty buckets.
fn route_budget_add_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    minute: u64,
    attempts: i64,
    bytes: u64,
) -> StorageResult<()> {
    if matches!(route, TransportReconciliationRoute::Inbox) || (attempts == 0 && bytes == 0) {
        return Ok(());
    }
    let (kind, id) = route.storage_key();
    if attempts < 0 && bytes == 0 {
        conn.execute_cached(
            "UPDATE account_recovery_route_budget
             SET attempts = MAX(attempts + ?4, 0)
             WHERE route_kind = ?1 AND route_id = ?2 AND minute = ?3",
            params![kind, id, integer(minute)?, attempts],
        )
        .storage()?;
        return Ok(());
    }
    conn.execute_cached(
        "INSERT INTO account_recovery_route_budget
         (route_kind, route_id, minute, attempts, event_bytes)
         VALUES (?1, ?2, ?3, MAX(?4, 0), ?5)
         ON CONFLICT (route_kind, route_id, minute) DO UPDATE SET
         attempts = MAX(attempts + ?4, 0),
         event_bytes = event_bytes + ?5",
        params![kind, id, integer(minute)?, attempts, integer(bytes)?],
    )
    .storage()?;
    Ok(())
}

/// Update one group route's slow-route pacing row inside the caller's
/// transaction. `Inbox` routes are exempt.
///
/// Pacing is intentionally keyed per route (aggregating across the route's
/// relays) so a slow multi-relay group demotes promptly and a clean finish on
/// a healthy relay clears it; progressing multi-quantum backfills use
/// [`RecoveryRoutePacingUpdate::DemoteOnly`] so they stay demoted without
/// sleeping.
fn apply_route_pacing_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    update: RecoveryRoutePacingUpdate,
    policy: &RecoveryUnitPolicy,
    now_seconds: u64,
) -> StorageResult<()> {
    if matches!(route, TransportReconciliationRoute::Inbox) {
        return Ok(());
    }
    let (kind, id) = route.storage_key();
    match update {
        RecoveryRoutePacingUpdate::Unchanged => Ok(()),
        RecoveryRoutePacingUpdate::Reset => {
            conn.execute_cached(
                "DELETE FROM account_recovery_route_pacing
                 WHERE route_kind = ?1 AND route_id = ?2",
                params![kind, id],
            )
            .storage()?;
            Ok(())
        }
        RecoveryRoutePacingUpdate::DemoteOnly | RecoveryRoutePacingUpdate::Slow => {
            let current: Option<(i64, i64)> = conn
                .query_row_cached(
                    "SELECT slow_streak, backoff_step FROM account_recovery_route_pacing
                     WHERE route_kind = ?1 AND route_id = ?2",
                    params![kind, id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .storage()?;
            let (prev_streak, prev_step) = match current {
                Some((streak, step)) => (count(streak)?, count(step)?),
                None => (0, 0),
            };
            let slow_streak = prev_streak.saturating_add(1);
            let (backoff_step, next_attempt) = if matches!(update, RecoveryRoutePacingUpdate::Slow)
                && policy.slow_route_backoff_streak > 0
                && slow_streak >= policy.slow_route_backoff_streak
            {
                let delay = doubling(
                    policy.slow_route_backoff_base_seconds,
                    prev_step,
                    policy.slow_route_backoff_cap_seconds,
                );
                (
                    prev_step.saturating_add(1),
                    now_seconds.saturating_add(delay),
                )
            } else {
                (0, 0)
            };
            conn.execute_cached(
                "INSERT INTO account_recovery_route_pacing
                 (route_kind, route_id, slow_streak, backoff_step, next_attempt_at_seconds)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (route_kind, route_id) DO UPDATE SET
                 slow_streak = excluded.slow_streak,
                 backoff_step = excluded.backoff_step,
                 next_attempt_at_seconds = excluded.next_attempt_at_seconds",
                params![
                    kind,
                    id,
                    i64::from(slow_streak),
                    i64::from(backoff_step),
                    integer(next_attempt)?,
                ],
            )
            .storage()?;
            Ok(())
        }
    }
}

/// Charge fetched event bytes to the account's rolling hour and (for group
/// routes) to the route's rolling hour in the same transaction.
pub(crate) fn charge_event_bytes_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    bytes: u64,
    now_seconds: u64,
) -> StorageResult<()> {
    if bytes == 0 {
        return Ok(());
    }
    let minute = now_seconds / 60;
    budget_add_tx(conn, minute, 0, bytes)?;
    route_budget_add_tx(conn, route, minute, 0, bytes)
}

fn paused_until_for_budget_rows(
    rows: &[(u64, u64, u64)],
    max_attempts: u64,
    max_bytes: u64,
) -> Option<u64> {
    let over = |attempts: u64, bytes: u64| attempts >= max_attempts || bytes >= max_bytes;
    let (mut attempts, mut bytes) = rows.iter().fold((0u64, 0u64), |(a, b), row| {
        (a.saturating_add(row.1), b.saturating_add(row.2))
    });
    if !over(attempts, bytes) {
        return None;
    }
    for &(minute, row_attempts, row_bytes) in rows {
        attempts -= row_attempts;
        bytes -= row_bytes;
        if !over(attempts, bytes) {
            return Some(
                (minute + 1)
                    .saturating_mul(60)
                    .saturating_add(BUDGET_WINDOW_SECS),
            );
        }
    }
    // A zero cap is over with nothing spent: the pause never ends.
    Some(u64::MAX)
}

fn decode_budget((minute, attempts, bytes): (i64, i64, i64)) -> StorageResult<(u64, u64, u64)> {
    Ok((
        i64_to_u64(minute)?,
        i64_to_u64(attempts)?,
        i64_to_u64(bytes)?,
    ))
}

fn budget_rows_tx(conn: &Connection, now_seconds: u64) -> StorageResult<Vec<(u64, u64, u64)>> {
    let first = integer(now_seconds.saturating_sub(BUDGET_WINDOW_SECS) / 60)?;
    crate::app::query_rows::<(i64, i64, i64)>(
        conn,
        "SELECT minute, attempts, event_bytes FROM account_recovery_budget
         WHERE minute >= ?1 ORDER BY minute",
        [first],
        |row| row.try_into(),
    )?
    .into_iter()
    .map(decode_budget)
    .collect()
}

fn relay_answered_tx(
    conn: &Connection,
    relay: &str,
    policy: &RecoveryUnitPolicy,
    now_seconds: u64,
) -> StorageResult<()> {
    let since = cooldown_since_tx(conn, relay)?;
    conn.execute_cached(
        "UPDATE account_recovery_relays SET unreachable_streak = 0, cooldown_step = 0,
         cooldown_since_seconds = NULL, cooldown_until_seconds = NULL WHERE relay = ?1",
        [relay],
    )
    .storage()?;
    cooldown_ended_tx(conn, relay, since, policy, now_seconds)
}

/// When the relay's cooldown spell began, if one has not ended yet.
fn cooldown_since_tx(conn: &Connection, relay: &str) -> StorageResult<Option<u64>> {
    let since: Option<Option<i64>> = conn
        .query_row_cached(
            "SELECT cooldown_since_seconds FROM account_recovery_relays WHERE relay = ?1",
            [relay],
            |row| row.get(0),
        )
        .optional()
        .storage()?;
    optional(since.flatten())
}

/// The relay's cooldown spell that began at `since` just ended, in the same
/// transaction. One longer than the policy's bound makes every re-check on
/// the relay due from `since.saturating_sub(policy.recheck_cooldown_skew_seconds)`:
/// the relay may have accepted backdated history while the device could not
/// reach it. Any pass already running from an earlier position or already due
/// from the window floor keeps its earlier bound; a completed unit whose
/// periodic full pass is already overdue (`completed_at +
/// recheck_interval_seconds <= now_seconds`) is promoted to a full pass from
/// the window floor; a completed unit not yet overdue keeps its
/// `recheck_completed_at_seconds` so completing the scoped pass preserves the
/// full-pass schedule.
fn cooldown_ended_tx(
    conn: &Connection,
    relay: &str,
    since: Option<u64>,
    policy: &RecoveryUnitPolicy,
    now_seconds: u64,
) -> StorageResult<()> {
    if let Some(since) = since
        && now_seconds.saturating_sub(since) > policy.recheck_after_cooldown_seconds
    {
        let from = since.saturating_sub(policy.recheck_cooldown_skew_seconds);
        let overdue_cutoff = now_seconds.checked_sub(policy.recheck_interval_seconds);
        recheck_due_tx(conn, None, Some(relay), Some(from), overdue_cutoff)?;
    }
    Ok(())
}

/// Make re-checks due now, on `route` (every route when `None`) and `relay`
/// (every relay when `None`), from `from_seconds` when given and from the
/// window floor otherwise. A pass already due or running keeps whatever it
/// would check below `from_seconds`. A bounded `from_seconds` preserves
/// `recheck_completed_at_seconds` (so completing the scoped pass does not
/// postpone the next full periodic pass), except when
/// `overdue_cutoff_seconds` is given and `recheck_completed_at_seconds <=
/// overdue_cutoff_seconds`, in which case the overdue unit promotes directly
/// to a full pass from the window floor (`(NULL, NULL)`).
fn recheck_due_tx(
    conn: &Connection,
    route: Option<&TransportReconciliationRoute>,
    relay: Option<&str>,
    from_seconds: Option<u64>,
    overdue_cutoff_seconds: Option<u64>,
) -> StorageResult<()> {
    macro_rules! recheck_due_sql {
        ($where:literal) => {
            concat!(
                "UPDATE account_recovery_units SET
                  recheck_position_seconds = CASE
                    WHEN ?1 IS NULL THEN NULL
                    WHEN recheck_completed_at_seconds IS NOT NULL
                     AND ?2 IS NOT NULL
                     AND recheck_completed_at_seconds <= ?2 THEN NULL
                    WHEN recheck_position_seconds IS NOT NULL THEN MIN(recheck_position_seconds, ?1)
                    WHEN recheck_completed_at_seconds IS NOT NULL THEN ?1
                    ELSE NULL END,
                  recheck_completed_at_seconds = CASE
                    WHEN ?1 IS NULL THEN NULL
                    WHEN recheck_completed_at_seconds IS NOT NULL
                     AND ?2 IS NOT NULL
                     AND recheck_completed_at_seconds <= ?2 THEN NULL
                    ELSE recheck_completed_at_seconds END,
                  recheck_revision = recheck_revision + 1",
                $where
            )
        };
    }
    let from = from_seconds.map(integer).transpose()?;
    let overdue = overdue_cutoff_seconds.map(integer).transpose()?;
    // Dispatch by optional filter shape so route- and unit-scoped updates seek
    // the `(route_kind, route_id, relay)` primary key instead of scanning the
    // whole table.
    match (route.map(TransportReconciliationRoute::storage_key), relay) {
        (Some((kind, id)), Some(relay)) => conn.execute_cached(
            recheck_due_sql!(" WHERE route_kind = ?3 AND route_id = ?4 AND relay = ?5"),
            params![from, overdue, kind, id, relay],
        ),
        (Some((kind, id)), None) => conn.execute_cached(
            recheck_due_sql!(" WHERE route_kind = ?3 AND route_id = ?4"),
            params![from, overdue, kind, id],
        ),
        (None, Some(relay)) => conn.execute_cached(
            recheck_due_sql!(" WHERE relay = ?3"),
            params![from, overdue, relay],
        ),
        (None, None) => conn.execute_cached(recheck_due_sql!(""), params![from, overdue]),
    }
    .storage()?;
    Ok(())
}

fn relay_cool_down_tx(
    conn: &Connection,
    relay: &str,
    policy: &RecoveryUnitPolicy,
    now_seconds: u64,
) -> StorageResult<()> {
    let step: i64 = conn
        .query_row_cached(
            "SELECT cooldown_step FROM account_recovery_relays WHERE relay = ?1",
            [relay],
            |row| row.get(0),
        )
        .storage()?;
    let until = now_seconds.saturating_add(doubling(
        policy.cooldown_base_seconds,
        count(step)?,
        policy.cooldown_cap_seconds,
    ));
    conn.execute_cached(
        "UPDATE account_recovery_relays SET cooldown_step = cooldown_step + 1,
         cooldown_since_seconds = COALESCE(cooldown_since_seconds, ?2),
         cooldown_until_seconds = ?3 WHERE relay = ?1",
        params![relay, integer(now_seconds)?, integer(until)?],
    )
    .storage()?;
    Ok(())
}

/// New loss or a released receipt un-covered `ranges` on `route` (every route
/// when `None`). Retired seconds it overlaps are owed again, whatever the
/// unit's state: an active unit serves them as ordinary debt, a broken unit
/// adds them to its park, and a retired unit parks them under a new revision.
/// A broken unit whose park it overlaps earns one probe attempt under its
/// current park, as does a retired unit that reopened anything. Runs inside
/// the un-cover's transaction.
pub(crate) fn probe_on_uncover_tx(
    conn: &Connection,
    route: Option<&TransportReconciliationRoute>,
    relays: Option<&[String]>,
    ranges: &[(u64, Option<u64>)],
    now_seconds: u64,
) -> StorageResult<()> {
    let uncovered = union(
        ranges
            .iter()
            .map(|(since, until)| RecoveryCoverageRange {
                since_seconds: *since,
                until_seconds: until.unwrap_or(u64::MAX),
            })
            .collect(),
    );
    // Only a unit with a span can be affected.
    const WITH_SPANS: &str = "EXISTS (SELECT 1 FROM account_recovery_unit_spans s
        WHERE s.route_kind = account_recovery_units.route_kind
          AND s.route_id = account_recovery_units.route_id
          AND s.relay = account_recovery_units.relay)";
    let units = match route {
        Some(route) => {
            let (kind, id) = route.storage_key();
            units_tx(
                conn,
                &format!("WHERE route_kind = ?1 AND route_id = ?2 AND {WITH_SPANS}"),
                params![kind, id],
            )?
        }
        None => units_tx(conn, &format!("WHERE {WITH_SPANS}"), [])?,
    };
    for unit in units {
        if relays.is_some_and(|selected| !selected.iter().any(|relay| relay == &unit.relay)) {
            continue;
        }
        let (kind, id) = unit.route.storage_key();
        let retired = spans_tx(conn, &unit.route, &unit.relay, RETIRED_SPAN)?;
        let mut kept = Vec::new();
        let mut reopened = Vec::new();
        for span in &retired {
            // A gone relay's spans reopen only when it carries the route again
            // (`reopen_returned_recovery_units`).
            if span.retired == Some(RecoverySpanRetirement::RouteGone) {
                kept.push(*span);
                continue;
            }
            let rest = subtract(span.range, &uncovered);
            reopened.extend(subtract(span.range, &rest));
            kept.extend(rest.into_iter().map(|range| RecoveryUnitSpan {
                range,
                retired: span.retired,
            }));
        }
        let reopened = union(reopened);
        if !reopened.is_empty() {
            replace_spans_tx(conn, &unit.route, &unit.relay, RETIRED_SPAN, &kept)?;
        }
        let parked = spans_tx(conn, &unit.route, &unit.relay, PARKED_SPAN)?;
        let park_overlaps = parked
            .iter()
            .any(|span| !subtract(span.range, &uncovered).eq(&[span.range]));
        let parked_now = |extra: &[RecoveryCoverageRange]| {
            union(
                parked
                    .iter()
                    .map(|span| span.range)
                    .chain(extra.iter().copied())
                    .collect(),
            )
            .into_iter()
            .map(|range| RecoveryUnitSpan {
                range,
                retired: None,
            })
            .collect::<Vec<_>>()
        };
        match unit.state {
            RecoveryUnitState::Active => {}
            RecoveryUnitState::Broken(_) => {
                if !reopened.is_empty() {
                    replace_spans_tx(
                        conn,
                        &unit.route,
                        &unit.relay,
                        PARKED_SPAN,
                        &parked_now(&reopened),
                    )?;
                }
                if (park_overlaps || !reopened.is_empty()) && !unit.probe {
                    // The probe does not wait out a backoff from before.
                    conn.execute_cached(
                        "UPDATE account_recovery_units SET probe = 1, next_attempt_at_seconds = 0
                         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                        params![kind, id, unit.relay],
                    )
                    .storage()?;
                }
            }
            RecoveryUnitState::Retired => {
                if reopened.is_empty() {
                    continue;
                }
                let revision = next_park_revision_tx(conn)?;
                conn.execute_cached(
                    "UPDATE account_recovery_units SET state = ?4, broken_reason = 0, probe = 1,
                     next_attempt_at_seconds = 0, park_revision = ?5, parked_at_seconds = ?6
                     WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                    params![
                        kind,
                        id,
                        unit.relay,
                        BROKEN,
                        revision,
                        integer(now_seconds)?
                    ],
                )
                .storage()?;
                replace_spans_tx(
                    conn,
                    &unit.route,
                    &unit.relay,
                    PARKED_SPAN,
                    &parked_now(&reopened),
                )?;
            }
        }
    }
    Ok(())
}

/// Coverage now proves part of a unit's parked or retired spans; those parts
/// are no longer debt of either kind. A broken unit whose last parked part is
/// proved has nothing parked left, so it is re-armed. Runs
/// inside every coverage write.
pub(crate) fn trim_spans_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
) -> StorageResult<()> {
    let parked = spans_tx(conn, route, relay, PARKED_SPAN)?;
    let retired = spans_tx(conn, route, relay, RETIRED_SPAN)?;
    if parked.is_empty() && retired.is_empty() {
        return Ok(());
    }
    let covered = relay_covered_tx(conn, route, relay)?;
    let trim = |spans: &[RecoveryUnitSpan]| {
        spans
            .iter()
            .flat_map(|span| {
                subtract(span.range, &covered)
                    .into_iter()
                    .map(|range| RecoveryUnitSpan {
                        range,
                        retired: span.retired,
                    })
            })
            .collect::<Vec<_>>()
    };
    let kept_retired = trim(&retired);
    if kept_retired != retired {
        replace_spans_tx(conn, route, relay, RETIRED_SPAN, &kept_retired)?;
    }
    let kept_parked = trim(&parked);
    if kept_parked == parked {
        return Ok(());
    }
    if kept_parked.is_empty()
        && unit_tx(conn, route, relay)?
            .is_some_and(|unit| matches!(unit.state, RecoveryUnitState::Broken(_)))
    {
        return rearm_tx(conn, route, relay);
    }
    replace_spans_tx(conn, route, relay, PARKED_SPAN, &kept_parked)
}

/// The retention floor is about to overtake each route's goal below `floor`.
/// Whatever any of the route's `relays` still owes there (not covered on that
/// relay and not retired; parked seconds are owed) joins the route's parked
/// remainder, so the prune never makes debt vanish. With no relays, nothing
/// covers the route and all of it is owed.
///
/// The one exception is what lay before a rejoined copy's floor
/// ([`copy_floor_tx`], mdk#2660 row 11): nothing parks there. A route keeps
/// one remainder, so a second still owed below the floor (a held event given
/// back, or loss) would join debt above it and park the retired history
/// between, beside the rejoin's notice that already tells the user that
/// history is gone. Such a second, unfetched when retention passes it, drops
/// without a remainder; the runner swept it for the whole retention window.
/// Only seconds from the route's
/// settled floor up count: an earlier prune parked or dropped everything
/// below it and kept no coverage there, so a goal widened back below it
/// parks nothing twice; only loss, which lowers the settled floor, parks
/// there again. A route's first remainder takes a new park
/// revision; a later one widens it under the same revision. Runs inside that
/// prune, before it drops anything.
pub(crate) fn park_overtaken_tx(
    conn: &Connection,
    floor: u64,
    routes: &[(TransportReconciliationRoute, Vec<String>)],
    now_seconds: u64,
) -> StorageResult<()> {
    let Some(top) = floor.checked_sub(1) else {
        return Ok(());
    };
    for (route, relays) in routes {
        let (kind, id) = route.storage_key();
        let Some(since) = conn
            .query_row_cached(
                "SELECT MAX(since_seconds, settled_below_seconds)
                 FROM account_recovery_coverage_goals
                 WHERE route_kind = ?1 AND route_id = ?2
                   AND MAX(since_seconds, settled_below_seconds) < ?3",
                params![kind, id, integer(floor)?],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .storage()?
        else {
            continue;
        };
        let since = i64_to_u64(since)?.max(copy_floor_tx(conn, route, CopyFloorReason::Clamp)?);
        if since > top {
            continue;
        }
        let below = RecoveryCoverageRange {
            since_seconds: since,
            until_seconds: top,
        };
        let owed = if relays.is_empty() {
            vec![below]
        } else {
            let mut owed = Vec::new();
            for relay in relays {
                let mut taken = relay_covered_tx(conn, route, relay)?;
                taken.extend(
                    spans_tx(conn, route, relay, RETIRED_SPAN)?
                        .iter()
                        .map(|span| span.range),
                );
                owed.extend(subtract(below, &union(taken)));
            }
            union(owed)
        };
        let (Some(first), Some(last)) = (owed.first(), owed.last()) else {
            continue;
        };
        let (since, until) = (integer(first.since_seconds)?, integer(last.until_seconds)?);
        let widened = conn
            .execute_cached(
                "UPDATE account_recovery_coverage_remainders
                 SET since_seconds = MIN(since_seconds, ?3), until_seconds = MAX(until_seconds, ?4)
                 WHERE route_kind = ?1 AND route_id = ?2",
                params![kind, id, since, until],
            )
            .storage()?;
        if widened == 0 {
            let revision = next_park_revision_tx(conn)?;
            conn.execute_cached(
                "INSERT INTO account_recovery_coverage_remainders
                 (route_kind, route_id, since_seconds, until_seconds, park_revision,
                  parked_at_seconds)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![kind, id, since, until, revision, integer(now_seconds)?],
            )
            .storage()?;
        }
    }
    Ok(())
}

/// The route's remainder revision, if it has one.
fn remainder_revision_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
) -> StorageResult<Option<u64>> {
    let (kind, id) = route.storage_key();
    conn.query_row_cached(
        "SELECT park_revision FROM account_recovery_coverage_remainders
         WHERE route_kind = ?1 AND route_id = ?2",
        params![kind, id],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .storage()?
    .map(i64_to_u64)
    .transpose()
}

/// Drop parked and retired span parts below the retention floor, as the
/// coverage prune does for ranges and goals, so every span stays inside the
/// route's goal and any re-arm turns a parked span back into ordinary debt.
/// Parked parts were added to the route's remainder first. Fenced ranges
/// wholly below the floor go too: nothing there is owed any more. Retired
/// units that no longer carry spans, fences, staged events, coverage, active
/// backoff, or in-window saturation are deleted, followed by unreferenced
/// `account_recovery_relays` rows whose cooldown and cached caps have aged
/// past the floor. Runs inside that prune.
pub(crate) fn prune_spans_tx(
    conn: &Connection,
    floor: i64,
    live_relays: &BTreeSet<&str>,
) -> StorageResult<()> {
    conn.execute_cached(
        "DELETE FROM account_recovery_unit_fences WHERE until_seconds < ?1",
        [floor],
    )
    .storage()?;
    conn.execute_cached(
        "DELETE FROM account_recovery_unit_spans WHERE until_seconds < ?1",
        [floor],
    )
    .storage()?;
    // Spans of one unit and kind never overlap, so at most one straddles the
    // floor and raising it cannot collide.
    conn.execute_cached(
        "UPDATE account_recovery_unit_spans SET since_seconds = ?1 WHERE since_seconds < ?1",
        [floor],
    )
    .storage()?;
    // A broken unit whose parked spans all aged past the retention floor has
    // nothing parked left; re-arm it so it does not keep firing phantom timed
    // probes on empty debt.
    conn.execute_cached(
        "UPDATE account_recovery_units
         SET state = ?1, broken_reason = NULL, probe = 0, no_progress = 0,
             backoff_step = 0, next_attempt_at_seconds = 0, parked_at_seconds = NULL
         WHERE state = ?2
           AND NOT EXISTS (
               SELECT 1 FROM account_recovery_unit_spans s
               WHERE s.route_kind = account_recovery_units.route_kind
                 AND s.route_id = account_recovery_units.route_id
                 AND s.relay = account_recovery_units.relay
                 AND s.kind = ?3
           )",
        params![ACTIVE, BROKEN, PARKED_SPAN],
    )
    .storage()?;
    conn.execute_cached(
        "DELETE FROM account_recovery_units
         WHERE state = ?1
           AND next_attempt_at_seconds = 0
           AND (saturated_second IS NULL OR saturated_second < ?2)
           AND NOT EXISTS (
               SELECT 1 FROM account_recovery_unit_spans s
               WHERE s.route_kind = account_recovery_units.route_kind
                 AND s.route_id = account_recovery_units.route_id
                 AND s.relay = account_recovery_units.relay
           )
           AND NOT EXISTS (
               SELECT 1 FROM account_recovery_unit_fences f
               WHERE f.route_kind = account_recovery_units.route_kind
                 AND f.route_id = account_recovery_units.route_id
                 AND f.relay = account_recovery_units.relay
           )
           AND NOT EXISTS (
               SELECT 1 FROM account_recovery_staged st
               WHERE st.route_kind = account_recovery_units.route_kind
                 AND st.route_id = account_recovery_units.route_id
                 AND st.relay = account_recovery_units.relay
           )
           AND NOT EXISTS (
               SELECT 1 FROM account_recovery_coverage c
               WHERE c.route_kind = account_recovery_units.route_kind
                 AND c.route_id = account_recovery_units.route_id
                 AND c.relay = account_recovery_units.relay
           )",
        params![RETIRED, floor],
    )
    .storage()?;
    let stale_relays = crate::app::query_rows(
        conn,
        "SELECT relay FROM account_recovery_relays
             WHERE (cooldown_until_seconds IS NULL OR cooldown_until_seconds < ?1)
               AND (caps_fetched_at_seconds IS NULL OR caps_fetched_at_seconds < ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_units u WHERE u.relay = account_recovery_relays.relay)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_coverage c WHERE c.relay = account_recovery_relays.relay)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_unit_spans s WHERE s.relay = account_recovery_relays.relay)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_unit_fences f WHERE f.relay = account_recovery_relays.relay)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_staged st WHERE st.relay = account_recovery_relays.relay)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_copy_units cu WHERE cu.relay = account_recovery_relays.relay)",
        [floor],
        |row| row.get::<_, String>(0),
    )?;
    for relay in stale_relays {
        if !live_relays.contains(relay.as_str()) {
            conn.execute_cached(
                "DELETE FROM account_recovery_relays WHERE relay = ?1",
                [relay.as_str()],
            )
            .storage()?;
        }
    }
    Ok(())
}

/// Delete all route-keyed recovery state for group `route_ids` (`route_kind = 1`)
/// in the caller's transaction, then remove any relay referenced solely by those
/// deleted routes from `account_recovery_relays`. If any deleted route had rows
/// in `account_recovery_coverage_uncovers`, advance `pruned_through` to their
/// highest generation so an in-flight fetch whose mark predates that loss cannot
/// re-create coverage for the deleted route.
pub(crate) fn delete_routes_recovery_state_tx(
    conn: &Connection,
    route_ids: &[&[u8]],
) -> StorageResult<()> {
    if route_ids.is_empty() {
        return Ok(());
    }
    let mut relays = BTreeSet::new();
    let mut max_deleted_uncover_gen: Option<i64> = None;
    for route_id in route_ids {
        let mut stmt = conn
            .prepare_cached(
                "SELECT relay FROM account_recovery_units WHERE route_kind = 1 AND route_id = ?1
                 UNION
                 SELECT relay FROM account_recovery_coverage WHERE route_kind = 1 AND route_id = ?1
                 UNION
                 SELECT relay FROM account_recovery_unit_spans WHERE route_kind = 1 AND route_id = ?1
                 UNION
                 SELECT relay FROM account_recovery_unit_fences WHERE route_kind = 1 AND route_id = ?1
                 UNION
                 SELECT relay FROM account_recovery_staged WHERE route_kind = 1 AND route_id = ?1
                 UNION
                 SELECT relay FROM account_recovery_copy_units WHERE route_kind = 1 AND route_id = ?1",
            )
            .storage()?;
        for relay in stmt
            .query_map([*route_id], |row| row.get::<_, String>(0))
            .storage()?
        {
            relays.insert(relay.storage()?);
        }
        let uncover_gen: Option<i64> = conn
            .query_row_cached(
                "SELECT MAX(generation) FROM account_recovery_coverage_uncovers
                 WHERE route_kind = 1 AND route_id = ?1",
                [*route_id],
                |row| row.get(0),
            )
            .storage()?;
        max_deleted_uncover_gen = max_deleted_uncover_gen.max(uncover_gen);
    }
    for route_id in route_ids {
        for sql in [
            "DELETE FROM account_recovery_coverage WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_coverage_goals WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_coverage_released WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_coverage_remainders WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_coverage_uncovers WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_units WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_unit_spans WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_unit_fences WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_route_budget WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_route_pacing WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_staged WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_delivery_loss_evidence_routes WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_copy_units WHERE route_kind = 1 AND route_id = ?1",
            "DELETE FROM account_recovery_copy_routes WHERE route_kind = 1 AND route_id = ?1",
        ] {
            conn.execute_cached(sql, [*route_id]).storage()?;
        }
    }
    if let Some(generation) = max_deleted_uncover_gen {
        conn.execute_cached(
            "UPDATE account_recovery_coverage_uncover_state
             SET pruned_through = MIN(generation, MAX(pruned_through, ?1))
             WHERE singleton = 1",
            [generation],
        )
        .storage()?;
    }
    for relay in relays {
        conn.execute_cached(
            "DELETE FROM account_recovery_relays
             WHERE relay = ?1
               AND NOT EXISTS (SELECT 1 FROM account_recovery_units WHERE relay = ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_coverage WHERE relay = ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_unit_spans WHERE relay = ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_unit_fences WHERE relay = ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_staged WHERE relay = ?1)
               AND NOT EXISTS (SELECT 1 FROM account_recovery_copy_units WHERE relay = ?1)",
            [relay.as_str()],
        )
        .storage()?;
    }
    Ok(())
}

/// Test helper: retire `ranges` as dismissed on `(route, relay)`, never
/// coverage, leaving out anything the relay already covers or retired.
#[cfg(test)]
pub(crate) fn retire_converted_ranges_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
    ranges: &[RecoveryCoverageRange],
) -> StorageResult<()> {
    let retired = spans_tx(conn, route, relay, RETIRED_SPAN)?;
    let mut taken = relay_covered_tx(conn, route, relay)?;
    taken.extend(retired.iter().map(|span| span.range));
    let added = subtract_all(&union(ranges.to_vec()), &union(taken));
    if added.is_empty() {
        return Ok(());
    }
    ensure_unit_tx(conn, route, relay, None)?;
    let mut spans = retired;
    spans.extend(added.into_iter().map(|range| RecoveryUnitSpan {
        range,
        retired: Some(RecoverySpanRetirement::Dismissed),
    }));
    spans.sort_by_key(|span| span.range);
    replace_spans_tx(conn, route, relay, RETIRED_SPAN, &spans)?;
    let (kind, id) = route.storage_key();
    conn.execute_cached(
        "UPDATE account_recovery_units SET state = ?4
         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3 AND state = ?5",
        params![kind, id, relay, RETIRED, ACTIVE],
    )
    .storage()?;
    Ok(())
}

fn settle_attempt_tx(
    conn: &Connection,
    route: &TransportReconciliationRoute,
    relay: &str,
    outcome: RecoveryUnitOutcome,
) -> StorageResult<()> {
    use RecoveryUnitOutcome as Outcome;
    ensure_relay_tx(conn, relay)?;
    let (kind, id) = route.storage_key();
    let attempt_minute: Option<i64> = conn
        .query_row_cached(
            "SELECT attempt_minute FROM account_recovery_units
                     WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
            params![kind, id, relay],
            |row| row.get(0),
        )
        .storage()?;
    conn.execute_cached(
        "UPDATE account_recovery_units SET attempt_minute = NULL
                 WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
        params![kind, id, relay],
    )
    .storage()?;
    if let (Some(minute), Outcome::NothingOwed | Outcome::Unanswered | Outcome::LocalFailure) =
        (attempt_minute, outcome)
    {
        let minute = i64_to_u64(minute)?;
        budget_add_tx(conn, minute, -1, 0)?;
        route_budget_add_tx(conn, route, minute, -1, 0)?;
    }
    Ok(())
}

fn relay_unreachable_tx(
    conn: &Connection,
    relay: &str,
    policy: &RecoveryUnitPolicy,
    now_seconds: u64,
) -> StorageResult<()> {
    let streak: i64 = conn
        .query_row_cached(
            "UPDATE account_recovery_relays SET unreachable_streak = unreachable_streak + 1
                             WHERE relay = ?1 RETURNING unreachable_streak",
            [relay],
            |row| row.get(0),
        )
        .storage()?;
    if count(streak)? >= policy.cooldown_after_unreachable {
        relay_cool_down_tx(conn, relay, policy, now_seconds)?;
    }
    Ok(())
}

impl SqliteAppStorage {
    /// The runner picked this unit: remember when and with which caps, and
    /// charge one attempt to the account's rolling hour.
    pub fn begin_recovery_unit_attempt(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        planned_caps: Option<RecoveryRelayCaps>,
        now_seconds: u64,
    ) -> StorageResult<()> {
        self.begin_recovery_unit_attempt_inner(route, relay, planned_caps, now_seconds, true)
    }

    /// Like [`Self::begin_recovery_unit_attempt`], for a foreground
    /// single-group catch-up (mdk#2283): records `last_served_at_seconds` and
    /// `planned_caps` for the target unit without charging the shared
    /// `account_recovery_budget` or route hourly budget, so repeated
    /// single-group catch-ups cannot trip the account-wide hourly breaker and
    /// pause unrelated groups.
    pub fn begin_recovery_unit_attempt_foreground(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        planned_caps: Option<RecoveryRelayCaps>,
        now_seconds: u64,
    ) -> StorageResult<()> {
        self.begin_recovery_unit_attempt_inner(route, relay, planned_caps, now_seconds, false)
    }

    fn begin_recovery_unit_attempt_inner(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        planned_caps: Option<RecoveryRelayCaps>,
        now_seconds: u64,
        charge_budget: bool,
    ) -> StorageResult<()> {
        let (known, max_limit, negentropy) = caps_columns(planned_caps);
        let minute = now_seconds / 60;
        let attempt_minute = charge_budget.then(|| integer(minute)).transpose()?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            ensure_unit_tx(&conn, route, relay, Some(now_seconds))?;
            let (kind, id) = route.storage_key();
            conn.execute_cached(
                "UPDATE account_recovery_units SET last_served_at_seconds = ?4,
                 attempt_minute = ?5, planned_caps_known = ?6, planned_max_limit = ?7,
                 planned_negentropy = ?8
                 WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                params![
                    kind,
                    id,
                    relay,
                    integer(now_seconds)?,
                    attempt_minute,
                    known,
                    max_limit,
                    negentropy
                ],
            )
            .storage()?;
            if charge_budget {
                budget_add_tx(&conn, minute, 1, 0)?;
                route_budget_add_tx(&conn, route, minute, 1, 0)?;
            }
            Ok(())
        })
    }

    /// Apply one quantum's outcome to the unit, its relay and the account, in
    /// one transaction, and return the unit as it now stands. An answered
    /// quantum settled here did not stop on a second its relay cannot prove.
    pub fn settle_recovery_unit(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        outcome: RecoveryUnitOutcome,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<RecoveryUnit> {
        self.settle_recovery_unit_saturated(route, relay, outcome, None, policy, now_seconds)
    }

    /// As [`Self::settle_recovery_unit`], with `saturated_second` the second
    /// the quantum stopped on because its relay cannot prove it, if it did
    /// ([`RecoveryUnit::saturated_second`]). Only an answered outcome
    /// (advanced, nothing owed, no progress or narrowed) records it, in the same
    /// transaction; any other outcome leaves the unit's as it was.
    pub fn settle_recovery_unit_saturated(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        outcome: RecoveryUnitOutcome,
        saturated_second: Option<u64>,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<RecoveryUnit> {
        self.settle_recovery_unit_with_pacing(
            route,
            relay,
            outcome,
            saturated_second,
            RecoveryRoutePacingUpdate::Unchanged,
            policy,
            now_seconds,
        )
    }

    /// As [`Self::settle_recovery_unit_saturated`], additionally applying an
    /// explicit [`RecoveryRoutePacingUpdate`] to `account_recovery_route_pacing`
    /// in the same transaction (`Inbox` routes are exempt).
    #[expect(
        clippy::too_many_arguments,
        reason = "the unit outcome and its route pacing settle in one transaction"
    )]
    pub fn settle_recovery_unit_with_pacing(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        outcome: RecoveryUnitOutcome,
        saturated_second: Option<u64>,
        route_pacing: RecoveryRoutePacingUpdate,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<RecoveryUnit> {
        self.settle_recovery_unit_inner(
            route,
            relay,
            outcome,
            saturated_second,
            route_pacing,
            policy,
            now_seconds,
            false,
        )
    }

    /// Foreground single-group catch-up settlement (mdk#2283): behaves like
    /// [`Self::settle_recovery_unit_with_pacing`], except that when `relay` is
    /// already in an active cooldown (`cooldown_until_seconds > now_seconds`),
    /// an `Unreachable` or `RateLimited` result preserves the existing
    /// `cooldown_step` and `cooldown_until_seconds` so repeated foreground
    /// catch-ups during an outage do not double shared relay cooldowns for
    /// unrelated groups.
    #[expect(
        clippy::too_many_arguments,
        reason = "the unit outcome and its route pacing settle in one transaction"
    )]
    pub fn settle_recovery_unit_foreground(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        outcome: RecoveryUnitOutcome,
        saturated_second: Option<u64>,
        route_pacing: RecoveryRoutePacingUpdate,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<RecoveryUnit> {
        self.settle_recovery_unit_inner(
            route,
            relay,
            outcome,
            saturated_second,
            route_pacing,
            policy,
            now_seconds,
            true,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal settlement helper keeps unit, pacing, policy, and foreground mode explicit"
    )]
    fn settle_recovery_unit_inner(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        outcome: RecoveryUnitOutcome,
        saturated_second: Option<u64>,
        route_pacing: RecoveryRoutePacingUpdate,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
        preserve_active_cooldown: bool,
    ) -> StorageResult<RecoveryUnit> {
        use RecoveryUnitOutcome as Outcome;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            ensure_unit_tx(&conn, route, relay, Some(now_seconds))?;
            settle_attempt_tx(&conn, route, relay, outcome)?;
            let already_cooling = if preserve_active_cooldown
                && matches!(outcome, Outcome::Unreachable | Outcome::RateLimited)
            {
                conn.query_row_cached(
                    "SELECT COALESCE(cooldown_until_seconds, 0) > ?2
                     FROM account_recovery_relays WHERE relay = ?1",
                    params![relay, integer(now_seconds)?],
                    |row| row.get::<_, bool>(0),
                )
                .optional()
                .storage()?
                .unwrap_or(false)
            } else {
                false
            };
            let (kind, id) = route.storage_key();
            apply_route_pacing_tx(&conn, route, route_pacing, policy, now_seconds)?;
            let unit = unit_tx(&conn, route, relay)?.ok_or_else(invalid)?;
            if matches!(
                outcome,
                Outcome::Advanced | Outcome::NothingOwed | Outcome::NoProgress | Outcome::Narrowed
            ) {
                conn.execute_cached(
                    "UPDATE account_recovery_units SET saturated_second = ?4
                     WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                    params![kind, id, relay, saturated_second.map(integer).transpose()?],
                )
                .storage()?;
            }
            match outcome {
                Outcome::Advanced => {
                    rearm_tx(&conn, route, relay)?;
                    relay_answered_tx(&conn, relay, policy, now_seconds)?;
                }
                Outcome::NothingOwed => match unit.state {
                    // A broken unit's debt leaves its park out, so only a
                    // probing one learns anything here.
                    RecoveryUnitState::Broken(_) if !unit.probe => {}
                    // A retired unit stays retired until progress or a break.
                    RecoveryUnitState::Retired => {
                        conn.execute_cached(
                            "UPDATE account_recovery_units SET no_progress = 0, backoff_step = 0,
                             next_attempt_at_seconds = 0
                             WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                            params![kind, id, relay],
                        )
                        .storage()?;
                    }
                    _ => rearm_tx(&conn, route, relay)?,
                },
                Outcome::NoProgress => {
                    relay_answered_tx(&conn, relay, policy, now_seconds)?;
                    match unit.state {
                        RecoveryUnitState::Broken(reason) if unit.probe => {
                            park_tx(&conn, &unit, reason, unit.park, Some(policy), now_seconds)?;
                        }
                        RecoveryUnitState::Active | RecoveryUnitState::Retired => {
                            let no_progress = unit.no_progress.saturating_add(1);
                            if no_progress >= policy.break_after_no_progress {
                                conn.execute_cached(
                                    "UPDATE account_recovery_units SET no_progress = ?4
                                     WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                                    params![kind, id, relay, i64::from(no_progress)],
                                )
                                .storage()?;
                                park_tx(
                                    &conn,
                                    &unit,
                                    RecoveryUnitBreak::NoProgress,
                                    None,
                                    Some(policy),
                                    now_seconds,
                                )?;
                            } else {
                                let next = now_seconds.saturating_add(doubling(
                                    policy.backoff_base_seconds,
                                    unit.backoff_step,
                                    policy.backoff_cap_seconds,
                                ));
                                conn.execute_cached(
                                    "UPDATE account_recovery_units SET no_progress = ?4,
                                     backoff_step = backoff_step + 1, next_attempt_at_seconds = ?5
                                     WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                                    params![
                                        kind,
                                        id,
                                        relay,
                                        i64::from(no_progress),
                                        integer(next)?
                                    ],
                                )
                                .storage()?;
                            }
                        }
                        _ => {}
                    }
                }
                Outcome::Narrowed => relay_answered_tx(&conn, relay, policy, now_seconds)?,
                Outcome::Unreachable => {
                    if !already_cooling {
                        relay_unreachable_tx(&conn, relay, policy, now_seconds)?;
                    }
                    match unit.state {
                        RecoveryUnitState::Broken(reason) if unit.probe => {
                            park_tx(&conn, &unit, reason, unit.park, Some(policy), now_seconds)?;
                        }
                        _ => {
                            let next = now_seconds.saturating_add(policy.unreachable_retry_seconds);
                            conn.execute_cached(
                                "UPDATE account_recovery_units SET next_attempt_at_seconds = ?4
                                 WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                                params![kind, id, relay, integer(next)?],
                            )
                            .storage()?;
                        }
                    }
                }
                Outcome::RateLimited => {
                    if !already_cooling {
                        relay_cool_down_tx(&conn, relay, policy, now_seconds)?;
                    }
                    if let RecoveryUnitState::Broken(reason) = unit.state
                        && unit.probe
                    {
                        park_tx(&conn, &unit, reason, unit.park, Some(policy), now_seconds)?;
                    }
                }
                Outcome::Refused => {
                    if unit.probe || !matches!(unit.state, RecoveryUnitState::Broken(_)) {
                        park_tx(
                            &conn,
                            &unit,
                            RecoveryUnitBreak::Refused,
                            unit.park,
                            Some(policy),
                            now_seconds,
                        )?;
                    }
                }
                Outcome::Unanswered | Outcome::LocalFailure => {}
            }
            unit_tx(&conn, route, relay)?.ok_or_else(invalid)
        })
    }

    /// Apply one re-check quantum's outcome to the relay and the account, in
    /// one transaction. A re-check reads covered and retired ranges, which
    /// the unit does not owe, so it never touches the unit's retry state: its
    /// backoff, budget, break and park stay as its debt left them. The pass's
    /// own progress is [`Self::record_recovery_recheck`]'s.
    pub fn settle_recovery_recheck(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        outcome: RecoveryUnitOutcome,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<()> {
        self.settle_recovery_recheck_with_pacing(
            route,
            relay,
            outcome,
            RecoveryRoutePacingUpdate::Unchanged,
            policy,
            now_seconds,
        )
    }

    /// As [`Self::settle_recovery_recheck`], additionally applying an explicit
    /// [`RecoveryRoutePacingUpdate`] to `account_recovery_route_pacing` in the
    /// same transaction (`Inbox` routes are exempt).
    pub fn settle_recovery_recheck_with_pacing(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        outcome: RecoveryUnitOutcome,
        route_pacing: RecoveryRoutePacingUpdate,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<()> {
        use RecoveryUnitOutcome as Outcome;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            ensure_unit_tx(&conn, route, relay, None)?;
            settle_attempt_tx(&conn, route, relay, outcome)?;
            apply_route_pacing_tx(&conn, route, route_pacing, policy, now_seconds)?;
            match outcome {
                Outcome::Advanced | Outcome::NoProgress | Outcome::Narrowed => {
                    relay_answered_tx(&conn, relay, policy, now_seconds)?
                }
                Outcome::Unreachable => {
                    relay_unreachable_tx(&conn, relay, policy, now_seconds)?;
                }
                Outcome::RateLimited => relay_cool_down_tx(&conn, relay, policy, now_seconds)?,
                Outcome::NothingOwed
                | Outcome::Refused
                | Outcome::Unanswered
                | Outcome::LocalFailure => {}
            }
            Ok(())
        })
    }

    /// Re-arm one unit fully: a relay was added to its route. A unit that is
    /// not broken is left as it is. Returns whether it was broken.
    pub fn rearm_recovery_unit(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let broken = unit_tx(&conn, route, relay)?
                .is_some_and(|unit| matches!(unit.state, RecoveryUnitState::Broken(_)));
            if broken {
                rearm_tx(&conn, route, relay)?;
            }
            Ok(broken)
        })
    }

    /// Explicit repair: every broken and retired unit is active again, every
    /// unit starts a fresh budget (no backoff, no no-progress streak), every
    /// parked and retired span is owed again, and every unit's re-check falls
    /// due now. Relay cooldowns and the account's budget stay. Returns the
    /// broken and retired units re-armed.
    pub fn rearm_all_recovery_units(&self) -> StorageResult<usize> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let rearmed = rearm_all_units_tx(&conn)?;
            // Explicit repair grants a fresh epoch-gap visit budget too.
            // Conversion's internal unit re-arm leaves epoch gaps alone.
            crate::app::recovery_epoch_gap::rearm_all_epoch_gaps_tx(&conn)?;
            Ok(rearmed)
        })
    }

    /// Record a relay's NIP-11 caps. An unknown read is never evidence and
    /// changes nothing. A known read re-arms every broken unit on the relay
    /// that was planned with unknown or different caps, and clears the
    /// saturated second of every unit planned so. Returns the units
    /// re-armed.
    pub fn record_recovery_relay_caps(
        &self,
        relay: &str,
        caps: Option<RecoveryRelayCaps>,
        now_seconds: u64,
    ) -> StorageResult<usize> {
        let Some(known) = caps else {
            return Ok(0);
        };
        let (_, max_limit, negentropy) = caps_columns(caps);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            ensure_relay_tx(&conn, relay)?;
            conn.execute_cached(
                "UPDATE account_recovery_relays SET caps_known = 1, caps_max_limit = ?2,
                 caps_negentropy = ?3, caps_fetched_at_seconds = ?4 WHERE relay = ?1",
                params![relay, max_limit, negentropy, integer(now_seconds)?],
            )
            .storage()?;
            let mut rearmed = 0;
            for unit in units_tx(&conn, "WHERE state = 1 AND relay = ?1", [relay])? {
                if unit.planned_caps != Some(known) {
                    rearm_tx(&conn, &unit.route, &unit.relay)?;
                    rearmed += 1;
                }
            }
            // A second the relay could not prove under other caps may be
            // provable under these.
            for unit in units_tx(
                &conn,
                "WHERE saturated_second IS NOT NULL AND relay = ?1",
                [relay],
            )? {
                if unit.planned_caps != Some(known) {
                    let (kind, id) = unit.route.storage_key();
                    conn.execute_cached(
                        "UPDATE account_recovery_units SET saturated_second = NULL
                         WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                        params![kind, id, relay],
                    )
                    .storage()?;
                }
            }
            Ok(rearmed)
        })
    }

    /// The relay reconnected: preserve its durable `unreachable_streak`,
    /// `cooldown_step`, and active cooldown spell (`cooldown_since_seconds`,
    /// `cooldown_until_seconds`) until a recovery attempt actually answers
    /// (`relay_answered_tx`), so a flapping relay cannot wipe its exponential
    /// backoff on bare TCP/WebSocket reconnects.
    ///
    /// Every unit on the relay that is not parked waiting for a timed probe
    /// (`state != Broken` or holding an armed probe) clears any short
    /// unreachable retry wait (`next_attempt_at_seconds <= now_seconds +
    /// policy.unreachable_retry_seconds`) while preserving longer
    /// `NoProgress` backoffs, `no_progress`, and `backoff_step`, so the
    /// runner's bounded reconnect probe (or immediate retry before cooldown)
    /// is not held back by a per-unit wait.
    ///
    /// Returns when the relay's current outage spell began
    /// (`cooldown_since_seconds`), if one has not yet been cleared by a
    /// recovery answer. Callers that need whether the spell is still actively
    /// cooling down (`cooldown_until_seconds > now_seconds`) inspect
    /// [`Self::recovery_relay_health`].
    pub fn record_recovery_relay_reconnected(
        &self,
        relay: &str,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<Option<u64>> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let since = cooldown_since_tx(&conn, relay)?;
            let unreachable_cutoff = now_seconds.saturating_add(policy.unreachable_retry_seconds);
            conn.execute_cached(
                "UPDATE account_recovery_units SET next_attempt_at_seconds = 0
                 WHERE relay = ?1 AND (state != ?2 OR probe = 1)
                 AND next_attempt_at_seconds <= ?3",
                params![relay, BROKEN, integer(unreachable_cutoff)?],
            )
            .storage()?;
            Ok(since)
        })
    }

    /// Arm a probe on every broken unit whose next timed probe is due at
    /// `now_seconds` and has not yet exceeded `max_broken_probes` failed
    /// probes (`backoff_step <= max_broken_probes`): its debt includes its
    /// park again, and the runner serves it under its ordinary scheduling,
    /// budgets and cooldowns. A failed probe re-parks under the same revision
    /// and waits longer ([`RecoveryUnitPolicy::probe_base_seconds`]); once
    /// `backoff_step > max_broken_probes`, timed probing stops until fresh
    /// loss, explicit repair, or retention pruning. Returns the units armed.
    pub fn arm_due_recovery_probes(
        &self,
        now_seconds: u64,
        max_broken_probes: u32,
    ) -> StorageResult<usize> {
        let now = integer(now_seconds)?;
        let max_step = i64::from(max_broken_probes);
        let conn = self.lock()?;
        // Literal `state = 1 AND probe = 0` matches the
        // `account_recovery_units_pending_probes` partial index, and skipping
        // the UPDATE avoids taking a SQLite write lock on every debt turn when
        // no probe is due.
        let due: bool = conn
            .query_row_cached(
                "SELECT EXISTS(
                     SELECT 1 FROM account_recovery_units
                     WHERE state = 1 AND probe = 0
                       AND next_attempt_at_seconds <= ?1
                       AND backoff_step <= ?2
                 )",
                params![now, max_step],
                |row| row.get(0),
            )
            .storage()?;
        if !due {
            return Ok(0);
        }
        conn.execute_cached(
            "UPDATE account_recovery_units SET probe = 1
             WHERE state = 1 AND probe = 0
               AND next_attempt_at_seconds <= ?1
               AND backoff_step <= ?2",
            params![now, max_step],
        )
        .storage()
    }

    /// Arm due broken-unit probes only for the specified routes (used under
    /// `HeldFramesOnly` so paused/wake-collection surveys never write probe
    /// state for quiet groups while still arming held routes on time).
    pub fn arm_due_recovery_probes_for_routes(
        &self,
        routes: &[TransportReconciliationRoute],
        now_seconds: u64,
        max_broken_probes: u32,
    ) -> StorageResult<usize> {
        if routes.is_empty() {
            return Ok(0);
        }
        let now = integer(now_seconds)?;
        let max_step = i64::from(max_broken_probes);
        let due_routes: Vec<&TransportReconciliationRoute> = {
            let conn = self.lock()?;
            let mut due_routes = Vec::new();
            for route in routes {
                let (kind, id) = route.storage_key();
                let due: bool = conn
                    .query_row_cached(
                        "SELECT EXISTS(
                             SELECT 1 FROM account_recovery_units
                             WHERE route_kind = ?1 AND route_id = ?2
                               AND state = 1 AND probe = 0
                               AND next_attempt_at_seconds <= ?3
                               AND backoff_step <= ?4
                         )",
                        params![kind, id, now, max_step],
                        |row| row.get(0),
                    )
                    .storage()?;
                if due {
                    due_routes.push(route);
                }
            }
            due_routes
        };
        if due_routes.is_empty() {
            return Ok(0);
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut armed = 0usize;
            for route in &due_routes {
                let (kind, id) = route.storage_key();
                armed += conn
                    .execute_cached(
                        "UPDATE account_recovery_units SET probe = 1
                         WHERE route_kind = ?1 AND route_id = ?2
                           AND state = 1 AND probe = 0
                           AND next_attempt_at_seconds <= ?3
                           AND backoff_step <= ?4",
                        params![kind, id, now, max_step],
                    )
                    .storage()?;
            }
            Ok(armed)
        })
    }

    /// Every broken unit still eligible for a timed probe
    /// (`backoff_step <= max_broken_probes`), which falls due at its
    /// `next_attempt_at_seconds`.
    pub fn pending_recovery_probes(
        &self,
        max_broken_probes: u32,
    ) -> StorageResult<Vec<RecoveryUnit>> {
        units_tx(
            &*self.lock()?,
            "WHERE state = 1 AND probe = 0 AND backoff_step <= ?1",
            [i64::from(max_broken_probes)],
        )
    }

    /// Retire what `relays` owe `route` now that it no longer carries them:
    /// they left it, or, with `relays` `None`, the route ended and every unit
    /// of it goes (mdk#2660 section 3). Each unit's retired and parked spans
    /// and its debt through `now_seconds` are retired as route gone, never
    /// covered, except what a rejoin retired as before this copy, which
    /// stays; it retires with a fresh budget and drops its fences. An ended
    /// route's remainder goes too. So none of it raises a notice, and loss
    /// reopens none of it, while the relay stays gone. Returns the units
    /// newly retired: one already retired as route gone, as a retried
    /// settlement finds it, is not counted again.
    pub fn retire_gone_recovery_units(
        &self,
        route: &TransportReconciliationRoute,
        relays: Option<&[String]>,
        now_seconds: u64,
    ) -> StorageResult<u64> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let (kind, id) = route.storage_key();
            let mut retired = 0;
            for unit in units_tx(
                &conn,
                "WHERE route_kind = ?1 AND route_id = ?2",
                params![kind, id],
            )?
            .iter()
            .filter(|unit| relays.is_none_or(|relays| relays.contains(&unit.relay)))
            {
                retired += u64::from(retire_gone_unit_tx(&conn, unit, now_seconds)?);
            }
            if relays.is_none() {
                conn.execute_cached(
                    "DELETE FROM account_recovery_coverage_remainders
                     WHERE route_kind = ?1 AND route_id = ?2",
                    params![kind, id],
                )
                .storage()?;
                conn.execute_cached(
                    "DELETE FROM account_recovery_route_budget
                     WHERE route_kind = ?1 AND route_id = ?2",
                    params![kind, id],
                )
                .storage()?;
                conn.execute_cached(
                    "DELETE FROM account_recovery_route_pacing
                     WHERE route_kind = ?1 AND route_id = ?2",
                    params![kind, id],
                )
                .storage()?;
            }
            Ok(retired)
        })
    }

    /// Reopen what each unit `carries` again had retired as route gone: a
    /// relay added to a route owes its whole goal. The unit is active again
    /// with a fresh budget. Returns the units reopened.
    pub fn reopen_returned_recovery_units(
        &self,
        carries: impl Fn(&TransportReconciliationRoute, &str) -> bool,
    ) -> StorageResult<u64> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let gone = units_tx(
                &conn,
                "WHERE EXISTS (SELECT 1 FROM account_recovery_unit_spans s
                    WHERE s.route_kind = account_recovery_units.route_kind
                      AND s.route_id = account_recovery_units.route_id
                      AND s.relay = account_recovery_units.relay
                      AND s.kind = ?1 AND s.reason = ?2)",
                params![
                    RETIRED_SPAN,
                    retirement_code(RecoverySpanRetirement::RouteGone)
                ],
            )?;
            let mut reopened = 0;
            for unit in gone.iter().filter(|unit| carries(&unit.route, &unit.relay)) {
                let kept = spans_tx(&conn, &unit.route, &unit.relay, RETIRED_SPAN)?
                    .into_iter()
                    .filter(|span| span.retired != Some(RecoverySpanRetirement::RouteGone))
                    .collect::<Vec<_>>();
                replace_spans_tx(&conn, &unit.route, &unit.relay, RETIRED_SPAN, &kept)?;
                rearm_tx(&conn, &unit.route, &unit.relay)?;
                reopened += 1;
            }
            Ok(reopened)
        })
    }

    /// Replace the capture debt the unit fences with `fences`: sorted,
    /// disjoint ranges, none to drop its fence.
    pub fn set_recovery_unit_fences(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        fences: &[RecoveryCoverageRange],
    ) -> StorageResult<()> {
        if relay.is_empty()
            || fences
                .iter()
                .any(|range| range.since_seconds > range.until_seconds)
            || fences
                .windows(2)
                .any(|pair| pair[1].since_seconds <= pair[0].until_seconds)
        {
            return Err(invalid());
        }
        let (kind, id) = route.storage_key();
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "DELETE FROM account_recovery_unit_fences
                 WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                params![kind, id, relay],
            )
            .storage()?;
            for range in fences {
                conn.execute_cached(
                    "INSERT INTO account_recovery_unit_fences
                     (route_kind, route_id, relay, since_seconds, until_seconds)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        kind,
                        id,
                        relay,
                        integer(range.since_seconds)?,
                        integer(range.until_seconds)?
                    ],
                )
                .storage()?;
            }
            Ok(())
        })
    }

    /// Largest persisted `observed_cap` per `(relay, is_inbox)` across the
    /// requested current `(route, relay)` memberships. Uses per-connection
    /// PK-indexed caching with `PRAGMA data_version` and `conn.is_autocommit()`
    /// checks so paused held-route surveys inherit relay-wide observed-cap
    /// evidence from current quiet routes without scanning quiet rows, leaking
    /// retired routes, retaining rolled-back writes, or succeeding on closed
    /// handles.
    pub fn recovery_relay_observed_caps(
        &self,
        units: &[(&TransportReconciliationRoute, &str)],
    ) -> StorageResult<BTreeMap<(String, bool), u32>> {
        let conn = self.lock()?;
        if units.is_empty() {
            return Ok(BTreeMap::new());
        }
        let data_version: i64 = conn
            .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
            .storage()?;
        let autocommit = conn.is_autocommit();
        let mut slot = self
            .recovery_caches
            .observed_caps
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut caps = BTreeMap::<(String, bool), u32>::new();
        if autocommit {
            let cache = match slot.as_mut() {
                Some(cached) if cached.data_version == data_version => {
                    let (current_mark, changed) = self
                        .recovery_fence_counters
                        .observed_cap_changed_units_since(cached.observed_cap_mark);
                    match changed {
                        Some(dirty) => {
                            for key in dirty {
                                cached.entries.remove(&key);
                            }
                        }
                        None => cached.entries.clear(),
                    }
                    cached.observed_cap_mark = current_mark;
                    cached
                }
                _ => {
                    let mark = self.recovery_fence_counters.observed_cap_mark();
                    slot.insert(ObservedCapsCache {
                        data_version,
                        observed_cap_mark: mark,
                        entries: BTreeMap::new(),
                    })
                }
            };
            let mut did_read = false;
            let mut pruned_for_call = false;
            for &(route, relay) in units {
                let key = (route.clone(), relay.to_owned());
                let cap = if let Some(&cap) = cache.entries.get(&key) {
                    cap
                } else {
                    did_read = true;
                    let cap = read_unit_observed_cap_tx(&conn, route, relay)?;
                    if cache.entries.len() >= OBSERVED_CAPS_CACHE_MAX_ENTRIES && !pruned_for_call {
                        let active: std::collections::BTreeSet<(
                            TransportReconciliationRoute,
                            String,
                        )> = units
                            .iter()
                            .map(|&(r, rel)| (r.clone(), rel.to_owned()))
                            .collect();
                        cache.entries.retain(|k, _| active.contains(k));
                        pruned_for_call = true;
                    }
                    if cache.entries.len() < OBSERVED_CAPS_CACHE_MAX_ENTRIES {
                        cache.entries.insert(key, cap);
                    }
                    cap
                };
                if let Some(cap) = cap {
                    let is_inbox = matches!(route, TransportReconciliationRoute::Inbox);
                    caps.entry((relay.to_owned(), is_inbox))
                        .and_modify(|max| *max = (*max).max(cap))
                        .or_insert(cap);
                }
            }
            if did_read {
                let post_data_version: i64 = conn
                    .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
                    .storage()?;
                if post_data_version != data_version {
                    *slot = None;
                    caps.clear();
                    let tx = conn.unchecked_transaction().storage()?;
                    for &(route, relay) in units {
                        if let Some(cap) = read_unit_observed_cap_tx(&tx, route, relay)? {
                            let is_inbox = matches!(route, TransportReconciliationRoute::Inbox);
                            caps.entry((relay.to_owned(), is_inbox))
                                .and_modify(|max| *max = (*max).max(cap))
                                .or_insert(cap);
                        }
                    }
                    tx.commit().storage()?;
                }
            }
            return Ok(caps);
        }
        // Inside an explicit transaction: never publish uncommitted reads into
        // the per-connection cache. Drop stale cache if another connection
        // already committed (`data_version` moved), and reuse only confirmed
        // non-dirty entries while reading dirty/uncached units directly from
        // `conn`.
        if slot
            .as_ref()
            .is_some_and(|cached| cached.data_version != data_version)
        {
            *slot = None;
        }
        let dirty_set: Option<BTreeSet<(TransportReconciliationRoute, String)>> =
            slot.as_ref().and_then(|cached| {
                let shared_dirty = self
                    .recovery_fence_counters
                    .observed_cap_changed_units_since(cached.observed_cap_mark)
                    .1?;
                let pending_dirty = self.recovery_invalidations.pending_observed_cap_units()?;
                Some(shared_dirty.into_iter().chain(pending_dirty).collect())
            });
        let mut did_read = false;
        for &(route, relay) in units {
            let key = (route.clone(), relay.to_owned());
            let cap = match (slot.as_ref(), dirty_set.as_ref()) {
                (Some(cached), Some(dirty)) if !dirty.contains(&key) => {
                    if let Some(&cap) = cached.entries.get(&key) {
                        cap
                    } else {
                        did_read = true;
                        read_unit_observed_cap_tx(&conn, route, relay)?
                    }
                }
                _ => {
                    did_read = true;
                    read_unit_observed_cap_tx(&conn, route, relay)?
                }
            };
            if let Some(cap) = cap {
                let is_inbox = matches!(route, TransportReconciliationRoute::Inbox);
                caps.entry((relay.to_owned(), is_inbox))
                    .and_modify(|max| *max = (*max).max(cap))
                    .or_insert(cap);
            }
        }
        if did_read {
            let post_data_version: i64 = conn
                .query_row_cached("PRAGMA data_version", [], |row| row.get(0))
                .storage()?;
            if post_data_version != data_version {
                *slot = None;
                caps.clear();
                for &(route, relay) in units {
                    if let Some(cap) = read_unit_observed_cap_tx(&conn, route, relay)? {
                        let is_inbox = matches!(route, TransportReconciliationRoute::Inbox);
                        caps.entry((relay.to_owned(), is_inbox))
                            .and_modify(|max| *max = (*max).max(cap))
                            .or_insert(cap);
                    }
                }
            }
        }
        Ok(caps)
    }

    /// Remember the sweep's slice width and the cap it observed on this unit.
    pub fn record_recovery_unit_slicing(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        slice_width_seconds: u64,
        observed_cap: Option<u32>,
    ) -> StorageResult<()> {
        if slice_width_seconds == 0 || observed_cap == Some(0) {
            return Err(invalid());
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            ensure_unit_tx(&conn, route, relay, None)?;
            let (kind, id) = route.storage_key();
            conn.execute_cached(
                "UPDATE account_recovery_units SET slice_width_seconds = ?4, observed_cap = ?5
                 WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                params![
                    kind,
                    id,
                    relay,
                    integer(slice_width_seconds)?,
                    observed_cap.map(i64::from)
                ],
            )
            .storage()?;
            Ok(())
        })
    }

    /// Record a re-check pass's progress, if its revision is still
    /// `revision`: a request that made the pass due since the quantum began
    /// wins, and the pass runs again.
    ///
    /// - A partial pass (`complete == false`) records `position_seconds`; if
    ///   it started from the window floor (`position_seconds IS NULL`, such as
    ///   an overdue periodic full pass), it clears
    ///   `recheck_completed_at_seconds` so subsequent completion advances the
    ///   full-pass timestamp; if it was already scoped
    ///   (`position_seconds IS NOT NULL`), it preserves
    ///   `recheck_completed_at_seconds`.
    /// - A completed pass (`complete == true`) clears `position_seconds`. If
    ///   it was a scoped pass (`position_seconds IS NOT NULL` and
    ///   `recheck_completed_at_seconds IS NOT NULL`), it preserves the prior
    ///   full-pass completion timestamp so repeated scoped passes never
    ///   postpone the next full periodic pass; otherwise it stamps
    ///   `recheck_completed_at_seconds = now_seconds`.
    ///
    /// Returns whether it recorded anything.
    pub fn record_recovery_recheck(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        revision: u64,
        position_seconds: u64,
        complete: bool,
        now_seconds: u64,
    ) -> StorageResult<bool> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            ensure_unit_tx(&conn, route, relay, None)?;
            let (kind, id) = route.storage_key();
            let recorded = if complete {
                conn.execute_cached(
                    "UPDATE account_recovery_units SET
                      recheck_completed_at_seconds = CASE
                        WHEN recheck_position_seconds IS NOT NULL
                         AND recheck_completed_at_seconds IS NOT NULL
                        THEN recheck_completed_at_seconds
                        ELSE ?4 END,
                      recheck_position_seconds = NULL
                     WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3
                     AND recheck_revision = ?5",
                    params![kind, id, relay, integer(now_seconds)?, integer(revision)?],
                )
                .storage()?
            } else {
                conn.execute_cached(
                    "UPDATE account_recovery_units SET
                      recheck_completed_at_seconds = CASE
                        WHEN recheck_position_seconds IS NULL THEN NULL
                        ELSE recheck_completed_at_seconds END,
                      recheck_position_seconds = ?4
                     WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3
                     AND recheck_revision = ?5",
                    params![
                        kind,
                        id,
                        relay,
                        integer(position_seconds)?,
                        integer(revision)?
                    ],
                )
                .storage()?
            };
            Ok(recorded > 0)
        })
    }

    /// Seed initial `recheck_completed_at_seconds = Some(now_seconds)` baselines
    /// for newly observed `(route, relay)` units (such as `LiveBoundary`-only
    /// pairs with no unit row yet) using batched `INSERT OR IGNORE` inside one
    /// transaction. Existing rows (whether `recheck_completed_at_seconds` is
    /// `NULL` or already stamped) are never modified. Returns the number of
    /// newly inserted rows; empty `pairs` is a lock-free no-op.
    pub fn seed_recovery_recheck_baselines(
        &self,
        pairs: &[(&TransportReconciliationRoute, &str)],
        now_seconds: u64,
    ) -> StorageResult<usize> {
        if pairs.is_empty() {
            return Ok(0);
        }
        if pairs.iter().any(|(_, relay)| relay.is_empty()) {
            return Err(invalid());
        }
        let now = integer(now_seconds)?;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            let mut inserted = 0usize;
            for &(route, relay) in pairs {
                let (kind, id) = route.storage_key();
                inserted += conn
                    .execute_cached(
                        "INSERT OR IGNORE INTO account_recovery_units
                         (route_kind, route_id, relay, recheck_completed_at_seconds)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![kind, id, relay, now],
                    )
                    .storage()?;
            }
            Ok(inserted)
        })
    }

    /// Ensure an `account_recovery_units` row exists for each `(route, relay)`
    /// pair with `recheck_completed_at_seconds = NULL` (explicitly due) before
    /// an explicit repair calls [`Self::rearm_all_recovery_units`] or before
    /// a re-check begins on an unseeded unit. Existing rows are never modified;
    /// empty `pairs` is a lock-free no-op.
    pub fn ensure_recovery_units_for_repair(
        &self,
        pairs: &[(&TransportReconciliationRoute, &str)],
    ) -> StorageResult<()> {
        if pairs.is_empty() {
            return Ok(());
        }
        if pairs.iter().any(|(_, relay)| relay.is_empty()) {
            return Err(invalid());
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for &(route, relay) in pairs {
                ensure_unit_tx(&conn, route, relay, None)?;
            }
            Ok(())
        })
    }

    /// Make the route's re-checks due now, from `from_seconds` when given and
    /// from the window floor otherwise. `relay` limits it to one relay's unit
    /// (creating its row with `recheck_completed_at_seconds = NULL` if it did
    /// not exist yet). A pass already due or running keeps whatever it would
    /// check below `from_seconds`, and a bounded `from_seconds` preserves
    /// `recheck_completed_at_seconds` so completing the scoped pass keeps the
    /// full-pass schedule intact. Each pass's revision is bumped, so a quantum
    /// already running records nothing over the request.
    pub fn make_recovery_recheck_due(
        &self,
        route: &TransportReconciliationRoute,
        relay: Option<&str>,
        from_seconds: Option<u64>,
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if let Some(relay) = relay {
                ensure_unit_tx(&conn, route, relay, None)?;
            }
            recheck_due_tx(&conn, Some(route), relay, from_seconds, None)
        })
    }

    /// One unit's state, if the runner has touched it.
    pub fn recovery_unit(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
    ) -> StorageResult<Option<RecoveryUnit>> {
        unit_tx(&*self.lock()?, route, relay)
    }

    /// Every unit the runner has touched.
    pub fn recovery_units(&self) -> StorageResult<Vec<RecoveryUnit>> {
        units_tx(&*self.lock()?, "", [])
    }

    /// Every fenced range, by unit and oldest first.
    pub fn recovery_unit_fences(&self) -> StorageResult<Vec<RecoveryUnitFence>> {
        self.lock()?
            .prepare_cached(
                "SELECT route_kind, route_id, relay, since_seconds, until_seconds
                 FROM account_recovery_unit_fences
                 ORDER BY route_kind, route_id, relay, since_seconds",
            )
            .storage()?
            .query_map([], |row| <(i64, Vec<u8>, String, i64, i64)>::try_from(row))
            .storage()?
            .map(|row| {
                let (kind, id, relay, since, until) = row.storage()?;
                Ok(RecoveryUnitFence {
                    route: route_from(kind, &id)?,
                    relay,
                    range: RecoveryCoverageRange {
                        since_seconds: i64_to_u64(since)?,
                        until_seconds: i64_to_u64(until)?,
                    },
                })
            })
            .collect()
    }

    /// Keyed variant of [`Self::recovery_unit_fences`] for small route subsets
    /// (such as paused held-frame surveys): seeks each route by its primary key
    /// prefix under one lock instead of scanning every quiet group's fences.
    pub fn recovery_unit_fences_for_routes(
        &self,
        routes: &[TransportReconciliationRoute],
    ) -> StorageResult<Vec<RecoveryUnitFence>> {
        if routes.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT relay, since_seconds, until_seconds
                 FROM account_recovery_unit_fences
                 WHERE route_kind = ?1 AND route_id = ?2
                 ORDER BY relay, since_seconds",
            )
            .storage()?;
        let mut out = Vec::new();
        for route in routes {
            let (kind, id) = route.storage_key();
            let rows = stmt
                .query_map(params![kind, id], |row| <(String, i64, i64)>::try_from(row))
                .storage()?;
            for row in rows {
                let (relay, since, until) = row.storage()?;
                out.push(RecoveryUnitFence {
                    route: route.clone(),
                    relay,
                    range: RecoveryCoverageRange {
                        since_seconds: i64_to_u64(since)?,
                        until_seconds: i64_to_u64(until)?,
                    },
                });
            }
        }
        Ok(out)
    }

    /// A unit's parked and retired spans, oldest first.
    pub fn recovery_unit_spans(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
    ) -> StorageResult<Vec<RecoveryUnitSpan>> {
        let conn = self.lock()?;
        let mut spans = spans_tx(&conn, route, relay, PARKED_SPAN)?;
        spans.extend(spans_tx(&conn, route, relay, RETIRED_SPAN)?);
        spans.sort_by_key(|span| span.range);
        Ok(spans)
    }

    /// One relay's health, if the runner has touched it.
    pub fn recovery_relay_health(&self, relay: &str) -> StorageResult<Option<RecoveryRelayHealth>> {
        type Row = (
            i64,
            i64,
            Option<i64>,
            Option<i64>,
            i64,
            Option<i64>,
            i64,
            Option<i64>,
        );
        let row: Option<Row> = self
            .lock()?
            .query_row_cached(
                "SELECT unreachable_streak, cooldown_step, cooldown_since_seconds,
                 cooldown_until_seconds, caps_known, caps_max_limit, caps_negentropy,
                 caps_fetched_at_seconds FROM account_recovery_relays WHERE relay = ?1",
                [relay],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                    ))
                },
            )
            .optional()
            .storage()?;
        let Some((streak, step, since, until, known, max_limit, negentropy, fetched)) = row else {
            return Ok(None);
        };
        Ok(Some(RecoveryRelayHealth {
            relay: relay.to_owned(),
            unreachable_streak: count(streak)?,
            cooldown_step: count(step)?,
            cooldown: match (since, until) {
                (Some(since), Some(until)) => Some((i64_to_u64(since)?, i64_to_u64(until)?)),
                _ => None,
            },
            caps: caps(known, max_limit, negentropy)?,
            caps_fetched_at_seconds: optional(fetched)?,
        }))
    }

    /// Attempts and fetched event bytes in the rolling hour ending now.
    pub fn recovery_account_usage(&self, now_seconds: u64) -> StorageResult<RecoveryAccountUsage> {
        let rows = budget_rows_tx(&*self.lock()?, now_seconds)?;
        Ok(rows.into_iter().fold(
            RecoveryAccountUsage::default(),
            |usage, (_, attempts, bytes)| RecoveryAccountUsage {
                attempts: usage.attempts.saturating_add(attempts),
                event_bytes: usage.event_bytes.saturating_add(bytes),
            },
        ))
    }

    /// When the account breaker lets the runner go again: `None` while the
    /// rolling hour is under both caps, otherwise the time enough of it has
    /// rolled off, or `u64::MAX` when a cap is zero.
    pub fn recovery_account_paused_until(
        &self,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<Option<u64>> {
        let rows = budget_rows_tx(&*self.lock()?, now_seconds)?;
        Ok(paused_until_for_budget_rows(
            &rows,
            policy.max_attempts_per_hour,
            policy.max_event_bytes_per_hour,
        ))
    }

    /// Clear all durable per-route slow pacing and rolling-hour route budget
    /// rows in one transaction without touching the account-wide budget. Called
    /// when an explicit repair finishes so repair traffic never leaves
    /// background groups paused afterward.
    pub fn clear_recovery_route_pacing_and_budget(&self) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached("DELETE FROM account_recovery_route_pacing", [])
                .storage()?;
            conn.execute_cached("DELETE FROM account_recovery_route_budget", [])
                .storage()?;
            Ok(())
        })
    }

    /// Clear durable per-route slow pacing and rolling-hour route budget rows
    /// only for `routes` (ignoring `Inbox`), leaving unrelated groups' route
    /// pacing/budgets and the account-wide budget intact (mdk#2283).
    pub fn clear_recovery_route_pacing_and_budget_for_routes(
        &self,
        routes: &[TransportReconciliationRoute],
    ) -> StorageResult<()> {
        if routes
            .iter()
            .all(|route| matches!(route, TransportReconciliationRoute::Inbox))
        {
            return Ok(());
        }
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            for route in routes {
                if matches!(route, TransportReconciliationRoute::Inbox) {
                    continue;
                }
                let (kind, id) = route.storage_key();
                conn.execute_cached(
                    "DELETE FROM account_recovery_route_pacing
                     WHERE route_kind = ?1 AND route_id = ?2",
                    params![kind, id],
                )
                .storage()?;
                conn.execute_cached(
                    "DELETE FROM account_recovery_route_budget
                     WHERE route_kind = ?1 AND route_id = ?2",
                    params![kind, id],
                )
                .storage()?;
            }
            Ok(())
        })
    }

    /// Charge fetched wire bytes from one multi-`#h` batch request to the
    /// account's rolling hour once (`total_account_bytes`) and to each
    /// participating group route's rolling hour (`route_bytes`, `Inbox` exempt)
    /// in a single transaction.
    ///
    /// Decouples batch wire-byte charging from per-route slice staging so
    /// proven batches retain the exact single account total even if one
    /// sibling's subsequent stage/settle transaction fails, and capped/saturated
    /// fallback batches attribute their wire bytes to the contributing routes
    /// instead of blaming primary route A's route quota.
    pub fn charge_recovery_batch_bytes(
        &self,
        total_account_bytes: u64,
        route_bytes: &[(&TransportReconciliationRoute, u64)],
        now_seconds: u64,
    ) -> StorageResult<()> {
        let has_route_bytes = route_bytes.iter().any(|(route, bytes)| {
            !matches!(route, TransportReconciliationRoute::Inbox) && *bytes > 0
        });
        if total_account_bytes == 0 && !has_route_bytes {
            return Ok(());
        }
        let minute = now_seconds / 60;
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            if total_account_bytes > 0 {
                budget_add_tx(&conn, minute, 0, total_account_bytes)?;
            }
            for &(route, bytes) in route_bytes {
                if bytes > 0 {
                    route_budget_add_tx(&conn, route, minute, 0, bytes)?;
                }
            }
            Ok(())
        })
    }

    /// Attempts and fetched event bytes spent by one route in the rolling hour
    /// ending now. `Inbox` is exempt and always reports zero.
    #[cfg(test)]
    pub(crate) fn recovery_route_usage(
        &self,
        route: &TransportReconciliationRoute,
        now_seconds: u64,
    ) -> StorageResult<RecoveryAccountUsage> {
        if matches!(route, TransportReconciliationRoute::Inbox) {
            return Ok(RecoveryAccountUsage::default());
        }
        let (kind, id) = route.storage_key();
        let first = integer(now_seconds.saturating_sub(BUDGET_WINDOW_SECS) / 60)?;
        let (attempts, bytes): (i64, i64) = self
            .lock()?
            .query_row_cached(
                "SELECT COALESCE(SUM(attempts), 0), COALESCE(SUM(event_bytes), 0)
                 FROM account_recovery_route_budget
                 WHERE route_kind = ?1 AND route_id = ?2 AND minute >= ?3",
                params![kind, id, first],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .storage()?;
        Ok(RecoveryAccountUsage {
            attempts: i64_to_u64(attempts)?,
            event_bytes: i64_to_u64(bytes)?,
        })
    }

    /// Durable slow-route pacing and rolling-hour route pause deadline for one
    /// route. `Inbox` is exempt and always returns default (eligible now).
    pub fn recovery_route_schedule(
        &self,
        route: &TransportReconciliationRoute,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<RecoveryRouteSchedule> {
        if matches!(route, TransportReconciliationRoute::Inbox) {
            return Ok(RecoveryRouteSchedule::default());
        }
        route_schedule_tx(&*self.lock()?, route, policy, now_seconds)
    }

    /// Bulk-read durable slow-route pacing and rolling-hour route pause
    /// deadlines for every group route in constant SQLite statements (2
    /// statements regardless of route count). `Inbox` routes are exempt and
    /// omitted from the map; a group route absent from the map has default
    /// pacing and zero rolling-hour usage (callers should still treat a zero
    /// route cap as paused until `u64::MAX`).
    pub fn recovery_route_schedules(
        &self,
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<BTreeMap<TransportReconciliationRoute, RecoveryRouteSchedule>> {
        let conn = self.lock()?;
        let mut schedules: BTreeMap<TransportReconciliationRoute, RecoveryRouteSchedule> =
            BTreeMap::new();
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT route_kind, route_id, slow_streak, backoff_step,
                            next_attempt_at_seconds
                     FROM account_recovery_route_pacing
                     WHERE route_kind = 1",
                )
                .storage()?;
            let mut rows = stmt.query([]).storage()?;
            while let Some(row) = rows.next().storage()? {
                let kind: i64 = row.get(0).storage()?;
                let id = row.get_ref(1).storage()?.as_blob().map_err(|_| invalid())?;
                let route = route_from(kind, id)?;
                let pacing = RecoveryRoutePacing {
                    slow_streak: count(row.get::<_, i64>(2).storage()?)?,
                    backoff_step: count(row.get::<_, i64>(3).storage()?)?,
                    next_attempt_at_seconds: i64_to_u64(row.get::<_, i64>(4).storage()?)?,
                };
                schedules.entry(route).or_default().pacing = pacing;
            }
        }
        let first = integer(now_seconds.saturating_sub(BUDGET_WINDOW_SECS) / 60)?;
        {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT route_kind, route_id, minute, attempts, event_bytes
                     FROM account_recovery_route_budget
                     WHERE route_kind = 1 AND minute >= ?1
                     ORDER BY route_kind, route_id, minute",
                )
                .storage()?;
            let mut rows = stmt.query([first]).storage()?;
            let mut current_route: Option<TransportReconciliationRoute> = None;
            let mut current_buckets: Vec<(u64, u64, u64)> = Vec::new();
            let mut flush = |route, buckets: &mut Vec<(u64, u64, u64)>| {
                let paused = paused_until_for_budget_rows(
                    buckets,
                    policy.max_route_attempts_per_hour,
                    policy.max_route_event_bytes_per_hour,
                );
                buckets.clear();
                if let Some(until) = paused {
                    schedules.entry(route).or_default().paused_until_seconds = Some(until);
                }
            };
            while let Some(row) = rows.next().storage()? {
                let kind: i64 = row.get(0).storage()?;
                let id = row.get_ref(1).storage()?.as_blob().map_err(|_| invalid())?;
                let route = route_from(kind, id)?;
                let bucket = (
                    i64_to_u64(row.get::<_, i64>(2).storage()?)?,
                    i64_to_u64(row.get::<_, i64>(3).storage()?)?,
                    i64_to_u64(row.get::<_, i64>(4).storage()?)?,
                );
                if current_route.as_ref() != Some(&route)
                    && let Some(previous) = current_route.replace(route)
                {
                    flush(previous, &mut current_buckets);
                }
                current_buckets.push(bucket);
            }
            if let Some(route) = current_route {
                flush(route, &mut current_buckets);
            }
        }
        Ok(schedules)
    }

    /// Keyed variant of [`Self::recovery_route_schedules`] for small route
    /// subsets (such as paused held-frame surveys): seeks each group route's
    /// pacing and hourly budget rows by primary key under one lock instead of
    /// scanning quiet routes' budget history.
    pub fn recovery_route_schedules_for_routes(
        &self,
        routes: &[TransportReconciliationRoute],
        policy: &RecoveryUnitPolicy,
        now_seconds: u64,
    ) -> StorageResult<BTreeMap<TransportReconciliationRoute, RecoveryRouteSchedule>> {
        if routes.is_empty() {
            return Ok(BTreeMap::new());
        }
        let conn = self.lock()?;
        let mut schedules = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for route in routes {
            if matches!(route, TransportReconciliationRoute::Inbox) || !seen.insert(route) {
                continue;
            }
            let schedule = route_schedule_tx(&conn, route, policy, now_seconds)?;
            if schedule != RecoveryRouteSchedule::default() {
                schedules.insert(route.clone(), schedule);
            }
        }
        Ok(schedules)
    }

    /// Every route with a broken unit. Its revision is the newest among their
    /// parks and the route's remainder.
    pub fn parked_recovery_routes(&self) -> StorageResult<Vec<RecoveryParkedRoute>> {
        let conn = self.lock()?;
        let units = units_tx(&conn, "WHERE state = 1", [])?;
        let mut routes: Vec<RecoveryParkedRoute> = Vec::new();
        for unit in units {
            let park = unit.park.ok_or_else(invalid)?;
            match routes.last_mut() {
                Some(last) if last.route == unit.route => {
                    last.revision = last.revision.max(park.revision);
                    last.parked_at_seconds = last.parked_at_seconds.min(park.parked_at_seconds);
                    last.relays.push(unit.relay);
                }
                _ => routes.push(RecoveryParkedRoute {
                    route: unit.route,
                    revision: park.revision,
                    parked_at_seconds: park.parked_at_seconds,
                    relays: vec![unit.relay],
                }),
            }
        }
        for parked in &mut routes {
            if let Some(revision) = remainder_revision_tx(&conn, &parked.route)? {
                parked.revision = parked.revision.max(revision);
            }
        }
        Ok(routes)
    }

    /// Every route's parked remainder, by route.
    pub fn recovery_coverage_remainders(&self) -> StorageResult<Vec<RecoveryRouteRemainder>> {
        let conn = self.lock()?;
        let rows = crate::app::query_rows::<(i64, Vec<u8>, i64, i64, i64, i64)>(
            &conn,
            "SELECT route_kind, route_id, since_seconds, until_seconds, park_revision,
                 parked_at_seconds FROM account_recovery_coverage_remainders
                 ORDER BY route_kind, route_id",
            [],
            |row| row.try_into(),
        )?;
        rows.into_iter()
            .map(|(kind, id, since, until, revision, parked_at)| {
                Ok(RecoveryRouteRemainder {
                    route: route_from(kind, &id)?,
                    range: RecoveryCoverageRange {
                        since_seconds: i64_to_u64(since)?,
                        until_seconds: i64_to_u64(until)?,
                    },
                    revision: i64_to_u64(revision)?,
                    parked_at_seconds: i64_to_u64(parked_at)?,
                })
            })
            .collect()
    }

    /// The unit's debt up to `until_seconds`: its route's goal minus what this
    /// relay covers, minus its retired spans, and minus its parked spans
    /// unless it holds a probe.
    pub fn recovery_unit_debt(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        until_seconds: u64,
    ) -> StorageResult<Vec<RecoveryCoverageRange>> {
        unit_debt_tx(&*self.lock()?, route, relay, until_seconds)
    }

    /// Keyed variant of [`Self::recovery_unit_debts`] for small scoped lookups
    /// (such as paused held-frame surveys): reads each unit via indexed
    /// `(route, relay)` queries under one lock instead of scanning the full
    /// account ledger.
    pub fn recovery_unit_debts_keyed(
        &self,
        units: &[(&TransportReconciliationRoute, &str, u64)],
    ) -> StorageResult<Vec<(Vec<RecoveryCoverageRange>, Option<RecoveryUnit>)>> {
        if units.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut out = Vec::with_capacity(units.len());
        for &(route, relay, until_seconds) in units {
            let unit = unit_tx(&conn, route, relay)?;
            let probing = unit.as_ref().is_some_and(|u| u.probe);
            let debt = match route_goal_tx(&conn, route)?.filter(|goal| *goal <= until_seconds) {
                Some(goal) => debt_from_goal_tx(&conn, route, relay, goal, until_seconds, probing)?,
                None => Vec::new(),
            };
            out.push((debt, unit));
        }
        Ok(out)
    }

    /// Each `(route, relay, until_seconds)` unit's debt, as
    /// [`Self::recovery_unit_debt`] reads it, with its state (`None` when the
    /// runner has not touched it), in order and from one look at the ledger.
    pub fn recovery_unit_debts(
        &self,
        units: &[(&TransportReconciliationRoute, &str, u64)],
    ) -> StorageResult<Vec<(Vec<RecoveryCoverageRange>, Option<RecoveryUnit>)>> {
        let conn = self.lock()?;
        if units.is_empty() {
            return Ok(Vec::new());
        }
        let (route_slots, unit_slots, request_slots) =
            index_bulk_units(units.iter().map(|&(route, relay, _)| (route, relay)));

        let mut goals: Vec<Option<u64>> = vec![None; route_slots.len()];
        read_route_seconds(
            &conn,
            "SELECT route_kind, route_id, since_seconds
                     FROM account_recovery_coverage_goals",
            &route_slots,
            |slot, since| goals[slot] = Some(since),
        )?;

        let mut unit_rows: Vec<Option<RecoveryUnit>> = vec![None; unit_slots.len()];
        {
            let mut stmt = conn
                .prepare_cached(&format!(
                    "SELECT {UNIT_COLUMNS} FROM account_recovery_units"
                ))
                .storage()?;
            let mut rows = stmt.query([]).storage()?;
            while let Some(row) = rows.next().storage()? {
                if let Some(slot) = row_unit_slot(row, &unit_slots)? {
                    unit_rows[slot] = Some(unit_from_row(row).storage()?.decode()?);
                }
            }
        }

        let mut needs_debt = vec![false; unit_slots.len()];
        let mut any_needs_debt = false;
        for (&(route_slot, unit_slot), &(_, _, until_seconds)) in
            request_slots.iter().zip(units.iter())
        {
            if goals[route_slot].is_some_and(|goal| goal <= until_seconds) {
                needs_debt[unit_slot] = true;
                any_needs_debt = true;
            }
        }

        let mut taken: Vec<Vec<RecoveryCoverageRange>> = vec![Vec::new(); unit_slots.len()];
        if any_needs_debt {
            read_unit_ranges(
                &conn,
                "SELECT route_kind, route_id, relay, since_seconds, until_seconds
                         FROM account_recovery_coverage",
                [],
                &unit_slots,
                &needs_debt,
                &mut taken,
            )?;

            {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT route_kind, route_id, relay, kind, since_seconds, until_seconds,
                                reason
                         FROM account_recovery_unit_spans",
                    )
                    .storage()?;
                let mut rows = stmt.query([]).storage()?;
                while let Some(row) = rows.next().storage()? {
                    if let Some(slot) = row_unit_slot(row, &unit_slots)?
                        && needs_debt[slot]
                    {
                        let span_kind: i64 = row.get(3).storage()?;
                        let include = match span_kind {
                            RETIRED_SPAN => true,
                            PARKED_SPAN => !unit_rows[slot].as_ref().is_some_and(|unit| unit.probe),
                            _ => return Err(invalid()),
                        };
                        if include {
                            if let Some(reason) = row.get::<_, Option<i64>>(6).storage()? {
                                retirement(reason)?;
                            }
                            taken[slot].push(RecoveryCoverageRange {
                                since_seconds: i64_to_u64(row.get::<_, i64>(4).storage()?)?,
                                until_seconds: i64_to_u64(row.get::<_, i64>(5).storage()?)?,
                            });
                        }
                    }
                }
            }

            merge_unit_ranges(&mut taken);
        }

        Ok(request_slots
            .into_iter()
            .zip(units.iter())
            .map(|((route_slot, unit_slot), &(_, _, until_seconds))| {
                let debt = match goals[route_slot].filter(|goal| *goal <= until_seconds) {
                    Some(goal) => subtract(
                        RecoveryCoverageRange {
                            since_seconds: goal,
                            until_seconds,
                        },
                        &taken[unit_slot],
                    ),
                    None => Vec::new(),
                };
                (debt, unit_rows[unit_slot].clone())
            })
            .collect())
    }

    /// For each `(route, relay, since_seconds, until_seconds)` unit, the count
    /// of seconds covered or retired (excluding `BeforeThisCopy`, which belongs
    /// to a prior copy before rejoin) in `[since_seconds, until_seconds]` at or
    /// above the route's clamped rejoin copy floor, in order and from one look
    /// at the ledger. Parked spans are excluded.
    pub fn recovery_recheck_owed_seconds(
        &self,
        units: &[(&TransportReconciliationRoute, &str, u64, u64)],
    ) -> StorageResult<Vec<u64>> {
        if units.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let (route_slots, unit_slots, request_slots) =
            index_bulk_units(units.iter().map(|&(route, relay, _, _)| (route, relay)));

        let mut copy_floors: Vec<u64> = vec![0; route_slots.len()];
        read_route_seconds(
            &conn,
            "SELECT routes.route_kind, routes.route_id, MAX(copies.floor_seconds)
                     FROM account_recovery_copy_routes AS routes
                     JOIN account_recovery_copies AS copies ON copies.group_id = routes.group_id
                     WHERE copies.floor_seconds IS NOT NULL
                     GROUP BY routes.route_kind, routes.route_id",
            &route_slots,
            |slot, floor| copy_floors[slot] = floor,
        )?;

        let mut windows: Vec<Option<(u64, u64)>> = Vec::with_capacity(units.len());
        let mut active_units = vec![false; unit_slots.len()];
        let mut bounds: Option<(i64, i64)> = None;
        for (&(route_slot, unit_slot), &(_, _, since_seconds, until_seconds)) in
            request_slots.iter().zip(units.iter())
        {
            let clamped_since = since_seconds.max(copy_floors[route_slot]);
            if clamped_since > until_seconds {
                windows.push(None);
                continue;
            }
            let since_i64 = integer(clamped_since)?;
            let until_i64 = integer(until_seconds)?;
            active_units[unit_slot] = true;
            bounds = Some(match bounds {
                Some((min_s, max_u)) => (min_s.min(since_i64), max_u.max(until_i64)),
                None => (since_i64, until_i64),
            });
            windows.push(Some((clamped_since, until_seconds)));
        }
        let Some((min_since, max_until)) = bounds else {
            return Ok(vec![0; units.len()]);
        };

        let mut ranges_by_unit: Vec<Vec<RecoveryCoverageRange>> =
            vec![Vec::new(); unit_slots.len()];

        read_unit_ranges(
            &conn,
            "SELECT route_kind, route_id, relay, since_seconds, until_seconds
                     FROM account_recovery_coverage
                     WHERE since_seconds <= ?2 AND until_seconds >= ?1",
            params![min_since, max_until],
            &unit_slots,
            &active_units,
            &mut ranges_by_unit,
        )?;
        read_unit_ranges(
            &conn,
            "SELECT route_kind, route_id, relay, since_seconds, until_seconds
                     FROM account_recovery_unit_spans
                     WHERE kind = ?1
                       AND (reason IS NULL OR reason != ?2)
                       AND since_seconds <= ?4 AND until_seconds >= ?3",
            params![
                RETIRED_SPAN,
                retirement_code(RecoverySpanRetirement::BeforeThisCopy),
                min_since,
                max_until,
            ],
            &unit_slots,
            &active_units,
            &mut ranges_by_unit,
        )?;
        merge_unit_ranges(&mut ranges_by_unit);

        Ok(request_slots
            .into_iter()
            .zip(windows)
            .map(|((_, unit_slot), window)| {
                let Some((since_seconds, until_seconds)) = window else {
                    return 0;
                };
                ranges_by_unit[unit_slot]
                    .iter()
                    .filter_map(|range| {
                        let from = range.since_seconds.max(since_seconds);
                        let to = range.until_seconds.min(until_seconds);
                        (from <= to).then(|| to - from + 1)
                    })
                    .fold(0u64, u64::saturating_add)
            })
            .collect())
    }

    /// Where a sweep of `[since, until]` on this relay resumes: the first
    /// second in it the ledger does not cover there, or `None` when it is all
    /// covered.
    pub fn recovery_unit_cursor(
        &self,
        route: &TransportReconciliationRoute,
        relay: &str,
        since_seconds: u64,
        until_seconds: u64,
    ) -> StorageResult<Option<u64>> {
        if since_seconds > until_seconds {
            return Ok(None);
        }
        let covered = relay_covered_tx(&*self.lock()?, route, relay)?;
        Ok(subtract_all(
            &[RecoveryCoverageRange {
                since_seconds,
                until_seconds,
            }],
            &covered,
        )
        .first()
        .map(|range| range.since_seconds))
    }
}

#[cfg(test)]
impl SqliteAppStorage {
    /// Test support: what the upgrade conversion leaves of a park the old
    /// owner's user dismissed ([`retire_converted_ranges_tx`]): each broken
    /// unit of `route` retired with a fresh budget, its parked spans retired
    /// as dismissed, and no remainder (conversion drops them all).
    pub(crate) fn retire_route_park_as_converted(&self, route: &TransportReconciliationRoute) {
        self.connection
            .with_transaction(|| {
                let conn = self.lock()?;
                let (kind, id) = route.storage_key();
                conn.execute_cached(
                    "DELETE FROM account_recovery_coverage_remainders
                     WHERE route_kind = ?1 AND route_id = ?2",
                    params![kind, id],
                )
                .storage()?;
                for unit in units_tx(
                    &conn,
                    "WHERE state = 1 AND route_kind = ?1 AND route_id = ?2",
                    params![kind, id],
                )? {
                    let parked = spans_tx(&conn, route, &unit.relay, PARKED_SPAN)?
                        .iter()
                        .map(|span| span.range)
                        .collect::<Vec<_>>();
                    rearm_tx(&conn, route, &unit.relay)?;
                    retire_converted_ranges_tx(&conn, route, &unit.relay, &parked)?;
                }
                Ok::<_, cgka_traits::storage::StorageError>(())
            })
            .unwrap();
    }
}

type BulkRouteSlots<'a> = HashMap<(i64, &'a [u8]), usize>;
type BulkUnitSlots<'a> = HashMap<((i64, &'a [u8]), &'a str), usize>;

fn index_bulk_units<'a>(
    keys: impl ExactSizeIterator<Item = (&'a TransportReconciliationRoute, &'a str)>,
) -> (BulkRouteSlots<'a>, BulkUnitSlots<'a>, Vec<(usize, usize)>) {
    let cap = keys.len();
    let mut route_slots: BulkRouteSlots<'a> = HashMap::with_capacity(cap);
    let mut unit_slots: BulkUnitSlots<'a> = HashMap::with_capacity(cap);
    let mut request_slots = Vec::with_capacity(cap);
    for (route, relay) in keys {
        let route_key = route.storage_key();
        let next_route = route_slots.len();
        let route_slot = *route_slots.entry(route_key).or_insert(next_route);
        let next_unit = unit_slots.len();
        let unit_slot = *unit_slots.entry((route_key, relay)).or_insert(next_unit);
        request_slots.push((route_slot, unit_slot));
    }
    (route_slots, unit_slots, request_slots)
}

fn read_route_seconds(
    conn: &Connection,
    sql: &str,
    slots: &BulkRouteSlots<'_>,
    mut set: impl FnMut(usize, u64),
) -> StorageResult<()> {
    let mut stmt = conn.prepare_cached(sql).storage()?;
    let mut rows = stmt.query([]).storage()?;
    while let Some(row) = rows.next().storage()? {
        let kind: i64 = row.get(0).storage()?;
        let id = row.get_ref(1).storage()?.as_blob().map_err(|_| invalid())?;
        if let Some(&slot) = slots.get(&(kind, id)) {
            set(slot, i64_to_u64(row.get(2).storage()?)?);
        }
    }
    Ok(())
}

fn read_unit_ranges(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    slots: &BulkUnitSlots<'_>,
    active: &[bool],
    ranges: &mut [Vec<RecoveryCoverageRange>],
) -> StorageResult<()> {
    let mut stmt = conn.prepare_cached(sql).storage()?;
    let mut rows = stmt.query(params).storage()?;
    while let Some(row) = rows.next().storage()? {
        if let Some(slot) = row_unit_slot(row, slots)?
            && active[slot]
        {
            ranges[slot].push(RecoveryCoverageRange {
                since_seconds: i64_to_u64(row.get(3).storage()?)?,
                until_seconds: i64_to_u64(row.get(4).storage()?)?,
            });
        }
    }
    Ok(())
}

fn merge_unit_ranges(units: &mut [Vec<RecoveryCoverageRange>]) {
    for ranges in units {
        if ranges.len() > 1 {
            *ranges = union(std::mem::take(ranges));
        }
    }
}

fn row_unit_slot(
    row: &rusqlite::Row<'_>,
    unit_slots: &BulkUnitSlots<'_>,
) -> StorageResult<Option<usize>> {
    let kind: i64 = row.get(0).storage()?;
    let id = row.get_ref(1).storage()?.as_blob().map_err(|_| invalid())?;
    let relay = row.get_ref(2).storage()?.as_str().map_err(|_| invalid())?;
    Ok(unit_slots.get(&((kind, id), relay)).copied())
}

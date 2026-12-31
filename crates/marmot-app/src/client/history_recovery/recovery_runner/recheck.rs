//! Re-check units (decision 5 of mdk#2660's phase 4 plan): one resumable
//! pass per (route, required relay), the inbox's included, over the unit's
//! covered and retired ranges inside the route's complete inventory window,
//! by NIP-77 comparison with what the account holds there.
//!
//! - The window is `transport_reconciliation_inventory_since` /
//!   `transport_reconciliation_inventory_in_range`'s: the retention
//!   window, raised past whatever the inventory compacted away. Automatic
//!   late-publication repair is guaranteed only inside it, as for the
//!   comparison job. Below its floor the account's held set is incomplete,
//!   so a comparison would fetch what the account holds; nothing there is
//!   periodically re-checked. Epoch-gap return visits are [`super::epoch_gap`].
//!
//! - Only a required relay whose recorded caps show NIP-77 is re-checked. A
//!   cap-only relay's count proofs cannot re-check anything (decision 2), and
//!   a best-effort relay is never re-checked.
//! - A pass falls due 24 h after the last full one (or after a fresh unit's
//!   initial catch-up / one-shot baseline seeding), and at once when its state
//!   says so: explicit repair (`rearm_all_recovery_units`), an explicit
//!   `make_recovery_recheck_due` call, or a relay that answers after a cooldown
//!   longer than an hour (storage makes its re-checks due from
//!   `cooldown_since - skew` in the write that ends the cooldown while
//!   preserving the full-pass deadline, or promotes directly to a full pass
//!   when already overdue). Epoch-gap return visits recover through their own
//!   debt sweep ([`super::epoch_gap`]).
//! - The runner picks one only when no debt unit is eligible (`select::pick`).
//! - Each quantum resumes where the pass got to, and settlement records where
//!   that now is. A failed or cut quantum un-covers nothing: the pass resumes
//!   from its position, held back in memory while it moves nowhere.
//! - What a re-check finds inside a range covered when planned arrived late:
//!   it is staged as any fetched history is, and counted in the runner's
//!   aggregate late-findings count. So a re-check waits while its relay is at
//!   a staging bound, with no exemption at the frontier it never moves, and
//!   while admission cannot drain its group ([`super::admission`]).
//!
//! A re-check never touches the unit's retry state
//! (`settle_recovery_recheck`): its ranges are not debt.

use std::collections::{BTreeMap, BTreeSet};

use cgka_traits::storage::StorageResult;
use storage_sqlite::{
    RecoveryCoverageProof, RecoveryCoverageRange, RecoveryRecheckPass, RecoveryRoutePacingUpdate,
    RecoveryRouteSchedule, RecoverySpanRetirement, RecoveryStagedSlice, RecoveryUnit,
    RecoveryUnitOutcome, SqliteAppStorage, TRANSPORT_RECONCILIATION_RETENTION_SECS,
    TransportReconciliationRoute,
};
use transport_nostr_adapter::compare::CompareEnd;
use transport_nostr_adapter::sweep::{RelayCaps, SweepEnd, SweepRange};

use super::admission::{Admission, Stalled};
use super::compare::{CompareFacts, ComparePlan, local_items, recorded_caps};
use super::quantum::{QuantumReport, classify};
use super::select::{Candidate, RelaySurveyHealth, relay_health, route_pacing_for, suspended};
use super::{
    DebtTurn, RecoveryRunnerPolicy, RunnerRoute, SettlementEscalation, UnitKey, WorkerTurn,
    fetch_route, recovery_caps,
};

/// One re-check quantum's plan. Not `Debug`: it carries its unit.
pub(super) struct RecheckPlan {
    pub(super) compare: ComparePlan,
    /// The pass as the begin turn read it. Settlement records progress only
    /// under its revision: a pass made due during the quantum (an epoch gap,
    /// explicit repair, a long cooldown) runs again as requested.
    pub(super) pass: RecoveryRecheckPass,
    /// Whether recording freshly read relay caps during `begin` re-armed any
    /// parked recovery units on this relay (mdk#5208).
    pub(super) caps_rearmed: bool,
}

/// What settling a re-check quantum did.
#[derive(Clone, Copy, Debug)]
pub(super) struct RecheckSettled {
    pub(super) outcome: RecoveryUnitOutcome,
    /// The pass finished.
    pub(super) complete: bool,
    /// The pass moved on: it finished or certified a window.
    pub(super) moved: bool,
    /// Whether settlement ended a durable relay cooldown spell or saw a
    /// `recheck_revision` mismatch, requiring cached re-check plans to
    /// re-survey immediately (mdk#5208).
    pub(super) invalidate_recheck_cache: bool,
    /// Relay failure/cooldown transitions observed inside the committed settle.
    pub(super) escalation: SettlementEscalation,
}

/// When the unit's pass falls due.
fn due_at(pass: RecoveryRecheckPass, policy: &RecoveryRunnerPolicy) -> u64 {
    match pass {
        // A pass that got somewhere resumes at once.
        RecoveryRecheckPass {
            position_seconds: Some(_),
            ..
        }
        | RecoveryRecheckPass {
            completed_at_seconds: None,
            ..
        } => 0,
        RecoveryRecheckPass {
            completed_at_seconds: Some(at),
            ..
        } => at.saturating_add(policy.unit.recheck_interval_seconds),
    }
}

/// Every re-check unit of the current routes, each with when its pass falls
/// due. A due pass with nothing left to check is left out. A unit of a group
/// admission cannot drain (`stalled`), or whose relay staging holds back, is
/// blocked: what a re-check finds is staged like any fetched history.
///
/// Outside explicit repair (`turn.repair_until.is_none()`), newly observed
/// `LiveBoundary`-only NIP-77 units that owe coverage (`owed_seconds > 0`) and
/// have no unit row yet are seeded once via `seed_recovery_recheck_baselines`
/// so their first periodic re-check defers by one full interval; steady-state
/// turns take zero SQLite write locks.
#[expect(
    clippy::too_many_arguments,
    reason = "turn, policy and stall state are separate survey inputs"
)]
pub(super) fn survey(
    turn: &DebtTurn<'_>,
    policy: &RecoveryRunnerPolicy,
    stalled: &Stalled,
    admission: &mut Admission<'_>,
    given_up_groups: &BTreeSet<Vec<u8>>,
    route_schedules: &BTreeMap<TransportReconciliationRoute, RecoveryRouteSchedule>,
    unit_states: &BTreeMap<UnitKey, RecoveryUnit>,
    relay_healths: &mut BTreeMap<String, RelaySurveyHealth>,
) -> StorageResult<Vec<Candidate>> {
    let app = turn.app;
    let now = turn.now;
    let mut caps = BTreeMap::new();
    let mut entries = Vec::new();
    let mut due_queries = Vec::new();
    for route in turn.routes {
        if route
            .group_id
            .as_deref()
            .is_some_and(|group_id| given_up_groups.contains(group_id))
        {
            continue;
        }
        for (relay, best_effort) in route.relays() {
            if best_effort {
                continue;
            }
            if !match caps.get(relay) {
                Some(compares) => *compares,
                None => {
                    let compares = recorded_caps(app, relay)?.is_some();
                    caps.insert(relay.to_owned(), compares);
                    compares
                }
            } {
                continue;
            }
            let key = UnitKey {
                route: route.route.clone(),
                relay: relay.to_owned(),
            };
            let unit = unit_states.get(&key);
            let pass = unit.map(|unit| unit.recheck).unwrap_or_default();
            let due = due_at(pass, policy);
            let position = start(turn, route, pass);
            let due_index = if due <= now {
                let index = due_queries.len();
                due_queries.push((&route.route, relay, position, turn.checked_until(route)));
                Some(index)
            } else {
                None
            };
            entries.push((route, key, unit, pass, due, position, due_index));
        }
    }
    let owed_seconds = app.recovery_recheck_owed_seconds(&due_queries)?;
    let mut unseeded_keys = BTreeSet::new();
    let mut unseeded_pairs: Vec<(&TransportReconciliationRoute, &str)> = Vec::new();
    if turn.repair_until.is_none() {
        for (route, key, unit, pass, _, _, due_index) in &entries {
            if unit.is_none()
                && !suspended(route)
                && pass.position_seconds.is_none()
                && due_index.is_some_and(|index| owed_seconds[index] > 0)
                && unseeded_keys.insert(key.clone())
            {
                unseeded_pairs.push((&route.route, key.relay.as_str()));
            }
        }
    }
    if !unseeded_pairs.is_empty() {
        app.seed_recovery_recheck_baselines(&unseeded_pairs, now)?;
    }
    let seeded_due = now.saturating_add(policy.unit.recheck_interval_seconds);
    let mut candidates = Vec::new();
    for (route, key, unit, pass, due, position, due_index) in entries {
        let (due, to_check) = if unseeded_keys.contains(&key) {
            (seeded_due, 0)
        } else {
            let to_check = match due_index {
                Some(index) => {
                    let seconds = owed_seconds[index];
                    if seconds == 0 && pass.position_seconds.is_none() {
                        continue;
                    }
                    seconds
                }
                None => 0,
            };
            (due, to_check)
        };
        let health = relay_health(app, relay_healths, &key.relay, &policy.unit, now)?;
        let held_back =
            stalled.holds(route) || admission.backpressured(&key, &policy.staging, false)?;
        let (route_demoted, route_due_at) = route_pacing_for(
            &route.route,
            route_schedules,
            &policy.unit,
            turn.repair_until.is_some() || route.window,
        );
        candidates.push(Candidate {
            key,
            group_id: route.group_id.clone(),
            best_effort: false,
            fetch_until: None,
            owed_seconds: to_check,
            position,
            first_until: position,
            last_served_at: unit.and_then(|unit| unit.last_served_at_seconds),
            due_at: due,
            route_demoted,
            route_due_at,
            relay_unreachable_streak: health.unreachable_streak,
            relay_cooldown: health.cooldown,
            blocked: suspended(route) || held_back,
            recheck: true,
        });
    }
    Ok(candidates)
}

/// Where `pass` checks from: where it got to, never below the retention
/// floor, and outside an explicit repair (`turn.repair_until.is_none()`) never
/// below the route's non-retiring Welcome scheduling floor.
fn start(turn: &DebtTurn<'_>, route: &RunnerRoute, pass: RecoveryRecheckPass) -> u64 {
    let welcome_floor = if turn.repair_until.is_none() {
        route.welcome_floor.unwrap_or(0)
    } else {
        0
    };
    turn.now
        .saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS)
        .max(welcome_floor)
        .max(pass.position_seconds.unwrap_or(0))
}

/// The seconds a due `pass` of `key`, a unit of `route`, has left to check,
/// or `None` when it owes nothing: it never started, and nothing in its
/// window is left to check. The survey schedules exactly what this owes, and
/// an explicit repair's verdict waits for no more
/// ([`super::repair::repaired`]), so neither waits on a pass the other
/// never runs.
pub(super) fn owed(
    turn: &DebtTurn<'_>,
    route: &RunnerRoute,
    key: &UnitKey,
    pass: RecoveryRecheckPass,
) -> StorageResult<Option<u64>> {
    let seconds = turn.app.recovery_recheck_owed_seconds(&[(
        &key.route,
        key.relay.as_str(),
        start(turn, route, pass),
        turn.checked_until(route),
    )])?[0];
    Ok((seconds > 0 || pass.position_seconds.is_some()).then_some(seconds))
}

/// The unit's covered and non-`BeforeThisCopy` retired ranges from `since`
/// through `until`: returns `(ranges, covered_ranges)`, both sorted and
/// disjoint. Contiguous covered and retired segments are merged into one
/// `SweepRange` so interleaved retired holes never explode into per-second
/// NIP-77 comparison sessions; `covered_ranges` preserves exact late-finding
/// attribution.
fn ranges_to_check(
    app: &SqliteAppStorage,
    key: &UnitKey,
    since: u64,
    until: u64,
) -> StorageResult<(Vec<SweepRange>, Vec<RecoveryCoverageRange>)> {
    let clip = |from: u64, to: u64| {
        let (from, to) = (from.max(since), to.min(until));
        (from <= to).then_some((from, to))
    };
    let covered = merged(
        app.recovery_coverage_ranges(&key.route, &key.relay)?
            .iter()
            .filter_map(|proved| clip(proved.range.since_seconds, proved.range.until_seconds))
            .collect(),
    );
    let retired = merged(
        app.recovery_unit_spans(&key.route, &key.relay)?
            .iter()
            .filter(|span| {
                span.retired
                    .is_some_and(|reason| reason != RecoverySpanRetirement::BeforeThisCopy)
            })
            .filter_map(|span| clip(span.range.since_seconds, span.range.until_seconds))
            .collect(),
    );
    let mut combined = Vec::with_capacity(covered.len() + retired.len());
    combined.extend_from_slice(&covered);
    combined.extend_from_slice(&retired);
    let ranges = merged(combined)
        .into_iter()
        .map(|(since, until)| SweepRange { since, until })
        .collect();
    let covered_ranges = covered
        .into_iter()
        .map(|(since_seconds, until_seconds)| RecoveryCoverageRange {
            since_seconds,
            until_seconds,
        })
        .collect();
    Ok((ranges, covered_ranges))
}

/// `ranges` merged where they overlap or touch, oldest first.
pub(super) fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (since, until) in ranges {
        match out.last_mut() {
            Some(last) if since <= last.1.saturating_add(1) => last.1 = last.1.max(until),
            _ => out.push((since, until)),
        }
    }
    out
}

/// Plan the re-check quantum on `key` and record the attempt, or `None` when
/// it is not due or no longer eligible. A due pass with nothing left to check
/// is recorded complete. `caps` are the relay's NIP-11 caps as just read;
/// known ones are recorded first, as for a debt unit.
pub(super) fn begin(
    turn: &DebtTurn<'_>,
    admission: &mut Admission<'_>,
    key: &UnitKey,
    caps: Option<RelayCaps>,
    policy: &RecoveryRunnerPolicy,
    allow_cooldown_probe_since: Option<u64>,
    invalidate_recheck_cache: &std::sync::atomic::AtomicU64,
) -> StorageResult<Option<RecheckPlan>> {
    let app = turn.app;
    let now = turn.now;
    let Some(route) = turn.routes.iter().find(|route| {
        route.route == key.route
            && !suspended(route)
            && route
                .relays()
                .any(|(relay, best_effort)| relay == key.relay && !best_effort)
    }) else {
        return Ok(None);
    };
    if turn.repair_until.is_none()
        && let Some(group_id) = route.group_id.as_deref()
        && app.recovery_epoch_gap_given_up(group_id, route.local_epoch)?
    {
        return Ok(None);
    }
    if turn.repair_until.is_none()
        && !route.window
        && app
            .recovery_route_schedule(&key.route, &policy.unit, now)?
            .route_due_at()
            > now
    {
        return Ok(None);
    }
    let mut caps_rearmed = false;
    if let Some(read) = caps.map(recovery_caps) {
        let rearmed = app.record_recovery_relay_caps(&key.relay, Some(read), now)?;
        caps_rearmed = rearmed > 0;
        if caps_rearmed {
            invalidate_recheck_cache.fetch_add(1, std::sync::atomic::Ordering::Release);
        }
        admission.invalidate_debt();
        super::audit::rearmed(
            turn.audit,
            marmot_forensics::RecoveryRunnerChange::CapsRearmed,
            Some(&key.relay),
            rearmed as u64,
        );
    }
    if app
        .recovery_account_paused_until(&policy.unit, now)?
        .is_some_and(|until| until > now)
        || relay_health(app, &mut BTreeMap::new(), &key.relay, &policy.unit, now)?
            .blocks_attempt(allow_cooldown_probe_since)
    {
        return Ok(None);
    }
    let Some(caps) = recorded_caps(app, &key.relay)? else {
        return Ok(None);
    };
    let unit = app.recovery_unit(&key.route, &key.relay)?;
    let pass = unit.as_ref().map(|unit| unit.recheck).unwrap_or_default();
    if due_at(pass, policy) > now || admission.backpressured(key, &policy.staging, false)? {
        return Ok(None);
    }
    // Below the inventory's floor the account's held set is incomplete, so a
    // comparison there would fetch what it holds; below a rejoined copy's
    // floor everything belongs to a previous copy before rejoin; outside an
    // explicit repair, `start` also honors a Welcome-joined route's
    // non-retiring `welcome_floor`.
    let inventory_since = app.transport_reconciliation_inventory_since(&key.route, now)?;
    let copy_floor = app.recovery_route_copy_floor(&key.route)?;
    let start = start(turn, route, pass)
        .max(inventory_since)
        .max(copy_floor);
    let (ranges, covered_ranges) = ranges_to_check(app, key, start, turn.checked_until(route))?;
    let (Some(first), Some(last)) = (ranges.first(), ranges.last()) else {
        app.record_recovery_recheck(&key.route, &key.relay, pass.revision, start, true, now)?;
        return Ok(None);
    };
    let inventory =
        app.transport_reconciliation_inventory_in_range(&key.route, now, first.since, last.until)?;
    // Compaction may have raised the inventory floor between the `_since` and
    // `_in_range` reads. Bail out so the next turn re-plans from the new floor
    // instead of comparing below the complete held set.
    if inventory.since > first.since {
        return Ok(None);
    }
    let local = local_items(app, &key.route, &inventory.items, first.since, last.until)?;
    let mark = app.recovery_coverage_mark()?;
    // The unit's planned caps are its debt's: a re-check keeps them. If no
    // unit row existed yet (e.g. a route that joined mid-repair), insert it
    // with `recheck_completed_at_seconds = NULL` before charging the attempt so
    // an interrupted/failed re-check never looks completed.
    if unit.is_none() {
        app.with_transaction(|| {
            app.ensure_recovery_units_for_repair(&[(&key.route, key.relay.as_str())])?;
            app.begin_recovery_unit_attempt(&key.route, &key.relay, None, now)
        })?;
    } else {
        app.begin_recovery_unit_attempt(
            &key.route,
            &key.relay,
            unit.as_ref().and_then(|unit| unit.planned_caps),
            now,
        )?;
    }
    Ok(Some(RecheckPlan {
        compare: ComparePlan {
            key: key.clone(),
            route: fetch_route(&key.route, turn.inbox),
            best_effort: false,
            caps,
            ranges,
            width: None,
            observed_cap: None,
            covered_ranges,
            local,
            mark,
            recheck: true,
            foreground: false,
        },
        pass,
        caps_rearmed,
    }))
}

fn classify_route_pacing(
    outcome: RecoveryUnitOutcome,
    report: &QuantumReport,
    complete: bool,
    moved: bool,
    policy: &RecoveryRunnerPolicy,
) -> RecoveryRoutePacingUpdate {
    use RecoveryUnitOutcome as Outcome;
    match outcome {
        Outcome::Unreachable
        | Outcome::RateLimited
        | Outcome::Unanswered
        | Outcome::LocalFailure
        | Outcome::Refused => RecoveryRoutePacingUpdate::Unchanged,
        // The connection was slow, not the group.
        Outcome::NoProgress if report.partial => RecoveryRoutePacingUpdate::Unchanged,
        Outcome::Advanced | Outcome::NothingOwed | Outcome::NoProgress | Outcome::Narrowed => {
            let low_yield = report.fetched_bytes >= policy.slow_route_low_yield_bytes && !complete;
            if !moved {
                RecoveryRoutePacingUpdate::Slow
            } else if report.end == SweepEnd::DeadlineReached || low_yield {
                RecoveryRoutePacingUpdate::DemoteOnly
            } else if complete {
                RecoveryRoutePacingUpdate::Reset
            } else {
                RecoveryRoutePacingUpdate::Unchanged
            }
        }
    }
}

/// Settle a re-check quantum: charge the bytes no staged batch charged,
/// report its outcome to the relay and the account, and record how far the
/// pass got, unless its pass was made due again meanwhile.
pub(super) fn settle(
    turn: &WorkerTurn<'_>,
    plan: &RecheckPlan,
    report: &QuantumReport,
    facts: &CompareFacts,
    policy: &RecoveryRunnerPolicy,
) -> StorageResult<RecheckSettled> {
    let key = &plan.compare.key;
    // A re-check's ranges are not debt: a finished pass is an answer.
    let outcome = classify(
        report.end,
        report.answered(),
        report.rate_limited,
        report.newly_covered_seconds,
        report.stop,
        true,
        // A re-check keeps no width. What came is held by the next one, which
        // asks for that much less.
        false,
    );
    let complete = facts.end == CompareEnd::Finished && report.stop.is_none();
    let moved = complete || facts.checked_through.is_some();
    let route_pacing = classify_route_pacing(outcome, report, complete, moved, policy);
    let relay_failure = matches!(
        outcome,
        RecoveryUnitOutcome::Unreachable
            | RecoveryUnitOutcome::RateLimited
            | RecoveryUnitOutcome::Refused
    ) || (outcome == RecoveryUnitOutcome::NoProgress && !complete && !moved);
    let checks_cooldown = matches!(
        outcome,
        RecoveryUnitOutcome::Unreachable | RecoveryUnitOutcome::RateLimited
    );
    let answered = matches!(
        outcome,
        RecoveryUnitOutcome::Advanced | RecoveryUnitOutcome::NoProgress
    );
    let (cooldown, invalidate_recheck_cache) = turn.app.with_transaction(|| {
        let before_health = if checks_cooldown || answered {
            turn.app.recovery_relay_health(&key.relay)?
        } else {
            None
        };
        if report.unstaged_bytes > 0 {
            turn.app.stage_recovery_slice(
                &RecoveryStagedSlice {
                    route: &key.route,
                    relay: &key.relay,
                    events: &[],
                    fetched_bytes: report.unstaged_bytes,
                    covered: &[],
                    proof: RecoveryCoverageProof::Recheck,
                    mark: plan.compare.mark,
                },
                turn.now,
            )?;
        }
        turn.app.settle_recovery_recheck_with_pacing(
            &key.route,
            &key.relay,
            outcome,
            route_pacing,
            &policy.unit,
            turn.now,
        )?;
        let after_health = if checks_cooldown {
            turn.app.recovery_relay_health(&key.relay)?
        } else {
            None
        };
        let cooldown = super::cooldown_escalation(
            before_health.as_ref(),
            after_health.as_ref(),
            &policy.unit,
            turn.now,
        );
        let relay_cooldown_ended =
            answered && before_health.as_ref().is_some_and(|h| h.cooldown.is_some());
        let revision_recorded = if moved {
            turn.app.record_recovery_recheck(
                &key.route,
                &key.relay,
                plan.pass.revision,
                facts.checked_through.unwrap_or(0),
                complete,
                turn.now,
            )?
        } else {
            true
        };
        Ok::<_, cgka_traits::storage::StorageError>((
            cooldown,
            relay_cooldown_ended || !revision_recorded,
        ))
    })?;
    Ok(RecheckSettled {
        outcome,
        complete,
        moved,
        invalidate_recheck_cache,
        escalation: SettlementEscalation {
            outcome: Some(outcome),
            relay_failure,
            cooldown,
            unit_broken: None,
            probes_exhausted: None,
        },
    })
}

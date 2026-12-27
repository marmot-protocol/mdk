//! Targeted, bounded single-group catch-up through the recovery runner
//! (mdk#2283).
//!
//! When a user-initiated group change is refused with
//! [`AppError::GroupCatchingUp`], the caller may run one bounded
//! [`AppClient::catch_up_group`] before prompting for fork-risk
//! acknowledgement. This module mirrors [`super::repair`], scoped strictly to
//! one MLS group's current and retained routes:
//!
//! - **No second scheduler.** The request runs inside the account's existing
//!   [`RecoveryRunner`] (`Request::CatchUpGroup`), preempting active
//!   background lanes cleanly via `drain_lanes` and leaving unrelated groups'
//!   routes, debt, windows, and pacing untouched.
//! - **Scoped backoff bypass.** Only for `group_id`'s routes: bypasses
//!   epoch-gap visit backoff (`next_retry_at_seconds`), unit backoff
//!   (`next_attempt_at_seconds`), route slow pacing / hourly route quota,
//!   relay cooldown (without consuming background `reconnect_probes`),
//!   in-memory local-failure holds, and the account hourly breaker. `Broken`
//!   units without an armed probe remain skipped so permanently refused or
//!   broken relays are not thrashed.
//! - **Fetch + drain + early exit.** Opens or refreshes `group_id`'s epoch-gap
//!   visit, fetches single-route quanta (`OwedBound::Repair(requested)` so
//!   events inside a standing live tail are also checked), drains `group_id`'s
//!   staged events oldest-first below its frontier, and returns as soon as the
//!   group's epoch advances / gap clears (`CaughtUp`), no actionable work
//!   remains (`StillBehind`), the budget expires (`TimedOut`), or cancellation /
//!   shutdown begins (`Cancelled`).
//! - **Scoped cleanup.** Clears durable per-route pacing/budget only for
//!   `group_id`'s routes on exit so catch-up traffic never leaves the group
//!   throttled afterward while sparing unrelated groups and the account-wide
//!   budget.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use cgka_traits::GroupId;
use cgka_traits::storage::StorageResult;
use storage_sqlite::{
    RecoveryEpochGapScope, RecoveryUnitOutcome, RecoveryUnitState,
    TRANSPORT_RECONCILIATION_RETENTION_SECS, TransportReconciliationRoute,
};
use tokio::time::Instant;

use super::admission::{Admission, AdmitGroupBatch};
use super::host::SpawnedRunner;
use super::select::{Candidate, relay_health, suspended};
use super::{
    CatchUpEnd, DebtTurn, PassBound, PrepareExit, RecoveryRunner, RecoveryRunnerPolicy, RunnerHost,
    Step, TARGET, UnitKey,
};
use crate::client::history_recovery::recovery_coverage::epoch_gap_visit_floor;
use crate::client::sync::ConvergenceScheduleState;
use crate::client::{AppClient, recovery, self_update_waits_for_epoch_gap};
use crate::{AppError, GroupCatchUpOutcome};

/// How often `settle_group_convergence_within` polls caller cancellation while
/// waiting for a collecting convergence pass to reach its quiescence cutoff.
const CONVERGENCE_CANCEL_POLL: Duration = Duration::from_millis(50);

impl AppClient {
    /// Hand the account's recovery runner one bounded single-group catch-up
    /// until `deadline`, returning immediately when `group_id` is not behind.
    pub(crate) async fn catch_up_group_through_runner(
        &mut self,
        group_id: &GroupId,
        deadline: Instant,
        shutdown: Option<tokio::sync::watch::Receiver<bool>>,
        cancelled: &(dyn Fn() -> bool + Sync),
        spawned: Option<&mut SpawnedRunner>,
    ) -> Result<GroupCatchUpOutcome, AppError> {
        let group_id = self.resolve_existing_group(group_id)?;
        let start_epoch = self.runtime.group_record(&group_id)?.epoch;
        let now_ms = recovery::wall_now_ms()?;
        if !self.group_change_catching_up(&group_id, start_epoch, now_ms)? {
            return Ok(GroupCatchUpOutcome::NotBehind);
        }
        if cancelled() {
            return Ok(GroupCatchUpOutcome::Cancelled);
        }
        if Instant::now() >= deadline {
            return Ok(GroupCatchUpOutcome::TimedOut);
        }
        if !self.repairs_through_runner(spawned.as_deref()) {
            return Ok(GroupCatchUpOutcome::StillBehind);
        }
        let bound = PassBound::until(deadline);
        // Refresh route state before handing off to the runner, mirroring
        // `repair_full_history_through_runner`.
        self.refresh_sync_routes_recording_pending_refresh()?;
        match self
            .catch_up_group_through_recovery_runner(
                spawned,
                group_id.as_slice().to_vec(),
                start_epoch.0,
                bound.clone(),
                cancelled,
            )
            .await
        {
            CatchUpEnd::CaughtUp | CatchUpEnd::StillBehind => {
                // Newly admitted peer Commits enter a short collecting
                // convergence pass before advancing `local_epoch`, and an
                // epoch advance can unlock a ready deferred-peel handoff.
                // Settle active convergence passes and drain ready local work
                // for `group_id` within the remaining budget so an immediate
                // retry by the caller publishes directly instead of queuing.
                self.settle_group_convergence_within(&group_id, &bound, shutdown, cancelled)
                    .await
            }
            CatchUpEnd::TimedOut => Ok(GroupCatchUpOutcome::TimedOut),
            CatchUpEnd::Cancelled | CatchUpEnd::Stopped => Ok(GroupCatchUpOutcome::Cancelled),
            CatchUpEnd::Failed(error) => Err(error.into()),
        }
    }

    async fn settle_group_convergence_within(
        &mut self,
        group_id: &GroupId,
        bound: &PassBound,
        shutdown: Option<tokio::sync::watch::Receiver<bool>>,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> Result<GroupCatchUpOutcome, AppError> {
        loop {
            self.queue_epoch_gap_handoffs();
            self.check_direct_epoch_handoffs()?;
            let current_epoch = self.runtime.group_record(group_id)?.epoch;
            let now_ms = recovery::wall_now_ms()?;
            let caught_up = !self.group_change_catching_up(group_id, current_epoch, now_ms)?;
            if cancelled() || bound.stop.is_cancelled() {
                return Ok(if caught_up {
                    GroupCatchUpOutcome::CaughtUp
                } else {
                    GroupCatchUpOutcome::Cancelled
                });
            }
            let now = Instant::now();
            if now >= bound.deadline {
                return Ok(if caught_up {
                    GroupCatchUpOutcome::CaughtUp
                } else {
                    GroupCatchUpOutcome::TimedOut
                });
            }
            // Only wait for an active MLS convergence pass (`pass_delay`),
            // never for multi-day deferred-peel residence TTLs or scheduled
            // self-remove timers that `convergence_schedule_state` also folds
            // into `Collecting`.
            let pass_delay = self.runtime.prepare_convergence_cutoff_delay_ms(group_id)?;
            match self.convergence_schedule_state(group_id)? {
                ConvergenceScheduleState::Ready => {
                    // Yield dispensable secondary relay retries as soon as the
                    // catch-up deadline expires, the pass stops, or runtime
                    // shutdown begins; mandatory below-quorum / MLS
                    // confirmation still follows the session's convergence
                    // boundary.
                    let stop = bound.stop.clone();
                    let deadline = bound.deadline;
                    let mut shutdown_rx = shutdown.clone();
                    let yield_requested = async move {
                        let shutdown_wait = async move {
                            match shutdown_rx.as_mut() {
                                Some(rx) => {
                                    let _ = rx.wait_for(|stopping| *stopping).await;
                                }
                                None => std::future::pending::<()>().await,
                            }
                        };
                        tokio::select! {
                            () = stop.cancelled() => {}
                            () = tokio::time::sleep_until(deadline) => {}
                            () = shutdown_wait => {}
                        }
                    };
                    let outcome = self
                        .advance_convergence_pass_with_projection_progress_and_yield(
                            group_id,
                            None,
                            yield_requested,
                        )
                        .await?;
                    let progressed = outcome.made_progress
                        || !outcome.summary.joined_groups.is_empty()
                        || !outcome.summary.messages.is_empty()
                        || !outcome.summary.events.is_empty()
                        || !outcome.summary.projection_updates.is_empty()
                        || !outcome.summary.epoch_stall_escalations.is_empty();
                    self.pending_applied_sync_summary.merge(outcome.summary);
                    if !progressed {
                        return Ok(if caught_up {
                            GroupCatchUpOutcome::CaughtUp
                        } else {
                            GroupCatchUpOutcome::StillBehind
                        });
                    }
                }
                ConvergenceScheduleState::Collecting { .. } => {
                    let Some(remaining_ms) = pass_delay else {
                        return Ok(if caught_up {
                            GroupCatchUpOutcome::CaughtUp
                        } else {
                            GroupCatchUpOutcome::StillBehind
                        });
                    };
                    let wake_at =
                        (now + Duration::from_millis(remaining_ms.max(1))).min(bound.deadline);
                    while Instant::now() < wake_at {
                        if cancelled() || bound.stop.is_cancelled() {
                            return Ok(if caught_up {
                                GroupCatchUpOutcome::CaughtUp
                            } else {
                                GroupCatchUpOutcome::Cancelled
                            });
                        }
                        let step_until = (Instant::now() + CONVERGENCE_CANCEL_POLL).min(wake_at);
                        tokio::time::sleep_until(step_until).await;
                    }
                    if Instant::now() >= bound.deadline {
                        return Ok(if caught_up {
                            GroupCatchUpOutcome::CaughtUp
                        } else {
                            GroupCatchUpOutcome::TimedOut
                        });
                    }
                }
                ConvergenceScheduleState::Idle
                | ConvergenceScheduleState::PendingOutbound { .. }
                | ConvergenceScheduleState::PendingUnopenable => {
                    return Ok(if caught_up {
                        GroupCatchUpOutcome::CaughtUp
                    } else {
                        GroupCatchUpOutcome::StillBehind
                    });
                }
            }
        }
    }
}

enum PrepareCatchUp {
    CaughtUp,
    StillBehind,
    Ready {
        requested: u64,
        routes: Vec<TransportReconciliationRoute>,
    },
}

enum CatchUpStep {
    CaughtUp,
    Admit,
    Fetch(Box<Candidate>),
    NoWork,
}

impl<H: RunnerHost> RecoveryRunner<H> {
    /// Serve one bounded, targeted single-group catch-up at this step boundary.
    /// Scoped strictly to `group_id`'s current and retained routes; never
    /// widens or re-arms unrelated groups.
    pub(crate) async fn catch_up_group(
        &mut self,
        group_id: &[u8],
        start_epoch: u64,
        bound: &PassBound,
    ) -> CatchUpEnd {
        if self.cancel.is_cancelled() {
            return CatchUpEnd::Stopped;
        }
        if bound.stop.is_cancelled() {
            return CatchUpEnd::Cancelled;
        }
        if Instant::now() >= bound.deadline {
            return CatchUpEnd::TimedOut;
        }

        // First drain any already-releasable staged events for `group_id` so a
        // commit already sitting in staging resolves without opening a new
        // visit or issuing network I/O.
        let mut admission_stalled = false;
        loop {
            match self.admit_group_batch(group_id, bound).await {
                Ok(AdmitGroupBatch::Admitted) => continue,
                Ok(AdmitGroupBatch::Empty) => break,
                Ok(AdmitGroupBatch::Stalled) => {
                    admission_stalled = true;
                    break;
                }
                Err(PrepareExit::Stopped) => return CatchUpEnd::Stopped,
                Err(PrepareExit::Idle { .. }) => {
                    return if bound.stop.is_cancelled() {
                        CatchUpEnd::Cancelled
                    } else {
                        CatchUpEnd::TimedOut
                    };
                }
            }
        }

        let target = group_id.to_vec();
        let prepared = match self
            .debt_turn(Some(bound), move |turn, admission| {
                prepare_group_catch_up(turn, admission, &target, start_epoch)
            })
            .await
        {
            None => return CatchUpEnd::Stopped,
            Some(Err(error)) => return CatchUpEnd::Failed(error),
            Some(Ok(prepared)) => prepared,
        };
        let (requested, routes) = match prepared {
            PrepareCatchUp::CaughtUp => return CatchUpEnd::CaughtUp,
            PrepareCatchUp::StillBehind => return CatchUpEnd::StillBehind,
            PrepareCatchUp::Ready { requested, routes } => (requested, routes),
        };

        let catch_up_bound = PassBound {
            repair_until: Some(requested),
            ..bound.clone()
        };
        let mut exhausted_units: BTreeSet<UnitKey> = BTreeSet::new();

        let end = loop {
            if self.cancel.is_cancelled() {
                break CatchUpEnd::Stopped;
            }
            if catch_up_bound.stop.is_cancelled() {
                break CatchUpEnd::Cancelled;
            }
            if Instant::now() >= catch_up_bound.deadline {
                break CatchUpEnd::TimedOut;
            }

            let target = group_id.to_vec();
            let policy = self.policy;
            let exhausted = exhausted_units.clone();
            let check_admit = !admission_stalled;
            let step = match self
                .debt_turn(Some(&catch_up_bound), move |turn, admission| {
                    survey_group_catch_up(
                        turn,
                        admission,
                        &policy,
                        &target,
                        start_epoch,
                        &exhausted,
                        check_admit,
                    )
                })
                .await
            {
                None => break CatchUpEnd::Stopped,
                Some(Err(error)) => break CatchUpEnd::Failed(error),
                Some(Ok(step)) => step,
            };

            match step {
                CatchUpStep::CaughtUp => break CatchUpEnd::CaughtUp,
                CatchUpStep::NoWork => break CatchUpEnd::StillBehind,
                CatchUpStep::Admit => match self.admit_group_batch(group_id, &catch_up_bound).await
                {
                    Ok(AdmitGroupBatch::Admitted | AdmitGroupBatch::Empty) => {}
                    Ok(AdmitGroupBatch::Stalled) => admission_stalled = true,
                    Err(PrepareExit::Stopped) => break CatchUpEnd::Stopped,
                    Err(PrepareExit::Idle { .. }) => {
                        break if catch_up_bound.stop.is_cancelled() {
                            CatchUpEnd::Cancelled
                        } else {
                            CatchUpEnd::TimedOut
                        };
                    }
                },
                CatchUpStep::Fetch(candidate) => {
                    let key = candidate.key.clone();
                    let compares = self.memory.compares(&key.relay);
                    let ctx = self.lane_context();
                    let outcome = ctx
                        .execute_catch_up(
                            *candidate,
                            compares,
                            self.seen_connectivity_restored,
                            &catch_up_bound,
                            self.cancel.child_token(),
                        )
                        .await;
                    match self.apply_lane_outcome(outcome) {
                        Step::Stopped => break CatchUpEnd::Stopped,
                        Step::Raced => {
                            exhausted_units.insert(key);
                        }
                        Step::Idle { .. } => {
                            break if self.cancel.is_cancelled() {
                                CatchUpEnd::Stopped
                            } else if catch_up_bound.stop.is_cancelled() {
                                CatchUpEnd::Cancelled
                            } else {
                                CatchUpEnd::TimedOut
                            };
                        }
                        Step::Ran(summary) => {
                            if summary.outcome == RecoveryUnitOutcome::Advanced {
                                // Newly staged events may unblock admission.
                                admission_stalled = false;
                            } else {
                                // Try each non-advancing unit at most once per
                                // catch-up call so dead/cooling/empty relays
                                // never spin within the budget.
                                exhausted_units.insert(key);
                            }
                        }
                    }
                }
            }
        };

        // Clear route-level pacing/budget accumulated only for `group_id`'s
        // routes so targeted catch-up never leaves the group throttled while
        // sparing unrelated groups and `account_recovery_budget`.
        if !routes.is_empty()
            && let Some(Err(error)) = self
                .host
                .turn(move |turn| {
                    turn.app
                        .clear_recovery_route_pacing_and_budget_for_routes(&routes)
                })
                .await
        {
            super::log_failure("catch_up_clear_route_pacing", error);
        }

        end
    }
}

/// Whether `group_id` is still held behind an active epoch-gap catch-up gate,
/// matching [`AppClient::group_change_catching_up`].
fn group_still_catching_up(
    turn: &DebtTurn<'_>,
    group_id: &[u8],
    fallback_epoch: u64,
) -> StorageResult<bool> {
    let local_epoch = turn
        .routes
        .iter()
        .filter(|route| route.group_id.as_deref() == Some(group_id))
        .filter_map(|route| route.local_epoch)
        .max()
        .unwrap_or(fallback_epoch);
    let now_ms = turn.now.saturating_mul(1_000);
    let Some(since) = turn
        .app
        .epoch_gap_recovery_open_since(group_id, local_epoch)?
    else {
        return Ok(false);
    };
    if !self_update_waits_for_epoch_gap(since, now_ms) {
        return Ok(false);
    }
    Ok(!turn
        .app
        .epoch_gap_recovery_given_up(group_id, local_epoch)?)
}

/// Open or refresh `group_id`'s epoch-gap visit immediately (bypassing
/// `next_retry_at_seconds` backoff) using only `group_id`'s servable routes.
fn prepare_group_catch_up(
    turn: &DebtTurn<'_>,
    admission: &mut Admission<'_>,
    group_id: &[u8],
    start_epoch: u64,
) -> StorageResult<PrepareCatchUp> {
    if !group_still_catching_up(turn, group_id, start_epoch)? {
        return Ok(PrepareCatchUp::CaughtUp);
    }
    let app = turn.app;
    let Some(gap) = app.recovery_epoch_gap(group_id)? else {
        return Ok(PrepareCatchUp::CaughtUp);
    };
    if gap.exhausted || gap.parked_at_ms.is_some() {
        return Ok(PrepareCatchUp::CaughtUp);
    }
    let group_routes: Vec<TransportReconciliationRoute> = turn
        .routes
        .iter()
        .filter(|route| route.group_id.as_deref() == Some(group_id) && !suspended(route))
        .map(|route| route.route.clone())
        .collect();
    let mut servable_relays: Vec<(&super::RunnerRoute, Vec<String>)> = Vec::new();
    for route in turn.routes.iter().filter(|route| {
        route.group_id.as_deref() == Some(group_id)
            && !suspended(route)
            && !route.required.is_empty()
    }) {
        // Leave `Broken` units without a live probe out of the uncover scope
        // so opening/refreshing a catch-up visit never spuriously arms a probe
        // against a permanently broken/refused relay.
        let mut eligible = Vec::new();
        for relay in &route.required {
            let broken_without_probe =
                app.recovery_unit(&route.route, relay)?.is_some_and(|unit| {
                    matches!(unit.state, RecoveryUnitState::Broken(_)) && !unit.probe
                });
            if !broken_without_probe {
                eligible.push(relay.clone());
            }
        }
        if !eligible.is_empty() {
            servable_relays.push((route, eligible));
        }
    }
    if servable_relays.is_empty() {
        return Ok(PrepareCatchUp::StillBehind);
    }
    let retention_floor = turn
        .now
        .saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS);
    let visit_number = if gap.in_progress {
        gap.visits.max(1)
    } else {
        gap.visits.saturating_add(1)
    };
    let floors = servable_relays
        .iter()
        .map(|(route, _)| {
            let since = epoch_gap_visit_floor(
                app,
                &route.route,
                gap.opened_at_ms,
                visit_number,
                turn.now,
                retention_floor,
            )?;
            Ok((route.route.clone(), since))
        })
        .collect::<StorageResult<Vec<_>>>()?;

    if !gap.in_progress {
        // Un-cover only this group's eligible required relays without touching
        // the automatic epoch-gap visit budget (`visits`, `in_progress`,
        // `next_retry_at_seconds`, `exhausted`), so repeated caller catch-ups
        // can never exhaust automatic retries or lift `GroupCatchingUp`.
        let scopes = servable_relays
            .iter()
            .zip(&floors)
            .map(|((route, relays), (_, since))| RecoveryEpochGapScope {
                route: &route.route,
                since_seconds: *since,
                relays: relays.as_slice(),
            })
            .collect::<Vec<_>>();
        if app.uncover_recovery_epoch_gap_for_catch_up_scoped(gap.ticket, &scopes)? {
            admission.invalidate_debt();
        }
    } else {
        // An in-progress visit may already have covered some healthy relays
        // through its original `visit_until_seconds` before a missing Commit
        // landed (e.g. while waiting on a stalled sibling). Compare each relay
        // against the original visit boundary (matching `epoch_gap::advance`)
        // rather than `turn.now`, so elapsed time past `visit_until_seconds`
        // never prevents refreshing a relay that already finished the visit,
        // while relays with remaining cursor progress keep resuming in place.
        let copy_floor = app.recovery_copy_floor(group_id)?.unwrap_or(0);
        let mut refresh_entries: Vec<(&TransportReconciliationRoute, u64, Vec<String>)> =
            Vec::new();
        for ((route, relays), (_, since)) in servable_relays.iter().zip(&floors) {
            let effective_since = (*since).max(copy_floor);
            let visit_until = gap.visit_until_seconds.max(effective_since);
            let mut covered_relays = Vec::new();
            for relay in relays {
                let ceiling = turn.owed_until(route, relay).min(visit_until);
                if effective_since <= ceiling
                    && app.recovery_coverage_covers(
                        &route.route,
                        std::slice::from_ref(relay),
                        effective_since,
                        ceiling,
                    )?
                {
                    covered_relays.push(relay.clone());
                }
            }
            if !covered_relays.is_empty() {
                refresh_entries.push((&route.route, *since, covered_relays));
            }
        }
        if !refresh_entries.is_empty() {
            let scopes = refresh_entries
                .iter()
                .map(|(route, since, relays)| RecoveryEpochGapScope {
                    route,
                    since_seconds: *since,
                    relays: relays.as_slice(),
                })
                .collect::<Vec<_>>();
            if app.uncover_recovery_epoch_gap_for_catch_up_scoped(gap.ticket, &scopes)? {
                admission.invalidate_debt();
            }
        }
    }

    tracing::debug!(
        target: TARGET,
        method = "catch_up_group",
        routes = servable_relays.len(),
        in_progress = gap.in_progress,
        "prepared targeted single-group catch-up"
    );
    Ok(PrepareCatchUp::Ready {
        requested: turn.now,
        routes: group_routes,
    })
}

/// Choose the next catch-up action for `group_id` inside one debt turn:
/// check whether the gap cleared, drain ready staged events for `group_id`, or
/// pick the next eligible `(route, relay)` candidate for `group_id` while
/// bypassing unit backoff, route pacing, relay cooldown, local holds, and the
/// account breaker.
fn survey_group_catch_up<'t>(
    turn: &DebtTurn<'t>,
    admission: &mut Admission<'t>,
    policy: &RecoveryRunnerPolicy,
    group_id: &[u8],
    start_epoch: u64,
    exhausted_units: &BTreeSet<UnitKey>,
    check_admit: bool,
) -> StorageResult<CatchUpStep> {
    if !group_still_catching_up(turn, group_id, start_epoch)? {
        return Ok(CatchUpStep::CaughtUp);
    }
    if check_admit && admission.has_releasable_for_group(group_id)? {
        return Ok(CatchUpStep::Admit);
    }

    let app = turn.app;
    let now = turn.now;
    let mut relay_healths = BTreeMap::new();
    let mut best: Option<Candidate> = None;

    for route in turn
        .routes
        .iter()
        .filter(|route| route.group_id.as_deref() == Some(group_id) && !suspended(route))
    {
        for (relay, best_effort) in route.relays() {
            let key = UnitKey {
                route: route.route.clone(),
                relay: relay.to_owned(),
            };
            if exhausted_units.contains(&key) {
                continue;
            }
            let owed_until = turn.owed_until(route, relay);
            let debt = app.recovery_unit_debt(&route.route, relay, owed_until)?;
            let Some(first) = debt.first() else {
                continue;
            };
            let unit = if best_effort {
                None
            } else {
                app.recovery_unit(&route.route, relay)?
            };
            // Do not thrash permanently broken/refused relays unless a probe is
            // already armed.
            if !best_effort
                && unit.as_ref().is_some_and(|unit| {
                    matches!(unit.state, RecoveryUnitState::Broken(_)) && !unit.probe
                })
            {
                continue;
            }
            if admission.backpressured(&key, &policy.staging, true)? {
                continue;
            }
            let owed_seconds = debt
                .iter()
                .map(|range| range.until_seconds - range.since_seconds + 1)
                .fold(0u64, u64::saturating_add);
            let health = relay_health(app, &mut relay_healths, relay, &policy.unit, now)?;
            let candidate = Candidate {
                key,
                group_id: route.group_id.clone(),
                best_effort,
                fetch_until: None,
                owed_seconds,
                position: first.since_seconds,
                first_until: first.until_seconds,
                last_served_at: unit.as_ref().and_then(|unit| unit.last_served_at_seconds),
                due_at: 0,
                route_demoted: false,
                route_due_at: 0,
                relay_unreachable_streak: health.unreachable_streak,
                relay_cooldown: health.cooldown,
                blocked: false,
                recheck: false,
            };
            let replace = match &best {
                None => true,
                Some(current) => catch_up_order(&candidate) < catch_up_order(current),
            };
            if replace {
                best = Some(candidate);
            }
        }
    }

    Ok(match best {
        Some(candidate) => CatchUpStep::Fetch(Box::new(candidate)),
        None => CatchUpStep::NoWork,
    })
}

fn catch_up_order(candidate: &Candidate) -> (bool, bool, u64, Option<u64>, &UnitKey) {
    (
        candidate.best_effort,
        candidate.relay_unreachable_streak > 0 || candidate.relay_cooldown.is_some(),
        candidate.position,
        candidate.last_served_at,
        &candidate.key,
    )
}

#[cfg(test)]
mod tests;

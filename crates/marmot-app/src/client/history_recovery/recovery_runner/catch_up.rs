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
//!   staged events oldest-first below its frontier, and returns as soon as no
//!   epoch-gap catch-up hold remains at the current epoch (`CaughtUp`), no
//!   actionable work remains (`StillBehind`), the budget expires (`TimedOut`),
//!   or cancellation / shutdown begins (`Cancelled`).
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
use tokio_util::sync::CancellationToken;

use super::admission::{Admission, AdmitGroupBatch};
use super::host::SpawnedRunner;
use super::select::{Candidate, relay_health, suspended};
use super::{
    CatchUpEnd, CatchUpRequest, DebtTurn, PassBound, PrepareExit, RecoveryRunner,
    RecoveryRunnerPolicy, RunnerHost, Step, TARGET, UnitKey,
};
use crate::client::history_recovery::recovery_coverage::epoch_gap_visit_floor;
use crate::client::sync::ConvergenceScheduleState;
use crate::client::{AppClient, recovery, self_update_waits_for_epoch_gap};
use crate::{AppError, GroupCatchUpOutcome};

/// Settlement tail reserved for admitting and converging already-staged events
/// when another relay is still pending in a multi-relay group (mdk#2283).
const CATCH_UP_SETTLE_RESERVE: Duration = Duration::from_millis(1_500);

/// Maximum headroom reserved *inside* a caller's budget for settling an
/// already-ready convergence pass and delivering the worker reply before the
/// caller's outer `deadline` fires (never extends `deadline`).
const CATCH_UP_REPLY_RESERVE: Duration = Duration::from_millis(150);

fn reserve_runner_settlement_tail(now: Instant, deadline: Instant) -> Instant {
    let Some(remaining) = deadline.checked_duration_since(now) else {
        return deadline;
    };
    let reserve = (remaining / 10).min(CATCH_UP_REPLY_RESERVE);
    deadline.checked_sub(reserve).unwrap_or(deadline)
}

impl AppClient {
    /// Hand the account's recovery runner one bounded single-group catch-up
    /// until `deadline`, returning immediately when `group_id` is not behind.
    pub(crate) async fn catch_up_group_through_runner(
        &mut self,
        group_id: &GroupId,
        deadline: Instant,
        cancel: CancellationToken,
        mut spawned: Option<&mut SpawnedRunner>,
    ) -> Result<GroupCatchUpOutcome, AppError> {
        let group_id = self.resolve_existing_group(group_id)?;
        let mut start_epoch = self.runtime.group_record(&group_id)?.epoch;
        let now_ms = recovery::wall_now_ms()?;
        if !self.group_change_catching_up(&group_id, start_epoch, now_ms)? {
            return Ok(GroupCatchUpOutcome::NotBehind);
        }
        if cancel.is_cancelled() {
            return Ok(GroupCatchUpOutcome::Cancelled);
        }
        if Instant::now() >= deadline {
            return Ok(GroupCatchUpOutcome::TimedOut);
        }
        if !self.repairs_through_runner(spawned.as_deref()) {
            return Ok(GroupCatchUpOutcome::StillBehind);
        }
        let bound = PassBound {
            deadline,
            stop: cancel.child_token(),
            repair_until: None,
        };
        let runner_bound = PassBound {
            deadline: reserve_runner_settlement_tail(Instant::now(), deadline),
            stop: bound.stop.child_token(),
            repair_until: None,
        };
        // Refresh route state strictly for `group_id` before handing off to
        // the runner so targeted catch-up never retires another group's
        // retained route.
        self.refresh_sync_route_for_group_recording_pending_refresh(&group_id)?;
        let mut reopen_gap = true;
        let mut exhausted_units = BTreeSet::new();
        let mut cut_units = BTreeSet::new();
        let cancelled = || bound.stop.is_cancelled();
        loop {
            match self
                .catch_up_group_through_recovery_runner(
                    spawned.as_deref_mut(),
                    CatchUpRequest {
                        group_id: group_id.as_slice().to_vec(),
                        start_epoch: start_epoch.0,
                        reopen_gap,
                        exhausted_units,
                        cut_units,
                    },
                    runner_bound.clone(),
                    &cancelled,
                )
                .await
            {
                CatchUpEnd::NeedsSettle {
                    exhausted_units: next_exhausted,
                    cut_units: next_cut,
                }
                | CatchUpEnd::CaughtUp {
                    exhausted_units: next_exhausted,
                    cut_units: next_cut,
                } => {
                    // Settle already-admitted target work and any due
                    // epoch-gap handoff before opening another relay fetch.
                    // Continue only when a durable hold is active at the
                    // current epoch (preventing any spin if a handoff could
                    // not finish), preserving `exhausted_units` and `cut_units`
                    // so failed or cut relays are never retried out of order.
                    let outcome = self
                        .settle_group_convergence_within(&group_id, &bound)
                        .await?;
                    match outcome {
                        GroupCatchUpOutcome::StillBehind
                            if !bound.stop.is_cancelled()
                                && Instant::now() < runner_bound.deadline =>
                        {
                            let next_epoch = self.runtime.group_record(&group_id)?.epoch;
                            let now_ms = recovery::wall_now_ms()?;
                            if !self.group_change_catching_up(&group_id, next_epoch, now_ms)? {
                                return Ok(GroupCatchUpOutcome::StillBehind);
                            }
                            start_epoch = next_epoch;
                            reopen_gap = false;
                            exhausted_units = next_exhausted;
                            cut_units = next_cut;
                        }
                        GroupCatchUpOutcome::StillBehind if !bound.stop.is_cancelled() => {
                            return self
                                .settle_ready_group_convergence_only(&group_id, &bound)
                                .await;
                        }
                        other => return Ok(other),
                    }
                }
                CatchUpEnd::StillBehind => {
                    // Newly admitted peer Commits enter a short collecting
                    // convergence pass before advancing `local_epoch`, and an
                    // epoch advance can unlock a ready deferred-peel handoff.
                    // Settle active convergence passes and drain ready local
                    // work for `group_id` within the remaining budget so an
                    // immediate retry by the caller publishes directly instead
                    // of queuing.
                    return self
                        .settle_group_convergence_within(&group_id, &bound)
                        .await;
                }
                CatchUpEnd::TimedOut => {
                    // If an earlier relay already admitted a Commit whose
                    // convergence pass is now `Ready`, settle it without
                    // waiting for any further collecting window before
                    // reporting `TimedOut`.
                    return self
                        .settle_ready_group_convergence_only(&group_id, &bound)
                        .await;
                }
                CatchUpEnd::Cancelled | CatchUpEnd::Stopped => {
                    return Ok(GroupCatchUpOutcome::Cancelled);
                }
                CatchUpEnd::Failed(error) => return Err(error.into()),
            }
        }
    }

    /// Inspect `group_id`'s convergence schedule (running any due epoch-gap
    /// handoff first) and report `(active_pass_delay_ms, schedule, caught_up)`.
    fn check_catch_up_convergence_state(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(Option<u64>, ConvergenceScheduleState, bool), AppError> {
        self.queue_epoch_gap_handoff_for_group(group_id);
        // Only wait for an active MLS convergence pass (`pass_delay`), never
        // for multi-day deferred-peel residence TTLs or scheduled self-remove
        // timers that `convergence_schedule_state` also folds into
        // `Collecting`.
        let pass_delay = self.runtime.prepare_convergence_cutoff_delay_ms(group_id)?;
        let schedule = self.convergence_schedule_state(group_id)?;
        let caught_up = self.is_group_caught_up_for_catch_up(group_id)?;
        Ok((pass_delay, schedule, caught_up))
    }

    /// Whether `group_id` is genuinely free of any epoch-gap catch-up hold.
    /// While an epoch-gap handoff is still queued in `Advance` mode (for
    /// example an active pass is collecting, a deferred-peel replay is due, or
    /// re-arm persistence is buffered), the durable row still names the older
    /// epoch, so the group is not yet confirmed caught up.
    fn is_group_caught_up_for_catch_up(&self, group_id: &GroupId) -> Result<bool, AppError> {
        if self.app.cursor_persistence() == crate::CursorPersistence::Advance
            && self.has_epoch_gap_handoff(group_id)
        {
            return Ok(false);
        }
        let current_epoch = self.runtime.group_record(group_id)?.epoch;
        let now_ms = recovery::wall_now_ms()?;
        Ok(!self.group_change_catching_up(group_id, current_epoch, now_ms)?)
    }

    async fn settle_ready_group_convergence_only(
        &mut self,
        group_id: &GroupId,
        bound: &PassBound,
    ) -> Result<GroupCatchUpOutcome, AppError> {
        loop {
            let (pass_delay, schedule, caught_up) =
                self.check_catch_up_convergence_state(group_id)?;
            if caught_up {
                return Ok(GroupCatchUpOutcome::CaughtUp);
            }
            if bound.stop.is_cancelled() {
                return Ok(GroupCatchUpOutcome::Cancelled);
            }
            if Instant::now() >= bound.deadline {
                return Ok(GroupCatchUpOutcome::TimedOut);
            }
            if pass_delay.is_some_and(|ms| ms > 0)
                || !matches!(schedule, ConvergenceScheduleState::Ready)
            {
                return Ok(GroupCatchUpOutcome::TimedOut);
            }
            let outcome = self
                .advance_convergence_pass_for_catch_up(group_id, convergence_yield_signal(bound))
                .await?;
            let progressed = convergence_pass_progressed(&outcome);
            self.pending_applied_sync_summary.merge(outcome.summary);
            if !progressed {
                // A deferred-peel replay pass at an intermediate epoch can
                // inspect all deferred rows without decrypting any
                // (`!progressed`), moving `deferred_peel_cutoff_delay_ms` off
                // `Some(0)` so `convergence_schedule_state` can now run
                // `finish_epoch_gap_handoff`.
                let (_, _, caught_up) = self.check_catch_up_convergence_state(group_id)?;
                return Ok(if caught_up {
                    GroupCatchUpOutcome::CaughtUp
                } else if bound.stop.is_cancelled() {
                    GroupCatchUpOutcome::Cancelled
                } else {
                    GroupCatchUpOutcome::TimedOut
                });
            }
        }
    }

    async fn settle_group_convergence_within(
        &mut self,
        group_id: &GroupId,
        bound: &PassBound,
    ) -> Result<GroupCatchUpOutcome, AppError> {
        loop {
            let (pass_delay, schedule, caught_up) =
                self.check_catch_up_convergence_state(group_id)?;
            if bound.stop.is_cancelled() {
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
            // Wait out an active MLS convergence pass before running
            // `advance_convergence_pass_for_catch_up` or deciding
            // `StillBehind`. `convergence_schedule_state` folds a ready
            // deferred-peel sweep (`deferred_peel_cutoff_delay_ms == Some(0)`)
            // into `Ready` ahead of a collecting pass's cutoff; advancing on
            // that `Ready` while `pass_delay > 0` only scans deferred rows at
            // the old epoch (`!progressed`) and would otherwise return
            // `StillBehind` before the newly admitted Commit settles.
            if matches!(
                schedule,
                ConvergenceScheduleState::Ready | ConvergenceScheduleState::Collecting { .. }
            ) && let Some(remaining_ms) = pass_delay.filter(|&ms| ms > 0)
            {
                if caught_up {
                    return Ok(GroupCatchUpOutcome::CaughtUp);
                }
                let wake_at = (now + Duration::from_millis(remaining_ms)).min(bound.deadline);
                tokio::select! {
                    biased;
                    () = bound.stop.cancelled() => {
                        return Ok(GroupCatchUpOutcome::Cancelled);
                    }
                    () = tokio::time::sleep_until(wake_at) => {}
                }
                if Instant::now() >= bound.deadline {
                    return Ok(GroupCatchUpOutcome::TimedOut);
                }
                continue;
            }
            match schedule {
                ConvergenceScheduleState::Ready => {
                    // Yield dispensable secondary relay retries and optional
                    // size-limit warmups as soon as the catch-up deadline
                    // expires, the caller cancels, or runtime shutdown begins;
                    // skip account-wide invite/auto-recovery maintenance so
                    // catch-up stays scoped to `group_id`.
                    let outcome = self
                        .advance_convergence_pass_for_catch_up(
                            group_id,
                            convergence_yield_signal(bound),
                        )
                        .await?;
                    let progressed = convergence_pass_progressed(&outcome);
                    self.pending_applied_sync_summary.merge(outcome.summary);
                    if !progressed {
                        // A deferred-peel replay pass at an intermediate epoch
                        // can inspect all deferred rows without decrypting any
                        // (`!progressed`), moving
                        // `deferred_peel_cutoff_delay_ms` off `Some(0)` so
                        // `convergence_schedule_state` can now run
                        // `finish_epoch_gap_handoff`.
                        let (_, _, caught_up) = self.check_catch_up_convergence_state(group_id)?;
                        return Ok(if caught_up {
                            GroupCatchUpOutcome::CaughtUp
                        } else if bound.stop.is_cancelled() {
                            GroupCatchUpOutcome::Cancelled
                        } else if Instant::now() >= bound.deadline {
                            GroupCatchUpOutcome::TimedOut
                        } else {
                            GroupCatchUpOutcome::StillBehind
                        });
                    }
                }
                ConvergenceScheduleState::Collecting { .. }
                | ConvergenceScheduleState::Idle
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

fn convergence_yield_signal(
    bound: &PassBound,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    let stop = bound.stop.clone();
    let deadline = bound.deadline;
    async move {
        tokio::select! {
            biased;
            () = stop.cancelled() => {}
            () = tokio::time::sleep_until(deadline) => {}
        }
    }
}

fn convergence_pass_progressed(
    outcome: &crate::client::sync::ScheduledConvergencePassOutcome,
) -> bool {
    outcome.made_progress
        || !outcome.summary.joined_groups.is_empty()
        || !outcome.summary.messages.is_empty()
        || !outcome.summary.events.is_empty()
        || !outcome.summary.projection_updates.is_empty()
        || !outcome.summary.epoch_stall_escalations.is_empty()
}

/// Cap a single untried relay fetch's sub-bound when multiple outstanding
/// candidates (untried plus previously cut siblings awaiting retry) remain, so
/// one slow or hung relay cannot starve healthy siblings. Relays cut by this
/// sub-bound are retried with the remaining budget once all untried siblings
/// have answered, without ever dropping a slow or non-cooling hung relay from
/// the ordinary admission frontier (if a non-cooling relay remains unanswered at
/// the deadline, catch-up returns `TimedOut` with staged events preserved for
/// background recovery).
fn fetch_sub_bound_for_sibling_fairness(
    parent: &PassBound,
    remaining_candidates: usize,
) -> Option<PassBound> {
    if remaining_candidates <= 1 {
        return None;
    }
    let now = Instant::now();
    let remaining = parent.deadline.checked_duration_since(now)?;
    let reserve = CATCH_UP_SETTLE_RESERVE.min(remaining / 3);
    let usable = remaining.saturating_sub(reserve);
    let divisor = u32::try_from(remaining_candidates).unwrap_or(u32::MAX);
    let fetch_budget = usable / divisor;
    if fetch_budget.is_zero() {
        return None;
    }
    Some(PassBound {
        deadline: now + fetch_budget,
        stop: parent.stop.child_token(),
        repair_until: parent.repair_until,
    })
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
    Fetch {
        candidate: Box<Candidate>,
        remaining_candidates: usize,
        retry_cut: bool,
    },
    NoWork,
}

impl<H: RunnerHost> RecoveryRunner<H> {
    /// Serve one bounded, targeted single-group catch-up at this step boundary.
    /// Scoped strictly to `group_id`'s current and retained routes; never
    /// widens or re-arms unrelated groups.
    #[cfg(test)]
    pub(crate) async fn catch_up_group(
        &mut self,
        group_id: &[u8],
        start_epoch: u64,
        bound: &PassBound,
    ) -> CatchUpEnd {
        self.catch_up_group_pass(
            CatchUpRequest {
                group_id: group_id.to_vec(),
                start_epoch,
                reopen_gap: true,
                exhausted_units: BTreeSet::new(),
                cut_units: BTreeSet::new(),
            },
            bound,
        )
        .await
    }

    pub(crate) async fn catch_up_group_pass(
        &mut self,
        request: CatchUpRequest,
        bound: &PassBound,
    ) -> CatchUpEnd {
        let CatchUpRequest {
            group_id,
            start_epoch,
            reopen_gap,
            mut exhausted_units,
            mut cut_units,
        } = request;
        let group_id = group_id.as_slice();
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
        let mut admitted_any = false;
        loop {
            match self.admit_group_batch(group_id, bound).await {
                Ok(AdmitGroupBatch::Admitted) => {
                    admitted_any = true;
                    continue;
                }
                Ok(AdmitGroupBatch::Empty) => break,
                Ok(AdmitGroupBatch::Stalled) => {
                    admission_stalled = true;
                    break;
                }
                Ok(AdmitGroupBatch::Failed(error)) => return CatchUpEnd::Failed(error),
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
            .scoped_debt_turn(group_id, Some(bound), move |turn, admission| {
                prepare_group_catch_up(turn, admission, &target, start_epoch, reopen_gap)
            })
            .await
        {
            None => return CatchUpEnd::Stopped,
            Some(Err(error)) => return CatchUpEnd::Failed(error),
            Some(Ok(prepared)) => prepared,
        };
        let (requested, routes) = match prepared {
            PrepareCatchUp::CaughtUp => {
                return CatchUpEnd::CaughtUp {
                    exhausted_units,
                    cut_units,
                };
            }
            PrepareCatchUp::StillBehind => return CatchUpEnd::StillBehind,
            PrepareCatchUp::Ready { requested, routes } => (requested, routes),
        };

        let catch_up_bound = PassBound {
            repair_until: Some(requested),
            ..bound.clone()
        };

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
            let cut = cut_units.clone();
            let check_admit = !admission_stalled;
            let step = match self
                .scoped_debt_turn(group_id, Some(&catch_up_bound), move |turn, admission| {
                    survey_group_catch_up(
                        turn,
                        admission,
                        &policy,
                        &target,
                        start_epoch,
                        &exhausted,
                        &cut,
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
                CatchUpStep::CaughtUp => {
                    break CatchUpEnd::CaughtUp {
                        exhausted_units,
                        cut_units,
                    };
                }
                CatchUpStep::NoWork => break CatchUpEnd::StillBehind,
                CatchUpStep::Admit => match self.admit_group_batch(group_id, &catch_up_bound).await
                {
                    Ok(AdmitGroupBatch::Admitted) => admitted_any = true,
                    Ok(AdmitGroupBatch::Empty) => {}
                    Ok(AdmitGroupBatch::Stalled) => admission_stalled = true,
                    Ok(AdmitGroupBatch::Failed(error)) => break CatchUpEnd::Failed(error),
                    Err(PrepareExit::Stopped) => break CatchUpEnd::Stopped,
                    Err(PrepareExit::Idle { .. }) => {
                        break if catch_up_bound.stop.is_cancelled() {
                            CatchUpEnd::Cancelled
                        } else {
                            CatchUpEnd::TimedOut
                        };
                    }
                },
                CatchUpStep::Fetch {
                    candidate,
                    remaining_candidates,
                    retry_cut,
                } => {
                    // If we already admitted staged events for `group_id` in
                    // this pass, yield back to settle any newly opened
                    // convergence pass before opening another slow relay wait.
                    if admitted_any {
                        break CatchUpEnd::NeedsSettle {
                            exhausted_units,
                            cut_units,
                        };
                    }
                    let key = candidate.key.clone();
                    if retry_cut {
                        cut_units.remove(&key);
                    }
                    let compares = self.memory.compares(&key.relay, self.host.now_seconds())
                        != super::select::Compares::Never;
                    let ctx = self.lane_context();
                    let (fetch_bound, used_sub_bound) = if retry_cut {
                        // All untried siblings already answered; give this cut
                        // relay the full remaining budget so healthy slow
                        // relays finish cleanly without leaving the frontier.
                        (catch_up_bound.clone(), false)
                    } else {
                        match fetch_sub_bound_for_sibling_fairness(
                            &catch_up_bound,
                            remaining_candidates,
                        ) {
                            Some(sub) => (sub, true),
                            None => (catch_up_bound.clone(), false),
                        }
                    };
                    let outcome = ctx
                        .execute_catch_up(
                            *candidate,
                            compares,
                            self.seen_connectivity_restored,
                            &fetch_bound,
                            self.cancel.child_token(),
                        )
                        .await;
                    match self.apply_lane_outcome(outcome) {
                        Step::Stopped => break CatchUpEnd::Stopped,
                        Step::Raced => {
                            exhausted_units.insert(key);
                        }
                        Step::Idle { .. } => {
                            if self.cancel.is_cancelled() {
                                break CatchUpEnd::Stopped;
                            }
                            if catch_up_bound.stop.is_cancelled() {
                                break CatchUpEnd::Cancelled;
                            }
                            if used_sub_bound && Instant::now() < catch_up_bound.deadline {
                                // Cut by our sibling-fairness sub-deadline:
                                // keep it on the frontier and retry with the
                                // remaining budget after untried siblings run.
                                cut_units.insert(key);
                                admission_stalled = false;
                                continue;
                            }
                            break CatchUpEnd::TimedOut;
                        }
                        Step::Ran(summary) => {
                            if used_sub_bound
                                && matches!(
                                    summary.outcome,
                                    RecoveryUnitOutcome::Unanswered
                                        | RecoveryUnitOutcome::Advanced
                                        | RecoveryUnitOutcome::Narrowed
                                )
                                && Instant::now() >= fetch_bound.deadline
                                && Instant::now() < catch_up_bound.deadline
                            {
                                // Cut by our sibling-fairness sub-deadline
                                // (`SweepEnd::Cancelled` settles as
                                // `Unanswered`, with a partial reply's events
                                // staged, or `Advanced` if slices landed
                                // first): keep it on the frontier and retry
                                // with the remaining budget after untried
                                // siblings run.
                                cut_units.insert(key);
                                admission_stalled = false;
                            } else if matches!(
                                summary.outcome,
                                RecoveryUnitOutcome::Advanced | RecoveryUnitOutcome::Narrowed
                            ) {
                                // Newly staged events may unblock admission,
                                // and a narrower request may be proven.
                                admission_stalled = false;
                            } else {
                                // Try each non-advancing unit at most once per
                                // catch-up call so dead/cooling/empty relays
                                // never spin within the budget.
                                exhausted_units.insert(key);
                                admission_stalled = false;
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
    reopen_gap: bool,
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
    if !reopen_gap {
        return Ok(PrepareCatchUp::Ready {
            requested: turn.now,
            routes: group_routes,
        });
    }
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
        // Keep the live-tail ceiling (`turn.owed_until`) when it leaves a
        // non-empty history window (e.g. a live subscription starting inside
        // the visit window); fall back to the route-capped repair ceiling
        // (`turn.checked_until(route)`, respecting retained `goal_until`) only
        // when a standing live tail predating `effective_since` collapses the
        // live check range to empty (mdk#5128).
        let copy_floor = app.recovery_copy_floor(group_id)?.unwrap_or(0);
        let mut refresh_entries: Vec<(&TransportReconciliationRoute, u64, Vec<String>)> =
            Vec::new();
        for ((route, relays), (_, since)) in servable_relays.iter().zip(&floors) {
            let effective_since = (*since).max(copy_floor);
            let visit_until = gap.visit_until_seconds.max(effective_since);
            let repair_ceiling = turn.checked_until(route).min(visit_until);
            let mut covered_relays = Vec::new();
            for relay in relays {
                let live_ceiling = turn.owed_until(route, relay).min(visit_until);
                let ceiling = if effective_since <= live_ceiling {
                    live_ceiling
                } else {
                    repair_ceiling
                };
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
#[expect(
    clippy::too_many_arguments,
    reason = "catch-up survey passes target group, epoch, exhausted/cut sets, and admission flag explicitly"
)]
fn survey_group_catch_up<'t>(
    turn: &DebtTurn<'t>,
    admission: &mut Admission<'t>,
    policy: &RecoveryRunnerPolicy,
    group_id: &[u8],
    start_epoch: u64,
    exhausted_units: &BTreeSet<UnitKey>,
    cut_units: &BTreeSet<UnitKey>,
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
    let mut best_untried: Option<Candidate> = None;
    let mut remaining_untried = 0usize;
    let mut best_cut: Option<Candidate> = None;
    let mut remaining_cut = 0usize;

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
            let is_cut = cut_units.contains(&key);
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
            if is_cut {
                remaining_cut += 1;
                let replace = match &best_cut {
                    None => true,
                    Some(current) => catch_up_order(&candidate) < catch_up_order(current),
                };
                if replace {
                    best_cut = Some(candidate);
                }
            } else {
                remaining_untried += 1;
                let replace = match &best_untried {
                    None => true,
                    Some(current) => catch_up_order(&candidate) < catch_up_order(current),
                };
                if replace {
                    best_untried = Some(candidate);
                }
            }
        }
    }

    Ok(match (best_untried, best_cut) {
        (Some(candidate), _) => CatchUpStep::Fetch {
            candidate: Box::new(candidate),
            remaining_candidates: remaining_untried + remaining_cut,
            retry_cut: false,
        },
        (None, Some(candidate)) => CatchUpStep::Fetch {
            candidate: Box::new(candidate),
            remaining_candidates: remaining_cut,
            retry_cut: true,
        },
        (None, None) => CatchUpStep::NoWork,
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

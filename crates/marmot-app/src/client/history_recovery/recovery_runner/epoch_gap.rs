//! Bounded return visits authorized by unresolved durable epoch-gap demand.
//!
//! Reopening a retained goal lets the ordinary runner resume from its ledger
//! cursor. A non-final visit advances this separate durable backoff once each
//! source is covered or has failed off the admission frontier, at least one
//! required source completed its sweep (or all stopped pursuing), and the
//! group's releasable staging drained; the final exhausting visit waits until
//! every pursued required source covers its visit window or stops pursuing
//! before parking `NeedsDeepRepair`. Failure never certifies coverage; partial
//! sweep progress cannot forgive the budget. Healthy periodic re-checks remain
//! NIP-77-only. Storage begins a rejoined group's visit no lower than its
//! rejoin's floor, so it never reopens what lay before the copy, and a visit
//! completes from that floor.

use std::collections::{BTreeMap, BTreeSet};

use cgka_traits::storage::StorageResult;
use storage_sqlite::{RecoveryEpochGapScope, TRANSPORT_RECONCILIATION_RETENTION_SECS};

use super::admission::{Admission, Stalled};
use super::{DebtTurn, RecoveryRunnerPolicy, sooner};
use crate::client::history_recovery::recovery_coverage::epoch_gap_visit_floor;

/// A newly opened visit needs ordinary debt selection before more admission;
/// otherwise ready local history can keep draining in bounded worker batches.
#[derive(Default)]
pub(super) struct Advanced {
    pub(super) next_due: Option<u64>,
    pub(super) started: bool,
    /// Latest visit endpoint by group, including visits in backoff or parked.
    pub(super) visit_ends: BTreeMap<Vec<u8>, u64>,
    /// Groups with an active unresolved epoch gap (excluded from quiet-sweep
    /// batching so epoch-gap handling stays isolated).
    pub(super) active_groups: BTreeSet<Vec<u8>>,
}

/// Groups whose durable `EpochGap` recovery has given up — either parked
/// (`exhausted = 1` or `parked_at_ms IS NOT NULL`) or user-dismissed
/// (`retired = 1`) — and whose current local epoch has not advanced past the
/// stalled epoch.
///
/// Bypassed during explicit `repair_full_history` (`turn.repair_until.is_some()`)
/// so explicit repair still sweeps and re-checks every route (`repair::rearm`
/// unparks `exhausted = 1` while leaving dismissed `retired = 1` rows intact).
/// Once a live Commit or Welcome advances `local_epoch > stalled_epoch`, the
/// group drops out immediately and normal `#h` recovery resumes.
pub(super) fn given_up_groups(turn: &DebtTurn<'_>) -> StorageResult<BTreeSet<Vec<u8>>> {
    if turn.repair_until.is_some() {
        return Ok(BTreeSet::new());
    }
    let gaps = turn.app.recovery_given_up_epoch_gaps()?;
    if gaps.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut epochs: BTreeMap<&[u8], u64> = BTreeMap::new();
    for route in turn.routes {
        if let (Some(group_id), Some(local_epoch)) = (route.group_id.as_deref(), route.local_epoch)
        {
            epochs
                .entry(group_id)
                .and_modify(|seen| *seen = (*seen).max(local_epoch))
                .or_insert(local_epoch);
        }
    }
    Ok(gaps
        .into_iter()
        .filter(|(group_id, stalled_epoch)| {
            epochs
                .get(group_id.as_slice())
                .is_none_or(|local_epoch| *local_epoch <= *stalled_epoch)
        })
        .map(|(group_id, _)| group_id)
        .collect())
}

/// Prepare due return visits and report the earliest future one. This runs in
/// the existing runner's short worker turn, before selecting ordinary debt,
/// reusing the turn's `admission` cache and invalidating cached debt snapshots
/// only when a new visit actually opens.
pub(super) fn advance<'t>(
    turn: &DebtTurn<'t>,
    policy: &RecoveryRunnerPolicy,
    stalled: &Stalled,
    admission: &mut Admission<'t>,
) -> StorageResult<Advanced> {
    let app = turn.app;
    let mut next = None;
    let mut started = false;
    let mut visit_ends = BTreeMap::new();
    let mut active_groups = BTreeSet::new();
    let floor = turn
        .now
        .saturating_sub(TRANSPORT_RECONCILIATION_RETENTION_SECS);
    // Only a park stops visits. Admission's hold below is what keeps a group
    // it cannot drain from being swept.
    for gap in app.recovery_epoch_gaps()? {
        if gap.visits > 0 || gap.in_progress || gap.exhausted {
            visit_ends.insert(gap.group_id.clone(), gap.visit_until_seconds);
        }
        if gap.exhausted || gap.parked_at_ms.is_some() {
            continue;
        }
        active_groups.insert(gap.group_id.clone());
        let routes = turn
            .routes
            .iter()
            .filter(|route| route.group_id.as_deref() == Some(gap.group_id.as_slice()))
            .collect::<Vec<_>>();
        // Route hydration/lifecycle and admission wake the same runner. Neither
        // an absent source nor a suspended copy grants an automatic visit.
        if routes.is_empty()
            || routes
                .iter()
                .any(|route| route.suspended() || stalled.holds(route))
        {
            continue;
        }
        // Only routes with required relays can serve recovery. A retained prior
        // route whose required list is empty must not block the group's other
        // servable routes from visiting.
        let servable = routes
            .into_iter()
            .filter(|route| !route.required.is_empty())
            .collect::<Vec<_>>();
        if servable.is_empty() {
            continue;
        }
        let visit_number = if gap.in_progress {
            gap.visits.max(1)
        } else {
            gap.visits.saturating_add(1)
        };
        let floors = servable
            .iter()
            .map(|route| {
                let since = epoch_gap_visit_floor(
                    app,
                    &route.route,
                    gap.opened_at_ms,
                    visit_number,
                    turn.now,
                    floor,
                )?;
                Ok((route.route.clone(), since))
            })
            .collect::<StorageResult<Vec<_>>>()?;
        let scopes = servable
            .iter()
            .zip(&floors)
            .map(|(route, (_, since))| RecoveryEpochGapScope {
                route: &route.route,
                since_seconds: *since,
                relays: &route.required,
            })
            .collect::<Vec<_>>();
        if gap.in_progress {
            // A rejoined copy's gap is in its own epochs: storage began the
            // visit no lower than the rejoin's floor (mdk#2660 row 11), and
            // what lay before the copy is retired, never covered, so the visit
            // completes from the same floor.
            let copy_floor = app.recovery_copy_floor(&gap.group_id)?.unwrap_or(0);
            let exhausted = gap.visits >= u64::from(policy.unit.break_after_no_progress);
            let final_wait_deadline = gap
                .visit_until_seconds
                .saturating_add(policy.unit.backoff_cap_seconds);
            let wait_for_siblings = exhausted && turn.now < final_wait_deadline;
            let mut complete = true;
            let mut answered = false;
            let mut any_pursued = false;
            for (route, (_, since)) in servable.iter().zip(&floors) {
                let since = (*since).max(copy_floor);
                // If retention overtook the visit, still require proof at the
                // surviving floor instead of certifying an empty interval.
                let visit_until = gap.visit_until_seconds.max(since);
                for relay in &route.required {
                    let ceiling = turn.owed_until(route, relay).min(visit_until);
                    // A retained prior route whose ceiling ended before this
                    // visit's progressive floor owes nothing on this visit and
                    // must not certify `answered` while active routes fail.
                    if since > ceiling {
                        continue;
                    }
                    let covered = app.recovery_coverage_covers(
                        &route.route,
                        std::slice::from_ref(relay),
                        since,
                        ceiling,
                    )?;
                    answered |= covered;
                    if !covered
                        && admission.source_pursued_in_window(route, relay, since, ceiling)?
                    {
                        any_pursued = true;
                        if !admission.source_left_frontier(route, relay)? {
                            complete = false;
                        }
                    }
                }
                if admission.ready_for(route)? {
                    complete = false;
                }
            }
            // The host cleared genuinely resolved epochs before this turn.
            // Only this group's releasable history postpones completion;
            // unrelated staging cannot starve its next visit. On non-final
            // visits, failed or cooling-down sources do not obstruct a healthy
            // sweep, and a transient outage while at least one source is still
            // pursued leaves this visit in progress across backoff and restart.
            // On the final exhausting visit, wait up to one full
            // `backoff_cap_seconds` from the visit's durable start
            // (`visit_until_seconds`) for pursued required sources to cover the
            // visit window or stop pursuing (broken without a probe, retired,
            // or saturated), so a transient sibling cooldown never parks the
            // gap into `NeedsDeepRepair` prematurely while a permanently dead
            // sibling relay cannot wedge the group indefinitely once a healthy
            // required relay has answered. When every required source has
            // stopped pursuing, finish the visit so bounded backoff and
            // eventual parking still make progress instead of freezing
            // `in_progress` forever.
            if !complete || (any_pursued && (wait_for_siblings || !answered)) {
                if complete && answered && any_pursued && wait_for_siblings {
                    next = sooner(next, Some(final_wait_deadline));
                }
                continue;
            }
            let shift = gap.visits.saturating_sub(1).min(63) as u32;
            let delay = policy
                .unit
                .backoff_base_seconds
                .saturating_mul(1_u64 << shift)
                .min(policy.unit.backoff_cap_seconds);
            if app.finish_recovery_epoch_gap_retry(
                gap.ticket, gap.visits, turn.now, delay, exhausted,
            )? {
                if exhausted {
                    admission.invalidate_debt();
                } else {
                    next = sooner(next, Some(turn.now.saturating_add(delay)));
                }
            }
        } else {
            if gap.next_retry_at_seconds > turn.now {
                next = sooner(next, Some(gap.next_retry_at_seconds));
                continue;
            }
            if app.begin_recovery_epoch_gap_retry_scoped(gap.ticket, &scopes, turn.now)? {
                admission.invalidate_debt();
                started = true;
            }
        }
    }
    Ok(Advanced {
        next_due: next,
        started,
        visit_ends,
        active_groups,
    })
}

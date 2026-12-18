//! Choosing the next unit and planning its quantum.
//!
//! The survey and the begin turn run on the worker and read debt with that
//! turn's live tails. The order runs off the worker over the survey's facts
//! and the runner's memory: the class (held open conversation windows, then
//! open conversation windows and the inbox, then background groups with
//! buffered live frames held behind a fence, then quiet fenced background
//! groups, then other unfenced healthy required relays, then demoted slow
//! background relays, then best-effort relays), then units not yet served this
//! round, then healthy relays (`unreachable_streak == 0`) ahead of degraded
//! relays (`unreachable_streak > 0`), then the smallest route debt, then the
//! relay furthest behind on its route, then the least recently served. A class
//! always goes before the next one. Within a class, every eligible unit runs
//! once per round, so a large group is served every round and cannot starve
//! small debts. A held group stays ahead of quiet fenced and unfenced peers in
//! its tier only until its fence clears (or slow-route demotion / per-route
//! quotas / backoff pause it), which bounds its debt. A re-check
//! ([`super::recheck`]) runs only when no debt unit is eligible, healthy
//! relays first and least recently served first.

use std::collections::{BTreeMap, BTreeSet};

use cgka_traits::storage::StorageResult;
use marmot_forensics::RecoveryRunnerChange;
use storage_sqlite::{
    RecoveryCoverageMark, RecoveryRelayCaps, RecoveryRouteSchedule, RecoveryUnit,
    RecoveryUnitPolicy, RecoveryUnitState, SqliteAppStorage, TransportReconciliationRoute,
};
use transport_nostr_adapter::sweep::{RelayCaps, SweepRange, SweepRoute};

use super::admission::{Admission, Stalled};
use super::compare::{self, ComparePlan};
use super::policy::{BackoffMap, WakeScope};
use super::quantum::QuantumReport;
use super::{
    DebtTurn, PriorityHints, RecoveryRunnerPolicy, RunnerRoute, UnitKey, fetch_route, recheck,
    recovery_caps,
};
use storage_sqlite::RecoveryUnitOutcome;

/// One owing unit, as the survey found it. Not `Debug`: it carries its unit.
#[derive(Clone)]
pub(super) struct Candidate {
    pub(super) key: UnitKey,
    /// The MLS group its route carries, for the audit.
    pub(super) group_id: Option<Vec<u8>>,
    pub(super) best_effort: bool,
    /// Finite upper bound for passive acquisition without a standing tail, if
    /// any.
    pub(super) fetch_until: Option<u64>,
    /// Seconds owed after the live tail.
    pub(super) owed_seconds: u64,
    /// The first owed second: where this relay stands on its route.
    pub(super) position: u64,
    /// The inclusive end of the first owed range, for quiet-sweep overlap
    /// pre-filtering.
    pub(super) first_until: u64,
    pub(super) last_served_at: Option<u64>,
    /// The earliest second the unit itself may run (its backoff or re-check
    /// schedule, separate from its relay's cooldown).
    pub(super) due_at: u64,
    /// Whether this candidate's group route has crossed the durable slow-route
    /// demotion threshold (always `false` for `Inbox`, best-effort, and
    /// explicit repair).
    pub(super) route_demoted: bool,
    /// Earliest second this candidate's group route may run under durable
    /// slow-route backoff and per-route rolling-hour quotas (`0` when eligible
    /// now, or for `Inbox`, best-effort, and explicit repair).
    pub(super) route_due_at: u64,
    /// Relay's current consecutive unreachable streak (`0` when healthy).
    pub(super) relay_unreachable_streak: u32,
    /// Relay's active cooldown `(since, until)` with `until > now`, if any.
    pub(super) relay_cooldown: Option<(u64, u64)>,
    /// Largest `observed_cap` seen on any current unit of this relay during
    /// the survey, supplying relay-wide count-proof evidence without extra SQL.
    pub(super) relay_observed_cap: Option<u32>,
    /// It waits for new evidence, not for time: a broken unit without a probe,
    /// a suspended group, or a relay staging holds back. Or for admission: a
    /// group it cannot drain, whose hold or wait ends at admission's own due
    /// time.
    pub(super) blocked: bool,
    /// A re-check pass rather than debt: `owed_seconds` are what it still
    /// checks and `position` where it resumes.
    pub(super) recheck: bool,
}

/// Every owing unit of the current routes, read in one debt turn.
pub(super) struct Survey {
    pub(super) candidates: Vec<Candidate>,
    /// Re-check units, due or not.
    pub(super) rechecks: Vec<Candidate>,
    /// The account breaker's pause, while a cap is reached.
    pub(super) paused_until: Option<u64>,
    /// The routes whose units hold their group's live frames behind a fence.
    pub(super) fenced: BTreeSet<TransportReconciliationRoute>,
    /// Routes of groups that currently have at least one buffered live frame
    /// held behind a fence in the transport adapter (expanded across all
    /// routes sharing each such group's frontier).
    pub(super) held_frames: BTreeSet<TransportReconciliationRoute>,
    /// The routes whose group has a conversation window open.
    pub(super) window: BTreeSet<TransportReconciliationRoute>,
    /// The routes with a required unit still catching up: it owes history
    /// after its live tail and is neither broken (even while probing) nor
    /// suspended ([`RunnerHost::surveyed`](super::RunnerHost)). Hosts see
    /// only routes, so which of a route's relays still owe is left out.
    pub(super) catching_up: BTreeSet<TransportReconciliationRoute>,
    /// When the earliest timed probe of a broken unit on a relay a current,
    /// unsuspended route requires falls due. Its unit is blocked until a debt
    /// turn arms it, so an idle runner wakes for it.
    pub(super) probe_due: Option<u64>,
    /// Groups with an active unresolved epoch gap, excluded from multi-`#h`
    /// quiet-sweep batching.
    pub(super) epoch_gap_groups: BTreeSet<Vec<u8>>,
}

/// One picked unit plus optional quiet-sweep batch peers on the same relay.
#[derive(Clone)]
pub(super) struct PickedWork {
    pub(super) primary: Candidate,
    /// Additional eligible group-route candidates on `primary.key.relay` with
    /// overlapping owed windows, up to `max_quiet_sweep_batch_routes - 1`.
    pub(super) batch_peers: Vec<Candidate>,
    /// Whether `primary` (and every same-class, same-fence-state batch peer)
    /// is serving a live fence (`hints.held` or `survey.fenced`), for
    /// `RecoveryRunnerPurpose::Fenced` audit attribution.
    pub(super) fenced: bool,
}

pub(super) enum PickMany {
    Units {
        units: Vec<PickedWork>,
        /// Earliest due second among remaining ineligible candidates/probes so
        /// partial lane fills (`units.len() < max_lanes`) still schedule a wake
        /// for cooling or backed-off relays while slow lanes stay in flight.
        next_due: Option<u64>,
    },
    Idle {
        next_due: Option<u64>,
    },
}

/// What the runner keeps in memory between steps. A restart forgets it,
/// which costs order and at most one extra attempt per best-effort relay,
/// never debt.
#[derive(Default)]
pub(super) struct Memory {
    /// Units served in the current round.
    served: BTreeSet<UnitKey>,
    /// Each route's last observed event rate: events over proved seconds.
    rates: BTreeMap<TransportReconciliationRoute, (u64, u64)>,
    /// Units held back after local failures: until when, and the failures in
    /// a row.
    local: BackoffMap<UnitKey>,
    /// Each best-effort unit's first owed second at its last attempt that
    /// made no progress. A loss that moves it earlier is new debt; growth at
    /// the newest end, or an un-cover after it, is not.
    best_effort: BTreeMap<UnitKey, u64>,
    /// Relays that would not compare since they last reconnected: their debt
    /// is swept and they are not re-checked.
    uncomparable: BTreeSet<String>,
    /// Re-checks held back after quanta that moved their pass nowhere: until
    /// when, and how many in a row.
    recheck_holds: BackoffMap<UnitKey>,
    /// Re-checks served in the current explicit pass.
    rechecks_served: BTreeSet<UnitKey>,
    /// Bounded reconnect probes for relays currently in a durable cooldown
    /// spell `(cooldown_since_seconds, armed)`. At most one probe per
    /// continuous outage spell (`cooldown_since`) bypasses an active cooldown:
    /// a legitimate reconnect after an outage wakes immediately, while rapid
    /// 5-second reconnect flaps cannot re-arm a spent probe or reset
    /// exponential backoff before a recovery attempt actually answers.
    reconnect_probes: BTreeMap<String, (u64, bool)>,
    /// Relays that rejected multi-`#h` filtering (e.g. non-rate-limit
    /// `CLOSED`), suppressing batched REQs across that relay until the
    /// cooldown expires.
    batch_suppressed_relays: BTreeMap<String, u64>,
    /// Individual route units that contributed to a saturated/truncated
    /// batched REQ, excluded from batching until their cooldown expires while
    /// quiet routes on the same relay continue batching.
    batch_suppressed_units: BTreeMap<UnitKey, u64>,
}

/// Duration to suppress multi-`#h` batching (relay-wide after a non-rate-limit
/// `CLOSED`, or route-scoped after a saturated/truncated batched reply).
pub(super) const BATCH_SATURATION_COOLDOWN_SECS: u64 = 10 * 60;

impl Memory {
    pub(super) fn new_round(&mut self) {
        self.served.clear();
        self.rechecks_served.clear();
    }

    pub(super) fn mark_served(&mut self, key: UnitKey) {
        self.served.insert(key);
    }

    pub(super) fn active_local_holds(&self, now: u64) -> BTreeSet<UnitKey> {
        self.local.active_keys(now)
    }

    /// Suppress multi-`#h` batching across `relay` until `until` after a
    /// relay-level filter rejection.
    pub(super) fn suppress_batch_relay(&mut self, relay: &str, until: u64) {
        let entry = self
            .batch_suppressed_relays
            .entry(relay.to_owned())
            .or_insert(0);
        *entry = (*entry).max(until);
    }

    /// Suppress multi-`#h` batching for the specific route units in `keys`
    /// until `until` after a batched REQ saturated or truncated.
    pub(super) fn suppress_batch_units(&mut self, keys: &[UnitKey], until: u64) {
        for key in keys {
            let entry = self.batch_suppressed_units.entry(key.clone()).or_insert(0);
            *entry = (*entry).max(until);
        }
    }

    /// Whether multi-`#h` batching is currently permitted for `key`.
    pub(super) fn batch_allowed(&self, key: &UnitKey, now: u64) -> bool {
        self.batch_suppressed_relays
            .get(&key.relay)
            .is_none_or(|&until| until <= now)
            && self
                .batch_suppressed_units
                .get(key)
                .is_none_or(|&until| until <= now)
    }

    /// A genuine OS connectivity restoration refreshes spent per-spell
    /// reconnect-probe allowances across relays while preserving any already
    /// armed-but-unspent probe grants waiting behind occupied lanes.
    pub(super) fn connectivity_restored(&mut self) {
        self.reconnect_probes.retain(|_, (_, armed)| *armed);
        self.batch_suppressed_relays.clear();
        self.batch_suppressed_units.clear();
    }

    /// An explicit repair re-armed every unit: what this runner holds back
    /// on its own is due again too, and a relay that would not compare is
    /// asked again, as after a reconnect.
    pub(super) fn rearmed(&mut self) {
        self.local.clear_all();
        self.best_effort.clear();
        self.uncomparable.clear();
        self.recheck_holds.clear_all();
        self.reconnect_probes.clear();
        self.batch_suppressed_relays.clear();
        self.batch_suppressed_units.clear();
    }

    pub(super) fn relay_reconnected(&mut self, relay: &str, cooldown: Option<(u64, bool)>) {
        self.best_effort.retain(|key, _| key.relay != relay);
        self.uncomparable.remove(relay);
        self.recheck_holds.retain(|key| key.relay != relay);
        self.batch_suppressed_relays.remove(relay);
        self.batch_suppressed_units
            .retain(|key, _| key.relay != relay);
        match cooldown {
            // Active cooldown: arm at most one probe per continuous outage
            // spell (`spell_since`). A spell already armed or spent stays as is.
            Some((spell_since, true)) => match self.reconnect_probes.get(relay).copied() {
                Some((seen_since, _)) if seen_since == spell_since => {}
                _ => {
                    self.reconnect_probes
                        .insert(relay.to_owned(), (spell_since, true));
                }
            },
            // Expired cooldown whose outage spell has not yet answered: keep
            // any spent marker for this spell so a subsequent failure and flap
            // cannot re-arm a probe for the same spell.
            Some((spell_since, false)) => {
                if self
                    .reconnect_probes
                    .get(relay)
                    .is_some_and(|&(seen_since, _)| seen_since != spell_since)
                {
                    self.reconnect_probes.remove(relay);
                }
            }
            // No durable outage spell: clear any old marker.
            None => {
                self.reconnect_probes.remove(relay);
            }
        }
    }

    /// The outage spell's `cooldown_since` if `candidate` holds an armed
    /// reconnect probe for its relay's active cooldown.
    pub(super) fn probe_since(&self, candidate: &Candidate) -> Option<u64> {
        candidate
            .relay_cooldown
            .map(|(since, _)| since)
            .filter(|&since| {
                matches!(
                    self.reconnect_probes.get(&candidate.key.relay),
                    Some(&(armed_since, true)) if armed_since == since
                )
            })
    }

    /// Effective cooldown due second for `candidate` (`0` when no cooldown is
    /// active or an armed reconnect probe bypasses it).
    pub(super) fn cooldown_due(&self, candidate: &Candidate) -> u64 {
        match candidate.relay_cooldown {
            Some(_) if self.probe_since(candidate).is_some() => 0,
            Some((_, until)) => until,
            None => 0,
        }
    }

    /// Consume an armed reconnect probe as soon as its attempt begins so a
    /// timeout (`Unanswered`), refusal, failure, or cancellation can never
    /// spin on the same probe.
    pub(super) fn spend_reconnect_probe(&mut self, relay: &str, probe_since: Option<u64>) {
        if let Some(since) = probe_since {
            self.reconnect_probes
                .insert(relay.to_owned(), (since, false));
        }
    }

    /// Clear any reconnect-probe marker once a recovery attempt actually
    /// answered and cleared the relay's durable outage spell in storage.
    pub(super) fn settle_reconnect_probe(&mut self, relay: &str, outcome: RecoveryUnitOutcome) {
        if matches!(
            outcome,
            RecoveryUnitOutcome::Advanced | RecoveryUnitOutcome::NoProgress
        ) {
            self.reconnect_probes.remove(relay);
        }
    }

    /// Whether the relay may compare.
    pub(super) fn compares(&self, relay: &str) -> bool {
        !self.uncomparable.contains(relay)
    }

    /// The relay would not compare (`compare::would_not_compare`).
    pub(super) fn would_not_compare(&mut self, relay: &str) {
        self.uncomparable.insert(relay.to_owned());
    }

    /// Record a settled re-check quantum. An answer that moved its pass clears
    /// the hold; one the runner preempted changes nothing; any other (a
    /// failure, or an answer that moved nothing) is held back on the unit
    /// backoff's doubling.
    pub(super) fn recheck_settled(
        &mut self,
        key: &UnitKey,
        moved: bool,
        outcome: RecoveryUnitOutcome,
        now: u64,
        policy: &RecoveryRunnerPolicy,
    ) {
        use RecoveryUnitOutcome as Outcome;
        match outcome {
            Outcome::Unanswered => {}
            Outcome::Advanced | Outcome::NoProgress | Outcome::NothingOwed if moved => {
                self.recheck_holds.clear(key);
            }
            _ => {
                self.recheck_holds
                    .record_failure(key.clone(), now, |failures| {
                        policy.recheck_backoff_seconds(failures)
                    });
            }
        }
    }

    /// Record a settled quantum.
    pub(super) fn settled(
        &mut self,
        candidate: &Candidate,
        report: Option<&QuantumReport>,
        outcome: RecoveryUnitOutcome,
        now: u64,
        policy: &RecoveryRunnerPolicy,
    ) {
        if outcome == RecoveryUnitOutcome::LocalFailure {
            self.local
                .record_failure(candidate.key.clone(), now, |failures| {
                    policy.local_failure_backoff_seconds(failures)
                });
        } else {
            self.local.clear(&candidate.key);
        }
        if let Some(report) = report.filter(|report| report.proved_seconds > 0) {
            self.rates.insert(
                candidate.key.route.clone(),
                (report.proved_events, report.proved_seconds),
            );
        }
        if candidate.best_effort {
            match outcome {
                RecoveryUnitOutcome::Advanced => {
                    self.best_effort.remove(&candidate.key);
                }
                // The runner preempted it, or its own write failed: that was no
                // attempt. A local failure waits out the local hold instead.
                RecoveryUnitOutcome::Unanswered | RecoveryUnitOutcome::LocalFailure => {}
                _ => {
                    self.best_effort
                        .insert(candidate.key.clone(), candidate.position);
                }
            }
        }
    }

    /// The unit's debt in events at the route's last observed rate, or in
    /// seconds when no rate is known or the route was last seen empty.
    fn size(&self, candidate: &Candidate) -> u64 {
        match self.rates.get(&candidate.key.route) {
            Some((events, seconds)) if *events > 0 => {
                let size = u128::from(candidate.owed_seconds) * u128::from(*events)
                    / u128::from((*seconds).max(1));
                u64::try_from(size).unwrap_or(u64::MAX)
            }
            _ => candidate.owed_seconds,
        }
    }
}

/// Whether the route's group is suspended: its copy is Unrecoverable.
pub(super) fn suspended(route: &RunnerRoute) -> bool {
    route.unrecoverable
}

/// One relay's survey health read once per survey turn.
#[derive(Clone, Copy, Default)]
pub(super) struct RelaySurveyHealth {
    pub(super) unreachable_streak: u32,
    /// Active cooldown `(since, until)` with `until > now`.
    pub(super) cooldown: Option<(u64, u64)>,
}

impl RelaySurveyHealth {
    /// Whether this relay's active cooldown blocks an attempt not authorized
    /// by a matching reconnect probe.
    pub(super) fn blocks_attempt(self, allow_cooldown_probe_since: Option<u64>) -> bool {
        self.cooldown
            .is_some_and(|(since, _)| allow_cooldown_probe_since != Some(since))
    }
}

/// Read the relay's current unreachable streak and active cooldown at `now`.
pub(super) fn relay_health(
    app: &SqliteAppStorage,
    seen: &mut BTreeMap<String, RelaySurveyHealth>,
    relay: &str,
    now: u64,
) -> StorageResult<RelaySurveyHealth> {
    if let Some(health) = seen.get(relay) {
        return Ok(*health);
    }
    let health = app
        .recovery_relay_health(relay)?
        .map(|health| RelaySurveyHealth {
            unreachable_streak: health.unreachable_streak,
            cooldown: health.cooldown.filter(|&(_, until)| until > now),
        })
        .unwrap_or_default();
    seen.insert(relay.to_owned(), health);
    Ok(health)
}

/// Per-unit endpoints for passive background work, by the MLS group its
/// route carries (`None` for the inbox). A new staged event can renew its own
/// group's endpoints, and a reconnect only its relay's.
pub(super) type BackgroundWindows = BTreeMap<Option<Vec<u8>>, BTreeMap<UnitKey, u64>>;

/// Current durable visits, the first observation of each unit without a
/// standing tail during this background drain, the last observed un-cover mark
/// for route-scoped loss/receipt renewals, and unit keys currently held back by
/// in-memory local-failure backoff.
pub(super) struct BackgroundSurvey<'a> {
    pub(super) visit_ends: &'a BTreeMap<Vec<u8>, u64>,
    pub(super) windows: &'a mut BackgroundWindows,
    pub(super) uncover_mark: &'a mut Option<RecoveryCoverageMark>,
    pub(super) local_holds: &'a BTreeSet<UnitKey>,
}

/// Durable demotion flag and earliest route-eligible timestamp (`0` when
/// eligible now) for one route from `schedules`. `Inbox`, open conversation
/// windows (`route.window`), and explicit `repair_full_history` passes are
/// always exempt.
pub(super) fn route_pacing_for(
    route: &TransportReconciliationRoute,
    schedules: &BTreeMap<TransportReconciliationRoute, RecoveryRouteSchedule>,
    policy: &RecoveryUnitPolicy,
    exempt: bool,
) -> (bool, u64) {
    if exempt || matches!(route, TransportReconciliationRoute::Inbox) {
        return (false, 0);
    }
    let zero_cap =
        policy.max_route_attempts_per_hour == 0 || policy.max_route_event_bytes_per_hour == 0;
    match schedules.get(route) {
        Some(schedule) => (
            schedule.is_demoted(policy),
            if zero_cap {
                u64::MAX
            } else {
                schedule.route_due_at()
            },
        ),
        None => (false, if zero_cap { u64::MAX } else { 0 }),
    }
}

/// Stable group identifier for a group-route candidate (`None` for `Inbox`).
/// Used to track in-flight groups so demoted slow groups stay capped to at
/// most one concurrent relay lane across relays.
pub(super) fn route_group_key(candidate: &Candidate) -> Option<Vec<u8>> {
    match &candidate.key.route {
        TransportReconciliationRoute::Inbox => None,
        TransportReconciliationRoute::Group(route_id) => Some(
            candidate
                .group_id
                .clone()
                .unwrap_or_else(|| route_id.to_vec()),
        ),
    }
}

/// Survey the current routes' owing debt and re-checks. Nothing is written;
/// when `turn.repair_until.is_none()` newly observed re-check units may be
/// baseline-seeded once so periodic re-checks defer by one interval, while
/// steady-state turns write nothing.
pub(super) fn survey<'t>(
    turn: &DebtTurn<'t>,
    policy: &RecoveryRunnerPolicy,
    stalled: &Stalled,
    admission: &mut Admission<'t>,
    given_up_groups: &BTreeSet<Vec<u8>>,
    mut background: Option<BackgroundSurvey<'_>>,
) -> StorageResult<Survey> {
    let app = turn.app;
    let now = turn.now;
    let paused_until = app
        .recovery_account_paused_until(&policy.unit, now)?
        .filter(|until| *until > now);
    let route_schedules = if turn.repair_until.is_some() {
        BTreeMap::new()
    } else {
        app.recovery_route_schedules(&policy.unit, now)?
    };
    let mut relay_healths = BTreeMap::new();
    let fenced = admission.fenced_routes()?;
    let released = if let Some(bg) = background.as_mut() {
        let mark = app.recovery_coverage_mark()?;
        let released = match *bg.uncover_mark {
            Some(prev) if prev != mark && !bg.windows.is_empty() => {
                match app.recovery_coverage_lost_since(prev)? {
                    None => {
                        bg.windows.clear();
                        BTreeMap::new()
                    }
                    Some(lost_routes) => {
                        if !lost_routes.is_empty() {
                            let lost: BTreeSet<TransportReconciliationRoute> =
                                lost_routes.into_iter().collect();
                            for units in bg.windows.values_mut() {
                                units.retain(|key, _| !lost.contains(&key.route));
                            }
                        }
                        let tracked: Vec<TransportReconciliationRoute> = bg
                            .windows
                            .values()
                            .flat_map(|units| units.keys().map(|key| key.route.clone()))
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        if tracked.is_empty() {
                            BTreeMap::new()
                        } else {
                            app.recovery_coverage_newest_released(tracked.iter())?
                        }
                    }
                }
            }
            _ => BTreeMap::new(),
        };
        *bg.uncover_mark = Some(mark);
        released
    } else {
        BTreeMap::new()
    };
    let mut current_windows = BackgroundWindows::new();
    // Every unit's window first, then one read of all their debts: a turn
    // otherwise takes the ledger once per unit.
    let mut units = Vec::new();
    for route in turn.routes {
        let given_up = route
            .group_id
            .as_deref()
            .is_some_and(|group_id| given_up_groups.contains(group_id));
        for (relay, best_effort) in route.relays() {
            let key = UnitKey {
                route: route.route.clone(),
                relay: relay.to_owned(),
            };
            let history_end = turn.tails.history_end(&route.route, relay);
            // Open-ended work needs a limit independent of the clock, or a
            // drain over slow relays never ends: each answer leaves the next
            // second owed on the relays already served (mdk#3538). A unit
            // owes through where this drain first saw it; an epoch-gap visit,
            // live capture evidence, or a newly released receipt can extend
            // that through its own end. Suspended and given-up routes do not
            // pin a stale window so resuming them observes `now`.
            let fetch_until = background.as_ref().and_then(|bg| {
                if suspended(route)
                    || given_up
                    || route.goal_until.is_some()
                    || history_end.is_some()
                {
                    return None;
                }
                let group = &route.group_id;
                let visit = group.as_ref().and_then(|group| bg.visit_ends.get(group));
                let until = bg
                    .windows
                    .get(group)
                    .and_then(|units| units.get(&key))
                    .copied()
                    .unwrap_or(now)
                    .max(visit.copied().unwrap_or(0))
                    .max(fenced.get(&route.route).copied().unwrap_or(0))
                    .max(released.get(&route.route).copied().unwrap_or(0));
                current_windows
                    .entry(group.clone())
                    .or_default()
                    .insert(key.clone(), until);
                Some(until)
            });
            let owed_until = turn.owed_until_capped(route, relay, fetch_until);
            units.push((route, key, best_effort, fetch_until, owed_until));
        }
    }
    let debts = app.recovery_unit_debts(
        &units
            .iter()
            .map(|(route, key, _, _, owed_until)| (&route.route, key.relay.as_str(), *owed_until))
            .collect::<Vec<_>>(),
    )?;
    let mut candidates = Vec::new();
    let mut catching_up = BTreeSet::new();
    let mut unit_states = BTreeMap::new();
    // Share observed caps only across units of the same route kind on the same
    // relay (Inbox kind-1059 queries vs Group kind-445/#h queries) so a relay
    // with per-kind query caps cannot cross-certify another kind's slices.
    let mut relay_observed_caps = BTreeMap::<(String, bool), u32>::new();
    for ((route, key, best_effort, fetch_until, _), (debt, unit)) in units.into_iter().zip(debts) {
        if let Some(unit) = &unit {
            if let Some(cap) = unit.observed_cap {
                let is_inbox = matches!(route.route, TransportReconciliationRoute::Inbox);
                relay_observed_caps
                    .entry((key.relay.clone(), is_inbox))
                    .and_modify(|max| *max = (*max).max(cap))
                    .or_insert(cap);
            }
            unit_states.insert(key.clone(), unit.clone());
        }
        let Some(first) = debt.first() else {
            continue;
        };
        let owed_seconds = debt
            .iter()
            .map(|range| range.until_seconds - range.since_seconds + 1)
            .fold(0u64, u64::saturating_add);
        let (retry_at, parked, broken) = match (&unit, best_effort) {
            // A best-effort relay keeps no retry state.
            (_, true) | (None, false) => (0, false, false),
            (Some(unit), false) => {
                let parked = matches!(unit.state, RecoveryUnitState::Broken(_));
                (unit.next_attempt_at_seconds, parked, parked && !unit.probe)
            }
        };
        let health = relay_health(app, &mut relay_healths, &key.relay, now)?;
        let given_up = route
            .group_id
            .as_deref()
            .is_some_and(|group_id| given_up_groups.contains(group_id));
        // Nothing is fetched for a group admission cannot drain, and
        // staging holds a relay back until the group's laggard advances or
        // leaves the admission frontier.
        let held_back =
            stalled.holds(route) || admission.backpressured(&key, &policy.staging, true)?;
        let (route_demoted, route_due_at) = if best_effort {
            (false, 0)
        } else {
            route_pacing_for(
                &route.route,
                &route_schedules,
                &policy.unit,
                turn.repair_until.is_some() || route.window,
            )
        };
        // A probe is quiet: one quantum that re-parks or re-arms, never
        // a catch-up the account's status shows. A parked/dismissed EpochGap
        // group is likewise quiesced and excluded from catching_up.
        if !best_effort && !parked && !suspended(route) && !given_up {
            catching_up.insert(route.route.clone());
        }
        candidates.push(Candidate {
            key,
            group_id: route.group_id.clone(),
            best_effort,
            fetch_until,
            owed_seconds,
            position: first.since_seconds,
            first_until: first.until_seconds,
            last_served_at: unit.as_ref().and_then(|unit| unit.last_served_at_seconds),
            due_at: retry_at,
            route_demoted,
            route_due_at,
            relay_unreachable_streak: health.unreachable_streak,
            relay_cooldown: health.cooldown,
            relay_observed_cap: None,
            blocked: broken || suspended(route) || given_up || held_back,
            recheck: false,
        });
    }
    for candidate in &mut candidates {
        let is_inbox = matches!(candidate.key.route, TransportReconciliationRoute::Inbox);
        candidate.relay_observed_cap = relay_observed_caps
            .get(&(candidate.key.relay.clone(), is_inbox))
            .copied();
    }
    if let Some(bg) = &mut background {
        *bg.windows = current_windows;
    }
    let probe_due = app
        .pending_recovery_probes(policy.unit.max_broken_probes)?
        .into_iter()
        .filter(|unit| {
            turn.routes.iter().any(|route| {
                route.route == unit.route
                    && !suspended(route)
                    && !route
                        .group_id
                        .as_deref()
                        .is_some_and(|group_id| given_up_groups.contains(group_id))
                    && route.required.contains(&unit.relay)
            })
        })
        .map(|unit| unit.next_attempt_at_seconds)
        .min();
    let held_groups: BTreeSet<&[u8]> = turn
        .routes
        .iter()
        .filter(|route| turn.live_held_frames.contains(&route.route))
        .filter_map(|route| route.group_id.as_deref())
        .collect();
    let held_frames: BTreeSet<TransportReconciliationRoute> = turn
        .routes
        .iter()
        .filter(|route| {
            turn.live_held_frames.contains(&route.route)
                || route
                    .group_id
                    .as_deref()
                    .is_some_and(|group| held_groups.contains(group))
        })
        .map(|route| route.route.clone())
        .collect();
    // Paused surveys and background surveys (`background.is_some()`, where
    // `pick_many` runs with `new_round = true`) discard `rechecks` whenever
    // the account is paused or an in-scope required debt unit is immediately
    // eligible. Keep this predicate a strict subset of `pick_many`'s
    // eligibility test (including `local_holds` from `Memory::local` so a
    // repeatedly locally failing debt unit cannot starve unrelated rechecks).
    // Foreground passes (`background.is_none()`, `new_round = false`) and
    // direct callers still compute `rechecks` unless paused because
    // `memory.served` can exhaust debt candidates into `pick_rechecks_many`.
    let skip_rechecks = paused_until.is_some()
        || background.as_ref().is_some_and(|bg| {
            candidates.iter().any(|candidate| {
                !candidate.blocked
                    && !candidate.best_effort
                    && candidate.due_at <= now
                    && candidate.route_due_at <= now
                    && candidate.relay_cooldown.is_none()
                    && !bg.local_holds.contains(&candidate.key)
                    && (policy.wake_scope == WakeScope::AllDebt
                        || held_frames.contains(&candidate.key.route))
            })
        });
    let rechecks = if skip_rechecks {
        Vec::new()
    } else {
        recheck::survey(
            turn,
            policy,
            stalled,
            admission,
            given_up_groups,
            &route_schedules,
            &unit_states,
            &mut relay_healths,
        )?
    };
    Ok(Survey {
        candidates,
        rechecks,
        paused_until,
        fenced: fenced.into_keys().collect(),
        held_frames,
        window: turn
            .routes
            .iter()
            .filter(|route| route.window)
            .map(|route| route.route.clone())
            .collect(),
        catching_up,
        probe_due,
        epoch_gap_groups: BTreeSet::new(),
    })
}

/// The class a unit is served in, first to last:
/// 0: an open conversation window with buffered live frames (or explicit held hint),
/// 1: open conversation windows and the inbox,
/// 2: healthy background groups with buffered live frames (or explicit held hint),
/// 3: quiet fenced healthy background groups (sharing a live REQ fence without buffered frames),
/// 4: other unfenced healthy required relays,
/// 5: demoted slow background required relays,
/// 6: best-effort relays.
fn class(
    candidate: &Candidate,
    hints: &PriorityHints,
    fenced: &BTreeSet<TransportReconciliationRoute>,
) -> u8 {
    let route = &candidate.key.route;
    if candidate.best_effort {
        6
    } else if hints.window.contains(route) && hints.held.contains(route) {
        0
    } else if hints.window.contains(route) || *route == TransportReconciliationRoute::Inbox {
        1
    } else if candidate.route_demoted {
        5
    } else if hints.held.contains(route) {
        2
    } else if fenced.contains(route) {
        3
    } else {
        4
    }
}

fn is_epoch_gap(candidate: &Candidate, epoch_gap_groups: &BTreeSet<Vec<u8>>) -> bool {
    candidate
        .group_id
        .as_ref()
        .is_some_and(|group| epoch_gap_groups.contains(group))
}

/// Pick up to `max_lanes` units on distinct relays (excluding `excluded_relays`)
/// from `survey`, attaching up to `max_batch_routes - 1` overlapping quiet
/// group-route peers on each picked relay. Demoted slow groups (`route_demoted`)
/// are excluded from quiet-sweep batching and capped to at most one concurrent
/// relay lane across `in_flight_groups` and the lanes picked here.
///
/// `new_round` lets a class start a new round once each of its eligible units
/// has been served; without it (an explicit pass) every eligible unit of every
/// class is served once, and then the pick ends. Re-checks run only when NO
/// debt unit is eligible on any relay (including relays in `excluded_relays`).
#[expect(
    clippy::too_many_arguments,
    reason = "survey, memory, hints and limits are separate pick inputs"
)]
pub(super) fn pick_many(
    survey: Survey,
    memory: &mut Memory,
    hints: &PriorityHints,
    now: u64,
    new_round: bool,
    excluded_relays: &BTreeSet<String>,
    in_flight_groups: &BTreeSet<Vec<u8>>,
    max_lanes: usize,
    max_batch_routes: usize,
) -> PickMany {
    if let Some(until) = survey.paused_until {
        return PickMany::Idle {
            next_due: Some(until),
        };
    }
    let max_lanes = max_lanes.max(1);
    let max_batch_routes = max_batch_routes.max(1);
    // A pending probe's unit is blocked until a debt turn arms it.
    let mut next_due = survey.probe_due;
    let mut all_eligible = Vec::new();
    let rechecks = survey.rechecks;
    let fenced = survey.fenced;
    let epoch_gap_groups = survey.epoch_gap_groups;
    for candidate in survey.candidates {
        let tried = candidate.best_effort
            && memory.best_effort.get(&candidate.key) == Some(&candidate.position);
        if candidate.blocked || tried {
            continue;
        }
        let held = memory.local.until(&candidate.key);
        let due = candidate
            .due_at
            .max(candidate.route_due_at)
            .max(memory.cooldown_due(&candidate))
            .max(held);
        if due > now {
            next_due = Some(next_due.map_or(due, |next| next.min(due)));
            continue;
        }
        all_eligible.push(candidate);
    }
    if !new_round {
        // An explicit pass serves each unit once, whatever its class.
        all_eligible.retain(|candidate| !memory.served.contains(&candidate.key));
    }
    if all_eligible.is_empty() {
        return pick_rechecks_many(
            rechecks,
            memory,
            now,
            new_round,
            next_due,
            excluded_relays,
            in_flight_groups,
            max_lanes,
        );
    }

    let mut route_size: BTreeMap<TransportReconciliationRoute, u64> = BTreeMap::new();
    for candidate in all_eligible
        .iter()
        .filter(|candidate| !candidate.best_effort)
    {
        let size = memory.size(candidate);
        let entry = route_size.entry(candidate.key.route.clone()).or_default();
        *entry = (*entry).max(size);
    }

    let mut busy = excluded_relays.clone();
    let mut busy_groups = in_flight_groups.clone();
    let mut picked = Vec::with_capacity(max_lanes);
    while picked.len() < max_lanes {
        let mut eligible: Vec<Candidate> = all_eligible
            .iter()
            .filter(|candidate| {
                !busy.contains(&candidate.key.relay)
                    && !(candidate.route_demoted
                        && route_group_key(candidate)
                            .is_some_and(|group| busy_groups.contains(&group)))
            })
            .cloned()
            .collect();
        if eligible.is_empty() {
            break;
        }
        if new_round {
            // Rounds run within the first class that has an eligible unit: once
            // each of its units has been served, the class starts a new round.
            let first = eligible
                .iter()
                .map(|candidate| class(candidate, hints, &fenced))
                .min()
                .expect("eligible is not empty");
            eligible.retain(|candidate| class(candidate, hints, &fenced) == first);
            if eligible
                .iter()
                .all(|candidate| memory.served.contains(&candidate.key))
            {
                for candidate in &eligible {
                    memory.served.remove(&candidate.key);
                }
            }
        }
        let order = |candidate: &Candidate| {
            (
                class(candidate, hints, &fenced),
                memory.served.contains(&candidate.key),
                candidate.relay_unreachable_streak > 0,
                route_size
                    .get(&candidate.key.route)
                    .copied()
                    .unwrap_or_else(|| memory.size(candidate)),
                candidate.position,
                candidate.last_served_at,
            )
        };
        let chosen = eligible
            .iter()
            .enumerate()
            .min_by(|(_, left), (_, right)| {
                order(left)
                    .cmp(&order(right))
                    .then_with(|| left.key.cmp(&right.key))
            })
            .map(|(index, _)| index)
            .expect("eligible is not empty");
        let primary = eligible.swap_remove(chosen);
        let primary_class = class(&primary, hints, &fenced);
        let primary_fenced =
            hints.held.contains(&primary.key.route) || fenced.contains(&primary.key.route);
        let mut batch_peers = Vec::new();
        if max_batch_routes > 1
            && !primary.best_effort
            && !primary.route_demoted
            && matches!(primary.key.route, TransportReconciliationRoute::Group(_))
            && !is_epoch_gap(&primary, &epoch_gap_groups)
            && memory.batch_allowed(&primary.key, now)
        {
            let mut peers: Vec<Candidate> = eligible
                .into_iter()
                .filter(|candidate| {
                    candidate.key.relay == primary.key.relay
                        && candidate.key.route != primary.key.route
                        && !candidate.best_effort
                        && !candidate.route_demoted
                        && matches!(candidate.key.route, TransportReconciliationRoute::Group(_))
                        && class(candidate, hints, &fenced) == primary_class
                        && (hints.held.contains(&candidate.key.route)
                            || fenced.contains(&candidate.key.route))
                            == primary_fenced
                        && !is_epoch_gap(candidate, &epoch_gap_groups)
                        && memory.batch_allowed(&candidate.key, now)
                        && candidate.position <= primary.first_until
                        && primary.position <= candidate.first_until
                })
                .collect();
            peers.sort_by(|left, right| {
                order(left)
                    .cmp(&order(right))
                    .then_with(|| left.key.cmp(&right.key))
            });
            peers.truncate(max_batch_routes - 1);
            batch_peers = peers;
        }
        memory.served.insert(primary.key.clone());
        busy.insert(primary.key.relay.clone());
        if primary.route_demoted
            && let Some(group) = route_group_key(&primary)
        {
            busy_groups.insert(group);
        }
        picked.push(PickedWork {
            primary,
            batch_peers,
            fenced: primary_fenced,
        });
    }
    if picked.is_empty() {
        PickMany::Idle { next_due }
    } else {
        PickMany::Units {
            units: picked,
            next_due,
        }
    }
}

/// Pick up to `max_lanes` due re-checks on distinct relays (excluding
/// `excluded_relays`), healthy non-demoted routes first and least recently
/// served first, once no debt unit is eligible. `next_due` is the debt's; the
/// re-checks' due times join it.
#[expect(
    clippy::too_many_arguments,
    reason = "candidates, memory, clock and limits are separate pick inputs"
)]
fn pick_rechecks_many(
    rechecks: Vec<Candidate>,
    memory: &mut Memory,
    now: u64,
    new_round: bool,
    mut next_due: Option<u64>,
    excluded_relays: &BTreeSet<String>,
    in_flight_groups: &BTreeSet<Vec<u8>>,
    max_lanes: usize,
) -> PickMany {
    let mut eligible = Vec::new();
    for candidate in rechecks {
        if candidate.blocked
            || !memory.compares(&candidate.key.relay)
            || !new_round && memory.rechecks_served.contains(&candidate.key)
        {
            continue;
        }
        let held = memory.recheck_holds.until(&candidate.key);
        let due = candidate
            .due_at
            .max(candidate.route_due_at)
            .max(memory.cooldown_due(&candidate))
            .max(held);
        if due > now {
            next_due = Some(next_due.map_or(due, |next| next.min(due)));
            continue;
        }
        eligible.push(candidate);
    }
    eligible.sort_by(|left, right| {
        (
            left.route_demoted,
            left.relay_unreachable_streak > 0,
            left.last_served_at,
            &left.key,
        )
            .cmp(&(
                right.route_demoted,
                right.relay_unreachable_streak > 0,
                right.last_served_at,
                &right.key,
            ))
    });
    let mut busy = excluded_relays.clone();
    let mut busy_groups = in_flight_groups.clone();
    let mut picked = Vec::with_capacity(max_lanes);
    for chosen in eligible {
        if picked.len() >= max_lanes {
            break;
        }
        if chosen.route_demoted
            && route_group_key(&chosen).is_some_and(|group| busy_groups.contains(&group))
        {
            continue;
        }
        if !busy.insert(chosen.key.relay.clone()) {
            continue;
        }
        if chosen.route_demoted
            && let Some(group) = route_group_key(&chosen)
        {
            busy_groups.insert(group);
        }
        if !new_round {
            memory.rechecks_served.insert(chosen.key.clone());
        }
        picked.push(PickedWork {
            primary: chosen,
            batch_peers: Vec::new(),
            fenced: false,
        });
    }
    if picked.is_empty() {
        PickMany::Idle { next_due }
    } else {
        PickMany::Units {
            units: picked,
            next_due,
        }
    }
}

/// What one debt quantum will fetch, planned in the begin turn. Not `Debug`.
pub(super) struct SweepPlan {
    pub(super) key: UnitKey,
    /// What the quantum asks the relay for.
    pub(super) route: SweepRoute,
    pub(super) best_effort: bool,
    /// The unit's owed ranges, oldest first, each from its ledger cursor to
    /// its end. None reaches past the live tail as this turn read it.
    pub(super) ranges: Vec<SweepRange>,
    /// The caps the sweep runs on: the relay's NIP-11 caps as just read, else
    /// as it last published them, else unknown.
    pub(super) caps: Option<RelayCaps>,
    /// The slice width and observed cap the unit last swept with.
    pub(super) delta: u64,
    pub(super) observed_cap: Option<u32>,
    /// The un-cover generation before the fetch: staging subtracts every range
    /// un-covered after it.
    pub(super) mark: RecoveryCoverageMark,
    /// The same ranges compared by NIP-77 instead of swept, when the relay
    /// compares and the account holds events there (`compare::plan_debt`).
    /// Always for the inbox, which is never swept (`compare::plan_inbox`).
    pub(super) compare: Option<ComparePlan>,
    /// The unit as the begin turn read it, before its attempt: what its
    /// settlement's audit row compares against. `None` for a unit storage has
    /// no row for yet.
    pub(super) prior: Option<RecoveryUnit>,
}

/// One route begun inside a quiet-sweep batch.
pub(super) struct BegunBatchEntry {
    pub(super) candidate: Candidate,
    pub(super) plan: SweepPlan,
}

/// Result of beginning a debt quantum that may batch quiet group routes.
pub(super) enum BegunBatch {
    Single(Box<SweepPlan>),
    Batch {
        entries: Vec<BegunBatchEntry>,
        query_since: u64,
        query_until: u64,
    },
}

/// Plan one unit without recording caps or charging an attempt yet.
#[expect(
    clippy::too_many_arguments,
    reason = "turn, admission and unit inputs stay separate borrows"
)]
fn plan_unit(
    turn: &DebtTurn<'_>,
    admission: &mut Admission<'_>,
    key: &UnitKey,
    best_effort: bool,
    caps: Option<RelayCaps>,
    compares: bool,
    policy: &RecoveryRunnerPolicy,
    fetch_until: Option<u64>,
    relay_observed_cap: Option<u32>,
    allow_cooldown_probe_since: Option<u64>,
) -> StorageResult<Option<SweepPlan>> {
    let app = turn.app;
    let now = turn.now;
    let Some(route) = turn.routes.iter().find(|route| {
        route.route == key.route
            && !suspended(route)
            && route
                .relays()
                .any(|(relay, effort)| relay == key.relay && effort == best_effort)
    }) else {
        return Ok(None);
    };
    if turn.repair_until.is_none()
        && let Some(group_id) = route.group_id.as_deref()
        && app.recovery_epoch_gap_given_up(group_id, route.local_epoch)?
    {
        return Ok(None);
    }
    if !best_effort
        && turn.repair_until.is_none()
        && !route.window
        && app
            .recovery_route_schedule(&key.route, &policy.unit, now)?
            .route_due_at()
            > now
    {
        return Ok(None);
    }
    if app
        .recovery_account_paused_until(&policy.unit, now)?
        .is_some_and(|until| until > now)
        || relay_health(app, &mut BTreeMap::new(), &key.relay, now)?
            .blocks_attempt(allow_cooldown_probe_since)
    {
        return Ok(None);
    }
    let unit = app.recovery_unit(&key.route, &key.relay)?;
    if !best_effort
        && unit.as_ref().is_some_and(|unit| {
            unit.next_attempt_at_seconds > now
                || matches!(unit.state, RecoveryUnitState::Broken(_)) && !unit.probe
        })
    {
        return Ok(None);
    }
    if admission.backpressured(key, &policy.staging, true)? {
        return Ok(None);
    }
    let mark = app.recovery_coverage_mark()?;
    let owed_until = turn.owed_until_capped(route, &key.relay, fetch_until);
    let mut ranges = Vec::new();
    for debt in app.recovery_unit_debt(&key.route, &key.relay, owed_until)? {
        if let Some(cursor) = app.recovery_unit_cursor(
            &key.route,
            &key.relay,
            debt.since_seconds,
            debt.until_seconds,
        )? {
            ranges.push(SweepRange {
                since: cursor,
                until: debt.until_seconds,
            });
        }
    }
    if ranges.is_empty() {
        return Ok(None);
    }
    let route = fetch_route(&key.route, turn.inbox);
    let compared = if key.route == TransportReconciliationRoute::Inbox {
        Some(compare::plan_inbox(app, key, &ranges, caps, now)?)
    } else if compares {
        compare::plan_debt(app, key, &ranges, now)?
    } else {
        None
    };
    let compare = compared.map(|(caps, local)| ComparePlan {
        key: key.clone(),
        route,
        best_effort,
        caps,
        ranges: ranges.clone(),
        covered_ranges: Vec::new(),
        local,
        mark,
        recheck: false,
    });
    let read = caps;
    let caps = match read {
        Some(read) => Some(read),
        None => app
            .recovery_relay_health(&key.relay)?
            .and_then(|health| health.caps)
            .map(|caps| RelayCaps {
                max_limit: caps.max_limit,
                negentropy: caps.negentropy,
            }),
    };
    let observed_cap = unit
        .as_ref()
        .and_then(|unit| unit.observed_cap)
        .max(relay_observed_cap);
    Ok(Some(SweepPlan {
        key: key.clone(),
        route,
        best_effort,
        ranges,
        delta: unit
            .as_ref()
            .and_then(|unit| unit.slice_width_seconds)
            .unwrap_or(policy.sweep.initial_delta),
        caps,
        observed_cap,
        mark,
        compare,
        prior: unit,
    }))
}

/// Atomically plan and begin `primary` plus any eligible overlapping quiet
/// group-route `peers` on the same relay inside one SQLite transaction.
///
/// When `peers` is empty (or `primary` is best-effort, inbox, NIP-77 compared,
/// or batching is disabled), begins `primary` alone as [`BegunBatch::Single`].
/// Peers that require NIP-77 comparison, no longer owe overlapping windows,
/// are blocked/ineligible, or would exceed the remaining hourly attempt cap
/// are skipped without charging attempts.
#[expect(
    clippy::too_many_arguments,
    reason = "turn, admission and candidate inputs stay separate borrows"
)]
pub(super) fn begin_batch(
    turn: &DebtTurn<'_>,
    admission: &mut Admission<'_>,
    primary: &Candidate,
    peers: &[Candidate],
    caps: Option<RelayCaps>,
    compares: bool,
    policy: &RecoveryRunnerPolicy,
    allow_cooldown_probe_since: Option<u64>,
) -> StorageResult<Option<BegunBatch>> {
    let app = turn.app;
    let now = turn.now;
    let relay = primary.key.relay.as_str();
    let (rearmed_caps, begun) = app.with_transaction(|| {
        let has_primary_route = turn.routes.iter().any(|route| {
            route.route == primary.key.route
                && !suspended(route)
                && route
                    .relays()
                    .any(|(r, effort)| r == relay && effort == primary.best_effort)
        });
        if !has_primary_route {
            return Ok((None, None));
        }
        let rearmed = if let Some(read) = caps {
            let rearmed = app.record_recovery_relay_caps(relay, Some(recovery_caps(read)), now)?;
            admission.invalidate_debt();
            Some(rearmed)
        } else {
            None
        };
        let Some(primary_plan) = plan_unit(
            turn,
            admission,
            &primary.key,
            primary.best_effort,
            caps,
            compares,
            policy,
            primary.fetch_until,
            primary.relay_observed_cap,
            allow_cooldown_probe_since,
        )?
        else {
            return Ok((rearmed, None));
        };
        if primary_plan.best_effort
            || primary_plan.compare.is_some()
            || !matches!(primary_plan.route, SweepRoute::Group { .. })
            || peers.is_empty()
            || policy.max_quiet_sweep_batch_routes <= 1
        {
            if !primary_plan.best_effort {
                if turn.repair_until.is_some() {
                    app.ensure_recovery_units_for_repair(&[(
                        &primary_plan.key.route,
                        primary_plan.key.relay.as_str(),
                    )])?;
                }
                let planned: Option<RecoveryRelayCaps> = primary_plan.caps.map(recovery_caps);
                app.begin_recovery_unit_attempt(
                    &primary_plan.key.route,
                    &primary_plan.key.relay,
                    planned,
                    now,
                )?;
            }
            return Ok((rearmed, Some(BegunBatch::Single(Box::new(primary_plan)))));
        }

        let usage = app.recovery_account_usage(now)?;
        let extra_budget = policy
            .unit
            .max_attempts_per_hour
            .saturating_sub(usage.attempts.saturating_add(1)) as usize;
        let max_extra = extra_budget.min(policy.max_quiet_sweep_batch_routes.saturating_sub(1));

        let first = primary_plan.ranges[0];
        let mut q_since = first.since;
        let mut q_delta = primary_plan.delta.max(1);
        let mut max_since = first.since;
        let mut max_first_until = first.until;
        let mut q_until = max_first_until.min(q_since.saturating_add(q_delta - 1));

        let mut entries = Vec::with_capacity(1 + peers.len().min(max_extra));
        entries.push(BegunBatchEntry {
            candidate: primary.clone(),
            plan: primary_plan,
        });

        let mut seen_routes = BTreeSet::new();
        seen_routes.insert(primary.key.route.clone());

        for peer in peers {
            if entries.len() > max_extra {
                break;
            }
            if peer.best_effort
                || peer.recheck
                || peer.key.relay != relay
                || !seen_routes.insert(peer.key.route.clone())
            {
                continue;
            }
            let Some(peer_plan) = plan_unit(
                turn,
                admission,
                &peer.key,
                false,
                caps,
                compares,
                policy,
                peer.fetch_until,
                peer.relay_observed_cap,
                allow_cooldown_probe_since,
            )?
            else {
                continue;
            };
            // Skip any peer that wants NIP-77 comparison or is not a group route.
            if peer_plan.compare.is_some() || !matches!(peer_plan.route, SweepRoute::Group { .. }) {
                continue;
            }
            let peer_first = peer_plan.ranges[0];
            let cand_since = q_since.min(peer_first.since);
            let cand_delta = q_delta.min(peer_plan.delta.max(1));
            let cand_max_since = max_since.max(peer_first.since);
            let cand_max_until = max_first_until.max(peer_first.until);
            let cand_until = cand_max_until.min(cand_since.saturating_add(cand_delta - 1));
            // Every route in the batch must intersect the shared query window.
            if cand_max_since > cand_until {
                continue;
            }
            q_since = cand_since;
            q_delta = cand_delta;
            max_since = cand_max_since;
            max_first_until = cand_max_until;
            q_until = cand_until;
            entries.push(BegunBatchEntry {
                candidate: peer.clone(),
                plan: peer_plan,
            });
        }

        if turn.repair_until.is_some() {
            let repair_pairs: Vec<(&TransportReconciliationRoute, &str)> = entries
                .iter()
                .map(|entry| (&entry.plan.key.route, entry.plan.key.relay.as_str()))
                .collect();
            app.ensure_recovery_units_for_repair(&repair_pairs)?;
        }
        for entry in &entries {
            let planned: Option<RecoveryRelayCaps> = entry.plan.caps.map(recovery_caps);
            app.begin_recovery_unit_attempt(
                &entry.plan.key.route,
                &entry.plan.key.relay,
                planned,
                now,
            )?;
        }

        let begun = if entries.len() == 1 {
            BegunBatch::Single(Box::new(entries.pop().expect("single entry").plan))
        } else {
            BegunBatch::Batch {
                entries,
                query_since: q_since,
                query_until: q_until,
            }
        };
        Ok::<_, cgka_traits::storage::StorageError>((rearmed, Some(begun)))
    })?;
    if let Some(rearmed) = rearmed_caps {
        super::audit::rearmed(
            turn.audit,
            RecoveryRunnerChange::CapsRearmed,
            Some(relay),
            rearmed as u64,
        );
    }
    Ok(begun)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::history_recovery::recovery_runner::tails::LiveTailRead;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::Cell;
    use storage_sqlite::{
        CopyFloorReason, RecoveryCoverageProof, RecoveryCoverageSlice, SqliteAccountStorage,
    };

    const RELAY_A: &str = "wss://a.example";
    const RELAY_B: &str = "wss://b.example";
    const NOW: u64 = 1_000_000;
    const FLOOR: u64 = NOW - 3_600;

    struct StaticTails;

    impl LiveTailRead for StaticTails {
        fn history_end(&self, _route: &TransportReconciliationRoute, _relay: &str) -> Option<u64> {
            Some(NOW)
        }
    }

    fn group(byte: u8) -> TransportReconciliationRoute {
        TransportReconciliationRoute::Group([byte; 32])
    }

    fn runner_route(
        route: TransportReconciliationRoute,
        group_byte: u8,
        required: &[&str],
        best_effort: &[&str],
    ) -> RunnerRoute {
        RunnerRoute {
            route,
            group_id: Some(vec![group_byte; 16]),
            local_epoch: None,
            required: required.iter().map(|relay| (*relay).to_owned()).collect(),
            best_effort: best_effort
                .iter()
                .map(|relay| (*relay).to_owned())
                .collect(),
            window: false,
            goal_until: None,
            unrecoverable: false,
            welcome_floor: None,
        }
    }

    #[test]
    fn background_survey_skips_rechecks_when_eligible_required_debt_exists_and_runs_otherwise() {
        thread_local! {
            static SAW_RECHECK_SQL: Cell<bool> = const { Cell::new(false) };
        }
        fn watch_recheck_sql(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(_, sql) = event
                && sql.contains("account_recovery_copy_routes")
            {
                SAW_RECHECK_SQL.with(|flag| flag.set(true));
            }
        }

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let app = storage.app_storage();
        let debt_route = group(1);
        let recheck_route = group(2);

        app.record_recovery_relay_caps(
            RELAY_A,
            Some(RecoveryRelayCaps {
                max_limit: Some(500),
                negentropy: true,
            }),
            NOW,
        )
        .unwrap();
        app.record_recovery_relay_caps(
            RELAY_B,
            Some(RecoveryRelayCaps {
                max_limit: Some(500),
                negentropy: true,
            }),
            NOW,
        )
        .unwrap();
        app.widen_recovery_coverage_goals(
            &[debt_route.clone(), recheck_route.clone()],
            FLOOR,
            CopyFloorReason::Clamp,
        )
        .unwrap();
        // `recheck_route` is fully covered on `RELAY_A` so it has zero debt and a due re-check.
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &recheck_route,
                relay: RELAY_A,
                since_seconds: FLOOR,
                until_seconds: NOW,
                proof: RecoveryCoverageProof::LiveBoundary,
            }],
            NOW,
        )
        .unwrap();
        app.make_recovery_recheck_due(&recheck_route, Some(RELAY_A), None)
            .unwrap();

        let tails = StaticTails;
        let stalled = Stalled::default();
        let visits = BTreeMap::new();
        let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};

        let empty_holds = BTreeSet::new();
        let run_survey = |routes: &[RunnerRoute],
                          policy: &RecoveryRunnerPolicy,
                          held: &BTreeSet<TransportReconciliationRoute>,
                          background: bool|
         -> (Survey, bool) {
            let mut windows = BackgroundWindows::new();
            let mut uncover_mark = None;
            let turn = DebtTurn {
                app: &app,
                routes,
                inbox: [0u8; 32],
                now: NOW,
                tails: &tails,
                live_counts: &[],
                live_held_frames: held,
                audit: &noop_audit,
                audits: false,
                repair_until: None,
            };
            SAW_RECHECK_SQL.with(|flag| flag.set(false));
            storage
                .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(watch_recheck_sql))
                .unwrap();
            let mut admission = Admission::new(&turn);
            let given_up = admission.given_up_groups().unwrap();
            let surveyed = survey(
                &turn,
                policy,
                &stalled,
                &mut admission,
                &given_up,
                background.then_some(BackgroundSurvey {
                    visit_ends: &visits,
                    windows: &mut windows,
                    uncover_mark: &mut uncover_mark,
                    local_holds: &empty_holds,
                }),
            )
            .unwrap();
            storage
                .trace_queries_for_test(TraceEventCodes::empty(), None)
                .unwrap();
            (surveyed, SAW_RECHECK_SQL.with(Cell::get))
        };

        let routes = vec![
            runner_route(debt_route.clone(), 1, &[RELAY_B], &[]),
            runner_route(recheck_route.clone(), 2, &[RELAY_A], &[]),
        ];
        let empty_held = BTreeSet::new();
        let policy = RecoveryRunnerPolicy::default();

        // 1. Background survey with eligible required debt skips `recheck::survey`.
        let (bg, saw_sql) = run_survey(&routes, &policy, &empty_held, true);
        assert_eq!(bg.candidates.len(), 1);
        assert!(bg.rechecks.is_empty());
        assert!(!saw_sql, "background debt survey must skip recheck SQL");

        // 2. Foreground survey (`windows = None`) still computes re-checks when not paused.
        let (fg, saw_sql) = run_survey(&routes, &policy, &empty_held, false);
        assert_eq!(fg.candidates.len(), 1);
        assert_eq!(fg.rechecks.len(), 1);
        assert_eq!(fg.rechecks[0].key.route, recheck_route);
        assert!(saw_sql);

        // 3. Paused account skips `recheck::survey` in both background and foreground surveys.
        let mut paused_policy = policy;
        paused_policy.unit.max_attempts_per_hour = 0;
        for background in [true, false] {
            let (paused, saw_sql) = run_survey(&routes, &paused_policy, &empty_held, background);
            assert!(paused.paused_until.is_some());
            assert!(paused.rechecks.is_empty());
            assert!(
                !saw_sql,
                "paused survey (background={background}) must skip recheck SQL"
            );
        }

        // 4. Best-effort-only debt does NOT skip `recheck::survey` (memory.best_effort may drop it).
        let best_effort_routes = vec![
            runner_route(debt_route.clone(), 1, &[], &[RELAY_B]),
            runner_route(recheck_route.clone(), 2, &[RELAY_A], &[]),
        ];
        let (be, saw_sql) = run_survey(&best_effort_routes, &policy, &empty_held, true);
        assert_eq!(be.candidates.len(), 1);
        assert_eq!(be.rechecks.len(), 1);
        assert!(saw_sql);

        // 5. `HeldFramesOnly`: out-of-scope debt does NOT skip `recheck::survey`,
        //    while in-scope held-frame debt DOES skip it.
        let frozen_policy = RecoveryRunnerPolicy {
            wake_scope: WakeScope::HeldFramesOnly,
            ..policy
        };
        let (frozen_unheld, saw_sql) = run_survey(&routes, &frozen_policy, &empty_held, true);
        assert_eq!(frozen_unheld.rechecks.len(), 1);
        assert!(saw_sql);

        let held_debt = BTreeSet::from([debt_route.clone()]);
        let (frozen_held, saw_sql) = run_survey(&routes, &frozen_policy, &held_debt, true);
        assert!(frozen_held.rechecks.is_empty());
        assert!(!saw_sql);

        // 6. Backed-off debt (`due_at > now`) does NOT skip `recheck::survey`.
        app.begin_recovery_unit_attempt(&debt_route, RELAY_B, None, NOW)
            .unwrap();
        app.settle_recovery_unit(
            &debt_route,
            RELAY_B,
            RecoveryUnitOutcome::NoProgress,
            &policy.unit,
            NOW,
        )
        .unwrap();
        let (backed_off, saw_sql) = run_survey(&routes, &policy, &empty_held, true);
        assert_eq!(backed_off.candidates.len(), 1);
        // `recheck_route` is immediately due (`due_at == 0`), while `debt_route`
        // got its initial 5(a) re-check baseline on its first debt attempt.
        assert_eq!(
            backed_off
                .rechecks
                .iter()
                .filter(|c| c.due_at <= NOW)
                .count(),
            1
        );
        assert!(
            backed_off
                .rechecks
                .iter()
                .any(|c| c.key.route == recheck_route && c.due_at == 0)
        );
        assert!(backed_off.rechecks.iter().any(|c| {
            c.key.route == debt_route && c.due_at == NOW + policy.unit.recheck_interval_seconds
        }));
        assert!(saw_sql);

        // 7. Cooling relay (`relay_cooldown.is_some()`) does NOT skip `recheck::survey`.
        app.rearm_all_recovery_units().unwrap();
        for _ in 0..policy.unit.cooldown_after_unreachable {
            app.begin_recovery_unit_attempt(&debt_route, RELAY_B, None, NOW)
                .unwrap();
            app.settle_recovery_unit(
                &debt_route,
                RELAY_B,
                RecoveryUnitOutcome::Unreachable,
                &policy.unit,
                NOW,
            )
            .unwrap();
        }
        let (cooling, saw_sql) = run_survey(&routes, &policy, &empty_held, true);
        assert_eq!(cooling.candidates.len(), 1);
        assert_eq!(cooling.rechecks.len(), 1);
        assert!(saw_sql);

        // 8. Broken/parked unit without a probe does NOT skip `recheck::survey`.
        let parked_route = group(3);
        app.widen_recovery_coverage_goals(
            std::slice::from_ref(&parked_route),
            FLOOR,
            CopyFloorReason::Clamp,
        )
        .unwrap();
        app.begin_recovery_unit_attempt(&parked_route, RELAY_A, None, NOW)
            .unwrap();
        app.settle_recovery_unit(
            &parked_route,
            RELAY_A,
            RecoveryUnitOutcome::Refused,
            &policy.unit,
            NOW,
        )
        .unwrap();
        let parked_routes = vec![
            runner_route(parked_route.clone(), 3, &[RELAY_A], &[]),
            runner_route(recheck_route.clone(), 2, &[RELAY_A], &[]),
        ];
        let (parked, saw_sql) = run_survey(&parked_routes, &policy, &empty_held, true);
        assert_eq!(
            parked.rechecks.iter().filter(|c| c.due_at <= NOW).count(),
            1
        );
        assert!(
            parked
                .rechecks
                .iter()
                .any(|c| c.key.route == recheck_route && c.due_at == 0)
        );
        assert!(parked.rechecks.iter().any(|c| {
            c.key.route == parked_route && c.due_at == NOW + policy.unit.recheck_interval_seconds
        }));
        assert!(saw_sql);
    }

    #[test]
    fn locally_held_debt_unit_does_not_starve_unrelated_due_rechecks() {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let app = storage.app_storage();
        let debt_route = group(1);
        let recheck_route = group(2);

        for relay in [RELAY_A, RELAY_B] {
            app.record_recovery_relay_caps(
                relay,
                Some(RecoveryRelayCaps {
                    max_limit: Some(500),
                    negentropy: true,
                }),
                NOW,
            )
            .unwrap();
        }
        app.widen_recovery_coverage_goals(
            &[debt_route.clone(), recheck_route.clone()],
            FLOOR,
            CopyFloorReason::Clamp,
        )
        .unwrap();
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: &recheck_route,
                relay: RELAY_A,
                since_seconds: FLOOR,
                until_seconds: NOW,
                proof: RecoveryCoverageProof::LiveBoundary,
            }],
            NOW,
        )
        .unwrap();
        app.make_recovery_recheck_due(&recheck_route, Some(RELAY_A), None)
            .unwrap();

        let routes = vec![
            runner_route(debt_route.clone(), 1, &[RELAY_B], &[]),
            runner_route(recheck_route.clone(), 2, &[RELAY_A], &[]),
        ];
        let tails = StaticTails;
        let stalled = Stalled::default();
        let visits = BTreeMap::new();
        let empty_held = BTreeSet::new();
        let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};
        let policy = RecoveryRunnerPolicy::default();
        let hints = PriorityHints::default();
        let excluded = BTreeSet::new();

        let mut memory = Memory::default();
        let mut windows = BackgroundWindows::new();

        // First survey finds eligible required debt and skips rechecks.
        let mut now = NOW;
        let initial = {
            let local_holds = memory.active_local_holds(now);
            let turn = DebtTurn {
                app: &app,
                routes: &routes,
                inbox: [0u8; 32],
                now,
                tails: &tails,
                live_counts: &[],
                live_held_frames: &empty_held,
                audit: &noop_audit,
                audits: false,
                repair_until: None,
            };
            let mut admission = Admission::new(&turn);
            let given_up = admission.given_up_groups().unwrap();
            let mut uncover_mark = None;
            survey(
                &turn,
                &policy,
                &stalled,
                &mut admission,
                &given_up,
                Some(BackgroundSurvey {
                    visit_ends: &visits,
                    windows: &mut windows,
                    uncover_mark: &mut uncover_mark,
                    local_holds: &local_holds,
                }),
            )
            .unwrap()
        };
        assert_eq!(initial.candidates.len(), 1);
        assert!(initial.rechecks.is_empty());
        let debt_candidate = initial.candidates[0].clone();

        // Repeatedly settle the debt unit with LocalFailure (renewing its
        // in-memory hold while storage's due_at stays 0). During each hold,
        // the background survey must still compute rechecks and pick_many must
        // select the unrelated healthy recheck instead of idling.
        for _ in 0..3 {
            memory.settled(
                &debt_candidate,
                None,
                RecoveryUnitOutcome::LocalFailure,
                now,
                &policy,
            );
            let hold_until = memory.local.until(&debt_candidate.key);
            assert!(hold_until > now);

            let local_holds = memory.active_local_holds(now);
            let turn = DebtTurn {
                app: &app,
                routes: &routes,
                inbox: [0u8; 32],
                now,
                tails: &tails,
                live_counts: &[],
                live_held_frames: &empty_held,
                audit: &noop_audit,
                audits: false,
                repair_until: None,
            };
            let mut admission = Admission::new(&turn);
            let given_up = admission.given_up_groups().unwrap();
            let mut uncover_mark = None;
            let surveyed = survey(
                &turn,
                &policy,
                &stalled,
                &mut admission,
                &given_up,
                Some(BackgroundSurvey {
                    visit_ends: &visits,
                    windows: &mut windows,
                    uncover_mark: &mut uncover_mark,
                    local_holds: &local_holds,
                }),
            )
            .unwrap();
            assert_eq!(
                surveyed.rechecks.len(),
                1,
                "held debt must not skip unrelated due rechecks"
            );
            let empty_groups = BTreeSet::new();
            match pick_many(
                surveyed,
                &mut memory,
                &hints,
                now,
                true,
                &excluded,
                &empty_groups,
                policy.max_concurrent_relay_lanes,
                policy.max_quiet_sweep_batch_routes,
            ) {
                PickMany::Units { units, .. } => {
                    assert_eq!(units.len(), 1);
                    assert!(units[0].primary.recheck);
                    assert_eq!(units[0].primary.key.route, recheck_route);
                    assert_eq!(units[0].primary.key.relay, RELAY_A);
                }
                PickMany::Idle { next_due } => {
                    panic!(
                        "unrelated recheck starved while debt was locally held (next_due={next_due:?})"
                    );
                }
            }
            now = hold_until;
        }
    }
}

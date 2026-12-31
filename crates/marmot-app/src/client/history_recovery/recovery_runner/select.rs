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
use std::time::Duration;

use cgka_traits::storage::StorageResult;
use marmot_forensics::RecoveryRunnerChange;
use storage_sqlite::{
    RecoveryCoverageMark, RecoveryRelayCaps, RecoveryRouteSchedule, RecoveryUnit,
    RecoveryUnitPolicy, RecoveryUnitState, SqliteAppStorage, TransportReconciliationRoute,
};
use tokio::time::Instant;
use transport_nostr_adapter::sweep::{RelayCaps, SweepRange, SweepRoute};

use super::admission::{Admission, Stalled};
use super::compare::{self, BatchCompare, ComparePlan};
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
    /// Routes actually surveyed to compute [`Self::catching_up`]: `None` for a
    /// full account survey, or `Some(scope)` for a paused scoped survey so the
    /// runner merges updates for surveyed routes without clearing catching-up
    /// status on unsurveyed quiet routes.
    pub(super) surveyed_routes: Option<BTreeSet<TransportReconciliationRoute>>,
    /// Subset of [`Self::catching_up`] that was inside the held scope on this
    /// turn (whether full or paused), so the next paused survey can refresh
    /// their status once if admission releases their live frames before the
    /// next survey runs (including across an unpaused-to-paused transition).
    pub(super) held_catching_up: BTreeSet<TransportReconciliationRoute>,
    /// When the earliest timed probe of a broken unit on a relay a current,
    /// unsuspended route requires falls due. Its unit is blocked until a debt
    /// turn arms it, so an idle runner wakes for it.
    pub(super) probe_due: Option<u64>,
    /// Groups with an active unresolved epoch gap, excluded from multi-`#h`
    /// quiet-sweep batching.
    pub(super) epoch_gap_groups: BTreeSet<Vec<u8>>,
    /// Each unreachable, cooling relay a surveyed unit waits on, and when the
    /// attempt that set its cooldown failed.
    pub(super) unreachable_at: BTreeMap<String, u64>,
}

/// One picked unit plus optional quiet-sweep batch peers on the same relay.
#[derive(Clone)]
pub(super) struct PickedWork {
    pub(super) primary: Candidate,
    /// Additional eligible group-route candidates on `primary.key.relay`, up to
    /// `max_quiet_sweep_batch_routes - 1`. Those with overlapping owed windows
    /// come first; only a combined comparison may take the others.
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
        /// Earliest unexpired sub-second monotonic relay wait (for example,
        /// remaining rate-limit backoff carried across partial-progress
        /// settlement).
        next_wait: Option<Instant>,
    },
    Idle {
        next_due: Option<u64>,
        next_wait: Option<Instant>,
    },
}

impl PickMany {
    fn from_units(
        units: Vec<PickedWork>,
        next_due: Option<u64>,
        next_wait: Option<Instant>,
    ) -> Self {
        if units.is_empty() {
            Self::Idle {
                next_due,
                next_wait,
            }
        } else {
            Self::Units {
                units,
                next_due,
                next_wait,
            }
        }
    }
}

fn ceil_seconds(duration: Duration) -> u64 {
    duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() > 0))
}

#[derive(Clone, Copy, Default)]
struct BatchBudgetSpent {
    events: u64,
    bytes: u64,
    turns: usize,
}

/// What the runner keeps in memory between steps. A restart forgets it,
/// which costs order and at most one extra attempt per best-effort relay,
/// never debt.
#[derive(Default)]
pub(super) struct Memory {
    /// Units served in the current round.
    served: BTreeSet<UnitKey>,
    /// Per-unit cumulative fetch allowance spent in explicit-pass combined
    /// comparisons that settled `Advanced` (on `BudgetSpent`) or requeued
    /// `Unanswered` after fetching events/bytes. Tracks per-pass fetch
    /// allowance (distinct from SQLite attempt refunds on `Unanswered`) so
    /// peers with remaining debt are not locked out after one shared batch
    /// while staying bounded to a single unit's `(group_events, group_bytes)`
    /// allowance and turn cap.
    batch_spent: BTreeMap<UnitKey, BatchBudgetSpent>,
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
    /// The second each cooling relay heard from since its last failed attempt
    /// may be tried again, as of the last survey ([`Self::note_heard`]).
    heard_retries: BTreeMap<String, u64>,
    /// When each relay's last such attempt ended, whatever its outcome.
    heard_retried_at: BTreeMap<String, u64>,
    /// Relays whose last outcome was a rate limit. Hearing from one is no
    /// reason to ask again sooner.
    rate_limited: BTreeSet<String>,
    /// Relays that rejected multi-`#h` filtering (e.g. non-rate-limit
    /// `CLOSED`), suppressing batched REQs across that relay until the
    /// cooldown expires.
    batch_suppressed_relays: BTreeMap<String, u64>,
    /// Individual route units that contributed to a saturated/truncated
    /// batched REQ, excluded from batching until their cooldown expires while
    /// quiet routes on the same relay continue batching.
    batch_suppressed_units: BTreeMap<UnitKey, u64>,
    /// Relays waiting out the remainder of a rate-limit backoff that outlasted
    /// a partial-progress quantum's deadline or cancellation.
    relay_waits: BTreeMap<String, Instant>,
    /// Relays that compare one group at a time until their cooldown expires.
    /// Batched sweeps go on there.
    comparisons_suppressed: BTreeMap<String, u64>,
}

/// How a relay may be asked to compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Compares {
    Never,
    /// One group at a time.
    Alone,
    /// Several groups in one comparison.
    Together,
}

/// Duration to suppress multi-`#h` batching (relay-wide after a non-rate-limit
/// `CLOSED`, or route-scoped after a saturated/truncated batched reply).
pub(super) const BATCH_SATURATION_COOLDOWN_SECS: u64 = 10 * 60;

impl Memory {
    /// Set when each of the `unreachable` relays (cooling, with the second its
    /// last attempt failed) that was `heard` from after its last attempt may be
    /// tried again: `wait` after that attempt. Returns the silent ones, each
    /// with the second to hear from it after.
    pub(super) fn note_heard(
        &mut self,
        unreachable: &BTreeMap<String, u64>,
        heard: &BTreeMap<String, u64>,
        wait: u64,
    ) -> BTreeMap<String, u64> {
        self.heard_retries.clear();
        let mut silent = BTreeMap::new();
        for (relay, &failed_at) in unreachable {
            if self.rate_limited.contains(relay) {
                continue;
            }
            let tried_at = self
                .heard_retried_at
                .get(relay)
                .map_or(failed_at, |&at| at.max(failed_at));
            if heard.get(relay) > Some(&tried_at) {
                self.heard_retries
                    .insert(relay.clone(), tried_at.saturating_add(wait));
            } else {
                silent.insert(relay.clone(), tried_at);
            }
        }
        silent
    }

    /// Whether `candidate` passes its relay's active cooldown only because the
    /// relay was heard from again.
    pub(super) fn is_heard_retry(&self, candidate: &Candidate) -> bool {
        let relay = &candidate.key.relay;
        self.heard_retries.contains_key(relay)
            && candidate
                .relay_cooldown
                .is_some_and(|(since, _)| !self.probe_armed(relay, since))
    }

    /// An attempt a heard relay earned ended at `now`: the next one waits
    /// again, for the relay's other units too.
    pub(super) fn heard_retry_spent(&mut self, relay: &str, now: u64) {
        self.heard_retries.remove(relay);
        self.heard_retried_at.insert(relay.to_owned(), now);
    }

    pub(super) fn note_rate_limit(&mut self, relay: &str, outcome: RecoveryUnitOutcome) {
        match outcome {
            RecoveryUnitOutcome::RateLimited => {
                self.rate_limited.insert(relay.to_owned());
            }
            RecoveryUnitOutcome::Advanced
            | RecoveryUnitOutcome::NoProgress
            | RecoveryUnitOutcome::Narrowed
            | RecoveryUnitOutcome::Unreachable => {
                self.rate_limited.remove(relay);
            }
            _ => {}
        }
    }

    pub(super) fn new_round(&mut self) {
        self.served.clear();
        self.batch_spent.clear();
        self.rechecks_served.clear();
    }

    pub(super) fn clear_batch_spent(&mut self) {
        self.batch_spent.clear();
    }

    pub(super) fn mark_served(&mut self, key: UnitKey) {
        self.batch_spent.remove(&key);
        self.served.insert(key);
    }

    pub(super) fn clear_served(&mut self, key: &UnitKey) {
        self.served.remove(key);
    }

    pub(super) fn batch_turns(&self, key: &UnitKey) -> usize {
        self.batch_spent.get(key).map_or(0, |spent| spent.turns)
    }

    /// Remaining `(events, bytes)` fetch allowance for `key` within the current
    /// explicit pass after any prior `BudgetShare` combined batches (`Advanced`
    /// on `BudgetSpent` or requeued `Unanswered` with fetched events/bytes), or
    /// `None` when `key` has no recorded prior partial-batch spend.
    pub(super) fn remaining_batch_budget(
        &self,
        key: &UnitKey,
        policy: &RecoveryRunnerPolicy,
    ) -> Option<(u64, u64)> {
        let spent = self.batch_spent.get(key)?;
        Some((
            policy.staging.group_events.saturating_sub(spent.events),
            policy.staging.group_bytes.saturating_sub(spent.bytes),
        ))
    }

    pub(super) fn record_batch_budget(
        &mut self,
        key: UnitKey,
        events: u64,
        bytes: u64,
        policy: &RecoveryRunnerPolicy,
    ) {
        let spent = self.batch_spent.entry(key.clone()).or_default();
        spent.events = spent.events.saturating_add(events);
        spent.bytes = spent.bytes.saturating_add(bytes);
        spent.turns = spent.turns.saturating_add(1);
        let exhausted = spent.events >= policy.staging.group_events
            || spent.bytes >= policy.staging.group_bytes
            || spent.turns >= policy.max_quiet_sweep_batch_routes.max(1);
        if exhausted {
            self.batch_spent.remove(&key);
            self.served.insert(key);
        } else {
            self.served.remove(&key);
        }
    }

    pub(super) fn active_local_holds(&self, now: u64) -> BTreeSet<UnitKey> {
        self.local.active_keys(now)
    }

    pub(super) fn active_relay_waits(&self, now: Instant) -> BTreeSet<String> {
        self.relay_waits
            .iter()
            .filter(|(_, until)| **until > now)
            .map(|(relay, _)| relay.clone())
            .collect()
    }

    /// Hold `relay` back until `until` to finish a rate-limit wait carried
    /// across partial-progress settlement.
    pub(super) fn hold_relay_until(&mut self, relay: &str, until: Instant) {
        let entry = self.relay_waits.entry(relay.to_owned()).or_insert(until);
        if until > *entry {
            *entry = until;
        }
    }

    fn relay_wait_until(&self, relay: &str, now: Instant) -> Option<Instant> {
        self.relay_waits
            .get(relay)
            .copied()
            .filter(|&until| until > now)
    }

    fn prune_relay_waits(&mut self, now: Instant) {
        self.relay_waits.retain(|_, &mut until| until > now);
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

    /// Compare one group at a time on `relay` until `until`.
    pub(super) fn suppress_comparisons(&mut self, relay: &str, until: u64) {
        let entry = self
            .comparisons_suppressed
            .entry(relay.to_owned())
            .or_insert(0);
        *entry = (*entry).max(until);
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
        self.comparisons_suppressed.clear();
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
        self.comparisons_suppressed.clear();
    }

    pub(super) fn relay_reconnected(&mut self, relay: &str, cooldown: Option<(u64, bool)>) {
        self.best_effort.retain(|key, _| key.relay != relay);
        self.uncomparable.remove(relay);
        self.recheck_holds.retain(|key| key.relay != relay);
        self.batch_suppressed_relays.remove(relay);
        self.comparisons_suppressed.remove(relay);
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

    /// Whether an armed reconnect probe covers the outage spell that began at
    /// `since`.
    fn probe_armed(&self, relay: &str, since: u64) -> bool {
        self.reconnect_probes.get(relay) == Some(&(since, true))
    }

    /// The outage spell's `cooldown_since` if `candidate`, once it is due, may
    /// be tried despite its relay's active cooldown: on an armed reconnect
    /// probe, or because the relay was heard from again.
    pub(super) fn probe_since(&self, candidate: &Candidate) -> Option<u64> {
        let relay = &candidate.key.relay;
        candidate
            .relay_cooldown
            .map(|(since, _)| since)
            .filter(|&since| {
                self.probe_armed(relay, since) || self.heard_retries.contains_key(relay)
            })
    }

    /// Effective cooldown due second for `candidate` (`0` when no cooldown is
    /// active or an armed reconnect probe bypasses it).
    pub(super) fn cooldown_due(&self, candidate: &Candidate) -> u64 {
        let relay = &candidate.key.relay;
        match candidate.relay_cooldown {
            Some((since, _)) if self.probe_armed(relay, since) => 0,
            Some((_, until)) => self
                .heard_retries
                .get(relay)
                .map_or(until, |&retry| retry.min(until)),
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
            RecoveryUnitOutcome::Advanced
                | RecoveryUnitOutcome::NoProgress
                | RecoveryUnitOutcome::Narrowed
        ) {
            self.reconnect_probes.remove(relay);
        }
    }

    /// How the relay may compare, as far as this runner has seen.
    pub(super) fn compares(&self, relay: &str, now: u64) -> Compares {
        if self.uncomparable.contains(relay) {
            Compares::Never
        } else if self
            .comparisons_suppressed
            .get(relay)
            .is_some_and(|&until| until > now)
        {
            Compares::Alone
        } else {
            Compares::Together
        }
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
    /// When the attempt that set it failed, if unreachable results did. A rate
    /// limit's cooldown has none.
    pub(super) unreachable_at: Option<u64>,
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
    policy: &RecoveryUnitPolicy,
    now: u64,
) -> StorageResult<RelaySurveyHealth> {
    if let Some(health) = seen.get(relay) {
        return Ok(*health);
    }
    let health = app
        .recovery_relay_health(relay)?
        .map(|health| {
            let cooldown = health.cooldown.filter(|&(_, until)| until > now);
            RelaySurveyHealth {
                unreachable_streak: health.unreachable_streak,
                cooldown,
                unreachable_at: cooldown
                    .filter(|_| health.unreachable_streak >= policy.cooldown_after_unreachable)
                    .and_then(|_| health.cooled_at(policy)),
            }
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
/// for route-scoped loss/receipt renewals, and unit keys or relays currently
/// held back by in-memory local-failure backoff or carried rate-limit waits.
pub(super) struct BackgroundSurvey<'a> {
    pub(super) visit_ends: &'a BTreeMap<Vec<u8>, u64>,
    pub(super) windows: &'a mut BackgroundWindows,
    pub(super) uncover_mark: &'a mut Option<RecoveryCoverageMark>,
    pub(super) local_holds: &'a BTreeSet<UnitKey>,
    pub(super) relay_waits: &'a BTreeSet<String>,
    pub(super) maintenance_paused: bool,
    pub(super) status_refresh: &'a BTreeSet<TransportReconciliationRoute>,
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

pub(super) fn held_frames_for_turn(turn: &DebtTurn<'_>) -> BTreeSet<TransportReconciliationRoute> {
    let held_groups: BTreeSet<&[u8]> = turn
        .routes
        .iter()
        .filter(|route| turn.live_held_frames.contains_key(&route.route))
        .filter_map(|route| route.group_id.as_deref())
        .collect();
    turn.routes
        .iter()
        .filter(|route| {
            turn.live_held_frames.contains_key(&route.route)
                || route
                    .group_id
                    .as_deref()
                    .is_some_and(|group| held_groups.contains(group))
        })
        .map(|route| route.route.clone())
        .collect()
}

/// Arm due broken-unit probes inside `wake_scope` before either admission or
/// survey evaluates epoch-gap settlement or debt selection.
pub(super) fn arm_due_probes_for_scope(
    turn: &DebtTurn<'_>,
    policy: &RecoveryRunnerPolicy,
    wake_scope: WakeScope,
    held_hints: Option<&BTreeSet<TransportReconciliationRoute>>,
) -> StorageResult<BTreeSet<TransportReconciliationRoute>> {
    let held_frames = held_frames_for_turn(turn);
    match wake_scope {
        WakeScope::AllDebt => {
            turn.app
                .arm_due_recovery_probes(turn.now, policy.unit.max_broken_probes)?;
        }
        WakeScope::HeldFramesOnly => {
            let scoped_routes: Vec<_> = turn
                .routes
                .iter()
                .map(|route| &route.route)
                .filter(|route| {
                    held_frames.contains(*route)
                        || held_hints.is_some_and(|hints| hints.contains(*route))
                })
                .cloned()
                .collect();
            turn.app.arm_due_recovery_probes_for_routes(
                &scoped_routes,
                turn.now,
                policy.unit.max_broken_probes,
            )?;
        }
    }
    Ok(held_frames)
}

/// Test helper for direct survey callers without a pre-armed `survey_for_pick`
/// turn. Production turns arm probes once before epoch-gap advancement and call
/// [`survey_with_pre_armed`].
#[cfg(test)]
pub(super) fn survey<'t>(
    turn: &DebtTurn<'t>,
    policy: &RecoveryRunnerPolicy,
    stalled: &Stalled,
    admission: &mut Admission<'t>,
    given_up_groups: &BTreeSet<Vec<u8>>,
    background: Option<BackgroundSurvey<'_>>,
) -> StorageResult<Survey> {
    let wake_scope = match background.as_ref() {
        Some(bg) if bg.maintenance_paused => WakeScope::HeldFramesOnly,
        Some(_) => policy.wake_scope,
        None => WakeScope::AllDebt,
    };
    let held_frames = arm_due_probes_for_scope(turn, policy, wake_scope, None)?;
    survey_with_pre_armed(
        turn,
        policy,
        stalled,
        admission,
        given_up_groups,
        wake_scope,
        None,
        held_frames,
        background,
    )
}

/// Shared tail-less background debt upper bound used by both normal selection
/// and paused status-only refreshes: starts from the unit's retained window (or
/// `now`), and extends through any active epoch-gap visit, live-capture fence,
/// or newly released receipt bound.
fn background_fetch_until(
    bg: &BackgroundSurvey<'_>,
    route: &RunnerRoute,
    key: &UnitKey,
    now: u64,
    fenced_until: Option<u64>,
    released_until: Option<u64>,
) -> u64 {
    let visit = route
        .group_id
        .as_ref()
        .and_then(|group| bg.visit_ends.get(group))
        .copied()
        .unwrap_or(0);
    bg.windows
        .get(&route.group_id)
        .and_then(|units| units.get(key))
        .copied()
        .unwrap_or(now)
        .max(visit)
        .max(fenced_until.unwrap_or(0))
        .max(released_until.unwrap_or(0))
}

/// Evaluates `catching_up` status for paused status-only routes without turning
/// them into fetch candidates or mutating retained windows of still-tail-less
/// units. When a unit now has a standing live tail (`history_end.is_some()`),
/// clears any stale tail-less window entry for that unit so a later tail lapse
/// without reconnect observes `now` instead of the older settled cutoff.
#[expect(
    clippy::too_many_arguments,
    reason = "turn, admission, given-up groups, background windows, route filters, released bounds, and output set are distinct inputs"
)]
fn collect_status_only_catching_up<'t>(
    turn: &DebtTurn<'t>,
    admission: &mut Admission<'t>,
    given_up_groups: &BTreeSet<Vec<u8>>,
    mut background: Option<&mut BackgroundSurvey<'_>>,
    refresh_routes: &BTreeSet<TransportReconciliationRoute>,
    exclude_routes: Option<&BTreeSet<TransportReconciliationRoute>>,
    released: &BTreeMap<TransportReconciliationRoute, u64>,
    catching_up: &mut BTreeSet<TransportReconciliationRoute>,
) -> StorageResult<()> {
    let app = turn.app;
    let now = turn.now;
    let is_target = |route: &RunnerRoute| {
        if !refresh_routes.contains(&route.route)
            || exclude_routes.is_some_and(|excluded| excluded.contains(&route.route))
        {
            return false;
        }
        let given_up = route
            .group_id
            .as_deref()
            .is_some_and(|group_id| given_up_groups.contains(group_id));
        !suspended(route) && !given_up
    };
    // Clear stale retained windows for any refreshed route that became
    // suspended, given-up, goal-capped, or unlisted while paused, AND prune
    // any `(route, relay)` entry whose relay left the route or now has a
    // standing live tail, so recovering or re-adding a relay later observes
    // `now` instead of a stale cutoff (marmot-app/AGENTS.md window invariant).
    if let Some(bg) = background.as_deref_mut()
        && !bg.windows.is_empty()
    {
        let mut present = BTreeSet::new();
        let mut ineligible = BTreeSet::new();
        let mut eligible_relays: BTreeMap<&TransportReconciliationRoute, BTreeSet<&str>> =
            BTreeMap::new();
        for route in turn.routes {
            present.insert(&route.route);
            if !refresh_routes.contains(&route.route)
                || exclude_routes.is_some_and(|excluded| excluded.contains(&route.route))
            {
                continue;
            }
            let given_up = route
                .group_id
                .as_deref()
                .is_some_and(|group_id| given_up_groups.contains(group_id));
            if suspended(route) || given_up || route.goal_until.is_some() {
                ineligible.insert(route.route.clone());
            } else {
                eligible_relays
                    .entry(&route.route)
                    .or_default()
                    .extend(route.relays().filter_map(|(relay, _)| {
                        turn.tails
                            .history_end(&route.route, relay)
                            .is_none()
                            .then_some(relay)
                    }));
            }
        }
        for route in refresh_routes {
            if !exclude_routes.is_some_and(|excluded| excluded.contains(route))
                && !present.contains(route)
            {
                ineligible.insert(route.clone());
            }
        }
        if !ineligible.is_empty() || !eligible_relays.is_empty() {
            for units in bg.windows.values_mut() {
                units.retain(|key, _| {
                    !ineligible.contains(&key.route)
                        && eligible_relays
                            .get(&key.route)
                            .is_none_or(|relays| relays.contains(key.relay.as_str()))
                });
            }
            bg.windows.retain(|_, units| !units.is_empty());
        }
    }
    let mut tail_less_target_routes = BTreeSet::new();
    for route in turn.routes {
        if !is_target(route) || route.goal_until.is_some() {
            continue;
        }
        let has_tailless_required = route.relays().any(|(relay, best_effort)| {
            !best_effort && turn.tails.history_end(&route.route, relay).is_none()
        });
        if !has_tailless_required {
            continue;
        }
        tail_less_target_routes.insert(route.route.clone());
    }
    let fenced = if tail_less_target_routes.is_empty() {
        BTreeMap::new()
    } else {
        admission.fenced_routes_for_scope(Some(&tail_less_target_routes))?
    };
    let mut status_units = Vec::new();
    for route in turn.routes {
        if !is_target(route) {
            continue;
        }
        for (relay, best_effort) in route.relays() {
            if best_effort {
                continue;
            }
            let key = UnitKey {
                route: route.route.clone(),
                relay: relay.to_owned(),
            };
            let history_end = turn.tails.history_end(&route.route, relay);
            let fetch_until = background.as_deref().and_then(|bg| {
                if route.goal_until.is_some() || history_end.is_some() {
                    return None;
                }
                Some(background_fetch_until(
                    bg,
                    route,
                    &key,
                    now,
                    fenced.get(&route.route).copied(),
                    released.get(&route.route).copied(),
                ))
            });
            let owed_until = turn.owed_until_capped(route, relay, fetch_until);
            status_units.push((route, key, owed_until));
        }
    }
    if status_units.is_empty() {
        return Ok(());
    }
    let query: Vec<_> = status_units
        .iter()
        .map(|(route, key, owed_until)| (&route.route, key.relay.as_str(), *owed_until))
        .collect();
    let debts = app.recovery_unit_debts_keyed(&query)?;
    for ((route, _, _), (debt, unit)) in status_units.into_iter().zip(debts) {
        if debt.is_empty() {
            continue;
        }
        let parked = unit
            .as_ref()
            .is_some_and(|unit| matches!(unit.state, RecoveryUnitState::Broken(_)));
        if !parked {
            catching_up.insert(route.route.clone());
        }
    }
    Ok(())
}

/// Reconcile retained background history windows against any coverage losses or
/// receipt releases logged since `*bg.uncover_mark`, advancing `*bg.uncover_mark`
/// to the current coverage mark.
///
/// Returns `(released, status_routes)` where `released` holds the newest
/// released receipt second per tracked uncovered route and `status_routes`
/// (populated while paused) holds routes whose delivery loss or receipt release
/// renewed/extended a background window so paused status-only refreshes observe
/// newly owed history without making those quiet routes fetch candidates.
fn reconcile_background_windows(
    app: &storage_sqlite::SqliteAppStorage,
    routes: &[RunnerRoute],
    bg: &mut BackgroundSurvey<'_>,
    maintenance_paused: bool,
) -> StorageResult<(
    BTreeMap<TransportReconciliationRoute, u64>,
    BTreeSet<TransportReconciliationRoute>,
)> {
    let mark = app.recovery_coverage_mark()?;
    let mut status_routes = BTreeSet::new();
    let released = match *bg.uncover_mark {
        Some(prev) if prev != mark && (maintenance_paused || !bg.windows.is_empty()) => {
            match app.recovery_coverage_lost_since(prev)? {
                None => {
                    if maintenance_paused {
                        status_routes.extend(routes.iter().map(|route| route.route.clone()));
                    }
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
                        bg.windows.retain(|_, units| !units.is_empty());
                        if maintenance_paused {
                            status_routes.extend(lost);
                        }
                    }
                    if bg.windows.values().all(BTreeMap::is_empty) {
                        BTreeMap::new()
                    } else {
                        let to_query: Vec<TransportReconciliationRoute> =
                            match app.recovery_coverage_uncovered_routes_since(prev)? {
                                Some(uncovered) if uncovered.is_empty() => Vec::new(),
                                Some(uncovered) => {
                                    let affected: BTreeSet<TransportReconciliationRoute> =
                                        uncovered.into_iter().collect();
                                    let mut matched = BTreeSet::new();
                                    'scan: for units in bg.windows.values() {
                                        for key in units.keys() {
                                            if affected.contains(&key.route) {
                                                matched.insert(key.route.clone());
                                                if matched.len() == affected.len() {
                                                    break 'scan;
                                                }
                                            }
                                        }
                                    }
                                    matched.into_iter().collect()
                                }
                                None => bg
                                    .windows
                                    .values()
                                    .flat_map(|units| units.keys().map(|key| key.route.clone()))
                                    .collect::<BTreeSet<_>>()
                                    .into_iter()
                                    .collect(),
                            };
                        if to_query.is_empty() {
                            BTreeMap::new()
                        } else {
                            app.recovery_coverage_newest_released(to_query.iter())?
                        }
                    }
                }
            }
        }
        _ => BTreeMap::new(),
    };
    if maintenance_paused && !released.is_empty() {
        // Apply newly released receipt bounds to retained quiet windows before
        // advancing `*bg.uncover_mark` so a release on a quiet tail-less route
        // while paused is reflected in paused status and is not lost on resume.
        for units in bg.windows.values_mut() {
            for (key, until) in units.iter_mut() {
                if let Some(&released_until) = released.get(&key.route)
                    && released_until > *until
                {
                    *until = released_until;
                    status_routes.insert(key.route.clone());
                }
            }
        }
    }
    *bg.uncover_mark = Some(mark);
    Ok((released, status_routes))
}

/// Survey the current routes' owing debt and re-checks reusing the `wake_scope`
/// and `held_frames` already armed for this turn (single probe-arming owner per
/// turn for both background and one-shot passes).
#[expect(
    clippy::too_many_arguments,
    reason = "turn, policy, scope, pre-armed held routes, and optional background state are distinct inputs"
)]
pub(super) fn survey_with_pre_armed<'t>(
    turn: &DebtTurn<'t>,
    policy: &RecoveryRunnerPolicy,
    stalled: &Stalled,
    admission: &mut Admission<'t>,
    given_up_groups: &BTreeSet<Vec<u8>>,
    wake_scope: WakeScope,
    held_hints: Option<&BTreeSet<TransportReconciliationRoute>>,
    held_frames: BTreeSet<TransportReconciliationRoute>,
    mut background: Option<BackgroundSurvey<'_>>,
) -> StorageResult<Survey> {
    let app = turn.app;
    let now = turn.now;
    let maintenance_paused = background.as_ref().is_some_and(|bg| bg.maintenance_paused);
    let in_held_scope = |route: &TransportReconciliationRoute| {
        held_frames.contains(route) || held_hints.is_some_and(|hints| hints.contains(route))
    };
    let paused_scope = maintenance_paused.then(|| {
        turn.routes
            .iter()
            .map(|route| &route.route)
            .filter(|route| in_held_scope(route))
            .cloned()
            .collect::<BTreeSet<_>>()
    });
    let (released, window_status_routes) = if let Some(bg) = background.as_mut() {
        reconcile_background_windows(app, turn.routes, bg, maintenance_paused)?
    } else {
        (BTreeMap::new(), BTreeSet::new())
    };
    let status_refresh = if maintenance_paused {
        let mut routes = background
            .as_ref()
            .map(|bg| bg.status_refresh.clone())
            .unwrap_or_default();
        routes.extend(window_status_routes.iter().cloned());
        (!routes.is_empty()).then_some(routes)
    } else {
        None
    };
    let extra_given_up = if maintenance_paused && !window_status_routes.is_empty() {
        let extra = admission.given_up_groups_for_scope(&window_status_routes)?;
        (!extra.is_empty()).then_some(extra)
    } else {
        None
    };
    let effective_given_up: std::borrow::Cow<'_, BTreeSet<Vec<u8>>> = match extra_given_up {
        Some(mut extra) => {
            extra.extend(given_up_groups.iter().cloned());
            std::borrow::Cow::Owned(extra)
        }
        None => std::borrow::Cow::Borrowed(given_up_groups),
    };
    if paused_scope.as_ref().is_some_and(BTreeSet::is_empty) {
        // Unaffected quiet tail-less routes keep their established history
        // windows across pause/resume (mdk#3538) instead of polling a fresh
        // cutoff at `now` on unpause, while delivery-loss renewals and receipt
        // releases applied above refresh only the affected routes' catching-up
        // status without making them fetch candidates.
        let mut catching_up = BTreeSet::new();
        let surveyed_routes = if let Some(refresh_routes) = status_refresh {
            collect_status_only_catching_up(
                turn,
                admission,
                &effective_given_up,
                background.as_mut(),
                &refresh_routes,
                None,
                &released,
                &mut catching_up,
            )?;
            Some(refresh_routes)
        } else {
            Some(BTreeSet::new())
        };
        return Ok(Survey {
            candidates: Vec::new(),
            rechecks: Vec::new(),
            paused_until: None,
            fenced: BTreeSet::new(),
            held_frames,
            window: turn
                .routes
                .iter()
                .filter(|route| route.window)
                .map(|route| route.route.clone())
                .collect(),
            catching_up,
            held_catching_up: BTreeSet::new(),
            surveyed_routes,
            probe_due: None,
            epoch_gap_groups: BTreeSet::new(),
            unreachable_at: BTreeMap::new(),
        });
    }
    let paused_until = app
        .recovery_account_paused_until(&policy.unit, now)?
        .filter(|until| *until > now);
    let route_schedules = if turn.repair_until.is_some() {
        BTreeMap::new()
    } else if let Some(scope) = paused_scope.as_ref() {
        let scoped_routes: Vec<TransportReconciliationRoute> = scope.iter().cloned().collect();
        app.recovery_route_schedules_for_routes(&scoped_routes, &policy.unit, now)?
    } else {
        app.recovery_route_schedules(&policy.unit, now)?
    };
    let mut relay_healths = BTreeMap::new();
    let fenced = admission.fenced_routes_for_scope(paused_scope.as_ref())?;
    let mut current_windows = BackgroundWindows::new();
    // Every unit's window first, then one read of all their debts: a turn
    // otherwise takes the ledger once per unit.
    let mut units = Vec::new();
    for route in turn.routes {
        let in_held = in_held_scope(&route.route);
        if maintenance_paused && !in_held {
            continue;
        }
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
                let until = background_fetch_until(
                    bg,
                    route,
                    &key,
                    now,
                    fenced.get(&route.route).copied(),
                    released.get(&route.route).copied(),
                );
                current_windows
                    .entry(route.group_id.clone())
                    .or_default()
                    .insert(key.clone(), until);
                Some(until)
            });
            let owed_until = turn.owed_until_capped(route, relay, fetch_until);
            units.push((route, key, best_effort, fetch_until, owed_until, in_held));
        }
    }
    let debts = if units.is_empty() {
        Vec::new()
    } else {
        let query: Vec<_> = units
            .iter()
            .map(|(route, key, _, _, owed_until, _)| {
                (&route.route, key.relay.as_str(), *owed_until)
            })
            .collect();
        if maintenance_paused {
            app.recovery_unit_debts_keyed(&query)?
        } else {
            app.recovery_unit_debts(&query)?
        }
    };
    let mut candidates = Vec::new();
    let mut catching_up = BTreeSet::new();
    if let Some(refresh_routes) = status_refresh.as_ref() {
        collect_status_only_catching_up(
            turn,
            admission,
            &effective_given_up,
            background.as_mut(),
            refresh_routes,
            paused_scope.as_ref(),
            &released,
            &mut catching_up,
        )?;
    }
    let mut held_catching_up = BTreeSet::new();
    let mut unit_states = BTreeMap::new();
    for ((route, key, best_effort, fetch_until, _, in_held), (debt, unit)) in
        units.into_iter().zip(debts)
    {
        if let Some(unit) = &unit {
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
        let health = relay_health(app, &mut relay_healths, &key.relay, &policy.unit, now)?;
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
            if in_held {
                held_catching_up.insert(route.route.clone());
            }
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
            blocked: broken || suspended(route) || given_up || held_back,
            recheck: false,
        });
    }
    if let Some(bg) = &mut background {
        if let Some(scope) = paused_scope.as_ref() {
            // Preserve quiet routes' established history windows across
            // pause/resume (mdk#3538); update only the held routes surveyed in
            // this turn.
            for units in bg.windows.values_mut() {
                units.retain(|key, _| !scope.contains(&key.route));
            }
            bg.windows.retain(|_, units| !units.is_empty());
            for (group, units) in current_windows {
                bg.windows.entry(group).or_default().extend(units);
            }
        } else {
            *bg.windows = current_windows;
        }
    }
    let probe_due = if maintenance_paused {
        unit_states
            .values()
            .filter(|unit| {
                matches!(unit.state, RecoveryUnitState::Broken(_))
                    && !unit.probe
                    && unit.backoff_step <= policy.unit.max_broken_probes
                    && turn.routes.iter().any(|route| {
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
            .min()
    } else {
        app.pending_recovery_probes(policy.unit.max_broken_probes)?
            .into_iter()
            .filter(|unit| {
                let in_scope = wake_scope == WakeScope::AllDebt || in_held_scope(&unit.route);
                in_scope
                    && turn.routes.iter().any(|route| {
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
            .min()
    };
    // Paused surveys and background surveys (`background.is_some()`, where
    // `pick_many` runs with `new_round = true`) discard `rechecks` whenever
    // the account is paused or an in-scope required debt unit is immediately
    // eligible. Keep this predicate a strict subset of `pick_many`'s
    // eligibility test (including `local_holds` from `Memory::local` and
    // `relay_waits` from `Memory::relay_waits` so held or waiting debt cannot
    // starve unrelated rechecks).
    // Foreground passes (`background.is_none()`, `new_round = false`) and
    // direct callers still compute `rechecks` unless paused because
    // `memory.served` can exhaust debt candidates into `pick_rechecks_many`.
    let skip_rechecks = paused_until.is_some()
        || maintenance_paused
        || background.as_ref().is_some_and(|bg| {
            candidates.iter().any(|candidate| {
                !candidate.blocked
                    && !candidate.best_effort
                    && candidate.due_at <= now
                    && candidate.route_due_at <= now
                    && candidate.relay_cooldown.is_none()
                    && !bg.local_holds.contains(&candidate.key)
                    && !bg.relay_waits.contains(&candidate.key.relay)
                    && (wake_scope == WakeScope::AllDebt || in_held_scope(&candidate.key.route))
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
    let surveyed_routes = paused_scope.map(|mut scope| {
        if let Some(refresh) = status_refresh {
            scope.extend(refresh);
        }
        scope
    });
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
        held_catching_up,
        surveyed_routes,
        probe_due,
        epoch_gap_groups: BTreeSet::new(),
        unreachable_at: relay_healths
            .into_iter()
            .filter_map(|(relay, health)| Some((relay, health.unreachable_at?)))
            .collect(),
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

/// Pick up to `max_lanes` units on distinct relays (excluding
/// `excluded_relays`) from `survey`, attaching up to `max_batch_routes - 1`
/// quiet group-route peers on each picked relay, overlapping ones first.
/// Demoted slow groups (`route_demoted`) are excluded from quiet-sweep batching
/// and capped to at most one concurrent relay lane across `in_flight_groups`
/// and the lanes picked here.
///
/// `new_round` lets a class start a new round once each of its eligible units
/// has been served; without it (an explicit pass) every eligible unit of every
/// class is served once — except units with remaining debt that recorded a
/// `BudgetShare` (either `Advanced` on `BudgetSpent` or requeued `Unanswered`
/// with fetched events/bytes, tracking per-pass fetch allowance independently
/// of SQLite attempt refunds), which stay eligible until they finish, stop
/// advancing, or spend their single-unit `(group_events, group_bytes)`
/// allowance / `max_quiet_sweep_batch_routes` turn cap — and then the pick
/// ends. Peers whose remaining explicit-pass allowance would shrink a batch
/// below an even share of the primary's remaining allowance
/// (`primary_remaining / batch_len`) are not attached to that primary and
/// instead run on their own turn. Re-checks run only when NO debt unit is
/// eligible on any relay (including relays in `excluded_relays`).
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
    policy: &RecoveryRunnerPolicy,
) -> PickMany {
    if let Some(until) = survey.paused_until {
        return PickMany::Idle {
            next_due: Some(until),
            next_wait: None,
        };
    }
    let max_lanes = max_lanes.max(1);
    let max_batch_routes = policy.max_quiet_sweep_batch_routes.max(1);
    // A pending probe's unit is blocked until a debt turn arms it.
    let mut next_due = survey.probe_due;
    let mut next_wait: Option<Instant> = None;
    let now_instant = (!memory.relay_waits.is_empty()).then(Instant::now);
    if let Some(now_instant) = now_instant {
        memory.prune_relay_waits(now_instant);
    }
    let mut all_eligible = Vec::new();
    let mut rechecks = survey.rechecks;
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
        if let Some(now_instant) = now_instant
            && let Some(wait_until) = memory.relay_wait_until(&candidate.key.relay, now_instant)
        {
            next_wait = Some(next_wait.map_or(wait_until, |next| next.min(wait_until)));
            let remaining = wait_until.saturating_duration_since(now_instant);
            let wait_due = now.saturating_add(ceil_seconds(remaining));
            next_due = Some(next_due.map_or(wait_due, |next| next.min(wait_due)));
            continue;
        }
        all_eligible.push(candidate);
    }
    if !new_round {
        // An explicit pass serves each unit once, whatever its class, except
        // units still within their per-unit `BudgetShare` fetch-allowance /
        // turn cap after an `Advanced` (`BudgetSpent`) or requeued `Unanswered`
        // combined comparison.
        all_eligible.retain(|candidate| !memory.served.contains(&candidate.key));
    }
    if all_eligible.is_empty() {
        return pick_rechecks_many(
            &mut rechecks,
            memory,
            now,
            new_round,
            next_due,
            next_wait,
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
                if new_round {
                    0
                } else {
                    memory.batch_turns(&candidate.key)
                },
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
                })
                .collect();
            if !new_round && !peers.is_empty() {
                // Do not let a nearly-exhausted peer throttle a fresher
                // primary's combined batch below an even share of the primary's
                // remaining allowance; defer it to run on its own turn (or
                // alongside other similarly low-budget peers).
                let primary_rem = memory
                    .remaining_batch_budget(&primary.key, policy)
                    .unwrap_or((policy.staging.group_events, policy.staging.group_bytes));
                filter_even_share_peers(&mut peers, max_batch_routes, primary_rem, |peer| {
                    memory.remaining_batch_budget(&peer.key, policy)
                });
            }
            // Only a combined comparison may take the others
            // ([`begin_batch`]).
            peers.sort_by(|left, right| {
                (!first_ranges_overlap(&primary, left))
                    .cmp(&!first_ranges_overlap(&primary, right))
                    .then_with(|| order(left).cmp(&order(right)))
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
    PickMany::from_units(picked, next_due, next_wait)
}

fn first_ranges_overlap(left: &Candidate, right: &Candidate) -> bool {
    left.position <= right.first_until && right.position <= left.first_until
}

/// Keep only peers whose remaining explicit-pass allowance meets an even share
/// of `primary_rem` for the resulting batch size (up to `max_members`).
fn filter_even_share_peers<T>(
    peers: &mut Vec<T>,
    max_members: usize,
    primary_rem: (u64, u64),
    mut remaining_budget: impl FnMut(&T) -> Option<(u64, u64)>,
) {
    loop {
        let batch_len = (peers.len() + 1).min(max_members).max(1) as u64;
        let min_events = (primary_rem.0 / batch_len).max(1);
        let min_bytes = (primary_rem.1 / batch_len).max(1);
        let before = peers.len();
        peers.retain(|peer| {
            remaining_budget(peer).is_none_or(|(rem_events, rem_bytes)| {
                rem_events >= min_events && rem_bytes >= min_bytes
            })
        });
        if peers.len() == before || peers.is_empty() {
            break;
        }
    }
}

/// Pick up to `max_lanes` due re-checks on distinct relays (excluding
/// `excluded_relays`), healthy non-demoted routes first and least recently
/// served first, once no debt unit is eligible. `next_due` is the debt's; the
/// re-checks' due times join it.
#[expect(
    clippy::too_many_arguments,
    reason = "candidates, memory, clock, waits and limits are separate pick inputs"
)]
pub(super) fn pick_rechecks_many(
    rechecks: &mut Vec<Candidate>,
    memory: &mut Memory,
    now: u64,
    new_round: bool,
    mut next_due: Option<u64>,
    mut next_wait: Option<Instant>,
    excluded_relays: &BTreeSet<String>,
    in_flight_groups: &BTreeSet<Vec<u8>>,
    max_lanes: usize,
) -> PickMany {
    let now_instant = (!memory.relay_waits.is_empty()).then(Instant::now);
    if let Some(now_instant) = now_instant {
        memory.prune_relay_waits(now_instant);
    }
    rechecks.sort_by(|left, right| {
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
    let mut remaining = Vec::with_capacity(rechecks.len());
    for candidate in rechecks.drain(..) {
        if candidate.blocked
            || memory.compares(&candidate.key.relay, now) == Compares::Never
            || (!new_round && memory.rechecks_served.contains(&candidate.key))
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
            remaining.push(candidate);
            continue;
        }
        if let Some(now_instant) = now_instant
            && let Some(wait_until) = memory.relay_wait_until(&candidate.key.relay, now_instant)
        {
            next_wait = Some(next_wait.map_or(wait_until, |next| next.min(wait_until)));
            let wait_remaining = wait_until.saturating_duration_since(now_instant);
            let wait_due = now.saturating_add(ceil_seconds(wait_remaining));
            next_due = Some(next_due.map_or(wait_due, |next| next.min(wait_due)));
            remaining.push(candidate);
            continue;
        }
        if picked.len() >= max_lanes
            || (candidate.route_demoted
                && route_group_key(&candidate).is_some_and(|group| busy_groups.contains(&group)))
            || !busy.insert(candidate.key.relay.clone())
        {
            remaining.push(candidate);
            continue;
        }
        if candidate.route_demoted
            && let Some(group) = route_group_key(&candidate)
        {
            busy_groups.insert(group);
        }
        if !new_round {
            memory.rechecks_served.insert(candidate.key.clone());
        }
        picked.push(PickedWork {
            primary: candidate,
            batch_peers: Vec::new(),
            fenced: false,
        });
    }
    *rechecks = remaining;
    PickMany::from_units(picked, next_due, next_wait)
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
    /// True for foreground single-group catch-up (`catch_up_group`, mdk#2283):
    /// exempts fetched bytes from the shared `account_recovery_budget` hourly
    /// breaker and preserves active relay cooldowns on failure while keeping
    /// audit byte measurements intact.
    pub(super) foreground: bool,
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
        work: BatchWork,
    },
}

/// What a batch asks its relay for.
pub(super) enum BatchWork {
    /// A sweep, from this first window on.
    Sweep {
        since: u64,
        until: u64,
    },
    Compare(BatchCompare),
}

/// How [`plan_unit`] reads local comparison inventory for a group debt unit.
enum CompareReadBudget<'a> {
    /// Unbounded single-unit read via [`compare::plan_debt`].
    Unbounded,
    /// Batch primary: read only owed ranges within `budget`. If owed inventory
    /// itself exceeds `budget`, fall back to [`compare::plan_debt`] and set
    /// `*exceeded = true` so the caller runs the primary alone.
    Primary {
        budget: &'a mut usize,
        exceeded: &'a mut bool,
    },
    /// Batch peer: read only owed ranges within `budget`; omit the peer if its
    /// owed inventory exceeds `budget`.
    Peer(&'a mut usize),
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
    bypass_backoffs: bool,
    read_budget: CompareReadBudget<'_>,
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
    if !bypass_backoffs
        && !best_effort
        && turn.repair_until.is_none()
        && !route.window
        && app
            .recovery_route_schedule(&key.route, &policy.unit, now)?
            .route_due_at()
            > now
    {
        return Ok(None);
    }
    if !bypass_backoffs
        && (app
            .recovery_account_paused_until(&policy.unit, now)?
            .is_some_and(|until| until > now)
            || relay_health(app, &mut BTreeMap::new(), &key.relay, &policy.unit, now)?
                .blocks_attempt(allow_cooldown_probe_since))
    {
        return Ok(None);
    }
    let unit = app.recovery_unit(&key.route, &key.relay)?;
    if !best_effort
        && unit.as_ref().is_some_and(|unit| {
            (!bypass_backoffs && unit.next_attempt_at_seconds > now)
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
        match read_budget {
            CompareReadBudget::Unbounded => compare::plan_debt(app, key, &ranges, now)?,
            CompareReadBudget::Primary { budget, exceeded } => {
                match compare::plan_debt_bounded(app, key, &ranges, now, budget)? {
                    compare::BoundedDebtPlan::Sweep => None,
                    compare::BoundedDebtPlan::Compare(caps, local) => Some((caps, local)),
                    compare::BoundedDebtPlan::OverBudget => {
                        *exceeded = true;
                        compare::plan_debt(app, key, &ranges, now)?
                    }
                }
            }
            CompareReadBudget::Peer(budget) => {
                match compare::plan_debt_bounded(app, key, &ranges, now, budget)? {
                    compare::BoundedDebtPlan::Sweep => None,
                    compare::BoundedDebtPlan::Compare(caps, local) => Some((caps, local)),
                    compare::BoundedDebtPlan::OverBudget => return Ok(None),
                }
            }
        }
    } else {
        None
    };
    let observed_cap = unit
        .as_ref()
        .and_then(|unit| unit.observed_cap)
        .max(relay_observed_cap);
    let delta = unit
        .as_ref()
        .and_then(|unit| unit.slice_width_seconds)
        .unwrap_or(policy.sweep.initial_delta);
    let compare = compared.map(|(caps, local)| ComparePlan {
        key: key.clone(),
        route,
        best_effort,
        caps,
        ranges: ranges.clone(),
        width: (delta < policy.sweep.initial_delta).then_some(delta),
        observed_cap,
        covered_ranges: Vec::new(),
        local,
        mark,
        recheck: false,
        foreground: bypass_backoffs,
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
    Ok(Some(SweepPlan {
        key: key.clone(),
        route,
        best_effort,
        ranges,
        delta,
        caps,
        observed_cap,
        mark,
        compare,
        prior: unit,
        foreground: bypass_backoffs,
    }))
}

/// Recompute the largest persisted `observed_cap` for `(relay, is_inbox)`
/// strictly across the current `(route, relay)` memberships in `routes`
/// (including quiet current routes and excluding retired/removed routes).
fn relay_observed_cap_for_current_routes(
    app: &storage_sqlite::SqliteAppStorage,
    routes: &[RunnerRoute],
    is_inbox: bool,
    relay: &str,
) -> StorageResult<Option<u32>> {
    let current_units: Vec<(&TransportReconciliationRoute, &str)> = routes
        .iter()
        .filter(|route| matches!(route.route, TransportReconciliationRoute::Inbox) == is_inbox)
        .filter(|route| route.relays().any(|(r, _)| r == relay))
        .map(|route| (&route.route, relay))
        .collect();
    if current_units.is_empty() {
        return Ok(None);
    }
    Ok(app
        .recovery_relay_observed_caps(&current_units)?
        .get(&(relay.to_owned(), is_inbox))
        .copied())
}

/// Atomically plan and begin `primary` plus any eligible quiet group-route
/// `peers` on the same relay inside one SQLite transaction.
///
/// A `primary` that sweeps takes the peers that sweep too and owe an
/// overlapping window, excluding units in `remaining_budgets` (units carrying a
/// remaining explicit-pass `BudgetShare` allowance, which must run solo under
/// `quantum::run`'s per-unit budget meter rather than an unbounded quiet-sweep
/// batch). One that compares takes peers of either kind, as long as the relay
/// may compare groups together, says how much it returns, and is neither
/// failing nor cooling down (combined comparisons enforce the tightest member
/// allowance in `compare::run_batch`, and re-check the even-share peer rule
/// against the entries actually admitted after hourly-attempt, planning, and
/// window trimming before charging attempts).
///
/// When `peers` is empty (or `primary` is best-effort or the inbox, or batching
/// is disabled, or a sweeping `primary` is in `remaining_budgets`), begins
/// `primary` alone as [`BegunBatch::Single`]. Peers that do not fit, are
/// blocked/ineligible, fail the even-share rule for the admitted batch size, or
/// would exceed the remaining hourly attempt cap are skipped without charging
/// attempts.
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
    compares: Compares,
    policy: &RecoveryRunnerPolicy,
    allow_cooldown_probe_since: Option<u64>,
    remaining_budgets: &BTreeMap<UnitKey, (u64, u64)>,
) -> StorageResult<Option<BegunBatch>> {
    let together = compares == Compares::Together
        // A combined timeout strikes no group, so it must not spend the attempt
        // that tells whether a failing relay is back.
        && primary.relay_unreachable_streak == 0
        && primary.relay_cooldown.is_none();
    let compares = compares != Compares::Never;
    let app = turn.app;
    let now = turn.now;
    let relay = primary.key.relay.as_str();
    // Recompute same-relay, same-kind `observed_cap` from the live `turn.routes`
    // memberships at begin time so a route removed between survey and begin
    // cannot leak stale observed-cap evidence into `plan_unit`.
    let primary_is_inbox = matches!(primary.key.route, TransportReconciliationRoute::Inbox);
    let current_relay_observed_cap =
        relay_observed_cap_for_current_routes(app, turn.routes, primary_is_inbox, relay)?;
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
        let may_combine = together
            && !primary.best_effort
            && matches!(primary.key.route, TransportReconciliationRoute::Group(_))
            && !peers.is_empty()
            && policy.max_quiet_sweep_batch_routes > 1;
        let mut read_budget = compare::MAX_BATCH_HELD;
        let mut primary_over_budget = false;
        let primary_budget = if may_combine {
            CompareReadBudget::Primary {
                budget: &mut read_budget,
                exceeded: &mut primary_over_budget,
            }
        } else {
            CompareReadBudget::Unbounded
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
            current_relay_observed_cap,
            allow_cooldown_probe_since,
            false,
            primary_budget,
        )?
        else {
            return Ok((rearmed, None));
        };
        // Whether the relay cut a set short shows only against a published cap.
        let combines = !primary_over_budget
            && primary_plan.compare.as_ref().is_some_and(|compare| {
                together && compare.caps.max_limit.is_some_and(|cap| cap > 0)
            });
        if primary_plan.best_effort
            || primary_plan.compare.is_some() && !combines
            || !combines && remaining_budgets.contains_key(&primary_plan.key)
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

        let primary_rem = remaining_budgets
            .get(&primary.key)
            .copied()
            .unwrap_or((policy.staging.group_events, policy.staging.group_bytes));
        let mut candidate_peers: Vec<&Candidate> = peers.iter().collect();
        if combines && !remaining_budgets.is_empty() {
            // Re-check the even-share peer rule against the batch size after
            // hourly attempt capping before planning peers, so a peer that only
            // fit the larger proposed batch does not displace fresher peers.
            filter_even_share_peers(
                &mut candidate_peers,
                max_extra.saturating_add(1),
                primary_rem,
                |peer| remaining_budgets.get(&peer.key).copied(),
            );
        }

        let first = primary_plan.ranges[0];
        let mut q_since = first.since;
        let mut q_delta = primary_plan.delta.max(1);
        let mut max_since = first.since;
        let mut max_first_until = first.until;
        let mut q_until = max_first_until.min(q_since.saturating_add(q_delta - 1));

        let held = |plan: &SweepPlan| plan.compare.as_ref().map_or(0, |plan| plan.local.len());
        let mut all_held = held(&primary_plan);

        let mut entries = Vec::with_capacity(1 + candidate_peers.len().min(max_extra));
        entries.push(BegunBatchEntry {
            candidate: primary.clone(),
            plan: primary_plan,
        });

        let mut seen_routes = BTreeSet::new();
        seen_routes.insert(primary.key.route.clone());

        for peer in candidate_peers {
            if entries.len() > max_extra {
                break;
            }
            if peer.best_effort
                || peer.recheck
                || peer.key.relay != relay
                || !combines
                    && (remaining_budgets.contains_key(&peer.key)
                        || !first_ranges_overlap(primary, peer))
                || !seen_routes.insert(peer.key.route.clone())
            {
                continue;
            }
            let peer_budget = if combines {
                CompareReadBudget::Peer(&mut read_budget)
            } else {
                CompareReadBudget::Unbounded
            };
            let Some(peer_plan) = plan_unit(
                turn,
                admission,
                &peer.key,
                false,
                caps,
                compares,
                policy,
                peer.fetch_until,
                current_relay_observed_cap,
                allow_cooldown_probe_since,
                false,
                peer_budget,
            )?
            else {
                continue;
            };
            if !matches!(peer_plan.route, SweepRoute::Group { .. }) {
                continue;
            }
            if combines {
                if all_held + held(&peer_plan) <= compare::MAX_BATCH_HELD {
                    all_held += held(&peer_plan);
                    entries.push(BegunBatchEntry {
                        candidate: peer.clone(),
                        plan: peer_plan,
                    });
                }
                continue;
            }
            if peer_plan.compare.is_some() {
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

        if combines && !remaining_budgets.is_empty() && entries.len() > 1 {
            // Re-check against the entries actually admitted after planning
            // before charging attempts or building comparison windows.
            let mut admitted_peers = entries.split_off(1);
            let max_batch_len = admitted_peers.len().saturating_add(1);
            filter_even_share_peers(&mut admitted_peers, max_batch_len, primary_rem, |entry| {
                remaining_budgets.get(&entry.plan.key).copied()
            });
            entries.extend(admitted_peers);
        }

        let work = if combines {
            if entries.len() > 1 {
                let plan = compare::plan_batch(
                    turn,
                    &mut entries,
                    policy,
                    &mut read_budget,
                    |surviving, peer_indices| {
                        if !remaining_budgets.is_empty() {
                            let max_batch_len = peer_indices.len().saturating_add(1);
                            filter_even_share_peers(
                                peer_indices,
                                max_batch_len,
                                primary_rem,
                                |&index| remaining_budgets.get(&surviving[index].plan.key).copied(),
                            );
                        }
                    },
                )?;
                BatchWork::Compare(plan)
            } else {
                // Only primary survived; `entries.len() == 1` returns `BegunBatch::Single` below.
                BatchWork::Sweep {
                    since: q_since,
                    until: q_until,
                }
            }
        } else {
            BatchWork::Sweep {
                since: q_since,
                until: q_until,
            }
        };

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
            BegunBatch::Batch { entries, work }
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

/// Begin one single-route debt quantum for a caller-triggered single-group
/// catch-up (mdk#2283), bypassing unit backoff, route pacing/quota, relay
/// cooldown, and account hourly breaker caps while still skipping `Broken`
/// units without a live probe (to avoid thrashing permanently broken/refused
/// relays) and honoring staging backpressure.
pub(super) fn begin_catch_up_unit(
    turn: &DebtTurn<'_>,
    admission: &mut Admission<'_>,
    candidate: &Candidate,
    caps: Option<RelayCaps>,
    compares: bool,
    policy: &RecoveryRunnerPolicy,
) -> StorageResult<Option<SweepPlan>> {
    let app = turn.app;
    let now = turn.now;
    let relay = candidate.key.relay.as_str();
    let is_inbox = matches!(candidate.key.route, TransportReconciliationRoute::Inbox);
    let current_relay_observed_cap =
        relay_observed_cap_for_current_routes(app, turn.routes, is_inbox, relay)?;
    let begun = app.with_transaction(|| {
        let has_route = turn.routes.iter().any(|route| {
            route.route == candidate.key.route
                && !suspended(route)
                && route
                    .relays()
                    .any(|(r, effort)| r == relay && effort == candidate.best_effort)
        });
        if !has_route {
            return Ok(None);
        }
        // Intentionally do NOT call `record_recovery_relay_caps` here: that
        // scans every broken/saturated unit sharing `relay` across all groups
        // and re-arms them. Use discovered `caps` strictly for this target
        // group's plan so unrelated groups' units stay untouched.
        let Some(plan) = plan_unit(
            turn,
            admission,
            &candidate.key,
            candidate.best_effort,
            caps,
            compares,
            policy,
            candidate.fetch_until,
            current_relay_observed_cap,
            None,
            true,
            CompareReadBudget::Unbounded,
        )?
        else {
            return Ok(None);
        };
        if !plan.best_effort {
            let planned: Option<RecoveryRelayCaps> = plan.caps.map(recovery_caps);
            app.begin_recovery_unit_attempt_foreground(
                &plan.key.route,
                &plan.key.relay,
                planned,
                now,
            )?;
        }
        Ok::<_, cgka_traits::storage::StorageError>(Some(plan))
    })?;
    Ok(begun)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::history_recovery::recovery_runner::tails::LiveTailRead;
    use crate::client::history_recovery::recovery_runner::tests::one_held_frame;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::Cell;
    use storage_sqlite::{
        CopyFloorReason, RecoveryCoverageProof, RecoveryCoverageRange, RecoveryCoverageSlice,
        SqliteAccountStorage,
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

    fn seed_survey(
        app: &SqliteAppStorage,
        debt_route: &TransportReconciliationRoute,
        recheck_route: &TransportReconciliationRoute,
    ) {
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
        // `recheck_route` is fully covered on `RELAY_A` so it has zero debt and a due re-check.
        app.record_recovery_coverage(
            &[RecoveryCoverageSlice {
                route: recheck_route,
                relay: RELAY_A,
                since_seconds: FLOOR,
                until_seconds: NOW,
                proof: RecoveryCoverageProof::LiveBoundary,
            }],
            NOW,
        )
        .unwrap();
        app.make_recovery_recheck_due(recheck_route, Some(RELAY_A), None)
            .unwrap();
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

        seed_survey(&app, &debt_route, &recheck_route);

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
                live_held_frames: &one_held_frame(held),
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
                    relay_waits: &BTreeSet::new(),
                    maintenance_paused: false,
                    status_refresh: &BTreeSet::new(),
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

        seed_survey(&app, &debt_route, &recheck_route);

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

        let mut run_survey = |memory: &Memory, now| {
            let local_holds = memory.active_local_holds(now);
            let relay_waits = memory.active_relay_waits(Instant::now());
            let turn = DebtTurn {
                app: &app,
                routes: &routes,
                inbox: [0u8; 32],
                now,
                tails: &tails,
                live_counts: &[],
                live_held_frames: &one_held_frame(&empty_held),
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
                    relay_waits: &relay_waits,
                    maintenance_paused: false,
                    status_refresh: &BTreeSet::new(),
                }),
            )
            .unwrap()
        };

        // First survey finds eligible required debt and skips rechecks.
        let mut now = NOW;
        let initial = run_survey(&memory, now);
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

            let surveyed = run_survey(&memory, now);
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
                &policy,
            ) {
                PickMany::Units { units, .. } => {
                    assert_eq!(units.len(), 1);
                    assert!(units[0].primary.recheck);
                    assert_eq!(units[0].primary.key.route, recheck_route);
                    assert_eq!(units[0].primary.key.relay, RELAY_A);
                }
                PickMany::Idle { next_due, .. } => {
                    panic!(
                        "unrelated recheck starved while debt was locally held (next_due={next_due:?})"
                    );
                }
            }
            now = hold_until;
        }

        // After the local hold expires, holding the debt relay in `relay_waits`
        // must likewise keep unrelated due rechecks on other relays eligible.
        assert!(memory.active_local_holds(now).is_empty());
        memory.hold_relay_until(RELAY_B, Instant::now() + Duration::from_secs(60));
        let surveyed = run_survey(&memory, now);
        assert_eq!(
            surveyed.rechecks.len(),
            1,
            "relay-waiting debt must not skip unrelated due rechecks"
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
            &policy,
        ) {
            PickMany::Units { units, .. } => {
                assert_eq!(units.len(), 1);
                assert!(units[0].primary.recheck);
                assert_eq!(units[0].primary.key.route, recheck_route);
                assert_eq!(units[0].primary.key.relay, RELAY_A);
            }
            PickMany::Idle { next_due, .. } => {
                panic!(
                    "unrelated recheck starved while debt relay was waiting (next_due={next_due:?})"
                );
            }
        }
    }

    #[test]
    fn paused_maintenance_survey_scopes_debt_reads_to_held_routes_and_fast_paths_when_none_held() {
        struct OpenTails;
        impl LiveTailRead for OpenTails {
            fn history_end(
                &self,
                _route: &TransportReconciliationRoute,
                _relay: &str,
            ) -> Option<u64> {
                None
            }
        }

        thread_local! {
            static TRACED_SQL: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        fn watch_sql(event: TraceEvent<'_>) {
            if let TraceEvent::Stmt(stmt, raw_sql) = event {
                let text = stmt.expanded_sql().unwrap_or_else(|| raw_sql.to_owned());
                TRACED_SQL.with(|log| log.borrow_mut().push(text));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("paused-survey-scaling.sqlite");
        let db_key = storage_sqlite::SqlCipherKey::raw([0x33; 32]);
        let storage = SqliteAccountStorage::open_encrypted(&db_path, &db_key).unwrap();
        let app = storage.app_storage();
        let quiet_route = group(1);
        let held_route = group(2);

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
        // Only `quiet_route` starts with an active coverage goal (real debt).
        app.widen_recovery_coverage_goals(
            std::slice::from_ref(&quiet_route),
            FLOOR,
            CopyFloorReason::Clamp,
        )
        .unwrap();

        let routes = vec![
            runner_route(quiet_route.clone(), 1, &[RELAY_B], &[]),
            runner_route(held_route.clone(), 2, &[RELAY_A], &[]),
        ];
        let tails = OpenTails;
        let stalled = Stalled::default();
        let visits = BTreeMap::new();
        let empty_holds = BTreeSet::new();
        let noop_audit = |_: Option<&[u8]>, _: marmot_forensics::AuditEventKind| {};
        let policy = RecoveryRunnerPolicy::default();

        let run_paused_survey = |held_frames: &BTreeSet<TransportReconciliationRoute>,
                                 held_hints: Option<&BTreeSet<TransportReconciliationRoute>>,
                                 windows: &mut BackgroundWindows|
         -> (Survey, Vec<String>) {
            let mut uncover_mark = None;
            let turn = DebtTurn {
                app: &app,
                routes: &routes,
                inbox: [0u8; 32],
                now: NOW,
                tails: &tails,
                live_counts: &[],
                live_held_frames: &one_held_frame(held_frames),
                audit: &noop_audit,
                audits: false,
                repair_until: None,
            };
            let mut admission = Admission::new(&turn);
            let given_up = BTreeSet::new();
            TRACED_SQL.with(|log| log.borrow_mut().clear());
            storage
                .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(watch_sql))
                .unwrap();
            let surveyed = survey_with_pre_armed(
                &turn,
                &policy,
                &stalled,
                &mut admission,
                &given_up,
                WakeScope::HeldFramesOnly,
                held_hints,
                held_frames.clone(),
                Some(BackgroundSurvey {
                    visit_ends: &visits,
                    windows,
                    uncover_mark: &mut uncover_mark,
                    local_holds: &empty_holds,
                    relay_waits: &BTreeSet::new(),
                    maintenance_paused: true,
                    status_refresh: &BTreeSet::new(),
                }),
            )
            .unwrap();
            storage
                .trace_queries_for_test(TraceEventCodes::empty(), None)
                .unwrap();
            let traced = TRACED_SQL.with(|log| log.borrow().clone());
            (surveyed, traced)
        };

        // 1. No held routes: fast path checks only the singleton uncover-state
        //    generation (so delivery-loss renewals still surface in paused
        //    status) without reading debt/coverage/span/health tables, and
        //    preserves quiet routes' established tail-less windows across
        //    pause/resume.
        let empty_held = BTreeSet::new();
        let mut windows = BackgroundWindows::new();
        let quiet_key = UnitKey {
            route: quiet_route.clone(),
            relay: RELAY_B.to_owned(),
        };
        windows
            .entry(Some(vec![1; 16]))
            .or_default()
            .insert(quiet_key.clone(), NOW - 10);
        let (none_held, traced) = run_paused_survey(&empty_held, None, &mut windows);
        assert_eq!(
            traced.len(),
            1,
            "paused survey with no held routes must only check the singleton uncover-state generation: {traced:?}"
        );
        assert!(
            traced[0].contains("FROM account_recovery_coverage_uncover_state"),
            "unexpected SQL on paused no-held fast path: {traced:?}"
        );
        assert!(none_held.candidates.is_empty());
        assert!(none_held.rechecks.is_empty());
        assert!(none_held.catching_up.is_empty());
        assert_eq!(none_held.probe_due, None);
        assert_eq!(
            windows
                .get(&Some(vec![1; 16]))
                .and_then(|units| units.get(&quiet_key))
                .copied(),
            Some(NOW - 10),
            "paused no-held fast path must preserve quiet tail-less windows"
        );

        // 2. Held route has no coverage goal while quiet route has debt: because
        //    quiet routes are excluded before keyed debt reads, coverage/span/health
        //    tables are never queried and quiet windows stay preserved.
        let held_set = BTreeSet::from([held_route.clone()]);
        let (held_no_goal, traced) = run_paused_survey(&held_set, None, &mut windows);
        assert!(
            !traced.iter().any(|sql| {
                sql.trim_end().ends_with("FROM account_recovery_coverage")
                    || sql.contains("FROM account_recovery_unit_spans")
                    || sql.contains("FROM account_recovery_relays")
            }),
            "quiet route debt must not reach coverage/span/health reads: {traced:?}"
        );
        assert!(held_no_goal.candidates.is_empty());
        assert!(held_no_goal.catching_up.is_empty());
        assert!(held_no_goal.rechecks.is_empty());
        assert_eq!(
            windows
                .get(&Some(vec![1; 16]))
                .and_then(|units| units.get(&quiet_key))
                .copied(),
            Some(NOW - 10),
            "paused held-route survey must preserve quiet tail-less windows"
        );

        // 3. Both routes have debt on distinct relays: only the held route's unit
        //    reaches debt/health evaluation, candidate construction, and catching_up,
        //    while quiet routes' established windows remain intact.
        app.widen_recovery_coverage_goals(
            std::slice::from_ref(&held_route),
            FLOOR,
            CopyFloorReason::Clamp,
        )
        .unwrap();
        let (held_debt, traced) = run_paused_survey(&held_set, None, &mut windows);
        assert_eq!(held_debt.candidates.len(), 1);
        assert_eq!(held_debt.candidates[0].key.route, held_route);
        assert_eq!(held_debt.candidates[0].key.relay, RELAY_A);
        assert_eq!(held_debt.catching_up, BTreeSet::from([held_route.clone()]));
        assert!(held_debt.rechecks.is_empty());
        assert!(windows.contains_key(&Some(vec![2; 16])));
        assert_eq!(
            windows
                .get(&Some(vec![1; 16]))
                .and_then(|units| units.get(&quiet_key))
                .copied(),
            Some(NOW - 10),
            "paused held-route survey must update held windows without discarding quiet windows"
        );
        assert!(
            traced
                .iter()
                .any(|sql| sql.contains("FROM account_recovery_relays") && sql.contains(RELAY_A)),
            "held route relay health should be queried: {traced:?}"
        );
        assert!(
            !traced
                .iter()
                .any(|sql| sql.contains("FROM account_recovery_relays") && sql.contains(RELAY_B)),
            "quiet route relay health must not be queried under pause: {traced:?}"
        );

        // 4. Held hints (without live held_frames) scope identically to the hinted route.
        let (hinted_debt, traced) = run_paused_survey(&empty_held, Some(&held_set), &mut windows);
        assert_eq!(hinted_debt.candidates.len(), 1);
        assert_eq!(hinted_debt.candidates[0].key.route, held_route);
        assert!(
            !traced
                .iter()
                .any(|sql| sql.contains("FROM account_recovery_relays") && sql.contains(RELAY_B)),
            "quiet route relay health must not be queried for held hints: {traced:?}"
        );

        // 5. Query-work scaling: growing the quiet ledger (many quiet groups with
        //    coverage slices, parked spans, unit rows, and armed live-REQ fences)
        //    must keep SQLite VM steps for the paused held-route survey bounded
        //    instead of scaling linearly with quiet history.
        thread_local! {
            static VM_STEPS: std::cell::RefCell<(i64, std::collections::HashMap<String, i32>)> =
                std::cell::RefCell::new((0, std::collections::HashMap::new()));
        }
        fn watch_vm_steps(event: TraceEvent<'_>) {
            VM_STEPS.with_borrow_mut(|(total, starts)| match event {
                TraceEvent::Stmt(stmt, _) => {
                    starts
                        .entry(stmt.sql().into_owned())
                        .or_insert_with(|| stmt.get_status(rusqlite::StatementStatus::VmStep));
                }
                TraceEvent::Profile(stmt, _) => {
                    let before = starts.remove(stmt.sql().as_ref()).unwrap_or(0);
                    *total +=
                        i64::from(stmt.get_status(rusqlite::StatementStatus::VmStep) - before);
                }
                _ => {}
            });
        }
        let measure_paused_held_steps = |measure_storage: &SqliteAccountStorage,
                                         measure_app: &storage_sqlite::SqliteAppStorage,
                                         routes: &[RunnerRoute]|
         -> i64 {
            let mut measure_windows = BackgroundWindows::new();
            let mut uncover_mark = None;
            let turn = DebtTurn {
                app: measure_app,
                routes,
                inbox: [0u8; 32],
                now: NOW,
                tails: &tails,
                live_counts: &[],
                live_held_frames: &one_held_frame(&held_set),
                audit: &noop_audit,
                audits: false,
                repair_until: None,
            };
            let mut admission = Admission::new(&turn);
            let given_up = BTreeSet::new();
            VM_STEPS.with_borrow_mut(|state| {
                state.0 = 0;
                state.1.clear();
            });
            measure_storage
                .trace_queries_for_test(
                    TraceEventCodes::SQLITE_TRACE_STMT | TraceEventCodes::SQLITE_TRACE_PROFILE,
                    Some(watch_vm_steps),
                )
                .unwrap();
            let surveyed = survey_with_pre_armed(
                &turn,
                &policy,
                &stalled,
                &mut admission,
                &given_up,
                WakeScope::HeldFramesOnly,
                None,
                held_set.clone(),
                Some(BackgroundSurvey {
                    visit_ends: &visits,
                    windows: &mut measure_windows,
                    uncover_mark: &mut uncover_mark,
                    local_holds: &empty_holds,
                    relay_waits: &BTreeSet::new(),
                    maintenance_paused: true,
                    status_refresh: &BTreeSet::new(),
                }),
            )
            .unwrap();
            measure_storage
                .trace_queries_for_test(TraceEventCodes::empty(), None)
                .unwrap();
            assert_eq!(surveyed.candidates.len(), 1);
            assert_eq!(surveyed.candidates[0].key.route, held_route);
            VM_STEPS.with_borrow(|state| state.0)
        };

        // Arm a fence on the held route too so fenced_routes_for_scope exercises
        // its keyed fence + group-debt path at both quiet-ledger sizes.
        app.set_recovery_unit_fences(
            &held_route,
            RELAY_A,
            &[RecoveryCoverageRange {
                since_seconds: NOW - 60,
                until_seconds: NOW,
            }],
        )
        .unwrap();
        let small_steps = measure_paused_held_steps(&storage, &app, &routes);
        assert!(small_steps > 0);

        let mut grown_routes = routes.clone();
        // Add 20 quiet routes sharing the held relay (`RELAY_A`) and 20 quiet
        // routes on `RELAY_B` so both survey and `begin_batch` exercise quiet
        // siblings on the held relay as well as unrelated relays.
        for byte in 10u8..50u8 {
            let extra = group(byte);
            let relay = if byte < 30 { RELAY_A } else { RELAY_B };
            app.widen_recovery_coverage_goals(
                std::slice::from_ref(&extra),
                FLOOR,
                CopyFloorReason::Clamp,
            )
            .unwrap();
            let slices: Vec<_> = (0u64..10)
                .map(|i| RecoveryCoverageSlice {
                    route: &extra,
                    relay,
                    since_seconds: FLOOR + i * 20,
                    until_seconds: FLOOR + i * 20 + 5,
                    proof: RecoveryCoverageProof::LiveBoundary,
                })
                .collect();
            app.record_recovery_coverage(&slices, NOW).unwrap();
            app.begin_recovery_unit_attempt(&extra, relay, None, NOW)
                .unwrap();
            app.settle_recovery_unit(
                &extra,
                relay,
                RecoveryUnitOutcome::Refused,
                &policy.unit,
                NOW,
            )
            .unwrap();
            if byte == 10 {
                app.record_recovery_unit_slicing(&extra, RELAY_A, 60, Some(25))
                    .unwrap();
            }
            app.set_recovery_unit_fences(
                &extra,
                relay,
                &[RecoveryCoverageRange {
                    since_seconds: NOW - 30,
                    until_seconds: NOW,
                }],
            )
            .unwrap();
            grown_routes.push(runner_route(extra, byte, &[relay], &[]));
        }

        let large_steps = measure_paused_held_steps(&storage, &app, &grown_routes);
        assert!(
            large_steps <= small_steps + small_steps / 2,
            "paused held-route SQLite work grew with quiet ledger (including quiet routes on RELAY_A): small={small_steps}, large={large_steps}"
        );

        // Freshly opened cold handle: paused survey does NOT read observed_cap
        // at all (work stays bounded even with 20 quiet RELAY_A + 20 quiet
        // RELAY_B routes), while `begin_batch` populates the per-connection
        // ObservedCapsCache strictly via PK lookups for current RELAY_A routes
        // and keeps warm and single-unit invalidated calls O(1).
        let cold_storage = SqliteAccountStorage::open_encrypted(&db_path, &db_key).unwrap();
        let cold_app = cold_storage.app_storage();
        let cold_survey_steps = measure_paused_held_steps(&cold_storage, &cold_app, &grown_routes);
        assert!(
            cold_survey_steps <= small_steps + small_steps / 2,
            "paused held-route survey SQLite work grew on a freshly opened cold handle: small={small_steps}, cold={cold_survey_steps}"
        );

        let measure_begin_batch = |measure_storage: &SqliteAccountStorage,
                                   measure_app: &storage_sqlite::SqliteAppStorage,
                                   routes: &[RunnerRoute],
                                   candidate: &Candidate|
         -> (Option<u32>, i64, usize) {
            thread_local! {
                static BEGIN_TRACE: std::cell::RefCell<(
                    i64,
                    std::collections::HashMap<String, i32>,
                    usize,
                )> = std::cell::RefCell::new((0, std::collections::HashMap::new(), 0));
            }
            fn watch_begin(event: TraceEvent<'_>) {
                BEGIN_TRACE.with_borrow_mut(|(total, starts, cap_reads)| match event {
                    TraceEvent::Stmt(stmt, _) => {
                        let sql = stmt.sql();
                        if sql.contains("SELECT observed_cap FROM account_recovery_units") {
                            *cap_reads += 1;
                        }
                        starts
                            .entry(sql.into_owned())
                            .or_insert_with(|| stmt.get_status(rusqlite::StatementStatus::VmStep));
                    }
                    TraceEvent::Profile(stmt, _) => {
                        let before = starts.remove(stmt.sql().as_ref()).unwrap_or(0);
                        *total +=
                            i64::from(stmt.get_status(rusqlite::StatementStatus::VmStep) - before);
                    }
                    _ => {}
                });
            }
            let turn = DebtTurn {
                app: measure_app,
                routes,
                inbox: [0u8; 32],
                now: NOW,
                tails: &tails,
                live_counts: &[],
                live_held_frames: &one_held_frame(&held_set),
                audit: &noop_audit,
                audits: false,
                repair_until: None,
            };
            let mut admission = Admission::new(&turn);
            BEGIN_TRACE.with_borrow_mut(|state| {
                state.0 = 0;
                state.1.clear();
                state.2 = 0;
            });
            measure_storage
                .trace_queries_for_test(
                    TraceEventCodes::SQLITE_TRACE_STMT | TraceEventCodes::SQLITE_TRACE_PROFILE,
                    Some(watch_begin),
                )
                .unwrap();
            let begun = begin_batch(
                &turn,
                &mut admission,
                candidate,
                &[],
                None,
                Compares::Never,
                &policy,
                None,
                &BTreeMap::new(),
            )
            .unwrap();
            measure_storage
                .trace_queries_for_test(TraceEventCodes::empty(), None)
                .unwrap();
            let observed_cap = match begun {
                Some(BegunBatch::Single(plan)) => plan.observed_cap,
                _ => panic!("expected Single BegunBatch for held_route"),
            };
            let (steps, cap_reads) = BEGIN_TRACE.with_borrow(|state| (state.0, state.2));
            (observed_cap, steps, cap_reads)
        };

        let held_candidate = &held_debt.candidates[0];
        let (cold_cap, _cold_begin_steps, cold_cap_reads) =
            measure_begin_batch(&cold_storage, &cold_app, &grown_routes, held_candidate);
        assert_eq!(
            cold_cap,
            Some(25),
            "cold begin_batch must inherit observed_cap from current quiet RELAY_A sibling"
        );
        assert_eq!(
            cold_cap_reads, 21,
            "cold begin_batch must query observed_cap only for the 21 current RELAY_A units (not RELAY_B)"
        );

        let (warm_cap, warm_begin_steps, warm_cap_reads) =
            measure_begin_batch(&cold_storage, &cold_app, &grown_routes, held_candidate);
        assert_eq!(warm_cap, Some(25));
        assert_eq!(
            warm_cap_reads, 0,
            "warm begin_batch must reuse ObservedCapsCache with zero observed_cap SQL reads"
        );

        cold_app
            .record_recovery_unit_slicing(&held_route, RELAY_A, 60, Some(30))
            .unwrap();
        let (invalidated_cap, invalidated_begin_steps, invalidated_cap_reads) =
            measure_begin_batch(&cold_storage, &cold_app, &grown_routes, held_candidate);
        assert_eq!(invalidated_cap, Some(30));
        assert_eq!(
            invalidated_cap_reads, 1,
            "single-unit observed_cap update must re-read only the dirty (held_route, RELAY_A) unit"
        );
        assert!(
            invalidated_begin_steps <= warm_begin_steps + warm_begin_steps / 2,
            "invalidated begin_batch work must stay bounded near warm steady state: warm={warm_begin_steps}, invalidated={invalidated_begin_steps}"
        );
        cold_storage.close().unwrap();
        storage.close().unwrap();
    }
}

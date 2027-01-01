//! The recovery runner (mdk#2660 phase 4): one task per account that owns
//! history recovery scheduling over the coverage ledger and its durable retry
//! state.
//!
//! It owns every history fetch since PR 5g. The account worker spawns it and
//! stops it with the worker, and a directly owned client runs it in place for
//! one pass from `sync()` and `next_event()` ([`host`]).
//!
//! One step:
//!
//! 1. **Select** (worker turn): read the live tails, the ledger and the retry
//!    state, and pick one unit ([`select`]). Nothing is written.
//! 2. **Credit** (off the worker): wait for one of the process's recovery
//!    credits. The pool is FIFO, so accounts take turns, and an account holds
//!    at most one at a time.
//! 3. **Begin**: read the relay's NIP-11 caps (off the worker), then, in a
//!    worker turn, record known caps, read the tails again, plan the unit's
//!    owed ranges from its ledger cursor, read the un-cover mark and record the
//!    attempt. Nothing read before the credit wait is planned on.
//! 4. **Quantum** (off the worker): `run_sweep` on that (route, relay) for
//!    each owed range, oldest first, under one deadline ([`quantum`]), or a
//!    NIP-77 comparison of those ranges ([`compare`]).
//! 5. **Stage** (one worker turn per proven slice or compared window): its
//!    events to staging and its coverage to the ledger in one transaction,
//!    through the mark.
//! 6. **Settle** (worker turn): map the quantum's end to the outcome table and
//!    apply it; then the credit is released.
//!
//! Debt units are one per (route, required relay) (decision 3), plus one
//! attempt per new debt on each best-effort relay. A group unit compares
//! instead of sweeping when its relay compares and the account already holds
//! events in the owed ranges. The account inbox is only ever compared: many
//! inbox relays restrict who may read gift wraps, so a short page proves
//! nothing there, and an inbox relay that will not compare refuses its unit.
//! Once no debt unit is eligible, re-check units ([`recheck`]) compare each
//! required NIP-77 relay's covered and retired ranges again, on their own
//! schedule.
//!
//! Each step first admits what staging may release ([`admission`]): per MLS
//! group, and for the inbox, oldest first, up to its admission frontier. The
//! same reads hold back a relay staging is full for, block every unit of a
//! group admission cannot drain, and prioritize fenced groups within their
//! tier (behind open conversations and the inbox).
//!
//! Live tails are a query, never a stored value ([`tails`]): the select and
//! begin turns each read them fresh, and nothing keeps an answer across an
//! await, a quantum or a wake.
//!
//! Logs carry aggregates only: no route, relay, group or account identity.

mod admission;
pub(crate) mod audit;
mod catch_up;
mod compare;
mod epoch_gap;
pub(crate) mod host;
mod open_attempts;
mod policy;
pub(crate) mod post_join;
mod quantum;
mod recheck;
mod repair;
mod select;
mod tails;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use cgka_traits::TransportDelivery;
use cgka_traits::storage::{StorageError, StorageResult};
use marmot_forensics::{AuditEventKind, RecoveryRunnerCap, RecoveryRunnerChange};
use nostr::prelude::Event;
use storage_sqlite::{
    RecoveryRelayCaps, RecoveryUnitOutcome, SqliteAppStorage, TransportReconciliationRoute,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use transport_nostr_adapter::HeldFrames;
use transport_nostr_adapter::compare::{CompareEnd, CompareRelay};
use transport_nostr_adapter::sweep::{RelayCaps, SweepEnd, SweepRelay, SweepRoute};

pub(crate) use admission::{Admission, Admitted, LiveCount, LiveFence};
pub(crate) use policy::{RecoveryRunnerPolicy, WakeScope};
pub(crate) use tails::LiveTailRead;

/// Shared empty held frames for non-survey `DebtTurn`s (such as per-lane begin
/// turns and repair window verdicts) that do not inspect them.
#[cfg(test)]
pub(super) static NO_HELD_FRAMES: BTreeMap<TransportReconciliationRoute, HeldFrames> =
    BTreeMap::new();

use crate::AppError;
use crate::runtime::account_worker::recovery_credits::{self, RecoveryCreditPool};
use open_attempts::AttemptKind;
pub(crate) use open_attempts::OpenAttempts;
use select::{BegunBatch, Candidate, Memory, PickMany, PickedWork};

const TARGET: &str = "marmot_app::recovery_runner";

/// A route the account currently subscribes, with the relays it is fetched
/// from, spelled as the ledger spells them (`transport_nostr::canonical_relay`).
/// Not `Debug`: it carries the route and the relays.
#[derive(Clone)]
pub(crate) struct RunnerRoute {
    pub(crate) route: TransportReconciliationRoute,
    /// The MLS group it carries, shared by a group's current and retained
    /// routes; `None` when the route is its own group.
    pub(crate) group_id: Option<Vec<u8>>,
    /// The group's current local MLS epoch, when known (from the cached copy
    /// metadata or `engine_storage.get_group`). Used to verify whether a
    /// parked/dismissed `EpochGap` row is still at or above the local epoch.
    pub(crate) local_epoch: Option<u64>,
    /// The relays that owe the route its history (decision 3): its operated
    /// relays when it lists any, otherwise all of them.
    pub(crate) required: Vec<String>,
    /// Its other relays: one attempt per new debt, never charged, broken or
    /// noticed.
    pub(crate) best_effort: Vec<String>,
    /// Its group's local copy is Unrecoverable (the engine froze it). The
    /// route is suspended: its units and re-checks are not scheduled,
    /// charged, broken or noticed while its debt keeps accruing, since a
    /// fetch would only fill the group's deferred input with ciphertext the
    /// copy cannot open.
    pub(crate) unrecoverable: bool,
    /// Its group has a conversation window open: the survey hints its route
    /// into the window class.
    pub(crate) window: bool,
    /// A retained prior route's goal ends here: its switch plus the
    /// clock-skew allowance. Members that had not applied the switch by then
    /// still send there, and its live subscription delivers that; nothing
    /// later is owed. `None` for a current route.
    pub(crate) goal_until: Option<u64>,
    /// Non-retiring periodic re-check scheduling floor derived from a
    /// Welcome-joined copy's `local_copy_welcome_created_at` (less the
    /// clock-skew allowance, only when `welcome <= now`). `None` for founder
    /// groups, the inbox, and future-skewed Welcomes. Bypassed by explicit
    /// repair (`DebtTurn::repair_until.is_some()`); never retires history so
    /// `EpochGap`, loss, and clock-skewed commits below it remain recoverable.
    pub(crate) welcome_floor: Option<u64>,
}

impl RunnerRoute {
    /// Each relay once, with whether it is best effort.
    fn relays(&self) -> impl Iterator<Item = (&str, bool)> {
        self.required
            .iter()
            .map(|relay| (relay.as_str(), false))
            .chain(
                self.best_effort
                    .iter()
                    .filter(|relay| !self.required.contains(relay))
                    .map(|relay| (relay.as_str(), true)),
            )
    }

    /// Whether its group is suspended (Unrecoverable): its units are not
    /// scheduled, charged, broken or noticed.
    pub(crate) fn suspended(&self) -> bool {
        select::suspended(self)
    }
}

/// Routes the caller wants served first. Not `Debug`: it carries routes.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct PriorityHints {
    /// Groups with buffered live frames held behind a fence (or explicit
    /// caller priority hints). Each survey adds every route of each group
    /// with buffered live frames (`survey.held_frames`), keeping quiet
    /// fenced routes (`survey.fenced`) in a separate tier.
    pub(crate) held: BTreeSet<TransportReconciliationRoute>,
    /// Groups with an open conversation window. Each survey adds the routes
    /// whose group has one open.
    pub(crate) window: BTreeSet<TransportReconciliationRoute>,
}

/// One (route, relay) the runner serves. Not `Debug`: it carries both.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct UnitKey {
    pub(crate) route: TransportReconciliationRoute,
    pub(crate) relay: String,
}

/// What a worker turn sees.
pub(crate) struct WorkerTurn<'a> {
    pub(crate) app: &'a SqliteAppStorage,
    /// Unix seconds, as of this turn.
    pub(crate) now: u64,
    /// Records one row into the account's audit recorder, which drops it
    /// unless it records v5: about the MLS group given, or account-scoped.
    pub(crate) audit: audit::AuditHook<'a>,
}

/// What a turn that reads debt sees: the account's current routes, and the
/// live tails and live counts read for this turn alone.
#[derive(Clone, Copy)]
pub(crate) struct DebtTurn<'a> {
    pub(crate) app: &'a SqliteAppStorage,
    /// The account's current routes, as of this turn.
    pub(crate) routes: &'a [RunnerRoute],
    /// The account's public key: its inbox's `#p` on the wire.
    pub(crate) inbox: [u8; 32],
    pub(crate) now: u64,
    pub(crate) tails: &'a dyn LiveTailRead,
    /// The open live REQs' counts, for the fence.
    pub(crate) live_counts: &'a [LiveCount],
    /// Routes of groups that currently have at least one buffered live frame
    /// held behind a fence in the transport adapter (empty when no frames are
    /// held or on non-survey turns). Never falls back to armed-but-quiet
    /// batched live REQ fences.
    pub(crate) live_held_frames: &'a BTreeMap<TransportReconciliationRoute, HeldFrames>,
    /// As [`WorkerTurn::audit`]. The host may still fail the turn after its
    /// closure returns (its fence read), and the runner then runs it again,
    /// so a row is written where what it records is committed or stored,
    /// never left for the runner to store once the turn answers.
    pub(crate) audit: audit::AuditHook<'a>,
    /// Whether the recorder keeps v5 rows, so a fetch's row is worth the
    /// reads that describe it.
    pub(crate) audits: bool,
    /// Explicit repair upper bound when this turn is serving an explicit
    /// repair (`PassBound::repair_until`); `None` for normal background and
    /// sync passes. Periodic re-check honors `RunnerRoute::welcome_floor` only
    /// when this is `None`.
    pub(crate) repair_until: Option<u64>,
}

impl DebtTurn<'_> {
    /// The last second `relay` owes `route` this turn: the second before its
    /// live tail, and never past a retained route's goal.
    pub(in crate::client::history_recovery) fn owed_until(
        &self,
        route: &RunnerRoute,
        relay: &str,
    ) -> u64 {
        self.owed_until_capped(route, relay, None)
    }

    /// Like [`Self::owed_until`], optionally capped by a passive background
    /// window (`cap`) when no standing tail or retained goal end applies.
    pub(super) fn owed_until_capped(
        &self,
        route: &RunnerRoute,
        relay: &str,
        cap: Option<u64>,
    ) -> u64 {
        self.checked_until(route).min(
            self.tails
                .history_end(&route.route, relay)
                .or(cap)
                .unwrap_or(self.now),
        )
    }

    /// The last second a re-check of `route` passes over: now, or a retained
    /// route's goal end.
    pub(in crate::client::history_recovery) fn checked_until(&self, route: &RunnerRoute) -> u64 {
        route
            .goal_until
            .map_or(self.now, |until| until.min(self.now))
    }
}

/// What one account gives its runner. Turns run on whoever owns the account's
/// client, the account worker or a directly owned client's pass ([`host`]),
/// and must stay short: storage reads and writes, no awaiting. Everything else
/// runs off the worker.
#[async_trait]
pub(crate) trait RunnerHost: Send + Sync + 'static {
    /// Run `turn` on the worker. `None` once the worker is gone.
    async fn turn<T, F>(&self, turn: F) -> Option<T>
    where
        F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
        T: Send + 'static;

    /// Like [`Self::turn`], when the storage mutations inside `turn` affect
    /// only `routes` (plus any frontier-relevant relay health changes recorded
    /// by SQLite's relay-health log). Hosts that cache live-fence snapshots can
    /// attribute the `recovery_fence_revision` bump to `routes` and the changed
    /// relays, keeping the next paused wake scoped instead of forcing a
    /// full-account rescan.
    async fn scoped_turn<T, F>(
        &self,
        _routes: BTreeSet<TransportReconciliationRoute>,
        turn: F,
    ) -> Option<T>
    where
        F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.turn(turn).await
    }

    /// Run a full survey/housekeeping `turn` on the worker: prepares route
    /// changes, rejoins, retention pruning, epoch-gap handoffs (skipped when
    /// `paused` is `Some` and currently `true`), and due probes, reads live
    /// tails and live counts ([`AppClient::recovery_runner_live_state`](crate::client::AppClient)),
    /// runs `turn`, and pushes updated live fences. Preparation errors are
    /// returned without calling `turn`, through the same local-failure handling
    /// as its storage reads. `None` means stopped.
    async fn debt_turn<T, F>(
        &self,
        paused: Option<watch::Receiver<bool>>,
        turn: F,
    ) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static;

    /// Like [`Self::debt_turn`], scoped strictly to `group_id` for single-group
    /// catch-up (`catch_up_group`, mdk#2283): runs only target-group epoch-gap
    /// handoffs and skips account-wide housekeeping that could scan or retire
    /// unrelated groups' recovery obligations.
    async fn scoped_debt_turn<T, F>(&self, _group_id: Vec<u8>, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.debt_turn(None, turn).await
    }

    /// Run a per-lane begin `turn` (`begin_batch` / `recheck::begin`) on the
    /// worker without repeating account-level housekeeping mutations, while
    /// still refreshing live-frame fences after a successful turn so caps
    /// updates that rearm broken units or clear saturation never leave an
    /// unfenced window.
    async fn begin_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static;

    /// The relay's NIP-11 caps (`MarmotApp::relay_caps`); `None` when unknown.
    /// An unknown read is never evidence of a change.
    async fn relay_caps(&self, relay: &str) -> Option<RelayCaps>;

    /// Whether `relay` supports multi-`#h` quiet-sweep batching
    /// (`SweepRelay::supports_group_batch_slice`) without constructing a full
    /// `SweepRelay` handle. Hosts whose relays always support batching override
    /// this to avoid a throwaway allocation before `begin_batch`.
    fn supports_group_batch_slice(&self, relay: &str) -> bool {
        self.sweep_relay(relay, None, Duration::ZERO)
            .is_some_and(|relay| relay.supports_group_batch_slice())
    }

    /// A sweep relay over the account's relay client (`SdkSweepRelay`), for
    /// an endpoint already in its pool; `None` when it is not there.
    fn sweep_relay(
        &self,
        relay: &str,
        caps: Option<RelayCaps>,
        request_timeout: Duration,
    ) -> Option<Box<dyn SweepRelay>>;

    /// A comparison relay over the account's relay client (`SdkSweepRelay`
    /// too), for an endpoint already in its pool; `None` when it is not there.
    fn compare_relay(
        &self,
        relay: &str,
        caps: RelayCaps,
        request_timeout: Duration,
    ) -> Option<Box<dyn CompareRelay>>;

    /// Route one fetched event to this account (the adapter's
    /// `reconciled_deliveries`). An invalid event routes nowhere and is
    /// dropped. `None` when a valid event routes to nothing yet: the account's
    /// installed subscriptions lag its routes, so its slice stays owed.
    async fn deliveries(&self, relay: &str, event: Event) -> Option<Vec<TransportDelivery>>;

    /// Hand one bounded batch to the account's recovered-ingest path in one
    /// worker command. Return only the attempted prefix, stopping on a hold,
    /// failure, self-removal or effects needing publication. `None` once the
    /// worker is gone; an error is its privacy-safe kind. When `scope_group` is
    /// `Some`, route reconciliation stays scoped to that group (mdk#5128).
    async fn admit_staged(
        &self,
        deliveries: Vec<TransportDelivery>,
        scope_group: Option<cgka_traits::GroupId>,
    ) -> Option<Vec<Result<Admitted, &'static str>>>;

    /// Unix seconds.
    fn now_seconds(&self) -> u64;

    /// The account relay pool's connection generations, by relay
    /// (`NostrSdkRelayClient::relay_connections`): a relay whose generation
    /// moves has connected again. `None` while the account has no pool.
    fn relay_connections(&self) -> Option<watch::Receiver<BTreeMap<String, u64>>> {
        None
    }
    /// When each relay of the account's pool last served a live REQ
    /// (`NostrSdkRelayClient::relays_heard`). `None` while the account has no
    /// pool.
    fn relays_heard(&self) -> Option<watch::Receiver<BTreeMap<String, u64>>> {
        None
    }

    /// Whether the account's relay plane has begun shutting down. Its
    /// teardown drops the requests in flight, which then read as unreachable
    /// relays, and it runs alongside the worker's runner stop.
    fn transport_stopping(&self) -> bool {
        false
    }
    /// The routes the last survey found still catching up, for the account's
    /// recovery status. Called with the runner's merged status snapshot after
    /// the first survey and each non-empty one; the host keeps the last.
    fn surveyed(&self, catching_up: Arc<BTreeSet<TransportReconciliationRoute>>);
    /// Earliest wall-clock unix second at which a cached live-fence decision
    /// can expire purely from time passing (for example, a relay cooldown
    /// ending or a tail-less member starting to owe). Included in
    /// the runner's idle deadline so expired fences refresh without waiting
    /// for an unrelated wake.
    fn next_fence_expiration(&self) -> Option<u64> {
        None
    }

    /// Record one relay-attributed history recovery failure in device-local
    /// relay telemetry, keyed by opaque `RelayIndex`.
    async fn record_recovery_failure(
        &self,
        _relay: &str,
        _failure: transport_nostr_adapter::RelayRecoveryFailure,
    ) {
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CooldownEscalation {
    pub(super) cooldown_step: u32,
    pub(super) unreachable_streak: u32,
    pub(super) cooldown_seconds: u64,
}

/// Durable failure and escalation transitions observed inside a committed
/// settlement transaction, used to emit transition-only privacy-safe warnings
/// and per-relay recovery failure telemetry after the transaction commits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SettlementEscalation {
    pub(super) outcome: Option<RecoveryUnitOutcome>,
    pub(super) relay_failure: bool,
    pub(super) cooldown: Option<CooldownEscalation>,
    pub(super) unit_broken: Option<storage_sqlite::RecoveryUnitBreak>,
    pub(super) probes_exhausted: Option<(storage_sqlite::RecoveryUnitBreak, u32)>,
}

impl SettlementEscalation {
    fn telemetry_event(&self) -> Option<transport_nostr_adapter::RelayRecoveryFailure> {
        self.relay_failure
            .then_some(transport_nostr_adapter::RelayRecoveryFailure {
                cooldown_escalated: self.cooldown.is_some(),
                unit_broken: self.unit_broken.is_some(),
            })
    }
}

fn cooldown_duration(policy: &storage_sqlite::RecoveryUnitPolicy, step: u32) -> u64 {
    policy
        .cooldown_base_seconds
        .saturating_mul(1u64.checked_shl(step).unwrap_or(u64::MAX))
        .min(policy.cooldown_cap_seconds)
}

pub(super) fn cooldown_escalation(
    before: Option<&storage_sqlite::RecoveryRelayHealth>,
    after: Option<&storage_sqlite::RecoveryRelayHealth>,
    policy: &storage_sqlite::RecoveryUnitPolicy,
    now: u64,
) -> Option<CooldownEscalation> {
    let after = after?;
    let before_step = before.map_or(0, |health| health.cooldown_step);
    if after.cooldown_step <= before_step {
        return None;
    }
    // Emit on entry into cooldown (`before_step == 0`) or while the cooldown
    // duration is still growing toward `cooldown_cap_seconds`. Once a relay is
    // already at the cap, further failures keep incrementing
    // `recovery_failures` without re-escalating or repeating warnings.
    if before_step > 0 && cooldown_duration(policy, before_step - 1) >= policy.cooldown_cap_seconds
    {
        return None;
    }
    let cooldown_seconds = after
        .cooldown
        .map_or(0, |(_, until)| until.saturating_sub(now));
    Some(CooldownEscalation {
        cooldown_step: after.cooldown_step,
        unreachable_streak: after.unreachable_streak,
        cooldown_seconds,
    })
}

/// A quantum the relay plane's shutdown cut is preempted, not refused: the
/// teardown that dropped its request in flight is this process's, and the
/// worker's runner stop it races would have settled it as a preemption
/// (`SweepEnd::Cancelled`). Settling it as the relay's `Unreachable` verdict
/// would hold the unit back for the unreachable retry delay in the next
/// process that serves the account.
fn preempted_by_transport_stop<H: RunnerHost + ?Sized>(
    host: &H,
    mut report: quantum::QuantumReport,
) -> quantum::QuantumReport {
    if matches!(report.end, SweepEnd::Unreachable(_)) && host.transport_stopping() {
        report.end = SweepEnd::Cancelled;
    }
    report
}

/// One quantum's result. Not `Debug`: it carries its unit.
pub(crate) struct QuantumSummary {
    #[cfg(test)]
    pub(crate) key: UnitKey,
    #[cfg(test)]
    pub(crate) best_effort: bool,
    pub(crate) outcome: RecoveryUnitOutcome,
    /// A re-check quantum rather than debt.
    #[cfg(test)]
    pub(crate) recheck: bool,
    /// Units settled in this step (`1` for single/fallback, `k` for a proven
    /// multi-`#h` quiet-sweep batch).
    pub(crate) quanta: u32,
    /// Units in this step that settled `Advanced`.
    pub(crate) advanced: u32,
}

/// What one step did. Not `Debug`.
pub(crate) enum Step {
    Ran(QuantumSummary),
    /// The unit it picked owed nothing, or was no longer eligible, once it
    /// began. Nothing was charged.
    Raced,
    /// Nothing is eligible: wait for a wake, or until `next_due` (unix seconds).
    Idle {
        next_due: Option<u64>,
    },
    /// The runner was shut down, or its worker is gone.
    Stopped,
}

/// What an explicit pass did, in aggregate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PassReport {
    pub(crate) quanta: u32,
    pub(crate) advanced: u32,
}

/// Account breaker pauses since the process started, across its accounts.
static ACCOUNT_PAUSES: AtomicU64 = AtomicU64::new(0);
/// Events re-checks have found inside history already covered, likewise.
static LATE_FINDINGS: AtomicU64 = AtomicU64::new(0);

/// The runners' aggregate counts since the process started, across its
/// accounts. Counts only, privacy-safe. The breaker's audit row carries them.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RecoveryRunnerCounts {
    pub(crate) account_pauses: u64,
    pub(crate) late_findings: u64,
}

#[cfg(test)]
pub(crate) fn recovery_runner_counts() -> RecoveryRunnerCounts {
    RecoveryRunnerCounts {
        account_pauses: ACCOUNT_PAUSES.load(Ordering::Relaxed),
        late_findings: LATE_FINDINGS.load(Ordering::Relaxed),
    }
}

/// Wake signals other than the coalescing watch, and the runner's aggregate
/// counts.
/// Maximum number of distinct pending ended live-tail `(route, relay)` pairs
/// buffered before collapsing to an invalidate-all marker (`all = true`). Keeps
/// memory bounded even for directly owned clients that run only explicit passes
/// and never drain background windows.
pub(crate) const MAX_PENDING_ENDED_LIVE_TAILS: usize = 256;

/// Units whose standing live tail ended (on disconnect or post-EOSE `CLOSED`)
/// since the runner last polled them.
#[derive(Default)]
pub(crate) struct EndedLiveTails {
    pub(crate) all: bool,
    pub(crate) units: BTreeSet<UnitKey>,
}

impl EndedLiveTails {
    pub(crate) fn record(&mut self, units: impl IntoIterator<Item = UnitKey>) {
        if self.all {
            return;
        }
        for unit in units {
            self.units.insert(unit);
            if self.units.len() > MAX_PENDING_ENDED_LIVE_TAILS {
                self.record_all();
                return;
            }
        }
    }

    pub(crate) fn record_all(&mut self) {
        self.all = true;
        self.units.clear();
    }
}

/// What a paused runner reports each time it goes idle with no lane left.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct PausedIdle {
    /// Which runner went idle. A reconnect replaces an account's runner, and
    /// the closing one can still report while the test waits for the next.
    pub(crate) runner: u64,
    /// The routes its last successful survey left catching up. A runner
    /// publishes that status before it picks its lanes and normally reports
    /// here after picking, so a route listed here was passed over.
    pub(crate) catching_up: Arc<BTreeSet<TransportReconciliationRoute>>,
}

struct Signals {
    /// Relays that reconnected since the runner last looked.
    reconnected: Mutex<BTreeSet<String>>,
    /// Events re-checks found inside ranges already covered by this runner.
    /// The process total is [`recovery_runner_counts`].
    late_findings: AtomicU64,
    /// Generation counter incremented on genuine `ConnectivityRestored` edges
    /// so the runner clears per-spell reconnect-probe memory across relays.
    connectivity_restored: Arc<AtomicU64>,
    /// Units whose standing live tail ended, shared with `AppTransportRouting`
    /// so coalesced EOSE+`CLOSED` sequences between two surveys still renew
    /// the affected unit's window and refresh paused status.
    ended_live_tails: Arc<Mutex<EndedLiveTails>>,
    /// Generation counter incremented whenever a comparison lane commits newly
    /// staged events so concurrent clean completions on other relays
    /// invalidate `cached_rechecks` immediately and run admission (mdk#5208).
    staged_events: Arc<AtomicU64>,
    /// Generation counter incremented only by explicit
    /// [`RecoveryRunnerHandle::bump`] calls so routine non-window wakes (live
    /// EOSE fence tickets, single-relay reconnects, route changes) wake the
    /// runner without wiping unrelated tail-less units' proved background
    /// windows.
    renew_windows: AtomicU64,
    /// Notified right before `RecoveryRunner::run` enters its idle `select!`
    /// wait while paused with no active lanes, so runtime tests can establish
    /// a deterministic paused-idle barrier without racing admission/survey.
    #[cfg(test)]
    paused_idle: watch::Sender<PausedIdle>,
    /// This runner's [`PausedIdle::runner`].
    #[cfg(test)]
    runner_number: u64,
}

impl Signals {
    fn new(
        connectivity_restored: Arc<AtomicU64>,
        ended_live_tails: Arc<Mutex<EndedLiveTails>>,
        #[cfg(test)] paused_idle: watch::Sender<PausedIdle>,
    ) -> Self {
        #[cfg(test)]
        static RUNNERS_BUILT: AtomicU64 = AtomicU64::new(0);
        Self {
            reconnected: Mutex::default(),
            late_findings: AtomicU64::new(0),
            staged_events: Arc::new(AtomicU64::new(0)),
            connectivity_restored,
            ended_live_tails,
            renew_windows: AtomicU64::new(0),
            #[cfg(test)]
            paused_idle,
            #[cfg(test)]
            runner_number: RUNNERS_BUILT.fetch_add(1, Ordering::Relaxed) + 1,
        }
    }
}

/// The relay pool's connection feed and the generations the runner has
/// already seen on it.
struct Connections {
    feed: watch::Receiver<BTreeMap<String, u64>>,
    seen: BTreeMap<String, u64>,
}

impl Connections {
    /// The relays whose generation moved since the last look, canonical.
    fn moved(&mut self) -> Vec<String> {
        let current = self.feed.borrow_and_update().clone();
        let moved = current
            .iter()
            .filter(|&(relay, connection)| self.seen.get(relay) != Some(connection))
            .map(|(relay, _)| transport_nostr::canonical_relay(relay))
            .collect();
        self.seen = current;
        moved
    }

    /// Resolves when the feed publishes, or never once its pool is gone.
    async fn published(connections: &mut Option<Self>) {
        let Some(open) = connections else {
            return std::future::pending().await;
        };
        if open.feed.changed().await.is_err() {
            *connections = None;
        }
    }
}

/// When the relay pool last heard from each relay, and the cooling relays the
/// runner waits to hear from.
struct Heard {
    feed: watch::Receiver<BTreeMap<String, u64>>,
    /// Each cooling relay the last survey found silent since the attempt that
    /// failed at this second.
    silent: BTreeMap<String, u64>,
}

impl Heard {
    /// The feed's current seconds, by canonical relay.
    fn latest(&mut self) -> BTreeMap<String, u64> {
        let mut latest = BTreeMap::new();
        for (relay, &at) in &*self.feed.borrow_and_update() {
            let heard = latest
                .entry(transport_nostr::canonical_relay(relay))
                .or_insert(at);
            *heard = at.max(*heard);
        }
        latest
    }

    /// Non-blocking check for whether any silent cooling relay has been heard
    /// from since its recorded failure second. Clears `silent` when true so
    /// subsequent polls wait for the next survey to repopulate it.
    fn has_spoken(&mut self) -> bool {
        if self.silent.is_empty() {
            return false;
        }
        let latest = self.latest();
        if self
            .silent
            .iter()
            .any(|(relay, failed_at)| latest.get(relay) > Some(failed_at))
        {
            self.silent.clear();
            return true;
        }
        false
    }

    /// Resolves once a silent relay is heard from, and then not again before
    /// the next survey; or never once its pool is gone.
    async fn spoke(heard: &mut Option<Self>) {
        loop {
            let Some(open) = heard.as_mut().filter(|open| !open.silent.is_empty()) else {
                return std::future::pending().await;
            };
            if open.has_spoken() {
                return;
            }
            if open.feed.changed().await.is_err() {
                *heard = None;
            }
        }
    }
}

/// When an explicit pass or repair must end: at its deadline, counted from
/// the caller's request, or once the caller trips `stop`, which only its
/// cancel does, so the two ends stay apart. The runner ends on it wherever
/// it would end on its pass deadline, preempting a quantum in flight, and
/// settles what it ran.
#[derive(Clone)]
pub(crate) struct PassBound {
    pub(crate) deadline: Instant,
    pub(crate) stop: CancellationToken,
    /// An explicit repair checks through its request time even inside a live
    /// tail. Ordinary passes keep the account's healthy-tail authority.
    repair_until: Option<u64>,
}

impl PassBound {
    /// A bound only its deadline ends.
    pub(crate) fn within(budget: Duration) -> Self {
        Self::until(Instant::now() + budget)
    }

    /// A bound ending at an already-established monotonic `deadline`.
    pub(crate) fn until(deadline: Instant) -> Self {
        Self {
            deadline,
            stop: CancellationToken::new(),
            repair_until: None,
        }
    }

    fn ended(&self) -> bool {
        self.stop.is_cancelled() || Instant::now() >= self.deadline
    }

    async fn reached(&self) {
        tokio::select! {
            () = tokio::time::sleep_until(self.deadline) => {}
            () = self.stop.cancelled() => {}
        }
    }
}

/// How a runner-owned explicit repair ended ([`RecoveryRunner::repair`]).
/// Not `Debug`.
pub(crate) enum RepairEnd {
    /// Every current route's window is covered and admitted on each of its
    /// required relays ([`repair::repaired`]).
    Covered,
    /// A pass within the bound served nothing, and the window is not covered.
    Unproven,
    /// The bound's deadline came first.
    Deadline,
    /// The caller tripped the bound's stop.
    Cancelled,
    /// The runner was shut down, or its worker is gone.
    Stopped,
    /// The re-arm or the verdict could not use storage.
    Failed(cgka_traits::storage::StorageError),
}

/// How a runner-owned single-group catch-up ended
/// ([`RecoveryRunner::catch_up_group`]). Not `Debug`.
pub(crate) enum CatchUpEnd {
    /// The group's local epoch advanced past the stalled epoch or its
    /// epoch-gap catch-up hold cleared (preserving `exhausted_units` and
    /// `cut_units` in case settling a deferred-peel handoff re-arms a hold at
    /// the new epoch).
    CaughtUp {
        exhausted_units: BTreeSet<UnitKey>,
        cut_units: BTreeSet<UnitKey>,
    },
    /// Staged events for `group_id` were admitted and may have entered a
    /// collecting/ready convergence pass; settle them before fetching another
    /// relay (preserving `exhausted_units` and `cut_units` across continuation
    /// passes).
    NeedsSettle {
        exhausted_units: BTreeSet<UnitKey>,
        cut_units: BTreeSet<UnitKey>,
    },
    /// Actionable work on the group's routes ran out without clearing the gap.
    StillBehind,
    /// The caller's time budget expired before the group caught up.
    TimedOut,
    /// The caller tripped `bound.stop`.
    Cancelled,
    /// The runner was shut down, or its worker is gone.
    Stopped,
    /// A storage turn failed during preparation, survey, or admission.
    Failed(cgka_traits::storage::StorageError),
}

/// Inputs for one targeted single-group catch-up pass on the recovery runner.
pub(crate) struct CatchUpRequest {
    pub(crate) group_id: Vec<u8>,
    pub(crate) start_epoch: u64,
    pub(crate) reopen_gap: bool,
    pub(crate) exhausted_units: BTreeSet<UnitKey>,
    pub(crate) cut_units: BTreeSet<UnitKey>,
}

/// One explicit request a spawned runner owes a caller, served between its
/// own steps.
enum Request {
    #[cfg(test)]
    Pass {
        bound: PassBound,
        reply: oneshot::Sender<PassReport>,
    },
    Repair {
        bound: PassBound,
        reply: oneshot::Sender<RepairEnd>,
    },
    CatchUpGroup {
        request: CatchUpRequest,
        bound: PassBound,
        reply: oneshot::Sender<CatchUpEnd>,
    },
}

/// Requests a spawned runner holds before it serves them.
const PASS_REQUESTS: usize = 4;

/// The caller's side of a runner: wake it, steer it, ask it for a pass, stop
/// it.
#[derive(Clone)]
pub(crate) struct RecoveryRunnerHandle {
    /// Keeps the runner's `wake` watch channel open while the handle lives;
    /// tests also wake it via [`Self::bump`].
    _wake: watch::Sender<u64>,
    /// Keeps the runner's `hints` watch channel open while the handle lives;
    /// tests also steer it via [`Self::set_hints`].
    _hints: watch::Sender<PriorityHints>,
    #[cfg(test)]
    paused: Option<watch::Sender<bool>>,
    passes: mpsc::Sender<Request>,
    #[cfg(test)]
    signals: Arc<Signals>,
    cancel: CancellationToken,
}

impl RecoveryRunnerHandle {
    /// Explicit external wake: renews background windows and wakes the runner
    /// to re-read the ledger. Coalesces.
    #[cfg(test)]
    pub(crate) fn bump(&self) {
        self.signals.renew_windows.fetch_add(1, Ordering::Release);
        self.wake_only();
    }

    #[cfg(test)]
    fn wake_only(&self) {
        self._wake
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    /// Replace the priority hints and wake the runner.
    #[cfg(test)]
    pub(crate) fn set_hints(&self, hints: PriorityHints) {
        self._hints.send_replace(hints);
    }

    /// Pause or resume background recovery sweeps, periodic re-checks, epoch-gap
    /// return visits, and timed probes on standalone test runners that do not
    /// subscribe to an [`AccountRuntime`] pause watch.
    #[cfg(test)]
    pub(crate) fn set_paused(&self, paused: bool) {
        self.paused
            .as_ref()
            .expect("set_paused requires a standalone test runner; production runners follow AccountRuntime's pause watch")
            .send_if_modified(|current| {
                if *current == paused {
                    return false;
                }
                *current = paused;
                true
            });
    }

    /// The relay plane reconnected `relay`: its cooldown ends, its caps are
    /// read again, and the next selection reads fresh tails. Only `relay`'s
    /// own background windows renew (in `record_reconnected_relay`).
    #[cfg(test)]
    pub(crate) fn relay_reconnected(&self, relay: &str) {
        self.signals
            .reconnected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(relay.to_owned());
        self.wake_only();
    }

    /// Signal a genuine OS connectivity restoration: refreshes per-spell
    /// reconnect-probe allowance across relays and wakes the runner.
    #[cfg(test)]
    pub(crate) fn connectivity_restored(&self) {
        self.signals
            .connectivity_restored
            .fetch_add(1, Ordering::Release);
        self.wake_only();
    }

    /// Record specific `(route, relay)` units whose standing live tail ended
    /// (e.g. a coalesced EOSE+`CLOSED` sequence between surveys) and wake the
    /// runner.
    #[cfg(test)]
    pub(crate) fn note_ended_live_tails(&self, units: impl IntoIterator<Item = UnitKey>) {
        self.signals
            .ended_live_tails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(units);
        self.wake_only();
    }

    /// Stop the runner. A quantum in flight is cancelled and settled as
    /// preempted.
    pub(crate) fn shutdown(&self) {
        self.cancel.cancel();
    }

    /// Have the spawned task run one explicit pass ([`RecoveryRunner::run_pass`])
    /// within what is left of `budget`, and wait for its report. Any active
    /// background relay lanes are preemptively cancelled and drained (settling
    /// preempted attempts as `Unanswered`) before the pass begins. `None` once
    /// the runner has stopped. Never await this on the account worker: the pass
    /// runs worker turns.
    #[cfg(test)]
    pub(crate) async fn run_pass(&self, budget: Duration) -> Option<PassReport> {
        let (reply, report) = oneshot::channel();
        let bound = PassBound::within(budget);
        self.passes
            .send(Request::Pass { bound, reply })
            .await
            .ok()?;
        report.await.ok()
    }

    /// Have the spawned task serve one explicit repair
    /// ([`RecoveryRunner::repair`]) and wait for how it ended. Any active
    /// background relay lanes are preemptively cancelled and drained (settling
    /// preempted attempts as `Unanswered`) before the repair begins. `None`
    /// once the runner has stopped. Never await this on the account worker: the
    /// repair runs worker turns.
    pub(crate) async fn repair(&self, bound: PassBound) -> Option<RepairEnd> {
        let (reply, end) = oneshot::channel();
        self.passes
            .send(Request::Repair { bound, reply })
            .await
            .ok()?;
        end.await.ok()
    }

    /// Have the spawned task serve one bounded, targeted single-group catch-up
    /// ([`RecoveryRunner::catch_up_group`]) and wait for how it ended. Any
    /// active background relay lanes are preemptively cancelled and drained
    /// before catch-up begins. `None` once the runner has stopped. Never await
    /// this on the account worker: catch-up runs worker turns.
    #[cfg(test)]
    pub(crate) async fn catch_up_group(
        &self,
        group_id: Vec<u8>,
        start_epoch: u64,
        bound: PassBound,
    ) -> Option<CatchUpEnd> {
        self.catch_up_group_pass(
            CatchUpRequest {
                group_id,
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
        &self,
        request: CatchUpRequest,
        bound: PassBound,
    ) -> Option<CatchUpEnd> {
        let (reply, end) = oneshot::channel();
        self.passes
            .send(Request::CatchUpGroup {
                request,
                bound,
                reply,
            })
            .await
            .ok()?;
        end.await.ok()
    }

    /// Events re-checks have found inside ranges already covered, since the
    /// runner was built. An aggregate count, privacy-safe.
    #[cfg(test)]
    pub(crate) fn late_findings(&self) -> u64 {
        self.signals.late_findings.load(Ordering::Relaxed)
    }
}

/// An audit row and the MLS group it is about, if any.
type AuditRow = (Option<Vec<u8>>, AuditEventKind);

/// One account's runner.
pub(crate) struct RecoveryRunner<H> {
    host: Arc<H>,
    policy: RecoveryRunnerPolicy,
    credits: Arc<RecoveryCreditPool>,
    signals: Arc<Signals>,
    // Bounds passive polling for units without a standing live tail.
    windows: select::BackgroundWindows,
    /// Last ledger un-cover mark observed when updating `windows`, so route-
    /// scoped loss or released receipts renew only affected routes' windows.
    windows_uncover_mark: Option<storage_sqlite::RecoveryCoverageMark>,
    wake: watch::Receiver<u64>,
    hints: watch::Receiver<PriorityHints>,
    paused: watch::Receiver<bool>,
    /// Last observed `PriorityHints`, so changing chat windows only renews
    /// newly prioritized routes instead of all background groups.
    seen_hints: PriorityHints,
    passes: mpsc::Receiver<Request>,
    cancel: CancellationToken,
    memory: Memory,
    admission: admission::Memory,
    /// Surveys that failed in a row, for the runner's own local backoff.
    survey_failures: u32,
    /// Reconnect writes that failed in a row, likewise.
    reconnect_failures: u32,
    /// The relay pool's connection feed, once the host has a pool.
    connections: Option<Connections>,
    /// Relays that had already connected at the first look at the pool and that
    /// no survey has met yet ([`Self::note_stored_cooldowns`]).
    first_connected: BTreeSet<String>,
    /// The relay pool's feed of when it heard from each relay, once the host
    /// has a pool.
    heard: Option<Heard>,
    /// The account breaker's pause last reported, so each pause logs once.
    reported_pause: Option<u64>,
    /// Routes that were in a survey's held scope while catching up, so the next
    /// paused survey can refresh their status once if admission releases their
    /// live frames before the next survey runs.
    paused_catching_up_held: BTreeSet<TransportReconciliationRoute>,
    /// Routes currently published as catching up, used while paused to detect
    /// quiet routes whose live coverage or live tail cleared their debt without
    /// rescanning unrelated quiet routes on idle wakes.
    known_catching_up: Arc<BTreeSet<TransportReconciliationRoute>>,
    /// Last observed per-route tail/metadata fingerprint for all routes in
    /// `turn.routes`, so tail lapses or route changes refresh status while
    /// paused even without a SQLite ledger write.
    status_route_fps: Arc<BTreeMap<TransportReconciliationRoute, u64>>,
    /// Last route-scoped recovery status watermark observed during survey so a
    /// live-coverage or unit-state write while paused refreshes only the
    /// affected catching-up quiet route(s) without re-querying unrelated quiet
    /// routes when held routes stage or settle sweeps.
    catching_up_status_mark: Option<storage_sqlite::RecoveryStatusMark>,
    catching_up_status_data_version: Option<i64>,
    /// Routes whose standing live tail ended between surveys (e.g. coalesced
    /// EOSE + `CLOSED` where both surveys observe `history_end == None`),
    /// retained until the next survey turn succeeds so paused status refreshes
    /// them even when `status_route_fps` did not change.
    pending_ended_tail_routes: BTreeSet<TransportReconciliationRoute>,
    /// Set when ended live-tail tracking overflowed or reset, forcing the next
    /// paused survey to refresh all current routes.
    pending_ended_tail_all: bool,
    /// Quiet routes whose live-count capture changed while paused (collected
    /// during admission), so the next paused survey refreshes their recovery
    /// status against the updated capture fence even if the route/tail
    /// fingerprint and status watermark did not change.
    pending_capture_status_routes: BTreeSet<TransportReconciliationRoute>,
    /// Attempts begun and not settled, for its owner to refund on a stop.
    open: OpenAttempts,
    /// Begins abandoned as raced, coalesced per route for the audit.
    races: Arc<Mutex<audit::Races>>,
    /// Raced rows whose window closed, for the next survey turn to write: no
    /// turn is awaited only to write a row. The survey drains them inside its
    /// turn, so a turn whose preparation fails leaves them for the retry.
    unwritten_races: Arc<Mutex<Vec<AuditRow>>>,
    /// The routes the last survey found suspended, for the audit; `None`
    /// before the first, and while the recorder keeps no rows. The survey
    /// updates it inside its turn, where it writes the rows for the change,
    /// so a turn that fails after them writes none of them again.
    suspended: Arc<Mutex<Option<BTreeSet<TransportReconciliationRoute>>>>,
    /// The held live frames the last survey found, for the audit; kept as
    /// [`Self::suspended`] is.
    holds: Arc<Mutex<audit::Holds>>,
    /// Last observed `Signals::connectivity_restored` generation.
    seen_connectivity_restored: u64,
    /// Last observed `Signals::renew_windows` generation.
    seen_renew_windows: u64,
    /// Whether the most recent paused background survey observed outstanding
    /// held-frame recovery demand, so relay reconnects wake a paused runner
    /// only when a live-fenced frame actually awaits recovery (not for quiet
    /// fence-expiration timers).
    paused_held_frame_demand: bool,
    /// Remaining due recheck candidates from the most recent clean unpaused
    /// recheck-only survey (mdk#5208). Invalidated on any wake, hint, pause,
    /// relay, fence, explicit request, or non-clean lane outcome.
    cached_rechecks: Option<CachedRecheckPlan>,
}

/// Maximum wall-clock age (seconds) a cached recheck plan may be reused before
/// forcing a fresh account survey so live tails and route state cannot go stale
/// indefinitely across a long burst (mdk#5208).
const MAX_CACHED_RECHECK_PLAN_AGE_SECS: u64 = 60;

struct CachedRecheckPlan {
    rechecks: Vec<Candidate>,
    probe_due: Option<u64>,
    /// Raw watch-channel hints captured before `prepare_pick` merges
    /// `survey.held_frames` and `survey.window`, so an open conversation
    /// (`survey.window`) does not defeat cache reuse.
    raw_hints: PriorityHints,
    surveyed_at: u64,
    admission_due: Option<u64>,
    wake_gen: u64,
    connectivity_gen: u64,
    renew_windows_gen: u64,
    staged_events_gen: u64,
    fence_due: Option<u64>,
}

/// Result of awaiting a future bounded by runner cancellation and an optional
/// explicit pass bound.
enum BoundedEnd {
    Stopped,
    PassEnded,
}

/// One settled unit produced by a relay lane.
struct SettledUnit {
    candidate: Candidate,
    report: Option<quantum::QuantumReport>,
    outcome: RecoveryUnitOutcome,
    recheck_moved: bool,
    recheck_complete: bool,
    recheck_caps_rearmed: bool,
    recheck_invalidated_cache: bool,
    served: Served,
}

/// What a settled unit does to its mark as served this round.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Served {
    Keep,
    Mark,
    /// Ask it again this round: what a batch of its was refused for is out of
    /// batching now.
    Clear,
    /// Settled `Advanced` (on `BudgetSpent`) or requeued `Unanswered` after
    /// fetching events/bytes in an explicit-pass combined comparison while this
    /// unit still owes part of its range: debit its per-pass fetch allowance
    /// (distinct from SQLite attempt refunds on `Unanswered`) and leave it
    /// eligible again in this pass until it finishes, stops advancing, or
    /// spends a single unit's `(group_events, group_bytes)` allowance /
    /// batch-turn cap.
    BudgetShare {
        events: u64,
        bytes: u64,
    },
}

enum LaneResult {
    Ran {
        primary: QuantumSummary,
        settled: Vec<SettledUnit>,
    },
    Raced(Box<Candidate>),
    Idle,
    Stopped,
}

/// Per-lane routing & probe metadata propagated from [`LaneRequest`] into
/// [`LaneOutcome`].
#[derive(Clone)]
struct LaneMeta {
    relay: String,
    /// Distinct group keys served by this lane (primary + batch peers, empty
    /// for `Inbox`), tracked with reference counts so demoted slow groups stay
    /// capped at 1 concurrent relay lane.
    groups: Vec<Vec<u8>>,
    /// Unit keys currently executing on this lane so a fresh survey does not
    /// cache an already-running unit for another relay's completion to re-pick.
    unit_keys: Vec<UnitKey>,
    probe_since: Option<u64>,
    /// Picked because its cooling relay was heard again, not on a reconnect
    /// probe.
    heard_retry: bool,
    connectivity_gen: u64,
}

/// Active background lanes' relay URLs, refcounted group keys, and unit keys.
#[derive(Default)]
struct InFlightLanes {
    relays: BTreeSet<String>,
    groups: BTreeMap<Vec<u8>, usize>,
    unit_keys: BTreeSet<UnitKey>,
}

impl InFlightLanes {
    fn insert(&mut self, meta: &LaneMeta) {
        debug_assert!(!self.relays.contains(&meta.relay));
        self.relays.insert(meta.relay.clone());
        for group in &meta.groups {
            *self.groups.entry(group.clone()).or_default() += 1;
        }
        for key in &meta.unit_keys {
            self.unit_keys.insert(key.clone());
        }
    }

    fn remove(&mut self, meta: &LaneMeta) {
        self.relays.remove(&meta.relay);
        for group in &meta.groups {
            if let Some(count) = self.groups.get_mut(group) {
                if *count <= 1 {
                    self.groups.remove(group);
                } else {
                    *count -= 1;
                }
            }
        }
        for key in &meta.unit_keys {
            self.unit_keys.remove(key);
        }
    }

    fn clear(&mut self) {
        self.relays.clear();
        self.groups.clear();
        self.unit_keys.clear();
    }

    fn group_keys(&self) -> BTreeSet<Vec<u8>> {
        self.groups.keys().cloned().collect()
    }
}

/// Outcome returned by one relay lane to the runner loop so `Memory`,
/// `windows`, and `races` update exclusively on the runner loop.
struct LaneOutcome {
    meta: LaneMeta,
    probe_spent: bool,
    would_not_compare: bool,
    batch_suppression: quantum::BatchSuppression,
    relay_wait_until: Option<Instant>,
    result: LaneResult,
}

impl LaneOutcome {
    /// Single base constructor for every lane outcome so new fields have one
    /// default source of truth.
    fn new(meta: LaneMeta, result: LaneResult) -> Self {
        Self {
            meta,
            probe_spent: false,
            would_not_compare: false,
            batch_suppression: quantum::BatchSuppression::None,
            relay_wait_until: None,
            result,
        }
    }

    fn with_relay_wait_until(mut self, relay_wait_until: Option<Instant>) -> Self {
        self.relay_wait_until = relay_wait_until;
        self
    }

    fn stopped(meta: LaneMeta) -> Self {
        Self::new(meta, LaneResult::Stopped)
    }

    fn idle(meta: LaneMeta) -> Self {
        Self::new(meta, LaneResult::Idle)
    }

    fn raced(meta: LaneMeta, candidate: Candidate) -> Self {
        Self::new(meta, LaneResult::Raced(Box::new(candidate)))
    }

    fn ran_units(
        meta: LaneMeta,
        settled: Vec<SettledUnit>,
        probe_spent: bool,
        would_not_compare: bool,
        batch_suppression: quantum::BatchSuppression,
    ) -> Self {
        debug_assert!(!settled.is_empty());
        let first = settled.first().expect("at least one settled unit");
        let quanta = u32::try_from(settled.len()).unwrap_or(u32::MAX);
        let advanced = settled
            .iter()
            .filter(|unit| unit.outcome == RecoveryUnitOutcome::Advanced)
            .count() as u32;
        let summary = QuantumSummary {
            #[cfg(test)]
            key: first.candidate.key.clone(),
            #[cfg(test)]
            best_effort: first.candidate.best_effort,
            outcome: first.outcome,
            #[cfg(test)]
            recheck: first.candidate.recheck,
            quanta,
            advanced,
        };
        Self {
            probe_spent,
            would_not_compare,
            batch_suppression,
            ..Self::new(
                meta,
                LaneResult::Ran {
                    primary: summary,
                    settled,
                },
            )
        }
    }

    fn local_failure(meta: LaneMeta, candidate: Candidate) -> Self {
        Self::ran_units(
            meta,
            vec![SettledUnit {
                candidate,
                report: None,
                outcome: RecoveryUnitOutcome::LocalFailure,
                recheck_moved: false,
                recheck_complete: false,
                recheck_caps_rearmed: false,
                recheck_invalidated_cache: false,
                served: Served::Keep,
            }],
            false,
            false,
            quantum::BatchSuppression::None,
        )
    }
}

struct LaneRequest {
    meta: LaneMeta,
    work: PickedWork,
    fenced: bool,
    held_at_pick: bool,
    compares: select::Compares,
    pass: Option<PassBound>,
    remaining_budgets: BTreeMap<UnitKey, (u64, u64)>,
    cancel: CancellationToken,
}

/// Shared handles captured by one per-relay lane execution.
struct LaneContext<H> {
    host: Arc<H>,
    policy: RecoveryRunnerPolicy,
    credits: Arc<RecoveryCreditPool>,
    signals: Arc<Signals>,
    open: OpenAttempts,
    races: Arc<Mutex<audit::Races>>,
    paused: watch::Receiver<bool>,
    hints: watch::Receiver<PriorityHints>,
    runner_cancel: CancellationToken,
}

/// Outcome of a lane's `begin_turn` closure after revalidating cancellation,
/// pass bounds, and maintenance pause scope on the account worker.
enum BeginGate<T> {
    Begun(T),
    Raced,
    Cancelled,
    PausedOrEnded,
}

enum ReconnectApply {
    Applied,
    Deferred,
    Failed,
}

/// Early exit from pick preparation (reconnects, admission, or survey) and
/// background lane planning.
pub(super) enum PrepareExit {
    Stopped,
    Idle {
        next_due: Option<u64>,
        next_wait: Option<Instant>,
    },
}

impl PrepareExit {
    pub(super) fn idle(next_due: Option<u64>) -> Self {
        Self::Idle {
            next_due,
            next_wait: None,
        }
    }

    fn into_step(self) -> Step {
        match self {
            Self::Stopped => Step::Stopped,
            Self::Idle { next_due, .. } => Step::Idle { next_due },
        }
    }
}

struct PreparedPick {
    survey: select::Survey,
    /// Whether the survey met a relay's stored cooldown and added it to the
    /// reconnects.
    stored_cooldowns: bool,
    /// Wake generation snapshotted BEFORE the async survey turn so any wake
    /// arriving during the survey invalidates cached recheck reuse (mdk#5208).
    wake_gen: u64,
    /// Staged-events generation snapshotted BEFORE admission/survey so any
    /// concurrent lane staging events invalidates cached recheck reuse.
    staged_events_gen: u64,
    raw_hints: PriorityHints,
    hints: PriorityHints,
    admission_due: Option<u64>,
    now: u64,
    wake_scope: WakeScope,
}

pub(super) fn effective_wake_scope(
    base_scope: WakeScope,
    background: bool,
    paused: bool,
) -> WakeScope {
    if background && paused {
        WakeScope::HeldFramesOnly
    } else {
        base_scope
    }
}

async fn wait_until_paused(paused: &mut Option<watch::Receiver<bool>>) {
    match paused {
        Some(rx) => {
            if *rx.borrow() {
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow() {
                    return;
                }
            }
            std::future::pending().await
        }
        None => std::future::pending().await,
    }
}

async fn bounded_cancel<T>(
    cancel: &CancellationToken,
    pass: Option<&PassBound>,
    read: impl Future<Output = T>,
) -> Result<T, BoundedEnd> {
    bounded_cancel_or_paused(cancel, pass, None, read).await
}

async fn bounded_cancel_or_paused<T>(
    cancel: &CancellationToken,
    pass: Option<&PassBound>,
    mut paused: Option<watch::Receiver<bool>>,
    read: impl Future<Output = T>,
) -> Result<T, BoundedEnd> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(BoundedEnd::Stopped),
        () = pass_end(pass) => Err(BoundedEnd::PassEnded),
        () = wait_until_paused(&mut paused) => Err(BoundedEnd::PassEnded),
        value = read => Ok(value),
    }
}

/// Run a network quantum future under a child token cancelled when `pass` ends
/// or when `paused` transitions to `true` for a quiet background lane, allowing
/// the quantum to interrupt and report its metered bytes cleanly.
async fn run_preemptible<T, F>(
    cancel: &CancellationToken,
    pass: Option<&PassBound>,
    mut paused: Option<watch::Receiver<bool>>,
    run: impl FnOnce(CancellationToken) -> F,
) -> T
where
    F: Future<Output = T>,
{
    let preempt = cancel.child_token();
    if paused.as_ref().is_some_and(|rx| *rx.borrow()) {
        preempt.cancel();
    }
    let future = run(preempt.clone());
    tokio::pin!(future);
    tokio::select! {
        biased;
        () = pass_end(pass) => {
            preempt.cancel();
            future.await
        }
        () = wait_until_paused(&mut paused) => {
            preempt.cancel();
            future.await
        }
        ran = &mut future => ran,
    }
}

/// Overlay `pass`'s explicit-repair upper bound (if any) onto a debt or begin
/// turn closure.
fn with_repair_bound<T, F>(
    pass: Option<&PassBound>,
    run: F,
) -> impl for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static
where
    F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
{
    let until = pass.and_then(|bound| bound.repair_until);
    move |turn, admission| {
        if let Some(until) = until {
            let tails = tails::OwedBound::Repair(until);
            let repair_turn = DebtTurn {
                tails: &tails,
                repair_until: Some(until),
                ..*turn
            };
            let mut repair_admission = Admission::new(&repair_turn);
            let result = run(&repair_turn, &mut repair_admission);
            // `repair_turn` may have mutated fences, staging, or goals; keep
            // the host's live-tail `admission` coherent for trailing fences.
            admission.invalidate_all();
            result
        } else {
            run(turn, admission)
        }
    }
}

struct FetchAuditFinish {
    audit: Option<audit::FetchAudit>,
    end: marmot_forensics::RecoveryRunnerFetchEnd,
    duration_ms: u64,
    late_findings: u64,
    raced: u64,
}

fn build_fetch_audit(
    turn: &DebtTurn<'_>,
    key: &UnitKey,
    best_effort: bool,
    compares: bool,
    purpose: impl FnOnce(&RunnerRoute) -> marmot_forensics::RecoveryRunnerPurpose,
    probe: bool,
    ranges: &[transport_nostr_adapter::sweep::SweepRange],
) -> Option<audit::FetchAudit> {
    if !turn.audits {
        return None;
    }
    let route = turn.routes.iter().find(|route| route.route == key.route)?;
    audit::FetchAudit::new(
        route,
        &key.relay,
        best_effort,
        compares,
        purpose(route),
        probe,
        ranges,
    )
}

fn track_begun_debt(
    turn: &DebtTurn<'_>,
    open: &OpenAttempts,
    plan: &select::SweepPlan,
    compares: bool,
    repair: bool,
    fenced: bool,
) -> Option<audit::FetchAudit> {
    if !plan.best_effort {
        open.begun(&plan.key, AttemptKind::Debt);
    }
    build_fetch_audit(
        turn,
        &plan.key,
        plan.best_effort,
        compares,
        |route| audit::debt_purpose(turn, route, repair, fenced),
        !plan.best_effort && audit::probing(plan.prior.as_ref()),
        &plan.ranges,
    )
}

fn charge_batch_bytes(
    turn: &WorkerTurn<'_>,
    batch_bytes: u64,
    routes: &[(&TransportReconciliationRoute, u64)],
) -> bool {
    match turn.app.with_savepoint(|| {
        turn.app
            .charge_recovery_batch_bytes(batch_bytes, routes, turn.now)
    }) {
        Ok(()) => true,
        Err(error) => {
            log_failure("batch_charge_bytes", error);
            false
        }
    }
}

/// Record one unit's settlement against `OpenAttempts` and `FetchAudit`.
/// Passing `settled_outcome = Some(outcome)` marks the attempt settled; `None`
/// leaves `OpenAttempts` untouched (retaining the attempt for stop-time refund
/// or the unit's next begin) and records `LocalFailure` in the audit row.
fn finish_settled_attempt(
    turn: &WorkerTurn<'_>,
    open: &OpenAttempts,
    key: &UnitKey,
    report: &quantum::QuantumReport,
    settled_outcome: Option<RecoveryUnitOutcome>,
    finish: FetchAuditFinish,
) {
    if settled_outcome.is_some() {
        open.settled(key);
    }
    if let Some(fetch_audit) = finish.audit {
        fetch_audit.record(
            turn.audit,
            report,
            audit::FetchResult {
                outcome: settled_outcome.unwrap_or(RecoveryUnitOutcome::LocalFailure),
                end: finish.end,
                duration_ms: finish.duration_ms,
                late_findings: finish.late_findings,
                raced: finish.raced,
            },
        );
    }
}

/// Like [`finish_settled_attempt`], also emitting `audit::unit_changed` when a
/// debt settle transitioned the unit's state.
fn finish_settled_debt(
    turn: &WorkerTurn<'_>,
    open: &OpenAttempts,
    plan: &select::SweepPlan,
    group: Option<&[u8]>,
    report: &quantum::QuantumReport,
    settled: &StorageResult<(
        RecoveryUnitOutcome,
        Option<storage_sqlite::RecoveryUnit>,
        SettlementEscalation,
    )>,
    finish: FetchAuditFinish,
) {
    finish_settled_attempt(
        turn,
        open,
        &plan.key,
        report,
        settled.as_ref().ok().map(|(outcome, _, _)| *outcome),
        finish,
    );
    if let Ok((_, Some(after), _)) = settled {
        audit::unit_changed(turn.audit, group, plan.prior.as_ref(), after);
    }
}

struct SingleDebtSettle {
    meta: LaneMeta,
    candidate: Candidate,
    plan: select::SweepPlan,
    fetch_audit: Option<audit::FetchAudit>,
    report: quantum::QuantumReport,
    peer_keys: Vec<UnitKey>,
    /// Pre-attributed wire bytes from a fallback or failed multi-`#h` batch
    /// (`(total_account_bytes, per_route_shares)`), charged once in
    /// `settle_single_debt` so noisy batch peers spend their own route quota
    /// without blaming primary route A or double-charging the account.
    batch_charge: Option<(u64, Vec<(TransportReconciliationRoute, u64)>)>,
    end: marmot_forensics::RecoveryRunnerFetchEnd,
    started: Instant,
    would_not_compare: bool,
    batch_suppression: quantum::BatchSuppression,
    failure_method: &'static str,
}

impl<H: RunnerHost> LaneContext<H> {
    async fn begin_turn<T, F>(&self, pass: Option<&PassBound>, run: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.host.begin_turn(with_repair_bound(pass, run)).await
    }

    fn take_raced(&self, route: &TransportReconciliationRoute) -> u64 {
        self.races
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(route)
    }

    async fn refund_open_attempt(&self, key: &UnitKey) -> Option<()> {
        let open = self.open.clone();
        let key = key.clone();
        let routes = BTreeSet::from([key.route.clone()]);
        let policy = self.policy.unit;
        self.host
            .scoped_turn(routes, move |turn| {
                open.refund_one(&key, turn.app, &policy, turn.now)
            })
            .await
    }

    async fn handle_begin_failure(
        &self,
        method: &'static str,
        error: StorageError,
        meta: LaneMeta,
        primary: Candidate,
        extra_keys: &[UnitKey],
    ) -> LaneOutcome {
        log_failure(method, error);
        for key in std::iter::once(&primary.key).chain(extra_keys) {
            if self.open.contains(key) && self.refund_open_attempt(key).await.is_none() {
                return LaneOutcome::stopped(meta);
            }
        }
        LaneOutcome::local_failure(meta, primary)
    }

    async fn settle_single_debt(&self, settle: SingleDebtSettle) -> LaneOutcome {
        let policy = self.policy;
        let open = self.open.clone();
        let raced = self.take_raced(&settle.candidate.key.route);
        let duration_ms = elapsed_ms(settle.started);
        let group = settle.candidate.group_id.clone();
        let SingleDebtSettle {
            meta,
            candidate,
            plan,
            fetch_audit,
            report,
            peer_keys,
            batch_charge,
            end,
            started: _,
            would_not_compare,
            batch_suppression,
            failure_method,
        } = settle;
        let mut settled_routes = BTreeSet::from([plan.key.route.clone()]);
        settled_routes.extend(peer_keys.iter().map(|key| key.route.clone()));
        let outcome = match self
            .host
            .scoped_turn(settled_routes, move |turn| {
                let settled = if plan.best_effort && peer_keys.is_empty() && batch_charge.is_none()
                {
                    quantum::settle(turn, &plan, &report, &policy)
                } else {
                    match turn.app.with_transaction(|| {
                        let mut refunded_peers = Vec::new();
                        for peer_key in &peer_keys {
                            match turn.app.with_savepoint(|| {
                                open.refund_one_storage(peer_key, turn.app, &policy.unit, turn.now)
                            }) {
                                Ok(true) => refunded_peers.push(peer_key.clone()),
                                Ok(false) => {}
                                Err(error) => log_failure("refund_open_attempt", error),
                            }
                        }
                        if let Some((batch_bytes, route_bytes)) = &batch_charge {
                            let route_refs: Vec<(&TransportReconciliationRoute, u64)> = route_bytes
                                .iter()
                                .map(|(route, bytes)| (route, *bytes))
                                .collect();
                            charge_batch_bytes(turn, *batch_bytes, &route_refs);
                        }
                        let settled = turn
                            .app
                            .with_savepoint(|| quantum::settle(turn, &plan, &report, &policy));
                        Ok::<_, StorageError>((refunded_peers, settled))
                    }) {
                        Ok((refunded_peers, settled)) => {
                            for peer_key in &refunded_peers {
                                open.settled(peer_key);
                            }
                            settled
                        }
                        Err(error) => Err(error),
                    }
                };
                finish_settled_debt(
                    turn,
                    &open,
                    &plan,
                    group.as_deref(),
                    &report,
                    &settled,
                    FetchAuditFinish {
                        audit: fetch_audit,
                        end,
                        duration_ms,
                        late_findings: 0,
                        raced,
                    },
                );
                settled.map(|(outcome, _, escalation)| (outcome, escalation))
            })
            .await
        {
            None => return LaneOutcome::stopped(meta),
            Some(Ok((outcome, escalation))) => {
                emit_settlement_escalation("settle", false, escalation);
                if let Some(failure) = escalation.telemetry_event() {
                    self.host
                        .record_recovery_failure(&meta.relay, failure)
                        .await;
                }
                outcome
            }
            Some(Err(error)) => {
                log_failure(failure_method, error);
                RecoveryUnitOutcome::LocalFailure
            }
        };
        LaneOutcome::ran_units(
            meta,
            vec![SettledUnit {
                candidate,
                report: Some(report),
                outcome,
                recheck_moved: false,
                recheck_complete: false,
                recheck_caps_rearmed: false,
                recheck_invalidated_cache: false,
                served: Served::Keep,
            }],
            true,
            would_not_compare,
            batch_suppression,
        )
    }

    /// Compare the batch's groups together, then settle each.
    #[expect(
        clippy::too_many_arguments,
        reason = "lane metadata, entries, audits, plan, pass bound, cancel token, and pause watch are distinct inputs"
    )]
    async fn run_batch_compare(
        &self,
        meta: LaneMeta,
        entries: Vec<select::BegunBatchEntry>,
        audits: Vec<Option<audit::FetchAudit>>,
        plan: &compare::BatchCompare,
        pass: Option<&PassBound>,
        remaining_budgets: &BTreeMap<UnitKey, (u64, u64)>,
        cancel: &CancellationToken,
        pause_preempt: Option<watch::Receiver<bool>>,
    ) -> LaneOutcome {
        let mut budget_cap: Option<(u64, u64)> = None;
        for entry in &entries {
            if let Some(&(rem_events, rem_bytes)) = remaining_budgets.get(&entry.plan.key) {
                budget_cap = Some(match budget_cap {
                    Some((events, bytes)) => (events.min(rem_events), bytes.min(rem_bytes)),
                    None => (
                        self.policy.staging.group_events.min(rem_events),
                        self.policy.staging.group_bytes.min(rem_bytes),
                    ),
                });
            }
        }
        let started = Instant::now();
        let deadline = started + self.policy.compare_quantum;
        let compared = run_preemptible(cancel, pass, pause_preempt, |preempt| {
            let entries = &entries;
            async move {
                compare::run_batch(
                    &*self.host,
                    entries,
                    plan,
                    deadline,
                    &preempt,
                    &self.policy,
                    budget_cap,
                    Arc::clone(&self.signals.staged_events),
                )
                .await
            }
        })
        .await;
        let transport_stopped =
            matches!(compared.end, CompareEnd::Unreachable(_)) && self.host.transport_stopping();
        let compared_end = if transport_stopped {
            CompareEnd::Cancelled
        } else {
            compared.end
        };
        let suppression = if transport_stopped {
            quantum::BatchSuppression::None
        } else {
            compared.suppression
        };
        let routes = compared
            .reports
            .into_iter()
            .map(|(report, late)| {
                let report = preempted_by_transport_stop(&*self.host, report);
                quantum::BatchRoute::Staged(report, late)
            })
            .collect();
        self.settle_batch(
            meta,
            entries,
            audits,
            compared.unstaged_bytes,
            routes,
            Some(compared_end),
            suppression,
            compared.relay_wait_until,
            pass.is_some(),
            started,
        )
        .await
    }

    /// Settle every route of a batch, each by its own report. `compared` is how a
    /// comparison ended, for the audit.
    #[expect(
        clippy::too_many_arguments,
        reason = "lane metadata, entries, audits, bytes, routes, ends, wait and start are distinct inputs"
    )]
    async fn settle_batch(
        &self,
        meta: LaneMeta,
        entries: Vec<select::BegunBatchEntry>,
        audits: Vec<Option<audit::FetchAudit>>,
        batch_bytes: u64,
        staged_routes: Vec<quantum::BatchRoute>,
        compared: Option<CompareEnd>,
        suppression: quantum::BatchSuppression,
        relay_wait_until: Option<Instant>,
        explicit_pass: bool,
        started: Instant,
    ) -> LaneOutcome {
        let policy = self.policy;
        let open = self.open.clone();
        let batch_routes = entries.len();
        let batch_late: u64 = staged_routes
            .iter()
            .map(quantum::BatchRoute::late_findings)
            .fold(0, u64::saturating_add);
        let suppressed = !matches!(suppression, quantum::BatchSuppression::None);
        let duration_ms = elapsed_ms(started);
        let raced_counts: Vec<u64> = {
            let mut races = self.races.lock().unwrap_or_else(PoisonError::into_inner);
            entries
                .iter()
                .map(|entry| races.take(&entry.plan.key.route))
                .collect()
        };
        let settled_routes: BTreeSet<TransportReconciliationRoute> = entries
            .iter()
            .map(|entry| entry.plan.key.route.clone())
            .collect();
        let Some((settled_units, escalations)) = self
            .host
            .scoped_turn(settled_routes, move |turn| {
                // Batch the single wire-byte charge and every route's
                // stage+settle+slicing into one SQLite transaction, with each
                // step isolated in its own savepoint so a partial sibling
                // storage fault rolls back only that route (matching single-
                // route settles). `OpenAttempts` and audit records advance only
                // after the outer transaction commits, so an outer commit
                // failure leaves every route open for refund/retry.
                let batch_outcomes = if entries.is_empty() && batch_bytes == 0 {
                    Ok(Vec::new())
                } else {
                    turn.app.with_transaction(|| {
                        let batch_bytes_charged = if batch_bytes > 0 {
                            let route_refs: Vec<(&TransportReconciliationRoute, u64)> = entries
                                .iter()
                                .zip(&staged_routes)
                                .map(|(entry, stage)| {
                                    (&entry.plan.key.route, stage.uncharged_bytes())
                                })
                                .collect();
                            charge_batch_bytes(turn, batch_bytes, &route_refs)
                        } else {
                            true
                        };
                        let mut outcomes = Vec::with_capacity(entries.len());
                        let mut charged_account_bytes = 0u64;
                        for (entry, staged_input) in entries.iter().zip(&staged_routes) {
                            let res = turn.app.with_savepoint(|| {
                                quantum::settle_batch_route(
                                    turn,
                                    &entry.plan,
                                    staged_input,
                                    batch_bytes_charged,
                                    &policy,
                                )
                            });
                            if !batch_bytes_charged && res.is_ok() {
                                charged_account_bytes = charged_account_bytes
                                    .saturating_add(staged_input.uncharged_bytes());
                            }
                            outcomes.push(res);
                        }
                        if !batch_bytes_charged {
                            let unattributed = batch_bytes.saturating_sub(charged_account_bytes);
                            if unattributed > 0 {
                                charge_batch_bytes(turn, unattributed, &[]);
                            }
                        }
                        Ok::<_, StorageError>(outcomes)
                    })
                };
                let mut outcomes = batch_outcomes
                    .unwrap_or_else(|error| {
                        log_failure("batch_settle", error);
                        Vec::new()
                    })
                    .into_iter();
                let mut results = Vec::with_capacity(entries.len());
                let mut escalations = Vec::new();
                let mut primary_debit_bytes = 0u64;
                for (index, (((entry, staged_input), fetch_audit), raced)) in entries
                    .into_iter()
                    .zip(staged_routes)
                    .zip(audits)
                    .zip(raced_counts)
                    .enumerate()
                {
                    let finish = |end| FetchAuditFinish {
                        audit: fetch_audit,
                        end,
                        duration_ms,
                        late_findings: staged_input.late_findings(),
                        raced,
                    };
                    let (report, outcome) = match outcomes.next() {
                        Some(Ok((report, outcome, after, escalation))) => {
                            let audit_end = staged_input.audit_end(report.end, compared);
                            finish_settled_debt(
                                turn,
                                &open,
                                &entry.plan,
                                entry.candidate.group_id.as_deref(),
                                &report,
                                &Ok((outcome, after, escalation)),
                                finish(audit_end),
                            );
                            if escalation.relay_failure {
                                escalations.push(escalation);
                            }
                            (Some(report), outcome)
                        }
                        failed => {
                            if let Some(Err(error)) = failed {
                                log_failure("batch_settle", error);
                            }
                            let report = staged_input.failed();
                            finish_settled_attempt(
                                turn,
                                &open,
                                &entry.plan.key,
                                &report,
                                None,
                                finish(marmot_forensics::RecoveryRunnerFetchEnd::SinkFailed),
                            );
                            // What a comparison staged before stays.
                            let staged = matches!(staged_input, quantum::BatchRoute::Staged(..));
                            (staged.then_some(report), RecoveryUnitOutcome::LocalFailure)
                        }
                    };
                    let debit_bytes = report
                        .as_ref()
                        .map_or(0, |report| staged_input.attributed_fetched_bytes(report));
                    if index == 0 {
                        primary_debit_bytes = debit_bytes;
                    }
                    let fetched_budget = report
                        .as_ref()
                        .is_some_and(|report| report.events_fetched > 0 || debit_bytes > 0);
                    let requeued_unanswered =
                        outcome == RecoveryUnitOutcome::Unanswered && fetched_budget;
                    let served = if explicit_pass
                        && let Some(report) = report.as_ref()
                        && ((compared == Some(CompareEnd::BudgetSpent)
                            && ((outcome == RecoveryUnitOutcome::Advanced
                                && report.end != SweepEnd::Finished)
                                || requeued_unanswered))
                            || (index > 0 && requeued_unanswered))
                    {
                        Served::BudgetShare {
                            events: report.events_fetched,
                            bytes: debit_bytes,
                        }
                    } else {
                        match (index, outcome) {
                            (0, _) | (_, RecoveryUnitOutcome::Unanswered) => Served::Keep,
                            _ => Served::Mark,
                        }
                    };
                    results.push(SettledUnit {
                        candidate: entry.candidate,
                        report,
                        outcome,
                        recheck_moved: false,
                        recheck_complete: false,
                        recheck_caps_rearmed: false,
                        recheck_invalidated_cache: false,
                        served,
                    });
                }
                // The batch served others, or it is not asked this way again:
                // its first chat still waits for its turn. Debit any fetched
                // events/bytes first (using the full attributed fetch total,
                // including any uncovered/capped later sweep window) so a chat
                // that spent its remaining allowance on an uncertified or
                // taken-back reply defers fallback instead of receiving that
                // allowance again.
                let others = results
                    .iter()
                    .any(|unit| matches!(unit.served, Served::Mark | Served::BudgetShare { .. }));
                if let Some(first) = results.first_mut()
                    && first.outcome == RecoveryUnitOutcome::Unanswered
                    && !matches!(first.served, Served::BudgetShare { .. })
                    && (suppressed || (compared.is_some() && others))
                {
                    if explicit_pass
                        && let Some(report) = first.report.as_ref()
                        && (report.events_fetched > 0 || primary_debit_bytes > 0)
                    {
                        first.served = Served::BudgetShare {
                            events: report.events_fetched,
                            bytes: primary_debit_bytes,
                        };
                    } else {
                        first.served = Served::Clear;
                    }
                }
                (results, escalations)
            })
            .await
        else {
            return LaneOutcome::stopped(meta);
        };
        for escalation in escalations {
            emit_settlement_escalation("batch_settle", false, escalation);
            if let Some(failure) = escalation.telemetry_event() {
                self.host
                    .record_recovery_failure(&meta.relay, failure)
                    .await;
            }
        }
        if batch_late > 0 {
            self.signals
                .late_findings
                .fetch_add(batch_late, Ordering::Relaxed);
            LATE_FINDINGS.fetch_add(batch_late, Ordering::Relaxed);
        }
        let outcome = LaneOutcome::ran_units(meta, settled_units, true, false, suppression)
            .with_relay_wait_until(relay_wait_until);
        if let LaneResult::Ran { primary, .. } = &outcome.result {
            tracing::debug!(
                target: TARGET,
                method = "batch_quantum",
                routes = batch_routes,
                quanta = primary.quanta,
                advanced = primary.advanced,
                primary_outcome = outcome_label(primary.outcome),
            );
        }
        outcome
    }

    fn cancelled_outcome(&self, meta: LaneMeta) -> LaneOutcome {
        if self.runner_cancel.is_cancelled() {
            LaneOutcome::stopped(meta)
        } else {
            LaneOutcome::idle(meta)
        }
    }

    async fn execute(self, req: LaneRequest) -> LaneOutcome {
        let meta = req.meta.clone();
        let quiet_background =
            req.pass.is_none() && (req.work.primary.recheck || !req.held_at_pick);
        let pause_preempt = quiet_background.then(|| self.paused.clone());
        if quiet_background && *self.paused.borrow() {
            return LaneOutcome::idle(meta);
        }
        // Fetch NIP-11 relay caps BEFORE acquiring a scarce process-wide
        // RecoveryCreditPool permit so a slow/stalled HTTP fetch never holds a
        // recovery credit across accounts or other relay lanes.
        let caps = match bounded_cancel_or_paused(
            &req.cancel,
            req.pass.as_ref(),
            pause_preempt.clone(),
            self.host.relay_caps(&meta.relay),
        )
        .await
        {
            Ok(caps) => caps,
            Err(BoundedEnd::Stopped) => return self.cancelled_outcome(meta),
            Err(BoundedEnd::PassEnded) => return LaneOutcome::idle(meta),
        };

        let credit = match bounded_cancel_or_paused(
            &req.cancel,
            req.pass.as_ref(),
            pause_preempt.clone(),
            recovery_credits::acquire_recovery_credit(&self.credits),
        )
        .await
        {
            Ok(credit) => credit,
            Err(BoundedEnd::Stopped) => return self.cancelled_outcome(meta),
            Err(BoundedEnd::PassEnded) => return LaneOutcome::idle(meta),
        };

        let outcome = if req.work.primary.recheck {
            self.run_recheck(req, caps, pause_preempt).await
        } else {
            self.run_debt(req, caps, pause_preempt).await
        };
        drop(credit);
        outcome
    }

    /// Execute one single-route debt quantum for a caller-triggered
    /// single-group catch-up (mdk#2283). Uses `probe_since = None` and
    /// `heard_retry = false` so bypassing a relay cooldown during catch-up
    /// never consumes background `reconnect_probes`, while an answered outcome
    /// still settles any cleared outage spell.
    async fn execute_catch_up(
        self,
        candidate: Candidate,
        compares: bool,
        connectivity_gen: u64,
        bound: &PassBound,
        cancel: CancellationToken,
    ) -> LaneOutcome {
        let meta = LaneMeta {
            relay: candidate.key.relay.clone(),
            groups: select::route_group_key(&candidate).into_iter().collect(),
            unit_keys: vec![candidate.key.clone()],
            probe_since: None,
            heard_retry: false,
            connectivity_gen,
        };
        // Bound optional NIP-11 HTTP discovery during single-group catch-up so
        // a slow or non-HTTP relay endpoint cannot consume the caller's catch-up
        // budget before sweeping over the already-connected WebSocket.
        const CATCH_UP_RELAY_CAPS_WAIT: Duration = Duration::from_millis(500);
        let caps = match bounded_cancel_or_paused(&cancel, Some(bound), None, async {
            tokio::time::timeout(CATCH_UP_RELAY_CAPS_WAIT, self.host.relay_caps(&meta.relay))
                .await
                .ok()
                .flatten()
        })
        .await
        {
            Ok(caps) => caps,
            Err(BoundedEnd::Stopped) => return self.cancelled_outcome(meta),
            Err(BoundedEnd::PassEnded) => return LaneOutcome::idle(meta),
        };
        let credit = match bounded_cancel_or_paused(
            &cancel,
            Some(bound),
            None,
            recovery_credits::acquire_recovery_credit(&self.credits),
        )
        .await
        {
            Ok(credit) => credit,
            Err(BoundedEnd::Stopped) => return self.cancelled_outcome(meta),
            Err(BoundedEnd::PassEnded) => return LaneOutcome::idle(meta),
        };

        let policy = self.policy;
        let open = self.open.clone();
        let candidate_for_turn = candidate.clone();
        let cancel_for_turn = cancel.clone();
        let bound_for_turn = bound.clone();
        let begun = match self
            .begin_turn(Some(bound), move |turn, admission| {
                if cancel_for_turn.is_cancelled() {
                    return Ok(BeginGate::Cancelled);
                }
                if bound_for_turn.ended() {
                    return Ok(BeginGate::PausedOrEnded);
                }
                let Some(plan) = select::begin_catch_up_unit(
                    turn,
                    admission,
                    &candidate_for_turn,
                    caps,
                    compares,
                    &policy,
                )?
                else {
                    return Ok(BeginGate::Raced);
                };
                let compares = plan.compare.is_some();
                let fetch_audit = track_begun_debt(turn, &open, &plan, compares, false, false);
                Ok(BeginGate::Begun((plan, fetch_audit)))
            })
            .await
        {
            None => {
                drop(credit);
                return LaneOutcome::stopped(meta);
            }
            Some(Ok(BeginGate::Cancelled)) => {
                drop(credit);
                return self.cancelled_outcome(meta);
            }
            Some(Ok(BeginGate::PausedOrEnded)) => {
                drop(credit);
                return LaneOutcome::idle(meta);
            }
            Some(Ok(BeginGate::Raced)) => {
                drop(credit);
                return LaneOutcome::raced(meta, candidate);
            }
            Some(Ok(BeginGate::Begun(begun))) => begun,
            Some(Err(error)) => {
                let outcome = self
                    .handle_begin_failure("catch_up_begin", error, meta, candidate, &[])
                    .await;
                drop(credit);
                return outcome;
            }
        };

        let (plan, fetch_audit) = begun;
        let outcome = self
            .execute_single_debt_plan(
                meta,
                candidate,
                plan,
                fetch_audit,
                Some(bound),
                None,
                &cancel,
                None,
            )
            .await;
        drop(credit);
        outcome
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "lane metadata, candidate, plan, audit, pass bound, cancel token, and pause watch are distinct inputs"
    )]
    async fn execute_single_debt_plan(
        &self,
        meta: LaneMeta,
        candidate: Candidate,
        plan: select::SweepPlan,
        fetch_audit: Option<audit::FetchAudit>,
        pass: Option<&PassBound>,
        remaining_budget: Option<(u64, u64)>,
        cancel: &CancellationToken,
        pause_preempt: Option<watch::Receiver<bool>>,
    ) -> LaneOutcome {
        let policy = self.policy;
        let mut compare_policy = policy;
        if let Some((rem_events, rem_bytes)) = remaining_budget {
            compare_policy.staging.group_events =
                compare_policy.staging.group_events.min(rem_events);
            compare_policy.staging.group_bytes = compare_policy.staging.group_bytes.min(rem_bytes);
        }
        let best_effort = candidate.best_effort;
        let started = Instant::now();
        let quantum = match plan.compare {
            Some(_) => compare_policy.compare_quantum,
            None => policy.quantum,
        };
        let deadline = started + quantum;
        let ranges = plan.ranges.len();
        tracing::debug!(
            target: TARGET,
            method = "attempt_started",
            recheck = false,
            best_effort,
            ranges
        );

        // The pass's end preempts the quantum as shutdown does. The sweep's
        // own deadline stays the quantum's, so a cut pass reads as a
        // preemption, never as the relay's verdict.
        let (report, facts) = run_preemptible(cancel, pass, pause_preempt, |preempt| {
            let host = &*self.host;
            let plan = &plan;
            async move {
                match &plan.compare {
                    Some(compared) => {
                        let (report, facts) = compare::run(
                            host,
                            compared,
                            deadline,
                            &preempt,
                            &compare_policy,
                            Some(Arc::clone(&self.signals.staged_events)),
                        )
                        .await;
                        (report, Some(facts))
                    }
                    None => {
                        let sweep_budget = remaining_budget.map(|(rem_events, rem_bytes)| {
                            (
                                policy.staging.group_events.min(rem_events),
                                policy.staging.group_bytes.min(rem_bytes),
                            )
                        });
                        let report =
                            quantum::run(host, plan, deadline, &preempt, &policy, sweep_budget)
                                .await;
                        (report, None)
                    }
                }
            }
        })
        .await;
        let report = preempted_by_transport_stop(&*self.host, report);
        let would_not_compare = matches!(
            (&plan.compare, facts),
            (Some(compared), Some(facts)) if compare::would_not_compare(compared, facts.end)
        );
        let end = facts.map_or(audit::sweep_end(report.end), |facts| {
            audit::compare_end(facts.end)
        });
        let end_label = facts.map_or(quantum::end_label(report.end), |facts| facts.end.label());
        let lane_outcome = self
            .settle_single_debt(SingleDebtSettle {
                meta,
                candidate,
                plan,
                fetch_audit,
                report,
                peer_keys: Vec::new(),
                batch_charge: None,
                end,
                started,
                would_not_compare,
                batch_suppression: quantum::BatchSuppression::None,
                failure_method: "settle",
            })
            .await;
        if let LaneResult::Ran { primary, .. } = &lane_outcome.result {
            tracing::debug!(
                target: TARGET,
                method = "quantum",
                outcome = outcome_label(primary.outcome),
                end = end_label,
                compared = facts.is_some(),
                best_effort,
                ranges,
                requests = report.requests,
                answers = report.answers,
                newly_covered_seconds = report.newly_covered_seconds,
                proved_events = report.proved_events,
            );
        }
        lane_outcome
    }

    async fn run_debt(
        &self,
        req: LaneRequest,
        caps: Option<RelayCaps>,
        pause_preempt: Option<watch::Receiver<bool>>,
    ) -> LaneOutcome {
        let policy = self.policy;
        let meta = req.meta;
        let primary = req.work.primary;
        let peers = if !req.work.batch_peers.is_empty()
            && policy.max_quiet_sweep_batch_routes > 1
            && self.host.supports_group_batch_slice(&primary.key.relay)
        {
            req.work.batch_peers
        } else {
            Vec::new()
        };
        let compares = req.compares;
        let probe_since = meta.probe_since;
        let fenced = req.fenced;
        let open = self.open.clone();
        let repair = req
            .pass
            .as_ref()
            .is_some_and(|bound| bound.repair_until.is_some());

        let primary_for_turn = primary.clone();
        let peers_for_turn = peers.clone();
        let remaining_budgets = req.remaining_budgets.clone();
        let is_background = req.pass.is_none();
        let paused = self.paused.clone();
        let hints = self.hints.clone();
        let cancel_for_turn = req.cancel.clone();
        let pass_for_turn = req.pass.clone();
        let begun = match self
            .begin_turn(req.pass.as_ref(), move |turn, admission| {
                let maintenance_paused = is_background && *paused.borrow();
                if cancel_for_turn.is_cancelled() {
                    if maintenance_paused {
                        admission.set_paused_refresh_scope(BTreeSet::new());
                    }
                    return Ok(BeginGate::Cancelled);
                }
                if pass_for_turn.as_ref().is_some_and(PassBound::ended) {
                    return Ok(BeginGate::PausedOrEnded);
                }
                let wake_scope = effective_wake_scope(
                    policy.effective_wake_scope(pass_for_turn.as_ref()),
                    is_background,
                    maintenance_paused,
                );
                let effective_peers = if wake_scope == WakeScope::HeldFramesOnly {
                    let held_frames = select::held_frames_for_turn(turn);
                    let held_hints = &hints.borrow().held;
                    let in_held = |route: &TransportReconciliationRoute| {
                        held_frames.contains(route) || held_hints.contains(route)
                    };
                    if !in_held(&primary_for_turn.key.route) {
                        if maintenance_paused {
                            admission.set_paused_refresh_scope(BTreeSet::new());
                        }
                        return Ok(BeginGate::PausedOrEnded);
                    }
                    peers_for_turn
                        .iter()
                        .filter(|peer| in_held(&peer.key.route))
                        .cloned()
                        .collect()
                } else {
                    peers_for_turn
                };
                let rev_before = turn.app.recovery_non_uncover_fence_revision();
                let begun = select::begin_batch(
                    turn,
                    admission,
                    &primary_for_turn,
                    &effective_peers,
                    caps,
                    compares,
                    &policy,
                    probe_since,
                    &remaining_budgets,
                )?;
                if maintenance_paused
                    && turn.app.recovery_non_uncover_fence_revision() == rev_before
                {
                    let mut scope = BTreeSet::from([primary_for_turn.key.route.clone()]);
                    scope.extend(effective_peers.iter().map(|peer| peer.key.route.clone()));
                    admission.set_paused_refresh_scope(scope);
                }
                let Some(begun) = begun else {
                    return Ok(BeginGate::Raced);
                };
                match begun {
                    BegunBatch::Single(plan) => {
                        let compares = plan.compare.is_some();
                        let fetch_audit =
                            track_begun_debt(turn, &open, &plan, compares, repair, fenced);
                        Ok(BeginGate::Begun(BegunBatchWithAudit::Single(
                            plan,
                            Box::new(fetch_audit),
                        )))
                    }
                    BegunBatch::Batch { entries, work } => {
                        let compares = matches!(work, select::BatchWork::Compare(_));
                        let audits = entries
                            .iter()
                            .map(|entry| {
                                track_begun_debt(turn, &open, &entry.plan, compares, repair, fenced)
                            })
                            .collect();
                        Ok(BeginGate::Begun(BegunBatchWithAudit::Batch {
                            entries,
                            audits,
                            work,
                        }))
                    }
                }
            })
            .await
        {
            None => return LaneOutcome::stopped(meta),
            Some(Ok(BeginGate::Cancelled)) => return self.cancelled_outcome(meta),
            Some(Ok(BeginGate::PausedOrEnded)) => return LaneOutcome::idle(meta),
            Some(Ok(BeginGate::Begun(begun))) => begun,
            Some(Ok(BeginGate::Raced)) => return LaneOutcome::raced(meta, primary),
            Some(Err(error)) => {
                let peer_keys: Vec<UnitKey> = peers.into_iter().map(|peer| peer.key).collect();
                return self
                    .handle_begin_failure("begin_batch", error, meta, primary, &peer_keys)
                    .await;
            }
        };

        let (mut entries, mut audits, work) = match begun {
            BegunBatchWithAudit::Single(plan, fetch_audit) => {
                let remaining_budget = req.remaining_budgets.get(&plan.key).copied();
                return self
                    .execute_single_debt_plan(
                        meta,
                        primary,
                        *plan,
                        *fetch_audit,
                        req.pass.as_ref(),
                        remaining_budget,
                        &req.cancel,
                        pause_preempt,
                    )
                    .await;
            }
            BegunBatchWithAudit::Batch {
                entries,
                audits,
                work,
            } => (entries, audits, work),
        };

        let started = Instant::now();
        tracing::debug!(
            target: TARGET,
            method = "batch_attempt_started",
            routes = entries.len(),
            compared = matches!(work, select::BatchWork::Compare(_)),
        );
        let (query_since, query_until) = match work {
            select::BatchWork::Sweep { since, until } => (since, until),
            select::BatchWork::Compare(plan) => {
                return self
                    .run_batch_compare(
                        meta,
                        entries,
                        audits,
                        &plan,
                        req.pass.as_ref(),
                        &req.remaining_budgets,
                        &req.cancel,
                        pause_preempt,
                    )
                    .await;
            }
        };
        let deadline = started + policy.quantum;
        debug_assert!(
            entries
                .iter()
                .all(|entry| !req.remaining_budgets.contains_key(&entry.plan.key)),
            "quiet-sweep batching must not include units with explicit-pass remaining budgets"
        );

        let execution = run_preemptible(
            &req.cancel,
            req.pass.as_ref(),
            pause_preempt.clone(),
            |preempt| {
                let entries = &entries;
                async move {
                    quantum::run_batch(
                        &*self.host,
                        entries,
                        query_since,
                        query_until,
                        deadline,
                        &preempt,
                        &policy,
                    )
                    .await
                }
            },
        )
        .await;

        let (primary_entry, primary_audit, peer_keys, report, batch_suppression, batch_charge) =
            match execution {
                quantum::BatchExecution::Proven {
                    batch_bytes,
                    routes: staged_routes,
                    suppression,
                    relay_wait_until,
                } => {
                    let settled = staged_routes
                        .into_iter()
                        .map(quantum::BatchRoute::Stage)
                        .collect();
                    return self
                        .settle_batch(
                            meta,
                            entries,
                            audits,
                            batch_bytes,
                            settled,
                            None,
                            suppression,
                            relay_wait_until,
                            req.pass.is_some(),
                            started,
                        )
                        .await;
                }
                quantum::BatchExecution::FallbackToPrimary {
                    batch_bytes,
                    primary_batch_bytes,
                    route_bytes,
                    batch_requests,
                    batch_answers,
                    batch_events,
                    rate_limited: batch_rate_limited,
                    observed_cap: batch_observed_cap,
                    suppression,
                } => {
                    let mut primary_entry = entries.remove(0);
                    let primary_audit = audits.remove(0);
                    let peer_keys: Vec<UnitKey> =
                        entries.into_iter().map(|entry| entry.plan.key).collect();
                    if let Some(cap) = batch_observed_cap {
                        primary_entry.plan.observed_cap =
                            primary_entry.plan.observed_cap.max(Some(cap));
                    }
                    // Run ordinary single-route sweep on primary within the
                    // remaining quantum deadline (quiet-sweep batches exclude
                    // units carrying an explicit-pass remaining budget above).
                    let mut report =
                        run_preemptible(&req.cancel, req.pass.as_ref(), pause_preempt, |preempt| {
                            let plan = &primary_entry.plan;
                            async move {
                                quantum::run(&*self.host, plan, deadline, &preempt, &policy, None)
                                    .await
                            }
                        })
                        .await;
                    report.requests = report.requests.saturating_add(batch_requests);
                    report.answers = report.answers.saturating_add(batch_answers);
                    report.events_fetched = report.events_fetched.saturating_add(batch_events);
                    report.fetched_bytes = report.fetched_bytes.saturating_add(primary_batch_bytes);
                    if batch_rate_limited && report.answers == batch_answers {
                        report.rate_limited = true;
                    }
                    let batch_charge = (batch_bytes > 0).then_some((batch_bytes, route_bytes));
                    (
                        primary_entry,
                        primary_audit,
                        peer_keys,
                        report,
                        suppression,
                        batch_charge,
                    )
                }
                quantum::BatchExecution::RelayFailed {
                    end,
                    batch_bytes,
                    batch_requests,
                    rate_limited,
                } => {
                    let primary_entry = entries.remove(0);
                    let primary_audit = audits.remove(0);
                    let peer_keys: Vec<UnitKey> =
                        entries.into_iter().map(|entry| entry.plan.key).collect();
                    let report = quantum::QuantumReport {
                        end,
                        requests: batch_requests,
                        answers: 0,
                        partial: false,
                        rate_limited,
                        unstaged_bytes: 0,
                        fetched_bytes: 0,
                        newly_covered_seconds: 0,
                        proved_seconds: 0,
                        proved_events: 0,
                        events_fetched: 0,
                        events_staged: 0,
                        asked: primary_entry.plan.delta,
                        delta: primary_entry.plan.delta,
                        observed_cap: primary_entry.plan.observed_cap,
                        stop: None,
                    };
                    let batch_charge = (batch_bytes > 0).then_some((batch_bytes, Vec::new()));
                    (
                        primary_entry,
                        primary_audit,
                        peer_keys,
                        report,
                        quantum::BatchSuppression::None,
                        batch_charge,
                    )
                }
            };
        let report = preempted_by_transport_stop(&*self.host, report);
        let end = audit::sweep_end(report.end);
        self.settle_single_debt(SingleDebtSettle {
            meta,
            candidate: primary_entry.candidate,
            plan: primary_entry.plan,
            fetch_audit: primary_audit,
            report,
            peer_keys,
            batch_charge,
            end,
            started,
            would_not_compare: false,
            batch_suppression,
            failure_method: "settle_fallback",
        })
        .await
    }

    async fn run_recheck(
        &self,
        req: LaneRequest,
        caps: Option<RelayCaps>,
        pause_preempt: Option<watch::Receiver<bool>>,
    ) -> LaneOutcome {
        let policy = self.policy;
        let meta = req.meta;
        let candidate = req.work.primary;
        let key = candidate.key.clone();
        let probe_since = meta.probe_since;
        let open = self.open.clone();
        let is_background = req.pass.is_none();
        let paused = self.paused.clone();
        let hints = self.hints.clone();
        let cancel_for_turn = req.cancel.clone();
        let pass_for_turn = req.pass.clone();
        let staged_events = Arc::clone(&self.signals.staged_events);
        let (plan, fetch_audit) = match self
            .begin_turn(req.pass.as_ref(), move |turn, admission| {
                let maintenance_paused = is_background && *paused.borrow();
                if cancel_for_turn.is_cancelled() {
                    if maintenance_paused {
                        admission.set_paused_refresh_scope(BTreeSet::new());
                    }
                    return Ok(BeginGate::Cancelled);
                }
                // Paused surveys suppress every periodic re-check (re-checks
                // only compare already-covered history and never unblock a
                // live-fenced frame), so never begin a background re-check
                // once maintenance is paused—even if the route carries a held
                // frame or the lane token has not been cancelled yet.
                if maintenance_paused {
                    admission.set_paused_refresh_scope(BTreeSet::new());
                    return Ok(BeginGate::PausedOrEnded);
                }
                if pass_for_turn.as_ref().is_some_and(PassBound::ended) {
                    return Ok(BeginGate::PausedOrEnded);
                }
                let wake_scope = policy.effective_wake_scope(pass_for_turn.as_ref());
                if wake_scope == WakeScope::HeldFramesOnly {
                    let held_frames = select::held_frames_for_turn(turn);
                    let held_hints = &hints.borrow().held;
                    if !held_frames.contains(&key.route) && !held_hints.contains(&key.route) {
                        return Ok(BeginGate::PausedOrEnded);
                    }
                }
                match recheck::begin(
                    turn,
                    admission,
                    &key,
                    caps,
                    &policy,
                    probe_since,
                    &staged_events,
                )? {
                    Some(plan) => {
                        open.begun(&plan.compare.key, AttemptKind::Recheck);
                        let fetch_audit = build_fetch_audit(
                            turn,
                            &key,
                            false,
                            true,
                            |_| marmot_forensics::RecoveryRunnerPurpose::Recheck,
                            false,
                            &plan.compare.ranges,
                        );
                        Ok(BeginGate::Begun((plan, fetch_audit)))
                    }
                    None => Ok(BeginGate::Raced),
                }
            })
            .await
        {
            None => return LaneOutcome::stopped(meta),
            Some(Ok(BeginGate::Cancelled)) => return self.cancelled_outcome(meta),
            Some(Ok(BeginGate::PausedOrEnded)) => return LaneOutcome::idle(meta),
            Some(Ok(BeginGate::Begun(begun))) => begun,
            Some(Ok(BeginGate::Raced)) => return LaneOutcome::raced(meta, candidate),
            Some(Err(error)) => {
                return self
                    .handle_begin_failure("recheck_begin", error, meta, candidate, &[])
                    .await;
            }
        };

        let started = Instant::now();
        let deadline = started + policy.compare_quantum;
        let ranges = plan.compare.ranges.len();
        tracing::debug!(
            target: TARGET,
            method = "attempt_started",
            recheck = true,
            best_effort = false,
            ranges
        );

        let (report, facts) =
            run_preemptible(&req.cancel, req.pass.as_ref(), pause_preempt, |preempt| {
                let compare = &plan.compare;
                async move {
                    compare::run(
                        &*self.host,
                        compare,
                        deadline,
                        &preempt,
                        &policy,
                        Some(Arc::clone(&self.signals.staged_events)),
                    )
                    .await
                }
            })
            .await;
        let report = preempted_by_transport_stop(&*self.host, report);
        let would_not_compare = compare::would_not_compare(&plan.compare, facts.end);
        let open = self.open.clone();
        let raced = self.take_raced(&candidate.key.route);
        let duration_ms = elapsed_ms(started);
        let caps_rearmed = plan.caps_rearmed;
        let settled_routes = BTreeSet::from([plan.compare.key.route.clone()]);
        let settled = match self
            .host
            .scoped_turn(settled_routes, move |turn| {
                let settled = recheck::settle(turn, &plan, &report, &facts, &policy);
                // `recheck::settle` commits unstaged bytes, settle, and
                // progress in one transaction, so a failed progress write rolls
                // back the whole settle and leaves the attempt open for refund.
                finish_settled_attempt(
                    turn,
                    &open,
                    &plan.compare.key,
                    &report,
                    settled.as_ref().ok().map(|settled| settled.outcome),
                    FetchAuditFinish {
                        audit: fetch_audit,
                        end: audit::compare_end(facts.end),
                        duration_ms,
                        late_findings: facts.late,
                        raced,
                    },
                );
                settled
            })
            .await
        {
            None => return LaneOutcome::stopped(meta),
            Some(Ok(settled)) => {
                emit_settlement_escalation("recheck_settle", true, settled.escalation);
                if let Some(failure) = settled.escalation.telemetry_event() {
                    self.host
                        .record_recovery_failure(&meta.relay, failure)
                        .await;
                }
                settled
            }
            Some(Err(error)) => {
                log_failure("recheck_settle", error);
                recheck::RecheckSettled {
                    outcome: RecoveryUnitOutcome::LocalFailure,
                    complete: false,
                    moved: false,
                    invalidate_recheck_cache: true,
                    escalation: SettlementEscalation::default(),
                }
            }
        };
        self.signals
            .late_findings
            .fetch_add(facts.late, Ordering::Relaxed);
        LATE_FINDINGS.fetch_add(facts.late, Ordering::Relaxed);
        tracing::debug!(
            target: TARGET,
            method = "recheck",
            outcome = outcome_label(settled.outcome),
            end = facts.end.label(),
            complete = settled.complete,
            ranges,
            requests = report.requests,
            answers = report.answers,
            proved_seconds = report.proved_seconds,
            late_findings = facts.late,
        );
        LaneOutcome::ran_units(
            meta,
            vec![SettledUnit {
                candidate,
                report: Some(report),
                outcome: settled.outcome,
                recheck_moved: settled.moved,
                recheck_complete: settled.complete,
                recheck_caps_rearmed: caps_rearmed,
                recheck_invalidated_cache: settled.invalidate_recheck_cache,
                served: Served::Keep,
            }],
            true,
            would_not_compare,
            quantum::BatchSuppression::None,
        )
    }
}

enum BegunBatchWithAudit {
    Single(Box<select::SweepPlan>, Box<Option<audit::FetchAudit>>),
    Batch {
        entries: Vec<select::BegunBatchEntry>,
        audits: Vec<Option<audit::FetchAudit>>,
        work: select::BatchWork,
    },
}

impl<H: RunnerHost> RecoveryRunner<H> {
    #[cfg(test)]
    pub(crate) fn new(
        host: Arc<H>,
        policy: RecoveryRunnerPolicy,
        credits: Arc<RecoveryCreditPool>,
    ) -> (Self, RecoveryRunnerHandle) {
        Self::waking_on(host, policy, credits, watch::channel(0).0)
    }

    /// As [`Self::new`], also woken by every bump of `wake`: the account's
    /// chokepoints bump the sender its routing holds, whoever owns the runner.
    #[cfg(test)]
    pub(crate) fn waking_on(
        host: Arc<H>,
        policy: RecoveryRunnerPolicy,
        credits: Arc<RecoveryCreditPool>,
        wake: watch::Sender<u64>,
    ) -> (Self, RecoveryRunnerHandle) {
        let (paused_tx, paused_rx) = watch::channel(false);
        let (runner, handle) = Self::waking_on_with_signals(
            host,
            policy,
            credits,
            wake,
            Arc::new(AtomicU64::new(0)),
            Arc::default(),
            paused_rx,
            watch::channel(PausedIdle::default()).0,
        );
        let handle = RecoveryRunnerHandle {
            paused: Some(paused_tx),
            ..handle
        };
        (runner, handle)
    }

    /// Constructs a runner driven by `host`, woken by `wake`, and observing
    /// `connectivity_restored`, `ended_live_tails`, and the session-owned
    /// `paused` watch.
    #[cfg_attr(
        test,
        expect(
            clippy::too_many_arguments,
            reason = "host, policy, credit pool, wake watch, signal channels, pause watch, and test paused_idle are distinct runner wiring inputs"
        )
    )]
    pub(crate) fn waking_on_with_signals(
        host: Arc<H>,
        policy: RecoveryRunnerPolicy,
        credits: Arc<RecoveryCreditPool>,
        wake: watch::Sender<u64>,
        connectivity_restored: Arc<AtomicU64>,
        ended_live_tails: Arc<Mutex<EndedLiveTails>>,
        paused: watch::Receiver<bool>,
        #[cfg(test)] paused_idle: watch::Sender<PausedIdle>,
    ) -> (Self, RecoveryRunnerHandle) {
        let (hints_tx, hints) = watch::channel(PriorityHints::default());
        let (passes_tx, passes) = mpsc::channel(PASS_REQUESTS);
        let seen_connectivity_restored = connectivity_restored.load(Ordering::Acquire);
        let signals = Arc::new(Signals::new(
            connectivity_restored,
            ended_live_tails,
            #[cfg(test)]
            paused_idle,
        ));
        #[cfg(test)]
        let handle_signals = signals.clone();
        let cancel = CancellationToken::new();
        let runner = Self {
            host,
            policy,
            credits,
            signals,
            windows: BTreeMap::new(),
            windows_uncover_mark: None,
            wake: wake.subscribe(),
            hints,
            paused,
            seen_hints: PriorityHints::default(),
            passes,
            cancel: cancel.clone(),
            memory: Memory::default(),
            admission: admission::Memory::default(),
            survey_failures: 0,
            reconnect_failures: 0,
            connections: None,
            first_connected: BTreeSet::new(),
            heard: None,
            reported_pause: None,
            paused_catching_up_held: BTreeSet::new(),
            known_catching_up: Arc::new(BTreeSet::new()),
            status_route_fps: Arc::new(BTreeMap::new()),
            catching_up_status_mark: None,
            catching_up_status_data_version: None,
            pending_ended_tail_routes: BTreeSet::new(),
            pending_ended_tail_all: false,
            pending_capture_status_routes: BTreeSet::new(),
            open: OpenAttempts::default(),
            races: Arc::default(),
            unwritten_races: Arc::default(),
            suspended: Arc::default(),
            holds: Arc::default(),
            seen_connectivity_restored,
            seen_renew_windows: 0,
            paused_held_frame_demand: false,
            cached_rechecks: None,
        };
        let handle = RecoveryRunnerHandle {
            _wake: wake,
            _hints: hints_tx,
            #[cfg(test)]
            paused: None,
            passes: passes_tx,
            #[cfg(test)]
            signals: handle_signals,
            cancel,
        };
        (runner, handle)
    }

    /// The attempts it has begun and not settled, for its owner to refund
    /// once it has stopped ([`OpenAttempts::refund`]).
    pub(crate) fn open_attempts(&self) -> OpenAttempts {
        self.open.clone()
    }

    #[cfg(test)]
    pub(crate) fn is_paused_for_test(&self) -> bool {
        *self.paused.borrow()
    }

    #[cfg(test)]
    pub(crate) fn paused_watch_for_test(&self) -> watch::Receiver<bool> {
        self.paused.clone()
    }

    /// Execute a ready quiet background debt lane with an uncancelled token,
    /// returning `true` when it exited immediately as `LaneResult::Idle`.
    #[cfg(test)]
    pub(crate) async fn execute_ready_quiet_lane_for_test(
        &self,
        route: TransportReconciliationRoute,
        relay: &str,
        now: u64,
    ) -> bool {
        let ctx = self.lane_context();
        let req = self.build_lane_request(
            select::PickedWork {
                primary: select::Candidate {
                    key: UnitKey {
                        route,
                        relay: relay.to_owned(),
                    },
                    group_id: None,
                    best_effort: false,
                    fetch_until: None,
                    owed_seconds: 60,
                    position: now.saturating_sub(60),
                    first_until: now,
                    last_served_at: None,
                    due_at: 0,
                    route_demoted: false,
                    route_due_at: 0,
                    relay_unreachable_streak: 0,
                    relay_cooldown: None,
                    blocked: false,
                    recheck: false,
                },
                batch_peers: Vec::new(),
                fenced: false,
            },
            false,
            false,
            None,
            CancellationToken::new(),
        );
        matches!(ctx.execute(req).await.result, LaneResult::Idle)
    }

    /// Run the account's task until it is shut down or its worker is gone.
    pub(crate) fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run())
    }

    fn lane_context(&self) -> LaneContext<H> {
        LaneContext {
            host: Arc::clone(&self.host),
            policy: self.policy,
            credits: Arc::clone(&self.credits),
            signals: Arc::clone(&self.signals),
            open: self.open.clone(),
            races: Arc::clone(&self.races),
            paused: self.paused.clone(),
            hints: self.hints.clone(),
            runner_cancel: self.cancel.clone(),
        }
    }

    fn build_lane_request(
        &self,
        work: PickedWork,
        fenced: bool,
        held_at_pick: bool,
        pass: Option<PassBound>,
        cancel: CancellationToken,
    ) -> LaneRequest {
        let compares = self
            .memory
            .compares(&work.primary.key.relay, self.host.now_seconds());
        let probe_since = self.memory.probe_since(&work.primary);
        let groups: Vec<Vec<u8>> = std::iter::once(&work.primary)
            .chain(&work.batch_peers)
            .filter_map(select::route_group_key)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let unit_keys: Vec<UnitKey> = std::iter::once(&work.primary)
            .chain(&work.batch_peers)
            .map(|candidate| candidate.key.clone())
            .collect();
        let meta = LaneMeta {
            relay: work.primary.key.relay.clone(),
            groups,
            unit_keys,
            probe_since,
            heard_retry: self.memory.is_heard_retry(&work.primary),
            connectivity_gen: self.seen_connectivity_restored,
        };
        let remaining_budgets = if pass.is_some() {
            std::iter::once(&work.primary)
                .chain(&work.batch_peers)
                .filter_map(|candidate| {
                    let remaining = self
                        .memory
                        .remaining_batch_budget(&candidate.key, &self.policy)?;
                    Some((candidate.key.clone(), remaining))
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        LaneRequest {
            meta,
            work,
            fenced,
            held_at_pick,
            compares,
            pass,
            remaining_budgets,
            cancel,
        }
    }

    fn apply_lane_outcome(&mut self, outcome: LaneOutcome) -> Step {
        if outcome.would_not_compare {
            self.memory.would_not_compare(&outcome.meta.relay);
        }
        if let Some(until) = outcome.relay_wait_until {
            self.memory.hold_relay_until(&outcome.meta.relay, until);
        }
        match &outcome.batch_suppression {
            quantum::BatchSuppression::None => {}
            quantum::BatchSuppression::Relay => {
                let now = self.host.now_seconds();
                self.memory.suppress_batch_relay(
                    &outcome.meta.relay,
                    now.saturating_add(select::BATCH_SATURATION_COOLDOWN_SECS),
                );
            }
            quantum::BatchSuppression::Comparisons => {
                let now = self.host.now_seconds();
                self.memory.suppress_comparisons(
                    &outcome.meta.relay,
                    now.saturating_add(select::BATCH_SATURATION_COOLDOWN_SECS),
                );
            }
            quantum::BatchSuppression::Units(keys) => {
                let now = self.host.now_seconds();
                self.memory.suppress_batch_units(
                    keys,
                    now.saturating_add(select::BATCH_SATURATION_COOLDOWN_SECS),
                );
            }
        }
        if outcome.meta.heard_retry {
            if outcome.probe_spent {
                let now = self.host.now_seconds();
                self.memory.heard_retry_spent(&outcome.meta.relay, now);
            }
        } else if outcome.probe_spent
            && outcome.meta.connectivity_gen == self.seen_connectivity_restored
        {
            self.memory
                .spend_reconnect_probe(&outcome.meta.relay, outcome.meta.probe_since);
        }
        match outcome.result {
            LaneResult::Stopped => Step::Stopped,
            LaneResult::Idle => Step::Idle { next_due: None },
            LaneResult::Raced(candidate) => self.raced(&candidate),
            LaneResult::Ran { primary, settled } => {
                let now = self.host.now_seconds();
                let mut any_answered_outcome = None;
                for unit in settled {
                    // A best-effort result never moves the stored cooldown.
                    if !unit.candidate.best_effort {
                        self.memory
                            .note_rate_limit(&outcome.meta.relay, unit.outcome);
                    }
                    if let Some(report) = &unit.report {
                        self.refresh_staged_group(&unit.candidate, report);
                    }
                    match unit.served {
                        Served::Keep => {}
                        Served::Mark => self.memory.mark_served(unit.candidate.key.clone()),
                        Served::Clear => self.memory.clear_served(&unit.candidate.key),
                        Served::BudgetShare { events, bytes } => self.memory.record_batch_budget(
                            unit.candidate.key.clone(),
                            events,
                            bytes,
                            &self.policy,
                        ),
                    }
                    if unit.candidate.recheck {
                        self.memory.recheck_settled(
                            &unit.candidate.key,
                            unit.recheck_moved,
                            unit.outcome,
                            now,
                            &self.policy,
                        );
                    } else {
                        self.memory.settled(
                            &unit.candidate,
                            unit.report.as_ref(),
                            unit.outcome,
                            now,
                            &self.policy,
                        );
                    }
                    if matches!(
                        unit.outcome,
                        RecoveryUnitOutcome::Advanced
                            | RecoveryUnitOutcome::NoProgress
                            | RecoveryUnitOutcome::Narrowed
                    ) {
                        any_answered_outcome = Some(unit.outcome);
                    }
                }
                if let Some(answered) = any_answered_outcome {
                    self.memory
                        .settle_reconnect_probe(&outcome.meta.relay, answered);
                }
                Step::Ran(primary)
            }
        }
    }

    fn finish_background_lane(
        &mut self,
        outcome: LaneOutcome,
        in_flight: &mut InFlightLanes,
    ) -> bool {
        let keep_recheck_cache = !outcome.would_not_compare
            && !outcome.meta.heard_retry
            && outcome.meta.probe_since.is_none()
            && matches!(
                &outcome.result,
                LaneResult::Ran { settled, .. }
                    if !settled.is_empty()
                        && settled.iter().all(|unit| {
                            unit.candidate.recheck
                                && unit.recheck_complete
                                && !unit.recheck_caps_rearmed
                                && !unit.recheck_invalidated_cache
                                && unit.candidate.relay_cooldown.is_none()
                                && unit.candidate.relay_unreachable_streak == 0
                                && !unit.candidate.route_demoted
                                && unit
                                    .report
                                    .as_ref()
                                    .is_none_or(|report| report.events_staged == 0)
                                && matches!(
                                    unit.outcome,
                                    RecoveryUnitOutcome::Advanced
                                        | RecoveryUnitOutcome::NoProgress
                                )
                        })
            );
        if !keep_recheck_cache {
            self.cached_rechecks = None;
        }
        in_flight.remove(&outcome.meta);
        matches!(self.apply_lane_outcome(outcome), Step::Stopped)
    }

    fn handle_joined_lane(
        &mut self,
        joined: Result<LaneOutcome, tokio::task::JoinError>,
        lanes_empty: bool,
        in_flight: &mut InFlightLanes,
    ) -> bool {
        match joined {
            Ok(outcome) => self.finish_background_lane(outcome, in_flight),
            Err(error) => {
                self.cached_rechecks = None;
                tracing::warn!(
                    target: TARGET,
                    method = "run",
                    panicked = error.is_panic(),
                    "recovery relay lane task ended abnormally"
                );
                if lanes_empty {
                    in_flight.clear();
                }
                false
            }
        }
    }

    async fn drain_lanes(
        &mut self,
        lanes: &mut JoinSet<LaneOutcome>,
        in_flight: &mut InFlightLanes,
        lane_cancel: &CancellationToken,
    ) {
        if lanes.is_empty() {
            return;
        }
        lane_cancel.cancel();
        while let Some(joined) = lanes.join_next().await {
            if let Ok(outcome) = joined {
                self.finish_background_lane(outcome, in_flight);
            }
        }
        in_flight.clear();
    }

    async fn serve_request(
        &mut self,
        request: Request,
        lanes: &mut JoinSet<LaneOutcome>,
        in_flight: &mut InFlightLanes,
        lane_cancel: &mut CancellationToken,
        quiet_lane_cancel: &mut CancellationToken,
    ) -> bool {
        self.cached_rechecks = None;
        self.drain_lanes(lanes, in_flight, lane_cancel).await;
        if self.cancel.is_cancelled() {
            return true;
        }
        *lane_cancel = self.cancel.child_token();
        *quiet_lane_cancel = lane_cancel.child_token();
        let scoped_group = match &request {
            Request::CatchUpGroup { request, .. } => Some(request.group_id.clone()),
            _ => None,
        };
        self.serve(request).await;
        match scoped_group {
            Some(group_id) => {
                // Single-group catch-up leaves unrelated groups' passive
                // background windows completely untouched (mdk#2283).
                self.windows.remove(&Some(group_id));
            }
            None => self.windows.clear(),
        }
        false
    }

    async fn run(mut self) {
        // Spawn per-relay lanes on a `JoinSet` rather than polling them in-task
        // inside `FuturesUnordered`: lanes keep making forward progress while
        // the runner loop awaits `plan_background_lanes` (preventing FIFO
        // deadlock on bounded `RunnerHost` turn channels), and `JoinSet::drop`
        // aborts any remaining tasks if the runner task itself is aborted.
        let mut lanes: JoinSet<LaneOutcome> = JoinSet::new();
        let mut in_flight = InFlightLanes::default();
        let mut lane_cancel = self.cancel.child_token();
        // Child token for quiet background lanes (debt without a held frame
        // and periodic rechecks). Cancelled on the pause edge while leaving
        // in-flight held-frame lanes and their reconnect probes running.
        let mut quiet_lane_cancel = lane_cancel.child_token();
        let max_lanes = self.policy.max_concurrent_relay_lanes.max(1);
        let mut was_paused = *self.paused.borrow_and_update();

        loop {
            if let Ok(request) = self.passes.try_recv() {
                if self
                    .serve_request(
                        request,
                        &mut lanes,
                        &mut in_flight,
                        &mut lane_cancel,
                        &mut quiet_lane_cancel,
                    )
                    .await
                {
                    break;
                }
                continue;
            }
            if self.cancel.is_cancelled() {
                break;
            }
            let now_paused = *self.paused.borrow_and_update();
            if now_paused != was_paused {
                self.cached_rechecks = None;
            }
            if now_paused && !was_paused {
                quiet_lane_cancel.cancel();
                if self.cancel.is_cancelled() {
                    break;
                }
                quiet_lane_cancel = lane_cancel.child_token();
            }
            was_paused = now_paused;

            let (next_due, next_wait) = if lanes.len() < max_lanes {
                match self
                    .plan_background_lanes(
                        &mut lanes,
                        &mut in_flight,
                        &lane_cancel,
                        &quiet_lane_cancel,
                    )
                    .await
                {
                    PrepareExit::Stopped => break,
                    PrepareExit::Idle {
                        next_due,
                        next_wait,
                    } => {
                        if !now_paused && *self.paused.borrow() {
                            continue;
                        }
                        // Only merge cached fence expirations when neither
                        // survey nor admission is in local-failure backoff;
                        // otherwise an already-expired deadline would override
                        // failure backoff with a zero-duration spin.
                        let fence_due = if self.survey_failures == 0
                            && !self.admission.is_backing_off(self.host.now_seconds())
                        {
                            self.host.next_fence_expiration()
                        } else {
                            None
                        };
                        let next_due = sooner(next_due, fence_due);
                        let next_due = if now_paused && self.reconnect_failures == 0 {
                            next_due
                        } else {
                            self.retry_reconnects_by_excluding(&in_flight.relays, next_due)
                        };
                        (next_due, next_wait)
                    }
                }
            } else {
                (None, None)
            };

            let sleep = if lanes.len() < max_lanes {
                let due_sleep = next_due
                    .map(|at| Duration::from_secs(at.saturating_sub(self.host.now_seconds())));
                let wait_sleep =
                    next_wait.map(|until| until.saturating_duration_since(Instant::now()));
                match (due_sleep, wait_sleep) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                }
                .map(|d| d.min(policy::RUNNER_MAX_IDLE_SLEEP))
            } else {
                None
            };

            #[cfg(test)]
            if now_paused && lanes.is_empty() {
                self.signals.paused_idle.send_replace(PausedIdle {
                    runner: self.signals.runner_number,
                    catching_up: Arc::clone(&self.known_catching_up),
                });
            }

            let watch_connections = !now_paused
                || self.paused_held_frame_demand
                || !lanes.is_empty()
                || self.reconnect_failures > 0;

            tokio::select! {
                biased;
                () = self.cancel.cancelled() => break,
                Some(joined) = lanes.join_next(), if !lanes.is_empty() => {
                    if self.handle_joined_lane(joined, lanes.is_empty(), &mut in_flight) {
                        break;
                    }
                }
                Some(request) = self.passes.recv() => {
                    if self
                        .serve_request(
                            request,
                            &mut lanes,
                            &mut in_flight,
                            &mut lane_cancel,
                            &mut quiet_lane_cancel,
                        )
                        .await
                    {
                        break;
                    }
                }
                changed = self.paused.changed() => {
                    self.cached_rechecks = None;
                    if changed.is_err() {
                        break;
                    }
                }
                changed = self.wake.changed() => {
                    self.cached_rechecks = None;
                    if changed.is_err() {
                        break;
                    }
                }
                changed = self.hints.changed() => {
                    self.cached_rechecks = None;
                    if changed.is_err() {
                        break;
                    }
                }
                () = Connections::published(&mut self.connections), if watch_connections => {
                    self.cached_rechecks = None;
                }
                () = Heard::spoke(&mut self.heard), if watch_connections => {
                    self.cached_rechecks = None;
                }
                () = sleep_for(sleep) => {
                    self.cached_rechecks = None;
                }
            }
        }
        self.drain_lanes(&mut lanes, &mut in_flight, &lane_cancel)
            .await;
        tracing::debug!(target: TARGET, method = "run", "recovery runner stopped");
    }

    /// Effective wake scope for this step: explicit passes always run
    /// `AllDebt`, while background maintenance pause restricts the runner to
    /// `HeldFramesOnly` so live-fenced frames still unblock without running
    /// quiet background debt, epoch-gap visits, probes, or re-checks.
    pub(super) fn effective_wake_scope(&self, pass: Option<&PassBound>) -> WakeScope {
        effective_wake_scope(
            self.policy.effective_wake_scope(pass),
            pass.is_none(),
            *self.paused.borrow(),
        )
    }

    /// Unified pick prelude shared by both background multi-lane planning and
    /// foreground single-step passes: clears wake/hint watches (in background
    /// mode), observes connectivity restorations and pool reconnects (keeping
    /// active background lanes draining while awaiting NIP-11 caps), then runs
    /// admission and the survey turn.
    async fn prepare_pick(
        &mut self,
        pass: Option<&PassBound>,
        mut active: Option<(&mut JoinSet<LaneOutcome>, &mut InFlightLanes)>,
    ) -> Result<PreparedPick, PrepareExit> {
        if pass.is_none() {
            let _ = self.wake.borrow_and_update();
        }
        if self.cancel.is_cancelled() {
            return Err(PrepareExit::Stopped);
        }
        self.take_connectivity_restored();
        if pass.is_none() {
            self.take_window_renewals();
        }
        self.note_reconnects();
        if pass.is_none() && *self.paused.borrow() {
            let prepared = self.survey_for_pick(pass).await?;
            // While maintenance is paused, defer reconnect caps/probe work for
            // quiet relays, but still process pending reconnects for any relay
            // needed to unblock a live-fenced frame (otherwise a frame held on
            // a relay that reconnected during a cooldown would wait out the old
            // cooldown).
            let needed_relays: BTreeSet<String> = {
                let pending = self.reconnected();
                prepared
                    .survey
                    .candidates
                    .iter()
                    .filter(|candidate| {
                        pending.contains(&candidate.key.relay)
                            && !active.as_ref().is_some_and(|(_, in_flight)| {
                                in_flight.relays.contains(&candidate.key.relay)
                            })
                    })
                    .map(|candidate| candidate.key.relay.clone())
                    .collect()
            };
            if needed_relays.is_empty() {
                self.reconnect_failures = 0;
                return Ok(prepared);
            }
            if self
                .take_reconnects_with_lanes(pass, active, Some(&needed_relays))
                .await?
            {
                return self.survey_for_pick(pass).await;
            }
            return Ok(prepared);
        }
        let lanes = active
            .as_mut()
            .map(|(lanes, in_flight)| (&mut **lanes, &mut **in_flight));
        let _ = self.take_reconnects_with_lanes(pass, lanes, None).await?;
        let prepared = self.survey_for_pick(pass).await?;
        if prepared.stored_cooldowns && self.take_reconnects_with_lanes(pass, active, None).await? {
            return self.survey_for_pick(pass).await;
        }
        Ok(prepared)
    }

    /// Shared survey preparation for both background multi-lane planning and
    /// foreground single-step passes: drains admission, runs the survey debt
    /// turn (races, suspensions, epoch-gap visits, unit survey), reports any
    /// account pause, merges priority hints, enforces [`WakeScope`], and notes
    /// stored cooldowns.
    async fn survey_for_pick(
        &mut self,
        pass: Option<&PassBound>,
    ) -> Result<PreparedPick, PrepareExit> {
        let wake_gen = *self.wake.borrow();
        let staged_events_gen = self.signals.staged_events.load(Ordering::Acquire);
        let raw_hints = self.hints.borrow().clone();
        let admission::Drained {
            due: admission_due,
            stalled,
        } = self.admit(pass).await?;
        let policy = self.policy;
        let suspended = Arc::clone(&self.suspended);
        let holds = Arc::clone(&self.holds);
        let races = Arc::clone(&self.unwritten_races);
        let background = pass.is_none();
        let base_scope = policy.effective_wake_scope(pass);
        let paused = self.paused.clone();
        let background_holds = background.then(|| {
            (
                self.memory.active_local_holds(self.host.now_seconds()),
                self.memory.active_relay_waits(Instant::now()),
            )
        });
        let held_hints = self.hints.borrow().held.clone();
        let paused_catching_up_held = self.paused_catching_up_held.clone();
        let known_catching_up = Arc::clone(&self.known_catching_up);
        let status_route_fps = Arc::clone(&self.status_route_fps);
        let catching_up_status_mark = self.catching_up_status_mark;
        let catching_up_status_data_version = self.catching_up_status_data_version;
        let pending_ended_tail_routes = self.pending_ended_tail_routes.clone();
        let pending_ended_tail_all = self.pending_ended_tail_all;
        let pending_capture_status_routes = self.pending_capture_status_routes.clone();
        let mut windows = self.windows.clone();
        let mut uncover_mark = self.windows_uncover_mark;
        let (
            mut survey,
            epoch_gap_due,
            windows,
            uncover_mark,
            wake_scope,
            next_known_catching_up,
            next_tail_fps,
            next_status_mark,
            next_status_data_version,
        ) = match self
            .debt_turn(pass, move |turn, admission| {
                // Re-read pause state when the worker actually executes this
                // turn so a `pause_maintenance()` processed while the turn was
                // queued cannot arm quiet probes or advance quiet epoch gaps.
                let maintenance_paused = background && *paused.borrow();
                let wake_scope = effective_wake_scope(base_scope, background, maintenance_paused);
                let allow_epoch_gap = wake_scope == WakeScope::AllDebt;
                // Arm due probes inside the active scope before epoch-gap
                // advancement inspects whether any required relay still owes
                // an active visit; reuse its held-frame set in `select::survey`
                // so the turn does not run duplicate probe-arming checks.
                let pre_armed_held_frames =
                    select::arm_due_probes_for_scope(turn, &policy, wake_scope, Some(&held_hints))?;
                // Each row is written where what it records is: whatever
                // fails later in the turn, none of them is written again.
                let races =
                    std::mem::take(&mut *races.lock().unwrap_or_else(PoisonError::into_inner));
                let mut suspended = suspended.lock().unwrap_or_else(PoisonError::into_inner);
                if turn.audits {
                    for (group, row) in races {
                        (turn.audit)(group.as_deref(), row);
                    }
                    audit::suspensions(turn, &mut suspended);
                } else {
                    // The recorder keeps no rows: the first survey once it
                    // does records every route it finds suspended.
                    *suspended = None;
                }
                // A wake-collection (`CursorPersistence::Frozen`) process must
                // not reopen multi-day epoch-gap visits during short push
                // wakes unless running an explicit full-history repair.
                let visits = if allow_epoch_gap {
                    epoch_gap::advance(turn, &policy, &stalled, admission)?
                } else {
                    epoch_gap::Advanced::default()
                };
                let current_route_fps = Arc::clone(admission.route_fingerprints());
                let current_data_version = turn.app.data_version()?;
                let (current_status_mark, status_changed_routes) = match catching_up_status_mark {
                    Some(prev)
                        if maintenance_paused
                            && catching_up_status_data_version == Some(current_data_version) =>
                    {
                        turn.app.recovery_status_changed_routes_since(prev)
                    }
                    _ => (turn.app.recovery_status_mark(), None),
                };
                let mut status_refresh = paused_catching_up_held;
                if maintenance_paused {
                    if pending_ended_tail_all {
                        status_refresh.extend(current_route_fps.keys().cloned());
                    } else {
                        status_refresh.extend(pending_ended_tail_routes.iter().cloned());
                    }
                    status_refresh.extend(pending_capture_status_routes.iter().cloned());
                    match status_changed_routes {
                        None => {
                            // First paused survey (e.g. startup or worker
                            // reconnect while paused), account-wide epoch-gap
                            // mutation, or status-log eviction: run one
                            // status-only refresh across all current routes and
                            // any previously known catching-up routes before
                            // adopting `current_status_mark`, without issuing
                            // fetches.
                            status_refresh.extend(current_route_fps.keys().cloned());
                            status_refresh.extend(known_catching_up.iter().cloned());
                            status_refresh.extend(status_route_fps.keys().cloned());
                        }
                        Some(changed_routes) => {
                            // Refresh every route whose durable recovery status
                            // or in-memory route/tail fingerprint changed since
                            // the previous survey—both routes already in
                            // `known_catching_up` that may have cleared and
                            // fully covered routes that started owing history
                            // (e.g. from a released receipt or a lapsed live
                            // tail while paused)—plus any route removed since
                            // the previous survey so its stale window is pruned,
                            // while keeping quiet routes out of fetch selection.
                            status_refresh.extend(changed_routes);
                            for (route, &fp) in &*current_route_fps {
                                if status_route_fps.get(route) != Some(&fp) {
                                    status_refresh.insert(route.clone());
                                }
                            }
                            for route in known_catching_up.iter().chain(status_route_fps.keys()) {
                                if !current_route_fps.contains_key(route) {
                                    status_refresh.insert(route.clone());
                                }
                            }
                        }
                    }
                }
                let given_up_groups = if maintenance_paused {
                    let mut refresh_scope = pre_armed_held_frames.clone();
                    refresh_scope.extend(held_hints.iter().cloned());
                    let given_up = if status_refresh.is_empty() {
                        admission.given_up_groups_for_scope(&refresh_scope)?
                    } else {
                        let mut status_scope = refresh_scope.clone();
                        status_scope.extend(status_refresh.iter().cloned());
                        admission.given_up_groups_for_scope(&status_scope)?
                    };
                    admission.set_paused_refresh_scope(refresh_scope);
                    given_up
                } else {
                    admission.given_up_groups()?
                };
                let mut survey = select::survey_with_pre_armed(
                    turn,
                    &policy,
                    &stalled,
                    admission,
                    &given_up_groups,
                    wake_scope,
                    Some(&held_hints),
                    pre_armed_held_frames,
                    background_holds.as_ref().map(|(local_holds, relay_waits)| {
                        select::BackgroundSurvey {
                            visit_ends: &visits.visit_ends,
                            windows: &mut windows,
                            uncover_mark: &mut uncover_mark,
                            local_holds,
                            relay_waits,
                            maintenance_paused,
                            status_refresh: &status_refresh,
                        }
                    }),
                )?;
                let mut open_holds = holds.lock().unwrap_or_else(PoisonError::into_inner);
                if turn.audits {
                    open_holds.surveyed(turn, &survey.candidates);
                } else {
                    *open_holds = audit::Holds::default();
                }
                let next_known_catching_up = match &survey.surveyed_routes {
                    None => {
                        if *known_catching_up == survey.catching_up {
                            known_catching_up
                        } else {
                            Arc::new(survey.catching_up.clone())
                        }
                    }
                    Some(scope) if scope.is_empty() => known_catching_up,
                    Some(scope) => {
                        let changed = scope.iter().any(|route| {
                            survey.catching_up.contains(route) != known_catching_up.contains(route)
                        });
                        if !changed {
                            known_catching_up
                        } else {
                            let mut merged = (*known_catching_up).clone();
                            for route in scope {
                                if survey.catching_up.contains(route) {
                                    merged.insert(route.clone());
                                } else {
                                    merged.remove(route);
                                }
                            }
                            Arc::new(merged)
                        }
                    }
                };
                let next_route_fps = current_route_fps;
                survey.epoch_gap_groups = visits.active_groups;
                Ok((
                    survey,
                    visits.next_due,
                    windows,
                    uncover_mark,
                    wake_scope,
                    next_known_catching_up,
                    next_route_fps,
                    current_status_mark,
                    current_data_version,
                ))
            })
            .await
        {
            None => return Err(PrepareExit::Stopped),
            Some(Ok(surveyed)) => {
                self.survey_failures = 0;
                surveyed
            }
            Some(Err(error)) => {
                self.survey_failures = self.survey_failures.saturating_add(1);
                log_failure("survey", error);
                let hold = policy.local_failure_backoff_seconds(self.survey_failures);
                return Err(PrepareExit::idle(sooner(
                    Some(self.host.now_seconds().saturating_add(hold)),
                    admission_due,
                )));
            }
        };
        self.windows = windows;
        self.windows_uncover_mark = uncover_mark;
        self.known_catching_up = next_known_catching_up;
        self.status_route_fps = next_tail_fps;
        let first_survey = self
            .catching_up_status_mark
            .replace(next_status_mark)
            .is_none();
        self.catching_up_status_data_version = Some(next_status_data_version);
        self.pending_ended_tail_all = false;
        self.pending_ended_tail_routes.clear();
        self.pending_capture_status_routes.clear();
        let admission_due = sooner(admission_due, epoch_gap_due);
        self.paused_catching_up_held = std::mem::take(&mut survey.held_catching_up);
        let surveyed_any = survey
            .surveyed_routes
            .take()
            .is_none_or(|scope| !scope.is_empty());
        // A survey that looked at no route changes no status, but the first
        // one still replaces "never surveyed": an account can start or
        // reconnect paused before it has a route.
        if first_survey || surveyed_any {
            self.host.surveyed(Arc::clone(&self.known_catching_up));
        }
        let now = self.host.now_seconds();
        if let Some(exit) = self.report_pause(survey.paused_until, now).await {
            return Err(exit);
        }
        let mut hints = raw_hints.clone();
        hints.held.extend(std::mem::take(&mut survey.held_frames));
        hints.window.append(&mut survey.window);
        // Under `WakeScope::HeldFramesOnly` (`CursorPersistence::Frozen`), fetch
        // only what live input actually waits on: routes of groups with a
        // buffered live frame held behind a fence (or explicit caller hints).
        // Never fall back to `survey.fenced` so quiet groups sharing a batched
        // live REQ's armed fence wait for an Advance process or explicit repair.
        // Under `WakeScope::AllDebt`, `survey.fenced` stays separate from
        // `hints.held` so active groups with buffered live frames run ahead of
        // quiet fenced groups (`select::class`).
        match wake_scope {
            WakeScope::AllDebt => {}
            WakeScope::HeldFramesOnly => {
                survey
                    .candidates
                    .retain(|candidate| hints.held.contains(&candidate.key.route));
                survey
                    .rechecks
                    .retain(|candidate| hints.held.contains(&candidate.key.route));
            }
        }
        self.note_heard_relays(&survey);
        let stored_cooldowns = self.note_stored_cooldowns(&survey);
        Ok(PreparedPick {
            survey,
            stored_cooldowns,
            wake_gen,
            staged_events_gen,
            raw_hints,
            hints,
            admission_due,
            now,
            wake_scope,
        })
    }

    fn spawn_picked_lanes(
        &self,
        picked: Vec<PickedWork>,
        held_routes: &BTreeSet<TransportReconciliationRoute>,
        lanes: &mut JoinSet<LaneOutcome>,
        in_flight: &mut InFlightLanes,
        lane_cancel: &CancellationToken,
        quiet_lane_cancel: &CancellationToken,
    ) {
        for work in picked {
            let fenced = work.fenced;
            let held_at_pick = held_routes.contains(&work.primary.key.route);
            let quiet_background = work.primary.recheck || !held_at_pick;
            let cancel = if quiet_background {
                quiet_lane_cancel.child_token()
            } else {
                lane_cancel.child_token()
            };
            let ctx = self.lane_context();
            let req = self.build_lane_request(work, fenced, held_at_pick, None, cancel);
            in_flight.insert(&req.meta);
            lanes.spawn(ctx.execute(req));
        }
    }

    fn try_take_cached_rechecks(
        &mut self,
        lanes: &mut JoinSet<LaneOutcome>,
        in_flight: &mut InFlightLanes,
        lane_cancel: &CancellationToken,
        quiet_lane_cancel: &CancellationToken,
    ) -> Option<PrepareExit> {
        self.cached_rechecks.as_ref()?;
        self.note_reconnects();
        if self.heard.as_mut().is_some_and(Heard::has_spoken) {
            self.cached_rechecks = None;
            return None;
        }
        let plan = self.cached_rechecks.as_ref()?;
        let now = self.host.now_seconds();
        let current_scope = self.effective_wake_scope(None);
        let connectivity_gen = self.signals.connectivity_restored.load(Ordering::Acquire);
        let renew_windows_gen = self.signals.renew_windows.load(Ordering::Acquire);
        let staged_events_gen = self.signals.staged_events.load(Ordering::Acquire);
        let current_fence_due = self.host.next_fence_expiration();
        let still_valid = !self.cancel.is_cancelled()
            && !*self.paused.borrow()
            && current_scope == WakeScope::AllDebt
            && *self.wake.borrow() == plan.wake_gen
            && !self.wake.has_changed().unwrap_or(false)
            && *self.hints.borrow() == plan.raw_hints
            && !self.hints.has_changed().unwrap_or(false)
            && now >= plan.surveyed_at
            && now.saturating_sub(plan.surveyed_at) <= MAX_CACHED_RECHECK_PLAN_AGE_SECS
            && connectivity_gen == plan.connectivity_gen
            && renew_windows_gen == plan.renew_windows_gen
            && staged_events_gen == plan.staged_events_gen
            && self.reconnected().is_empty()
            && self.survey_failures == 0
            && self.reconnect_failures == 0
            && !self.admission.is_backing_off(now)
            && self.pending_ended_tail_routes.is_empty()
            && !self.pending_ended_tail_all
            && self.pending_capture_status_routes.is_empty()
            && self
                .unwritten_races
                .lock()
                .is_ok_and(|races| races.is_empty())
            && current_fence_due == plan.fence_due
            && plan.fence_due.is_none_or(|due| now < due)
            && plan.admission_due.is_none_or(|due| now < due)
            && plan.probe_due.is_none_or(|due| now < due);
        if !still_valid {
            self.cached_rechecks = None;
            return None;
        }
        let available_slots = self
            .policy
            .max_concurrent_relay_lanes
            .max(1)
            .saturating_sub(lanes.len());
        if available_slots == 0 {
            return Some(PrepareExit::idle(None));
        }
        let in_flight_groups = in_flight.group_keys();
        let mut plan = self.cached_rechecks.take()?;
        let (picked, next_due, next_wait) = match select::pick_rechecks_many(
            &mut plan.rechecks,
            &mut self.memory,
            now,
            true,
            plan.probe_due,
            None,
            &in_flight.relays,
            &in_flight_groups,
            available_slots,
        ) {
            PickMany::Units {
                units,
                next_due,
                next_wait,
            } if !units.is_empty() => (units, sooner(next_due, plan.admission_due), next_wait),
            PickMany::Units { .. } | PickMany::Idle { .. } => {
                // No more immediately eligible rechecks in the cached plan:
                // drop the cache and let a fresh survey confirm no-work / due times.
                return None;
            }
        };
        if !plan.rechecks.is_empty() {
            self.cached_rechecks = Some(plan);
        }
        let held_routes = self.hints.borrow().held.clone();
        self.spawn_picked_lanes(
            picked,
            &held_routes,
            lanes,
            in_flight,
            lane_cancel,
            quiet_lane_cancel,
        );
        Some(PrepareExit::Idle {
            next_due,
            next_wait,
        })
    }

    async fn plan_background_lanes(
        &mut self,
        lanes: &mut JoinSet<LaneOutcome>,
        in_flight: &mut InFlightLanes,
        lane_cancel: &CancellationToken,
        quiet_lane_cancel: &CancellationToken,
    ) -> PrepareExit {
        if let Some(exit) =
            self.try_take_cached_rechecks(lanes, in_flight, lane_cancel, quiet_lane_cancel)
        {
            return exit;
        }
        let PreparedPick {
            mut survey,
            wake_gen,
            staged_events_gen,
            raw_hints,
            hints,
            admission_due,
            now,
            wake_scope,
            ..
        } = match self.prepare_pick(None, Some((lanes, in_flight))).await {
            Ok(prepared) => prepared,
            Err(exit) => return exit,
        };
        if wake_scope != self.effective_wake_scope(None) {
            return PrepareExit::idle(None);
        }
        self.paused_held_frame_demand = wake_scope == WakeScope::HeldFramesOnly
            && (!survey.candidates.is_empty() || !survey.rechecks.is_empty());
        let available_slots = self
            .policy
            .max_concurrent_relay_lanes
            .max(1)
            .saturating_sub(lanes.len());
        if available_slots == 0 {
            return PrepareExit::idle(None);
        }
        let can_cache_rechecks = wake_scope == WakeScope::AllDebt
            && survey.candidates.is_empty()
            && !survey.rechecks.is_empty()
            && survey.paused_until.is_none()
            && self.survey_failures == 0
            && self.reconnect_failures == 0
            && !self.admission.is_backing_off(now)
            && self.pending_ended_tail_routes.is_empty()
            && !self.pending_ended_tail_all
            && self.pending_capture_status_routes.is_empty();
        let in_flight_groups = in_flight.group_keys();
        let (picked, next_due, next_wait) = if can_cache_rechecks {
            survey
                .rechecks
                .retain(|candidate| !in_flight.unit_keys.contains(&candidate.key));
            let probe_due = survey.probe_due;
            match select::pick_rechecks_many(
                &mut survey.rechecks,
                &mut self.memory,
                now,
                true,
                probe_due,
                None,
                &in_flight.relays,
                &in_flight_groups,
                available_slots,
            ) {
                PickMany::Units {
                    units,
                    next_due,
                    next_wait,
                } => {
                    if !survey.rechecks.is_empty() {
                        self.cached_rechecks = Some(CachedRecheckPlan {
                            rechecks: survey.rechecks,
                            probe_due,
                            raw_hints,
                            surveyed_at: now,
                            admission_due,
                            wake_gen,
                            connectivity_gen: self.seen_connectivity_restored,
                            renew_windows_gen: self.seen_renew_windows,
                            staged_events_gen,
                            fence_due: self.host.next_fence_expiration(),
                        });
                    }
                    (units, sooner(next_due, admission_due), next_wait)
                }
                PickMany::Idle {
                    next_due,
                    next_wait,
                } => {
                    return PrepareExit::Idle {
                        next_due: sooner(next_due, admission_due),
                        next_wait,
                    };
                }
            }
        } else {
            match select::pick_many(
                survey,
                &mut self.memory,
                &hints,
                now,
                true,
                &in_flight.relays,
                &in_flight_groups,
                available_slots,
                &self.policy,
            ) {
                PickMany::Units {
                    units,
                    next_due,
                    next_wait,
                } => (units, sooner(next_due, admission_due), next_wait),
                PickMany::Idle {
                    next_due,
                    next_wait,
                } => {
                    return PrepareExit::Idle {
                        next_due: sooner(next_due, admission_due),
                        next_wait,
                    };
                }
            }
        };
        self.spawn_picked_lanes(
            picked,
            &hints.held,
            lanes,
            in_flight,
            lane_cancel,
            quiet_lane_cancel,
        );
        PrepareExit::Idle {
            next_due,
            next_wait,
        }
    }

    /// One caller's explicit request on the spawned task.
    async fn serve(&mut self, request: Request) {
        match request {
            #[cfg(test)]
            Request::Pass { bound, reply } => {
                let _ = reply.send(self.run_pass_within(&bound).await);
            }
            Request::Repair { bound, reply } => {
                let _ = reply.send(self.repair(&bound).await);
            }
            Request::CatchUpGroup {
                request,
                bound,
                reply,
            } => {
                let _ = reply.send(self.catch_up_group_pass(request, &bound).await);
            }
        }
    }

    /// Read ordinary debt, except that an explicit repair's bounded request
    /// also visits the historical part of a healthy live subscription. Its
    /// authority returns unchanged as soon as that request ends or is dropped.
    async fn debt_turn<T, F>(&self, pass: Option<&PassBound>, run: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let paused = pass.is_none().then(|| self.paused.clone());
        self.host
            .debt_turn(paused, with_repair_bound(pass, run))
            .await
    }

    async fn scoped_debt_turn<T, F>(
        &self,
        group_id: &[u8],
        pass: Option<&PassBound>,
        run: F,
    ) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.host
            .scoped_debt_turn(group_id.to_vec(), with_repair_bound(pass, run))
            .await
    }

    /// One step: admit, then select, caps, credit, begin, quantum, stage, settle.
    #[cfg(test)]
    pub(crate) async fn step(&mut self) -> Step {
        self.step_within(None, true).await
    }

    /// One explicit pass in place, as a directly owned client's `sync()` and
    /// `next_event()` will run it after the switch-over: each unit due now runs
    /// once, in the runner's order, until every one has run or `budget` is
    /// spent (a unit that settled `Advanced` on `BudgetSpent` or requeued
    /// `Unanswered` after fetching events/bytes in a combined comparison while
    /// still owing debt may join subsequent steps in the same pass up to its
    /// single-unit `(group_events, group_bytes)` fetch allowance — tracked
    /// separately from SQLite attempt refunds — and
    /// `max_quiet_sweep_batch_routes` turn cap). A unit it does not reach keeps
    /// its debt. A quantum the budget cuts gives its request in flight up to
    /// the sweep's interrupt grace (`INTERRUPT_GRACE`) to report what it read.
    pub(crate) async fn run_pass(&mut self, budget: Duration) -> PassReport {
        self.run_pass_within(&PassBound::within(budget)).await
    }

    /// As [`Self::run_pass`], until `bound` ends.
    async fn run_pass_within(&mut self, bound: &PassBound) -> PassReport {
        self.memory.new_round();
        let mut report = PassReport::default();
        while !bound.ended() {
            match self.step_within(Some(bound), false).await {
                Step::Ran(summary) => {
                    report.quanta = report.quanta.saturating_add(summary.quanta);
                    report.advanced = report.advanced.saturating_add(summary.advanced);
                }
                Step::Raced => {}
                // A bounded admission batch yielded with more immediate work.
                // Give it another scheduling step within this caller's bound.
                Step::Idle { next_due: Some(at) } if at <= self.host.now_seconds() => {}
                Step::Idle { .. } | Step::Stopped => break,
            }
        }
        self.memory.clear_batch_spent();
        report
    }

    async fn step_within(&mut self, pass: Option<&PassBound>, new_round: bool) -> Step {
        let PreparedPick {
            survey,
            hints,
            admission_due,
            now,
            wake_scope,
            ..
        } = match self.prepare_pick(pass, None).await {
            Ok(prepared) => prepared,
            Err(exit) => return exit.into_step(),
        };
        if wake_scope != self.effective_wake_scope(pass) {
            return Step::Idle { next_due: None };
        }
        let empty = BTreeSet::new();
        let empty_groups = BTreeSet::new();
        let work = match select::pick_many(
            survey,
            &mut self.memory,
            &hints,
            now,
            new_round,
            &empty,
            &empty_groups,
            1,
            &self.policy,
        ) {
            PickMany::Units { mut units, .. } => units.pop().expect("pick_many returned non-empty"),
            PickMany::Idle { next_due, .. } => {
                return Step::Idle {
                    next_due: sooner(next_due, admission_due),
                };
            }
        };
        let fenced = work.fenced;
        let held_at_pick = hints.held.contains(&work.primary.key.route);
        let ctx = self.lane_context();
        let req = self.build_lane_request(
            work,
            fenced,
            held_at_pick,
            pass.cloned(),
            self.cancel.child_token(),
        );
        let outcome = ctx.execute(req).await;
        self.apply_lane_outcome(outcome)
    }

    /// Observe any genuine `ConnectivityRestored` edge signaled since the last
    /// step, clearing per-spell reconnect-probe memory across relays and
    /// queuing cleared window routes for paused status refresh.
    fn take_connectivity_restored(&mut self) {
        let current = self.signals.connectivity_restored.load(Ordering::Acquire);
        if current != self.seen_connectivity_restored {
            self.seen_connectivity_restored = current;
            self.memory.connectivity_restored();
            if !self.pending_ended_tail_all {
                for units in self.windows.values() {
                    for key in units.keys() {
                        self.pending_ended_tail_routes.insert(key.route.clone());
                    }
                }
            }
            self.windows.clear();
        }
    }

    /// Observe explicit `handle.bump()` renewals (all background windows) and
    /// `PriorityHints` additions (only newly opened conversation windows or
    /// newly held routes, never unrelated background groups).
    fn take_window_renewals(&mut self) {
        let current = self.signals.renew_windows.load(Ordering::Acquire);
        if current != self.seen_renew_windows {
            self.seen_renew_windows = current;
            if !self.pending_ended_tail_all {
                for units in self.windows.values() {
                    for key in units.keys() {
                        self.pending_ended_tail_routes.insert(key.route.clone());
                    }
                }
            }
            self.windows.clear();
        }
        let ended_tails = {
            let mut guard = self
                .signals
                .ended_live_tails
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        if ended_tails.all {
            self.windows.clear();
            self.pending_ended_tail_all = true;
            self.pending_ended_tail_routes.clear();
        } else if !ended_tails.units.is_empty() {
            for units in self.windows.values_mut() {
                units.retain(|key, _| !ended_tails.units.contains(key));
            }
            self.windows.retain(|_, units| !units.is_empty());
            if !self.pending_ended_tail_all {
                for key in ended_tails.units {
                    self.pending_ended_tail_routes.insert(key.route);
                }
            }
        }
        let current = self.hints.borrow_and_update().clone();
        if current != self.seen_hints {
            let renewed: BTreeSet<TransportReconciliationRoute> = current
                .window
                .difference(&self.seen_hints.window)
                .chain(current.held.difference(&self.seen_hints.held))
                .cloned()
                .collect();
            self.seen_hints = current;
            if !renewed.is_empty() {
                for units in self.windows.values_mut() {
                    units.retain(|key, _| !renewed.contains(&key.route));
                }
            }
        }
    }

    /// Other sources must be able to reach newly staged history on the
    /// admission frontier of its group (or the inbox), including a recheck's
    /// late findings.
    fn refresh_staged_group(&mut self, candidate: &Candidate, report: &quantum::QuantumReport) {
        if report.events_staged > 0 {
            self.windows.remove(&candidate.group_id);
        }
    }

    /// The begin turn found `candidate` owing nothing, or no longer eligible:
    /// count the race on its route. When this race ends the route's window
    /// ([`audit::Races`]), the coalesced row waits for the next survey turn;
    /// a row a stop loses changes nothing else.
    fn raced(&mut self, candidate: &Candidate) -> Step {
        let route = &candidate.key.route;
        if let Some(row) = self
            .races
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .raced(route, self.host.now_seconds())
        {
            self.unwritten_races
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((candidate.group_id.clone(), row));
        }
        Step::Raced
    }

    /// Handle relay reconnects: each one's cooldown ends and its caps are read
    /// again (a known change re-arms the units planned with other caps). The
    /// survey that follows reads fresh tails, so a reconnect's new tail, which
    /// starts at its EOSE, leaves the downtime owed as ordinary sweep debt.
    /// When background `active` lanes are supplied, relays busy on an active
    /// lane stay queued for the next pass and active lanes keep draining while
    /// awaiting NIP-11 caps. A shutdown or the pass's end during a caps read
    /// leaves that relay and the rest for the next step.
    async fn take_reconnects_with_lanes(
        &mut self,
        pass: Option<&PassBound>,
        mut active: Option<(&mut JoinSet<LaneOutcome>, &mut InFlightLanes)>,
        only_relays: Option<&BTreeSet<String>>,
    ) -> Result<bool, PrepareExit> {
        let mut relays = {
            let mut guard = self.reconnected();
            let mut ready = BTreeSet::new();
            let mut deferred = BTreeSet::new();
            for relay in std::mem::take(&mut *guard) {
                let busy = active
                    .as_ref()
                    .is_some_and(|(_, in_flight)| in_flight.relays.contains(&relay));
                let wanted = only_relays.is_none_or(|filter| filter.contains(&relay));
                if busy || !wanted {
                    deferred.insert(relay);
                } else {
                    ready.insert(relay);
                }
            }
            *guard = deferred;
            ready
        };
        let mut interrupt_on_pause = pass.is_none() && only_relays.is_none();
        let mut paused = self.paused.clone();
        let mut applied = false;
        let mut batch_failed = false;
        while let Some(relay) = relays.pop_first() {
            if interrupt_on_pause && *paused.borrow_and_update() {
                relays.insert(relay);
                self.reconnected().append(&mut relays);
                if batch_failed {
                    self.reconnect_failures = self.reconnect_failures.saturating_add(1);
                }
                return Err(PrepareExit::idle(None));
            }
            let caps_outcome = match active.as_mut() {
                Some((lanes, in_flight)) => {
                    let host = Arc::clone(&self.host);
                    let read = host.relay_caps(&relay);
                    tokio::pin!(read);
                    loop {
                        tokio::select! {
                            biased;
                            () = self.cancel.cancelled() => break Err(PrepareExit::Stopped),
                            changed = paused.changed(), if interrupt_on_pause => {
                                if changed.is_err() {
                                    interrupt_on_pause = false;
                                } else if *paused.borrow_and_update() {
                                    break Err(PrepareExit::idle(None));
                                }
                            }
                            Some(joined) = lanes.join_next(), if !lanes.is_empty() => {
                                if self.handle_joined_lane(
                                    joined,
                                    lanes.is_empty(),
                                    in_flight,
                                ) {
                                    break Err(PrepareExit::Stopped);
                                }
                            }
                            caps = &mut read => break Ok(caps.map(recovery_caps)),
                        }
                    }
                }
                None => {
                    let read = bounded_cancel(&self.cancel, pass, self.host.relay_caps(&relay));
                    tokio::pin!(read);
                    loop {
                        tokio::select! {
                            biased;
                            changed = paused.changed(), if interrupt_on_pause => {
                                if changed.is_err() {
                                    interrupt_on_pause = false;
                                } else if *paused.borrow_and_update() {
                                    break Err(PrepareExit::idle(None));
                                }
                            }
                            outcome = &mut read => {
                                break outcome
                                    .map(|caps| caps.map(recovery_caps))
                                    .map_err(|end| match end {
                                        BoundedEnd::Stopped => PrepareExit::Stopped,
                                        BoundedEnd::PassEnded => PrepareExit::idle(None),
                                    });
                            }
                        }
                    }
                }
            };
            let caps = match caps_outcome {
                Ok(caps) => caps,
                Err(exit) => {
                    relays.insert(relay);
                    self.reconnected().append(&mut relays);
                    if batch_failed {
                        self.reconnect_failures = self.reconnect_failures.saturating_add(1);
                    }
                    return Err(exit);
                }
            };
            match self
                .record_reconnected_relay(
                    relay,
                    caps,
                    pass,
                    interrupt_on_pause,
                    only_relays.is_some(),
                )
                .await
            {
                Ok(ReconnectApply::Applied) => applied = true,
                Ok(ReconnectApply::Deferred) => {}
                Ok(ReconnectApply::Failed) => batch_failed = true,
                Err(exit) => {
                    self.reconnected().append(&mut relays);
                    if batch_failed {
                        self.reconnect_failures = self.reconnect_failures.saturating_add(1);
                    }
                    return Err(exit);
                }
            }
        }
        if batch_failed {
            self.reconnect_failures = self.reconnect_failures.saturating_add(1);
        } else if applied {
            self.reconnect_failures = 0;
        }
        Ok(applied)
    }

    async fn record_reconnected_relay(
        &mut self,
        relay: String,
        caps: Option<RecoveryRelayCaps>,
        pass: Option<&PassBound>,
        interrupt_on_pause: bool,
        require_held_if_paused: bool,
    ) -> Result<ReconnectApply, PrepareExit> {
        enum ReconnectOutcome {
            Stopped,
            PassEnded,
            Paused,
            Deferred,
            Recorded(Option<(u64, bool)>),
        }
        fn write_reconnected_relay(
            app: &SqliteAppStorage,
            now: u64,
            audit: audit::AuditHook<'_>,
            written: &str,
            caps: Option<RecoveryRelayCaps>,
            policy: &RecoveryRunnerPolicy,
        ) -> cgka_traits::storage::StorageResult<Option<(u64, bool)>> {
            let (cooldown, rearmed) = app.with_transaction(|| {
                let spell_since =
                    app.record_recovery_relay_reconnected(written, &policy.unit, now)?;
                let cooldown = match spell_since {
                    Some(since) => {
                        let active = app
                            .recovery_relay_health(written)?
                            .and_then(|health| health.cooldown)
                            .is_some_and(|(_, until)| until > now);
                        Some((since, active))
                    }
                    None => None,
                };
                let rearmed = if caps.is_some() {
                    Some(app.record_recovery_relay_caps(written, caps, now)?)
                } else {
                    None
                };
                Ok::<_, cgka_traits::storage::StorageError>((cooldown, rearmed))
            })?;
            if let Some(rearmed) = rearmed {
                audit::rearmed(
                    audit,
                    RecoveryRunnerChange::CapsRearmed,
                    Some(written),
                    rearmed as u64,
                );
            }
            Ok(cooldown)
        }

        let written = relay.clone();
        let policy = self.policy;
        let paused = self.paused.clone();
        let cancel = self.cancel.clone();
        let recorded = if require_held_if_paused && pass.is_none() {
            let hints = self.hints.clone();
            self.host
                .begin_turn(move |turn, admission| {
                    let maintenance_paused = *paused.borrow();
                    if cancel.is_cancelled() {
                        if maintenance_paused {
                            admission.set_paused_refresh_scope(BTreeSet::new());
                        }
                        return Ok(ReconnectOutcome::Stopped);
                    }
                    if maintenance_paused {
                        let held_frames = select::held_frames_for_turn(turn);
                        let held_hints = &hints.borrow().held;
                        let relay_still_held = turn.routes.iter().any(|route| {
                            !select::suspended(route)
                                && (held_frames.contains(&route.route)
                                    || held_hints.contains(&route.route))
                                && route.relays().any(|(r, _)| r == written)
                        });
                        if !relay_still_held {
                            admission.set_paused_refresh_scope(BTreeSet::new());
                            return Ok(ReconnectOutcome::Deferred);
                        }
                    }
                    let rev_before = turn.app.recovery_non_uncover_fence_revision();
                    let cooldown = write_reconnected_relay(
                        turn.app, turn.now, turn.audit, &written, caps, &policy,
                    )?;
                    if maintenance_paused
                        && turn.app.recovery_non_uncover_fence_revision() == rev_before
                    {
                        admission.set_paused_refresh_scope(BTreeSet::new());
                    }
                    Ok(ReconnectOutcome::Recorded(cooldown))
                })
                .await
        } else {
            let pass_bound = pass.cloned();
            self.host
                .turn(move |turn| {
                    if cancel.is_cancelled() {
                        return Ok::<_, cgka_traits::storage::StorageError>(
                            ReconnectOutcome::Stopped,
                        );
                    }
                    if pass_bound.as_ref().is_some_and(PassBound::ended) {
                        return Ok(ReconnectOutcome::PassEnded);
                    }
                    if interrupt_on_pause && *paused.borrow() {
                        return Ok(ReconnectOutcome::Paused);
                    }
                    let cooldown = write_reconnected_relay(
                        turn.app, turn.now, turn.audit, &written, caps, &policy,
                    )?;
                    Ok(ReconnectOutcome::Recorded(cooldown))
                })
                .await
        };
        match recorded {
            None => {
                self.reconnected().insert(relay);
                Err(PrepareExit::Stopped)
            }
            Some(Ok(ReconnectOutcome::Stopped)) => {
                self.reconnected().insert(relay);
                Err(PrepareExit::Stopped)
            }
            Some(Ok(ReconnectOutcome::PassEnded)) => {
                self.reconnected().insert(relay);
                Err(PrepareExit::idle(None))
            }
            Some(Ok(ReconnectOutcome::Paused)) => {
                self.reconnected().insert(relay);
                Err(PrepareExit::idle(None))
            }
            Some(Ok(ReconnectOutcome::Deferred)) => {
                self.reconnected().insert(relay);
                Ok(ReconnectApply::Deferred)
            }
            Some(Err(error)) => {
                // Retried on the local-failure backoff (`retry_reconnects_by_excluding`).
                log_failure("relay_reconnected", error);
                self.reconnected().insert(relay);
                Ok(ReconnectApply::Failed)
            }
            Some(Ok(ReconnectOutcome::Recorded(cooldown))) => {
                self.memory.relay_reconnected(&relay, cooldown);
                for units in self.windows.values_mut() {
                    units.retain(|key, _| {
                        let keep = key.relay != relay;
                        if !keep && !self.pending_ended_tail_all {
                            self.pending_ended_tail_routes.insert(key.route.clone());
                        }
                        keep
                    });
                }
                self.windows.retain(|_, units| !units.is_empty());
                Ok(ReconnectApply::Applied)
            }
        }
    }

    /// Add the relays the pool has connected again since the last look to
    /// the reconnects. The first look, once the host has a pool, takes the
    /// generations it publishes then; what those connections earn waits for a
    /// survey ([`Self::note_stored_cooldowns`]).
    fn note_reconnects(&mut self) {
        let moved = match self.connections.as_mut() {
            Some(connections) => connections.moved(),
            None => {
                self.connections = self.host.relay_connections().map(|mut feed| {
                    let seen = feed.borrow_and_update().clone();
                    Connections { feed, seen }
                });
                if let Some(connections) = &self.connections {
                    self.first_connected = connections
                        .seen
                        .keys()
                        .map(|relay| transport_nostr::canonical_relay(relay))
                        .collect();
                }
                return;
            }
        };
        if !moved.is_empty() {
            self.reconnected().extend(moved);
        }
    }

    /// Let each cooling relay `survey` met that has served a live REQ since its
    /// last attempt failed be tried again soon, and wait to hear from the rest
    /// (mdk#4908). Every attempt restarts the wait, whatever its outcome, and
    /// settles as any other, so a relay that serves live events but no history
    /// is tried no more often than [`policy::RUNNER_HEARD_RETRY_SECS`] allows.
    fn note_heard_relays(&mut self, survey: &select::Survey) {
        if self.heard.is_none() {
            self.heard = self.host.relays_heard().map(|feed| Heard {
                feed,
                silent: BTreeMap::new(),
            });
        }
        let Some(heard) = self.heard.as_mut() else {
            self.memory
                .note_heard(&BTreeMap::new(), &BTreeMap::new(), 0);
            return;
        };
        heard.silent = self.memory.note_heard(
            &survey.unreachable_at,
            &heard.latest(),
            self.policy.heard_retry_seconds,
        );
    }

    /// Add to the reconnects each relay that had connected by the first look
    /// and that `survey`, the first to meet it, finds cooling: an earlier
    /// session stored that cooldown, and this one's connection earns the one
    /// probe a reconnect would (mdk#4908). A relay met without a cooldown is
    /// done, so one that starts later in the session waits as before. Returns
    /// whether it added any.
    fn note_stored_cooldowns(&mut self, survey: &select::Survey) -> bool {
        if self.first_connected.is_empty() {
            return false;
        }
        let mut cooling = BTreeSet::new();
        for candidate in survey.candidates.iter().chain(&survey.rechecks) {
            if self.first_connected.remove(&candidate.key.relay)
                && candidate.relay_cooldown.is_some()
            {
                cooling.insert(candidate.key.relay.clone());
            }
        }
        let added = !cooling.is_empty();
        self.reconnected().extend(cooling);
        added
    }

    /// When an idle task wakes: at `next_due`, or sooner while a reconnect
    /// for a relay not currently in flight waits to be recorded, on the
    /// local-failure backoff. Its relay's units may all be cooling or broken,
    /// waiting for exactly that write.
    fn retry_reconnects_by_excluding(
        &self,
        in_flight_relays: &BTreeSet<String>,
        next_due: Option<u64>,
    ) -> Option<u64> {
        if self
            .reconnected()
            .iter()
            .all(|relay| in_flight_relays.contains(relay))
        {
            return next_due;
        }
        let retry = self.host.now_seconds().saturating_add(
            self.policy
                .local_failure_backoff_seconds(self.reconnect_failures),
        );
        Some(next_due.map_or(retry, |due| due.min(retry)))
    }

    fn reconnected(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.signals
            .reconnected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The account breaker: a cap pauses the runner until the window rolls,
    /// and changes no unit. Each pause is reported once, as a bug signal: a
    /// warning, the process count, and an audit row with the hour's usage
    /// read in a worker turn. A failed turn loses only the row. Returns an
    /// early exit if the runner stopped.
    async fn report_pause(&mut self, paused_until: Option<u64>, now: u64) -> Option<PrepareExit> {
        let Some(until) = paused_until else {
            self.reported_pause = None;
            return None;
        };
        if self.reported_pause == Some(until) {
            return None;
        }
        self.reported_pause = Some(until);
        let pauses = ACCOUNT_PAUSES
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let paused_for_secs = until.saturating_sub(now);
        tracing::warn!(
            target: TARGET,
            method = "account_breaker",
            paused_for_seconds = paused_for_secs,
            "recovery paused at the account's hourly cap"
        );
        let unit = self.policy.unit;
        let recorded = self
            .host
            .turn(move |turn| {
                let usage = turn.app.recovery_account_usage(turn.now)?;
                let cap = match (
                    usage.attempts >= unit.max_attempts_per_hour,
                    usage.event_bytes >= unit.max_event_bytes_per_hour,
                ) {
                    (true, true) => RecoveryRunnerCap::Both,
                    (true, false) => RecoveryRunnerCap::Attempts,
                    (false, true) => RecoveryRunnerCap::EventBytes,
                    // A refund since the survey lifted the pause already.
                    (false, false) => return Ok(()),
                };
                (turn.audit)(
                    None,
                    AuditEventKind::RecoveryRunnerPaused {
                        cap,
                        attempts: usage.attempts,
                        event_bytes: usage.event_bytes,
                        paused_for_secs,
                        pauses,
                        late_findings: LATE_FINDINGS.load(Ordering::Relaxed),
                    },
                );
                Ok::<_, StorageError>(())
            })
            .await;
        match recorded {
            None => Some(PrepareExit::Stopped),
            Some(Err(error)) => {
                log_failure("account_breaker", error);
                None
            }
            Some(Ok(())) => None,
        }
    }
}

/// What `route` asks relays for: its group's `#h`, or the account inbox's
/// gift wraps by `inbox`, the account's key.
fn fetch_route(route: &TransportReconciliationRoute, inbox: [u8; 32]) -> SweepRoute {
    match route {
        TransportReconciliationRoute::Group(nostr_group_id) => SweepRoute::Group {
            nostr_group_id: *nostr_group_id,
        },
        TransportReconciliationRoute::Inbox => SweepRoute::Inbox { pubkey: inbox },
    }
}

fn recovery_caps(caps: RelayCaps) -> RecoveryRelayCaps {
    RecoveryRelayCaps {
        max_limit: caps.max_limit,
        negentropy: caps.negentropy,
    }
}

/// The earlier of two optional due times.
fn sooner(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (due, None) | (None, due) => due,
    }
}

async fn sleep_for(duration: Option<Duration>) {
    match duration {
        Some(duration) => tokio::time::sleep(duration).await,
        None => std::future::pending().await,
    }
}

/// Milliseconds since `started`, for an audit row.
fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Once `pass` ends; never without one.
async fn pass_end(pass: Option<&PassBound>) {
    match pass {
        Some(pass) => pass.reached().await,
        None => std::future::pending().await,
    }
}

fn outcome_label(outcome: RecoveryUnitOutcome) -> &'static str {
    match outcome {
        RecoveryUnitOutcome::Advanced => "advanced",
        RecoveryUnitOutcome::NothingOwed => "nothing_owed",
        RecoveryUnitOutcome::NoProgress => "no_progress",
        RecoveryUnitOutcome::Narrowed => "narrowed",
        RecoveryUnitOutcome::Unreachable => "unreachable",
        RecoveryUnitOutcome::RateLimited => "rate_limited",
        RecoveryUnitOutcome::Refused => "refused",
        RecoveryUnitOutcome::Unanswered => "unanswered",
        RecoveryUnitOutcome::LocalFailure => "local_failure",
    }
}

fn break_reason_label(reason: storage_sqlite::RecoveryUnitBreak) -> &'static str {
    match reason {
        storage_sqlite::RecoveryUnitBreak::NoProgress => "no_progress",
        storage_sqlite::RecoveryUnitBreak::Refused => "refused",
    }
}

fn emit_settlement_escalation(
    method: &'static str,
    recheck: bool,
    escalation: SettlementEscalation,
) {
    let Some(outcome) = escalation.outcome else {
        return;
    };
    if let Some(cooldown) = escalation.cooldown {
        tracing::warn!(
            target: TARGET,
            method = method,
            recheck,
            outcome = outcome_label(outcome),
            cooldown_step = cooldown.cooldown_step,
            unreachable_streak = cooldown.unreachable_streak,
            cooldown_seconds = cooldown.cooldown_seconds,
            "relay entered or escalated persistent recovery cooldown"
        );
    }
    if let Some(reason) = escalation.unit_broken {
        tracing::warn!(
            target: TARGET,
            method = method,
            outcome = outcome_label(outcome),
            break_reason = break_reason_label(reason),
            "recovery unit broke after persistent relay failure"
        );
    }
    if let Some((reason, failed_probes)) = escalation.probes_exhausted {
        tracing::warn!(
            target: TARGET,
            method = method,
            outcome = outcome_label(outcome),
            break_reason = break_reason_label(reason),
            failed_probes,
            "broken recovery unit exhausted timed probes"
        );
    }
}

fn log_failure(method: &'static str, error: StorageError) {
    tracing::warn!(
        target: TARGET,
        method = method,
        error_kind = AppError::from(error).privacy_safe_kind(),
        "recovery runner turn failed"
    );
}

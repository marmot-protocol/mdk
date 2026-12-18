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
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "parts of the runner are reachable only from its tests"
    )
)]

mod admission;
pub(crate) mod audit;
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
use transport_nostr_adapter::compare::CompareRelay;
use transport_nostr_adapter::sweep::{RelayCaps, SweepEnd, SweepRelay, SweepRoute};

pub(crate) use admission::{Admission, Admitted, LiveCount, LiveFence};
pub(crate) use policy::{RecoveryRunnerPolicy, WakeScope};
pub(crate) use tails::LiveTailRead;

/// Shared empty route set for non-survey `DebtTurn`s (such as per-lane begin
/// turns and repair window verdicts) that do not inspect held live frames.
pub(super) static EMPTY_ROUTES: BTreeSet<TransportReconciliationRoute> = BTreeSet::new();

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
    pub(crate) live_held_frames: &'a BTreeSet<TransportReconciliationRoute>,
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

    /// Run a full survey/housekeeping `turn` on the worker: prepares route
    /// changes, rejoins, retention pruning, epoch-gap handoffs, and due probes,
    /// reads live tails and live counts ([`AppClient::recovery_runner_live_state`](crate::client::AppClient)),
    /// runs `turn`, and pushes updated live fences. Preparation errors are
    /// returned without calling `turn`, through the same local-failure handling
    /// as its storage reads. `None` means stopped.
    async fn debt_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static;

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
    /// worker is gone; an error is its privacy-safe kind.
    async fn admit_staged(
        &self,
        deliveries: Vec<TransportDelivery>,
    ) -> Option<Vec<Result<Admitted, &'static str>>>;

    /// Unix seconds.
    fn now_seconds(&self) -> u64;

    /// The account relay pool's connection generations, by relay
    /// (`NostrSdkRelayClient::relay_connections`): a relay whose generation
    /// moves has connected again. `None` while the account has no pool.
    fn relay_connections(&self) -> Option<watch::Receiver<BTreeMap<String, u64>>> {
        None
    }
    /// Whether the account's relay plane has begun shutting down. Its
    /// teardown drops the requests in flight, which then read as unreachable
    /// relays, and it runs alongside the worker's runner stop.
    fn transport_stopping(&self) -> bool {
        false
    }
    /// The routes the last survey found still catching up, for the account's
    /// recovery status. Called after every survey; the host keeps the last.
    fn surveyed(&self, catching_up: BTreeSet<TransportReconciliationRoute>);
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
    pub(crate) key: UnitKey,
    pub(crate) best_effort: bool,
    pub(crate) outcome: RecoveryUnitOutcome,
    /// A re-check quantum rather than debt.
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RecoveryRunnerCounts {
    pub(crate) account_pauses: u64,
    pub(crate) late_findings: u64,
}

pub(crate) fn recovery_runner_counts() -> RecoveryRunnerCounts {
    RecoveryRunnerCounts {
        account_pauses: ACCOUNT_PAUSES.load(Ordering::Relaxed),
        late_findings: LATE_FINDINGS.load(Ordering::Relaxed),
    }
}

/// Wake signals other than the coalescing watch, and the runner's aggregate
/// counts.
struct Signals {
    /// Relays that reconnected since the runner last looked.
    reconnected: Mutex<BTreeSet<String>>,
    /// Events re-checks found inside ranges already covered by this runner.
    /// The process total is [`recovery_runner_counts`].
    late_findings: AtomicU64,
    /// Generation counter incremented on genuine `ConnectivityRestored` edges
    /// so the runner clears per-spell reconnect-probe memory across relays.
    connectivity_restored: Arc<AtomicU64>,
    /// Generation counter incremented only by explicit
    /// [`RecoveryRunnerHandle::bump`] calls so routine non-window wakes (live
    /// EOSE fence tickets, single-relay reconnects, route changes) wake the
    /// runner without wiping unrelated tail-less units' proved background
    /// windows.
    renew_windows: AtomicU64,
}

impl Signals {
    fn new(connectivity_restored: Arc<AtomicU64>) -> Self {
        Self {
            reconnected: Mutex::default(),
            late_findings: AtomicU64::new(0),
            connectivity_restored,
            renew_windows: AtomicU64::new(0),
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
        Self {
            deadline: Instant::now() + budget,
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

/// One explicit request a spawned runner owes a caller, served between its
/// own steps.
enum Request {
    Pass {
        bound: PassBound,
        reply: oneshot::Sender<PassReport>,
    },
    Repair {
        bound: PassBound,
        reply: oneshot::Sender<RepairEnd>,
    },
}

/// Requests a spawned runner holds before it serves them.
const PASS_REQUESTS: usize = 4;

/// The caller's side of a runner: wake it, steer it, ask it for a pass, stop
/// it.
#[derive(Clone)]
pub(crate) struct RecoveryRunnerHandle {
    wake: watch::Sender<u64>,
    hints: watch::Sender<PriorityHints>,
    passes: mpsc::Sender<Request>,
    signals: Arc<Signals>,
    cancel: CancellationToken,
}

impl RecoveryRunnerHandle {
    /// Explicit external wake: renews background windows and wakes the runner
    /// to re-read the ledger. Coalesces.
    pub(crate) fn bump(&self) {
        self.signals.renew_windows.fetch_add(1, Ordering::Release);
        self.wake_only();
    }

    fn wake_only(&self) {
        self.wake
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    /// Replace the priority hints and wake the runner.
    pub(crate) fn set_hints(&self, hints: PriorityHints) {
        self.hints.send_replace(hints);
    }

    /// The relay plane reconnected `relay`: its cooldown ends, its caps are
    /// read again, and the next selection reads fresh tails. Only `relay`'s
    /// own background windows renew (in `record_reconnected_relay`).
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

    /// Events re-checks have found inside ranges already covered, since the
    /// runner was built. An aggregate count, privacy-safe.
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
    /// The account breaker's pause last reported, so each pause logs once.
    reported_pause: Option<u64>,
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
    /// Last observed `Signals::connectivity_restored` generation.
    seen_connectivity_restored: u64,
    /// Last observed `Signals::renew_windows` generation.
    seen_renew_windows: u64,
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
    mark_served: bool,
}

enum LaneResult {
    Ran {
        primary: QuantumSummary,
        settled: Vec<SettledUnit>,
    },
    Raced(Candidate),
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
    probe_since: Option<u64>,
    connectivity_gen: u64,
}

/// Active background lanes' relay URLs and refcounted group keys.
#[derive(Default)]
struct InFlightLanes {
    relays: BTreeSet<String>,
    groups: BTreeMap<Vec<u8>, usize>,
}

impl InFlightLanes {
    fn insert(&mut self, meta: &LaneMeta) {
        debug_assert!(!self.relays.contains(&meta.relay));
        self.relays.insert(meta.relay.clone());
        for group in &meta.groups {
            *self.groups.entry(group.clone()).or_default() += 1;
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
    }

    fn clear(&mut self) {
        self.relays.clear();
        self.groups.clear();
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
            result,
        }
    }

    fn stopped(meta: LaneMeta) -> Self {
        Self::new(meta, LaneResult::Stopped)
    }

    fn idle(meta: LaneMeta) -> Self {
        Self::new(meta, LaneResult::Idle)
    }

    fn raced(meta: LaneMeta, candidate: Candidate) -> Self {
        Self::new(meta, LaneResult::Raced(candidate))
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
            key: first.candidate.key.clone(),
            best_effort: first.candidate.best_effort,
            outcome: first.outcome,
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
                mark_served: false,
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
    compares: bool,
    pass: Option<PassBound>,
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
}

/// Early exit from pick preparation (reconnects, admission, or survey) and
/// background lane planning.
pub(super) enum PrepareExit {
    Stopped,
    Idle { next_due: Option<u64> },
}

impl PrepareExit {
    fn into_step(self) -> Step {
        match self {
            Self::Stopped => Step::Stopped,
            Self::Idle { next_due } => Step::Idle { next_due },
        }
    }
}

struct PreparedPick {
    survey: select::Survey,
    hints: PriorityHints,
    admission_due: Option<u64>,
    now: u64,
}

async fn bounded_cancel<T>(
    cancel: &CancellationToken,
    pass: Option<&PassBound>,
    read: impl Future<Output = T>,
) -> Result<T, BoundedEnd> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(BoundedEnd::Stopped),
        () = pass_end(pass) => Err(BoundedEnd::PassEnded),
        value = read => Ok(value),
    }
}

/// Run a network quantum future under a child token cancelled when `pass` ends,
/// allowing the quantum to interrupt and report its metered bytes cleanly.
async fn run_preemptible<T, F>(
    cancel: &CancellationToken,
    pass: Option<&PassBound>,
    run: impl FnOnce(CancellationToken) -> F,
) -> T
where
    F: Future<Output = T>,
{
    let preempt = cancel.child_token();
    let future = run(preempt.clone());
    tokio::pin!(future);
    tokio::select! {
        ran = &mut future => ran,
        () = pass_end(pass) => {
            preempt.cancel();
            future.await
        }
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
        plan.compare.is_some(),
        |route| audit::debt_purpose(turn, route, repair, fenced),
        !plan.best_effort && audit::probing(plan.prior.as_ref()),
        &plan.ranges,
    )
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
    settled: &StorageResult<(RecoveryUnitOutcome, Option<storage_sqlite::RecoveryUnit>)>,
    finish: FetchAuditFinish,
) {
    finish_settled_attempt(
        turn,
        open,
        &plan.key,
        report,
        settled.as_ref().ok().map(|(outcome, _)| *outcome),
        finish,
    );
    if let Ok((_, Some(after))) = settled {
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
        let policy = self.policy.unit;
        self.host
            .turn(move |turn| open.refund_one(&key, turn.app, &policy, turn.now))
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
        let outcome = match self
            .host
            .turn(move |turn| {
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
                            if let Err(error) = turn.app.with_savepoint(|| {
                                turn.app.charge_recovery_batch_bytes(
                                    *batch_bytes,
                                    &route_refs,
                                    turn.now,
                                )
                            }) {
                                log_failure("batch_charge_bytes", error);
                            }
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
                settled.map(|(outcome, _)| outcome)
            })
            .await
        {
            None => return LaneOutcome::stopped(meta),
            Some(Ok(outcome)) => outcome,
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
                mark_served: false,
            }],
            true,
            would_not_compare,
            batch_suppression,
        )
    }

    async fn settle_proven_batch(
        &self,
        meta: LaneMeta,
        entries: Vec<select::BegunBatchEntry>,
        audits: Vec<Option<audit::FetchAudit>>,
        batch_bytes: u64,
        staged_routes: Vec<quantum::BatchRouteStage>,
        started: Instant,
    ) -> LaneOutcome {
        let policy = self.policy;
        let open = self.open.clone();
        let batch_routes = entries.len();
        let duration_ms = elapsed_ms(started);
        let raced_counts: Vec<u64> = {
            let mut races = self.races.lock().unwrap_or_else(PoisonError::into_inner);
            entries
                .iter()
                .map(|entry| races.take(&entry.plan.key.route))
                .collect()
        };
        let Some(settled_units) = self
            .host
            .turn(move |turn| {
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
                                .map(|(entry, stage)| (&entry.plan.key.route, stage.fetched_bytes))
                                .collect();
                            match turn.app.with_savepoint(|| {
                                turn.app.charge_recovery_batch_bytes(
                                    batch_bytes,
                                    &route_refs,
                                    turn.now,
                                )
                            }) {
                                Ok(()) => true,
                                Err(error) => {
                                    log_failure("batch_charge_bytes", error);
                                    false
                                }
                            }
                        } else {
                            true
                        };
                        let mut outcomes = Vec::with_capacity(entries.len());
                        for (entry, staged_input) in entries.iter().zip(&staged_routes) {
                            let res = turn.app.with_savepoint(|| {
                                quantum::stage_and_settle_batch_route(
                                    turn,
                                    &entry.plan,
                                    staged_input,
                                    batch_bytes_charged,
                                    &policy,
                                )
                            });
                            outcomes.push(res);
                        }
                        Ok::<_, StorageError>(outcomes)
                    })
                };
                let fallback_for =
                    |staged_input: &quantum::BatchRouteStage| quantum::QuantumReport {
                        end: SweepEnd::SinkFailed,
                        requests: 1,
                        answers: 1,
                        rate_limited: false,
                        unstaged_bytes: 0,
                        fetched_bytes: staged_input.fetched_bytes,
                        newly_covered_seconds: 0,
                        proved_seconds: staged_input.proved_seconds,
                        proved_events: staged_input.proved_events,
                        events_fetched: staged_input.events_fetched,
                        events_staged: 0,
                        delta: staged_input.delta,
                        observed_cap: staged_input.observed_cap,
                        stop: Some(quantum::SinkStop::Local),
                    };
                let mut results = Vec::with_capacity(entries.len());
                match batch_outcomes {
                    Ok(outcomes) => {
                        for (index, ((((entry, staged_input), fetch_audit), raced), res)) in entries
                            .into_iter()
                            .zip(staged_routes)
                            .zip(audits)
                            .zip(raced_counts)
                            .zip(outcomes)
                            .enumerate()
                        {
                            match res {
                                Ok((report, outcome, after)) => {
                                    finish_settled_debt(
                                        turn,
                                        &open,
                                        &entry.plan,
                                        entry.candidate.group_id.as_deref(),
                                        &report,
                                        &Ok((outcome, after)),
                                        FetchAuditFinish {
                                            audit: fetch_audit,
                                            end: audit::sweep_end(report.end),
                                            duration_ms,
                                            late_findings: 0,
                                            raced,
                                        },
                                    );
                                    results.push(SettledUnit {
                                        candidate: entry.candidate,
                                        report: Some(report),
                                        outcome,
                                        recheck_moved: false,
                                        mark_served: index > 0,
                                    });
                                }
                                Err(error) => {
                                    log_failure("batch_settle", error);
                                    let fallback_report = fallback_for(&staged_input);
                                    finish_settled_attempt(
                                        turn,
                                        &open,
                                        &entry.plan.key,
                                        &fallback_report,
                                        None,
                                        FetchAuditFinish {
                                            audit: fetch_audit,
                                            end: audit::sweep_end(SweepEnd::SinkFailed),
                                            duration_ms,
                                            late_findings: 0,
                                            raced,
                                        },
                                    );
                                    results.push(SettledUnit {
                                        candidate: entry.candidate,
                                        report: None,
                                        outcome: RecoveryUnitOutcome::LocalFailure,
                                        recheck_moved: false,
                                        mark_served: index > 0,
                                    });
                                }
                            }
                        }
                    }
                    Err(error) => {
                        log_failure("batch_settle", error);
                        for (index, (((entry, staged_input), fetch_audit), raced)) in entries
                            .into_iter()
                            .zip(staged_routes)
                            .zip(audits)
                            .zip(raced_counts)
                            .enumerate()
                        {
                            let fallback_report = fallback_for(&staged_input);
                            finish_settled_attempt(
                                turn,
                                &open,
                                &entry.plan.key,
                                &fallback_report,
                                None,
                                FetchAuditFinish {
                                    audit: fetch_audit,
                                    end: audit::sweep_end(SweepEnd::SinkFailed),
                                    duration_ms,
                                    late_findings: 0,
                                    raced,
                                },
                            );
                            results.push(SettledUnit {
                                candidate: entry.candidate,
                                report: None,
                                outcome: RecoveryUnitOutcome::LocalFailure,
                                recheck_moved: false,
                                mark_served: index > 0,
                            });
                        }
                    }
                }
                results
            })
            .await
        else {
            return LaneOutcome::stopped(meta);
        };
        let outcome = LaneOutcome::ran_units(
            meta,
            settled_units,
            true,
            false,
            quantum::BatchSuppression::None,
        );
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

    async fn execute(self, req: LaneRequest) -> LaneOutcome {
        let meta = req.meta.clone();
        // Fetch NIP-11 relay caps BEFORE acquiring a scarce process-wide
        // RecoveryCreditPool permit so a slow/stalled HTTP fetch never holds a
        // recovery credit across accounts or other relay lanes.
        let caps = match bounded_cancel(
            &req.cancel,
            req.pass.as_ref(),
            self.host.relay_caps(&meta.relay),
        )
        .await
        {
            Ok(caps) => caps,
            Err(BoundedEnd::Stopped) => return LaneOutcome::stopped(meta),
            Err(BoundedEnd::PassEnded) => return LaneOutcome::idle(meta),
        };

        let credit = match bounded_cancel(
            &req.cancel,
            req.pass.as_ref(),
            recovery_credits::acquire_recovery_credit(&self.credits),
        )
        .await
        {
            Ok(credit) => credit,
            Err(BoundedEnd::Stopped) => return LaneOutcome::stopped(meta),
            Err(BoundedEnd::PassEnded) => return LaneOutcome::idle(meta),
        };

        let outcome = if req.work.primary.recheck {
            self.run_recheck(req, caps).await
        } else {
            self.run_debt(req, caps).await
        };
        drop(credit);
        outcome
    }

    async fn execute_single_debt_plan(
        &self,
        meta: LaneMeta,
        candidate: Candidate,
        plan: select::SweepPlan,
        fetch_audit: Option<audit::FetchAudit>,
        pass: Option<&PassBound>,
        cancel: &CancellationToken,
    ) -> LaneOutcome {
        let policy = self.policy;
        let best_effort = candidate.best_effort;
        let started = Instant::now();
        let deadline = started + policy.quantum;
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
        let (report, facts) = run_preemptible(cancel, pass, |preempt| {
            let host = &*self.host;
            let plan = &plan;
            async move {
                match &plan.compare {
                    Some(compared) => {
                        let (report, facts) =
                            compare::run(host, compared, deadline, &preempt, &policy).await;
                        (report, Some(facts))
                    }
                    None => {
                        let report = quantum::run(host, plan, deadline, &preempt, &policy).await;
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
        let requests = report.requests;
        let answers = report.answers;
        let newly_covered_seconds = report.newly_covered_seconds;
        let proved_events = report.proved_events;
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
                requests,
                answers,
                newly_covered_seconds,
                proved_events,
            );
        }
        lane_outcome
    }

    async fn run_debt(&self, req: LaneRequest, caps: Option<RelayCaps>) -> LaneOutcome {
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
        let begun = match self
            .begin_turn(req.pass.as_ref(), move |turn, admission| {
                let begun = select::begin_batch(
                    turn,
                    admission,
                    &primary_for_turn,
                    &peers_for_turn,
                    caps,
                    compares,
                    &policy,
                    probe_since,
                )?;
                let Some(begun) = begun else {
                    return Ok(None);
                };
                match begun {
                    BegunBatch::Single(plan) => {
                        let fetch_audit = track_begun_debt(turn, &open, &plan, repair, fenced);
                        Ok(Some(BegunBatchWithAudit::Single(
                            plan,
                            Box::new(fetch_audit),
                        )))
                    }
                    BegunBatch::Batch {
                        entries,
                        query_since,
                        query_until,
                    } => {
                        let audits = entries
                            .iter()
                            .map(|entry| track_begun_debt(turn, &open, &entry.plan, repair, fenced))
                            .collect();
                        Ok(Some(BegunBatchWithAudit::Batch {
                            entries,
                            audits,
                            query_since,
                            query_until,
                        }))
                    }
                }
            })
            .await
        {
            None => return LaneOutcome::stopped(meta),
            Some(Ok(Some(begun))) => begun,
            Some(Ok(None)) => return LaneOutcome::raced(meta, primary),
            Some(Err(error)) => {
                let peer_keys: Vec<UnitKey> = peers.into_iter().map(|peer| peer.key).collect();
                return self
                    .handle_begin_failure("begin_batch", error, meta, primary, &peer_keys)
                    .await;
            }
        };

        let (mut entries, mut audits, query_since, query_until) = match begun {
            BegunBatchWithAudit::Single(plan, fetch_audit) => {
                return self
                    .execute_single_debt_plan(
                        meta,
                        primary,
                        *plan,
                        *fetch_audit,
                        req.pass.as_ref(),
                        &req.cancel,
                    )
                    .await;
            }
            BegunBatchWithAudit::Batch {
                entries,
                audits,
                query_since,
                query_until,
            } => (entries, audits, query_since, query_until),
        };

        let started = Instant::now();
        let deadline = started + policy.quantum;
        tracing::debug!(
            target: TARGET,
            method = "batch_attempt_started",
            routes = entries.len(),
        );

        let execution = run_preemptible(&req.cancel, req.pass.as_ref(), |preempt| {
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
        })
        .await;

        let (primary_entry, primary_audit, peer_keys, report, batch_suppression, batch_charge) =
            match execution {
                quantum::BatchExecution::Proven {
                    batch_bytes,
                    routes: staged_routes,
                } => {
                    return self
                        .settle_proven_batch(
                            meta,
                            entries,
                            audits,
                            batch_bytes,
                            staged_routes,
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
                    // remaining quantum deadline.
                    let mut report =
                        run_preemptible(&req.cancel, req.pass.as_ref(), |preempt| {
                            let plan = &primary_entry.plan;
                            async move {
                                quantum::run(&*self.host, plan, deadline, &preempt, &policy).await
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
                        rate_limited,
                        unstaged_bytes: 0,
                        fetched_bytes: 0,
                        newly_covered_seconds: 0,
                        proved_seconds: 0,
                        proved_events: 0,
                        events_fetched: 0,
                        events_staged: 0,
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

    async fn run_recheck(&self, req: LaneRequest, caps: Option<RelayCaps>) -> LaneOutcome {
        let policy = self.policy;
        let meta = req.meta;
        let candidate = req.work.primary;
        let key = candidate.key.clone();
        let probe_since = meta.probe_since;
        let open = self.open.clone();
        let (plan, fetch_audit) = match self
            .begin_turn(req.pass.as_ref(), move |turn, admission| {
                let plan = recheck::begin(turn, admission, &key, caps, &policy, probe_since);
                if let Ok(Some(plan)) = &plan {
                    open.begun(&plan.compare.key, AttemptKind::Recheck);
                }
                Ok(plan?.map(|plan| {
                    let fetch_audit = build_fetch_audit(
                        turn,
                        &key,
                        false,
                        true,
                        |_| marmot_forensics::RecoveryRunnerPurpose::Recheck,
                        false,
                        &plan.compare.ranges,
                    );
                    (plan, fetch_audit)
                }))
            })
            .await
        {
            None => return LaneOutcome::stopped(meta),
            Some(Ok(Some(begun))) => begun,
            Some(Ok(None)) => return LaneOutcome::raced(meta, candidate),
            Some(Err(error)) => {
                return self
                    .handle_begin_failure("recheck_begin", error, meta, candidate, &[])
                    .await;
            }
        };

        let started = Instant::now();
        let deadline = started + policy.quantum;
        let ranges = plan.compare.ranges.len();
        tracing::debug!(
            target: TARGET,
            method = "attempt_started",
            recheck = true,
            best_effort = false,
            ranges
        );

        let (report, facts) = run_preemptible(&req.cancel, req.pass.as_ref(), |preempt| {
            let compare = &plan.compare;
            async move { compare::run(&*self.host, compare, deadline, &preempt, &policy).await }
        })
        .await;
        let report = preempted_by_transport_stop(&*self.host, report);
        let would_not_compare = compare::would_not_compare(&plan.compare, facts.end);
        let open = self.open.clone();
        let raced = self.take_raced(&candidate.key.route);
        let duration_ms = elapsed_ms(started);
        let settled = match self
            .host
            .turn(move |turn| {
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
            Some(Ok(settled)) => settled,
            Some(Err(error)) => {
                log_failure("recheck_settle", error);
                recheck::RecheckSettled {
                    outcome: RecoveryUnitOutcome::LocalFailure,
                    complete: false,
                    moved: false,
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
                mark_served: false,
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
        query_since: u64,
        query_until: u64,
    },
}

impl<H: RunnerHost> RecoveryRunner<H> {
    pub(crate) fn new(
        host: Arc<H>,
        policy: RecoveryRunnerPolicy,
        credits: Arc<RecoveryCreditPool>,
    ) -> (Self, RecoveryRunnerHandle) {
        Self::waking_on(host, policy, credits, watch::channel(0).0)
    }

    /// As [`Self::new`], also woken by every bump of `wake`: the account's
    /// chokepoints bump the sender its routing holds, whoever owns the runner.
    pub(crate) fn waking_on(
        host: Arc<H>,
        policy: RecoveryRunnerPolicy,
        credits: Arc<RecoveryCreditPool>,
        wake: watch::Sender<u64>,
    ) -> (Self, RecoveryRunnerHandle) {
        Self::waking_on_with_connectivity(host, policy, credits, wake, Arc::new(AtomicU64::new(0)))
    }

    /// As [`Self::waking_on`], also observing `connectivity_restored` so
    /// `AppClient::note_connectivity_restored` refreshes per-spell
    /// reconnect-probe allowance across relays.
    pub(crate) fn waking_on_with_connectivity(
        host: Arc<H>,
        policy: RecoveryRunnerPolicy,
        credits: Arc<RecoveryCreditPool>,
        wake: watch::Sender<u64>,
        connectivity_restored: Arc<AtomicU64>,
    ) -> (Self, RecoveryRunnerHandle) {
        let (hints_tx, hints) = watch::channel(PriorityHints::default());
        let (passes_tx, passes) = mpsc::channel(PASS_REQUESTS);
        let seen_connectivity_restored = connectivity_restored.load(Ordering::Acquire);
        let signals = Arc::new(Signals::new(connectivity_restored));
        let cancel = CancellationToken::new();
        let runner = Self {
            host,
            policy,
            credits,
            signals: signals.clone(),
            windows: BTreeMap::new(),
            windows_uncover_mark: None,
            wake: wake.subscribe(),
            hints,
            seen_hints: PriorityHints::default(),
            passes,
            cancel: cancel.clone(),
            memory: Memory::default(),
            admission: admission::Memory::default(),
            survey_failures: 0,
            reconnect_failures: 0,
            connections: None,
            reported_pause: None,
            open: OpenAttempts::default(),
            races: Arc::default(),
            unwritten_races: Arc::default(),
            suspended: Arc::default(),
            seen_connectivity_restored,
            seen_renew_windows: 0,
        };
        let handle = RecoveryRunnerHandle {
            wake,
            hints: hints_tx,
            passes: passes_tx,
            signals,
            cancel,
        };
        (runner, handle)
    }

    /// The attempts it has begun and not settled, for its owner to refund
    /// once it has stopped ([`OpenAttempts::refund`]).
    pub(crate) fn open_attempts(&self) -> OpenAttempts {
        self.open.clone()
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
        }
    }

    fn build_lane_request(
        &self,
        work: PickedWork,
        fenced: bool,
        pass: Option<PassBound>,
        cancel: CancellationToken,
    ) -> LaneRequest {
        let compares = self.memory.compares(&work.primary.key.relay);
        let probe_since = self.memory.probe_since(&work.primary);
        let groups: Vec<Vec<u8>> = std::iter::once(&work.primary)
            .chain(&work.batch_peers)
            .filter_map(select::route_group_key)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let meta = LaneMeta {
            relay: work.primary.key.relay.clone(),
            groups,
            probe_since,
            connectivity_gen: self.seen_connectivity_restored,
        };
        LaneRequest {
            meta,
            work,
            fenced,
            compares,
            pass,
            cancel,
        }
    }

    fn apply_lane_outcome(&mut self, outcome: LaneOutcome) -> Step {
        if outcome.would_not_compare {
            self.memory.would_not_compare(&outcome.meta.relay);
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
            quantum::BatchSuppression::Units(keys) => {
                let now = self.host.now_seconds();
                self.memory.suppress_batch_units(
                    keys,
                    now.saturating_add(select::BATCH_SATURATION_COOLDOWN_SECS),
                );
            }
        }
        if outcome.probe_spent && outcome.meta.connectivity_gen == self.seen_connectivity_restored {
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
                    if let Some(report) = &unit.report {
                        self.refresh_staged_group(&unit.candidate, report);
                    }
                    if unit.mark_served {
                        self.memory.mark_served(unit.candidate.key.clone());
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
                        RecoveryUnitOutcome::Advanced | RecoveryUnitOutcome::NoProgress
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
    ) -> bool {
        self.drain_lanes(lanes, in_flight, lane_cancel).await;
        if self.cancel.is_cancelled() {
            return true;
        }
        *lane_cancel = self.cancel.child_token();
        self.serve(request).await;
        self.windows.clear();
        self.windows_uncover_mark = None;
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
        let max_lanes = self.policy.max_concurrent_relay_lanes.max(1);

        loop {
            if let Ok(request) = self.passes.try_recv() {
                if self
                    .serve_request(request, &mut lanes, &mut in_flight, &mut lane_cancel)
                    .await
                {
                    break;
                }
                continue;
            }
            if self.cancel.is_cancelled() {
                break;
            }

            let next_due = if lanes.len() < max_lanes {
                match self
                    .plan_background_lanes(&mut lanes, &mut in_flight, &lane_cancel)
                    .await
                {
                    PrepareExit::Stopped => break,
                    PrepareExit::Idle { next_due } => {
                        self.retry_reconnects_by_excluding(&in_flight.relays, next_due)
                    }
                }
            } else {
                None
            };

            let sleep = if lanes.len() < max_lanes {
                next_due.map(|at| {
                    Duration::from_secs(at.saturating_sub(self.host.now_seconds()))
                        .min(policy::RUNNER_MAX_IDLE_SLEEP)
                })
            } else {
                None
            };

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
                        .serve_request(request, &mut lanes, &mut in_flight, &mut lane_cancel)
                        .await
                    {
                        break;
                    }
                }
                changed = self.wake.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
                changed = self.hints.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
                () = Connections::published(&mut self.connections) => {}
                () = sleep_for(sleep) => {}
            }
        }
        self.drain_lanes(&mut lanes, &mut in_flight, &lane_cancel)
            .await;
        tracing::debug!(target: TARGET, method = "run", "recovery runner stopped");
    }

    /// Unified pick prelude shared by both background multi-lane planning and
    /// foreground single-step passes: clears wake/hint watches (in background
    /// mode), observes connectivity restorations and pool reconnects (keeping
    /// active background lanes draining while awaiting NIP-11 caps), then runs
    /// admission and the survey turn.
    async fn prepare_pick(
        &mut self,
        pass: Option<&PassBound>,
        active: Option<(&mut JoinSet<LaneOutcome>, &mut InFlightLanes)>,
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
        self.take_reconnects_with_lanes(pass, active).await?;
        self.survey_for_pick(pass).await
    }

    /// Shared survey preparation for both background multi-lane planning and
    /// foreground single-step passes: drains admission, runs the survey debt
    /// turn (races, suspensions, epoch-gap visits, unit survey), reports any
    /// account pause, merges priority hints, and enforces [`WakeScope`].
    async fn survey_for_pick(
        &mut self,
        pass: Option<&PassBound>,
    ) -> Result<PreparedPick, PrepareExit> {
        let admission::Drained {
            due: admission_due,
            stalled,
        } = self.admit(pass).await?;
        let policy = self.policy;
        let suspended = Arc::clone(&self.suspended);
        let races = Arc::clone(&self.unwritten_races);
        let background = pass.is_none();
        let wake_scope = self.policy.effective_wake_scope(pass);
        let allow_epoch_gap = wake_scope == WakeScope::AllDebt;
        let local_holds =
            background.then(|| self.memory.active_local_holds(self.host.now_seconds()));
        let mut windows = self.windows.clone();
        let mut uncover_mark = self.windows_uncover_mark;
        let (mut survey, epoch_gap_due, windows, uncover_mark) = match self
            .debt_turn(pass, move |turn, admission| {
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
                let given_up_groups = admission.given_up_groups()?;
                let mut survey = select::survey(
                    turn,
                    &policy,
                    &stalled,
                    admission,
                    &given_up_groups,
                    local_holds
                        .as_ref()
                        .map(|local_holds| select::BackgroundSurvey {
                            visit_ends: &visits.visit_ends,
                            windows: &mut windows,
                            uncover_mark: &mut uncover_mark,
                            local_holds,
                        }),
                )?;
                survey.epoch_gap_groups = visits.active_groups;
                Ok((survey, visits.next_due, windows, uncover_mark))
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
                return Err(PrepareExit::Idle {
                    next_due: sooner(
                        Some(self.host.now_seconds().saturating_add(hold)),
                        admission_due,
                    ),
                });
            }
        };
        self.windows = windows;
        self.windows_uncover_mark = uncover_mark;
        let admission_due = sooner(admission_due, epoch_gap_due);
        self.host.surveyed(std::mem::take(&mut survey.catching_up));
        let now = self.host.now_seconds();
        if let Some(exit) = self.report_pause(survey.paused_until, now).await {
            return Err(exit);
        }
        let mut hints = self.hints.borrow().clone();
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
        Ok(PreparedPick {
            survey,
            hints,
            admission_due,
            now,
        })
    }

    async fn plan_background_lanes(
        &mut self,
        lanes: &mut JoinSet<LaneOutcome>,
        in_flight: &mut InFlightLanes,
        lane_cancel: &CancellationToken,
    ) -> PrepareExit {
        let PreparedPick {
            survey,
            hints,
            admission_due,
            now,
        } = match self.prepare_pick(None, Some((lanes, in_flight))).await {
            Ok(prepared) => prepared,
            Err(exit) => return exit,
        };
        let available_slots = self
            .policy
            .max_concurrent_relay_lanes
            .max(1)
            .saturating_sub(lanes.len());
        if available_slots == 0 {
            return PrepareExit::Idle { next_due: None };
        }
        let in_flight_groups = in_flight.group_keys();
        let (picked, next_due) = match select::pick_many(
            survey,
            &mut self.memory,
            &hints,
            now,
            true,
            &in_flight.relays,
            &in_flight_groups,
            available_slots,
            self.policy.max_quiet_sweep_batch_routes,
        ) {
            PickMany::Units { units, next_due } => (units, sooner(next_due, admission_due)),
            PickMany::Idle { next_due } => {
                return PrepareExit::Idle {
                    next_due: sooner(next_due, admission_due),
                };
            }
        };
        for work in picked {
            let fenced = work.fenced;
            let ctx = self.lane_context();
            let req = self.build_lane_request(work, fenced, None, lane_cancel.child_token());
            in_flight.insert(&req.meta);
            lanes.spawn(ctx.execute(req));
        }
        PrepareExit::Idle { next_due }
    }

    /// One caller's explicit request on the spawned task.
    async fn serve(&mut self, request: Request) {
        match request {
            Request::Pass { bound, reply } => {
                let _ = reply.send(self.run_pass_within(&bound).await);
            }
            Request::Repair { bound, reply } => {
                let _ = reply.send(self.repair(&bound).await);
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
        self.host.debt_turn(with_repair_bound(pass, run)).await
    }

    /// One step: admit, then select, caps, credit, begin, quantum, stage, settle.
    pub(crate) async fn step(&mut self) -> Step {
        self.step_within(None, true).await
    }

    /// One explicit pass in place, as a directly owned client's `sync()` and
    /// `next_event()` will run it after the switch-over: each unit due now runs
    /// once, in the runner's order, until every one has run or `budget` is
    /// spent. A unit it does not reach keeps its debt. A quantum the budget
    /// cuts gives its request in flight up to the sweep's interrupt grace
    /// (`INTERRUPT_GRACE`) to report what it read.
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
        report
    }

    async fn step_within(&mut self, pass: Option<&PassBound>, new_round: bool) -> Step {
        let PreparedPick {
            survey,
            hints,
            admission_due,
            now,
        } = match self.prepare_pick(pass, None).await {
            Ok(prepared) => prepared,
            Err(exit) => return exit.into_step(),
        };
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
            self.policy.max_quiet_sweep_batch_routes,
        ) {
            PickMany::Units { mut units, .. } => units.pop().expect("pick_many returned non-empty"),
            PickMany::Idle { next_due } => {
                return Step::Idle {
                    next_due: sooner(next_due, admission_due),
                };
            }
        };
        let fenced = work.fenced;
        let ctx = self.lane_context();
        let req = self.build_lane_request(work, fenced, pass.cloned(), self.cancel.child_token());
        let outcome = ctx.execute(req).await;
        self.apply_lane_outcome(outcome)
    }

    /// Observe any genuine `ConnectivityRestored` edge signaled since the last
    /// step, clearing per-spell reconnect-probe memory across relays.
    fn take_connectivity_restored(&mut self) {
        let current = self.signals.connectivity_restored.load(Ordering::Acquire);
        if current != self.seen_connectivity_restored {
            self.seen_connectivity_restored = current;
            self.memory.connectivity_restored();
            self.windows.clear();
            self.windows_uncover_mark = None;
        }
    }

    /// Observe explicit `handle.bump()` renewals (all background windows) and
    /// `PriorityHints` additions (only newly opened conversation windows or
    /// newly held routes, never unrelated background groups).
    fn take_window_renewals(&mut self) {
        let current = self.signals.renew_windows.load(Ordering::Acquire);
        if current != self.seen_renew_windows {
            self.seen_renew_windows = current;
            self.windows.clear();
            self.windows_uncover_mark = None;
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
    ) -> Result<(), PrepareExit> {
        let mut relays = match active.as_ref() {
            Some((_, in_flight)) => {
                let mut guard = self.reconnected();
                let mut ready = BTreeSet::new();
                let mut busy = BTreeSet::new();
                for relay in std::mem::take(&mut *guard) {
                    if in_flight.relays.contains(&relay) {
                        busy.insert(relay);
                    } else {
                        ready.insert(relay);
                    }
                }
                *guard = busy;
                ready
            }
            None => std::mem::take(&mut *self.reconnected()),
        };
        while let Some(relay) = relays.pop_first() {
            let caps_outcome = match active.as_mut() {
                Some((lanes, in_flight)) => {
                    let host = Arc::clone(&self.host);
                    let relay_for_caps = relay.clone();
                    let read = host.relay_caps(&relay_for_caps);
                    tokio::pin!(read);
                    loop {
                        tokio::select! {
                            biased;
                            () = self.cancel.cancelled() => break Err(PrepareExit::Stopped),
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
                None => bounded_cancel(&self.cancel, pass, self.host.relay_caps(&relay))
                    .await
                    .map(|caps| caps.map(recovery_caps))
                    .map_err(|end| match end {
                        BoundedEnd::Stopped => PrepareExit::Stopped,
                        BoundedEnd::PassEnded => PrepareExit::Idle { next_due: None },
                    }),
            };
            let caps = match caps_outcome {
                Ok(caps) => caps,
                Err(exit) => {
                    relays.insert(relay);
                    self.reconnected().append(&mut relays);
                    return Err(exit);
                }
            };
            self.record_reconnected_relay(relay, caps).await?;
        }
        Ok(())
    }

    async fn record_reconnected_relay(
        &mut self,
        relay: String,
        caps: Option<RecoveryRelayCaps>,
    ) -> Result<(), PrepareExit> {
        let written = relay.clone();
        let policy = self.policy;
        let recorded = self
            .host
            .turn(move |turn| {
                let (cooldown, rearmed) = turn.app.with_transaction(|| {
                    let spell_since = turn.app.record_recovery_relay_reconnected(
                        &written,
                        &policy.unit,
                        turn.now,
                    )?;
                    let cooldown = match spell_since {
                        Some(since) => {
                            let active = turn
                                .app
                                .recovery_relay_health(&written)?
                                .and_then(|health| health.cooldown)
                                .is_some_and(|(_, until)| until > turn.now);
                            Some((since, active))
                        }
                        None => None,
                    };
                    let rearmed = if caps.is_some() {
                        Some(
                            turn.app
                                .record_recovery_relay_caps(&written, caps, turn.now)?,
                        )
                    } else {
                        None
                    };
                    Ok::<_, cgka_traits::storage::StorageError>((cooldown, rearmed))
                })?;
                if let Some(rearmed) = rearmed {
                    audit::rearmed(
                        turn.audit,
                        RecoveryRunnerChange::CapsRearmed,
                        Some(&written),
                        rearmed as u64,
                    );
                }
                Ok::<_, cgka_traits::storage::StorageError>(cooldown)
            })
            .await;
        match recorded {
            None => return Err(PrepareExit::Stopped),
            Some(Err(error)) => {
                // Retried on the local-failure backoff (`retry_reconnects_by_excluding`).
                log_failure("relay_reconnected", error);
                self.reconnect_failures = self.reconnect_failures.saturating_add(1);
                self.reconnected().insert(relay);
            }
            Some(Ok(cooldown)) => {
                self.reconnect_failures = 0;
                self.memory.relay_reconnected(&relay, cooldown);
                for units in self.windows.values_mut() {
                    units.retain(|key, _| key.relay != relay);
                }
            }
        }
        Ok(())
    }

    /// Add the relays the pool has connected again since the last look to
    /// the reconnects. The first look, once the host has a pool, only takes
    /// the generations it publishes then: a connection made before it ends
    /// no cooldown, as one made before the runner was built never did.
    fn note_reconnects(&mut self) {
        let moved = match self.connections.as_mut() {
            Some(connections) => connections.moved(),
            None => {
                self.connections = self.host.relay_connections().map(|feed| {
                    let mut connections = Connections {
                        feed,
                        seen: BTreeMap::new(),
                    };
                    connections.moved();
                    connections
                });
                return;
            }
        };
        if !moved.is_empty() {
            self.reconnected().extend(moved);
        }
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
        RecoveryUnitOutcome::Unreachable => "unreachable",
        RecoveryUnitOutcome::RateLimited => "rate_limited",
        RecoveryUnitOutcome::Refused => "refused",
        RecoveryUnitOutcome::Unanswered => "unanswered",
        RecoveryUnitOutcome::LocalFailure => "local_failure",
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

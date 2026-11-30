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
#![cfg_attr(not(test), allow(dead_code))]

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
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use cgka_traits::TransportDelivery;
use cgka_traits::storage::{StorageError, StorageResult};
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use marmot_forensics::{AuditEventKind, RecoveryRunnerCap, RecoveryRunnerChange};
use nostr::prelude::Event;
use storage_sqlite::{
    RecoveryRelayCaps, RecoveryUnitOutcome, SqliteAppStorage, TransportReconciliationRoute,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use transport_nostr_adapter::compare::CompareRelay;
use transport_nostr_adapter::sweep::{RelayCaps, SweepEnd, SweepRelay, SweepRoute};

pub(crate) use admission::{Admitted, LiveCount, LiveFence};
pub(crate) use policy::RecoveryRunnerPolicy;
pub(crate) use tails::LiveTailRead;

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
#[derive(Clone, Default)]
pub(crate) struct PriorityHints {
    /// Groups whose live frames are held behind a fence. Each survey adds
    /// every route of each group its own fences hold.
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
    /// As [`WorkerTurn::audit`]. The host may still fail the turn after its
    /// closure returns (its fence read), and the runner then runs it again,
    /// so a row is written where what it records is committed or stored,
    /// never left for the runner to store once the turn answers.
    pub(crate) audit: audit::AuditHook<'a>,
    /// Whether the recorder keeps v5 rows, so a fetch's row is worth the
    /// reads that describe it.
    pub(crate) audits: bool,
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

    /// Run `turn` on the worker with the live tails and live counts read at
    /// its start ([`AppClient::recovery_runner_live_state`](crate::client::AppClient)).
    /// Preparation errors are returned without calling `turn`, through the
    /// same local-failure handling as its storage reads. `None` means stopped.
    async fn debt_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
    where
        F: FnOnce(&DebtTurn<'_>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static;

    /// The relay's NIP-11 caps (`MarmotApp::relay_caps`); `None` when unknown.
    /// An unknown read is never evidence of a change.
    async fn relay_caps(&self, relay: &str) -> Option<RelayCaps>;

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
}

impl Signals {
    fn new(connectivity_restored: Arc<AtomicU64>) -> Self {
        Self {
            reconnected: Mutex::default(),
            late_findings: AtomicU64::new(0),
            connectivity_restored,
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
    /// Debt or retry state changed: a loss import, a goal change, routes or
    /// relays added or removed, a re-arm, a dismissal, a rejoin. Coalesces.
    pub(crate) fn bump(&self) {
        self.wake
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    /// Replace the priority hints and wake the runner.
    pub(crate) fn set_hints(&self, hints: PriorityHints) {
        self.hints.send_replace(hints);
    }

    /// The relay plane reconnected `relay`: its cooldown ends, its caps are
    /// read again, and the next selection reads fresh tails.
    pub(crate) fn relay_reconnected(&self, relay: &str) {
        self.signals
            .reconnected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(relay.to_owned());
        self.bump();
    }

    /// Signal a genuine OS connectivity restoration: refreshes per-spell
    /// reconnect-probe allowance across relays and wakes the runner.
    #[cfg(test)]
    pub(crate) fn connectivity_restored(&self) {
        self.signals
            .connectivity_restored
            .fetch_add(1, Ordering::Release);
        self.bump();
    }

    /// Stop the runner. A quantum in flight is cancelled and settled as
    /// preempted.
    pub(crate) fn shutdown(&self) {
        self.cancel.cancel();
    }

    /// Have the spawned task run one explicit pass ([`RecoveryRunner::run_pass`])
    /// once its current step ends, within what is left then of `budget`, and
    /// wait for its report. `None` once the runner has stopped. Never await
    /// this on the account worker: the pass runs worker turns.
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
    /// ([`RecoveryRunner::repair`]) once its current step ends, and wait for
    /// how it ended. `None` once the runner has stopped. Never await this on
    /// the account worker: the repair runs worker turns.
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
    wake: watch::Receiver<u64>,
    hints: watch::Receiver<PriorityHints>,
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

/// Outcome returned by one relay lane to the runner loop so `Memory`,
/// `windows`, and `races` update exclusively on the runner loop.
struct LaneOutcome {
    relay: String,
    probe_since: Option<u64>,
    connectivity_gen: u64,
    probe_spent: bool,
    would_not_compare: bool,
    batch_saturated: bool,
    result: LaneResult,
}

impl LaneOutcome {
    fn stopped(relay: String, probe_since: Option<u64>, connectivity_gen: u64) -> Self {
        Self {
            relay,
            probe_since,
            connectivity_gen,
            probe_spent: false,
            would_not_compare: false,
            batch_saturated: false,
            result: LaneResult::Stopped,
        }
    }

    fn idle(relay: String, probe_since: Option<u64>, connectivity_gen: u64) -> Self {
        Self {
            relay,
            probe_since,
            connectivity_gen,
            probe_spent: false,
            would_not_compare: false,
            batch_saturated: false,
            result: LaneResult::Idle,
        }
    }

    fn raced(candidate: Candidate, probe_since: Option<u64>, connectivity_gen: u64) -> Self {
        Self {
            relay: candidate.key.relay.clone(),
            probe_since,
            connectivity_gen,
            probe_spent: false,
            would_not_compare: false,
            batch_saturated: false,
            result: LaneResult::Raced(candidate),
        }
    }
}

struct LaneRequest {
    work: PickedWork,
    fenced: bool,
    compares: bool,
    probe_since: Option<u64>,
    connectivity_gen: u64,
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

type LaneFuture = Pin<Box<dyn Future<Output = LaneOutcome> + Send>>;

enum PlanBackground {
    Spawned,
    Idle { next_due: Option<u64> },
    Stopped,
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

async fn host_debt_turn<H: RunnerHost, T, F>(
    host: &H,
    pass: Option<&PassBound>,
    run: F,
) -> Option<StorageResult<T>>
where
    F: FnOnce(&DebtTurn<'_>) -> StorageResult<T> + Send + 'static,
    T: Send + 'static,
{
    let until = pass.and_then(|bound| bound.repair_until);
    host.debt_turn(move |turn| {
        if let Some(until) = until {
            let tails = tails::OwedBound::Repair(until);
            run(&DebtTurn {
                tails: &tails,
                ..*turn
            })
        } else {
            run(turn)
        }
    })
    .await
}

impl<H: RunnerHost> LaneContext<H> {
    async fn refund_open_attempt(&self, key: &UnitKey) -> Option<()> {
        let open = self.open.clone();
        let key = key.clone();
        let policy = self.policy.unit;
        self.host
            .turn(move |turn| open.refund_one(&key, turn.app, &policy, turn.now))
            .await
    }

    async fn execute(self, req: LaneRequest) -> LaneOutcome {
        let relay_url = req.work.primary.key.relay.clone();
        // Fetch NIP-11 relay caps BEFORE acquiring a scarce process-wide
        // RecoveryCreditPool permit so a slow/stalled HTTP fetch never holds a
        // recovery credit across accounts or other relay lanes.
        let caps = match bounded_cancel(
            &req.cancel,
            req.pass.as_ref(),
            self.host.relay_caps(&relay_url),
        )
        .await
        {
            Ok(caps) => caps,
            Err(BoundedEnd::Stopped) => {
                return LaneOutcome::stopped(relay_url, req.probe_since, req.connectivity_gen);
            }
            Err(BoundedEnd::PassEnded) => {
                return LaneOutcome::idle(relay_url, req.probe_since, req.connectivity_gen);
            }
        };

        let credit = tokio::select! {
            biased;
            () = req.cancel.cancelled() => {
                return LaneOutcome::stopped(relay_url, req.probe_since, req.connectivity_gen);
            }
            () = pass_end(req.pass.as_ref()) => {
                return LaneOutcome::idle(relay_url, req.probe_since, req.connectivity_gen);
            }
            credit = recovery_credits::acquire_recovery_credit(&self.credits) => credit,
        };

        let outcome = if req.work.primary.recheck {
            self.run_recheck(req, caps).await
        } else {
            let can_batch = !req.work.batch_peers.is_empty()
                && self.policy.max_quiet_sweep_batch_routes > 1
                && self
                    .host
                    .sweep_relay(&relay_url, caps, self.policy.request_timeout)
                    .is_some_and(|relay| relay.supports_group_batch_slice());
            if can_batch {
                self.run_batch_debt(req, caps).await
            } else {
                self.run_single_debt(req, caps).await
            }
        };
        drop(credit);
        outcome
    }

    async fn run_single_debt(&self, req: LaneRequest, caps: Option<RelayCaps>) -> LaneOutcome {
        let policy = self.policy;
        let candidate = req.work.primary;
        let key = candidate.key.clone();
        let best_effort = candidate.best_effort;
        let compares = req.compares;
        let probe_since = req.probe_since;
        let fenced = req.fenced;
        let open = self.open.clone();
        let repair = req
            .pass
            .as_ref()
            .is_some_and(|bound| bound.repair_until.is_some());
        let fetch_until = candidate.fetch_until;
        let relay_observed_cap = candidate.relay_observed_cap;

        let (plan, fetch_audit) =
            match host_debt_turn(&*self.host, req.pass.as_ref(), move |turn| {
                let plan = select::begin(
                    turn,
                    &key,
                    best_effort,
                    caps,
                    compares,
                    &policy,
                    fetch_until,
                    relay_observed_cap,
                    probe_since,
                );
                // A best-effort relay is charged nothing.
                if let Ok(Some(plan)) = &plan
                    && !plan.best_effort
                {
                    open.begun(&plan.key, AttemptKind::Debt);
                }
                Ok(plan?.map(|plan| {
                    let fetch_audit = turn
                        .routes
                        .iter()
                        .find(|route| turn.audits && route.route == key.route)
                        .and_then(|route| {
                            audit::FetchAudit::new(
                                route,
                                &key.relay,
                                best_effort,
                                plan.compare.is_some(),
                                audit::debt_purpose(turn, route, repair, fenced),
                                !best_effort && audit::probing(plan.prior.as_ref()),
                                &plan.ranges,
                            )
                        });
                    (plan, fetch_audit)
                }))
            })
            .await
            {
                None => {
                    return LaneOutcome::stopped(
                        candidate.key.relay,
                        probe_since,
                        req.connectivity_gen,
                    );
                }
                Some(Ok(Some(begun))) => begun,
                Some(Ok(None)) => {
                    return LaneOutcome::raced(candidate, probe_since, req.connectivity_gen);
                }
                Some(Err(error)) => {
                    log_failure("begin", error);
                    if self.open.contains(&candidate.key)
                        && self.refund_open_attempt(&candidate.key).await.is_none()
                    {
                        return LaneOutcome::stopped(
                            candidate.key.relay,
                            probe_since,
                            req.connectivity_gen,
                        );
                    }
                    let outcome = RecoveryUnitOutcome::LocalFailure;
                    let summary = QuantumSummary {
                        key: candidate.key.clone(),
                        best_effort,
                        outcome,
                        recheck: false,
                        quanta: 1,
                        advanced: 0,
                    };
                    return LaneOutcome {
                        relay: candidate.key.relay.clone(),
                        probe_since,
                        connectivity_gen: req.connectivity_gen,
                        probe_spent: false,
                        would_not_compare: false,
                        batch_saturated: false,
                        result: LaneResult::Ran {
                            primary: summary,
                            settled: vec![SettledUnit {
                                candidate,
                                report: None,
                                outcome,
                                recheck_moved: false,
                                mark_served: false,
                            }],
                        },
                    };
                }
            };

        self.execute_single_debt_plan(
            candidate,
            plan,
            fetch_audit,
            req.pass.as_ref(),
            &req.cancel,
            probe_since,
            req.connectivity_gen,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_single_debt_plan(
        &self,
        candidate: Candidate,
        plan: select::SweepPlan,
        fetch_audit: Option<audit::FetchAudit>,
        pass: Option<&PassBound>,
        cancel: &CancellationToken,
        probe_since: Option<u64>,
        connectivity_gen: u64,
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
        let preempt = cancel.child_token();
        let (report, facts) = {
            let host = &*self.host;
            let run = async {
                match &plan.compare {
                    Some(compared) => {
                        let (report, facts) =
                            compare::run(host, compared, deadline, &preempt, &policy).await;
                        (report, Some(facts))
                    }
                    None => {
                        let report = quantum::run(host, &plan, deadline, &preempt, &policy).await;
                        (report, None)
                    }
                }
            };
            tokio::pin!(run);
            tokio::select! {
                ran = &mut run => ran,
                () = pass_end(pass) => {
                    preempt.cancel();
                    run.await
                }
            }
        };
        let report = preempted_by_transport_stop(&*self.host, report);
        let would_not_compare = matches!(
            (&plan.compare, facts),
            (Some(compared), Some(facts)) if compare::would_not_compare(compared, facts.end)
        );
        let open = self.open.clone();
        let raced = self
            .races
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(&candidate.key.route);
        let fetched = audit::FetchResult {
            outcome: RecoveryUnitOutcome::LocalFailure,
            end: facts.map_or(audit::sweep_end(report.end), |facts| {
                audit::compare_end(facts.end)
            }),
            duration_ms: elapsed_ms(started),
            late_findings: 0,
            raced,
        };
        let group = candidate.group_id.clone();
        let outcome = match self
            .host
            .turn(move |turn| {
                let settled = quantum::settle(turn, &plan, &report, &policy);
                // A settle that failed left its charge for a stop to refund.
                if settled.is_ok() {
                    open.settled(&plan.key);
                }
                let outcome = settled.as_ref().ok().map(|(outcome, _)| *outcome);
                if let Some(fetch_audit) = fetch_audit {
                    let outcome = outcome.unwrap_or(fetched.outcome);
                    fetch_audit.record(
                        turn.audit,
                        &report,
                        audit::FetchResult { outcome, ..fetched },
                    );
                }
                if let Ok((_, Some(after))) = &settled {
                    audit::unit_changed(turn.audit, group.as_deref(), plan.prior.as_ref(), after);
                }
                settled.map(|(outcome, _)| outcome)
            })
            .await
        {
            None => {
                return LaneOutcome::stopped(candidate.key.relay, probe_since, connectivity_gen);
            }
            Some(Ok(outcome)) => outcome,
            Some(Err(error)) => {
                log_failure("settle", error);
                RecoveryUnitOutcome::LocalFailure
            }
        };
        tracing::debug!(
            target: TARGET,
            method = "quantum",
            outcome = outcome_label(outcome),
            end = facts.map_or(quantum::end_label(report.end), |facts| facts.end.label()),
            compared = facts.is_some(),
            best_effort,
            ranges,
            requests = report.requests,
            answers = report.answers,
            newly_covered_seconds = report.newly_covered_seconds,
            proved_events = report.proved_events,
        );
        let summary = QuantumSummary {
            key: candidate.key.clone(),
            best_effort,
            outcome,
            recheck: false,
            quanta: 1,
            advanced: u32::from(outcome == RecoveryUnitOutcome::Advanced),
        };
        LaneOutcome {
            relay: candidate.key.relay.clone(),
            probe_since,
            connectivity_gen,
            probe_spent: true,
            would_not_compare,
            batch_saturated: false,
            result: LaneResult::Ran {
                primary: summary,
                settled: vec![SettledUnit {
                    candidate,
                    report: Some(report),
                    outcome,
                    recheck_moved: false,
                    mark_served: false,
                }],
            },
        }
    }

    async fn run_batch_debt(&self, req: LaneRequest, caps: Option<RelayCaps>) -> LaneOutcome {
        let policy = self.policy;
        let primary = req.work.primary;
        let peers = req.work.batch_peers;
        let compares = req.compares;
        let probe_since = req.probe_since;
        let fenced = req.fenced;
        let open = self.open.clone();
        let repair = req
            .pass
            .as_ref()
            .is_some_and(|bound| bound.repair_until.is_some());

        let primary_for_turn = primary.clone();
        let peers_for_turn = peers.clone();
        let begun = match host_debt_turn(&*self.host, req.pass.as_ref(), move |turn| {
            let begun = select::begin_batch(
                turn,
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
                    if !plan.best_effort {
                        open.begun(&plan.key, AttemptKind::Debt);
                    }
                    let fetch_audit = turn
                        .routes
                        .iter()
                        .find(|route| turn.audits && route.route == plan.key.route)
                        .and_then(|route| {
                            audit::FetchAudit::new(
                                route,
                                &plan.key.relay,
                                plan.best_effort,
                                plan.compare.is_some(),
                                audit::debt_purpose(turn, route, repair, fenced),
                                !plan.best_effort && audit::probing(plan.prior.as_ref()),
                                &plan.ranges,
                            )
                        });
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
                    for entry in &entries {
                        if !entry.plan.best_effort {
                            open.begun(&entry.plan.key, AttemptKind::Debt);
                        }
                    }
                    let audits = entries
                        .iter()
                        .map(|entry| {
                            turn.routes
                                .iter()
                                .find(|route| turn.audits && route.route == entry.plan.key.route)
                                .and_then(|route| {
                                    audit::FetchAudit::new(
                                        route,
                                        &entry.plan.key.relay,
                                        entry.plan.best_effort,
                                        false,
                                        audit::debt_purpose(turn, route, repair, fenced),
                                        !entry.plan.best_effort
                                            && audit::probing(entry.plan.prior.as_ref()),
                                        &entry.plan.ranges,
                                    )
                                })
                        })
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
            None => {
                return LaneOutcome::stopped(primary.key.relay, probe_since, req.connectivity_gen);
            }
            Some(Ok(Some(begun))) => begun,
            Some(Ok(None)) => {
                return LaneOutcome::raced(primary, probe_since, req.connectivity_gen);
            }
            Some(Err(error)) => {
                log_failure("begin_batch", error);
                if self.open.contains(&primary.key)
                    && self.refund_open_attempt(&primary.key).await.is_none()
                {
                    return LaneOutcome::stopped(
                        primary.key.relay,
                        probe_since,
                        req.connectivity_gen,
                    );
                }
                for peer in &peers {
                    if self.open.contains(&peer.key)
                        && self.refund_open_attempt(&peer.key).await.is_none()
                    {
                        return LaneOutcome::stopped(
                            primary.key.relay,
                            probe_since,
                            req.connectivity_gen,
                        );
                    }
                }
                let outcome = RecoveryUnitOutcome::LocalFailure;
                let summary = QuantumSummary {
                    key: primary.key.clone(),
                    best_effort: primary.best_effort,
                    outcome,
                    recheck: false,
                    quanta: 1,
                    advanced: 0,
                };
                return LaneOutcome {
                    relay: primary.key.relay.clone(),
                    probe_since,
                    connectivity_gen: req.connectivity_gen,
                    probe_spent: false,
                    would_not_compare: false,
                    batch_saturated: false,
                    result: LaneResult::Ran {
                        primary: summary,
                        settled: vec![SettledUnit {
                            candidate: primary,
                            report: None,
                            outcome,
                            recheck_moved: false,
                            mark_served: false,
                        }],
                    },
                };
            }
        };

        let (mut entries, mut audits, query_since, query_until) = match begun {
            BegunBatchWithAudit::Single(plan, fetch_audit) => {
                return self
                    .execute_single_debt_plan(
                        primary,
                        *plan,
                        *fetch_audit,
                        req.pass.as_ref(),
                        &req.cancel,
                        probe_since,
                        req.connectivity_gen,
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
        let batch_routes = entries.len();
        tracing::debug!(
            target: TARGET,
            method = "batch_attempt_started",
            routes = batch_routes,
        );

        let preempt = req.cancel.child_token();
        let execution = {
            let run = quantum::run_batch(
                &*self.host,
                &entries,
                query_since,
                query_until,
                deadline,
                &preempt,
                &policy,
            );
            tokio::pin!(run);
            tokio::select! {
                ran = &mut run => ran,
                () = pass_end(req.pass.as_ref()) => {
                    preempt.cancel();
                    run.await
                }
            }
        };

        match execution {
            quantum::BatchExecution::Proven {
                routes: staged_routes,
                fetched_bytes,
            } => {
                let open = self.open.clone();
                let duration_ms = elapsed_ms(started);
                let raced_counts: Vec<u64> = {
                    let mut races = self.races.lock().unwrap_or_else(PoisonError::into_inner);
                    entries
                        .iter()
                        .map(|entry| races.take(&entry.plan.key.route))
                        .collect()
                };
                let settled = match self
                    .host
                    .turn(move |turn| {
                        let mut results = Vec::with_capacity(entries.len());
                        let mut remaining_bytes = fetched_bytes;
                        for (((entry, staged_input), fetch_audit), raced) in entries
                            .into_iter()
                            .zip(staged_routes)
                            .zip(audits)
                            .zip(raced_counts)
                        {
                            let route_bytes = remaining_bytes;
                            let res = quantum::stage_and_settle_batch_route(
                                turn,
                                &entry.plan,
                                &staged_input,
                                route_bytes,
                                &policy,
                            );
                            match res {
                                Ok((report, outcome, after)) => {
                                    // Bytes committed on this route's transaction.
                                    remaining_bytes = 0;
                                    open.settled(&entry.plan.key);
                                    if let Some(fetch_audit) = fetch_audit {
                                        fetch_audit.record(
                                            turn.audit,
                                            &report,
                                            audit::FetchResult {
                                                outcome,
                                                end: audit::sweep_end(report.end),
                                                duration_ms,
                                                late_findings: 0,
                                                raced,
                                            },
                                        );
                                    }
                                    if let Some(after) = &after {
                                        audit::unit_changed(
                                            turn.audit,
                                            entry.candidate.group_id.as_deref(),
                                            entry.plan.prior.as_ref(),
                                            after,
                                        );
                                    }
                                    results.push((entry.candidate, Some(report), outcome));
                                }
                                Err(error) => {
                                    log_failure("batch_settle", error);
                                    let outcome = RecoveryUnitOutcome::LocalFailure;
                                    if let Some(fetch_audit) = fetch_audit {
                                        let fallback_report = quantum::QuantumReport {
                                            end: SweepEnd::SinkFailed,
                                            requests: 1,
                                            answers: 1,
                                            rate_limited: false,
                                            unstaged_bytes: 0,
                                            newly_covered_seconds: 0,
                                            proved_seconds: staged_input.proved_seconds,
                                            proved_events: staged_input.proved_events,
                                            events_fetched: staged_input.events_fetched,
                                            events_staged: 0,
                                            delta: staged_input.delta,
                                            observed_cap: staged_input.observed_cap,
                                            stop: Some(quantum::SinkStop::Local),
                                        };
                                        fetch_audit.record(
                                            turn.audit,
                                            &fallback_report,
                                            audit::FetchResult {
                                                outcome,
                                                end: audit::sweep_end(SweepEnd::SinkFailed),
                                                duration_ms,
                                                late_findings: 0,
                                                raced,
                                            },
                                        );
                                    }
                                    results.push((entry.candidate, None, outcome));
                                }
                            }
                        }
                        results
                    })
                    .await
                {
                    None => {
                        return LaneOutcome::stopped(
                            primary.key.relay,
                            probe_since,
                            req.connectivity_gen,
                        );
                    }
                    Some(results) => results,
                };

                let quanta = u32::try_from(settled.len()).unwrap_or(u32::MAX);
                let advanced = settled
                    .iter()
                    .filter(|(_, _, outcome)| *outcome == RecoveryUnitOutcome::Advanced)
                    .count() as u32;
                let primary_outcome = settled
                    .first()
                    .map_or(RecoveryUnitOutcome::LocalFailure, |(_, _, outcome)| {
                        *outcome
                    });
                tracing::debug!(
                    target: TARGET,
                    method = "batch_quantum",
                    routes = batch_routes,
                    quanta,
                    advanced,
                    primary_outcome = outcome_label(primary_outcome),
                );
                let summary = QuantumSummary {
                    key: primary.key.clone(),
                    best_effort: primary.best_effort,
                    outcome: primary_outcome,
                    recheck: false,
                    quanta,
                    advanced,
                };
                let settled_units = settled
                    .into_iter()
                    .enumerate()
                    .map(|(index, (candidate, report, outcome))| SettledUnit {
                        candidate,
                        report,
                        outcome,
                        recheck_moved: false,
                        mark_served: index > 0,
                    })
                    .collect();
                LaneOutcome {
                    relay: primary.key.relay,
                    probe_since,
                    connectivity_gen: req.connectivity_gen,
                    probe_spent: true,
                    would_not_compare: false,
                    batch_saturated: false,
                    result: LaneResult::Ran {
                        primary: summary,
                        settled: settled_units,
                    },
                }
            }
            quantum::BatchExecution::FallbackToPrimary {
                batch_bytes,
                batch_requests,
                batch_answers,
                batch_events,
                rate_limited: batch_rate_limited,
                observed_cap: batch_observed_cap,
                saturated,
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
                let mut report = {
                    let run = quantum::run(
                        &*self.host,
                        &primary_entry.plan,
                        deadline,
                        &preempt,
                        &policy,
                    );
                    tokio::pin!(run);
                    tokio::select! {
                        ran = &mut run => ran,
                        () = pass_end(req.pass.as_ref()) => {
                            preempt.cancel();
                            run.await
                        }
                    }
                };
                report.requests = report.requests.saturating_add(batch_requests);
                report.answers = report.answers.saturating_add(batch_answers);
                report.events_fetched = report.events_fetched.saturating_add(batch_events);
                report.unstaged_bytes = report.unstaged_bytes.saturating_add(batch_bytes);
                if batch_rate_limited && report.answers == batch_answers {
                    report.rate_limited = true;
                }
                let report = preempted_by_transport_stop(&*self.host, report);
                self.settle_primary_and_refund_peers(
                    primary_entry.candidate,
                    primary_entry.plan,
                    primary_audit,
                    report,
                    peer_keys,
                    started,
                    probe_since,
                    req.connectivity_gen,
                    saturated,
                )
                .await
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
                let report = preempted_by_transport_stop(
                    &*self.host,
                    quantum::QuantumReport {
                        end,
                        requests: batch_requests,
                        answers: 0,
                        rate_limited,
                        unstaged_bytes: batch_bytes,
                        newly_covered_seconds: 0,
                        proved_seconds: 0,
                        proved_events: 0,
                        events_fetched: 0,
                        events_staged: 0,
                        delta: primary_entry.plan.delta,
                        observed_cap: primary_entry.plan.observed_cap,
                        stop: None,
                    },
                );
                self.settle_primary_and_refund_peers(
                    primary_entry.candidate,
                    primary_entry.plan,
                    primary_audit,
                    report,
                    peer_keys,
                    started,
                    probe_since,
                    req.connectivity_gen,
                    false,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn settle_primary_and_refund_peers(
        &self,
        candidate: Candidate,
        plan: select::SweepPlan,
        fetch_audit: Option<audit::FetchAudit>,
        report: quantum::QuantumReport,
        peer_keys: Vec<UnitKey>,
        started: Instant,
        probe_since: Option<u64>,
        connectivity_gen: u64,
        batch_saturated: bool,
    ) -> LaneOutcome {
        let policy = self.policy;
        let open = self.open.clone();
        let raced = self
            .races
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(&candidate.key.route);
        let fetched = audit::FetchResult {
            outcome: RecoveryUnitOutcome::LocalFailure,
            end: audit::sweep_end(report.end),
            duration_ms: elapsed_ms(started),
            late_findings: 0,
            raced,
        };
        let group = candidate.group_id.clone();
        let outcome = match self
            .host
            .turn(move |turn| {
                // Refund every peer attempt as Unanswered (zero backoff, zero
                // relay verdict, attempt charge returned).
                for peer_key in &peer_keys {
                    open.refund_one(peer_key, turn.app, &policy.unit, turn.now);
                }
                let settled = quantum::settle(turn, &plan, &report, &policy);
                if settled.is_ok() {
                    open.settled(&plan.key);
                }
                let outcome = settled.as_ref().ok().map(|(outcome, _)| *outcome);
                if let Some(fetch_audit) = fetch_audit {
                    let outcome = outcome.unwrap_or(fetched.outcome);
                    fetch_audit.record(
                        turn.audit,
                        &report,
                        audit::FetchResult { outcome, ..fetched },
                    );
                }
                if let Ok((_, Some(after))) = &settled {
                    audit::unit_changed(turn.audit, group.as_deref(), plan.prior.as_ref(), after);
                }
                settled.map(|(outcome, _)| outcome)
            })
            .await
        {
            None => {
                return LaneOutcome::stopped(candidate.key.relay, probe_since, connectivity_gen);
            }
            Some(Ok(outcome)) => outcome,
            Some(Err(error)) => {
                log_failure("settle_fallback", error);
                RecoveryUnitOutcome::LocalFailure
            }
        };
        let summary = QuantumSummary {
            key: candidate.key.clone(),
            best_effort: candidate.best_effort,
            outcome,
            recheck: false,
            quanta: 1,
            advanced: u32::from(outcome == RecoveryUnitOutcome::Advanced),
        };
        LaneOutcome {
            relay: candidate.key.relay.clone(),
            probe_since,
            connectivity_gen,
            probe_spent: true,
            would_not_compare: false,
            batch_saturated,
            result: LaneResult::Ran {
                primary: summary,
                settled: vec![SettledUnit {
                    candidate,
                    report: Some(report),
                    outcome,
                    recheck_moved: false,
                    mark_served: false,
                }],
            },
        }
    }

    async fn run_recheck(&self, req: LaneRequest, caps: Option<RelayCaps>) -> LaneOutcome {
        let policy = self.policy;
        let candidate = req.work.primary;
        let key = candidate.key.clone();
        let probe_since = req.probe_since;
        let open = self.open.clone();
        let (plan, fetch_audit) =
            match host_debt_turn(&*self.host, req.pass.as_ref(), move |turn| {
                let plan = recheck::begin(turn, &key, caps, &policy, probe_since);
                if let Ok(Some(plan)) = &plan {
                    open.begun(&plan.compare.key, AttemptKind::Recheck);
                }
                Ok(plan?.map(|plan| {
                    let ranges = plan
                        .compare
                        .ranges
                        .iter()
                        .map(|planned| planned.range)
                        .collect::<Vec<_>>();
                    let fetch_audit = turn
                        .routes
                        .iter()
                        .find(|route| route.route == key.route)
                        .and_then(|route| {
                            audit::FetchAudit::new(
                                route,
                                &key.relay,
                                false,
                                true,
                                marmot_forensics::RecoveryRunnerPurpose::Recheck,
                                false,
                                &ranges,
                            )
                        });
                    (plan, fetch_audit)
                }))
            })
            .await
            {
                None => {
                    return LaneOutcome::stopped(
                        candidate.key.relay,
                        probe_since,
                        req.connectivity_gen,
                    );
                }
                Some(Ok(Some(begun))) => begun,
                Some(Ok(None)) => {
                    return LaneOutcome::raced(candidate, probe_since, req.connectivity_gen);
                }
                Some(Err(error)) => {
                    log_failure("recheck_begin", error);
                    if self.open.contains(&candidate.key)
                        && self.refund_open_attempt(&candidate.key).await.is_none()
                    {
                        return LaneOutcome::stopped(
                            candidate.key.relay,
                            probe_since,
                            req.connectivity_gen,
                        );
                    }
                    let outcome = RecoveryUnitOutcome::LocalFailure;
                    let summary = QuantumSummary {
                        key: candidate.key.clone(),
                        best_effort: false,
                        outcome,
                        recheck: true,
                        quanta: 1,
                        advanced: 0,
                    };
                    return LaneOutcome {
                        relay: candidate.key.relay.clone(),
                        probe_since,
                        connectivity_gen: req.connectivity_gen,
                        probe_spent: false,
                        would_not_compare: false,
                        batch_saturated: false,
                        result: LaneResult::Ran {
                            primary: summary,
                            settled: vec![SettledUnit {
                                candidate,
                                report: None,
                                outcome,
                                recheck_moved: false,
                                mark_served: false,
                            }],
                        },
                    };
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

        let preempt = req.cancel.child_token();
        let (report, facts) = {
            let run = compare::run(&*self.host, &plan.compare, deadline, &preempt, &policy);
            tokio::pin!(run);
            tokio::select! {
                ran = &mut run => ran,
                () = pass_end(req.pass.as_ref()) => {
                    preempt.cancel();
                    run.await
                }
            }
        };
        let report = preempted_by_transport_stop(&*self.host, report);
        let would_not_compare = compare::would_not_compare(&plan.compare, facts.end);
        let open = self.open.clone();
        let raced = self
            .races
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(&candidate.key.route);
        let fetched = audit::FetchResult {
            outcome: RecoveryUnitOutcome::LocalFailure,
            end: audit::compare_end(facts.end),
            duration_ms: elapsed_ms(started),
            late_findings: facts.late,
            raced,
        };
        let settled = match self
            .host
            .turn(move |turn| {
                let settled = recheck::settle(turn, &plan, &report, &facts, &policy);
                // `recheck::settle` commits unstaged bytes, settle, and
                // progress in one transaction, so a failed progress write rolls
                // back the whole settle and leaves the attempt open for refund.
                if settled.is_ok() {
                    open.settled(&plan.compare.key);
                }
                if let Some(fetch_audit) = fetch_audit {
                    let outcome = settled
                        .as_ref()
                        .map_or(fetched.outcome, |settled| settled.outcome);
                    fetch_audit.record(
                        turn.audit,
                        &report,
                        audit::FetchResult { outcome, ..fetched },
                    );
                }
                settled
            })
            .await
        {
            None => {
                return LaneOutcome::stopped(
                    candidate.key.relay,
                    probe_since,
                    req.connectivity_gen,
                );
            }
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
        let summary = QuantumSummary {
            key: candidate.key.clone(),
            best_effort: false,
            outcome: settled.outcome,
            recheck: true,
            quanta: 1,
            advanced: u32::from(settled.outcome == RecoveryUnitOutcome::Advanced),
        };
        LaneOutcome {
            relay: candidate.key.relay.clone(),
            probe_since,
            connectivity_gen: req.connectivity_gen,
            probe_spent: true,
            would_not_compare,
            batch_saturated: false,
            result: LaneResult::Ran {
                primary: summary,
                settled: vec![SettledUnit {
                    candidate,
                    report: Some(report),
                    outcome: settled.outcome,
                    recheck_moved: settled.moved,
                    mark_served: false,
                }],
            },
        }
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
            wake: wake.subscribe(),
            hints,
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
        LaneRequest {
            work,
            fenced,
            compares,
            probe_since,
            connectivity_gen: self.seen_connectivity_restored,
            pass,
            cancel,
        }
    }

    fn apply_lane_outcome(&mut self, outcome: LaneOutcome) -> Step {
        if outcome.would_not_compare {
            self.memory.would_not_compare(&outcome.relay);
        }
        if outcome.batch_saturated {
            let now = self.host.now_seconds();
            self.memory.suppress_batch(
                &outcome.relay,
                now.saturating_add(select::BATCH_SATURATION_COOLDOWN_SECS),
            );
        }
        if outcome.probe_spent && outcome.connectivity_gen == self.seen_connectivity_restored {
            self.memory
                .spend_reconnect_probe(&outcome.relay, outcome.probe_since);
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
                    self.memory.settle_reconnect_probe(&outcome.relay, answered);
                }
                Step::Ran(primary)
            }
        }
    }

    fn finish_background_lane(
        &mut self,
        outcome: LaneOutcome,
        in_flight_relays: &mut BTreeSet<String>,
    ) -> bool {
        in_flight_relays.remove(&outcome.relay);
        matches!(self.apply_lane_outcome(outcome), Step::Stopped)
    }

    async fn drain_lanes(
        &mut self,
        lanes: &mut FuturesUnordered<LaneFuture>,
        in_flight_relays: &mut BTreeSet<String>,
        lane_cancel: &CancellationToken,
    ) {
        if lanes.is_empty() {
            return;
        }
        lane_cancel.cancel();
        while let Some(outcome) = lanes.next().await {
            self.finish_background_lane(outcome, in_flight_relays);
        }
    }

    async fn run(mut self) {
        let mut lanes: FuturesUnordered<LaneFuture> = FuturesUnordered::new();
        let mut in_flight_relays: BTreeSet<String> = BTreeSet::new();
        let mut lane_cancel = self.cancel.child_token();
        let max_lanes = self.policy.max_concurrent_relay_lanes.max(1);

        loop {
            if let Ok(request) = self.passes.try_recv() {
                self.drain_lanes(&mut lanes, &mut in_flight_relays, &lane_cancel)
                    .await;
                if self.cancel.is_cancelled() {
                    break;
                }
                lane_cancel = self.cancel.child_token();
                self.serve(request).await;
                self.windows.clear();
                continue;
            }
            if self.cancel.is_cancelled() {
                break;
            }

            let next_due = if lanes.len() < max_lanes {
                match self
                    .plan_background_lanes(&mut lanes, &mut in_flight_relays, &lane_cancel)
                    .await
                {
                    PlanBackground::Stopped => break,
                    PlanBackground::Spawned => None,
                    PlanBackground::Idle { next_due } => {
                        self.retry_reconnects_by_excluding(&in_flight_relays, next_due)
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
                Some(outcome) = lanes.next(), if !lanes.is_empty() => {
                    if self.finish_background_lane(outcome, &mut in_flight_relays) {
                        break;
                    }
                }
                Some(request) = self.passes.recv() => {
                    self.drain_lanes(&mut lanes, &mut in_flight_relays, &lane_cancel)
                        .await;
                    if self.cancel.is_cancelled() {
                        break;
                    }
                    lane_cancel = self.cancel.child_token();
                    self.serve(request).await;
                    self.windows.clear();
                }
                changed = self.wake.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    self.windows.clear();
                }
                changed = self.hints.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    self.windows.clear();
                }
                () = Connections::published(&mut self.connections) => {}
                () = sleep_for(sleep) => {}
            }
        }
        self.drain_lanes(&mut lanes, &mut in_flight_relays, &lane_cancel)
            .await;
        tracing::debug!(target: TARGET, method = "run", "recovery runner stopped");
    }

    /// Shared survey preparation for both background multi-lane planning and
    /// foreground single-step passes: drains admission, runs the survey debt
    /// turn (races, suspensions, epoch-gap visits, unit survey), reports any
    /// account pause, merges priority hints, and applies `fetches_unasked`.
    async fn survey_for_pick(
        &mut self,
        pass: Option<&PassBound>,
    ) -> Result<(select::Survey, PriorityHints, Option<u64>, u64), Step> {
        let admission::Drained {
            due: admission_due,
            stalled,
        } = self.admit(pass).await?;
        let policy = self.policy;
        let suspended = Arc::clone(&self.suspended);
        let races = Arc::clone(&self.unwritten_races);
        let background = pass.is_none();
        let mut windows = std::mem::take(&mut self.windows);
        let (mut survey, epoch_gap_due, windows) = match self
            .debt_turn(pass, move |turn| {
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
                let visits = epoch_gap::advance(turn, &policy, &stalled)?;
                let mut survey = select::survey(
                    turn,
                    &policy,
                    &stalled,
                    background.then_some((&visits.visit_ends, &mut windows)),
                )?;
                survey.epoch_gap_groups = visits.active_groups;
                Ok((survey, visits.next_due, windows))
            })
            .await
        {
            None => return Err(Step::Stopped),
            Some(Ok(surveyed)) => {
                self.survey_failures = 0;
                surveyed
            }
            Some(Err(error)) => {
                self.survey_failures = self.survey_failures.saturating_add(1);
                log_failure("survey", error);
                let hold = policy.local_failure_backoff_seconds(self.survey_failures);
                return Err(Step::Idle {
                    next_due: sooner(
                        Some(self.host.now_seconds().saturating_add(hold)),
                        admission_due,
                    ),
                });
            }
        };
        self.windows = windows;
        let admission_due = sooner(admission_due, epoch_gap_due);
        self.host.surveyed(std::mem::take(&mut survey.catching_up));
        let now = self.host.now_seconds();
        if let Some(step) = self.report_pause(survey.paused_until, now).await {
            return Err(step);
        }
        let mut hints = self.hints.borrow().clone();
        hints.held.append(&mut survey.fenced);
        hints.window.append(&mut survey.window);
        // A wake-collection process fetches only what its live input waits
        // on: the units of every route of a group whose frames a fence holds.
        // Other debt waits for an Advance process or an explicit repair.
        if !self.policy.fetches_unasked && pass.is_none_or(|bound| bound.repair_until.is_none()) {
            survey
                .candidates
                .retain(|candidate| hints.held.contains(&candidate.key.route));
            survey
                .rechecks
                .retain(|candidate| hints.held.contains(&candidate.key.route));
        }
        Ok((survey, hints, admission_due, now))
    }

    async fn plan_background_lanes(
        &mut self,
        lanes: &mut FuturesUnordered<LaneFuture>,
        in_flight_relays: &mut BTreeSet<String>,
        lane_cancel: &CancellationToken,
    ) -> PlanBackground {
        let woken = self.wake.borrow_and_update().has_changed();
        let reprioritized = self.hints.borrow_and_update().has_changed();
        if woken || reprioritized {
            self.windows.clear();
        }
        if self.cancel.is_cancelled() {
            return PlanBackground::Stopped;
        }
        self.take_connectivity_restored();
        self.note_reconnects();
        if let Some(step) = self
            .take_reconnects_with_lanes(None, Some((lanes, in_flight_relays)))
            .await
        {
            return match step {
                Step::Stopped => PlanBackground::Stopped,
                Step::Idle { next_due } => PlanBackground::Idle { next_due },
                Step::Ran(_) | Step::Raced => unreachable!("reconnects only return Stopped/Idle"),
            };
        }
        let (survey, hints, admission_due, now) = match self.survey_for_pick(None).await {
            Ok(prepared) => prepared,
            Err(Step::Stopped) => return PlanBackground::Stopped,
            Err(Step::Idle { next_due }) => return PlanBackground::Idle { next_due },
            Err(Step::Ran(_) | Step::Raced) => {
                unreachable!("survey_for_pick only returns Stopped/Idle on early exit")
            }
        };
        let available_slots = self
            .policy
            .max_concurrent_relay_lanes
            .max(1)
            .saturating_sub(lanes.len());
        if available_slots == 0 {
            return PlanBackground::Spawned;
        }
        let picked = match select::pick_many(
            survey,
            &mut self.memory,
            &hints,
            now,
            true,
            in_flight_relays,
            available_slots,
            self.policy.max_quiet_sweep_batch_routes,
        ) {
            PickMany::Units(units) => units,
            PickMany::Idle { next_due } => {
                if lanes.is_empty() {
                    self.windows.clear();
                }
                return PlanBackground::Idle {
                    next_due: sooner(next_due, admission_due),
                };
            }
        };
        for work in picked {
            let relay = work.primary.key.relay.clone();
            let fenced = hints.held.contains(&work.primary.key.route);
            debug_assert!(!in_flight_relays.contains(&relay));
            in_flight_relays.insert(relay);
            let ctx = self.lane_context();
            let req = self.build_lane_request(work, fenced, None, lane_cancel.child_token());
            lanes.push(Box::pin(ctx.execute(req)));
        }
        PlanBackground::Spawned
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
        F: FnOnce(&DebtTurn<'_>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        host_debt_turn(&*self.host, pass, run).await
    }

    /// One step: admit, then select, caps, credit, begin, quantum, stage, settle.
    pub(crate) async fn step(&mut self) -> Step {
        let woken = self.wake.borrow_and_update().has_changed();
        let reprioritized = self.hints.borrow_and_update().has_changed();
        if woken || reprioritized {
            self.windows.clear();
        }
        let step = self.step_within(None, true).await;
        if matches!(step, Step::Idle { .. }) {
            self.windows.clear();
        }
        step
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
        if self.cancel.is_cancelled() {
            return Step::Stopped;
        }
        self.take_connectivity_restored();
        self.note_reconnects();
        if let Some(step) = self.take_reconnects_with_lanes(pass, None).await {
            return step;
        }
        let (survey, hints, admission_due, now) = match self.survey_for_pick(pass).await {
            Ok(prepared) => prepared,
            Err(step) => return step,
        };
        let empty = BTreeSet::new();
        let work = match select::pick_many(
            survey,
            &mut self.memory,
            &hints,
            now,
            new_round,
            &empty,
            1,
            self.policy.max_quiet_sweep_batch_routes,
        ) {
            PickMany::Units(mut units) => units.pop().expect("pick_many returned non-empty"),
            PickMany::Idle { next_due } => {
                return Step::Idle {
                    next_due: sooner(next_due, admission_due),
                };
            }
        };
        let fenced = hints.held.contains(&work.primary.key.route);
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
        mut active: Option<(&mut FuturesUnordered<LaneFuture>, &mut BTreeSet<String>)>,
    ) -> Option<Step> {
        let mut relays = match active.as_ref() {
            Some((_, in_flight_relays)) => {
                let mut guard = self.reconnected();
                let mut ready = BTreeSet::new();
                let mut busy = BTreeSet::new();
                for relay in std::mem::take(&mut *guard) {
                    if in_flight_relays.contains(&relay) {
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
                Some((lanes, in_flight_relays)) => {
                    let host = Arc::clone(&self.host);
                    let relay_for_caps = relay.clone();
                    let read = host.relay_caps(&relay_for_caps);
                    tokio::pin!(read);
                    loop {
                        tokio::select! {
                            biased;
                            () = self.cancel.cancelled() => break Err(Step::Stopped),
                            Some(outcome) = lanes.next(), if !lanes.is_empty() => {
                                if self.finish_background_lane(outcome, in_flight_relays) {
                                    break Err(Step::Stopped);
                                }
                            }
                            caps = &mut read => break Ok(caps.map(recovery_caps)),
                        }
                    }
                }
                None => self
                    .bounded(pass, self.host.relay_caps(&relay))
                    .await
                    .map(|caps| caps.map(recovery_caps)),
            };
            let caps = match caps_outcome {
                Ok(caps) => caps,
                Err(step) => {
                    relays.insert(relay);
                    self.reconnected().append(&mut relays);
                    return Some(step);
                }
            };
            if let Some(step) = self.record_reconnected_relay(relay, caps).await {
                return Some(step);
            }
        }
        None
    }

    async fn record_reconnected_relay(
        &mut self,
        relay: String,
        caps: Option<RecoveryRelayCaps>,
    ) -> Option<Step> {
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
            None => return Some(Step::Stopped),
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
        None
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

    /// Await `read` off the worker unless the runner shuts down or the pass
    /// ends first.
    async fn bounded<T>(
        &self,
        pass: Option<&PassBound>,
        read: impl std::future::Future<Output = T>,
    ) -> Result<T, Step> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(Step::Stopped),
            () = pass_end(pass) => Err(Step::Idle { next_due: None }),
            value = read => Ok(value),
        }
    }

    /// The account breaker: a cap pauses the runner until the window rolls,
    /// and changes no unit. Each pause is reported once, as a bug signal: a
    /// warning, the process count, and an audit row with the hour's usage
    /// read in a worker turn. A failed turn loses only the row. Returns the
    /// step to end with, if any.
    async fn report_pause(&mut self, paused_until: Option<u64>, now: u64) -> Option<Step> {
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
            None => Some(Step::Stopped),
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

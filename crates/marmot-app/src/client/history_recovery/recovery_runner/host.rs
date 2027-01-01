//! The account's runner host (mdk#2660 phase 4, PR 5a).
//!
//! Turns run on whoever owns the account's [`AppClient`]: the account worker
//! serves them between its other arms ([`SpawnedRunner`]), and a directly
//! owned client serves them while its `sync()` or `next_event()` runs one pass
//! in place ([`RunnerSeat`]). A turn is a closure sent to that owner, run
//! against the client and answered through a oneshot. A turn nobody serves
//! answers `None`, which stops the runner. Caps reads, sweeps over the
//! account's relay pool and event routing run off the worker, on handles that
//! hold no storage.
//!
//! The runner never trusts a wake: every bump (`AppTransportRouting`'s
//! sender) only makes it read the ledger again.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use cgka_traits::storage::StorageResult;
use cgka_traits::{MemberId, TransportDelivery, TransportEndpoint};
use nostr::prelude::{Event, RelayUrl};
use storage_sqlite::{RecoveryUnitPolicy, SqliteAppStorage, TransportReconciliationRoute};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use transport_nostr::MarmotRelayPlane;
use transport_nostr_adapter::compare::CompareRelay;
use transport_nostr_adapter::sweep::{INTERRUPT_GRACE, RelayCaps, SdkSweepRelay, SweepRelay};
use transport_nostr_adapter::{NostrRelayEvent, NostrSdkRelayClient, ReplayFenceTicket};
use transport_nostr_peeler::NostrTransportEvent;

use super::{
    Admission, Admitted, CatchUpEnd, DebtTurn, OpenAttempts, PassBound, PassReport, RecoveryRunner,
    RecoveryRunnerHandle, RecoveryRunnerPolicy, RepairEnd, RunnerHost, TARGET, WakeScope,
    WorkerTurn,
};
use crate::MarmotApp;
use crate::client::sync::{
    DeliveryFlush, InventoryRecord, RecoveredDelivery, TRANSPORT_RECONCILIATION_QUANTUM,
};
use crate::client::{AppClient, InventoryWrite};
use crate::relay_caps::RelayCapsCache;

/// How long a stopping worker serves its runner's last turns, the preempted
/// quantum's settlement among them, before it aborts the task. The runner
/// holds no storage, so an abort loses nothing durable, and an attempt it
/// left unsettled is refunded ([`OpenAttemptRefund`]).
const STOP_WAIT: Duration = Duration::from_secs(1);

/// How often an explicit caller waiting on a repair looks at its
/// cancellation.
const CANCEL_POLL: Duration = Duration::from_millis(50);

/// How long a caller waits for a repair past its cancel or deadline: its
/// request's interrupt grace, then a stop's wait for the settle. Only a
/// guard: the runner ends on its bound by itself.
const CANCEL_WAIT: Duration = INTERRUPT_GRACE.saturating_add(STOP_WAIT);

type ClientFuture<'c, T> = Pin<Box<dyn Future<Output = T> + Send + 'c>>;
type ClientTurn = Box<dyn for<'c> FnOnce(&'c mut AppClient) -> ClientFuture<'c, ()> + Send>;

/// What client state a runner turn may change, so the account worker scopes
/// its read-state dirty mark instead of rebuilding every account answer on
/// pure bookkeeping turns (mdk#3941).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunnerTurnKind {
    /// Ledger-only bookkeeping (`RunnerHost::turn`): stage, settle, refund,
    /// re-check settle, relay reconnect, pause report.
    Bookkeeping,
    /// Per-lane `begin_turn`: reads live state, opens an attempt/batch, and
    /// pushes live fences.
    Begin,
    /// Account-level `debt_turn`: housekeeping, admission planning, survey,
    /// and epoch-gap/rejoin updates.
    Debt,
    /// Staged delivery admission (`admit_staged`).
    Admit,
}

/// One runner turn, waiting for the account's client. Not `Debug`.
pub(crate) struct RunnerTurn {
    run: ClientTurn,
    kind: RunnerTurnKind,
}

impl RunnerTurn {
    /// What client state this turn may change.
    pub(crate) fn kind(&self) -> RunnerTurnKind {
        self.kind
    }

    /// Run the turn on `client`, the account's own.
    pub(crate) async fn serve(self, client: &mut AppClient) {
        (self.run)(client).await;
    }
}

/// Snapshot of the inputs for which [`AccountRunnerHost`] last computed and
/// pushed `live_fences`. Unscoped `debt_turn` and `begin_turn` calls reuse the
/// cached full-account snapshot and skip re-pushing `fence_live_frames` when
/// all non-clock inputs match (unchanged replay generation, live ticket,
/// routing version, connection serial, `PRAGMA data_version`, fence revisions,
/// coverage mark, live-count captures, and route/tail fingerprints), the turn
/// did not invalidate fences or staging on `Admission`, the wall clock did not
/// jump backward, and no `clock_sensitive` entry in the snapshot has expired
/// (`*expires_at <= now`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct LastFencedState {
    replay_generation: u64,
    ticket: ReplayFenceTicket,
    routing_version: u64,
    connection_serial: u64,
    data_version: i64,
    fence_revision: u64,
    non_uncover_fence_revision: u64,
    coverage_mark: storage_sqlite::RecoveryCoverageMark,
    captures_hash: u64,
    inputs_hash: u64,
    computed_at: u64,
}

#[derive(Clone)]
struct LastFenced {
    /// Inputs of the last FULL (unscoped) live-fence computation. Kept
    /// distinct from `last_state` so a paused scoped refresh never stamps the
    /// full-account computation time for a subsequent unscoped turn.
    full_state: LastFencedState,
    /// Inputs of the most recent live-fence push (full or scoped).
    last_state: LastFencedState,
    snapshot: super::admission::LiveFenceSnapshot,
    /// Per-route fingerprints of `(RunnerRoute metadata, required-relay tails)`
    /// for `last_state`, so a route-local tail change (e.g. a single-route
    /// uncover breaking that route's live tail) invalidates only that route
    /// instead of forcing a full-account fence refresh.
    route_fingerprints: Arc<BTreeMap<TransportReconciliationRoute, u64>>,
    /// Routes whose durable recovery state changed in a scoped settlement turn
    /// since the last fence refresh; merged into the next paused scoped refresh
    /// so quiet groups are not rescanned.
    dirty_routes: BTreeSet<TransportReconciliationRoute>,
    /// Relays whose frontier-relevant health/cooldown changed in a scoped
    /// settlement turn; expanded on the next paused scoped refresh only to
    /// routes requiring those relays.
    dirty_relays: BTreeSet<String>,
}

impl LastFenced {
    fn full_snapshot_holds(
        &self,
        current: &LastFencedState,
        pre_turn_data_version: i64,
        pre_turn_non_uncover_rev: u64,
    ) -> bool {
        self.full_state == self.last_state
            && self.dirty_routes.is_empty()
            && self.dirty_relays.is_empty()
            && current.computed_at >= self.full_state.computed_at
            && self.full_state.replay_generation == current.replay_generation
            && self.full_state.ticket == current.ticket
            && self.full_state.routing_version == current.routing_version
            && self.full_state.connection_serial == current.connection_serial
            && self.full_state.data_version == pre_turn_data_version
            && self.full_state.data_version == current.data_version
            && self.full_state.fence_revision == current.fence_revision
            && self.full_state.non_uncover_fence_revision == pre_turn_non_uncover_rev
            && self.full_state.non_uncover_fence_revision == current.non_uncover_fence_revision
            && self.full_state.coverage_mark == current.coverage_mark
            && self.full_state.captures_hash == current.captures_hash
            && self.full_state.inputs_hash == current.inputs_hash
            && self
                .snapshot
                .clock_sensitive
                .iter()
                .all(|(_, expires_at)| *expires_at > current.computed_at)
    }
}

/// Inputs under which [`prepare_debt_housekeeping`] last completed rejoin
/// settlement and (when unpaused) epoch-gap handoff checks, allowing
/// back-to-back zero-release `admit` + `survey_for_pick` turns and unchanged
/// idle wakes to skip redundant full-account rejoin and epoch-gap scans.
#[derive(Clone, Copy, PartialEq, Eq)]
struct LastHousekeepingState {
    connection_serial: u64,
    routing_version: u64,
    data_version: i64,
    routed_max_committed: u64,
    notice_writes: u64,
    unhydrated_groups: usize,
    quarantined_groups: usize,
    pending_epoch_handoffs: usize,
    ran_epoch_gap_handoffs: bool,
}

impl LastHousekeepingState {
    fn handoffs_match(
        &self,
        unhydrated_groups: usize,
        quarantined_groups: usize,
        pending_epoch_handoffs: usize,
        data_version: i64,
        routed_max_committed: Option<u64>,
        notice_writes: Option<u64>,
    ) -> bool {
        self.ran_epoch_gap_handoffs
            && self.unhydrated_groups == unhydrated_groups
            && self.quarantined_groups == quarantined_groups
            && self.pending_epoch_handoffs == pending_epoch_handoffs
            && self.data_version == data_version
            && Some(self.routed_max_committed) == routed_max_committed
            && Some(self.notice_writes) == notice_writes
    }
}

/// Monotonic upper bound on committed group writes (`cgka_groups` and
/// commit-derived OpenMLS rows) across all currently routed groups, paired
/// with the routing version observed under the same routing read lock.
///
/// Because `GroupWriteCounter` assigns strictly increasing sequence numbers,
/// any committed write to a routed group strictly advances this maximum (no
/// hash collision possible), while recovery-ledger writes
/// (`account_recovery_coverage`, `account_recovery_units`,
/// `account_recovery_fences`, etc.) leave it unchanged. Callers must read
/// `engine_storage.recovery_notice_write_count()` beforehand so unexplained
/// external commits are folded into `unattributed.committed` first.
fn routed_groups_committed_snapshot(client: &AppClient) -> Option<(u64, u64)> {
    use cgka_traits::storage::StorageProvider as _;
    if client.engine_storage.is_closed() {
        return None;
    }
    let mut closed = false;
    let mut max_committed = 0u64;
    let routing_version = client.routing.visit_routed_group_ids(|group_id| {
        if closed {
            return;
        }
        match client.engine_storage.group_write_generation(group_id) {
            Some(generation) => max_committed = max_committed.max(generation.committed),
            None => closed = true,
        }
    });
    (!closed).then_some((routing_version, max_committed))
}

fn live_captures_hash(counts: &[super::LiveCount]) -> u64 {
    let mut total = 0u64;
    let mut entries = 0u64;
    for count in counts {
        if let Some(capture) = count.capture() {
            for route in &count.routes {
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                count.relay.hash(&mut hasher);
                capture.since_seconds.hash(&mut hasher);
                capture.until_seconds.hash(&mut hasher);
                match route {
                    TransportReconciliationRoute::Group(id) => {
                        0u8.hash(&mut hasher);
                        id.hash(&mut hasher);
                    }
                    TransportReconciliationRoute::Inbox => 1u8.hash(&mut hasher),
                }
                total = total.wrapping_add(hasher.finish());
                entries += 1;
            }
        }
    }
    let mut final_hasher = std::collections::hash_map::DefaultHasher::new();
    entries.hash(&mut final_hasher);
    total.hash(&mut final_hasher);
    final_hasher.finish()
}

pub(super) fn route_fingerprint(
    route: &super::RunnerRoute,
    tails: &dyn super::tails::LiveTailRead,
) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    route.group_id.hash(&mut hasher);
    route.unrecoverable.hash(&mut hasher);
    route.local_epoch.hash(&mut hasher);
    route.goal_until.hash(&mut hasher);
    route.required.len().hash(&mut hasher);
    for relay in &route.required {
        relay.hash(&mut hasher);
        tails.history_end(&route.route, relay).hash(&mut hasher);
    }
    route.best_effort.len().hash(&mut hasher);
    for relay in &route.best_effort {
        relay.hash(&mut hasher);
        tails.history_end(&route.route, relay).hash(&mut hasher);
    }
    hasher.finish()
}

fn routes_and_tails_hash_with(
    routes: &[super::RunnerRoute],
    mut fingerprint_for: impl FnMut(&super::RunnerRoute) -> u64,
) -> u64 {
    let mut total = std::collections::hash_map::DefaultHasher::new();
    routes.len().hash(&mut total);
    for route in routes {
        let fp = fingerprint_for(route);
        match &route.route {
            TransportReconciliationRoute::Group(id) => {
                0u8.hash(&mut total);
                id.hash(&mut total);
            }
            TransportReconciliationRoute::Inbox => 1u8.hash(&mut total),
        }
        fp.hash(&mut total);
    }
    total.finish()
}

fn routes_and_tails_hash(
    routes: &[super::RunnerRoute],
    tails: &dyn super::tails::LiveTailRead,
) -> u64 {
    routes_and_tails_hash_with(routes, |route| route_fingerprint(route, tails))
}

fn routes_and_tails_hash_from_fingerprints(
    routes: &[super::RunnerRoute],
    fingerprints: &BTreeMap<TransportReconciliationRoute, u64>,
) -> u64 {
    routes_and_tails_hash_with(routes, |route| {
        fingerprints.get(&route.route).copied().unwrap_or(0)
    })
}

pub(super) fn route_fingerprints(
    routes: &[super::RunnerRoute],
    tails: &dyn super::tails::LiveTailRead,
) -> BTreeMap<TransportReconciliationRoute, u64> {
    routes
        .iter()
        .map(|route| (route.route.clone(), route_fingerprint(route, tails)))
        .collect()
}

fn diff_route_fingerprints(
    prev: &BTreeMap<TransportReconciliationRoute, u64>,
    current: &BTreeMap<TransportReconciliationRoute, u64>,
) -> Option<Vec<TransportReconciliationRoute>> {
    if prev.len() != current.len() {
        return None;
    }
    let mut changed = Vec::new();
    for (route, fp) in current {
        let prev_fp = prev.get(route)?;
        if prev_fp != fp {
            changed.push(route.clone());
        }
    }
    Some(changed)
}

/// What one account gives its runner.
pub(crate) struct AccountRunnerHost {
    turns: mpsc::Sender<RunnerTurn>,
    relay_caps: RelayCapsCache,
    relay_safety: transport_nostr::RelaySafetyPolicy,
    relay_plane: MarmotRelayPlane,
    account_id: MemberId,
    /// The account's public key, its inbox's `#p`. An account id that is no
    /// 32-byte key has no inbox the runner can ask for.
    inbox: Option<[u8; 32]>,
    /// Where the account's recovery status reads the routes the runner's
    /// last survey found catching up.
    catching_up: watch::Sender<Option<Arc<BTreeSet<TransportReconciliationRoute>>>>,
    /// The account's relay pool. An account whose transport has not
    /// registered yet has none, so each debt turn looks again until it does.
    relay_client: Mutex<Option<NostrSdkRelayClient>>,
    /// Last fence-input snapshot and live-fence list pushed via `fence_live_frames`.
    /// Written only on the account worker. [`RunnerHost::next_fence_expiration`]
    /// locks it on an async worker, so hold the lock only to read or replace
    /// the state, never across a ledger read.
    last_fenced: Arc<Mutex<Option<Arc<LastFenced>>>>,
    last_housekeeping: Arc<Mutex<Option<LastHousekeepingState>>>,
    #[cfg(any(test, feature = "test-support"))]
    test_session_clock: Option<crate::test_support::ManualSessionClock>,
}

impl AccountRunnerHost {
    /// Send `run` to the client's owner and wait for its answer. `None` once
    /// nobody serves the account's turns, or when `run` answers nothing.
    async fn on_client<T, F>(&self, kind: RunnerTurnKind, run: F) -> Option<T>
    where
        T: Send + 'static,
        F: for<'c> FnOnce(&'c mut AppClient) -> ClientFuture<'c, Option<T>> + Send + 'static,
    {
        let (reply, answer) = oneshot::channel();
        let turn = RunnerTurn {
            run: Box::new(move |client| {
                Box::pin(async move {
                    if let Some(value) = run(client).await {
                        let _ = reply.send(value);
                    }
                })
            }),
            kind,
        };
        self.turns.send(turn).await.ok()?;
        answer.await.ok()
    }

    fn relay_client(&self) -> std::sync::MutexGuard<'_, Option<NostrSdkRelayClient>> {
        self.relay_client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Look for the account's relay pool if the runner has none yet. It
    /// reads the plane's account contexts and dials nothing.
    async fn find_relay_client(&self) {
        if self.relay_client().is_some() {
            return;
        }
        let found = self
            .relay_plane
            .account_history_relay_client(&self.account_id)
            .await;
        if found.is_some() {
            *self.relay_client() = found;
        }
    }

    fn sdk_relay(
        &self,
        relay: &str,
        caps: Option<RelayCaps>,
        request_timeout: Duration,
    ) -> Option<SdkSweepRelay> {
        let endpoint = RelayUrl::parse(relay).ok()?;
        Some(SdkSweepRelay::from_optional_caps(
            self.relay_client().as_ref()?,
            endpoint,
            caps,
            request_timeout,
        ))
    }

    /// Execute a survey/housekeeping debt turn (`Full`: account-wide
    /// preparation mutations; `ScopedGroup(group_id)`: target-group epoch-gap
    /// handoffs only, sparing unrelated groups' recovery obligations; `None`:
    /// per-lane begin turn skipping housekeeping while still reading live state
    /// and pushing updated live fences).
    async fn run_debt_turn<T, F>(
        &self,
        housekeeping: DebtHousekeeping,
        paused: Option<watch::Receiver<bool>>,
        turn: F,
    ) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        // Ensure sweeps/compares find the pool once the account's transport
        // has registered one.
        self.find_relay_client().await;
        let inbox = self.inbox;
        let last_fenced = Arc::clone(&self.last_fenced);
        let last_housekeeping = Arc::clone(&self.last_housekeeping);
        let full_housekeeping = matches!(housekeeping, DebtHousekeeping::Full);
        let kind = if matches!(housekeeping, DebtHousekeeping::None) {
            RunnerTurnKind::Begin
        } else {
            RunnerTurnKind::Debt
        };
        self.on_client(kind, move |client| {
            Box::pin(async move {
                let app = runner_storage(client)?;
                let now = client.wall_now_seconds();
                let block_in_place = client.runtime.block_in_place_on_multi_thread();
                let maintenance_paused = paused.as_ref().is_some_and(|p| *p.borrow());
                let housekeeping_res = match housekeeping {
                    DebtHousekeeping::Full => maybe_block_in_place(block_in_place, || {
                        prepare_debt_housekeeping(
                            client,
                            &app,
                            now,
                            !maintenance_paused,
                            &last_housekeeping,
                        )
                    }),
                    DebtHousekeeping::ScopedGroup(ref group_id) => {
                        maybe_block_in_place(block_in_place, || {
                            prepare_scoped_group_housekeeping(client, group_id)
                        })
                    }
                    DebtHousekeeping::None => Ok(()),
                };
                if let Err(error) = housekeeping_res {
                    if full_housekeeping {
                        *last_housekeeping
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                    }
                    return Some(Err(error));
                }
                let (tails, live) = client.recovery_runner_live_state(&app, now).await;
                let routing_version = client.routing.version();
                let connection_serial = app.connection_serial();
                let (result, fences) = match maybe_block_in_place(block_in_place, || {
                    let mut routes = client.recovery_runner_routes_at(now)?;
                    if inbox.is_none() {
                        routes.retain(|route| route.route != TransportReconciliationRoute::Inbox);
                    }
                    let audit =
                        |group: Option<&[u8]>, kind| client.record_runner_audit(group, kind);
                    let debt = DebtTurn {
                        app: &app,
                        routes: &routes,
                        now,
                        tails: &*tails,
                        live_counts: &live.counts,
                        live_held_frames: &live.held_frames,
                        inbox: inbox.unwrap_or_default(),
                        audit: &audit,
                        audits: client.audit_v5_enabled(),
                        repair_until: None,
                    };
                    let pre_turn_data_version = app.data_version()?;
                    let pre_turn_non_uncover_rev = app.recovery_non_uncover_fence_revision();
                    let pre_turn_coverage_mark = app.recovery_coverage_mark()?;
                    let mut admission = Admission::new(&debt);
                    let result = turn(&debt, &mut admission);
                    let paused_scope = admission.take_paused_refresh_scope();
                    let mut lazy_route_fingerprints = admission.take_route_fingerprints();
                    let inputs_hash = match lazy_route_fingerprints.as_ref() {
                        Some(fps) => routes_and_tails_hash_from_fingerprints(&routes, fps),
                        None => routes_and_tails_hash(&routes, &*tails),
                    };
                    let current = LastFencedState {
                        replay_generation: live.replay_generation,
                        ticket: live.ticket,
                        routing_version,
                        connection_serial,
                        data_version: app.data_version()?,
                        fence_revision: app.recovery_fence_revision(),
                        non_uncover_fence_revision: app.recovery_non_uncover_fence_revision(),
                        coverage_mark: app.recovery_coverage_mark()?,
                        captures_hash: live_captures_hash(&live.counts),
                        inputs_hash,
                        computed_at: now,
                    };
                    let prev_fenced = last_fenced
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    let prev_fenced = prev_fenced.as_deref();
                    let expected_post_turn_non_uncover = pre_turn_non_uncover_rev
                        .saturating_add(admission.own_fence_non_uncover_delta());
                    let unattributed_non_uncover =
                        current.non_uncover_fence_revision != expected_post_turn_non_uncover;
                    let mid_turn_uncover = current.coverage_mark != pre_turn_coverage_mark;
                    let mid_turn_external_commit = current.data_version != pre_turn_data_version;
                    let fences = if result.is_ok() {
                        let scoped_changes = if let (Some(_), Some(prev)) =
                            (paused_scope.as_ref(), prev_fenced)
                            && !admission.fences_or_staged_invalidated()
                            && current.computed_at >= prev.last_state.computed_at
                            && prev.last_state.replay_generation == current.replay_generation
                            && prev.last_state.ticket == current.ticket
                            && prev.last_state.captures_hash == current.captures_hash
                            && prev.last_state.routing_version == current.routing_version
                            && prev.last_state.connection_serial == current.connection_serial
                            && prev.last_state.data_version == pre_turn_data_version
                            && !mid_turn_external_commit
                            && prev.last_state.non_uncover_fence_revision
                                == pre_turn_non_uncover_rev
                            && !unattributed_non_uncover
                        {
                            let changed_tail_routes =
                                if prev.last_state.inputs_hash == current.inputs_hash {
                                    Some(Vec::new())
                                } else {
                                    let current_fps =
                                        lazy_route_fingerprints.get_or_insert_with(|| {
                                            Arc::new(route_fingerprints(&routes, &*tails))
                                        });
                                    diff_route_fingerprints(&prev.route_fingerprints, current_fps)
                                };
                            let uncovered_routes =
                                if prev.last_state.coverage_mark == current.coverage_mark {
                                    Some(Vec::new())
                                } else {
                                    app.recovery_coverage_uncovered_routes_since(
                                        prev.last_state.coverage_mark,
                                    )?
                                };
                            match (changed_tail_routes, uncovered_routes) {
                                (Some(mut routes), Some(uncovered)) => {
                                    routes.extend(uncovered);
                                    Some(routes)
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };
                        if let (Some(mut scope), Some(prev), Some(changed_routes)) =
                            (paused_scope, prev_fenced, scoped_changes)
                        {
                            // Merge routes dirtied by scoped settlement
                            // turns, route-local uncovers / receipt
                            // releases, route-local tail changes, and any
                            // quiet fenced group whose cached status
                            // expired at or before `now` (e.g. a relay
                            // cooldown ending or a clock-bounded active
                            // member starting to owe).
                            scope.extend(prev.dirty_routes.iter().cloned());
                            if !prev.dirty_relays.is_empty() {
                                for route in &routes {
                                    if route
                                        .required
                                        .iter()
                                        .any(|relay| prev.dirty_relays.contains(relay))
                                    {
                                        scope.insert(route.route.clone());
                                    }
                                }
                            }
                            scope.extend(changed_routes);
                            for (routes, expires_at) in &prev.snapshot.clock_sensitive {
                                if *expires_at <= now {
                                    scope.extend(routes.iter().cloned());
                                }
                            }
                            if scope.is_empty()
                                && prev.last_state.non_uncover_fence_revision
                                    == current.non_uncover_fence_revision
                                && prev.last_state.coverage_mark == current.coverage_mark
                                && prev.last_state.inputs_hash == current.inputs_hash
                            {
                                None
                            } else {
                                if mid_turn_uncover {
                                    admission.invalidate_all();
                                }
                                let refreshed = admission
                                    .live_fences_snapshot_for_scope(&prev.snapshot, &scope)?;
                                let fps = lazy_route_fingerprints.take().unwrap_or_else(|| {
                                    Arc::new(route_fingerprints(&routes, &*tails))
                                });
                                Some((refreshed, prev.full_state, current, fps))
                            }
                        } else {
                            let needs_fences = admission.fences_or_staged_invalidated()
                                || !prev_fenced.is_some_and(|prev| {
                                    prev.full_snapshot_holds(
                                        &current,
                                        pre_turn_data_version,
                                        pre_turn_non_uncover_rev,
                                    )
                                });
                            if needs_fences {
                                if unattributed_non_uncover
                                    || mid_turn_uncover
                                    || mid_turn_external_commit
                                {
                                    admission.invalidate_all();
                                }
                                let snapshot = admission.live_fences_snapshot()?;
                                let fps = lazy_route_fingerprints.take().unwrap_or_else(|| {
                                    Arc::new(route_fingerprints(&routes, &*tails))
                                });
                                Some((snapshot, current, current, fps))
                            } else {
                                None
                            }
                        }
                    } else {
                        None
                    };
                    Ok::<_, cgka_traits::storage::StorageError>((result, fences))
                }) {
                    Ok(outcome) => outcome,
                    Err(error) => return Some(Err(error)),
                };
                if let Some((snapshot, full_state, last_state, route_fingerprints)) = fences {
                    client
                        .fence_live_frames(live.ticket, &snapshot.fences)
                        .await;
                    *last_fenced
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(Arc::new(LastFenced {
                            full_state,
                            last_state,
                            snapshot,
                            route_fingerprints,
                            dirty_routes: BTreeSet::new(),
                            dirty_relays: BTreeSet::new(),
                        }));
                }
                Some(result)
            })
        })
        .await
    }
}

use crate::runtime::maybe_block_in_place;

enum DebtHousekeeping {
    Full,
    ScopedGroup(Vec<u8>),
    None,
}

/// Target-group-only preparation for `catch_up_group` debt turns (mdk#2283):
/// checks epoch-gap handoffs strictly for `group_id` without scanning or
/// retiring unrelated groups' recovery rows or running account-wide pruning.
fn prepare_scoped_group_housekeeping(client: &mut AppClient, group_id: &[u8]) -> StorageResult<()> {
    let group_id = cgka_traits::GroupId::new(group_id.to_vec());
    client.queue_epoch_gap_handoff_for_group(&group_id);
    client
        .check_direct_epoch_handoff_for_group(&group_id)
        .map_err(|error| match error {
            crate::AppError::Storage(error) => error,
            error => cgka_traits::StorageError::Backend(error.privacy_safe_kind().into()),
        })
}

/// Account-level preparation run before survey/admission/repair debt turns (not
/// per-lane begin turns).
fn prepare_debt_housekeeping(
    client: &mut AppClient,
    app: &SqliteAppStorage,
    now: u64,
    run_epoch_gap_handoffs: bool,
    last_housekeeping: &Mutex<Option<LastHousekeepingState>>,
) -> StorageResult<()> {
    client.settle_recovery_route_changes(app, now)?;
    let connection_serial = app.connection_serial();
    let data_version = app.data_version()?;
    let engine_open = !client.engine_storage.is_closed();
    let notice_writes = engine_open.then(|| client.engine_storage.recovery_notice_write_count());
    let routed_snapshot = engine_open
        .then(|| routed_groups_committed_snapshot(client))
        .flatten();
    let routing_version = routed_snapshot.map_or_else(|| client.routing.version(), |(rv, _)| rv);
    let routed_max_committed = routed_snapshot.map(|(_, max)| max);
    let unhydrated_groups = client.runtime.unhydrated_group_ids().len();
    let quarantined_groups = client.runtime.quarantined_group_count();
    let pending_epoch_handoffs = client.history_recovery.state.pending_epoch_handoffs.len();
    let prev_hk = *last_housekeeping
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let base_matches = match (prev_hk, routed_max_committed, notice_writes) {
        (Some(prev), Some(rc), Some(nw)) => {
            prev.connection_serial == connection_serial
                && prev.routing_version == routing_version
                && prev.data_version == data_version
                && prev.routed_max_committed == rc
                && prev.notice_writes == nw
        }
        _ => false,
    };
    // After the goals, so a rejoin retires what they owe.
    if !base_matches {
        client.settle_recovery_rejoins(app, now)?;
    }
    client.prune_runner_retention(app, now)?;
    let mut handoffs_settled = false;
    if run_epoch_gap_handoffs {
        // An advance queues local reassessment; a sweep alone ends no gap.
        // Runs before the turn's `epoch_gap::advance` so a direct client whose
        // local epoch already advanced clears the resolved gap before any retry
        // visit can burn budget or uncover coverage. Skipped on paused
        // background wakes so quiet parked/pending epoch gaps are not scanned.
        let post_prune_dv = app.data_version()?;
        let post_prune_open = !client.engine_storage.is_closed();
        let post_prune_nw =
            post_prune_open.then(|| client.engine_storage.recovery_notice_write_count());
        let post_prune_rc = post_prune_open
            .then(|| routed_groups_committed_snapshot(client))
            .flatten()
            .filter(|(rv, _)| *rv == routing_version)
            .map(|(_, max)| max);
        let skip_queue_handoffs = base_matches
            && prev_hk.is_some_and(|prev| {
                prev.handoffs_match(
                    unhydrated_groups,
                    quarantined_groups,
                    pending_epoch_handoffs,
                    post_prune_dv,
                    post_prune_rc,
                    post_prune_nw,
                )
            })
            && !client.history_recovery.has_buffered_epoch_gap_arms();
        if skip_queue_handoffs {
            handoffs_settled = true;
        } else {
            handoffs_settled = client.try_queue_epoch_gap_handoffs();
        }
        client
            .check_direct_epoch_handoffs()
            .map_err(|error| match error {
                crate::AppError::Storage(error) => error,
                error => cgka_traits::StorageError::Backend(error.privacy_safe_kind().into()),
            })?;
    }
    let hk_dv = app.data_version()?;
    let hk_open = !client.engine_storage.is_closed();
    let hk_nw = hk_open.then(|| client.engine_storage.recovery_notice_write_count());
    let hk_snapshot = hk_open
        .then(|| routed_groups_committed_snapshot(client))
        .flatten();
    let hk_routing_version = hk_snapshot.map_or_else(|| client.routing.version(), |(rv, _)| rv);
    let hk_rc = hk_snapshot.map(|(_, max)| max);
    let hk_pending_handoffs = client.history_recovery.state.pending_epoch_handoffs.len();
    let carried_handoffs = if run_epoch_gap_handoffs {
        handoffs_settled
    } else {
        base_matches
            && prev_hk.is_some_and(|prev| {
                prev.handoffs_match(
                    unhydrated_groups,
                    quarantined_groups,
                    hk_pending_handoffs,
                    hk_dv,
                    hk_rc,
                    hk_nw,
                )
            })
    };
    // Discard the cache entry if a sibling DB connection committed during
    // housekeeping (between the pre-scan `data_version` sample and this stamp),
    // if routing moved mid-housekeeping, or if a routed group received a
    // committed write mid-housekeeping; stamping the post-scan counters would
    // mark an uninspected write as already settled so the next unchanged turn
    // would skip it.
    *last_housekeeping
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = match (hk_rc, hk_nw) {
        (Some(rc), Some(nw))
            if hk_dv == data_version
                && hk_routing_version == routing_version
                && Some(rc) == routed_max_committed =>
        {
            Some(LastHousekeepingState {
                connection_serial,
                routing_version,
                data_version: hk_dv,
                routed_max_committed: rc,
                notice_writes: nw,
                unhydrated_groups: client.runtime.unhydrated_group_ids().len(),
                quarantined_groups: client.runtime.quarantined_group_count(),
                pending_epoch_handoffs: hk_pending_handoffs,
                ran_epoch_gap_handoffs: carried_handoffs,
            })
        }
        _ => None,
    };
    Ok(())
}

#[async_trait]
impl RunnerHost for AccountRunnerHost {
    async fn turn<T, F>(&self, turn: F) -> Option<T>
    where
        F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
        T: Send + 'static,
    {
        self.on_client(RunnerTurnKind::Bookkeeping, move |client| {
            Box::pin(async move {
                maybe_block_in_place(client.runtime.block_in_place_on_multi_thread(), || {
                    let app = runner_storage(client)?;
                    let audit =
                        |group: Option<&[u8]>, kind| client.record_runner_audit(group, kind);
                    Some(turn(&WorkerTurn {
                        app: &app,
                        now: client.wall_now_seconds(),
                        audit: &audit,
                    }))
                })
            })
        })
        .await
    }

    async fn scoped_turn<T, F>(
        &self,
        routes: BTreeSet<TransportReconciliationRoute>,
        turn: F,
    ) -> Option<T>
    where
        F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
        T: Send + 'static,
    {
        let last_fenced = Arc::clone(&self.last_fenced);
        self.on_client(RunnerTurnKind::Bookkeeping, move |client| {
            Box::pin(async move {
                maybe_block_in_place(client.runtime.block_in_place_on_multi_thread(), || {
                    let app = runner_storage(client)?;
                    let before_data_version = app.data_version().ok();
                    let before_rev = app.recovery_fence_revision();
                    let before_non_uncover = app.recovery_non_uncover_fence_revision();
                    let before_own_non_uncover = app.own_recovery_non_uncover_fence_revision();
                    let before_relay_mark = app.recovery_relay_health_mark();
                    let audit =
                        |group: Option<&[u8]>, kind| client.record_runner_audit(group, kind);
                    let value = turn(&WorkerTurn {
                        app: &app,
                        now: client.wall_now_seconds(),
                        audit: &audit,
                    });
                    let after_data_version = app.data_version().ok();
                    let after_rev = app.recovery_fence_revision();
                    let after_non_uncover = app.recovery_non_uncover_fence_revision();
                    let after_own_non_uncover = app.own_recovery_non_uncover_fence_revision();
                    if let (Some(before_dv), Some(after_dv)) =
                        (before_data_version, after_data_version)
                        && after_dv == before_dv
                        && (after_non_uncover != before_non_uncover || after_rev != before_rev)
                        && after_non_uncover.saturating_sub(before_non_uncover)
                            == after_own_non_uncover.saturating_sub(before_own_non_uncover)
                    {
                        let (_, changed_relays) =
                            app.recovery_relay_health_changed_relays_since(before_relay_mark);
                        if let Some(changed_relays) = changed_relays {
                            let mut guard = last_fenced
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(prev) = guard.as_mut()
                                && prev.last_state.data_version == before_dv
                                && prev.last_state.non_uncover_fence_revision == before_non_uncover
                            {
                                let prev = Arc::make_mut(prev);
                                prev.last_state.fence_revision = after_rev;
                                prev.last_state.non_uncover_fence_revision = after_non_uncover;
                                prev.dirty_routes.extend(routes);
                                prev.dirty_relays.extend(changed_relays);
                            }
                        }
                    }
                    Some(value)
                })
            })
        })
        .await
    }

    async fn debt_turn<T, F>(
        &self,
        paused: Option<watch::Receiver<bool>>,
        turn: F,
    ) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.run_debt_turn(DebtHousekeeping::Full, paused, turn)
            .await
    }

    async fn scoped_debt_turn<T, F>(&self, group_id: Vec<u8>, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.run_debt_turn(DebtHousekeeping::ScopedGroup(group_id), None, turn)
            .await
    }

    async fn begin_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.run_debt_turn(DebtHousekeeping::None, None, turn).await
    }

    async fn relay_caps(&self, relay: &str) -> Option<RelayCaps> {
        self.relay_caps
            .caps_with_policy(relay, &self.relay_safety)
            .await
    }

    fn supports_group_batch_slice(&self, relay: &str) -> bool {
        RelayUrl::parse(relay).is_ok() && self.relay_client().is_some()
    }

    fn sweep_relay(
        &self,
        relay: &str,
        caps: Option<RelayCaps>,
        request_timeout: Duration,
    ) -> Option<Box<dyn SweepRelay>> {
        Some(Box::new(self.sdk_relay(relay, caps, request_timeout)?))
    }

    fn compare_relay(
        &self,
        relay: &str,
        caps: RelayCaps,
        request_timeout: Duration,
    ) -> Option<Box<dyn CompareRelay>> {
        Some(Box::new(self.sdk_relay(
            relay,
            Some(caps),
            request_timeout,
        )?))
    }

    async fn deliveries(&self, relay: &str, event: Event) -> Option<Vec<TransportDelivery>> {
        let Ok(event) = NostrTransportEvent::from_nostr_event(&event) else {
            return Some(Vec::new());
        };
        let fetched = NostrRelayEvent {
            endpoint: TransportEndpoint(relay.to_owned()),
            subscription_id: None,
            event,
        };
        // The adapter routes by the subscriptions it has installed, which
        // trail the routes a debt turn read: a valid event from a relay the
        // account was just given routes nowhere until they catch up.
        match self
            .relay_plane
            .recovered_deliveries_for_account(&self.account_id, fetched)
            .await
        {
            Ok(deliveries) if deliveries.is_empty() => {
                tracing::debug!(
                    target: TARGET,
                    method = "deliveries",
                    "recovery runner fetched an event no installed subscription routes yet"
                );
                None
            }
            Ok(deliveries) => Some(deliveries),
            // Only an invalid event fails to route.
            Err(_) => {
                tracing::debug!(
                    target: TARGET,
                    method = "deliveries",
                    "recovery runner dropped an invalid fetched event"
                );
                Some(Vec::new())
            }
        }
    }

    async fn admit_staged(
        &self,
        deliveries: Vec<TransportDelivery>,
        scope_group: Option<cgka_traits::GroupId>,
    ) -> Option<Vec<Result<Admitted, &'static str>>> {
        self.on_client(RunnerTurnKind::Admit, move |client| {
            Box::pin(async move {
                let mut outcomes = Vec::with_capacity(deliveries.len());
                let mut inventory = Vec::with_capacity(deliveries.len());
                let mut needs_flush = false;
                let mut persist_failed = false;
                let mut saw_error = false;
                let mut last_flushed_index = 0usize;
                let mut last_flushed_inventory_len = 0usize;
                for delivery in deliveries {
                    let (outcome, did_flush) = match admit_with_flush(
                        client,
                        &delivery,
                        &mut inventory,
                        DeliveryFlush::Deferred,
                        scope_group.as_ref(),
                    )
                    .await
                    {
                        Ok((admitted, flushed)) => (Ok(admitted), flushed),
                        Err((kind, failed_persist)) => {
                            saw_error = true;
                            persist_failed = failed_persist;
                            (Err(kind), false)
                        }
                    };
                    let stopped = !matches!(outcome, Ok(Admitted::Kept | Admitted::Refused));
                    match &outcome {
                        Ok(Admitted::Kept) => {
                            if did_flush {
                                needs_flush = false;
                                last_flushed_index = outcomes.len() + 1;
                                last_flushed_inventory_len = inventory.len();
                            } else {
                                needs_flush = true;
                            }
                        }
                        Ok(Admitted::Refused) => {
                            if did_flush {
                                needs_flush = false;
                                last_flushed_index = outcomes.len() + 1;
                                last_flushed_inventory_len = inventory.len();
                            } else if !needs_flush && !client.has_pending_recovered_batch_save() {
                                last_flushed_index = outcomes.len() + 1;
                                last_flushed_inventory_len = inventory.len();
                            }
                        }
                        Ok(Admitted::NoTrace) => {
                            if did_flush {
                                needs_flush = false;
                                last_flushed_index = outcomes.len() + 1;
                                last_flushed_inventory_len = inventory.len();
                            }
                        }
                        Err(_) => {}
                    }
                    outcomes.push(outcome);
                    // Same bounded batch as comparison admission. Publish any
                    // effects or honor self-removal before another input; a
                    // failed/untraced prefix never admits anything newer. An
                    // event refused for resources is let go of, so the rest
                    // of the batch goes on.
                    if stopped
                        || client.device_unlinked()
                        || client.has_pending_effect_projections()
                    {
                        break;
                    }
                }
                if persist_failed {
                    // The last delivery already failed `StatePersist`. Any
                    // unflushed prefix before it shares the unsaved checkpoint,
                    // so drop it from settled outcomes and inventory so retry
                    // flushes them cleanly.
                    let failed = outcomes.pop();
                    outcomes.truncate(last_flushed_index);
                    inventory.truncate(last_flushed_inventory_len);
                    if let Some(failed) = failed {
                        outcomes.push(failed);
                    }
                } else if (needs_flush || client.has_pending_recovered_batch_save())
                    && let Err(error) = maybe_block_in_place(
                        client.runtime.block_in_place_on_multi_thread(),
                        || client.flush_recovered_delivery_batch(scope_group.as_ref()),
                    )
                {
                    saw_error = true;
                    outcomes.truncate(last_flushed_index);
                    inventory.truncate(last_flushed_inventory_len);
                    outcomes.push(Err(error.privacy_safe_kind()));
                }
                if saw_error {
                    client.open_read_state_unit();
                }
                // Before the runner's settle can let any staged copy go.
                maybe_block_in_place(client.runtime.block_in_place_on_multi_thread(), || {
                    client.record_deferred_reconciliation_items(&inventory);
                });
                Some(outcomes)
            })
        })
        .await
    }

    fn now_seconds(&self) -> u64 {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(clock) = &self.test_session_clock {
            return clock.wall_secs();
        }
        crate::unix_now_seconds()
    }

    fn relay_connections(&self) -> Option<watch::Receiver<BTreeMap<String, u64>>> {
        self.relay_client()
            .as_ref()
            .map(NostrSdkRelayClient::relay_connections)
    }

    fn relays_heard(&self) -> Option<watch::Receiver<BTreeMap<String, u64>>> {
        self.relay_client()
            .as_ref()
            .map(NostrSdkRelayClient::relays_heard)
    }

    fn transport_stopping(&self) -> bool {
        self.relay_plane.is_shutting_down()
    }

    fn surveyed(&self, catching_up: Arc<BTreeSet<TransportReconciliationRoute>>) {
        self.catching_up.send_if_modified(|last| {
            let changed = match last.as_ref() {
                Some(prev) => !Arc::ptr_eq(prev, &catching_up) && prev != &catching_up,
                None => true,
            };
            if changed {
                *last = Some(catching_up);
            }
            changed
        });
    }

    fn next_fence_expiration(&self) -> Option<u64> {
        self.last_fenced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|last| {
                last.snapshot
                    .clock_sensitive
                    .iter()
                    .map(|(_, expires_at)| *expires_at)
                    .min()
            })
    }

    async fn record_recovery_failure(
        &self,
        relay: &str,
        failure: transport_nostr_adapter::RelayRecoveryFailure,
    ) {
        self.relay_plane
            .record_relay_recovery_failure(&TransportEndpoint(relay.to_owned()), failure)
            .await;
    }
}

/// Admit one staged delivery through the account's recovered-ingest path. An
/// event the account holds, or now persisted, is kept; one the engine refused
/// for its group's resources after it could not open it is reported so
/// admission lets it go; any other the engine kept no trace of stays
/// fetchable. A quarantined group's refusal is the latter: its gate refuses
/// before any peel, so the event may open once the quarantine lifts. A plain
/// message's or a held event's inventory row joins `inventory`, which the
/// command records once at its end; structural input records its own row at
/// once, as the native path's turns do (`InventoryWrite::NativeTurn`).
#[cfg(test)]
async fn admit(
    client: &mut AppClient,
    delivery: &TransportDelivery,
    inventory: &mut Vec<InventoryRecord>,
) -> Result<Admitted, &'static str> {
    admit_with_flush(client, delivery, inventory, DeliveryFlush::Immediate, None)
        .await
        .map(|(admitted, _)| admitted)
        .map_err(|(kind, _)| kind)
}

async fn admit_with_flush(
    client: &mut AppClient,
    delivery: &TransportDelivery,
    inventory: &mut Vec<InventoryRecord>,
    flush: DeliveryFlush,
    scope_group: Option<&cgka_traits::GroupId>,
) -> Result<(Admitted, bool), (&'static str, bool)> {
    let (summary, settled, record, flushed) = client
        .admit_recovered_delivery_with_flush(
            delivery,
            InventoryWrite::NativeTurn,
            flush,
            scope_group,
        )
        .await
        .map_err(|(error, persist_failed)| (error.privacy_safe_kind(), persist_failed))?;
    inventory.extend(record);
    client.pending_applied_sync_summary.merge(summary);
    let admitted = match settled {
        RecoveredDelivery::AlreadyHeld
        | RecoveredDelivery::Ingested {
            unpersisted: false,
            refused_group: None,
        } => Admitted::Kept,
        RecoveredDelivery::Ingested {
            refused_group: Some(group),
            ..
        } if !crate::client::group_is_quarantined(&client.runtime, &group) => Admitted::Refused,
        RecoveredDelivery::Ingested { .. } => Admitted::NoTrace,
    };
    Ok((admitted, flushed))
}

/// The account's app storage for one turn. `None` once it is closed, which
/// stops the runner.
fn runner_storage(client: &AppClient) -> Option<SqliteAppStorage> {
    match client.app.account_storage(&client.state.label) {
        Ok(storage) => Some(storage.app_storage()),
        Err(error) => {
            tracing::debug!(
                target: TARGET,
                method = "runner_turn",
                error_kind = error.privacy_safe_kind(),
                "recovery runner turn found no account storage"
            );
            None
        }
    }
}

/// Refunds the attempts a runner left unsettled when its owner lets go of
/// it: after a stop, an abort, or a dropped in-place pass. Its owner serves no
/// more of the runner's turns by then, so what is left will never settle. It
/// writes only to storage already open, so once `shutdown_and_close` has
/// closed storage it refunds nothing.
struct OpenAttemptRefund {
    open: OpenAttempts,
    app: MarmotApp,
    label: String,
    policy: RecoveryUnitPolicy,
}

impl Drop for OpenAttemptRefund {
    fn drop(&mut self) {
        if self.open.is_empty() {
            return;
        }
        if let Some(storage) = self.app.open_account_storage(&self.label) {
            self.open.refund(
                &storage.app_storage(),
                &self.policy,
                self.app.wall_now_seconds(),
            );
        }
    }
}

/// The account's runner before its owner serves it.
struct AccountRunner {
    runner: RecoveryRunner<AccountRunnerHost>,
    handle: RecoveryRunnerHandle,
    turns: mpsc::Receiver<RunnerTurn>,
    refund: OpenAttemptRefund,
}

impl AppClient {
    /// Build the account's runner over this client, woken by its routing's
    /// chokepoint bumps. Its turns wait until this client's owner serves them.
    async fn build_recovery_runner(&self) -> AccountRunner {
        self.routing.track_route_changes();
        // Sized for the runner loop plus up to `RUNNER_MAX_CONCURRENT_RELAY_LANES`
        // concurrent per-relay lane tasks submitting worker turns without
        // needlessly serializing on channel capacity.
        let (turns_tx, turns) = mpsc::channel(1 + super::policy::RUNNER_MAX_CONCURRENT_RELAY_LANES);
        let account_id = self.adapter.account_id().clone();
        let policy = RecoveryRunnerPolicy {
            wake_scope: match self.app.cursor_persistence() {
                crate::CursorPersistence::Advance => WakeScope::AllDebt,
                crate::CursorPersistence::Frozen => WakeScope::HeldFramesOnly,
            },
            ..RecoveryRunnerPolicy::default()
        };
        let host = AccountRunnerHost {
            turns: turns_tx,
            relay_caps: self.app.inner.relay_caps.clone(),
            relay_safety: self.app.inner.config.relay_safety_policy(),
            relay_client: Mutex::new(
                self.relay_plane
                    .account_history_relay_client(&account_id)
                    .await,
            ),
            relay_plane: self.relay_plane.clone(),
            inbox: <[u8; 32]>::try_from(account_id.as_slice()).ok(),
            account_id,
            catching_up: self.routing.recovery_runner_catching_up(),
            last_fenced: Arc::new(Mutex::new(None)),
            last_housekeeping: Arc::new(Mutex::new(None)),
            #[cfg(any(test, feature = "test-support"))]
            test_session_clock: self.app.inner.test_session_clock.clone(),
        };
        let (runner, handle) = RecoveryRunner::waking_on_with_signals(
            Arc::new(host),
            policy,
            self.history_recovery.state.recovery_credits.clone(),
            self.routing.recovery_runner_wake(),
            self.routing.recovery_runner_connectivity_restored(),
            self.routing.recovery_runner_ended_live_tails(),
            self.runtime.subscribe_maintenance_paused(),
            #[cfg(test)]
            self.app.inner.recovery_runner_paused_idle.clone(),
        );
        let refund = OpenAttemptRefund {
            open: runner.open_attempts(),
            app: self.app.clone(),
            label: self.state.label.clone(),
            policy: policy.unit,
        };
        AccountRunner {
            runner,
            handle,
            turns,
            refund,
        }
    }

    #[cfg(test)]
    pub(crate) async fn build_recovery_runner_for_test(
        &self,
    ) -> (
        RecoveryRunner<AccountRunnerHost>,
        mpsc::Receiver<RunnerTurn>,
    ) {
        let AccountRunner { runner, turns, .. } = self.build_recovery_runner().await;
        (runner, turns)
    }

    /// Whether the worker starts a runner it lacks: no failed ownership
    /// preparation is still owed. A failed one waits for the
    /// paced subscription-refresh retry to prepare again, so a persistent
    /// failure never spins the worker, and other work that refresh still owes
    /// never keeps the runner out.
    pub(crate) fn recovery_runner_due(&self) -> bool {
        !self.history_recovery.state.runner_preparation_owed
    }

    /// Spawn the account's runner, for the account worker to serve.
    pub(crate) async fn spawn_recovery_runner(&mut self) -> Option<SpawnedRunner> {
        if let Err(error) = self.prepare_runner_ownership().await {
            // The worker's existing subscription-refresh retry is paced. A
            // failed conversion or policy installation never starts a runner.
            self.pending_runtime_group_subscription_refresh = true;
            tracing::warn!(target: TARGET, method = "spawn_recovery_runner",
                error_kind = error.privacy_safe_kind(),
                "recovery ownership preparation failed; retry remains armed");
            return None;
        }
        let AccountRunner {
            runner,
            handle,
            turns,
            refund,
        } = self.build_recovery_runner().await;
        Some(SpawnedRunner {
            task: runner.spawn(),
            handle,
            turns,
            _refund: refund,
        })
    }

    /// Give a directly owned client its in-place runner.
    pub(crate) async fn seat_recovery_runner_in_place(&mut self) -> Result<(), crate::AppError> {
        self.prepare_runner_ownership().await?;
        self.seat_in_place().await;
        Ok(())
    }

    async fn seat_in_place(&mut self) {
        self.history_recovery.state.recovery_runner = RunnerSeat::InPlace(Box::new(Some(
            InPlaceRunner::from(self.build_recovery_runner().await),
        )));
    }

    /// One explicit pass of a directly owned client's runner, within the
    /// explicit job's budget: each unit due now runs once, and its turns run
    /// on this client while the pass waits for them. `None` without an
    /// in-place runner.
    ///
    /// A plain function boxes the pass: an unoptimized build gives every
    /// await of an inline pass its own stack slot, so a sync that never runs
    /// one, a worker account's, would still pay for it.
    pub(crate) fn run_recovery_runner_pass(&mut self) -> ClientFuture<'_, Option<PassReport>> {
        Box::pin(async move {
            self.history_recovery.state.direct_handoffs_checked.clear();
            let mut seat = self.take_in_place_runner().await?;
            #[cfg(test)]
            {
                seat.passes += 1;
            }
            let report = {
                let InPlaceRunner { runner, turns, .. } = &mut seat;
                let pass = runner.run_pass(TRANSPORT_RECONCILIATION_QUANTUM);
                tokio::pin!(pass);
                loop {
                    tokio::select! {
                        biased;
                        report = &mut pass => break report,
                        Some(turn) = turns.recv() => turn.serve(self).await,
                    }
                }
            };
            self.history_recovery.state.recovery_runner = RunnerSeat::InPlace(Box::new(Some(seat)));
            Some(report)
        })
    }

    /// This client's in-place runner, out of its seat while it runs. `None`
    /// without one.
    async fn take_in_place_runner(&mut self) -> Option<InPlaceRunner> {
        match &mut self.history_recovery.state.recovery_runner {
            RunnerSeat::Absent => None,
            RunnerSeat::InPlace(seat) => match seat.take() {
                Some(seat) => Some(seat),
                // A pass dropped mid-way took its runner with it, and refunded
                // the attempt it left open.
                None => Some(InPlaceRunner::from(self.build_recovery_runner().await)),
            },
        }
    }

    /// Have the account's runner serve one explicit repair under `bound`
    /// ([`RecoveryRunner::repair`]): `spawned`, the worker's, once its
    /// current step ends, or else this client's in-place one. Its turns run
    /// on this client meanwhile. Once `cancelled` says so the bound's stop is
    /// tripped; on it, or at the deadline, the runner ends, its quantum in
    /// flight interrupting and settling on a turn served here. A repair whose
    /// caller cancelled is `Cancelled` however it ended ([`serve_repair`]).
    /// `Stopped` without a runner.
    pub(crate) async fn repair_through_recovery_runner(
        &mut self,
        spawned: Option<&mut SpawnedRunner>,
        bound: PassBound,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> RepairEnd {
        match spawned {
            Some(spawned) => {
                let handle = spawned.handle.clone();
                let request = bound.clone();
                let repair = async move { handle.repair(request).await };
                serve_repair(self, repair, &mut spawned.turns, &bound, cancelled)
                    .await
                    .end
            }
            None => {
                self.history_recovery.state.direct_handoffs_checked.clear();
                let Some(mut seat) = self.take_in_place_runner().await else {
                    return RepairEnd::Stopped;
                };
                let served = {
                    let InPlaceRunner { runner, turns, .. } = &mut seat;
                    // On the heap: a repair's future carries a pass's.
                    let repair = Box::pin(async { Some(runner.repair(&bound).await) });
                    serve_repair(self, repair, turns, &bound, cancelled).await
                };
                // A runner that never answered is dropped with its seat, and
                // refunds the attempt it left open; the next pass builds a
                // fresh one.
                if served.answered {
                    self.history_recovery.state.recovery_runner =
                        RunnerSeat::InPlace(Box::new(Some(seat)));
                }
                served.end
            }
        }
    }

    /// Have the account's runner serve one bounded single-group catch-up under
    /// `bound` ([`RecoveryRunner::catch_up_group`]): `spawned`, the worker's,
    /// once its current step ends, or else this client's in-place one. Its
    /// turns run on this client meanwhile. `Stopped` without a runner.
    pub(crate) async fn catch_up_group_through_recovery_runner(
        &mut self,
        spawned: Option<&mut SpawnedRunner>,
        request: super::CatchUpRequest,
        bound: PassBound,
        cancelled: &(dyn Fn() -> bool + Sync),
    ) -> CatchUpEnd {
        match spawned {
            Some(spawned) => {
                let handle = spawned.handle.clone();
                let pass_bound = bound.clone();
                let catch_up = async move { handle.catch_up_group_pass(request, pass_bound).await };
                serve_catch_up(self, catch_up, &mut spawned.turns, &bound, cancelled)
                    .await
                    .end
            }
            None => {
                self.history_recovery.state.direct_handoffs_checked.clear();
                let Some(mut seat) = self.take_in_place_runner().await else {
                    return CatchUpEnd::Stopped;
                };
                let served = {
                    let InPlaceRunner { runner, turns, .. } = &mut seat;
                    let catch_up =
                        Box::pin(async { Some(runner.catch_up_group_pass(request, &bound).await) });
                    serve_catch_up(self, catch_up, turns, &bound, cancelled).await
                };
                if served.answered {
                    self.history_recovery.state.recovery_runner =
                        RunnerSeat::InPlace(Box::new(Some(seat)));
                }
                served.end
            }
        }
    }

    /// Whether this directly owned client runs a recovery runner in place.
    pub(crate) fn has_in_place_recovery_runner(&self) -> bool {
        matches!(
            self.history_recovery.state.recovery_runner,
            RunnerSeat::InPlace(_)
        )
    }

    /// Wake the account's runner: its debt or retry state may have changed.
    /// It reads them again; nothing rides on the bump.
    pub(crate) fn wake_recovery_runner(&self) {
        self.routing.wake_recovery_runner();
    }
}

/// Where a client's runner lives.
#[derive(Default)]
pub(crate) enum RunnerSeat {
    /// No in-place runner: the account worker runs the account's runner as
    /// its own task, or the client has not seated one yet.
    #[default]
    Absent,
    /// A directly owned client's runner, run one pass at a time. Empty while
    /// a pass runs. Boxed, so every client carries one pointer for it.
    InPlace(Box<Option<InPlaceRunner>>),
}

/// A directly owned client's runner. Not `Debug`. Dropped mid-pass, it
/// refunds the attempt its pass left open.
pub(crate) struct InPlaceRunner {
    runner: RecoveryRunner<AccountRunnerHost>,
    turns: mpsc::Receiver<RunnerTurn>,
    /// Keeps its hints sender alive for later steering.
    _handle: RecoveryRunnerHandle,
    _refund: OpenAttemptRefund,
    /// Passes started on this runner.
    #[cfg(test)]
    passes: u32,
}

impl From<AccountRunner> for InPlaceRunner {
    fn from(built: AccountRunner) -> Self {
        Self {
            runner: built.runner,
            turns: built.turns,
            _handle: built.handle,
            _refund: built.refund,
            #[cfg(test)]
            passes: 0,
        }
    }
}

/// A worker account's runner task. The worker serves its turns
/// ([`Self::next_turn`]) and stops it on its way out; dropping it aborts the
/// task and refunds the attempts it left open.
pub(crate) struct SpawnedRunner {
    handle: RecoveryRunnerHandle,
    task: JoinHandle<()>,
    turns: mpsc::Receiver<RunnerTurn>,
    /// Declared last: it drops after the task is aborted.
    _refund: OpenAttemptRefund,
}

impl SpawnedRunner {
    /// The next turn the runner sends. Never resolves once its task is gone.
    pub(crate) async fn next_turn(&mut self) -> RunnerTurn {
        match self.turns.recv().await {
            Some(turn) => turn,
            None => std::future::pending().await,
        }
    }

    /// A turn the runner has already sent, if any.
    pub(crate) fn ready_turn(&mut self) -> Option<RunnerTurn> {
        self.turns.try_recv().ok()
    }

    /// Wake it, steer it, or wait for one pass of it, off the worker.
    #[cfg(test)]
    pub(crate) fn handle(&self) -> &RecoveryRunnerHandle {
        &self.handle
    }

    /// Stop the runner while `client`, the account's own, is still open. A
    /// quantum in flight is preempted and settles on it: its storage turns
    /// are served until the task ends or [`STOP_WAIT`] passes, and a turn
    /// already sent by then is still served, so a settle that came in time
    /// keeps its verdict and its bytes. Then the turns close and the task is
    /// aborted, and an attempt it left unsettled is refunded as `Unanswered`:
    /// a slow cancel loses only the relay's verdict and the bytes it read
    /// meanwhile. An admission is refused, so nothing is ingested after the
    /// worker's last publication; its event stays staged for the next runner.
    /// A full shutdown (`shutdown_and_close`) refunds only if storage is still
    /// open when the runner stops; once it is closed nothing settles or is
    /// refunded, and the attempt stays charged until it ages out of the hour.
    pub(crate) async fn stop(self, client: &mut AppClient) {
        self.stop_by(client, tokio::time::Instant::now() + STOP_WAIT)
            .await;
    }

    async fn stop_by(mut self, client: &mut AppClient, deadline: tokio::time::Instant) {
        self.handle.shutdown();
        loop {
            tokio::select! {
                biased;
                _ = &mut self.task => break,
                () = tokio::time::sleep_until(deadline) => break,
                Some(turn) = self.turns.recv() => Self::serve_stopping(turn, client).await,
            }
        }
        // Closed first, so what is served here is what came by the deadline.
        self.turns.close();
        while let Ok(turn) = self.turns.try_recv() {
            Self::serve_stopping(turn, client).await;
        }
    }

    /// Serve a stopping runner's storage turn; refuse an admission.
    async fn serve_stopping(turn: RunnerTurn, client: &mut AppClient) {
        if turn.kind != RunnerTurnKind::Admit {
            turn.serve(client).await;
        }
    }
}

impl Drop for SpawnedRunner {
    fn drop(&mut self) {
        self.handle.shutdown();
        self.task.abort();
    }
}

/// How a bounded foreground runner request ended for its caller.
struct ServedRequest<E> {
    end: E,
    /// The runner answered; one that did not is gone or overstayed.
    answered: bool,
}

/// Serve `turns` on `client` until `request` answers. Whenever `cancelled`
/// says so, trip `bound`'s stop; once it is tripped or the deadline passes,
/// on which the runner ends by itself, give up after [`CANCEL_WAIT`] more.
/// What the runner sent by then is still served, so a settle that came in
/// time keeps its verdict and its bytes. The caller decides `cancelled_end`
/// first (except over a storage failure), so the stop only preempts and a late
/// trip changes no end. An answer of `None`, the runner gone, is `stopped_end`;
/// no answer by the backstop is `deadline_end`.
#[expect(
    clippy::too_many_arguments,
    reason = "client, request future, turns channel, bound, cancellation predicate, and outcome mappers stay distinct"
)]
async fn serve_bounded<E>(
    client: &mut AppClient,
    request: impl Future<Output = Option<E>>,
    turns: &mut mpsc::Receiver<RunnerTurn>,
    bound: &PassBound,
    cancelled: &(dyn Fn() -> bool + Sync),
    stopped_end: E,
    deadline_end: E,
    cancelled_end: E,
    is_failed: fn(&E) -> bool,
) -> ServedRequest<E> {
    tokio::pin!(request);
    let mut poll = tokio::time::interval(CANCEL_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut stopping_by = None;
    let answer = loop {
        tokio::select! {
            biased;
            end = &mut request => break Some(end.unwrap_or(stopped_end)),
            Some(turn) = turns.recv() => turn.serve(client).await,
            _ = poll.tick() => {}
        }
        // After every arm: a runner whose turns come back to back keeps the
        // turn arm ready, so the tick alone could wait forever. Also once the
        // deadline armed the backstop: a cancel then still preempts.
        if cancelled() {
            bound.stop.cancel();
        }
        let now = tokio::time::Instant::now();
        let by = match stopping_by {
            Some(by) => by,
            None if bound.stop.is_cancelled() || now >= bound.deadline => {
                *stopping_by.insert(now + CANCEL_WAIT)
            }
            None => continue,
        };
        if now >= by {
            break None;
        }
    };
    let answered = answer.is_some();
    if !answered {
        while let Ok(turn) = turns.try_recv() {
            turn.serve(client).await;
        }
    }
    let end = match answer {
        Some(end) if is_failed(&end) => end,
        _ if cancelled() => cancelled_end,
        Some(end) => end,
        None => deadline_end,
    };
    ServedRequest { end, answered }
}

async fn serve_repair(
    client: &mut AppClient,
    repair: impl Future<Output = Option<RepairEnd>>,
    turns: &mut mpsc::Receiver<RunnerTurn>,
    bound: &PassBound,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> ServedRequest<RepairEnd> {
    serve_bounded(
        client,
        repair,
        turns,
        bound,
        cancelled,
        RepairEnd::Stopped,
        RepairEnd::Deadline,
        RepairEnd::Cancelled,
        |end| matches!(end, RepairEnd::Failed(_)),
    )
    .await
}

async fn serve_catch_up(
    client: &mut AppClient,
    catch_up: impl Future<Output = Option<CatchUpEnd>>,
    turns: &mut mpsc::Receiver<RunnerTurn>,
    bound: &PassBound,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> ServedRequest<CatchUpEnd> {
    serve_bounded(
        client,
        catch_up,
        turns,
        bound,
        cancelled,
        CatchUpEnd::Stopped,
        CatchUpEnd::TimedOut,
        CatchUpEnd::Cancelled,
        |end| matches!(end, CatchUpEnd::Failed(_)),
    )
    .await
}

/// The worker's runner, if it has one: the next turn its runner sends.
/// Never resolves without one.
pub(crate) async fn next_runner_turn(runner: &mut Option<SpawnedRunner>) -> RunnerTurn {
    match runner {
        Some(runner) => runner.next_turn().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests;

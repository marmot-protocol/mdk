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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    Admission, Admitted, DebtTurn, OpenAttempts, PassBound, PassReport, RecoveryRunner,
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
/// pushed `live_fences`. A `begin_turn` skips its trailing full-account
/// `live_fences()` rescan only when all of these still hold (no DB write to
/// any fence-feeding table/column, unchanged live ticket, routing version,
/// connection serial, and route/tail inputs, clock not stepped backward, and
/// no active relay cooldown / future capture expired) and the turn did not
/// invalidate fences or staging on `Admission`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct LastFencedState {
    ticket: ReplayFenceTicket,
    routing_version: u64,
    connection_serial: u64,
    fence_revision: u64,
    inputs_hash: u64,
    computed_at: u64,
    valid_until: Option<u64>,
}

impl LastFencedState {
    fn still_valid_for(&self, current: &Self) -> bool {
        self.ticket == current.ticket
            && self.routing_version == current.routing_version
            && self.connection_serial == current.connection_serial
            && self.fence_revision == current.fence_revision
            && self.inputs_hash == current.inputs_hash
            && current.computed_at >= self.computed_at
            && self
                .valid_until
                .is_none_or(|until| current.computed_at < until)
    }
}

fn routes_and_tails_fingerprint(
    routes: &[super::RunnerRoute],
    tails: &dyn super::tails::LiveTailRead,
) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    routes.len().hash(&mut hasher);
    for route in routes {
        match &route.route {
            TransportReconciliationRoute::Group(id) => {
                0u8.hash(&mut hasher);
                id.hash(&mut hasher);
            }
            TransportReconciliationRoute::Inbox => 1u8.hash(&mut hasher),
        }
        route.group_id.hash(&mut hasher);
        route.unrecoverable.hash(&mut hasher);
        route.local_epoch.hash(&mut hasher);
        route.goal_until.hash(&mut hasher);
        route.required.len().hash(&mut hasher);
        for relay in &route.required {
            relay.hash(&mut hasher);
            tails.history_end(&route.route, relay).hash(&mut hasher);
        }
    }
    hasher.finish()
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
    catching_up: watch::Sender<Option<BTreeSet<TransportReconciliationRoute>>>,
    /// The account's relay pool. An account whose transport has not
    /// registered yet has none, so each debt turn looks again until it does.
    relay_client: Mutex<Option<NostrSdkRelayClient>>,
    /// Maximum failed timed probes a broken unit runs before going quiescent.
    max_broken_probes: u32,
    /// Last fence-input snapshot pushed via `fence_live_frames`.
    last_fenced: Arc<Mutex<Option<LastFencedState>>>,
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

    /// Execute either a full survey/housekeeping debt turn (`housekeeping = true`:
    /// runs the 6 account-level preparation mutations before reading live state)
    /// or a per-lane begin turn (`housekeeping = false`: skips redundant
    /// account-level housekeeping while still reading live state and pushing
    /// updated live fences after a successful turn so caps-change rearming and
    /// saturation clears never leave an unfenced window).
    async fn run_debt_turn<T, F>(&self, housekeeping: bool, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        // Ensure sweeps/compares find the pool once the account's transport
        // has registered one.
        self.find_relay_client().await;
        let inbox = self.inbox;
        let max_broken_probes = self.max_broken_probes;
        let last_fenced = Arc::clone(&self.last_fenced);
        let kind = if housekeeping {
            RunnerTurnKind::Debt
        } else {
            RunnerTurnKind::Begin
        };
        self.on_client(kind, move |client| {
            Box::pin(async move {
                let app = runner_storage(client)?;
                let now = unix_now();
                if housekeeping
                    && let Err(error) =
                        prepare_debt_housekeeping(client, &app, now, max_broken_probes)
                {
                    return Some(Err(error));
                }
                let (tails, live) = client.recovery_runner_live_state(&app, now).await;
                let routing_version = client.routing.version();
                let connection_serial = app.connection_serial();
                let mut routes = match client.recovery_runner_routes_at(now) {
                    Ok(routes) => routes,
                    Err(error) => return Some(Err(error)),
                };
                if inbox.is_none() {
                    routes.retain(|route| route.route != TransportReconciliationRoute::Inbox);
                }
                let (result, fences, current_fenced) = {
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
                    let mut admission = Admission::new(&debt);
                    let result = turn(&debt, &mut admission);
                    let current = LastFencedState {
                        ticket: live.ticket,
                        routing_version,
                        connection_serial,
                        fence_revision: app.recovery_fence_revision(),
                        inputs_hash: routes_and_tails_fingerprint(&routes, &*tails),
                        computed_at: now,
                        valid_until: None,
                    };
                    let needs_fences = housekeeping
                        || admission.fences_or_staged_invalidated()
                        || !last_fenced
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .is_some_and(|last| last.still_valid_for(&current));
                    let (fences, valid_until) = if result.is_ok() && needs_fences {
                        let fences = admission.live_fences();
                        (Some(fences), admission.fences_valid_until())
                    } else {
                        (None, None)
                    };
                    (
                        result,
                        fences,
                        LastFencedState {
                            valid_until,
                            ..current
                        },
                    )
                };
                if let Some(fences) = fences {
                    let fences = match fences {
                        Ok(fences) => fences,
                        Err(error) => return Some(Err(error)),
                    };
                    client.fence_live_frames(live.ticket, &fences).await;
                    *last_fenced
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(current_fenced);
                }
                Some(result)
            })
        })
        .await
    }
}

/// Account-level preparation run before survey/admission/repair debt turns (not
/// per-lane begin turns).
fn prepare_debt_housekeeping(
    client: &mut AppClient,
    app: &SqliteAppStorage,
    now: u64,
    max_broken_probes: u32,
) -> StorageResult<()> {
    // An advance queues local reassessment; a sweep alone ends no gap.
    client.queue_epoch_gap_handoffs();
    if let Err(error) = client.check_direct_epoch_handoffs() {
        return Err(match error {
            crate::AppError::Storage(error) => error,
            error => cgka_traits::StorageError::Backend(error.privacy_safe_kind().into()),
        });
    }
    client.settle_recovery_route_changes(app, now)?;
    // After the goals, so a rejoin retires what they owe.
    client.settle_recovery_rejoins(app, now)?;
    client.prune_runner_retention(app, now)?;
    // Broken units whose probe time passed owe their park again, up to the
    // configured finite probe cap.
    app.arm_due_recovery_probes(now, max_broken_probes)?;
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
                let app = runner_storage(client)?;
                let audit = |group: Option<&[u8]>, kind| client.record_runner_audit(group, kind);
                Some(turn(&WorkerTurn {
                    app: &app,
                    now: unix_now(),
                    audit: &audit,
                }))
            })
        })
        .await
    }

    async fn debt_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.run_debt_turn(true, turn).await
    }

    async fn begin_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
    where
        F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.run_debt_turn(false, turn).await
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
                    && let Err(error) = client.flush_recovered_delivery_batch()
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
                client.record_deferred_reconciliation_items(&inventory);
                Some(outcomes)
            })
        })
        .await
    }

    fn now_seconds(&self) -> u64 {
        unix_now()
    }

    fn relay_connections(&self) -> Option<watch::Receiver<BTreeMap<String, u64>>> {
        self.relay_client()
            .as_ref()
            .map(NostrSdkRelayClient::relay_connections)
    }

    fn transport_stopping(&self) -> bool {
        self.relay_plane.is_shutting_down()
    }

    fn surveyed(&self, catching_up: BTreeSet<TransportReconciliationRoute>) {
        self.catching_up.send_if_modified(|last| {
            let changed = last.as_ref() != Some(&catching_up);
            if changed {
                *last = Some(catching_up);
            }
            changed
        });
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
    admit_with_flush(client, delivery, inventory, DeliveryFlush::Immediate)
        .await
        .map(|(admitted, _)| admitted)
        .map_err(|(kind, _)| kind)
}

async fn admit_with_flush(
    client: &mut AppClient,
    delivery: &TransportDelivery,
    inventory: &mut Vec<InventoryRecord>,
    flush: DeliveryFlush,
) -> Result<(Admitted, bool), (&'static str, bool)> {
    let (summary, settled, record, flushed) = client
        .admit_recovered_delivery_with_flush(delivery, InventoryWrite::NativeTurn, flush)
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

pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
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
            self.open
                .refund(&storage.app_storage(), &self.policy, unix_now());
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
            max_broken_probes: policy.unit.max_broken_probes,
            last_fenced: Arc::new(Mutex::new(None)),
        };
        let (runner, handle) = RecoveryRunner::waking_on_with_connectivity(
            Arc::new(host),
            policy,
            self.history_recovery.state.recovery_credits.clone(),
            self.routing.recovery_runner_wake(),
            self.routing.recovery_runner_connectivity_restored(),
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

/// How a repair ended for its caller.
struct ServedRepair {
    end: RepairEnd,
    /// The runner answered; one that did not is gone or overstayed.
    answered: bool,
}

/// Serve `turns` on `client` until `repair` answers. Whenever `cancelled`
/// says so, trip `bound`'s stop; once it is tripped or the deadline passes,
/// on which the runner ends by itself, give up after [`CANCEL_WAIT`] more.
/// What the runner sent by then is still served, so a settle that came in
/// time keeps its verdict and its bytes. The caller decides `Cancelled`
/// first, as today's path does: a repair whose caller cancelled is
/// `Cancelled` however the runner ended, so the stop only preempts, and a
/// late trip changes no end. A storage failure still outranks it, as today.
/// Nothing but the caller's cancel trips the stop, so a repair the clock
/// ended is never `Cancelled`. An answer of `None`, the runner gone, is
/// `Stopped`; no answer by the backstop is `Deadline`.
async fn serve_repair(
    client: &mut AppClient,
    repair: impl Future<Output = Option<RepairEnd>>,
    turns: &mut mpsc::Receiver<RunnerTurn>,
    bound: &PassBound,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> ServedRepair {
    tokio::pin!(repair);
    let mut poll = tokio::time::interval(CANCEL_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut stopping_by = None;
    let answer = loop {
        tokio::select! {
            biased;
            end = &mut repair => break Some(end.unwrap_or(RepairEnd::Stopped)),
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
        Some(RepairEnd::Failed(error)) => RepairEnd::Failed(error),
        _ if cancelled() => RepairEnd::Cancelled,
        Some(end) => end,
        None => RepairEnd::Deadline,
    };
    ServedRepair { end, answered }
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

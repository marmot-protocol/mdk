use crate::RuntimePerformanceOperation as RuntimeOp;
use marmot_observability::Outcome as TelemetryOutcome;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use cgka_traits::GroupId;
use cgka_traits::app_event::{
    MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_EDIT, MARMOT_APP_EVENT_KIND_REACTION,
};
use cgka_traits::ingest::IngestOutcome;
use cgka_traits::transport::TransportEnvelope;
use storage_sqlite::{
    TransportReconciliationItem, TransportReconciliationRoute, clamp_to_max_future_skew,
};
use tokio::time::timeout;

use crate::groups::{
    EventGroupProjection, decode_received_event, event_group_id, fail_if_publish_failed,
    observe_event,
};
use crate::media::media_imeta_tags_are_valid;
use crate::notifications;
use crate::performance_timer::PerformanceTimer;
#[cfg(test)]
use crate::unix_now_seconds;
use crate::{
    AccountState, AppError, AppMessageProjection, ClassifiedSyncFailure, SDK_DRAIN_WAIT,
    SDK_FIRST_SYNC_WAIT, SelfMembership, SyncFailure, SyncSummary,
    TRANSPORT_CURSOR_MAX_FUTURE_SKEW,
};
use marmot_forensics::ForensicRecorder as _;
use marmot_observability::PerformanceRecorder;
use marmot_observability::{AppPerformanceOperation, SyncFailureStage};

use super::{AppClient, InventoryWrite};

type ScopedSyncYield = futures::future::Shared<futures::future::BoxFuture<'static, ()>>;
use crate::config::CursorPersistence;

#[cfg(test)]
mod native_comparison_tests;
mod native_ingress;
pub(crate) use native_ingress::MAX_NATIVE_ADMISSION_PER_TURN;

/// The product-analytics outcome an ingested delivery counts as, or `None`
/// for one that is not an invitation or message metric.
fn ingest_product_outcome(outcome: &IngestOutcome) -> Option<&'static str> {
    use cgka_traits::InputRejectionCategory as Category;
    match outcome {
        IngestOutcome::Processed => Some("success"),
        // Authenticated control is neither an invitation metric nor
        // a reason to export a control-specific discriminator.
        IngestOutcome::GroupRecovery { .. } | IngestOutcome::InboxSealed => None,
        IngestOutcome::Ignored {
            category: Category::Duplicate | Category::OwnEcho,
        } => Some("duplicate"),
        // Another device's Welcome delivery is not a rejected Welcome, nor a
        // copy of one this device holds: this device may have received only
        // its siblings' Welcomes, and cannot join from them. `absent` keeps
        // it apart without a new outcome value, which would change the
        // registry revision and ask every consenting user to accept again.
        IngestOutcome::Ignored {
            category: Category::NotAddressedToThisDevice,
        } => Some("absent"),
        IngestOutcome::Buffered { .. }
        | IngestOutcome::TransportDeferred { .. }
        | IngestOutcome::LocalState { .. } => Some("deferred"),
        IngestOutcome::ResourceRefused { .. } => Some("capacity"),
        IngestOutcome::Ignored { .. }
        | IngestOutcome::Stale { .. }
        | IngestOutcome::Rejected { .. } => Some("rejected"),
    }
}

#[cfg(test)]
tokio::task_local! {
    static PAUSE_BEFORE_SESSION_INGEST: ();
}

/// The worker consumes committed output; direct clients retain full summaries.
pub(crate) struct CommittedSyncProgress<'a> {
    pub(crate) publish: &'a (dyn Fn(&mut AppClient, &SyncSummary) + Send + Sync),
    pub(crate) post_join_errors: &'a (dyn Fn(Option<AppError>, Option<AppError>) + Send + Sync),
}

impl CommittedSyncProgress<'_> {
    pub(crate) async fn publish(&self, client: &mut AppClient, summary: SyncSummary) {
        (self.publish)(client, &summary);
        let (live_error, history_error) = client.advance_visible_join(&summary).await;
        (self.post_join_errors)(live_error, history_error);
    }
}

/// Account-wide startup budget for the timestamp-independent correctness pass.
/// Partial progress is durable, so a slow or non-NIP-77 relay cannot hold the
/// account worker indefinitely and the next sync can resume from a smaller
/// difference.
pub(super) const TRANSPORT_RECONCILIATION_QUANTUM: Duration = Duration::from_secs(10);

/// How often a catch-up drain publishes A, the account's read state: reads
/// during a long drain see the state after a recent delivery, not each one
/// (mdk#3273 decision 2).
const DRAIN_READ_STATE_PUBLISH_INTERVAL: Duration = Duration::from_millis(250);

/// Maximum elapsed duration of one bounded ordinary sync-drain slice once work
/// has begun (mdk#2356), or while replay keeps waking it with nothing to admit
/// (mdk#4967). Matches the account worker's `BACKGROUND_UNIT_BUDGET`
/// so continuous deliveries cannot monopolize the serialized worker.
pub(crate) const ORDINARY_DRAIN_MAX_ELAPSED: Duration = Duration::from_millis(500);

/// Maximum deliveries processed or skipped (novel deliveries, already-received
/// skips, and native admission turns) in one bounded ordinary sync-drain slice
/// (mdk#2356). Checked on every loop path, including skips.
pub(crate) const ORDINARY_DRAIN_MAX_ITEMS: u64 = 16;

/// Total work quantum bounding one slice of an ordinary relay drain (mdk#2356).
#[derive(Clone, Copy, Debug)]
pub(crate) struct OrdinaryDrainQuantum {
    pub(crate) max_elapsed: Duration,
    pub(crate) max_items: u64,
    pub(crate) first_wait: bool,
}

impl OrdinaryDrainQuantum {
    pub(crate) const fn for_slice(first_wait: bool) -> Self {
        Self {
            max_elapsed: ORDINARY_DRAIN_MAX_ELAPSED,
            max_items: ORDINARY_DRAIN_MAX_ITEMS,
            first_wait,
        }
    }
}

impl Default for OrdinaryDrainQuantum {
    fn default() -> Self {
        Self::for_slice(true)
    }
}

/// How one bounded ordinary sync-drain slice ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DrainCompletion {
    /// The transport went quiet (EOSE or quiet timeout) or the device was unlinked.
    Quiet,
    /// Delivery overflow was observed and persisted; recovery owns the lost range.
    Overflow,
    /// The slice reached its work quantum or an early foreground/shutdown yield
    /// signal; callers must resume without settling the transport cursor yet.
    Yielded,
}

/// Result of one bounded ordinary sync-drain slice.
pub(crate) struct DrainSliceOutput {
    pub(crate) summary: SyncSummary,
    pub(crate) completion: DrainCompletion,
}

/// Cooperative early-yield signal for a bounded ordinary sync-drain slice.
///
/// Ordinary work yields (`trigger`) require at least one processed/skipped item
/// so a quiet relay finishes `Quiet` instead of spinning zero-work slices.
/// Terminal worker shutdown (`trigger_immediate`) wakes even at zero items.
#[derive(Default)]
pub(crate) struct DrainYieldSignal {
    cooperative: std::sync::atomic::AtomicBool,
    immediate: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl DrainYieldSignal {
    pub(crate) fn trigger(&self) {
        if !self
            .cooperative
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.notify.notify_waiters();
        }
    }

    pub(crate) fn trigger_immediate(&self) {
        if !self
            .immediate
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.notify.notify_waiters();
        }
    }

    pub(crate) fn is_triggered_for(&self, slice_items: u64) -> bool {
        self.immediate.load(std::sync::atomic::Ordering::Acquire)
            || (slice_items > 0 && self.cooperative.load(std::sync::atomic::Ordering::Acquire))
    }

    pub(crate) async fn wait_for(&self, slice_items: u64) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_triggered_for(slice_items) {
                return;
            }
            notified.await;
        }
    }
}

// ponytail: EOSE crosses a separate router task; retain a short quiet window
// until delivery and EOSE can share an ordered receive lane.
const EOSE_QUIET_WAIT: Duration = Duration::from_millis(100);

/// Explicit repair budget: the bound of the one repair pass the account's
/// recovery runner serves for it, well inside the long worker RPC deadline.
const FULL_HISTORY_REPAIR_TIMEOUT: Duration = Duration::from_secs(60);

// One ingest or convergence pass can release several previously retained events.
// Their durable identities belong to the events, not to the triggering envelope.
fn event_source_message_id_hex(event: &cgka_traits::engine::GroupEvent, fallback: &str) -> String {
    match event {
        cgka_traits::engine::GroupEvent::MessageReceived { message_id, .. } => {
            hex::encode(message_id.as_slice())
        }
        cgka_traits::engine::GroupEvent::GroupJoined { via_welcome, .. } => {
            hex::encode(via_welcome.as_slice())
        }
        _ => fallback.to_owned(),
    }
}

/// The MLS leaf that sent a received application message, when the engine
/// recorded it.
fn event_sender_leaf(event: &cgka_traits::engine::GroupEvent) -> Option<u32> {
    match event {
        cgka_traits::engine::GroupEvent::MessageReceived {
            sender_leaf_index, ..
        } => *sender_leaf_index,
        _ => None,
    }
}

fn event_encrypted_media_secret(
    event: &cgka_traits::engine::GroupEvent,
) -> Option<&cgka_traits::EncryptedMediaSecret> {
    match event {
        cgka_traits::engine::GroupEvent::MessageReceived {
            encrypted_media_secret,
            ..
        } => encrypted_media_secret.as_ref(),
        _ => None,
    }
}

fn transport_reconciliation_record(
    delivery: &cgka_traits::TransportDelivery,
) -> Option<(TransportReconciliationRoute, TransportReconciliationItem)> {
    let route = crate::reconciliation_route(transport_nostr::DeliveryRoute::of(delivery)?);
    let event_id = <[u8; 32]>::try_from(delivery.message.id.as_slice()).ok()?;
    Some((
        route,
        TransportReconciliationItem {
            event_id,
            created_at: delivery.message.timestamp.0,
        },
    ))
}

/// Result of a recovery seam (`AppClient::refresh_pending_recovery`).
///
/// `Deferred` is intentionally distinct from `NotPending`: existing demand
/// waits for the recovery runner, so the worker still returns success while
/// retaining the deferred recovery intent and its audit trail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EpochBackfillRunOutcome {
    NotPending,
    Deferred,
}

/// The public outcome of an explicit full-history repair that did not
/// qualify. Everything the repair admitted stays in the partial summary.
pub(crate) fn incomplete_full_history_repair(
    summary: SyncSummary,
    reason: crate::FullHistoryRepairIncompleteReason,
    delivery_loss_pending: bool,
) -> ClassifiedSyncFailure {
    tracing::debug!(
        target: "marmot_app::history_repair",
        method = "incomplete_full_history_repair",
        error_kind = reason.as_str(),
        "full-history repair remains incomplete"
    );
    ClassifiedSyncFailure::at_stage(
        summary,
        AppError::FullHistoryRepairIncomplete {
            reason,
            delivery_loss_pending,
        },
        SyncFailureStage::RelayReceive,
    )
}

/// The cursor a commit chose, from [`AppClient::seal_transport_cursor`].
#[must_use = "finish the cursor seal with the save result"]
pub(crate) struct SealedTransportCursor {
    /// The cursor the commit replaced, restored if its save fails.
    previous: Option<u64>,
    /// What the commit reached on its own; `None` when a fence held it.
    reached: Option<u64>,
}

/// What one delivery's ingest settled, for the two seams that decide whether the
/// delivery may be dropped from the fetch path.
struct DeliveryIngest {
    /// Membership-changing effects landed, so the app projection and the route
    /// table owe a save before anything else can fail.
    routes_dirty: bool,
    /// The engine kept no durable trace of this object, so relay redelivery is
    /// the only path back to it and this delivery must not enter `seen_events`.
    ///
    /// Reported by the engine rather than reconstructed from the outcome:
    /// `Ignored { UnknownGroup }` covers both an object the engine dropped
    /// without a trace and one it durably dedup-marked, and only the engine can
    /// tell them apart. See `Engine::last_ingest_left_object_unpersisted`.
    must_stay_fetchable: bool,
    /// The group a resource refusal was counted against, so a drain can report
    /// *which* groups it fetched history for and could not retain, and so the
    /// audit `refused` count keeps meaning exactly "a local resource bound
    /// rejected this". Only `IngestOutcome::ResourceRefused` names a group, and
    /// it is deliberately narrower than `must_stay_fetchable`: an unknown-group
    /// object was not refused for want of a resource.
    refused_group: Option<cgka_traits::GroupId>,
    inventory_record: Option<InventoryRecord>,
}

pub(crate) type InventoryRecord = (TransportReconciliationRoute, TransportReconciliationItem);

#[derive(Default)]
struct InventoryBatch {
    items: [Option<InventoryRecord>; MAX_NATIVE_ADMISSION_PER_TURN],
    len: usize,
}

impl InventoryBatch {
    fn stage(&mut self, client: &AppClient, item: Option<InventoryRecord>) {
        let Some(item) = item else {
            // Without a deferred record, input may have retired a route.
            // Omit buffered advisory rows rather than recreate it.
            self.discard();
            return;
        };
        self.items[self.len] = Some(item);
        self.len += 1;
        if self.len == self.items.len() {
            self.flush(client);
        }
    }

    fn discard(&mut self) {
        for item in &mut self.items[..self.len] {
            *item = None;
        }
        self.len = 0;
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn flush(&mut self, client: &AppClient) {
        client.record_reconciliation_items(
            self.items[..self.len]
                .iter()
                .flatten()
                .map(|(route, item)| (route, item)),
        );
        self.discard();
    }
}

/// How one comparison-fetched delivery settled on admission.
pub(crate) enum RecoveredDelivery {
    AlreadyHeld,
    /// `unpersisted`: the engine kept no durable trace, so the comparison
    /// did not admit it. `refused_group`: a local resource bound refused it.
    Ingested {
        unpersisted: bool,
        refused_group: Option<cgka_traits::GroupId>,
    },
}

/// Whether `ingest_received_delivery_once` flushes `refresh_group_routes` and
/// `save_state` before returning or lets a staged admission batch coalesce
/// plain-event checkpoints into one flush at batch end (mdk#3941).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeliveryFlush {
    Immediate,
    Deferred,
}

/// Outcome of handling one live-received delivery at the ingest boundary
/// (mdk#4018).
pub(crate) enum LiveDeliveryOutcome {
    /// Durably ingested (or processed/refused/ignored by the engine) and
    /// checkpointed.
    Ingested(SyncSummary),
    /// Already held in the seen index and not needed as a pending own-echo;
    /// transport reconciliation was recorded and its adapter pin released.
    Skipped,
    /// Pre-ingest receipt check or engine ingest hit a transient local storage
    /// or I/O error; the delivery is durably held in `account_delivery_spill`
    /// for paced retry without tearing down `AppClient`.
    DeferredToSpill(AppError),
    /// Post-ingest projection/state checkpoint hit a transient local storage or
    /// I/O error after durable engine ingest; retry is armed on the live client
    /// without tearing down `AppClient`.
    DeferredProjectionRetry(AppError),
}

/// What one drain loop saw on the wire.
///
/// `deliveries` counts receives the drain ingested; `skipped` counts those it
/// dropped as a relay echo of this device's own publish or as an event already
/// in the seen index. Keeping the two apart is what lets a field export tell a
/// long drain that was making progress from one a relay held open with traffic
/// carrying no new history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DrainCounts {
    pub(crate) deliveries: u64,
    pub(crate) skipped: u64,
    /// The subset of `deliveries` for which the engine kept no durable trace.
    /// These objects stay fetchable and cannot count as recovery progress.
    /// Includes `refused`, but is deliberately not an audit field: `refused`
    /// retains its narrower resource-bound meaning on the forensic wire.
    pub(crate) unpersisted: u64,
    /// The subset of `deliveries` the engine refused unpersisted. Nested inside
    /// `deliveries` rather than beside it: the receive really was ingested, and
    /// `deliveries` keeps the audit meaning the field exports already depend
    /// on.
    pub(crate) refused: u64,
    /// The groups those refusals were counted against. Recorded at the same
    /// site that increments `refused`, so the three consequences of a refusal —
    /// stays fetchable, does not count as recovery, and re-arms its group after
    /// a fruitless replay — cannot drift apart. Not an audit field: the row
    /// carries the scalar count, and group ids never enter a forensic row.
    pub(crate) refused_groups: std::collections::HashSet<cgka_traits::GroupId>,
}

/// What the convergence scheduler should do next for a group, derived from
/// the engine's durable pass state. Expected collection time is not an error;
/// storage and projection failures are, and they surface as `Err` from
/// [`AppClient::convergence_schedule_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConvergenceScheduleState {
    /// No active pass and no pending inputs: cancel scheduled wakeups.
    Idle,
    /// A pass is collecting or local deferred-peel residence is pending; wake
    /// when the earliest cutoff elapses.
    Collecting { remaining_ms: u64 },
    /// A pass is frozen/resolving or its cutoff already elapsed: run now.
    Ready,
    /// Pending inputs exist but no pass can open yet (epoch not `Stable`, an
    /// admin reservation holds the boundary, or the retained input has no
    /// trigger). Re-check on the fallback delay; only this state counts
    /// toward the unsettled re-arm cap.
    PendingUnopenable,
    /// No convergence work, but durable outbound work remains. A frozen
    /// transport event carries its earliest retry cutoff; queued intents and
    /// local-only acknowledgement cleanup use the scheduler's ordinary delay.
    /// This state is not unsettled convergence and never counts toward the
    /// re-arm cap.
    PendingOutbound { retry_after_ms: Option<u64> },
}

/// Result of one scheduled convergence pass for the account worker.
#[derive(Default)]
pub(crate) struct ScheduledConvergencePassOutcome {
    pub(crate) summary: SyncSummary,
    /// Whether the pass produced any MLS, transport, or lifecycle effects
    /// beyond continuation re-scheduling (`pending_convergence`).
    pub(crate) had_observable_effects: bool,
    /// Whether the pass either produced observable effects or explicitly
    /// requested a continuation slice via `pending_convergence`.
    pub(crate) made_progress: bool,
}

/// Whether `effects` carries any observable state, transport, or lifecycle
/// activity beyond timing metrics and continuation re-scheduling
/// (`pending_convergence`).
pub(crate) fn effects_have_observable_work(effects: &marmot_session::AccountDeviceEffects) -> bool {
    let marmot_session::AccountDeviceEffects {
        local_accept_duration: _,
        publish_duration: _,
        events,
        queued,
        pending_convergence: _,
        reports,
        fanout,
        failures,
        unresolved_publishes,
        unresolved_app_messages,
        failed_app_messages,
        published_app_messages,
        welcome_failures,
        superseded_intents,
        pending,
        maintenance_disposition,
    } = effects;
    !events.is_empty()
        || !queued.is_empty()
        || !reports.is_empty()
        || !fanout.is_empty()
        || !failures.is_empty()
        || !unresolved_publishes.is_empty()
        || !unresolved_app_messages.is_empty()
        || !failed_app_messages.is_empty()
        || !published_app_messages.is_empty()
        || !welcome_failures.is_empty()
        || !superseded_intents.is_empty()
        || !pending.is_empty()
        || *maintenance_disposition != cgka_traits::SendMaintenanceDisposition::Ready
}

pub(super) enum SyncCheckpointError {
    BeforePersistence(AppError),
    AfterPersistence(AppError),
}

struct StagedSyncError {
    source: AppError,
    stage: SyncFailureStage,
}

impl StagedSyncError {
    fn new(source: AppError, stage: SyncFailureStage) -> Self {
        Self { source, stage }
    }
}

/// Session-owned retry input for a committed batch whose app projection failed.
/// Durable membership and push state are independently reconciled on reopen.
#[derive(Clone)]
pub(crate) struct PendingAppliedEffects {
    /// Shared, so a retry's copies of the queued batch never copy the
    /// effects (mdk#3805).
    effects: std::sync::Arc<marmot_session::AccountDeviceEffects>,
    received_at: u64,
    source_message_id_hex: String,
    source_delivery_id: Option<cgka_traits::MessageId>,
    drained: bool,
    progress: EffectProjectionProgress,
    leading_updates: Vec<crate::AppProjectionUpdate>,
    uncommitted_summary: SyncSummary,
    native_only: bool,
    activity_only: bool,
    bookkeeping_started: bool,
    failed_message_cursor: usize,
    failed_message_update: Option<Option<storage_sqlite::TimelineProjectionUpdate>>,
}

/// Session-owned wake state, retained until durable fanout cleanup prevents replay.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingMessageNotification {
    Waiting,
    Ready,
    Sent,
}

/// Completed work must not run against messages created after a restoration.
#[derive(Clone, Default)]
struct EffectProjectionProgress {
    events: Vec<EventProjectionProgress>,
    frontiers: Option<HashMap<String, u64>>,
    system_row_cursor: usize,
    terminal_frontiers_cleared: bool,
    routes_dirty: bool,
    /// Quarantined groups whose events in this batch wait for recovery
    /// (`AppClient::defer_quarantined_group_projection`).
    deferred_groups: Vec<GroupId>,
    /// Groups a recorded message owes a plaintext-retention prune, run once
    /// per group when the batch's events are projected (mdk#3805).
    retention_prunes: Vec<GroupId>,
    /// Groups whose settled deleted `app_events` scrub is owed once this batch
    /// and any other retained batches for the group have finished projecting
    /// (including `AppMessageInvalidated` withdrawals; SC-083).
    scrub_groups: Vec<GroupId>,
}

/// Whether `event` is an application message for a group the mirror holds.
/// Such a message cannot change the group's context components, admin policy
/// or roster, so its projection keeps the mirrored record: neither the
/// component reload nor the record copies run for it (mdk#3805). A group
/// first seen through a message, and every other event, project as before.
/// A group whose last component projection failed is not plain until one
/// succeeds (`AppClient::stale_projection_groups`).
fn plain_message_on_mirrored_group(
    event: &cgka_traits::engine::GroupEvent,
    groups: &crate::group_mirror::GroupMirror,
    stale: &HashSet<GroupId>,
) -> bool {
    matches!(
        event,
        cgka_traits::engine::GroupEvent::MessageReceived { group_id, .. }
            if groups.contains(group_id) && !stale.contains(group_id)
    )
}

/// Owe `group_id` one plaintext-retention prune at its batch's end.
fn owe_retention_prune(retention_prunes: &mut Vec<GroupId>, group_id: &GroupId) {
    if !retention_prunes.contains(group_id) {
        retention_prunes.push(group_id.clone());
    }
}

fn owe_settled_scrub(scrub_groups: &mut Vec<GroupId>, group_id: &GroupId) {
    if !scrub_groups.contains(group_id) {
        scrub_groups.push(group_id.clone());
    }
}

/// Retained-batch failures before the held receives are reported, and again
/// at each doubling, so a stuck batch stays visible without flooding logs.
const RETAINED_PROJECTION_STALL_WARNING_FAILURES: u32 = 4;

/// The group a strict group read failed on, from the app's own error or the
/// engine's however the session and account layers wrapped it.
fn unknown_group_id(error: &AppError) -> Option<GroupId> {
    use cgka_traits::error::EngineError;
    if let AppError::UnknownGroup(group_id_hex) = error {
        return hex::decode(group_id_hex).ok().map(GroupId::new);
    }
    match error.as_engine_error()? {
        EngineError::UnknownGroup(group_id) => Some(group_id.clone()),
        _ => None,
    }
}

/// Take out of `summary`, in order, everything about a chat in `unsaved`.
fn hold_back_unsaved(summary: &mut SyncSummary, unsaved: &HashSet<String>) -> SyncSummary {
    fn take<T>(items: &mut Vec<T>, hold: impl Fn(&T) -> bool) -> Vec<T> {
        let (held, rest) = std::mem::take(items).into_iter().partition(hold);
        *items = rest;
        held
    }
    let unsaved_group = |group_id: &GroupId| unsaved.contains(&hex::encode(group_id.as_slice()));
    SyncSummary {
        joined_groups: take(&mut summary.joined_groups, |group_id| {
            unsaved_group(group_id)
        }),
        messages: take(&mut summary.messages, |message| {
            unsaved_group(&message.group_id)
        }),
        events: take(&mut summary.events, |event| {
            unsaved_group(event_group_id(event))
        }),
        projection_updates: take(&mut summary.projection_updates, |update| {
            unsaved.contains(&update.group_id_hex)
        }),
        epoch_stall_escalations: take(&mut summary.epoch_stall_escalations, |escalation| {
            unsaved_group(&escalation.group_id)
        }),
    }
}

/// Skip a deferred group's event that is not yet projected. Engine-outbox
/// events stay unacknowledged so they replay after recovery; the rest still
/// reach subscribers, without a projection. A projected event keeps its
/// durable row, so it falls through to stage its acknowledgement again.
fn defer_event_projection(
    event: &cgka_traits::engine::GroupEvent,
    deferred_groups: &[GroupId],
    projected: bool,
    summary: &mut SyncSummary,
    host_may_see_group: impl Fn(&GroupId) -> bool,
) -> bool {
    let group_id = event_group_id(event);
    if projected || !deferred_groups.contains(group_id) {
        return false;
    }
    if !matches!(
        event,
        cgka_traits::engine::GroupEvent::MessageReceived { .. }
            | cgka_traits::engine::GroupEvent::GroupJoined { .. }
    ) && host_may_see_group(group_id)
    {
        summary.events.push(crate::groups::host_group_event(event));
    }
    true
}

#[derive(Clone, Default)]
struct EventProjectionProgress {
    projected: bool,
    completed: bool,
    crosses_frontier: Option<bool>,
    terminal_cleanup: Option<Option<storage_sqlite::TimelineProjectionUpdate>>,
}

/// Which retained sends have their retry clocks reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetainedSendWake {
    /// Every retryable target, as for a host connectivity edge.
    All,
    /// Only sends still below their required acknowledgements, the ones a
    /// user sees as unsent, and sends still awaiting MLS confirmation.
    BelowQuorum,
    /// A failed startup arms the worker at the stored deadlines.
    AtDeadline,
}

impl AppClient {
    /// Persist a host connectivity-restored edge into every exact fanout with a
    /// retryable target, wake the recovery runner, then schedule its group for
    /// an immediate worker pass.
    pub(crate) fn note_connectivity_restored(&mut self) -> Result<usize, AppError> {
        let woken = self.wake_retained_sends(RetainedSendWake::All, &mut HashSet::new());
        let _woken_plans = self.wake_active_invite_plans_on_connectivity_restored();
        // Always wake the recovery runner on a connectivity-restored edge and
        // refresh its per-spell reconnect-probe allowance so overdue probes,
        // rechecks, or retries run promptly after mobile suspend/resume or an
        // offline spell. When nothing is owed, the runner surveys once and
        // returns to quiescence without network I/O.
        self.routing.note_connectivity_restored();
        let woken_targets = woken?;
        self.app.inner.product_analytics.observe(
            crate::ProductFamily::Connectivity,
            "reconnect",
            if woken_targets > 0 {
                "performed"
            } else {
                "no_work_due"
            },
            crate::ProductUnit::Attempt,
            None,
        );
        Ok(woken_targets)
    }

    /// Wake every `Disconnected` relay in this account's receive pool out of
    /// adaptive reconnect backoff and evict idle publish sockets after a host
    /// `ConnectivityRestored` edge so subsequent sends dial fresh on the new
    /// network interface.
    pub(crate) async fn wake_disconnected_relays(&self) {
        let account_id = self.adapter.account_id().clone();
        self.relay_plane
            .wake_account_disconnected_relays(&account_id)
            .await;
    }

    /// Clear the retry clock of every retryable target of a retained send, then
    /// schedule its group for an immediate worker pass. Attempt counts stay, so
    /// a retry that fails again resumes its backoff. Possibly-exposed targets
    /// wake too: their retry resends the same signed event, which a relay that
    /// already holds it acknowledges as a duplicate. Leaving them on the
    /// ambiguity clock held a reconnecting device's queued sends for up to an
    /// hour (mdk#2762).
    ///
    /// A group the session opened only seeded hides its fanouts until it is
    /// hydrated, so each group that holds one is hydrated first. Otherwise a
    /// wake soon after a cold start would skip exactly the sends a previous
    /// process left behind. A group that fails to hydrate moves to quarantine
    /// and keeps its fanouts frozen, as at open.
    ///
    /// On worker open, also arm groups whose clocks need no reset. Keep
    /// terminal cleanup separate from the result of saving retry clocks.
    pub(crate) fn wake_retained_sends(
        &mut self,
        scope: RetainedSendWake,
        cleanup: &mut HashSet<GroupId>,
    ) -> Result<usize, AppError> {
        let unhydrated = self.runtime.unhydrated_group_ids();
        if scope != RetainedSendWake::AtDeadline && !unhydrated.is_empty() {
            for group_id in self.runtime.outbound_fanout_group_ids()? {
                if unhydrated.contains(&group_id)
                    && let Err(error) = self.runtime.ensure_group_hydrated(&group_id)
                {
                    tracing::warn!(
                        target: "marmot_app::sync",
                        method = "wake_retained_sends",
                        error_kind = AppError::from(error).privacy_safe_kind(),
                        "group with retained sends could not hydrate for the wake",
                    );
                }
            }
        }
        let mut woken = Vec::new();
        for mut fanout in self.runtime.outbound_fanouts()? {
            // A send that met quorum but still awaits MLS confirmation remains
            // a group barrier, so its clock must not hold the group either.
            let reset_clock = if scope == RetainedSendWake::All {
                true
            } else {
                let outcome = fanout.outcome();
                let pending = matches!(fanout.mls_state(), cgka_traits::FanoutMlsState::Pending(_));
                if outcome.fanout_complete
                    && !pending
                    && fanout.pending_post_confirmation_welcomes().is_empty()
                    && let Some(group_id) = fanout.group_id()
                {
                    cleanup.insert(group_id.clone());
                }
                scope == RetainedSendWake::BelowQuorum
                    && (outcome.accepted_targets < fanout.request().required_acks.max(1) || pending)
            };
            let targets = if reset_clock {
                fanout.wake_targets_for_restored_connectivity()
            } else {
                0
            };
            if targets > 0 {
                woken.push((fanout, targets));
            } else if scope != RetainedSendWake::All
                && let Some(group_id) = fanout.group_id()
            {
                self.pending_convergence_groups.insert(group_id.clone());
            }
        }
        if woken.is_empty() {
            return Ok(0);
        }
        // Every woken fanout is written in one transaction rather than one
        // commit each (mdk#3805); convergence is scheduled only once they
        // are all saved.
        cgka_traits::StorageProvider::with_transaction(&self.engine_storage, |_| {
            for (fanout, _) in &woken {
                self.runtime.put_outbound_fanout(fanout)?;
            }
            Ok::<_, AppError>(())
        })?;
        let mut woken_targets = 0;
        for (fanout, targets) in woken {
            if let Some(group_id) = fanout.group_id() {
                self.pending_convergence_groups.insert(group_id.clone());
            }
            woken_targets += targets;
        }
        Ok(woken_targets)
    }

    pub(crate) fn take_pending_convergence_groups(&mut self) -> Vec<cgka_traits::GroupId> {
        self.pending_convergence_groups.drain().collect()
    }

    /// Whether this group's convergence pass parked after repeated failures
    /// (mdk#2684).
    pub(crate) fn convergence_pass_parked(
        &self,
        group_id: &cgka_traits::GroupId,
    ) -> Result<bool, AppError> {
        Ok(self.runtime.convergence_pass_parked(group_id)?)
    }

    /// Record whether `group_id`'s convergence pass is parked, owing hosts a
    /// group-state notice when that changed since they last heard (mdk#2684).
    /// Every entry point that can spend the budget re-reads the schedule, so
    /// the notice does not depend on which one parked it. A group hosts may
    /// not see owes them nothing.
    pub(crate) fn note_convergence_park(&mut self, group_id: &cgka_traits::GroupId, parked: bool) {
        if !self.host_may_see_group(group_id) {
            return;
        }
        let changed = if parked {
            self.announced_convergence_parks.insert(group_id.clone())
        } else {
            self.announced_convergence_parks.remove(group_id)
        };
        if changed {
            self.pending_convergence_park_notices
                .insert(group_id.clone());
        }
    }

    pub(crate) fn take_convergence_park_notices(&mut self) -> Vec<cgka_traits::GroupId> {
        self.pending_convergence_park_notices.drain().collect()
    }

    /// Engine-derived convergence scheduling state for one group.
    ///
    /// Errors propagate: a storage or engine failure must schedule a retry at
    /// the caller, never read as "no pending work" (the previous
    /// `unwrap_or(false)` wrapper let an error cancel future wakeups).
    /// `prepare_convergence_cutoff_delay_ms` is a command, not a query — it
    /// may open a pass or persist deadline rebasing before reporting.
    pub(crate) fn convergence_schedule_state(
        &mut self,
        group_id: &cgka_traits::GroupId,
    ) -> Result<ConvergenceScheduleState, AppError> {
        if self.is_group_forgotten(group_id)? {
            return Ok(ConvergenceScheduleState::Idle);
        }
        let convergence_delay = self.runtime.prepare_convergence_cutoff_delay_ms(group_id)?;
        let parked = self.runtime.convergence_pass_parked(group_id)?;
        self.note_convergence_park(group_id, parked);
        match convergence_delay {
            Some(0) => Ok(ConvergenceScheduleState::Ready),
            Some(remaining_ms) => {
                let remaining_ms = self
                    .runtime
                    .deferred_peel_cutoff_delay_ms(group_id)?
                    .map_or(remaining_ms, |deferred| remaining_ms.min(deferred));
                if remaining_ms == 0 {
                    Ok(ConvergenceScheduleState::Ready)
                } else {
                    Ok(ConvergenceScheduleState::Collecting { remaining_ms })
                }
            }
            None => {
                if parked {
                    // A parked pass waits for new input or an explicit retry
                    // and gates every other arm below (mdk#2684). Waking it
                    // would only re-read the park; already-staged
                    // publications keep their own retry wake.
                    return Ok(if self.runtime.has_pending_outbound_fanouts(group_id)? {
                        ConvergenceScheduleState::PendingOutbound {
                            retry_after_ms: self
                                .runtime
                                .outbound_fanout_retry_delay_ms(group_id)?,
                        }
                    } else {
                        ConvergenceScheduleState::Idle
                    });
                }
                // A removed or disbanded copy never converges again, so a rival
                // its removal left unresolved stays pending for good; waking
                // the copy for it would do nothing.
                let pending_inputs = self.runtime.has_pending_convergence_inputs(group_id)?;
                let checking_handoff = !pending_inputs
                    && matches!(
                        self.runtime.epoch_state(group_id),
                        Some(cgka_traits::EpochState::Stable { .. })
                    )
                    && self.has_epoch_gap_handoff(group_id);
                let deferred_delay = if checking_handoff {
                    self.runtime.deferred_peel_cutoff_delay_ms(group_id)?
                } else {
                    None
                };
                let replay_due = checking_handoff && deferred_delay == Some(0);
                // Secondary replication cannot withhold inbound replay or its handoff.
                if checking_handoff && deferred_delay != Some(0) {
                    self.finish_epoch_gap_handoff(group_id)?;
                }
                if pending_inputs
                    && !self
                        .runtime
                        .group_record(group_id)
                        .is_ok_and(|group| group.is_terminal())
                {
                    return Ok(ConvergenceScheduleState::PendingUnopenable);
                }
                let queued_outbound = self.runtime.has_queued_outbound_intents(group_id)?;
                let fanouts_block_work = (replay_due || queued_outbound)
                    && self
                        .runtime
                        .queued_outbound_intents_blocked_by_fanouts(group_id)?;
                if replay_due && !fanouts_block_work {
                    return Ok(ConvergenceScheduleState::Ready);
                }
                if queued_outbound && !fanouts_block_work {
                    // Restarted queued sends must get their ordinary wake even
                    // when secondary replication retains a longer retry cutoff.
                    // The drain uses the same durable publication safety gate.
                    // When the head queued intent is backing off after a failed
                    // Blossom ratchet-tree upload, honor that retry floor so
                    // the worker does not spin.
                    let retry_after_ms = match self
                        .runtime
                        .queued_ratchet_tree_upload_retry_delay_ms(group_id)?
                    {
                        None => None,
                        Some(upload_ms) => {
                            if self.runtime.has_pending_outbound_fanouts(group_id)? {
                                self.runtime
                                    .outbound_fanout_retry_delay_ms(group_id)?
                                    .map(|fanout_ms| upload_ms.min(fanout_ms))
                            } else {
                                Some(upload_ms)
                            }
                        }
                    };
                    Ok(ConvergenceScheduleState::PendingOutbound { retry_after_ms })
                } else if fanouts_block_work
                    || self.runtime.has_pending_outbound_fanouts(group_id)?
                {
                    // Required publication and pending MLS still gate queued
                    // sends. Other local mutations retain fanout precedence,
                    // but secondary replication cannot hold back a leave.
                    let fanout_delay = self.runtime.outbound_fanout_retry_delay_ms(group_id)?;
                    let leave_delay = if fanout_delay.is_some()
                        && !self
                            .runtime
                            .queued_outbound_intents_blocked_by_fanouts(group_id)?
                    {
                        self.runtime.leave_redrive_delay_ms(group_id)?
                    } else {
                        None
                    };
                    Ok(ConvergenceScheduleState::PendingOutbound {
                        retry_after_ms: fanout_delay
                            .map(|delay| leave_delay.map_or(delay, |leave| leave.min(delay))),
                    })
                } else if queued_outbound
                    || (matches!(
                        self.runtime.epoch_state(group_id),
                        Some(cgka_traits::EpochState::Stable { .. })
                    ) && self
                        .runtime
                        .disband_request(group_id)?
                        .is_some_and(|request| {
                            request.status == cgka_traits::DisbandRequestStatus::Pending
                        }))
                {
                    // Acceptance stores a separate durable request, not a queued
                    // outbound intent or convergence input. Keep its wakeup so
                    // the next advance can prepare the closing commit. Existing
                    // convergence and frozen publications retain their precedence;
                    // an unrecoverable group stays paused.
                    Ok(ConvergenceScheduleState::PendingOutbound {
                        retry_after_ms: None,
                    })
                } else {
                    // A leave request that owes its step-down or SelfRemove is
                    // the same kind of durable request (mdk#3014). One that
                    // waits after a refusal only sets a timer.
                    let leave_delay = self.runtime.leave_redrive_delay_ms(group_id)?;
                    if leave_delay == Some(0) {
                        return Ok(ConvergenceScheduleState::PendingOutbound {
                            retry_after_ms: None,
                        });
                    }
                    // Only an otherwise idle group may use the lifecycle timer.
                    // It cannot shorten a collecting pass or a fanout retry:
                    // advance_convergence cannot stage the removal behind either.
                    let lifecycle_delay = self
                        .runtime
                        .scheduled_self_remove_auto_commit_delay_ms(group_id)?;
                    let deferred_delay = if checking_handoff {
                        deferred_delay
                    } else {
                        self.runtime.deferred_peel_cutoff_delay_ms(group_id)?
                    };
                    match [lifecycle_delay, deferred_delay, leave_delay]
                        .into_iter()
                        .flatten()
                        .min()
                    {
                        Some(0) => Ok(ConvergenceScheduleState::Ready),
                        Some(remaining_ms) => {
                            Ok(ConvergenceScheduleState::Collecting { remaining_ms })
                        }
                        None => Ok(ConvergenceScheduleState::Idle),
                    }
                }
            }
        }
    }

    fn remember_buffered_convergence_outcome(&mut self, outcome: &IngestOutcome) {
        if let IngestOutcome::Buffered { group_id, .. } = outcome {
            self.pending_convergence_groups.insert(group_id.clone());
        }
    }

    /// Retain engine-provided scheduling edges from an effects batch until the
    /// account worker can arm their group timers.
    pub(crate) fn remember_pending_convergence_groups(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        self.pending_convergence_groups
            .extend(effects.pending_convergence.iter().cloned());
    }

    /// Apply the publish gate to `effects`, observing the same batch's
    /// epoch-gap recovery evidence first.
    ///
    /// Every publishing seam must reach the gate through this rather than
    /// calling `fail_if_publish_failed` directly. A
    /// `TransportObjectResourceRefused` is buffered only after its durable
    /// retention row is already deleted, and an effects batch carries its
    /// events to the app exactly once — so a refusal a pass does not arm on can
    /// never be re-observed. Gating first returns early and drops it for good;
    /// arming first survives the caller's `?` because it is a field mutation
    /// plus a durable audit row, not summary state. The two conditions are
    /// correlated rather than independent: these seams publish, so the failure
    /// and the refusal ride the same effects. An `EpochChanged` passage is
    /// one-shot in the same batch, and losing it costs the opposite mistake —
    /// a device that recovered stays counted as stuck — so it is observed on the
    /// same side of the gate.
    ///
    /// Retained exact fanouts are non-failure effects, but they still require a
    /// worker wake. Remember their engine-provided scheduling edge here so all
    /// direct send operations (messages and group-state changes alike) retry
    /// automatically after temporary transport loss.
    pub(crate) async fn observe_recovery_evidence_then_fail_if_publish_failed(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<(), AppError> {
        // Foreground send preflight can settle unrelated retained commits.
        // Their membership decisions are already canonical even if the
        // requested command's publication fails or emits no report.
        let publish_result = fail_if_publish_failed(effects);
        if publish_result.is_err() {
            self.observe_failed_publish_effects_best_effort(effects)
                .await;
        } else {
            self.observe_native_membership_effects_best_effort(effects)
                .await;
        }
        publish_result
    }

    pub(crate) async fn observe_recovery_evidence_then_fail_if_publish_failed_and_finish_sync(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
        finish: impl FnOnce(&mut Self) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let publish_result = fail_if_publish_failed(effects);
        if publish_result.is_err() {
            self.observe_failed_publish_effects_best_effort(effects)
                .await;
            return publish_result;
        }
        let mut finish = Some(finish);
        let mut finalizer_error = None;
        if let Err(error) = self
            .observe_native_membership_effects_with_finalizer(
                effects,
                &mut finish,
                &mut finalizer_error,
            )
            .await
        {
            self.pending_runtime_group_subscription_refresh = true;
            tracing::warn!(
                target: "marmot_app::client",
                method = "observe_native_membership_effects",
                error_kind = error.privacy_safe_kind(),
                "native membership projection deferred"
            );
            if finish.is_none() {
                return Err(finalizer_error.unwrap_or(error));
            }
        }
        if let Some(error) = finalizer_error {
            return Err(error);
        }
        if let Some(finish) = finish {
            finish(self)?;
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        Ok(())
    }

    /// Observe native device facts at command/maintenance boundaries that
    /// otherwise synthesize only their own timeline rows. Preserve event order
    /// and reuse route refresh and subscriber buffering from the full observer.
    pub(crate) async fn observe_native_membership_effects(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<(), AppError> {
        type SyncFinalizer = fn(&mut AppClient) -> Result<(), AppError>;
        let mut none: Option<SyncFinalizer> = None;
        let mut finalizer_error = None;
        self.observe_native_membership_effects_with_finalizer(
            effects,
            &mut none,
            &mut finalizer_error,
        )
        .await
    }

    async fn observe_native_membership_effects_with_finalizer<F>(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
        finish: &mut Option<F>,
        finalizer_error: &mut Option<AppError>,
    ) -> Result<(), AppError>
    where
        F: FnOnce(&mut Self) -> Result<(), AppError>,
    {
        let queued = self.pending_applied_effects.len();
        let batch_pq_scan = self.pending_applied_effects_are_app_storage_only()
            && self.effects_are_app_storage_only(effects);
        if batch_pq_scan {
            self.retain_effect_projection_without_pq_scan(
                effects,
                "",
                self.wall_now_seconds(),
                false,
            );
        } else {
            self.retain_effect_projection(effects, "", self.wall_now_seconds(), false);
        }
        if self.pending_applied_effects.len() > queued {
            let batch = self.pending_applied_effects.back_mut().expect("new batch");
            batch.native_only = true;
            // Outbound commits advance epochs on this native-only path without
            // passing `EpochChanged` through `observe_drained_session_events`;
            // defer the settled delete scrub onto this batch so it runs only
            // after all earlier retained effect batches (which may carry
            // `AppMessageInvalidated` withdrawals) have projected (SC-083).
            let has_unprojected_invalidation = |target: &GroupId| {
                effects.events.iter().any(|event| {
                    matches!(
                        event,
                        cgka_traits::engine::GroupEvent::AppMessageInvalidated { group_id, .. }
                            if group_id == target
                    )
                })
            };
            for event in &effects.events {
                match event {
                    cgka_traits::engine::GroupEvent::EpochChanged { group_id, .. }
                    | cgka_traits::engine::GroupEvent::CommitRolledBack { group_id, .. }
                    | cgka_traits::engine::GroupEvent::GroupStateChanged {
                        group_id,
                        change:
                            cgka_traits::engine::GroupStateChange::GroupDisbanded
                            | cgka_traits::engine::GroupStateChange::GroupReinitialized { .. },
                        ..
                    } if !has_unprojected_invalidation(group_id) => {
                        owe_settled_scrub(&mut batch.progress.scrub_groups, group_id)
                    }
                    _ => {}
                }
            }
        }
        // Queue the activity suffix behind native cleanup, before either phase
        // can suspend. Cancellation must not leave it owned by the command.
        self.queue_own_group_system_projection_updates(effects);
        let has_batched_work = !self.pending_applied_effects.is_empty()
            || !effects.events.is_empty()
            || finish.is_some();
        if has_batched_work && self.pending_applied_effects_are_app_storage_only() {
            let mut released_deliveries = Vec::new();
            let mut deferred_prunes = Vec::new();
            let mut deferred_finish = finish.take();
            let mut routes_changed_in_tx = false;
            let tx_result = self.with_app_storage_tx(|this| {
                if batch_pq_scan {
                    this.note_peer_pq_keys(effects);
                }
                let successors_added = this.project_created_reinit_successors(&effects.events)?;
                if successors_added {
                    this.save_state_with_pending_local_group_deletion_frontier_clears()?;
                }
                // Member adds reach this boundary only as activity, never through the
                // shared projection seam, so queue their push-token shares here.
                this.queue_push_registration_shares_for_member_adds(&effects.events);
                let routes_dirty = this.retry_applied_effect_projections_buffered_sync(
                    &mut released_deliveries,
                    &mut deferred_prunes,
                )?;
                let routes_changed = this.refresh_group_routes()?.routing_changed;
                routes_changed_in_tx = routes_changed;
                let needs_sync = routes_dirty || routes_changed || successors_added;
                let mut inner_finalizer_error = None;
                if !needs_sync {
                    if let Some(finish_fn) = deferred_finish.take() {
                        // Isolate the command's local finalizer + checkpoint save in
                        // a savepoint so a refresh failure rolls back only the
                        // finalizer's SQLite writes while keeping the already-projected
                        // own-activity timeline row committed and the dirty mirror ready
                        // for retry.
                        let storage = this.app.account_storage(&this.state.label)?.app_storage();
                        if let Err(err) = storage.with_savepoint(|| {
                            finish_fn(this)?;
                            this.save_state_with_pending_local_group_deletion_frontier_clears()
                        }) {
                            inner_finalizer_error = Some(err);
                        }
                    } else {
                        this.save_state_with_pending_local_group_deletion_frontier_clears()?;
                    }
                }
                Ok((needs_sync, inner_finalizer_error))
            });
            match tx_result {
                Ok((needs_sync, inner_finalizer_error)) => {
                    for id in released_deliveries {
                        self.adapter.release_account_delivery(&id);
                    }
                    self.queue_retention_prune_groups(deferred_prunes);
                    self.drain_ready_settled_scrub_groups();
                    *finish = deferred_finish;
                    *finalizer_error = inner_finalizer_error;
                    if needs_sync {
                        self.sync_runtime_groups().await?;
                        if finish.is_none() && finalizer_error.is_none() {
                            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
                        }
                    }
                    return Ok(());
                }
                Err(error) => {
                    if batch_pq_scan {
                        self.note_peer_pq_keys(effects);
                    }
                    if routes_changed_in_tx {
                        self.pending_runtime_group_subscription_refresh = true;
                    }
                    self.note_retained_projection_failure(&error);
                    *finish = deferred_finish;
                    return Err(error);
                }
            }
        }
        if batch_pq_scan {
            self.note_peer_pq_keys(effects);
        }
        let successors_added = self.project_created_reinit_successors(&effects.events)?;
        if successors_added {
            // Projecting a successor retired its predecessor's chat row: write
            // and stitch the successor before anything can suspend or fail, so
            // the chat never drops off the list while its route is subscribed.
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        // Member adds reach this boundary only as activity, never through the
        // shared projection seam, so queue their push-token shares here.
        self.queue_push_registration_shares_for_member_adds(&effects.events);
        let routes_dirty = self.retry_applied_effect_projections_buffered().await?;
        let routes_changed = self.refresh_group_routes()?.routing_changed;
        if routes_dirty || routes_changed || successors_added {
            self.sync_runtime_groups().await?;
        }
        if finish.is_none() {
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        Ok(())
    }

    /// Project each `ReInit` successor this device created in Phase 2. Its
    /// `GroupCreated` reaches the app only here, where native effects drop it,
    /// so without this the device that won the upgrade kept the predecessor
    /// chat until it reopened. Returns whether it added one, whose route the
    /// transport then needs; the caller's save right after stitches the two chats.
    fn project_created_reinit_successors(
        &mut self,
        events: &[cgka_traits::engine::GroupEvent],
    ) -> Result<bool, AppError> {
        let mut added = false;
        for event in events {
            let cgka_traits::engine::GroupEvent::GroupCreated { group_id } = event else {
                continue;
            };
            if !self.state.groups.contains(group_id)
                && self.verified_reinit_origin(group_id)?.is_some()
            {
                self.add_group(group_id)?;
                added = true;
            }
        }
        Ok(added)
    }

    /// Project, on a retained native batch's retry, a `ReInit` successor whose
    /// first projection failed: the batch keeps only its native events, so
    /// without this the creator stayed on the predecessor chat until it
    /// reopened (mdk#4195). Projected successors are skipped, so this costs
    /// nothing after a first projection that succeeded.
    fn project_retained_reinit_successors(
        &mut self,
        events: &[cgka_traits::engine::GroupEvent],
    ) -> Result<bool, AppError> {
        let added = self.project_created_reinit_successors(events)?;
        if added {
            // As at the first projection: write and stitch the successor
            // before anything can suspend or fail.
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        Ok(added)
    }

    /// Native decisions are already canonical. Projection and route refresh
    /// failures retain a retry edge without changing the command's publish result.
    async fn observe_native_membership_effects_best_effort(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        if let Err(error) = self.observe_native_membership_effects(effects).await {
            self.pending_runtime_group_subscription_refresh = true;
            tracing::warn!(
                target: "marmot_app::client",
                method = "observe_native_membership_effects",
                error_kind = error.privacy_safe_kind(),
                "native membership projection deferred"
            );
        }
    }

    /// An unrelated publish failure cannot discard committed activity or
    /// withdrawal events. Project the full batch before returning that failure.
    async fn observe_failed_publish_effects_best_effort(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        let result = self
            .observe_send_applied_effects(effects)
            .await
            .and_then(|()| self.save_state_with_pending_local_group_deletion_frontier_clears());
        if let Err(error) = result {
            self.pending_runtime_group_subscription_refresh = true;
            tracing::warn!(
                target: "marmot_app::client",
                method = "observe_failed_publish_effects",
                error_kind = error.privacy_safe_kind(),
                "committed projection deferred after publication failure"
            );
        }
    }

    pub(crate) async fn sync_runtime_groups(&mut self) -> Result<(), AppError> {
        self.pending_runtime_group_subscription_refresh = true;
        self.prepare_runner_ownership().await?;
        let rebuild_since = self.subscription_rebuild_since();
        let result = self.sync_runtime_groups_since(rebuild_since).await;
        if result.is_ok() {
            self.pending_runtime_group_subscription_refresh = false;
        }
        result
    }

    /// Refresh only `group_id`'s transport route before a send (or verify the
    /// account is active when `group_id` is `None`), without synchronously
    /// retrying unrelated groups' failed repacks or pending unsubscribes
    /// (mdk#4012).
    ///
    /// Unlike [`Self::sync_runtime_groups`], success here never clears
    /// `pending_runtime_group_subscription_refresh`, so background retry stays
    /// armed for any other dirty group.
    pub(crate) async fn sync_runtime_group_for_send(
        &mut self,
        group_id: Option<&GroupId>,
    ) -> Result<(), AppError> {
        self.prepare_runner_ownership().await?;
        let rebuild_since = self.subscription_rebuild_since();
        let group_routes = match group_id {
            Some(group_id) => self.routing.group_subscriptions_for_group(group_id),
            None => Vec::new(),
        };
        let step = self.lane_step(RuntimeOp::RouteRefresh);
        let applied = self
            .adapter
            .ensure_group_subscribed(group_id, group_routes, rebuild_since)
            .await
            .map_err(AppError::from);
        step.finish(&applied);
        applied?;
        self.synchronize_native_replay().await?;
        self.warm_encrypted_media_epoch_secrets("post_subscription_sync");
        Ok(())
    }

    /// Refresh only `group_id`'s group subscription before a send, or another
    /// operation that does not depend on unrelated groups' subscriptions
    /// (mdk#2562, mdk#4012).
    ///
    /// Publishing needs only an active account: each send carries its own
    /// relays, and subscriptions only receive. A refresh that fails here,
    /// typically because the target group's relays are unreachable right now,
    /// stays armed for the worker's retry, and a send goes on to the engine,
    /// which owns its delivery. An inactive account still fails, so a caller
    /// can take the inactive-account queue.
    pub(crate) async fn sync_runtime_groups_for_send(
        &mut self,
        method: &'static str,
        group_id: Option<&GroupId>,
    ) -> Result<(), AppError> {
        let result = self.sync_runtime_group_for_send(group_id).await;
        self.tolerate_pre_send_sync_failure(method, result)
    }

    /// The failure policy of [`Self::sync_runtime_groups_for_send`], for a
    /// caller that runs the refresh itself to time it.
    pub(crate) fn tolerate_pre_send_sync_failure(
        &mut self,
        method: &'static str,
        result: Result<(), AppError>,
    ) -> Result<(), AppError> {
        if result.is_err() {
            // `sync_runtime_groups` arms the retry only once it has read the
            // rebuild floor. The send no longer reports an earlier failure,
            // so arm it here for every failure.
            self.pending_runtime_group_subscription_refresh = true;
        }
        match result {
            Err(error) if !error.is_account_not_active() => {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = method,
                    error_kind = error.privacy_safe_kind(),
                    "group subscription refresh failed; the operation continues and the refresh retries"
                );
                Ok(())
            }
            result => result,
        }
    }

    async fn sync_runtime_groups_since(
        &mut self,
        rebuild_since: Option<cgka_traits::transport::Timestamp>,
    ) -> Result<(), AppError> {
        let step = self.lane_step(RuntimeOp::RouteRefresh);
        let applied = self.runtime.sync_transport_groups(rebuild_since).await;
        step.finish(&applied);
        applied?;
        self.synchronize_native_replay().await?;
        self.warm_encrypted_media_epoch_secrets("post_subscription_sync");
        Ok(())
    }

    /// The floor every rebuilt REQ asks from: the transport cursor less the
    /// rebuild lookback, as the relay plane reads it. History an earlier
    /// owner still owed below it converts to the runner's debt before any
    /// subscription goes out, so it never lowers another route's REQ (#2793).
    pub(crate) fn subscription_rebuild_since(&self) -> Option<cgka_traits::transport::Timestamp> {
        self.relay_plane
            .subscription_rebuild_since(self.checkpointed_transport_timestamp)
    }

    pub(crate) fn delivery_loss_blocks_cursor(&self) -> bool {
        self.delivery_overflow_recovery_pending || self.adapter.delivery_loss_blocks_cursor()
    }

    /// Whether a live ingest may promote the transport cursor with its own
    /// save: the cursor advances, restarts rebuild from it, no loss is
    /// pending, no yielded ordinary drain slice has left an unsettled cursor
    /// candidate, the account has a settled cursor floor, and the owner observed
    /// current-generation native input admission for every issued source. Relays replay
    /// newest-first, so a promotion mid-replay would leave the rest of the
    /// replay below the restart floor, and all of it would go to the spill.
    ///
    /// An account that has never persisted a cursor has no settled floor, so
    /// a live promotion would spill every older arrival until its first drain
    /// checkpoint, such as the whole history of each group it joins. It holds
    /// no history a restart would re-download, so it waits for that
    /// checkpoint instead, as it did before live promotion existed.
    async fn live_cursor_promotion_ready(&mut self) -> Result<bool, AppError> {
        self.synchronize_native_replay().await?;
        Ok(self.app.cursor_persistence() == CursorPersistence::Advance
            && self
                .relay_plane
                .subscription_rebuild_lookback_secs()
                .is_some()
            && !self.delivery_loss_blocks_cursor()
            && !self.ordinary_drain_yielded_cursor_fence
            && self.adapter.transport_cursor_settled()
            && self
                .recovery_owner
                .native_replay_authorizes(self.adapter.replay_admission().await.generation()))
    }

    /// Choose the cursor the next save persists: what this client ingested,
    /// as far as the seal under the router's placement lock allows. That seal
    /// is the commit's only decision point, so nothing observed earlier (the
    /// EOSE read, the queue) can go stale before it. A delivery queued before
    /// the seal caps the commit where a restart still fetches it. One placed
    /// after it, while the save runs, sees the raised floor, and if it falls
    /// below the router spills it instead of queueing it.
    ///
    /// Finish the seal with the synchronous save's result before another await.
    pub(crate) fn seal_transport_cursor(&mut self) -> SealedTransportCursor {
        #[cfg(test)]
        self.probe_cursor_seal(super::CursorSeal::Before);
        let previous = self.checkpointed_transport_timestamp;
        let reached =
            self.adapter
                .seal_transport_cursor(self.state.last_transport_timestamp, |status| {
                    self.recovery_owner
                        .native_replay_authorizes(status.generation())
                });
        self.checkpointed_transport_timestamp = previous.max(reached);
        #[cfg(test)]
        self.probe_cursor_seal(super::CursorSeal::After);
        SealedTransportCursor { previous, reached }
    }

    pub(crate) fn finish_transport_cursor(
        &mut self,
        sealed: Option<SealedTransportCursor>,
        trigger: marmot_forensics::TransportCursorTrigger,
        saved: Result<(), AppError>,
    ) -> Result<(), AppError> {
        use marmot_forensics::TransportCursorTrigger;

        if let Some(sealed) = sealed {
            match &saved {
                Ok(()) => {
                    match trigger {
                        TransportCursorTrigger::LivePromotion => {}
                        TransportCursorTrigger::DrainCheckpoint
                        | TransportCursorTrigger::LossSettled
                        | TransportCursorTrigger::NoticeRetired => {
                            self.adapter.settle_transport_cursor(sealed.reached);
                        }
                    }
                    self.record_transport_cursor_advanced(trigger, sealed.previous);
                }
                Err(_) => {
                    self.checkpointed_transport_timestamp = sealed.previous;
                    self.adapter.unseal_transport_cursor(sealed.previous);
                }
            }
        }
        saved
    }

    #[cfg(test)]
    fn probe_cursor_seal(&mut self, point: super::CursorSeal) {
        if let Some(probe) = self
            .cursor_seal_probe
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_mut()
        {
            probe(point);
        }
    }

    fn observe_delivery_overflow(
        &mut self,
        overflow: transport_nostr::AccountDeliveryOverflow,
    ) -> Result<(), AppError> {
        self.delivery_overflow_recovery_pending = true;
        self.delivery_overflow_recovery_marker_token = Some(overflow.marker_token);
        let app = self.app.account_storage(&self.state.label)?.app_storage();
        if overflow.dropped > 0 {
            let routes = self.adapter.delivery_loss_routes(&overflow).map(|routes| {
                routes
                    .into_iter()
                    .map(|(route, earliest)| (crate::reconciliation_route(route), earliest))
                    .collect::<Vec<_>>()
            });
            app.record_account_recovery_loss_routed(
                &self.state.label,
                storage_sqlite::RecoveryLossCause::Queue,
                overflow.marker_token,
                overflow.dropped,
                self.wall_now_seconds(),
                overflow.earliest_dropped,
                routes.as_deref(),
            )?;
        }
        if overflow.notification_losses > 0 {
            let routes = self
                .adapter
                .notification_loss_routes(&overflow)
                .map(|routes| {
                    routes
                        .into_iter()
                        .map(|(route, since)| (crate::reconciliation_route(route), since))
                        .collect::<Vec<_>>()
                });
            app.record_account_recovery_loss_routed(
                &self.state.label,
                storage_sqlite::RecoveryLossCause::NotificationConsumer,
                overflow.notification_token,
                0,
                self.wall_now_seconds(),
                overflow.notification_floor,
                routes.as_deref(),
            )?;
        }
        self.synchronize_recovery_loss(&app)?;
        if overflow.notification_losses > 0 {
            self.adapter.notification_loss_persisted(overflow);
        }
        self.finish_runner_loss_import()?;
        Ok(())
    }

    /// One-shot native effects must keep their engine-owning client until projected.
    pub(crate) fn has_pending_effect_projections(&self) -> bool {
        !self.pending_applied_effects.is_empty()
    }

    /// A live receive may finish its event queue before its state checkpoint.
    /// Keep that client and arm repair while it still owns one-shot output or writes.
    pub(crate) fn arm_failed_receive_projection_retry(&mut self) -> bool {
        let pending = self.has_pending_effect_projections()
            || self.pending_applied_sync_summary != SyncSummary::default()
            || self.pending_failed_sync_summary != SyncSummary::default()
            || !self.pending_group_projection_updates.is_empty()
            || !self.pending_local_group_deletion_frontier_clears.is_empty()
            || !self.pending_projection_updates.is_empty()
            || !self.pending_application_event_acks.is_empty()
            || self
                .pending_resumed_message_notifications
                .values()
                .any(|state| *state == PendingMessageNotification::Ready);
        if pending {
            self.pending_runtime_group_subscription_refresh = true;
            self.pending_failed_receive_projection = true;
        }
        pending
    }

    pub(crate) fn has_pending_runtime_group_subscription_refresh(&self) -> bool {
        self.pending_runtime_group_subscription_refresh
            // A route sync between the failure and the retry clears the flag
            // above; the one-shot activity still waits for the retry's save.
            || self.pending_failed_receive_projection
            || !self.pending_applied_effects.is_empty()
            || !self.pending_push_leaf_reconciliations.is_empty()
            || !self.pending_push_v2_leaf_reconciliations.is_empty()
            || self
                .pending_resumed_message_notifications
                .values()
                .any(|state| *state == PendingMessageNotification::Ready)
    }

    /// Whether the client still holds pending subscription refresh, projection,
    /// spill-loss, or un-published sync-summary state that a catch-up must
    /// drain rather than short-circuiting.
    pub(crate) fn has_pending_sync_drain_state(&self) -> bool {
        self.has_pending_runtime_group_subscription_refresh()
            || self.has_pending_effect_projections()
            || self.delivery_spill.loss_recorded()
            || self.pending_applied_sync_summary != SyncSummary::default()
            || self.pending_failed_sync_summary != SyncSummary::default()
    }

    /// Reconcile routes and record a pending group-subscription refresh when
    /// the routing table changed so a follow-up `prepare_live_drain` still
    /// pushes the updated routes even though `self.routing` already reflects
    /// them.
    pub(crate) fn refresh_sync_routes_recording_pending_refresh(
        &mut self,
    ) -> Result<bool, AppError> {
        let changed = self.refresh_sync_routes()?;
        if changed {
            self.pending_runtime_group_subscription_refresh = true;
        }
        Ok(changed)
    }

    /// Reconcile routes strictly for `group_id` and record a pending
    /// subscription refresh if its installed route changed, leaving unrelated
    /// groups' retained routes untouched for the ordinary account path
    /// (mdk#5128).
    pub(crate) fn refresh_sync_route_for_group_recording_pending_refresh(
        &mut self,
        group_id: &cgka_traits::GroupId,
    ) -> Result<bool, AppError> {
        let refresh = self.refresh_group_route(group_id)?;
        if refresh.state_pruned {
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        if refresh.routing_changed {
            self.pending_runtime_group_subscription_refresh = true;
        }
        Ok(refresh.routing_changed)
    }

    /// Retry an ordinary group-subscription rebuild that was deliberately
    /// moved behind live-ingest visibility. A successful rebuild disarms the
    /// intent; an error leaves it armed so the worker's bounded backoff can
    /// try again without replaying the durable delivery.
    pub(crate) async fn retry_pending_runtime_group_subscription_refresh(
        &mut self,
    ) -> Result<bool, AppError> {
        if !self.has_pending_runtime_group_subscription_refresh() {
            return Ok(false);
        }
        self.pending_runtime_group_subscription_refresh = true;
        let had_retained_work = self.has_pending_effect_projections()
            || !self.pending_push_leaf_reconciliations.is_empty();
        if had_retained_work {
            // Replaying retained projections or leaf reconciliations can
            // persist new maintenance deadlines (for example received private
            // KeyPackages or sibling gaps), even on partial failure (mdk#3265).
            self.maintenance_due_dirty_from_client = true;
        }
        self.retry_applied_effect_projections_buffered().await?;
        let push_cleanup_result = self.retry_pending_push_leaf_reconciliations();
        self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        self.pending_failed_receive_projection = false;
        let mut checkpointed = std::mem::take(&mut self.pending_failed_sync_summary);
        checkpointed.merge(std::mem::take(&mut self.pending_applied_sync_summary));
        self.pending_applied_sync_summary = checkpointed;
        self.refresh_group_routes()?;
        if let Err(error) = self.sync_runtime_groups().await {
            if error.is_account_not_active() {
                // An unexpected notification consumer exit or overlapping
                // account-adapter teardown can retire the activation between
                // durable ingest and this background retry. Re-activation
                // installs both the account inbox and the current complete
                // group set, satisfying the same refresh intent without
                // replaying the delivery.
                self.prepare_transport().await?;
            } else {
                return Err(error);
            }
        }
        self.pending_runtime_group_subscription_refresh = false;
        self.publish_checkpointed_resumed_message_notifications()
            .await?;
        push_cleanup_result?;
        Ok(self.has_pending_runtime_group_subscription_refresh())
    }

    pub(crate) async fn sync_relay_liveness(
        &self,
    ) -> Result<Vec<cgka_traits::TransportEndpoint>, AppError> {
        let configured = self.app.relay_liveness_config(&self.state.label)?;
        let client = self
            .relay_plane
            .account_history_relay_client(self.adapter.account_id())
            .await
            .ok_or_else(|| {
                cgka_traits::TransportAdapterError::AccountNotActive(
                    self.adapter.account_id().clone(),
                )
            })?;
        client.sync_liveness_config(&configured).await?;
        Ok(configured)
    }

    pub(crate) async fn reconnect_relay(
        &self,
        canonical_url: String,
    ) -> Result<crate::RelayLiveness, AppError> {
        let configured = self.sync_relay_liveness().await?;
        if configured
            .binary_search_by(|endpoint| endpoint.as_str().cmp(canonical_url.as_str()))
            .is_err()
        {
            return Err(cgka_traits::TransportAdapterError::Subscription(
                "relay is not configured for this account".into(),
            )
            .into());
        }
        let step = self.lane_step(RuntimeOp::RelayReconnect);
        let reconnected = self
            .relay_plane
            .reconnect_relay(
                self.adapter.account_id(),
                cgka_traits::TransportEndpoint(canonical_url),
            )
            .await;
        step.finish(&reconnected);
        reconnected.map_err(AppError::from)
    }

    pub(crate) async fn prepare_transport(&mut self) -> Result<(), AppError> {
        self.prepare_transport_with_telemetry(None).await
    }

    pub(crate) async fn prepare_transport_with_telemetry(
        &mut self,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<(), AppError> {
        self.prepare_transport_for_sync(telemetry)
            .await
            .map_err(|(_, error)| error)
    }

    async fn prepare_transport_for_sync(
        &mut self,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<(), (SyncFailureStage, AppError)> {
        // Failed/cancelled activation must retain a retry intent for scheduled work.
        self.pending_runtime_group_subscription_refresh = true;
        self.prepare_runner_ownership()
            .await
            .map_err(|error| (SyncFailureStage::TransportActivation, error))?;
        // Before any subscription goes out: auth-gated relays (NIP-42)
        // withhold gift-wrapped welcomes from unauthenticated subscribers.
        let activation_started = Instant::now();
        self.open_native_ingress()
            .await
            .map_err(|error| (SyncFailureStage::TransportActivation, error))?;
        self.relay_plane
            .set_transport_signer(self.adapter.account_id(), self.transport_signer.clone())
            .await
            .map_err(|error| (SyncFailureStage::TransportActivation, error.into()))?;
        let rebuild_since = self.subscription_rebuild_since();
        let activation = self.runtime.activate_transport(rebuild_since).await;
        if let Some(telemetry) = telemetry {
            telemetry.record(
                AppPerformanceOperation::AccountTransportActivation,
                activation_started.elapsed(),
                activation.is_ok(),
            );
        }
        activation
            .map_err(|error| (SyncFailureStage::TransportActivation, AppError::from(error)))?;
        self.synchronize_native_replay()
            .await
            .map_err(|error| (SyncFailureStage::TransportActivation, error))?;

        let registration_started = PerformanceTimer::start();
        let registration = self.sync_runtime_groups().await;
        if let Some(telemetry) = telemetry {
            telemetry.record(
                AppPerformanceOperation::AccountSubscriptionRegistration,
                registration_started.elapsed(),
                registration.is_ok(),
            );
        }
        registration.map_err(|error| (SyncFailureStage::GroupSubscriptionSync, error))
    }

    /// Transport-first startup sync. All authenticated, newly-applied effects
    /// are projected into app state; no historical replay cursor is maintained.
    ///
    /// This compatibility entry point preserves the original [`AppError`]
    /// contract. Call [`Self::sync_with_partial_progress`] when the caller must
    /// report the durably applied prefix of a failed catch-up pass.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn sync(&mut self) -> Result<SyncSummary, AppError> {
        match self.sync_inner().await {
            Ok(summary) => Ok(summary),
            Err(failure) => {
                // Compatibility callers cannot observe a failure summary.
                // Retain any already-checkpointed prefix for their next
                // successful sync instead of consuming it with the error.
                self.pending_failed_sync_summary
                    .merge(*failure.partial_summary);
                Err(failure.source)
            }
        }
    }

    /// Synchronize while retaining the durably applied prefix on failure.
    #[expect(
        clippy::result_large_err,
        reason = "the public API returns SyncFailure with its partial summary by value"
    )]
    pub async fn sync_with_partial_progress(&mut self) -> Result<SyncSummary, SyncFailure> {
        self.sync_inner()
            .await
            .map_err(|failure| self.finish_sync_failure(failure).into())
    }

    fn finish_sync_failure(&mut self, mut failure: ClassifiedSyncFailure) -> ClassifiedSyncFailure {
        failure
            .partial_summary
            .merge(self.take_pending_applied_sync_summary());
        self.drain_epoch_stall_escalations(&mut failure.partial_summary);
        failure
    }

    /// One-shot worker catch-ups leave recovery and outbound fanouts to their
    /// scheduled jobs. Keep the whole drain on the client across cancellation.
    pub(crate) async fn sync_automatically_with_partial_progress(
        &mut self,
    ) -> Result<SyncSummary, ClassifiedSyncFailure> {
        async {
            self.prepare_live_drain(None, true).await?;
            let summary = self.sync_sdk_relay_to_completion(None).await?;
            self.finish_prepared_sync_summary(summary, false).await
        }
        .await
        .map_err(|failure| self.finish_sync_failure(failure))
    }

    /// [`Self::sync_automatically_with_partial_progress`], cut off after `cap`.
    ///
    /// A drain that is cut off cannot return its output. It joins the output
    /// waiting to be announced here: left for a later drain, it could be
    /// announced after the user has deleted its chat.
    pub(crate) async fn sync_automatically_within(
        &mut self,
        cap: Duration,
    ) -> Result<Result<SyncSummary, ClassifiedSyncFailure>, tokio::time::error::Elapsed> {
        let result = timeout(cap, self.sync_automatically_with_partial_progress()).await;
        if result.is_err() {
            let mut waiting = self.take_pending_applied_sync_summary();
            waiting.merge(std::mem::take(&mut self.pending_ordinary_sync_summary));
            self.pending_applied_sync_summary = self.take_native_sync_prefix(waiting);
        }
        result
    }

    /// Run one bounded live-queue drain slice for a managed worker catch-up
    /// (mdk#2356). Returns [`DrainCompletion::Yielded`] without settling the
    /// transport cursor or running the session-event epilogue when the slice
    /// reaches its work quantum or yields early for queued commands, a due
    /// durable local submission, or shutdown. When a slice reaches quiescence
    /// or overflow, drains in-memory session events without resuming retained
    /// outbound fanouts (left to `ScheduledConvergence` / `SessionMaintenance`
    /// / `FanoutTailRuns`).
    pub(crate) async fn sync_drain_slice(
        &mut self,
        telemetry: Option<&PerformanceRecorder>,
        start_frozen_wake: bool,
        first_wait: bool,
        yield_signal: Option<&DrainYieldSignal>,
    ) -> Result<DrainSliceOutput, ClassifiedSyncFailure> {
        async {
            self.prepare_live_drain(telemetry, start_frozen_wake)
                .await?;
            let mut drained = self
                .sync_sdk_relay_bounded(
                    None,
                    OrdinaryDrainQuantum::for_slice(first_wait),
                    yield_signal,
                )
                .await?;
            if drained.completion == DrainCompletion::Yielded {
                self.drain_epoch_stall_escalations(&mut drained.summary);
            } else {
                drained.summary = self
                    .finish_prepared_sync_summary(drained.summary, false)
                    .await?;
            }
            Ok(drained)
        }
        .await
        .map_err(|failure| self.finish_sync_failure(failure))
    }

    /// A frozen wake needs fresh subscriptions only on its first slice.
    /// Any slice can lose its activation or need a route refresh.
    async fn prepare_live_drain(
        &mut self,
        telemetry: Option<&PerformanceRecorder>,
        start_frozen_wake: bool,
    ) -> Result<(), ClassifiedSyncFailure> {
        let routing_changed = self.refresh_sync_routes().map_err(|error| {
            ClassifiedSyncFailure::at_stage(
                SyncSummary::default(),
                error,
                SyncFailureStage::StatePersist,
            )
        })?;
        if (start_frozen_wake && self.app.cursor_persistence() == CursorPersistence::Frozen)
            || self.adapter.account_subscription_attempt().await.is_none()
        {
            self.activate_live_transport(telemetry).await?;
        } else if routing_changed || self.pending_runtime_group_subscription_refresh {
            self.refresh_live_group_subscriptions().await?;
        }
        Ok(())
    }

    /// Drain live input before explicit recovery so the runner sees what
    /// the subscriptions already delivered, even during network cooldown.
    async fn sync_inner(&mut self) -> Result<SyncSummary, ClassifiedSyncFailure> {
        self.prepare_live_drain(None, true).await?;
        let mut summary = self.sync_sdk_relay_to_completion(None).await?;
        if self.app.cursor_persistence() == CursorPersistence::Advance
            && self.recovery_endpoints_admitted()
            && let Err(error) = self.refresh_account_recovery().await
        {
            return Err(ClassifiedSyncFailure::at_stage(
                summary,
                error,
                SyncFailureStage::StatePersist,
            ));
        }
        if self.has_in_place_recovery_runner() {
            summary = self.run_in_place_recovery_pass(summary).await?;
        }
        self.finish_prepared_sync_summary(summary, true).await
    }

    /// The in-place runner's pass after an explicit sync, behind `summary`.
    /// Boxed like the pass itself, so its awaits add nothing to every sync's
    /// stack.
    fn run_in_place_recovery_pass(
        &mut self,
        mut summary: SyncSummary,
    ) -> futures::future::BoxFuture<'_, Result<SyncSummary, ClassifiedSyncFailure>> {
        Box::pin(async move {
            self.pending_applied_sync_summary
                .merge(std::mem::take(&mut summary));
            self.run_recovery_runner_pass().await;
            // The pass's admission can lift a group's live fence, and the
            // adapter then hands over the frames it was holding. A directly
            // owned client has no worker to read them, so this sync does: a
            // one-shot client would otherwise close with them unread.
            let drained = self.sync_sdk_relay_to_completion(None).await;
            self.prepend_pending_applied_summary(&mut summary);
            match drained {
                Ok(drained) => summary.merge(drained),
                Err(mut failure) => {
                    summary.merge(std::mem::take(failure.partial_summary.as_mut()));
                    *failure.partial_summary = summary;
                    return Err(failure);
                }
            }
            if self.pending_runtime_group_subscription_refresh {
                self.pending_applied_sync_summary.merge(summary);
                self.refresh_live_group_subscriptions().await?;
                summary = self.take_pending_applied_sync_summary();
            }
            Ok(summary)
        })
    }

    /// Bring the live group subscriptions up to the current routes. Nothing
    /// else re-subscribes them once the session is active.
    async fn refresh_live_group_subscriptions(&mut self) -> Result<(), ClassifiedSyncFailure> {
        self.pending_runtime_group_subscription_refresh = true;
        self.retry_pending_runtime_group_subscription_refresh()
            .await
            .map(|_| ())
            .map_err(|error| {
                ClassifiedSyncFailure::at_stage(
                    self.take_pending_applied_sync_summary(),
                    error,
                    SyncFailureStage::GroupSubscriptionSync,
                )
            })
    }

    /// Reconcile epoch-bounded prior routes before issuing the first relay
    /// subscriptions. This makes retirement deterministic even for a quiet
    /// group that has no new inbound events after restart. Returns whether the
    /// in-memory routing table changed, which obligates a subscription refresh.
    pub(crate) fn refresh_sync_routes(&mut self) -> Result<bool, AppError> {
        let refresh = self.refresh_group_routes()?;
        // A routing-table delta lives in memory and obligates the subscription
        // refresh, not a state write; only route retirement mutates persisted
        // group state.
        if refresh.state_pruned {
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        Ok(refresh.routing_changed)
    }

    /// Flush recovery observations before the worker's first sync (see
    /// [`Self::refresh_account_recovery`]).
    pub(crate) async fn prepare_startup_recovery(&mut self) -> Result<(), AppError> {
        self.refresh_account_recovery().await
    }

    /// Install the session's live subscriptions, floored at the cursor. This
    /// is ordinary live interest, never recovery: recovery compares history
    /// without touching these subscriptions.
    pub(crate) async fn activate_live_transport(
        &mut self,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<(), ClassifiedSyncFailure> {
        if self.app.cursor_persistence() == CursorPersistence::Frozen {
            self.adapter.require_fresh_activation().await;
        } else {
            self.restore_hidden_group_routes(&self.routing)
                .and_then(|()| self.prune_seeded_terminal_routes(&self.routing))
                .map_err(|error| {
                    ClassifiedSyncFailure::at_stage(
                        SyncSummary::default(),
                        error,
                        SyncFailureStage::StatePersist,
                    )
                })?;
        }
        self.prepare_transport_for_sync(telemetry)
            .await
            .map_err(|(stage, error)| {
                ClassifiedSyncFailure::at_stage(SyncSummary::default(), error, stage)
            })?;
        let since = self.subscription_rebuild_since();
        self.record_subscription_rebuild(since.map(|timestamp| timestamp.0))
            .await;
        Ok(())
    }

    /// Advance newly joined groups only after the caller publishes their
    /// durable summary. Both attempts run even when live installation fails;
    /// their existing bounded retry intents remain armed on failure.
    pub(crate) async fn advance_visible_join(
        &mut self,
        summary: &SyncSummary,
    ) -> (Option<AppError>, Option<AppError>) {
        if summary.joined_groups.is_empty() {
            return (None, None);
        }
        let live_error = self
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .err();
        let history_error = self
            .advance_post_join_maintenance_subscriptions()
            .await
            .err();
        (live_error, history_error)
    }

    /// Frozen opens keep their one-shot drain and do not enter the live
    /// startup scheduler.
    pub(crate) async fn drain_frozen_startup(
        &mut self,
        progress: &CommittedSyncProgress<'_>,
    ) -> Result<SyncSummary, ClassifiedSyncFailure> {
        let summary = self.sync_sdk_relay_to_completion(Some(progress)).await?;
        self.finish_prepared_sync_summary(summary, true).await
    }

    async fn finish_prepared_sync_summary(
        &mut self,
        mut summary: SyncSummary,
        resume_fanouts: bool,
    ) -> Result<SyncSummary, ClassifiedSyncFailure> {
        // Surface engine events queued without an inbound delivery — most
        // importantly `GroupHydrationQuarantined`, queued during session
        // `open()` hydration (mdk#426). If no relay delivery arrived
        // above, `sync_sdk_relay` never drained the engine, so these would stay
        // buffered and invisible to runtime subscribers until some later
        // unrelated send/ingest. Fold any pending events into this summary.
        self.pending_applied_sync_summary
            .merge(std::mem::take(&mut summary));
        let drained = self
            .drain_pending_session_events_inner(resume_fanouts)
            .await;
        self.prepend_pending_applied_summary(&mut summary);
        let drained = match drained {
            Ok(drained) => drained,
            Err(error) => {
                summary.merge(self.take_pending_applied_sync_summary());
                // This composite drain spans engine drain, app-state reads,
                // publish checks, and projection. Its AppError does not retain
                // the inner boundary, so do not infer a stage from the cause.
                return Err(ClassifiedSyncFailure::at_stage(
                    summary,
                    error,
                    SyncFailureStage::Unknown,
                ));
            }
        };
        summary.merge(drained);
        if self.has_in_place_recovery_runner() {
            self.queue_epoch_gap_handoffs();
        }
        if let Err(error) = self.check_direct_epoch_handoffs() {
            return Err(ClassifiedSyncFailure::at_stage(
                summary,
                error,
                SyncFailureStage::Unknown,
            ));
        }
        self.drain_epoch_stall_escalations(&mut summary);
        Ok(summary)
    }

    /// Drain engine events that were queued without an inbound transport
    /// delivery and project them into a [`SyncSummary`] the same way
    /// `ingest_delivery` does, minus the delivery-specific message decoding.
    ///
    /// This is the no-inbound counterpart to `sync_sdk_relay`: session `open()`
    /// hydration queues `GroupHydrationQuarantined`, and a successful
    /// `retry_hydrate_quarantined_group` queues `GroupHydrationRecovered`. Both
    /// rely on a drain to reach app/runtime subscribers; without an explicit
    /// path they only surface when unrelated relay traffic happens to trigger
    /// one (mdk#426). There is no source delivery here, so events that
    /// reference a not-yet-live (quarantined) group must not abort the drain —
    /// projection lookups are best-effort.
    pub(crate) async fn drain_pending_session_events(&mut self) -> Result<SyncSummary, AppError> {
        self.drain_pending_session_events_inner(true).await
    }

    /// Drain queued session effects and retain their app projections without
    /// resuming unrelated outbound fanouts, so a fanout-scan failure cannot
    /// drop freshly committed inbound join effects before app retention
    /// (mdk#3265).
    pub(crate) async fn drain_pending_session_events_without_fanout_resume(
        &mut self,
    ) -> Result<SyncSummary, AppError> {
        self.drain_pending_session_events_inner(false).await
    }

    /// The main worker schedules retained fanouts per group after open.
    /// Frozen clients keep their existing drain of hydrated groups only.
    pub(crate) async fn drain_worker_open_events(&mut self) -> Result<SyncSummary, AppError> {
        self.drain_pending_session_events_inner(
            self.app.cursor_persistence() == CursorPersistence::Frozen,
        )
        .await
    }

    async fn drain_pending_session_events_inner(
        &mut self,
        resume_fanouts: bool,
    ) -> Result<SyncSummary, AppError> {
        if cfg!(feature = "test-policy-overrides")
            && self.app.inner.config.dev_fail_pending_session_event_drain
        {
            return Err(AppError::BlockingTask(
                "injected pending session event drain failure".to_owned(),
            ));
        }
        let effects = if resume_fanouts {
            self.runtime.drain().await?
        } else {
            self.runtime.drain_without_fanout_resume().await?
        };
        self.observe_drained_session_events(&effects).await
    }

    /// [`Self::drain_pending_session_events`] for startup hydration, before
    /// live transport: it leaves retained sends to the first drain after
    /// activation (mdk#3367).
    pub(crate) async fn drain_hydrated_session_events(&mut self) -> Result<SyncSummary, AppError> {
        let effects = self.runtime.drain_without_fanout_resume().await?;
        self.observe_drained_session_events(&effects).await
    }

    /// Project one drained batch of engine events, split from the drain itself
    /// so the projection is exercisable against a given batch of effects.
    pub(crate) async fn observe_drained_session_events(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<SyncSummary, AppError> {
        self.retain_effect_projection(effects, "", self.wall_now_seconds(), true);
        let mut summary = self.take_pending_applied_sync_summary();
        let projected = self.retry_applied_effect_projections(&mut summary).await;
        // A failed publish is the primary error; successful native work and
        // its notifications remain retained regardless of either result.
        let result = fail_if_publish_failed(effects).and(projected.map(|_| ()));
        match result {
            Ok(()) => {
                self.drain_epoch_stall_escalations(&mut summary);
                Ok(summary)
            }
            Err(error) => {
                self.pending_applied_sync_summary.merge(summary);
                Err(error)
            }
        }
    }

    /// Finish a projected drain while its event progress remains queued.
    async fn checkpoint_drained_effects_for_scope(
        &mut self,
        routes_dirty: bool,
        scope_group: Option<&GroupId>,
        scoped_sync_yield: Option<&ScopedSyncYield>,
    ) -> Result<(), AppError> {
        #[cfg(test)]
        if self.fail_drained_effect_checkpoints {
            return Err(AppError::BlockingTask(
                "injected drained checkpoint failure".to_owned(),
            ));
        }
        // Reconcile transport routes once after the batch drains instead of per
        // membership-changing event. This installs a join's current route and
        // retains any still-live address displaced by a routing rotation. When
        // scoped to a single catch-up target, leave unrelated groups' route
        // retirement to ordinary account sync and arm the retry flag for any
        // other projected group (mdk#5128).
        if let Some(target) = scope_group
            && self.has_pending_group_projection_update_outside(target)
        {
            self.pending_runtime_group_subscription_refresh = true;
        }
        let routes_changed = self
            .refresh_group_routes_for_scope(scope_group)?
            .routing_changed;
        if routes_dirty || routes_changed {
            if let Some(target) = scope_group {
                self.sync_scoped_group_routes(target, routes_dirty, scoped_sync_yield)
                    .await?;
            } else if let Err(error) = self.sync_runtime_groups().await {
                // Retain an explicit retry edge, as the catch-up checkpoint does
                // after its own post-persistence rebuild failure. Neither edge that
                // reached this rebuild survives the failure: `drain()` emptied the
                // engine's event buffer one-shot, so the `routes_dirty` event is
                // gone, and `refresh_group_routes` reports a change only while the
                // in-memory routing table is actually mutating, which it already
                // did. Without this the account keeps stale group subscriptions
                // until unrelated traffic dirties the routes again — traffic those
                // same stale subscriptions are what stop from arriving. The save
                // below owes no arm: when either edge was set the rebuild above
                // already succeeded, and when neither was set nothing is owed.
                self.pending_runtime_group_subscription_refresh = true;
                return Err(error);
            }
        }
        // A failed checkpoint leaves the engine outbox unacknowledged;
        // retain this batch's progress and notifications for the next retry.
        self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        let stitched = self.stitch_reinit_continuity_after_commit();
        self.pending_applied_sync_summary
            .projection_updates
            .extend(stitched);
        Ok(())
    }

    /// Stitch ReInit continuity after durable state is committed (a checkpoint, or
    /// account open). A stitch failure must not fail that work (or hold back its
    /// batch, summary, route refresh, or the open): the failed work stays in the
    /// pending stitch buffers for the next stitch pass.
    pub(super) fn stitch_reinit_continuity_after_commit(
        &mut self,
    ) -> Vec<crate::AppProjectionUpdate> {
        self.stitch_reinit_continuity_and_sync()
            .unwrap_or_else(|error| {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "stitch_reinit_continuity_after_commit",
                    error_kind = error.privacy_safe_kind(),
                    "reinit continuity stitch after checkpoint remains pending"
                );
                Vec::new()
            })
    }

    /// Observe group events the engine applied as a side effect of an outbound
    /// send and buffer them for the account worker to broadcast.
    ///
    /// A send that lands while inbound convergence input is retained folds the
    /// retained commits before publishing, so its effects can carry peer
    /// `GroupStateChanged` / `EpochChanged` events (e.g. a group rename applied
    /// mid-window). Those events never pass through the inbound ingest or
    /// scheduled-convergence seams, so without this pass they reach no runtime
    /// subscriber: storage shows the new state while chat-list and group-state
    /// subscriptions stay silent. Runs the same observe pipeline as those seams
    /// — state group refresh, push-gossip handling, kind-1210 system-row
    /// synthesis (a deterministic upsert) — and merges the result into
    /// `pending_applied_sync_summary`. The caller persists state afterwards.
    pub(crate) async fn observe_send_applied_effects(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<(), AppError> {
        self.retain_applied_effects(effects);
        self.flush_send_applied_effects().await
    }

    /// Finish retained projection and routes without enqueuing the batch twice.
    async fn flush_send_applied_effects(&mut self) -> Result<(), AppError> {
        self.flush_send_applied_effects_for_scope(None, None).await
    }

    fn has_pending_group_projection_update_outside(&self, target: &GroupId) -> bool {
        if self.pending_group_projection_updates.is_empty() {
            return false;
        }
        let target_hex = hex::encode(target.as_slice());
        self.pending_group_projection_updates
            .iter()
            .any(|hex| hex != &target_hex)
    }

    async fn sync_scoped_group_routes(
        &mut self,
        target: &GroupId,
        routes_dirty: bool,
        scoped_sync_yield: Option<&ScopedSyncYield>,
    ) -> Result<(), AppError> {
        use futures::FutureExt as _;

        // Replaying retained projections may have touched another group's
        // route, and a failed, dropped, or stop-yielded scoped sync leaves the
        // updated route already installed in memory; arm before the await and
        // preserve any prior or dirty-route refresh obligation on success
        // (mdk#5128).
        let keep_armed_on_ok = self.pending_runtime_group_subscription_refresh || routes_dirty;
        self.pending_runtime_group_subscription_refresh = true;
        if let Some(yield_signal) = scoped_sync_yield {
            let mut yield_signal = yield_signal.clone();
            if yield_signal.clone().now_or_never().is_some() {
                return Ok(());
            }
            let result = {
                let sync = self.sync_runtime_group_for_send(Some(target));
                tokio::pin!(sync);
                tokio::select! {
                    biased;
                    () = &mut yield_signal => return Ok(()),
                    result = &mut sync => result,
                }
            };
            if result.is_ok() {
                self.pending_runtime_group_subscription_refresh = keep_armed_on_ok;
            }
            return result;
        }
        let result = self.sync_runtime_group_for_send(Some(target)).await;
        if result.is_ok() {
            self.pending_runtime_group_subscription_refresh = keep_armed_on_ok;
        }
        result
    }

    async fn flush_send_applied_effects_for_scope(
        &mut self,
        scope_group: Option<&GroupId>,
        scoped_sync_yield: Option<&ScopedSyncYield>,
    ) -> Result<(), AppError> {
        let routes_dirty = self
            .retry_applied_effect_projections_buffered_for_scope(scope_group, scoped_sync_yield)
            .await?;
        if let Some(target) = scope_group
            && self.has_pending_group_projection_update_outside(target)
        {
            // A replayed retained batch (for example an `EpochChanged` routing
            // component update with `routes_dirty == false`) updated another
            // group's stored record while this pass only reconciles `target`;
            // arm the account-wide refresh so the worker installs it without
            // retiring unrelated expired routes here (mdk#5128).
            self.pending_runtime_group_subscription_refresh = true;
        }
        let routes_changed = self
            .refresh_group_routes_for_scope(scope_group)?
            .routing_changed;
        if routes_dirty || routes_changed {
            if let Some(target) = scope_group {
                self.sync_scoped_group_routes(target, routes_dirty, scoped_sync_yield)
                    .await?;
            } else {
                self.sync_runtime_groups().await?;
            }
        }
        self.retire_completed_message_notification_ownership()
    }

    /// Retain drained native events until every app storage projection succeeds.
    pub(crate) fn retain_applied_effects(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        self.retain_effect_projection(effects, "", self.wall_now_seconds(), false);
    }

    /// Open the worker's read-state unit for a batch that can move more
    /// than its groups' entries (mdk#3805): anything but application messages
    /// for mirrored groups whose projection holds. A batch of those leaves
    /// the account answers as they were, and each message marks its group.
    pub(crate) fn note_effects_for_read_state(
        &self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        let marmot_session::AccountDeviceEffects {
            local_accept_duration: _,
            publish_duration: _,
            events,
            queued,
            pending_convergence,
            reports,
            fanout,
            failures,
            unresolved_publishes,
            unresolved_app_messages,
            failed_app_messages,
            published_app_messages,
            welcome_failures,
            superseded_intents,
            pending,
            ..
        } = effects;
        let plain = queued.is_empty()
            && pending_convergence.is_empty()
            && reports.is_empty()
            && fanout.is_empty()
            && failures.is_empty()
            && unresolved_publishes.is_empty()
            && unresolved_app_messages.is_empty()
            && failed_app_messages.is_empty()
            && published_app_messages.is_empty()
            && welcome_failures.is_empty()
            && superseded_intents.is_empty()
            && pending.is_empty()
            && events.iter().all(|event| {
                plain_message_on_mirrored_group(
                    event,
                    &self.state.groups,
                    &self.stale_projection_groups,
                )
            });
        if !plain {
            self.open_read_state_unit();
        }
    }

    pub(super) fn retain_effect_projection(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
        source_message_id_hex: &str,
        received_at: u64,
        drained: bool,
    ) {
        self.retain_effect_projection_without_pq_scan(
            effects,
            source_message_id_hex,
            received_at,
            drained,
        );
        self.note_peer_pq_keys(effects);
    }

    fn retain_effect_projection_without_pq_scan(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
        source_message_id_hex: &str,
        received_at: u64,
        drained: bool,
    ) {
        self.note_effects_for_read_state(effects);
        self.observe_recovery_evidence(effects);
        self.remember_pending_convergence_groups(effects);
        self.remember_published_reports(effects);
        self.note_device_group_sent_ids(effects);
        self.note_device_group_removal(effects);
        self.note_superseded_intent_reports(effects);
        self.settle_accepted_push_announces(effects);
        self.enqueue_effect_projection(effects, source_message_id_hex, received_at, drained);
    }

    fn enqueue_effect_projection(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
        source_message_id_hex: &str,
        received_at: u64,
        drained: bool,
    ) {
        if effects.events.is_empty()
            && effects.failed_app_messages.is_empty()
            && effects.published_app_messages.is_empty()
        {
            return;
        }
        self.pending_applied_effects
            .push_back(PendingAppliedEffects {
                effects: std::sync::Arc::new(effects.clone()),
                received_at,
                source_message_id_hex: source_message_id_hex.to_owned(),
                source_delivery_id: None,
                drained,
                progress: EffectProjectionProgress::default(),
                leading_updates: Vec::new(),
                uncommitted_summary: SyncSummary::default(),
                native_only: false,
                activity_only: false,
                bookkeeping_started: false,
                failed_message_cursor: 0,
                failed_message_update: None,
            });
    }

    pub(super) fn retain_system_row_projection(
        &mut self,
        events: &[cgka_traits::engine::GroupEvent],
        received_at: u64,
        cursor: usize,
    ) {
        let effects = marmot_session::AccountDeviceEffects {
            events: events.to_vec(),
            ..Default::default()
        };
        // The command's native batch already retained these one-shot facts.
        // This entry owns only its unprojected activity suffix.
        self.enqueue_effect_projection(&effects, "", received_at, false);
        if let Some(pending) = self.pending_applied_effects.back_mut() {
            pending.activity_only = true;
            pending.bookkeeping_started = true;
            pending.progress.system_row_cursor = cursor;
            pending
                .progress
                .events
                .resize_with(events.len(), EventProjectionProgress::default);
        }
    }

    /// Retry committed batches in order without repeating engine publication.
    /// Preserve subscriber updates from successful writes even if a later write
    /// fails: an idempotent replay may not regenerate those prefix updates.
    /// Retry metadata writes before projecting this already-committed event batch.
    fn project_retained_bookkeeping(
        &mut self,
        pending: &mut PendingAppliedEffects,
    ) -> Result<(), AppError> {
        if !pending.bookkeeping_started {
            self.settle_sibling_welcome_carriers(&pending.effects)?;
            self.settle_sibling_recovery_welcome_carriers(&pending.effects)?;
            self.transport_receipts()?;
            self.observe_recovery_health(&pending.effects)?;
            // This helper transfers unfinished source finalization back to its
            // durable accepted fanout; success means that handoff is complete.
            let (updates, finalized) =
                self.finalize_published_app_message_source_retention_with_status(&pending.effects)?;
            pending.leading_updates.extend(updates);
            if finalized {
                for published in &pending.effects.published_app_messages {
                    if let Some(ready) = self
                        .pending_resumed_message_notifications
                        .get_mut(&(published.group_id.clone(), published.app_event_id.clone()))
                        && *ready != PendingMessageNotification::Sent
                    {
                        *ready = PendingMessageNotification::Ready;
                    }
                }
            }
            pending.bookkeeping_started = true;
        }
        while let Some(failed) = pending
            .effects
            .failed_app_messages
            .get(pending.failed_message_cursor)
        {
            if pending.failed_message_update.is_none() {
                self.history_delivery_failed(&failed.app_event_id)?;
                pending.failed_message_update = Some(
                    self.app
                        .account_storage(&self.state.label)?
                        .app_storage()
                        .invalidate_app_event_by_message_id(
                            &hex::encode(failed.group_id.as_slice()),
                            &failed.app_event_id,
                            crate::LOCAL_PUBLISH_FAILED_REASON,
                        )?,
                );
            }
            if let Some(Some(update)) = &pending.failed_message_update {
                pending.leading_updates.push(
                    self.app
                        .app_projection_update(&self.state.label, update.clone())?,
                );
            }
            pending.failed_message_cursor += 1;
            pending.failed_message_update = None;
        }
        Ok(())
    }

    fn effects_are_app_storage_only(&self, effects: &marmot_session::AccountDeviceEffects) -> bool {
        let device_group = self.runtime.device_tag_group();
        effects.published_app_messages.is_empty()
            && effects.failed_app_messages.is_empty()
            && !effects.events.iter().any(|event| {
                if let Some(dg) = device_group
                    && event_group_id(event) == dg
                {
                    return true;
                }
                // `adopt_account_pq_seed` writes the updated PQ proof
                // signer to `engine_storage` via `self.runtime`.
                // `LocalGroupCopyTerminated` / `LocalGroupCopyRestored` preserve
                // step-by-step partial membership persistence on mid-batch faults.
                matches!(
                    event,
                    cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated { .. }
                        | cgka_traits::engine::GroupEvent::LocalGroupCopyRestored { .. }
                ) || matches!(
                    event,
                    cgka_traits::engine::GroupEvent::MessageReceived { payload, .. }
                        if cgka_traits::app_event::MarmotAppEvent::decode(payload)
                            .is_ok_and(|decoded| {
                                decoded.kind == crate::client::account_pq_seed::KIND_ACCOUNT_PQ_SEED
                            })
                )
            })
    }

    /// Returns whether every currently retained projection batch can execute
    /// purely against `app_storage` without `.await` points or `engine_storage`
    /// writes, making it safe to coalesce inside a single `app_storage` SQLite
    /// write transaction without deadlocking across connections.
    pub(super) fn pending_applied_effects_are_app_storage_only(&self) -> bool {
        self.pending_applied_effects
            .iter()
            .all(|pending| !pending.drained && self.effects_are_app_storage_only(&pending.effects))
    }

    fn project_next_retained_batch_sync(
        &mut self,
        summary: &mut SyncSummary,
        release_deliveries_immediately: bool,
        released_deliveries: &mut Vec<cgka_traits::MessageId>,
        mut deferred_retention_prunes: Option<&mut Vec<GroupId>>,
    ) -> Result<Option<(bool, bool)>, AppError> {
        let Some(mut pending) = self.pending_applied_effects.front().cloned() else {
            return Ok(None);
        };
        let mut bookkeeping = self.project_retained_bookkeeping(&mut pending);
        let mut successor_added = false;
        if bookkeeping.is_ok() && pending.native_only {
            bookkeeping = self
                .project_retained_reinit_successors(&pending.effects.events)
                .map(|added| {
                    successor_added = added;
                    pending.progress.routes_dirty |= added;
                });
        }
        summary
            .projection_updates
            .append(&mut pending.leading_updates);
        let projected_effects = if pending.native_only {
            let mut native = (*pending.effects).clone();
            native.events.retain(|event| {
                matches!(
                    event,
                    cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated { .. }
                        | cgka_traits::engine::GroupEvent::LocalGroupCopyRestored { .. }
                        | cgka_traits::engine::GroupEvent::GroupMemberLeavesRemoved { .. }
                )
            });
            std::sync::Arc::new(native)
        } else {
            std::sync::Arc::clone(&pending.effects)
        };
        let has_outbox_events = projected_effects.events.iter().any(|event| {
            matches!(
                event,
                cgka_traits::engine::GroupEvent::MessageReceived { .. }
                    | cgka_traits::engine::GroupEvent::GroupJoined { .. }
            )
        });
        let mut batch_summary = std::mem::take(&mut pending.uncommitted_summary);
        let result = bookkeeping.and_then(|()| {
            if pending.activity_only {
                self.try_project_group_system_rows(
                    &projected_effects.events,
                    pending.received_at,
                    &mut batch_summary.projection_updates,
                    &mut pending.progress.system_row_cursor,
                )
                .map(|()| false)
            } else {
                self.project_retained_events(
                    &projected_effects,
                    &mut batch_summary,
                    (!pending.drained).then_some(pending.source_message_id_hex.as_str()),
                    pending.received_at,
                    &mut pending.progress,
                    deferred_retention_prunes.as_deref_mut(),
                )
            }
        });
        if result.is_err() && has_outbox_events {
            // The live ingest failure keeps these engine outbox rows for
            // restart replay. Retain their summary and re-stage their acks
            // on retry without repeating completed native cleanup.
            for (event, progress) in pending
                .effects
                .events
                .iter()
                .zip(&mut pending.progress.events)
            {
                let id = match event {
                    cgka_traits::engine::GroupEvent::MessageReceived { message_id, .. } => {
                        message_id
                    }
                    cgka_traits::engine::GroupEvent::GroupJoined { via_welcome, .. } => via_welcome,
                    _ => continue,
                };
                self.pending_application_event_acks.remove(id);
                progress.completed = false;
            }
        }
        if has_outbox_events {
            pending.uncommitted_summary = batch_summary;
        } else {
            summary.merge(batch_summary);
        }
        self.pending_runtime_group_subscription_refresh |= pending.progress.routes_dirty;
        let deferred = result
            .as_ref()
            .is_err_and(|error| self.defer_quarantined_group_projection(error, &mut pending));
        // No await precedes this checkpoint. Cancellation retains native
        // progress and any summary whose outbox acknowledgement is owed.
        *self
            .pending_applied_effects
            .front_mut()
            .expect("queued batch") = pending.clone();
        if deferred {
            return Ok(Some((false, false)));
        }
        let batch_routes_dirty = match result {
            Ok(routes_dirty) => routes_dirty || successor_added,
            Err(error) => {
                self.note_retained_projection_failure(&error);
                return Err(error);
            }
        };
        for event in &projected_effects.events {
            use cgka_traits::engine::GroupEvent;
            if matches!(
                event,
                GroupEvent::GroupJoined { .. }
                    | GroupEvent::LocalGroupCopyTerminated { .. }
                    | GroupEvent::LocalGroupCopyRestored { .. }
                    | GroupEvent::GroupHydrationRecovered { .. }
                    | GroupEvent::GroupUnrecoverable { .. }
            ) {
                self.backup_restore.availability_changed = true;
            }
        }
        // Only post-engine-success batches own this pin. Projection has
        // settled; release before any checkpoint can seal a newer cursor.
        if let Some(id) = &pending.source_delivery_id {
            if release_deliveries_immediately {
                self.adapter.release_account_delivery(id);
            } else {
                released_deliveries.push(id.clone());
            }
        }
        if pending.drained {
            return Ok(Some((batch_routes_dirty, true)));
        }
        summary.merge(pending.uncommitted_summary);
        self.pending_applied_effects.pop_front();
        self.retained_projection_failures = 0;
        for group_id in pending.progress.scrub_groups {
            owe_settled_scrub(&mut self.pending_settled_scrub_groups, &group_id);
        }
        if deferred_retention_prunes.is_none() {
            self.drain_ready_settled_scrub_groups();
        }
        Ok(Some((batch_routes_dirty, false)))
    }

    fn retry_applied_effect_projections_sync_all(
        &mut self,
        summary: &mut SyncSummary,
        released_deliveries: &mut Vec<cgka_traits::MessageId>,
        deferred_retention_prunes: &mut Vec<GroupId>,
    ) -> Result<bool, AppError> {
        let mut routes_dirty = false;
        while let Some((batch_routes_dirty, needs_drained_checkpoint)) = self
            .project_next_retained_batch_sync(
                summary,
                false,
                released_deliveries,
                Some(deferred_retention_prunes),
            )?
        {
            debug_assert!(
                !needs_drained_checkpoint,
                "sync projection requires non-drained batches"
            );
            routes_dirty |= batch_routes_dirty;
        }
        Ok(routes_dirty)
    }

    fn retry_applied_effect_projections_buffered_sync(
        &mut self,
        released_deliveries: &mut Vec<cgka_traits::MessageId>,
        deferred_retention_prunes: &mut Vec<GroupId>,
    ) -> Result<bool, AppError> {
        let mut summary = self.take_pending_applied_sync_summary();
        let result = self.retry_applied_effect_projections_sync_all(
            &mut summary,
            released_deliveries,
            deferred_retention_prunes,
        );
        self.pending_applied_sync_summary.merge(summary);
        result
    }

    async fn retry_applied_effect_projections(
        &mut self,
        summary: &mut SyncSummary,
    ) -> Result<bool, AppError> {
        self.retry_applied_effect_projections_for_scope(summary, None, None)
            .await
    }

    async fn retry_applied_effect_projections_for_scope(
        &mut self,
        summary: &mut SyncSummary,
        scope_group: Option<&GroupId>,
        scoped_sync_yield: Option<&ScopedSyncYield>,
    ) -> Result<bool, AppError> {
        let mut routes_dirty = false;
        let mut unused_released = Vec::new();
        while let Some((batch_routes_dirty, needs_drained_checkpoint)) =
            self.project_next_retained_batch_sync(summary, true, &mut unused_released, None)?
        {
            routes_dirty |= batch_routes_dirty;
            if needs_drained_checkpoint {
                let pending = self
                    .pending_applied_effects
                    .front()
                    .expect("drained batch still queued")
                    .clone();
                self.pending_applied_sync_summary
                    .merge(std::mem::take(summary));
                let checkpoint = self
                    .checkpoint_drained_effects_for_scope(
                        pending.progress.routes_dirty,
                        scope_group,
                        scoped_sync_yield,
                    )
                    .await;
                self.prepend_pending_applied_summary(summary);
                // A failed checkpoint keeps this batch retained, and receives
                // held, just as a failed projection does.
                if let Err(error) = checkpoint {
                    self.note_retained_projection_failure(&error);
                    return Err(error);
                }
                self.drain_epoch_stall_escalations(summary);
                summary.merge(pending.uncommitted_summary);
                self.pending_applied_effects.pop_front();
                self.retained_projection_failures = 0;
                for group_id in pending.progress.scrub_groups {
                    owe_settled_scrub(&mut self.pending_settled_scrub_groups, &group_id);
                }
                self.drain_ready_settled_scrub_groups();
            }
        }
        Ok(routes_dirty)
    }

    /// Returns whether any retained, unprojected effect batch still holds
    /// unprojected events for `group_id` (or another hop in its `ReInit`
    /// lineage). Settled scrubbing skips the group until those batches finish
    /// so queued `AppMessageInvalidated` withdrawals apply before reading the
    /// post-reorg engine epoch or terminal state (SC-083).
    pub(crate) fn has_unprojected_retained_events_for_group(&self, group_id: &GroupId) -> bool {
        if self.pending_applied_effects.is_empty() {
            return false;
        }
        let requested_hex = hex::encode(group_id.as_slice());
        let lineage = match self.app.account_storage(&self.state.label).and_then(|s| {
            s.app_storage()
                .reinit_lineage_chain_hex_rw(&requested_hex)
                .map_err(AppError::from)
        }) {
            Ok(chain) => chain,
            // Fail closed while retained batches are pending so we never scrub
            // ahead of an unprojected withdrawal if lineage lookup fails.
            Err(_) => return true,
        };
        self.pending_applied_effects.iter().any(|pending| {
            if pending.activity_only || pending.native_only {
                return false;
            }
            pending
                .effects
                .events
                .iter()
                .enumerate()
                .any(|(idx, event)| {
                    let event_group = event_group_id(event);
                    !pending
                        .progress
                        .events
                        .get(idx)
                        .is_some_and(|progress| progress.completed)
                        && (event_group == group_id
                            || lineage
                                .iter()
                                .any(|hop| hop == &hex::encode(event_group.as_slice())))
                })
        })
    }

    fn queue_retention_prune_groups(&mut self, groups: impl IntoIterator<Item = GroupId>) {
        for group_id in groups {
            owe_settled_scrub(&mut self.pending_retention_prune_groups, &group_id);
        }
    }

    fn drain_pending_retention_prune_groups(&mut self) {
        let pending = std::mem::take(&mut self.pending_retention_prune_groups);
        for group_id in pending {
            if let Err(error) = self.prune_plaintext_retention_for_group(&group_id) {
                tracing::warn!(
                    target: "marmot_app::client::sync",
                    method = "drain_pending_retention_prune_groups",
                    error_kind = error.privacy_safe_kind(),
                    "deferred retention prune failed; retaining group for retry"
                );
                owe_settled_scrub(&mut self.pending_retention_prune_groups, &group_id);
            }
        }
    }

    fn drain_ready_settled_scrub_groups(&mut self) {
        self.drain_pending_retention_prune_groups();
        let pending = std::mem::take(&mut self.pending_settled_scrub_groups);
        for group_id in pending {
            if self.has_unprojected_retained_events_for_group(&group_id) {
                owe_settled_scrub(&mut self.pending_settled_scrub_groups, &group_id);
            } else {
                self.scrub_settled_deleted_app_events_best_effort(&group_id);
            }
        }
    }

    /// A strict read of a quarantined group cannot succeed until it rehydrates,
    /// and the worker reads no delivery while this batch is retained, so one
    /// such read would hold every conversation's receives (mdk#2318). Defer
    /// that group's events in this batch and retry the rest. Recovery
    /// re-derives the group's projection from authoritative state, and its
    /// unacknowledged outbox events replay. Every other failure, including a
    /// repeat naming an already deferred group, keeps the batch retained.
    fn defer_quarantined_group_projection(
        &self,
        error: &AppError,
        pending: &mut PendingAppliedEffects,
    ) -> bool {
        let Some(group_id) = unknown_group_id(error) else {
            return false;
        };
        if pending.progress.deferred_groups.contains(&group_id)
            || !super::group_is_quarantined(&self.runtime, &group_id)
            || !pending
                .effects
                .events
                .iter()
                .any(|event| event_group_id(event) == &group_id)
        {
            return false;
        }
        pending.progress.deferred_groups.push(group_id);
        tracing::warn!(
            target: "marmot_app::client",
            method = "defer_quarantined_group_projection",
            deferred_groups = pending.progress.deferred_groups.len(),
            "deferring a quarantined group's projection until it recovers",
        );
        true
    }

    fn note_retained_projection_failure(&mut self, error: &AppError) {
        self.retained_projection_failures = self.retained_projection_failures.saturating_add(1);
        let failures = self.retained_projection_failures;
        if failures >= RETAINED_PROJECTION_STALL_WARNING_FAILURES && failures.is_power_of_two() {
            tracing::warn!(
                target: "marmot_app::client",
                method = "retry_applied_effect_projections",
                failures,
                error_kind = error.privacy_safe_kind(),
                "a retained projection batch is holding the account's receives",
            );
        }
    }

    /// Commands without a returned summary retain their ordered output for the worker.
    pub(super) async fn retry_applied_effect_projections_buffered(
        &mut self,
    ) -> Result<bool, AppError> {
        self.retry_applied_effect_projections_buffered_for_scope(None, None)
            .await
    }

    async fn retry_applied_effect_projections_buffered_for_scope(
        &mut self,
        scope_group: Option<&GroupId>,
        scoped_sync_yield: Option<&ScopedSyncYield>,
    ) -> Result<bool, AppError> {
        let mut summary = self.take_pending_applied_sync_summary();
        let result = self
            .retry_applied_effect_projections_for_scope(
                &mut summary,
                scope_group,
                scoped_sync_yield,
            )
            .await;
        self.pending_applied_sync_summary.merge(summary);
        result
    }

    /// Transfer older output before any caller-owned newer deltas, exactly once.
    fn prepend_pending_applied_summary(&mut self, summary: &mut SyncSummary) {
        if self.pending_applied_sync_summary == SyncSummary::default() {
            return;
        }
        let mut older = self.take_pending_applied_sync_summary();
        older.merge(std::mem::take(summary));
        *summary = older;
    }

    /// Remove a deleted or forgotten copy's retry input without discarding other groups
    /// released in the same batch or changing their ordering and provenance.
    pub(super) fn forget_pending_effect_projections(&mut self, group_id: &cgka_traits::GroupId) {
        let group_hex = hex::encode(group_id.as_slice());
        self.pending_settled_scrub_groups
            .retain(|id| id != group_id);
        self.pending_resumed_message_notifications
            .retain(|(group, _), _| group != group_id);
        for summary in [
            &mut self.pending_applied_sync_summary,
            &mut self.pending_failed_sync_summary,
        ]
        .into_iter()
        .chain(&mut self.unannounced_summaries)
        {
            summary.joined_groups.retain(|group| group != group_id);
            summary
                .messages
                .retain(|message| &message.group_id != group_id);
            summary
                .events
                .retain(|event| event_group_id(event) != group_id);
            summary
                .projection_updates
                .retain(|update| update.group_id_hex != group_hex);
            summary
                .epoch_stall_escalations
                .retain(|event| &event.group_id != group_id);
        }
        self.pending_applied_effects.retain_mut(|pending| {
            let projected_events = pending
                .effects
                .events
                .iter()
                .filter(|event| {
                    !pending.native_only
                        || matches!(
                            event,
                            cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated { .. }
                                | cgka_traits::engine::GroupEvent::LocalGroupCopyRestored { .. }
                                | cgka_traits::engine::GroupEvent::GroupMemberLeavesRemoved { .. }
                        )
                })
                .cloned()
                .collect::<Vec<_>>();
            pending
                .progress
                .events
                .resize_with(projected_events.len(), EventProjectionProgress::default);
            let mut kept_progress = Vec::new();
            let mut row_cursor = 0;
            for (index, (event, progress)) in projected_events
                .into_iter()
                .zip(std::mem::take(&mut pending.progress.events))
                .enumerate()
            {
                if event_group_id(&event) != group_id {
                    row_cursor += usize::from(index < pending.progress.system_row_cursor);
                    kept_progress.push(progress);
                }
            }
            std::sync::Arc::make_mut(&mut pending.effects)
                .events
                .retain(|event| event_group_id(event) != group_id);
            pending.progress.events = kept_progress;
            pending.progress.system_row_cursor = row_cursor;
            if let Some(frontiers) = &mut pending.progress.frontiers {
                frontiers.remove(&hex::encode(group_id.as_slice()));
            }
            std::sync::Arc::make_mut(&mut pending.effects)
                .superseded_intents
                .retain(|report| &report.group_id != group_id);
            let retained_summary = &mut pending.uncommitted_summary;
            retained_summary.joined_groups.retain(|id| id != group_id);
            retained_summary
                .messages
                .retain(|message| &message.group_id != group_id);
            retained_summary
                .events
                .retain(|event| event_group_id(event) != group_id);
            retained_summary
                .projection_updates
                .retain(|update| update.group_id_hex != hex::encode(group_id.as_slice()));
            retained_summary
                .epoch_stall_escalations
                .retain(|event| &event.group_id != group_id);
            pending
                .leading_updates
                .retain(|update| update.group_id_hex != hex::encode(group_id.as_slice()));
            std::sync::Arc::make_mut(&mut pending.effects)
                .published_app_messages
                .retain(|report| &report.group_id != group_id);
            let failed_cursor = pending.failed_message_cursor;
            if pending
                .effects
                .failed_app_messages
                .get(failed_cursor)
                .is_some_and(|report| &report.group_id == group_id)
            {
                pending.failed_message_update = None;
            }
            pending.failed_message_cursor = pending
                .effects
                .failed_app_messages
                .iter()
                .take(failed_cursor)
                .filter(|report| &report.group_id != group_id)
                .count();
            pending
                .progress
                .retention_prunes
                .retain(|id| id != group_id);
            pending.progress.scrub_groups.retain(|id| id != group_id);
            std::sync::Arc::make_mut(&mut pending.effects)
                .failed_app_messages
                .retain(|report| &report.group_id != group_id);
            !pending.effects.events.is_empty()
                || !pending.leading_updates.is_empty()
                || !pending.effects.published_app_messages.is_empty()
                || !pending.effects.failed_app_messages.is_empty()
                || pending.source_delivery_id.is_some()
        });
    }

    pub(crate) async fn retry_send_applied_effects_best_effort(&mut self) {
        if self.flush_send_applied_effects().await.is_err() {
            self.pending_runtime_group_subscription_refresh = true;
        }
    }

    /// Drain the buffered summary of send-applied group events. Called by the
    /// account worker after each command so the events broadcast on the same
    /// seam that published the command's response.
    pub(crate) fn take_pending_applied_sync_summary(&mut self) -> SyncSummary {
        std::mem::take(&mut self.pending_applied_sync_summary)
    }

    /// The batches of output hosts may be told now, oldest first. A chat's
    /// output goes out only once its record holds no change a save has not
    /// committed, so a host that reads the chat on hearing of it finds it
    /// (mdk#3359). Output kept back waits on the client, batch by batch, and
    /// goes out ahead of `summary` at the first announcement after the save.
    pub(crate) fn announceable_summaries<'a>(
        &mut self,
        summary: &'a SyncSummary,
    ) -> Vec<std::borrow::Cow<'a, SyncSummary>> {
        let unsaved = &self.pending_group_projection_updates;
        if unsaved.is_empty() && self.unannounced_summaries.is_empty() {
            return vec![std::borrow::Cow::Borrowed(summary)];
        }
        let mut batches = std::mem::take(&mut self.unannounced_summaries);
        batches.push(summary.clone());
        let mut announced = Vec::new();
        for mut batch in batches {
            let held = hold_back_unsaved(&mut batch, unsaved);
            if held != SyncSummary::default() {
                self.unannounced_summaries.push(held);
            }
            if batch != SyncSummary::default() {
                announced.push(std::borrow::Cow::Owned(batch));
            }
        }
        announced
    }

    /// Build an [`EventGroupProjection`] for `group_id`, returning `None` if any
    /// component lookup fails (e.g. the group is quarantined and not live).
    /// Used by the no-inbound drain path where a missing projection must not
    /// abort processing.
    fn event_group_projection_best_effort<'a>(
        &self,
        group_id: &cgka_traits::GroupId,
        group_metadata: Option<&'a cgka_traits::group::Group>,
    ) -> Option<EventGroupProjection<'a>> {
        #[cfg(test)]
        if self.force_event_group_projection_unavailable {
            return None;
        }
        self.event_group_projection(group_id, group_metadata).ok()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn next_event(&mut self) -> Result<SyncSummary, AppError> {
        loop {
            let mut native_changes = self.adapter.replay_changes().await;
            if self.admit_native_turn(None).await? {
                self.retry_pending_runtime_group_subscription_refresh()
                    .await?;
                let summary = self.take_pending_applied_sync_summary();
                if summary != SyncSummary::default()
                    || !self.pending_convergence_groups.is_empty()
                    || self.has_pending_epoch_backfill()
                {
                    return Ok(summary);
                }
                continue;
            }
            let repaired = self
                .observe_drained_session_events(&Default::default())
                .await?;
            if !repaired.projection_updates.is_empty()
                || !repaired.events.is_empty()
                || !repaired.messages.is_empty()
                || !repaired.joined_groups.is_empty()
                || !repaired.epoch_stall_escalations.is_empty()
            {
                self.pending_applied_sync_summary.merge(repaired);
                self.retry_pending_runtime_group_subscription_refresh()
                    .await?;
                // A repaired live batch may have re-staged outbox acks. Seal
                // their checkpoint before exposing its deferred notification.
                let mut checkpointed = SyncSummary::default();
                self.checkpoint_sync_prefix(&mut checkpointed, false, 0)
                    .await
                    .map_err(|error| match error {
                        SyncCheckpointError::BeforePersistence(error)
                        | SyncCheckpointError::AfterPersistence(error) => error,
                    })?;
                self.pending_applied_sync_summary.merge(checkpointed);
                return Ok(self.take_pending_applied_sync_summary());
            }
            let received = tokio::select! {
                received = self.receive_next_delivery() => received?,
                () = native_ingress::wait_native_change(&mut native_changes) => continue,
            };
            let summary = match received {
                transport_nostr::AccountDeliveryReceive::Delivery(delivery) => {
                    match self.ingest_live_received_delivery(*delivery).await? {
                        LiveDeliveryOutcome::Ingested(summary) => summary,
                        LiveDeliveryOutcome::Skipped | LiveDeliveryOutcome::DeferredToSpill(_) => {
                            continue;
                        }
                        LiveDeliveryOutcome::DeferredProjectionRetry(_) => SyncSummary::default(),
                    }
                }
                // The loss is durable and fences the cursor. A directly owned
                // client has no worker, so its recovery job runs here.
                transport_nostr::AccountDeliveryReceive::Overflow(_) => {
                    self.refresh_pending_recovery().await?;
                    // Its recovery runner runs one pass here (mdk#2660).
                    if self.has_in_place_recovery_runner() {
                        self.run_recovery_runner_pass().await;
                        self.take_pending_applied_sync_summary()
                    } else {
                        SyncSummary::default()
                    }
                }
            };
            // A directly-owned AppClient has no account-worker scheduler to
            // perform the post-visibility retry. Preserve its historical
            // contract by completing the pending rebuild before handing the
            // summary to its caller; the managed worker uses the lower-level
            // ingest method and owns the background retry instead.
            self.pending_applied_sync_summary.merge(summary);
            self.retry_pending_runtime_group_subscription_refresh()
                .await?;
            let summary = self.take_pending_applied_sync_summary();
            if summary.joined_groups.is_empty()
                && summary.messages.is_empty()
                && summary.events.is_empty()
                && summary.projection_updates.is_empty()
                && summary.epoch_stall_escalations.is_empty()
                && self.pending_convergence_groups.is_empty()
                && !self.has_pending_epoch_backfill()
            {
                continue;
            }
            return Ok(summary);
        }
    }

    /// Stamp adapter deliveries with the test session clock when one is injected.
    pub(super) fn normalize_adapter_delivery_clock(
        &self,
        delivery: &mut cgka_traits::TransportDelivery,
    ) {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(clock) = &self.app.inner.test_session_clock {
            delivery.received_at = cgka_traits::Timestamp(clock.wall_secs());
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = delivery;
    }

    /// Wait for the next transport delivery or overflow record without running
    /// fallible receipt checks (mdk#4018).
    ///
    /// The account worker selects this transport-only receive phase against
    /// commands. Once a delivery is returned, it calls
    /// [`Self::ingest_live_received_delivery`] outside the `select!`, so
    /// receipt checks, durable engine ingest, incidental publish, and app
    /// projection own the popped delivery and can durably spill it on transient
    /// storage errors instead of dropping it or tearing down `AppClient`.
    pub(crate) async fn receive_next_delivery(
        &mut self,
    ) -> Result<transport_nostr::AccountDeliveryReceive, AppError> {
        use transport_nostr::AccountDeliveryWait;
        loop {
            // A consumer lag charges notification loss before any control
            // record reaches this queue, and a record may never come: its
            // queue can close during a reopen. Persist the loss now. Without
            // an outstanding record, report the overflow here, like spilled
            // loss below. With one, that record starts recovery once the
            // deliveries queued ahead of it drain, so no attempt starts that
            // could not clear the loss.
            if let Some(loss) = self.adapter.unpersisted_notification_loss() {
                self.observe_delivery_overflow(loss)?;
                if !self.adapter.delivery_overflow_signal_outstanding() {
                    return Ok(transport_nostr::AccountDeliveryReceive::Overflow(loss));
                }
            }
            // Spilled rows that became queue loss are already ledger debt.
            // Report them as an overflow, so every caller starts the same
            // recovery it runs for a router omission.
            if self.delivery_spill.take_recorded_loss() {
                return Ok(transport_nostr::AccountDeliveryReceive::Overflow(
                    transport_nostr::AccountDeliveryOverflow {
                        marker_token: self
                            .delivery_overflow_recovery_marker_token
                            .unwrap_or_default(),
                        ..Default::default()
                    },
                ));
            }
            // A spilled backlog is always ready. Yield before taking a row, so
            // the worker's lower-priority arms still run between deliveries,
            // and cancellation here loses nothing.
            if self.delivery_spill.pending(self.wall_now_seconds()) {
                tokio::task::yield_now().await;
            }
            let received = match self.take_ready_delivery()? {
                Some(received) => received,
                None if self.delivery_spill.loss_recorded() => continue,
                None => match match self.spill_retry_wait() {
                    // Wake for a deferred spilled row even when nothing else
                    // arrives; a directly owned client has no other timer.
                    Some(delay) => match tokio::time::timeout(
                        delay,
                        self.adapter.receive_account_delivery_or_spill(),
                    )
                    .await
                    {
                        Ok(woke) => woke,
                        Err(_) => continue,
                    },
                    None => self.adapter.receive_account_delivery_or_spill().await,
                } {
                    AccountDeliveryWait::Received(
                        transport_nostr::AccountDeliveryReceive::Delivery(mut delivery),
                    ) => {
                        self.normalize_adapter_delivery_clock(&mut delivery);
                        transport_nostr::AccountDeliveryReceive::Delivery(delivery)
                    }
                    AccountDeliveryWait::Received(received) => received,
                    AccountDeliveryWait::SpillReady => {
                        self.note_spill_ready();
                        continue;
                    }
                    AccountDeliveryWait::Closed => {
                        if let Some(loss) = self
                            .adapter
                            .unpersisted_notification_loss()
                            .or_else(|| self.adapter.pending_delivery_overflow())
                        {
                            self.observe_delivery_overflow(loss)?;
                        }
                        return Err(AppError::TransportClosed);
                    }
                },
            };
            let delivery = match received {
                transport_nostr::AccountDeliveryReceive::Delivery(delivery) => delivery,
                transport_nostr::AccountDeliveryReceive::Overflow(overflow) => {
                    self.observe_delivery_overflow(overflow)?;
                    return Ok(transport_nostr::AccountDeliveryReceive::Overflow(overflow));
                }
            };
            return Ok(transport_nostr::AccountDeliveryReceive::Delivery(delivery));
        }
    }

    /// Outcome of ingesting one live-received delivery on the worker or
    /// `next_event` loop (mdk#4018).
    pub(crate) async fn ingest_live_received_delivery(
        &mut self,
        delivery: cgka_traits::TransportDelivery,
    ) -> Result<LiveDeliveryOutcome, AppError> {
        let was_spilled = self.delivery_spill.has_in_flight();
        let result = self
            .ingest_received_delivery_once(
                &delivery,
                true,
                true,
                InventoryWrite::Immediate,
                DeliveryFlush::Immediate,
                None,
            )
            .await;
        self.settle_spilled_delivery_with(Some(&delivery));
        match result {
            Ok((_, RecoveredDelivery::AlreadyHeld, _, _)) => Ok(LiveDeliveryOutcome::Skipped),
            Ok((summary, _, _, _)) => Ok(LiveDeliveryOutcome::Ingested(summary)),
            Err((summary, ingested, routes_dirty, error, _stage)) => {
                self.pending_applied_sync_summary.merge(*summary);
                self.pending_runtime_group_subscription_refresh |= routes_dirty;
                if !ingested && error.is_transient_live_receive_error() {
                    if was_spilled {
                        tracing::warn!(
                            target: "marmot_app::client::sync",
                            method = "ingest_live_received_delivery",
                            error_kind = error.privacy_safe_kind(),
                            error_class = error.sync_error_class().as_str(),
                            was_spilled = true,
                            "isolated transient live-receive failure on spilled delivery; row kept for paced retry",
                        );
                        return Ok(LiveDeliveryOutcome::DeferredToSpill(error));
                    }
                    match self.spill_failed_live_delivery(&delivery) {
                        Ok(Some(retry_delay_secs)) => {
                            tracing::warn!(
                                target: "marmot_app::client::sync",
                                method = "ingest_live_received_delivery",
                                error_kind = error.privacy_safe_kind(),
                                error_class = error.sync_error_class().as_str(),
                                was_spilled = false,
                                retry_delay_secs,
                                "isolated transient live-receive failure into durable delivery spill",
                            );
                            return Ok(LiveDeliveryOutcome::DeferredToSpill(error));
                        }
                        Ok(None) => {
                            tracing::warn!(
                                target: "marmot_app::client::sync",
                                method = "ingest_live_received_delivery",
                                error_kind = error.privacy_safe_kind(),
                                error_class = error.sync_error_class().as_str(),
                                spill_fallback = "full",
                                "delivery spill full during transient live-receive failure; falling back to reconnect recovery",
                            );
                            return Err(error);
                        }
                        Err(spill_error) => {
                            tracing::warn!(
                                target: "marmot_app::client::sync",
                                method = "ingest_live_received_delivery",
                                error_kind = error.privacy_safe_kind(),
                                error_class = error.sync_error_class().as_str(),
                                spill_error_kind = spill_error.privacy_safe_kind(),
                                spill_fallback = "write_failed",
                                "durable delivery spill failed during transient live-receive failure; falling back to reconnect recovery",
                            );
                            return Err(error);
                        }
                    }
                }
                if ingested && error.is_transient_live_receive_error() {
                    self.pending_runtime_group_subscription_refresh = true;
                    self.pending_failed_receive_projection = true;
                    tracing::warn!(
                        target: "marmot_app::client::sync",
                        method = "ingest_live_received_delivery",
                        error_kind = error.privacy_safe_kind(),
                        error_class = error.sync_error_class().as_str(),
                        "isolated transient post-ingest save/route failure into deferred projection retry",
                    );
                    return Ok(LiveDeliveryOutcome::DeferredProjectionRetry(error));
                }
                Err(error)
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn ingest_received_delivery(
        &mut self,
        delivery: cgka_traits::TransportDelivery,
    ) -> Result<SyncSummary, AppError> {
        // A spilled delivery gets exactly the live path's one ingest attempt.
        let result = self
            .ingest_received_delivery_once(
                &delivery,
                true,
                false,
                InventoryWrite::Immediate,
                DeliveryFlush::Immediate,
                None,
            )
            .await;
        self.settle_spilled_delivery_with(Some(&delivery));
        result
            .map(|(summary, _, _, _)| summary)
            .map_err(|(summary, _, _, error, _)| {
                self.pending_applied_sync_summary.merge(*summary);
                error
            })
    }

    /// Admit one delivery a comparison fetched through the ordinary ingest
    /// path, without the live queue. An event the account already holds needs
    /// no ingest. Borrow the frame so its replay owner retains it until acknowledgement.
    pub(crate) async fn admit_recovered_delivery(
        &mut self,
        delivery: &cgka_traits::TransportDelivery,
        inventory_write: InventoryWrite,
    ) -> Result<(SyncSummary, RecoveredDelivery, Option<InventoryRecord>), AppError> {
        self.admit_recovered_delivery_with_flush(
            delivery,
            inventory_write,
            DeliveryFlush::Immediate,
            None,
        )
        .await
        .map(|(summary, settled, record, _)| (summary, settled, record))
        .map_err(|(error, _)| error)
    }

    /// Admit one comparison-fetched delivery with explicit flush control
    /// (mdk#3941). Returns `(summary, settled, inventory_record, flushed)` on
    /// success, or `(error, persist_failed)` on failure where `persist_failed`
    /// indicates `save_state`/`refresh_group_routes` already ran and failed.
    /// When `scope_group` is `Some`, route reconciliation stays scoped to that
    /// group so targeted catch-up does not retire unrelated groups' retained
    /// routes (mdk#5128).
    pub(crate) async fn admit_recovered_delivery_with_flush(
        &mut self,
        delivery: &cgka_traits::TransportDelivery,
        inventory_write: InventoryWrite,
        flush: DeliveryFlush,
        scope_group: Option<&GroupId>,
    ) -> Result<
        (
            SyncSummary,
            RecoveredDelivery,
            Option<InventoryRecord>,
            bool,
        ),
        (AppError, bool),
    > {
        let already_held = self
            .transport_receipts()
            .and_then(|mut receipts| receipts.skips(delivery))
            .map_err(|error| (error, false))?;
        if already_held {
            let inventory_record = match inventory_write {
                InventoryWrite::Immediate => {
                    self.record_durable_transport_reconciliation_delivery(delivery);
                    None
                }
                InventoryWrite::NativeTurn => transport_reconciliation_record(delivery),
            };
            self.adapter.release_account_delivery(&delivery.message.id);
            // If an earlier deferred batch failed its flush after recording
            // seen events in memory, a retry hits `AlreadyHeld` here while the
            // SQLite `seen_events` save is still pending: report `flushed = false`
            // so the batch flushes before `settle_staged_recovery_events`.
            let flushed = !self.has_pending_recovered_batch_save();
            return Ok((
                SyncSummary::default(),
                RecoveredDelivery::AlreadyHeld,
                inventory_record,
                flushed,
            ));
        }
        self.ingest_received_delivery_once(
            delivery,
            false,
            false,
            inventory_write,
            flush,
            scope_group,
        )
        .await
        .map_err(|(summary, _, routes_dirty, error, stage)| {
            self.pending_applied_sync_summary.merge(*summary);
            self.pending_runtime_group_subscription_refresh |= routes_dirty;
            (error, matches!(stage, SyncFailureStage::StatePersist))
        })
    }

    /// Whether deferred recovered deliveries still have unsaved seen-event,
    /// group-projection, frontier-clear, or application-ack state awaiting a
    /// checkpoint save.
    pub(crate) fn has_pending_recovered_batch_save(&self) -> bool {
        self.pending_seen_event_count > 0
            || !self.pending_group_projection_updates.is_empty()
            || !self.pending_local_group_deletion_frontier_clears.is_empty()
            || !self.pending_application_event_acks.is_empty()
    }

    /// Flush deferred `refresh_group_routes` and `save_state` work accumulated
    /// by [`DeliveryFlush::Deferred`] deliveries in one staged admission batch.
    pub(crate) fn flush_recovered_delivery_batch(
        &mut self,
        scope_group: Option<&GroupId>,
    ) -> Result<(), AppError> {
        if let Some(target) = scope_group
            && self.has_pending_group_projection_update_outside(target)
        {
            self.pending_runtime_group_subscription_refresh = true;
        }
        let had_group_updates = !self.pending_group_projection_updates.is_empty();
        if had_group_updates {
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        let refresh = self.refresh_group_routes_for_scope(scope_group)?;
        if !had_group_updates || refresh.state_pruned {
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        self.pending_runtime_group_subscription_refresh |= refresh.routing_changed;
        Ok(())
    }

    fn save_live_projection(&mut self, promote: bool) -> Result<(), AppError> {
        let sealed = promote.then(|| self.seal_transport_cursor());
        let saved = self.save_state_with_pending_local_group_deletion_frontier_clears();
        self.finish_transport_cursor(
            sealed,
            marmot_forensics::TransportCursorTrigger::LivePromotion,
            saved,
        )
    }

    /// Ingest one delivery and optionally checkpoint it. A live delivery
    /// (`live_cursor`) always flushes and may promote the transport cursor; see
    /// [`Self::seal_transport_cursor`]. A [`DeliveryFlush::Deferred`] plain
    /// delivery skips the per-event route refresh and checkpoint save so a
    /// staged admission batch can flush once at batch end.
    async fn ingest_received_delivery_once(
        &mut self,
        delivery: &cgka_traits::TransportDelivery,
        live_cursor: bool,
        skip_already_held: bool,
        inventory_write: InventoryWrite,
        flush: DeliveryFlush,
        scope_group: Option<&GroupId>,
    ) -> Result<
        (
            SyncSummary,
            RecoveredDelivery,
            Option<InventoryRecord>,
            bool,
        ),
        (Box<SyncSummary>, bool, bool, AppError, SyncFailureStage),
    > {
        let cursor_before_secs = self.state.last_transport_timestamp;
        let mut summary = SyncSummary::default();
        let message_id = delivery.message.id.clone();
        let receipt_failure = |error| {
            (
                Box::<SyncSummary>::default(),
                false,
                false,
                error,
                SyncFailureStage::StatePersist,
            )
        };
        let mut receipts = self.transport_receipts().map_err(receipt_failure)?;
        if skip_already_held && receipts.skips(delivery).map_err(receipt_failure)? {
            self.record_durable_transport_reconciliation_delivery(delivery);
            self.adapter.release_account_delivery(&message_id);
            return Ok((summary, RecoveredDelivery::AlreadyHeld, None, false));
        }
        let ingested = Self::ingest_delivery_for_scope(
            receipts,
            delivery,
            &mut summary,
            inventory_write,
            scope_group,
        )
        .await
        .map_err(|error| {
            // Projection may have repaired an older durable prefix before
            // this delivery failed. Its caller owns that prefix now.
            (
                Box::new(std::mem::take(&mut summary)),
                false,
                false,
                error,
                SyncFailureStage::CgkaIngest,
            )
        })?;
        // The ingest is durable, or dropped on purpose: its delivery must not
        // hold back the cursor the saves below commit. A failed ingest never
        // gets here, so it keeps capping every later commit, including the
        // checkpoint a startup receive runs on that failure.
        self.adapter.release_account_delivery(&message_id);
        let settled = RecoveredDelivery::Ingested {
            unpersisted: ingested.must_stay_fetchable,
            refused_group: ingested.refused_group,
        };
        if self.delivery_loss_blocks_cursor() {
            // `record_drop` publishes this process-local fence at the exact
            // omission, before marker I/O or the reserved control record can
            // complete. Keep this per-delivery checkpoint on its pre-ingest
            // floor so slow SQLite cannot commit the newest-first prefix ahead
            // of the marker that represents the omitted older delivery.
            self.state.last_transport_timestamp = cursor_before_secs;
        }
        // Mark the delivery seen only after durable ingest succeeds, matching
        // the catch-up drain below. Marking at receive time would let a failed
        // ingest poison the index, so a reused client would silently skip the
        // redelivered event — and an `Ok` the engine refused unpersisted is
        // just as much a not-durable ingest as an `Err` is.
        if !ingested.must_stay_fetchable {
            self.remember_seen_event(hex::encode(message_id.as_slice()));
        }
        let routes_dirty = ingested.routes_dirty;
        let flush_now = flush == DeliveryFlush::Immediate
            || live_cursor
            || routes_dirty
            || !self.pending_group_projection_updates.is_empty()
            || !self.pending_local_group_deletion_frontier_clears.is_empty()
            || self.device_unlinked()
            || self.has_pending_effect_projections();
        if flush_now {
            if let Some(target) = scope_group
                && self.has_pending_group_projection_update_outside(target)
            {
                self.pending_runtime_group_subscription_refresh = true;
            }
            let mut persist_failure = |error| {
                (
                    Box::new(std::mem::take(&mut summary)),
                    true,
                    routes_dirty,
                    error,
                    SyncFailureStage::StatePersist,
                )
            };
            let promote = live_cursor
                && self
                    .live_cursor_promotion_ready()
                    .await
                    .map_err(&mut persist_failure)?;
            // A membership-changing ingest is already durable. Persist its app
            // projection before route reconciliation or subscription refresh can
            // fail, matching the catch-up checkpoint below.
            if routes_dirty {
                self.save_live_projection(promote)
                    .map_err(&mut persist_failure)?;
            }
            let refresh = self
                .refresh_group_routes_for_scope(scope_group)
                .map_err(&mut persist_failure)?;
            // The routes-dirty save above already persisted this delivery's app
            // projection; save again only when that first save did not run, or
            // when route retirement just mutated persisted group state. The
            // routing-table delta lives in memory and obligates a subscription
            // refresh, not a second identical state write.
            if !routes_dirty || refresh.state_pruned {
                // With dirty routes the first save already persisted it.
                self.save_live_projection(promote && !routes_dirty)
                    .map_err(persist_failure)?;
            }
            self.pending_runtime_group_subscription_refresh |=
                routes_dirty || refresh.routing_changed;
        }
        self.drain_epoch_stall_escalations(&mut summary);
        Ok((summary, settled, ingested.inventory_record, flush_now))
    }

    fn checkpoint_error_stage_and_cursor(
        &self,
        error: &SyncCheckpointError,
    ) -> (SyncFailureStage, Option<u64>) {
        // `checkpoint_sync_prefix_with_cursor` already abandons any tentative
        // seal on `BeforePersistence` error, so `checkpointed_transport_timestamp`
        // reflects the current durable cursor (including any earlier native
        // promotion committed during an unbounded drain).
        let stage = match error {
            SyncCheckpointError::BeforePersistence(_) => SyncFailureStage::StatePersist,
            SyncCheckpointError::AfterPersistence(_) => SyncFailureStage::GroupSubscriptionSync,
        };
        (stage, self.checkpointed_transport_timestamp)
    }

    /// Drain the transport for one bounded ordinary sync slice (mdk#2356).
    #[cfg(test)]
    async fn sync_sdk_relay(
        &mut self,
        on_progress: Option<&CommittedSyncProgress<'_>>,
    ) -> Result<SyncSummary, ClassifiedSyncFailure> {
        self.sync_sdk_relay_bounded(on_progress, OrdinaryDrainQuantum::default(), None)
            .await
            .map(|output| output.summary)
    }

    /// Drain the transport in one continuous pass until the relays go quiet or
    /// report overflow, for one-shot explicit, startup, and key-package drains
    /// that have no outer worker loop to resume yielded slices. Keeping this
    /// one-shot pass un-sliced preserves the full in-progress summary on the
    /// client across awaits if a caller cancels it (such as the 15 s
    /// key-package catch-up timeout).
    async fn sync_sdk_relay_to_completion(
        &mut self,
        on_progress: Option<&CommittedSyncProgress<'_>>,
    ) -> Result<SyncSummary, ClassifiedSyncFailure> {
        let output = self.sync_sdk_relay_inner(on_progress, None, None).await?;
        debug_assert_ne!(output.completion, DrainCompletion::Yielded);
        Ok(output.summary)
    }

    /// Drain the transport for one bounded ordinary floored sync slice: ingest
    /// what is waiting and return when the relays go quiet, an overflow marker
    /// lands, the slice reaches its total work quantum (`max_elapsed` or
    /// `max_items`, checked on every loop path including skips), or
    /// `yield_signal` requests an early yield. A `Yielded` slice checkpoints
    /// dirty projections and routes without sealing or settling the transport
    /// cursor.
    pub(crate) async fn sync_sdk_relay_bounded(
        &mut self,
        on_progress: Option<&CommittedSyncProgress<'_>>,
        quantum: OrdinaryDrainQuantum,
        yield_signal: Option<&DrainYieldSignal>,
    ) -> Result<DrainSliceOutput, ClassifiedSyncFailure> {
        self.sync_sdk_relay_inner(on_progress, Some(quantum), yield_signal)
            .await
    }

    async fn sync_sdk_relay_inner(
        &mut self,
        on_progress: Option<&CommittedSyncProgress<'_>>,
        quantum: Option<OrdinaryDrainQuantum>,
        yield_signal: Option<&DrainYieldSignal>,
    ) -> Result<DrainSliceOutput, ClassifiedSyncFailure> {
        let mut counts = DrainCounts::default();
        let mut summary = std::mem::take(&mut self.pending_failed_sync_summary);
        summary.merge(std::mem::take(&mut self.pending_ordinary_sync_summary));
        summary.merge(self.take_pending_applied_sync_summary());
        if let Err(error) = self.retry_applied_effect_projections(&mut summary).await {
            return Err(ClassifiedSyncFailure::at_stage(
                self.take_native_sync_prefix(summary),
                error,
                SyncFailureStage::Unknown,
            ));
        }
        let mut first_wait = quantum.is_none_or(|q| q.first_wait);
        // Forensic drain accounting: wall-clock span, deliveries actually
        // ingested and receives skipped as echo or duplicate (counted apart, so
        // a long drain that was working is distinguishable from one held open
        // by traffic carrying no new history), and the durable cursor
        // before/after so an analyzer can compare the persisted floor against
        // the ingested `created_at`s.
        let drain_started = std::time::Instant::now();
        let mut drain_published_at = drain_started;
        let slice_started = tokio::time::Instant::now();
        let slice_deadline = quantum.map(|q| slice_started + q.max_elapsed);
        let mut slice_items: u64 = 0;
        // Replay moved while this slice waited.
        let mut replay_woke = false;
        let checkpointed_before_secs = self.checkpointed_transport_timestamp;
        let mut routes_dirty = false;
        let should_yield = |slice_items| {
            quantum.is_some_and(|q| {
                slice_items >= q.max_items
                    || (slice_items > 0 && slice_started.elapsed() >= q.max_elapsed)
            }) || yield_signal.is_some_and(|signal| signal.is_triggered_for(slice_items))
        };
        let mut completion = loop {
            if should_yield(slice_items) {
                break Ok(DrainCompletion::Yielded);
            }
            // A native turn puts its own output into the pending buffer, so
            // the prefix is parked beside it.
            std::mem::swap(&mut self.pending_ordinary_sync_summary, &mut summary);
            let mut native_changes = self.adapter.replay_input_changes().await;
            let remaining_items = quantum
                .map(|q| {
                    usize::try_from(q.max_items.saturating_sub(slice_items)).unwrap_or(usize::MAX)
                })
                .unwrap_or(usize::MAX);
            self.native_sync_deliveries = counts.deliveries;
            // A drain's turns are part of the unit that runs the drain.
            let native_result = self
                .admit_native_turn_bounded(
                    None,
                    native_ingress::NativeAdmissionBounds {
                        max_frames: remaining_items,
                        slice_deadline,
                        yield_signal,
                        slice_items_before: slice_items,
                        suppress_cursor_promotion: quantum.is_some(),
                    },
                )
                .await;
            std::mem::swap(&mut self.pending_ordinary_sync_summary, &mut summary);
            counts.deliveries = self.native_sync_deliveries;
            let (native_progress, native_frames) = match native_result {
                Ok(progress) => progress,
                Err(error) => {
                    let committed = self.take_pending_applied_sync_summary();
                    self.pending_native_sync_summary.merge(committed);
                    break Err(StagedSyncError::new(error, SyncFailureStage::Unknown));
                }
            };
            if native_frames > 0 {
                slice_items = slice_items.saturating_add(native_frames);
            } else if native_progress {
                slice_items = slice_items.saturating_add(1);
            }
            // A drain turn: every delivery so far is ingested and projected
            // and the next wait has not begun. Publish A here, at most once
            // per bound, so reads follow a long catch-up without the
            // per-delivery path paying for it (mdk#3273).
            if drain_published_at.elapsed() >= DRAIN_READ_STATE_PUBLISH_INTERVAL {
                self.publish_read_state();
                drain_published_at = std::time::Instant::now();
            }
            let committed = self.take_pending_applied_sync_summary();
            if let Some(on_progress) = on_progress {
                // Native admission already checkpointed these frames. Keep
                // ordinary, not-yet-checkpointed drain output in `summary`.
                on_progress.publish(self, committed).await;
            } else {
                self.pending_native_sync_summary.merge(committed);
            }
            // An unlinked account receives nothing more; the drain ends as a
            // quiet relay ends it (mdk#2628 D67).
            if self.device_unlinked {
                break Ok(DrainCompletion::Quiet);
            }
            // Enforce the total work quantum (delivery/skip count and elapsed
            // cap) and early foreground/shutdown yield on every loop path
            // before awaiting another delivery.
            if should_yield(slice_items) {
                break Ok(DrainCompletion::Yielded);
            }
            let wait = if first_wait {
                SDK_FIRST_SYNC_WAIT
            } else {
                SDK_DRAIN_WAIT
            };
            first_wait = false;
            // The pending buffer was just taken. Park the prefix without
            // reallocating and moving all prior output on every bounded turn.
            std::mem::swap(&mut self.pending_applied_sync_summary, &mut summary);
            let receive = async {
                loop {
                    match timeout(EOSE_QUIET_WAIT, self.adapter.receive_account_delivery()).await {
                        Ok(result) => return result,
                        // Current input, not complete-query coverage: a full
                        // delegated reply has ended too. Refused REQs bring no
                        // further input. Ending the wait changes no checkpoint
                        // or cursor-qualification guard.
                        Err(_) if self.adapter.account_subscription_input().await.settled => {
                            return Ok(None);
                        }
                        Err(_) => {}
                    }
                }
            };
            enum WaitOutcome {
                Received(
                    Result<
                        Option<transport_nostr::AccountDeliveryReceive>,
                        cgka_traits::transport_adapter::TransportAdapterError,
                    >,
                ),
                NativeWake,
                Quiet,
                Yielded,
            }
            let waited = tokio::select! {
                biased;
                // A slice that did work ends at its budget, and so does one
                // that replay keeps waking with nothing to admit. That ends
                // the slice, not the drain (mdk#4967).
                () = async {
                    if let Some(deadline) = slice_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if slice_deadline.is_some() && (slice_items > 0 || replay_woke) => {
                    WaitOutcome::Yielded
                }
                () = async {
                    if let Some(signal) = yield_signal {
                        signal.wait_for(slice_items).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if yield_signal.is_some() => WaitOutcome::Yielded,
                received = timeout(wait, async {
                    tokio::select! {
                        biased;
                        received = receive => Some(received),
                        () = native_ingress::wait_native_change(&mut native_changes) => None,
                        () = tokio::task::yield_now(), if native_progress => None,
                    }
                }) => match received {
                    Ok(Some(res)) => WaitOutcome::Received(res),
                    Ok(None) => WaitOutcome::NativeWake,
                    Err(_) => WaitOutcome::Quiet,
                },
            };
            self.prepend_pending_applied_summary(&mut summary);
            let delivery = match waited {
                WaitOutcome::Received(Ok(Some(
                    transport_nostr::AccountDeliveryReceive::Delivery(mut delivery),
                ))) => {
                    self.normalize_adapter_delivery_clock(&mut delivery);
                    delivery
                }
                WaitOutcome::Received(Ok(Some(
                    transport_nostr::AccountDeliveryReceive::Overflow(overflow),
                ))) => {
                    if let Err(error) = self.observe_delivery_overflow(overflow) {
                        // Never checkpoint a cursor learned from the incomplete
                        // prefix unless the durable recovery marker landed
                        // first. Engine/app projection work remains retryable;
                        // the older floor is the safe subscription authority.
                        self.state.last_transport_timestamp = checkpointed_before_secs;
                        break Err(StagedSyncError::new(error, SyncFailureStage::StatePersist));
                    }
                    break Ok(DrainCompletion::Overflow);
                }
                WaitOutcome::NativeWake => {
                    replay_woke = true;
                    continue;
                }
                // A quiet relay is a finished drain.
                WaitOutcome::Yielded => break Ok(DrainCompletion::Yielded),
                WaitOutcome::Received(Ok(None)) | WaitOutcome::Quiet => {
                    break Ok(DrainCompletion::Quiet);
                }
                WaitOutcome::Received(Err(error)) => {
                    break Err(StagedSyncError::new(
                        error.into(),
                        SyncFailureStage::RelayReceive,
                    ));
                }
            };
            // Evaluate before the exclusive receipt borrow; counts.deliveries
            // stays unchanged until admission (duplicates only bump skipped).
            let fail_before_delivery = cfg!(feature = "test-policy-overrides")
                && self
                    .app
                    .inner
                    .config
                    .dev_fail_sync_before_delivery
                    .is_some_and(|limit| counts.deliveries >= limit);
            std::mem::swap(&mut self.pending_applied_sync_summary, &mut summary);
            let (receipts, skipped) = match self.transport_receipts().and_then(|mut receipts| {
                let skipped = receipts.skips(&delivery)?;
                Ok((receipts, skipped))
            }) {
                Ok(checked) => checked,
                Err(error) => {
                    self.prepend_pending_applied_summary(&mut summary);
                    break Err(StagedSyncError::new(error, SyncFailureStage::StatePersist));
                }
            };
            if skipped {
                self.record_durable_transport_reconciliation_delivery(&delivery);
                self.adapter.release_account_delivery(&delivery.message.id);
                counts.skipped = counts.skipped.saturating_add(1);
                slice_items = slice_items.saturating_add(1);
                // A skipped receive must not leave uncheckpointed ordinary
                // output in the next native turn's committed-output buffer.
                self.prepend_pending_applied_summary(&mut summary);
                continue;
            }
            if fail_before_delivery {
                self.prepend_pending_applied_summary(&mut summary);
                break Err(StagedSyncError::new(
                    AppError::BlockingTask("injected catch-up delivery failure".to_owned()),
                    SyncFailureStage::Unknown,
                ));
            }
            let mut delivery_summary = SyncSummary::default();
            let message_id = delivery.message.id.clone();
            let ingest = Self::ingest_delivery(
                receipts,
                &delivery,
                &mut delivery_summary,
                InventoryWrite::Immediate,
            )
            .await;
            self.prepend_pending_applied_summary(&mut summary);
            let ingested = match ingest {
                Ok(ingested) => ingested,
                Err(error) => {
                    summary.merge(delivery_summary);
                    // The failed delivery is still taken, so this
                    // checkpoint stops where a restart fetches it again,
                    // though newest-first replay already remembered a
                    // newer cursor.
                    break Err(StagedSyncError::new(error, SyncFailureStage::CgkaIngest));
                }
            };
            self.adapter.release_account_delivery(&message_id);
            if ingested.must_stay_fetchable {
                counts.unpersisted = counts.unpersisted.saturating_add(1);
            }
            // The refusal count is keyed on the refusal itself, so the audit
            // row keeps meaning "a local resource bound rejected this" and not
            // the wider "left no durable trace".
            if let Some(group_id) = ingested.refused_group {
                debug_assert!(ingested.must_stay_fetchable);
                counts.refused = counts.refused.saturating_add(1);
                counts.refused_groups.insert(group_id);
            }
            // Same rule as the receive seam above: an object the engine kept no
            // durable trace of must stay fetchable, so the relay re-serves it on
            // a later drain instead of this one skipping it as already seen.
            if !ingested.must_stay_fetchable {
                self.remember_seen_event(hex::encode(message_id.as_slice()));
            }
            counts.deliveries = counts.deliveries.saturating_add(1);
            slice_items = slice_items.saturating_add(1);
            if summary == SyncSummary::default() {
                // Ingest prepended the parked prefix to this delivery. Keep
                // that allocation instead of moving the full pass back out.
                summary = delivery_summary;
            } else {
                summary.merge(delivery_summary);
            }
            routes_dirty |= ingested.routes_dirty;
            // A cancelled drain cannot replay an already-applied commit's
            // group effects. Save them before waiting for another delivery.
            if !self.pending_group_projection_updates.is_empty() {
                // Persist group fields without acknowledging replayable output:
                // the caller has not received this drain's summary yet.
                let pending_acks = std::mem::take(&mut self.pending_application_event_acks);
                let saved = self.save_state_with_pending_local_group_deletion_frontier_clears();
                self.pending_application_event_acks = pending_acks;
                if let Err(error) = saved {
                    break Err(StagedSyncError::new(error, SyncFailureStage::StatePersist));
                }
            }
        };

        if matches!(
            completion,
            Ok(DrainCompletion::Quiet | DrainCompletion::Yielded)
        ) && let Some(overflow) = self
            .adapter
            .unpersisted_notification_loss()
            .or_else(|| self.adapter.pending_delivery_overflow())
        {
            // The queue signal intentionally trails marker persistence, so a
            // quiescence timeout can win while that signal is still pending.
            // Consult the immediate process-local fence before checkpointing.
            self.state.last_transport_timestamp = checkpointed_before_secs;
            completion = self
                .observe_delivery_overflow(overflow)
                .map(|_| DrainCompletion::Overflow)
                .map_err(|error| StagedSyncError::new(error, SyncFailureStage::StatePersist));
        }
        let completion = match completion {
            Ok(completion) => completion,
            Err(error) => {
                return Err(self
                    .finish_failed_sync_drain(
                        summary,
                        routes_dirty,
                        counts,
                        error,
                        drain_started,
                        checkpointed_before_secs,
                    )
                    .await);
            }
        };

        let settle_cursor = completion != DrainCompletion::Yielded;
        if let Err(error) = self
            .checkpoint_sync_prefix_with_cursor(
                &mut summary,
                routes_dirty,
                counts.deliveries,
                settle_cursor,
            )
            .await
        {
            let (stage, cursor_after_secs) = self.checkpoint_error_stage_and_cursor(&error);
            let (summary, source) = self.checkpoint_failure_summary(summary, error);
            self.record_sync_drain(
                drain_started.elapsed().as_millis() as u64,
                counts,
                checkpointed_before_secs,
                cursor_after_secs,
            );
            return Err(ClassifiedSyncFailure::at_stage(
                self.take_native_sync_prefix(summary),
                source,
                stage,
            ));
        }
        let cursor_after_secs = self.checkpointed_transport_timestamp;
        self.record_sync_drain(
            drain_started.elapsed().as_millis() as u64,
            counts,
            checkpointed_before_secs,
            cursor_after_secs,
        );
        Ok(DrainSliceOutput {
            summary: self.take_native_sync_prefix(summary),
            completion,
        })
    }

    fn take_native_sync_prefix(&mut self, summary: SyncSummary) -> SyncSummary {
        let mut committed = std::mem::take(&mut self.pending_native_sync_summary);
        committed.merge(summary);
        committed
    }

    async fn finish_failed_sync_drain(
        &mut self,
        mut summary: SyncSummary,
        routes_dirty: bool,
        counts: DrainCounts,
        original: StagedSyncError,
        drain_started: std::time::Instant,
        checkpointed_before_secs: Option<u64>,
    ) -> ClassifiedSyncFailure {
        let (source, stage, cursor_after_secs) = match self
            .checkpoint_sync_prefix(&mut summary, routes_dirty, counts.deliveries)
            .await
        {
            Ok(()) => (
                original.source,
                original.stage,
                self.checkpointed_transport_timestamp,
            ),
            Err(error) => {
                let (stage, cursor_after_secs) = self.checkpoint_error_stage_and_cursor(&error);
                let (retained_summary, checkpoint_error) =
                    self.checkpoint_failure_summary(summary, error);
                summary = retained_summary;
                (checkpoint_error, stage, cursor_after_secs)
            }
        };
        self.record_sync_drain(
            drain_started.elapsed().as_millis() as u64,
            counts,
            checkpointed_before_secs,
            cursor_after_secs,
        );
        tracing::debug!(
            target: "marmot_app::history_repair",
            method = "finish_failed_sync_drain",
            failure_stage = stage.as_str(),
            error_kind = source.privacy_safe_kind(),
            error_class = source.sync_error_class().as_str(),
            "sync drain failed"
        );
        ClassifiedSyncFailure::at_stage(self.take_native_sync_prefix(summary), source, stage)
    }

    pub(super) async fn checkpoint_sync_prefix(
        &mut self,
        summary: &mut SyncSummary,
        routes_dirty: bool,
        deliveries: u64,
    ) -> Result<(), SyncCheckpointError> {
        self.checkpoint_sync_prefix_with_cursor(summary, routes_dirty, deliveries, true)
            .await
    }

    async fn checkpoint_sync_prefix_with_cursor(
        &mut self,
        summary: &mut SyncSummary,
        routes_dirty: bool,
        deliveries: u64,
        settle_cursor: bool,
    ) -> Result<(), SyncCheckpointError> {
        std::mem::swap(&mut self.pending_ordinary_sync_summary, summary);
        let synchronized = self.synchronize_native_replay().await;
        std::mem::swap(&mut self.pending_ordinary_sync_summary, summary);
        synchronized.map_err(SyncCheckpointError::BeforePersistence)?;
        // The checkpoint re-runs `refresh_group_routes` only when the drained
        // prefix could have changed routing: deliveries advance epochs (which
        // gate prior-route pruning) and can mark groups disbanded. With zero
        // deliveries and no dirty routes, engine-visible group state is
        // byte-identical to what the sync-start refresh already read, so the
        // recomputation here would rescan every group only to install the same
        // routing snapshot (mdk#1380).
        let routes_changed = if deliveries > 0 || routes_dirty {
            self.checkpoint_route_refresh_recomputes =
                self.checkpoint_route_refresh_recomputes.saturating_add(1);
            self.refresh_group_routes()
                .map_err(SyncCheckpointError::BeforePersistence)?
                .routing_changed
        } else {
            false
        };
        if !settle_cursor {
            // Fence native live-tail promotion before persistence so an
            // unsettled ordinary cursor candidate from a yielded slice cannot
            // be sealed by a subsequent native turn until a quiet/overflow
            // ordinary checkpoint settles (mdk#2356).
            self.ordinary_drain_yielded_cursor_fence = true;
        }
        // Pending queue loss or a yielded drain slice fences the cursor until
        // quiescence or recovery settles it.
        let sealed = (settle_cursor && !self.delivery_overflow_recovery_pending)
            .then(|| self.seal_transport_cursor());
        let checkpoint = if cfg!(feature = "test-policy-overrides")
            && self
                .app
                .inner
                .config
                .dev_fail_sync_before_boundary_save
                .is_some_and(|limit| deliveries > 0 && deliveries > limit)
        {
            Err(AppError::BlockingTask(
                "injected catch-up boundary save failure".to_owned(),
            ))
        } else {
            self.save_state_with_pending_local_group_deletion_frontier_clears()
        };
        self.finish_transport_cursor(
            sealed,
            marmot_forensics::TransportCursorTrigger::DrainCheckpoint,
            checkpoint,
        )
        .map_err(SyncCheckpointError::BeforePersistence)?;
        if settle_cursor {
            self.ordinary_drain_yielded_cursor_fence = false;
        }

        summary.merge(std::mem::take(&mut self.pending_failed_sync_summary));

        let stitched = self.stitch_reinit_continuity_after_commit();
        summary.projection_updates.extend(stitched);

        if routes_dirty || routes_changed {
            self.pending_applied_sync_summary
                .merge(std::mem::take(summary));
            let refresh = self.sync_runtime_groups().await;
            self.prepend_pending_applied_summary(summary);
            match refresh {
                Ok(()) => self.pending_runtime_group_subscription_refresh = false,
                Err(error) => {
                    // The projection and route checkpoint above are durable.
                    // Retain an explicit retry edge so the worker repairs the
                    // ordinary subscriptions without replaying this prefix or
                    // waiting for another catch-up trigger.
                    self.pending_runtime_group_subscription_refresh = true;
                    return Err(SyncCheckpointError::AfterPersistence(error));
                }
            }
        }
        Ok(())
    }

    fn checkpoint_failure_summary(
        &mut self,
        summary: SyncSummary,
        error: SyncCheckpointError,
    ) -> (SyncSummary, AppError) {
        match error {
            SyncCheckpointError::BeforePersistence(source) => {
                // Message/join projections from this drain are not reportable
                // until their checkpoint commits. Keep one-shot epoch-stall
                // escalations pending here: partial-progress entry points drain
                // them into the failure, while compatibility `sync()` leaves
                // them available for the retained client's next success.
                self.pending_failed_sync_summary.merge(summary);
                (SyncSummary::default(), source)
            }
            SyncCheckpointError::AfterPersistence(source) => (summary, source),
        }
    }

    fn record_reconciliation_items<'a>(
        &self,
        items: impl Iterator<
            Item = (
                &'a TransportReconciliationRoute,
                &'a TransportReconciliationItem,
            ),
        > + Clone,
    ) {
        if items.clone().next().is_none() {
            return;
        }
        let recorded = self
            .app
            .account_storage(&self.state.label)
            .and_then(|storage| {
                storage
                    .app_storage()
                    .record_reconciliation_items(items)
                    .map_err(AppError::from)
            });
        if recorded.is_err() {
            // The event remains absent from the advertised local set, so a
            // later reconciliation safely re-fetches it. Do not fail an
            // ingest the engine already retained merely because this
            // optimization checkpoint failed.
            tracing::warn!(
                target: "marmot_app::relay_plane",
                method = "record_reconciliation_items",
                "could not persist transport reconciliation items"
            );
        }
    }

    /// Record the inventory rows one recovery-runner admission command
    /// deferred, in one transaction, before the runner's settle lets any
    /// staged copy go. Only events still held on routes still standing are
    /// recorded (`record_held_reconciliation_items`): an event released in
    /// between is unseen, so settle keeps its staged copy and admits it
    /// again. A crash before this leaves the staged copies, which are
    /// admitted again as held. A failed write leaves rows absent, never
    /// wrong, as a failed immediate write does: a later reconciliation
    /// fetches those events again.
    pub(crate) fn record_deferred_reconciliation_items(&self, records: &[InventoryRecord]) {
        if records.is_empty() {
            return;
        }
        let recorded = self
            .app
            .account_storage(&self.state.label)
            .and_then(|storage| {
                storage
                    .app_storage()
                    .record_held_reconciliation_items(
                        records.iter().map(|(route, item)| (route, item)),
                    )
                    .map_err(AppError::from)
            });
        if recorded.is_err() {
            tracing::warn!(
                target: "marmot_app::relay_plane",
                method = "record_deferred_reconciliation_items",
                "could not persist transport reconciliation items"
            );
        }
    }

    fn record_durable_transport_reconciliation_delivery(
        &self,
        delivery: &cgka_traits::TransportDelivery,
    ) {
        if let Some((route, item)) = transport_reconciliation_record(delivery) {
            // Own relay echoes and seen-index hits are skipped precisely because
            // the event is already durable. Recording them here closes the
            // migration/echo seam without replaying them through the engine.
            self.record_reconciliation_items(std::iter::once((&route, &item)));
        }
    }

    /// Consume the exclusive receipt view used for admission. The SDK drain
    /// shares it with its duplicate decision, while direct ingestion opens one.
    async fn ingest_delivery(
        receipts: super::receipts::SynchronizedTransportReceipts<'_>,
        delivery: &cgka_traits::TransportDelivery,
        summary: &mut SyncSummary,
        inventory_write: InventoryWrite,
    ) -> Result<DeliveryIngest, AppError> {
        Self::ingest_delivery_for_scope(receipts, delivery, summary, inventory_write, None).await
    }

    async fn ingest_delivery_for_scope(
        receipts: super::receipts::SynchronizedTransportReceipts<'_>,
        delivery: &cgka_traits::TransportDelivery,
        summary: &mut SyncSummary,
        inventory_write: InventoryWrite,
        scope_group: Option<&GroupId>,
    ) -> Result<DeliveryIngest, AppError> {
        let client = receipts.into_client();
        #[cfg(test)]
        if client.fail_ingest_of.as_ref() == Some(&delivery.message.id) {
            client.fail_ingest_of = None;
            return Err(AppError::BlockingTask(
                "injected delivery ingest failure".to_owned(),
            ));
        }
        let source_message_id = delivery.message.id.clone();
        let source_message_id_hex = hex::encode(source_message_id.as_slice());
        let outer_transport_at = delivery.message.timestamp.0;
        let source_received_at = delivery.received_at.0;
        let group_id_hint = delivery.group_id_hint.clone();
        let reconciliation_record = transport_reconciliation_record(delivery);
        let inbox = matches!(
            &delivery.message.envelope,
            TransportEnvelope::Welcome { .. }
        );
        let probe_receive = if inbox && (client.audit_v5_enabled() || cfg!(test)) {
            client
                .audit_v5_probe
                .as_mut()
                .and_then(|probe| probe.observe(&delivery.message))
        } else {
            None
        };
        // Hold the same account policy lock through admission and projection, so a
        // block cannot commit between authenticating the inviter and creating state.
        let policy_lock = client.app.block_update_lock(&client.state.label).await;
        let _welcome_policy_guard = if inbox {
            Some(policy_lock.lock().await)
        } else {
            None
        };
        if inbox {
            let storage = client
                .app
                .account_storage(&client.state.label)?
                .app_storage();
            if storage.is_blocked_welcome_dismissed(&source_message_id_hex)? {
                return Ok(DeliveryIngest {
                    routes_dirty: false,
                    must_stay_fetchable: false,
                    refused_group: None,
                    inventory_record: None,
                });
            }
            // Dismissals stay authoritative after unblock. The installed app
            // peeler checks inviter policy after its one authenticated decode.
            client.reconcile_pending_device_link_cancel()?;
        }
        let rejoin_offers_before = if inbox {
            Some(client.rejoin_offer_snapshot()?)
        } else {
            None
        };
        let observation = client.app.inner.product_analytics.operation(
            if inbox {
                crate::ProductFamily::Welcome
            } else {
                crate::ProductFamily::MessageProcessing
            },
            if inbox { "process" } else { "receive" },
            crate::ProductUnit::Attempt,
        );
        let telemetry = client.runtime_telemetry.clone();
        let ingest_observation = telemetry.as_ref().map(|t| t.observe(RuntimeOp::Ingest));
        {
            let mut slot = client
                .peel_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = slot.take();
            if let Some(receive) = probe_receive.clone() {
                slot.arm(&delivery.message, receive);
            }
        }
        #[cfg(test)]
        if PAUSE_BEFORE_SESSION_INGEST.try_with(|()| ()).is_ok() {
            std::future::pending::<()>().await;
        }
        let ingest = client
            .runtime
            .ingest_delivery_with_observer(delivery, |phase, duration, success| {
                if let Some(telemetry) = &telemetry {
                    let operation = match phase {
                        marmot_session::AccountIngestPhase::Engine => RuntimeOp::IngestEngine,
                        marmot_session::AccountIngestPhase::EffectPublication => {
                            RuntimeOp::IngestEffectPublish
                        }
                    };
                    telemetry.record_runtime(
                        operation,
                        duration,
                        if success {
                            TelemetryOutcome::Success
                        } else {
                            TelemetryOutcome::Failure
                        },
                    );
                }
            })
            .await;
        let (private_control, completion) = client
            .peel_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let (Some(probe), Some(completion)) = (&mut client.audit_v5_probe, completion) {
            probe.unwrapped(completion);
        }
        let ingest = match ingest {
            Ok(mut effects) => {
                if let Some(deferred) = effects.deferred_ratchet_tree_welcome.take() {
                    match client
                        .handle_deferred_external_ratchet_tree_welcome(deferred, source_received_at)
                        .await
                    {
                        Ok(super::DeferredRatchetTreeWelcomeResult::Immediate(resolved)) => {
                            Ok(*resolved)
                        }
                        Ok(super::DeferredRatchetTreeWelcomeResult::HeldOrDiscarded) => {
                            effects.left_object_unpersisted = false;
                            Ok(effects)
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    Ok(effects)
                }
            }
            Err(err) => Err(err.into()),
        };
        if let (Some(probe), Some(receive), Ok(effects)) =
            (&mut client.audit_v5_probe, probe_receive, &ingest)
            && !private_control
            && matches!(effects.outcome, IngestOutcome::Processed)
        {
            // The event is journaled in the join transaction. Only this
            // delivery's exact Welcome may turn it into a join row: the same
            // effects can also drain older application events.
            let mut joins = effects
                .effects
                .events
                .iter()
                .filter_map(|event| match event {
                    cgka_traits::engine::GroupEvent::GroupJoined {
                        group_id,
                        via_welcome,
                        explicitly_confirmed: false,
                        ..
                    } if via_welcome == &source_message_id => Some(group_id),
                    _ => None,
                });
            if let Some(group_id) = joins.next()
                && joins.next().is_none()
                && let Ok(group) = client.runtime.group_record(group_id)
            {
                let initial_join = probe.joined(receive.clone(), &group);
                if initial_join && client.audit.records_v5() {
                    let admins = client.runtime.admin_pubkeys(group_id).ok();
                    let add_leaf_not_afters =
                        client.runtime.member_add_leaf_not_afters(group_id).ok();
                    probe.baseline(
                        &group,
                        admins.as_deref(),
                        add_leaf_not_afters.as_ref(),
                        marmot_forensics::v5::BaselineReason::Joined,
                        Some(receive.1),
                    );
                }
            }
        }
        client.flush_live_v5_events();
        if let Some(observation) = ingest_observation {
            observation.finish(if ingest.is_ok() {
                TelemetryOutcome::Success
            } else {
                TelemetryOutcome::Failure
            });
        }
        if let Some(observation) = observation {
            let outcome = match &ingest {
                _ if private_control => None,
                Ok(effects) => ingest_product_outcome(&effects.outcome),
                Err(_) => Some("failure"),
            };
            if let Some(outcome) = outcome {
                observation.finish(outcome);
            } else {
                observation.discard();
            }
        }
        let effects = ingest?;
        // A Welcome delivery naming another KeyPackage of this account is a
        // reason to look for a new sign-in (mdk#2628 3.2): bring the check
        // forward, as a live KeyPackage of the account does.
        if matches!(
            effects.outcome,
            IngestOutcome::Ignored {
                category: cgka_traits::InputRejectionCategory::NotAddressedToThisDevice,
            }
        ) {
            client.nudge_sign_in_if_not_addressed();
        }
        let queued = client.pending_applied_effects.len();
        let batch_pq_scan = client.pending_applied_effects_are_app_storage_only()
            && client.effects_are_app_storage_only(&effects.effects);
        if batch_pq_scan {
            client.retain_effect_projection_without_pq_scan(
                &effects.effects,
                &source_message_id_hex,
                source_received_at,
                false,
            );
        } else {
            client.retain_effect_projection(
                &effects.effects,
                &source_message_id_hex,
                source_received_at,
                false,
            );
        }
        // Retain committed effects before any fallible receipt/backfill sync
        // so an early error leaves the batch queued for retry (preserving
        // one-shot withdrawals and system rows) and still runs the PQ scan.
        let source_released = match client.transport_receipts() {
            Ok(receipts) => receipts.was_released(&source_message_id_hex),
            Err(error) => {
                if batch_pq_scan {
                    client.note_peer_pq_keys(&effects.effects);
                }
                return Err(error);
            }
        };
        let publish_error = fail_if_publish_failed(&effects.effects).err();
        let must_stay_fetchable = effects.left_object_unpersisted || source_released;
        // Structural effects keep immediate cache ordering: terminal cleanup
        // must not be followed by a deferred write that recreates a retired route.
        let defer_inventory = !must_stay_fetchable
            && inventory_write == InventoryWrite::NativeTurn
            && matches!(
                effects.effects.events.as_slice(),
                [cgka_traits::engine::GroupEvent::MessageReceived { .. }]
            )
            && effects.effects.published_app_messages.is_empty()
            && effects.effects.failed_app_messages.is_empty()
            && effects.effects.superseded_intents.is_empty();
        // The side effects alone do not prove the transport input was retained.
        // A refusal or failed receipt classification still needs genuine reingest;
        // only a durably settled source may release its pin after projection repair.
        if !must_stay_fetchable {
            if client.pending_applied_effects.len() == queued {
                // Eventless accepted deliveries still owe a cursor-pin release if
                // a subsequent bookkeeping operation fails.
                client
                    .pending_applied_effects
                    .push_back(PendingAppliedEffects {
                        effects: std::sync::Arc::new(effects.effects.clone()),
                        received_at: source_received_at,
                        source_message_id_hex: source_message_id_hex.clone(),
                        source_delivery_id: None,
                        drained: false,
                        progress: EffectProjectionProgress::default(),
                        leading_updates: Vec::new(),
                        uncommitted_summary: SyncSummary::default(),
                        native_only: false,
                        activity_only: false,
                        bookkeeping_started: false,
                        failed_message_cursor: 0,
                        failed_message_update: None,
                    });
            }
            client
                .pending_applied_effects
                .back_mut()
                .expect("accepted delivery batch")
                .source_delivery_id = Some(source_message_id.clone());
        }
        let refused_group = match &effects.outcome {
            IngestOutcome::ResourceRefused { group_id, .. } => Some(group_id.clone()),
            _ => None,
        };
        client.remember_buffered_convergence_outcome(&effects.outcome);
        // The cursor is held back only by a resource refusal, which is
        // narrower than `must_stay_fetchable` on purpose.
        //
        // A refusal is this device failing to keep history it was served, at a
        // route it owns, so holding its own `since` floor back is holding back
        // work it must redo. Unknown-route input is not: the engine drops it
        // untraced precisely because #740 forbids letting unknown-route floods
        // consume local resources, and the `since` floor is one of those — an
        // attacker who can mint 445s for routes we do not have could otherwise
        // pin the whole account's floor in the past. Skipping the seen-mark
        // costs nothing and is what actually restores the object: the two
        // permanent drop sites are the seen index, and the unfloored recovery
        // replay re-serves the object once the route resolves.
        //
        // Scope fence: a `TransportDeferred` object *is* durably retained, so it
        // advances the floor here. Whether a retained-but-unapplied object
        // should instead hold the floor back until it converges is the separate
        // since-floor design item, not this seam's call.
        if refused_group.is_none() {
            client.remember_transport_cursor(outer_transport_at);
        }
        // `retain_effect_projection` already ran `observe_recovery_evidence`
        // over `effects.effects.events`. Skip the duplicate `ResourceRefused`
        // observation here when the effects batch already carried the matching
        // `TransportObjectResourceRefused { TransportDeferredCapacity }` event
        // for the same group so one refusal only reaches the detector once.
        if !ingest_outcome_already_observed_as_capacity_refusal(&effects) {
            client.detect_epoch_stall(
                group_id_hint,
                &source_message_id_hex,
                &effects.outcome,
                cgka_traits::transport::Timestamp(outer_transport_at),
            );
        }
        // A delivery can contain several application events. If projection
        // fails after an earlier event staged its acknowledgement, keep that
        // event in the durable engine outbox so a retained or reopened client
        // can replay its live summary. Recording only candidates absent before
        // this delivery avoids cloning the whole accumulated acknowledgement
        // set on every catch-up step.
        let new_application_event_ack_candidates = effects
            .effects
            .events
            .iter()
            .filter_map(|event| match event {
                cgka_traits::engine::GroupEvent::MessageReceived { message_id, .. } => {
                    Some(message_id.clone())
                }
                cgka_traits::engine::GroupEvent::GroupJoined { via_welcome, .. } => {
                    Some(via_welcome.clone())
                }
                _ => None,
            })
            .filter(|event_id| !client.pending_application_event_acks.contains(event_id))
            .collect::<Vec<_>>();
        client.prepend_pending_applied_summary(summary);
        let write_inventory_now = !must_stay_fetchable && !defer_inventory;
        let routes_dirty = if client.pending_applied_effects_are_app_storage_only() {
            let summary_before = summary.clone();
            let mut released_deliveries = Vec::new();
            let mut deferred_prunes = Vec::new();
            let tx_result = client.with_app_storage_tx(|this| {
                if batch_pq_scan {
                    this.note_peer_pq_keys(&effects.effects);
                }
                if let Some(before) = rejoin_offers_before {
                    // Account-wide eviction may remove an offer for a different group.
                    // Invalidate every changed group's host projection, not just the
                    // incoming Welcome's group. This scan reads bounded metadata only.
                    this.reconcile_rejoin_offer_changes(before)?;
                }
                if write_inventory_now && let Some((route, item)) = &reconciliation_record {
                    this.record_reconciliation_items(std::iter::once((route, item)));
                }
                this.retry_applied_effect_projections_sync_all(
                    summary,
                    &mut released_deliveries,
                    &mut deferred_prunes,
                )
            });
            match tx_result {
                Ok(routes_dirty) => {
                    for id in released_deliveries {
                        client.adapter.release_account_delivery(&id);
                    }
                    client.queue_retention_prune_groups(deferred_prunes);
                    client.drain_ready_settled_scrub_groups();
                    routes_dirty
                }
                Err(error) => {
                    if batch_pq_scan {
                        client.note_peer_pq_keys(&effects.effects);
                    }
                    *summary = summary_before;
                    for event_id in new_application_event_ack_candidates {
                        client.pending_application_event_acks.remove(&event_id);
                    }
                    client.note_retained_projection_failure(&error);
                    return Err(error);
                }
            }
        } else {
            if batch_pq_scan {
                client.note_peer_pq_keys(&effects.effects);
            }
            if let Some(before) = rejoin_offers_before {
                client.reconcile_rejoin_offer_changes(before)?;
            }
            if write_inventory_now && let Some((route, item)) = &reconciliation_record {
                client.record_reconciliation_items(std::iter::once((route, item)));
            }
            // Staged catch-up admission (`scope_group.is_some()`) never awaits
            // relay subscribes directly; defer any retained-drain subscription
            // rebuild to `pending_runtime_group_subscription_refresh` so a
            // blocked relay cannot outlast the catch-up deadline or cancel
            // (mdk#5128).
            let defer_scoped_sync = scope_group.is_some().then(|| {
                use futures::FutureExt as _;
                std::future::ready(()).boxed().shared()
            });
            match client
                .retry_applied_effect_projections_for_scope(
                    summary,
                    scope_group,
                    defer_scoped_sync.as_ref(),
                )
                .await
            {
                Ok(routes_dirty) => routes_dirty,
                Err(error) => {
                    for event_id in new_application_event_ack_candidates {
                        client.pending_application_event_acks.remove(&event_id);
                    }
                    return Err(error);
                }
            }
        };
        // Publishing here is incidental work triggered by the inbound
        // delivery. A hard publish failure may roll that pending commit back,
        // but it must not discard the already-authenticated inbound message or
        // roster effects. They are projected above and the transport cursor is
        // allowed to advance; the failed work remains represented by the
        // engine's rollback/failure effects rather than turning relay
        // redelivery into an AlreadySeen projection hole.
        if let Some(err) = publish_error {
            tracing::warn!(
                target: "marmot_app",
                method = "ingest_delivery",
                error_kind = err.privacy_safe_kind(),
                "incidental auto-publish failed after inbound effects were projected"
            );
        }
        Ok(DeliveryIngest {
            routes_dirty,
            must_stay_fetchable,
            refused_group,
            inventory_record: if defer_inventory {
                reconciliation_record
            } else {
                None
            },
        })
    }

    /// Reconcile branch-selection tombstones against the engine's own commit
    /// dispositions, once per account open.
    ///
    /// Same shape, and the same reason, as
    /// [`Self::sweep_terminal_groups_from_guards`]: the engine announces a
    /// branch-selection withdrawal exactly once (on the transition into
    /// `ConvergenceDeferred`) and takes it back exactly once (on re-adoption),
    /// but those announcements travel in the engine's in-memory `events_buf`.
    /// A process death between the convergence apply transaction — which is
    /// where the disposition becomes durable — and this app's projection commit
    /// loses the announcement, and announce-once means no later pass re-derives
    /// it. Before announce-once every later pass re-announced and the
    /// already-invalidated filter turned the repeat into a no-op, which made the
    /// old seam accidentally self-healing; this is the deliberate replacement.
    ///
    /// It can be a total reconciliation rather than a durable queue because both
    /// sides live in the same account database, so the correct tombstone state
    /// is *derivable*, never information the app can lose: a commit parked
    /// `ConvergenceDeferred` owes its rows a withdrawal, and a commit back at
    /// `Processed` owes them a revival. `diverged_branch_selection_withdrawals`
    /// reports only the commits where the two disagree, so a converged account
    /// performs no writes at all.
    ///
    /// Reads no live group state, only durable rows, so — like the terminal
    /// sweep — it runs on deferred opens too. Best-effort per commit: one
    /// failure must not fail account open, and the next open retries it.
    pub(crate) fn reconcile_branch_selection_withdrawals(&mut self) {
        let (divergence, sent_divergence) = match self
            .app
            .account_storage(&self.state.label)
            .and_then(|storage| {
                let app_storage = storage.app_storage();
                Ok((
                    app_storage.diverged_branch_selection_withdrawals()?,
                    app_storage.diverged_sent_app_withdrawals()?,
                ))
            }) {
            Ok(divergences) => divergences,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::branch_selection_sweep",
                    method = "reconcile_branch_selection_withdrawals",
                    error_kind = error.privacy_safe_kind(),
                    "could not enumerate branch-selection divergences; skipping the open-time sweep"
                );
                return;
            }
        };
        if divergence.is_empty() && sent_divergence.is_empty() {
            return;
        }
        let mut withdrawn = 0_u64;
        let mut revived = 0_u64;
        let mut failed = 0_u64;
        let mut first_error_kind: Option<&'static str> = None;
        for origin_commit_id in &divergence.to_withdraw {
            match self.app.invalidate_timeline_origin_commit(
                &self.state.label,
                origin_commit_id,
                storage_sqlite::BRANCH_SELECTION_WITHDRAWAL_REASON,
            ) {
                Ok(Some(update)) => {
                    withdrawn = withdrawn.saturating_add(1);
                    self.pending_projection_updates.push(update);
                }
                Ok(None) => {}
                Err(error) => {
                    failed = failed.saturating_add(1);
                    first_error_kind.get_or_insert(error.privacy_safe_kind());
                }
            }
        }
        for source_message_id_hex in &sent_divergence.to_withdraw {
            match self.app.invalidate_timeline_source_message(
                &self.state.label,
                source_message_id_hex,
                storage_sqlite::LOSING_BRANCH_WITHDRAWAL_REASON,
            ) {
                Ok(Some(update)) => {
                    withdrawn = withdrawn.saturating_add(1);
                    self.pending_projection_updates.push(update);
                }
                Ok(None) => {}
                Err(error) => {
                    failed = failed.saturating_add(1);
                    first_error_kind.get_or_insert(error.privacy_safe_kind());
                }
            }
        }
        let mut revived_groups: std::collections::BTreeSet<String> =
            sent_divergence.to_revive_groups.into_iter().collect();
        for origin_commit_id in &divergence.to_revive {
            match self
                .app
                .revalidate_timeline_origin_commit(&self.state.label, origin_commit_id)
            {
                Ok(Some(update)) => {
                    revived = revived.saturating_add(1);
                    revived_groups.insert(update.group_id_hex.clone());
                    self.pending_projection_updates.push(update);
                }
                Ok(None) => {}
                Err(error) => {
                    failed = failed.saturating_add(1);
                    first_error_kind.get_or_insert(error.privacy_safe_kind());
                }
            }
        }
        for group_id_hex in &revived_groups {
            match self
                .app
                .revalidate_timeline_sent_messages(&self.state.label, group_id_hex)
            {
                Ok(Some(update)) => {
                    revived = revived.saturating_add(1);
                    self.pending_projection_updates.push(update);
                }
                Ok(None) => {}
                Err(error) => {
                    failed = failed.saturating_add(1);
                    first_error_kind.get_or_insert(error.privacy_safe_kind());
                }
            }
        }
        tracing::debug!(
            target: "marmot_app::branch_selection_sweep",
            method = "reconcile_branch_selection_withdrawals",
            withdrawn,
            revived,
            failed,
            "reconciled branch-selection withdrawals against stored commit dispositions"
        );
        // A partial sweep leaves real divergence standing — a live row for a
        // parked commit, or a tombstone over a re-adopted one — and nothing
        // else notices until the next account open re-derives it. Say so above
        // debug, with the first kind observed so the failure has a shape.
        if failed > 0 {
            tracing::warn!(
                target: "marmot_app::branch_selection_sweep",
                method = "reconcile_branch_selection_withdrawals",
                withdrawn,
                revived,
                failed,
                error_kind = first_error_kind.unwrap_or("unknown"),
                "some branch-selection divergences stayed unreconciled; the next account open retries them"
            );
        }
    }

    /// Reconcile every terminal group's durable projection from the guard rows
    /// themselves, once per account open.
    ///
    /// This used to ride the `GroupDisbanded` event arm alone, which worked only
    /// because hydration re-emitted that event on *every* open: the replay was
    /// the reconciler. Now that a guard announces itself once
    /// (`Engine::restore_disband_tombstone`), an event-only sweep would run
    /// exactly once ever — and a process death in the window between the engine
    /// marking the guard at account open and the app committing its projection
    /// would strand the group's held sends at "Sending…" permanently.
    ///
    /// So the sweep reads its input from the immortal guard rows instead of
    /// from an event that fires once. Both writes are idempotent, group-keyed,
    /// and no-ops when clean —
    /// `invalidate_pending_sent_app_events_for_group` returns `None` without
    /// writing when no unresolved send remains, and the token removal is a
    /// `DELETE` of rows that may already be gone — so a steady-state open costs
    /// one indexed read per terminal group and produces no projection churn.
    ///
    /// Best-effort per guard: one unreadable group must not fail account open,
    /// and the next open retries it.
    pub(crate) fn sweep_terminal_groups_from_guards(&mut self) {
        use cgka_traits::storage::DisbandTombstoneStorage;

        let guards = match self
            .app
            .account_storage(&self.state.label)
            .and_then(|storage| Ok(storage.list_disband_tombstones()?))
        {
            Ok(guards) => guards,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::terminal_sweep",
                    method = "sweep_terminal_groups_from_guards",
                    error_kind = error.privacy_safe_kind(),
                    "could not enumerate terminal guards; skipping the open-time sweep"
                );
                return;
            }
        };
        let guard_count = guards.len();
        let mut reconciled = 0_u64;
        let mut failed = 0_u64;
        let mut first_error_kind: Option<&'static str> = None;
        for (group_id, _) in guards {
            let group_id_hex = hex::encode(group_id.as_slice());
            match self
                .app
                .invalidate_timeline_pending_sends_for_group(&self.state.label, &group_id_hex)
            {
                Ok(Some(update)) => {
                    reconciled = reconciled.saturating_add(1);
                    self.pending_projection_updates.push(update);
                }
                Ok(None) => {}
                Err(error) => {
                    failed = failed.saturating_add(1);
                    first_error_kind.get_or_insert(error.privacy_safe_kind());
                }
            }
            // A terminal group never advertises notification destinations
            // again, so every cached peer token is stale by definition.
            if let Err(error) =
                self.app
                    .remove_stale_group_push_tokens(&self.state.label, &group_id_hex, &[])
            {
                failed = failed.saturating_add(1);
                first_error_kind.get_or_insert(error.privacy_safe_kind());
            }
        }
        if reconciled > 0 || failed > 0 {
            tracing::debug!(
                target: "marmot_app::terminal_sweep",
                method = "sweep_terminal_groups_from_guards",
                terminal_groups = guard_count,
                reconciled,
                failed,
                "reconciled terminal group projections from durable guards"
            );
        }
        // Same reasoning as the branch-selection sweep: a guard this open could
        // not reconcile leaves a terminal group's held sends stuck at
        // "Sending…", and only the next open retries it.
        if failed > 0 {
            tracing::warn!(
                target: "marmot_app::terminal_sweep",
                method = "sweep_terminal_groups_from_guards",
                terminal_groups = guard_count,
                reconciled,
                failed,
                error_kind = first_error_kind.unwrap_or("unknown"),
                "some terminal group projections stayed unreconciled; the next account open retries them"
            );
        }
    }

    /// Explicit account-wide repair for a host that has independent evidence
    /// its incremental cursor may be incomplete (for example, a long-offline
    /// participant that has no new traffic capable of arming epoch-stall
    /// detection). Unlike the automatic detector path, this is a caller-owned
    /// operation and therefore does not mutate the detector's debounce state.
    #[cfg(test)]
    pub(crate) async fn repair_full_history(
        &mut self,
    ) -> Result<SyncSummary, ClassifiedSyncFailure> {
        self.repair_full_history_cancellable(&|| false, None).await
    }

    /// Explicit repair. It runs through the account's runner, `spawned` for a
    /// worker account (mdk#2660 phase 4).
    pub(crate) async fn repair_full_history_cancellable(
        &mut self,
        cancelled: &(dyn Fn() -> bool + Sync),
        spawned: Option<&mut super::history_recovery::recovery_runner::host::SpawnedRunner>,
    ) -> Result<SyncSummary, ClassifiedSyncFailure> {
        if !cancelled() {
            // Explicit Repair authorizes a fresh finite rejoin episode before
            // handing history acquisition to the account's runner.
            self.retry_parked_rejoins().map_err(|error| {
                ClassifiedSyncFailure::at_stage(
                    SyncSummary::default(),
                    error,
                    SyncFailureStage::StatePersist,
                )
            })?;
        }
        if self.repairs_through_runner(spawned.as_deref()) {
            return self
                .repair_full_history_through_runner(cancelled, FULL_HISTORY_REPAIR_TIMEOUT, spawned)
                .await;
        }
        // Without a runner to serve it, nothing can prove the repair.
        Err(incomplete_full_history_repair(
            SyncSummary::default(),
            if cancelled() {
                crate::FullHistoryRepairIncompleteReason::Cancelled
            } else {
                crate::FullHistoryRepairIncompleteReason::CoverageUnproven
            },
            self.delivery_loss_blocks_cursor(),
        ))
    }

    #[cfg(test)]
    pub(crate) async fn advance_convergence_after_runtime_sync(
        &mut self,
        group_id: &cgka_traits::GroupId,
    ) -> Result<SyncSummary, AppError> {
        self.advance_convergence_with_projection_progress(group_id, None)
            .await
    }

    /// Project accepted sends before later relay work finishes. A worker sink
    /// publishes each committed update immediately; other callers receive the
    /// updates once in the ordinary summary. The finalizer still owns guarded
    /// failed-row revival and durable fanout acknowledgement.
    #[cfg(test)]
    pub(crate) async fn advance_convergence_with_projection_progress(
        &mut self,
        group_id: &cgka_traits::GroupId,
        on_update: Option<std::sync::Arc<dyn Fn(crate::AppProjectionUpdate) + Send + Sync>>,
    ) -> Result<SyncSummary, AppError> {
        self.advance_convergence_with_projection_progress_and_yield(
            group_id,
            on_update,
            std::future::pending(),
        )
        .await
    }

    /// Preserve publication finalization while allowing the owner to interrupt
    /// already-confirmed secondary retry waits for durable foreground work.
    #[cfg(test)]
    pub(crate) async fn advance_convergence_with_projection_progress_and_yield(
        &mut self,
        group_id: &cgka_traits::GroupId,
        on_update: Option<std::sync::Arc<dyn Fn(crate::AppProjectionUpdate) + Send + Sync>>,
        yield_requested: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<SyncSummary, AppError> {
        self.advance_convergence_pass_with_projection_progress_and_yield(
            group_id,
            on_update,
            yield_requested,
        )
        .await
        .map(|outcome| outcome.summary)
    }

    /// Same as [`Self::advance_convergence_with_projection_progress_and_yield`],
    /// also reporting whether the convergence pass produced observable effects
    /// or continuation progress so the account worker can skip no-op post-tick
    /// scans and back off repeated zero-progress `Ready` wakes (mdk#4079).
    pub(crate) async fn advance_convergence_pass_with_projection_progress_and_yield(
        &mut self,
        group_id: &cgka_traits::GroupId,
        on_update: Option<std::sync::Arc<dyn Fn(crate::AppProjectionUpdate) + Send + Sync>>,
        yield_requested: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<ScheduledConvergencePassOutcome, AppError> {
        self.advance_convergence_pass_inner(group_id, on_update, yield_requested, true)
            .await
    }

    /// Targeted convergence settlement for `catch_up_group` (mdk#2283): runs
    /// the same local convergence advance and projection observation strictly
    /// for `group_id` while skipping account-wide best-effort invite/rejoin
    /// maintenance (`recover_superseded_invites_best_effort`), which stays on
    /// the ordinary account-worker maintenance wake.
    pub(crate) async fn advance_convergence_pass_for_catch_up(
        &mut self,
        group_id: &cgka_traits::GroupId,
        yield_requested: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<ScheduledConvergencePassOutcome, AppError> {
        self.advance_convergence_pass_inner(group_id, None, yield_requested, false)
            .await
    }

    async fn advance_convergence_pass_inner(
        &mut self,
        group_id: &cgka_traits::GroupId,
        on_update: Option<std::sync::Arc<dyn Fn(crate::AppProjectionUpdate) + Send + Sync>>,
        yield_requested: impl std::future::Future<Output = ()> + Send + 'static,
        run_account_maintenance: bool,
    ) -> Result<ScheduledConvergencePassOutcome, AppError> {
        if self.is_group_forgotten(group_id)? {
            return Ok(ScheduledConvergencePassOutcome::default());
        }
        // `observe` below may record a message that refers to a media secret,
        // and a pass that then fails never reaches the effects handler.
        self.group_facts.unsettle_media(group_id);
        self.conversation_captures
            .retain(|capture| capture.strong_count() > 0);
        let conversation_captures = self.conversation_captures.clone();
        let app = self.app.clone();
        let label = self.state.label.clone();
        let buffered = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let progress_updates = buffered.clone();
        let observe = std::sync::Arc::new(
            move |view: marmot_session::GroupAuthorityView<'_>,
                  published: &marmot_session::PublishedApplicationMessage| {
                // UPDATE-only finalization cannot create absent rows or clear an
                // invalidation. Revival requires the live-group check in the final
                // effects handler and intentionally waits for that handler.
                let result = app.finalize_account_app_event_source_retention(
                    &label,
                    &hex::encode(published.group_id.as_slice()),
                    &published.app_event_id,
                    Some(&hex::encode(published.message_id.as_slice())),
                    published.source_epoch.0,
                    published.retention,
                    published.authority,
                );
                match result {
                    Ok(update) => {
                        // Make the coherent live checkpoint available before the
                        // projection broadcast wakes the selected window. Replay
                        // may have no SQL delta but still owes a fresh checkpoint.
                        crate::runtime::publish_conversation_captures_from_session(
                            &conversation_captures,
                            view,
                            &app,
                            &label,
                            &published.group_id,
                        );
                        if let Some(update) = update {
                            match &on_update {
                                Some(on_update) => on_update(update),
                                None => progress_updates
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                                    .push(update),
                            }
                        }
                    }
                    Err(error) => tracing::warn!(
                        target: "marmot_app::client::projection",
                        method = "publication_progress",
                        error_kind = error.privacy_safe_kind(),
                        "published application-message projection deferred",
                    ),
                }
            },
        );
        // Transfer committed early snapshots to the finalizer's retained owner
        // on success, error, or cancellation of the runtime wait. Appending here
        // keeps any older retained prefix before progress and later revival.
        struct RetainPublicationProgress<'a> {
            retained: &'a mut Vec<crate::AppProjectionUpdate>,
            buffered: std::sync::Arc<std::sync::Mutex<Vec<crate::AppProjectionUpdate>>>,
        }
        impl Drop for RetainPublicationProgress<'_> {
            fn drop(&mut self) {
                let mut buffered = self
                    .buffered
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                self.retained.extend(std::mem::take(&mut *buffered));
            }
        }
        let retain_progress = RetainPublicationProgress {
            retained: &mut self.pending_applied_sync_summary.projection_updates,
            buffered,
        };
        // The worker retries dirty subscription state before this pass. An
        // unchanged group set requires no account-wide refresh per group.
        use futures::FutureExt as _;
        let yield_signal: ScopedSyncYield = yield_requested.boxed().shared();
        let effects = if run_account_maintenance {
            self.runtime
                .advance_convergence_with_publication_progress_and_yield(
                    group_id,
                    observe,
                    yield_signal.clone(),
                )
                .await
        } else {
            self.runtime
                .advance_convergence_for_catch_up(group_id, observe, yield_signal.clone())
                .await
        };
        drop(retain_progress);
        let effects = effects?;
        let had_observable_effects = effects_have_observable_work(&effects);
        let made_progress = had_observable_effects || !effects.pending_convergence.is_empty();
        let mut summary = if run_account_maintenance {
            self.finish_scheduled_convergence_effects(group_id, &effects)
                .await?
        } else {
            self.observe_scheduled_convergence_effects_inner(
                group_id,
                &effects,
                true,
                Some(&yield_signal),
            )
            .await?;
            self.take_pending_applied_sync_summary()
        };
        self.drain_epoch_stall_escalations(&mut summary);
        Ok(ScheduledConvergencePassOutcome {
            summary,
            had_observable_effects,
            made_progress,
        })
    }

    /// Preserve committed convergence effects before best-effort invite recovery.
    pub(crate) async fn finish_scheduled_convergence_effects(
        &mut self,
        group_id: &cgka_traits::GroupId,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<SyncSummary, AppError> {
        let result = self
            .observe_scheduled_convergence_effects(group_id, effects)
            .await;
        if effects_have_observable_work(effects) {
            self.recover_superseded_invites_best_effort().await;
        }
        result?;
        let mut summary = self.take_pending_applied_sync_summary();
        self.drain_epoch_stall_escalations(&mut summary);
        Ok(summary)
    }

    /// Project one scheduled convergence batch's effects, split from the
    /// advance itself so the projection is exercisable against a given batch of
    /// effects.
    pub(crate) async fn observe_scheduled_convergence_effects(
        &mut self,
        group_id: &cgka_traits::GroupId,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<(), AppError> {
        self.observe_scheduled_convergence_effects_inner(group_id, effects, false, None)
            .await
    }

    pub(super) async fn observe_scheduled_convergence_effects_inner(
        &mut self,
        group_id: &cgka_traits::GroupId,
        effects: &marmot_session::AccountDeviceEffects,
        scoped_to_group: bool,
        scoped_sync_yield: Option<&ScopedSyncYield>,
    ) -> Result<(), AppError> {
        for published in &effects.published_app_messages {
            self.pending_resumed_message_notifications
                .entry((published.group_id.clone(), published.app_event_id.clone()))
                .or_insert(PendingMessageNotification::Waiting);
        }
        let publish_failed = fail_if_publish_failed(effects);
        let batch_pq_scan = publish_failed.is_ok()
            && self.pending_applied_effects_are_app_storage_only()
            && self.effects_are_app_storage_only(effects);
        if batch_pq_scan {
            self.retain_effect_projection_without_pq_scan(
                effects,
                "",
                self.wall_now_seconds(),
                false,
            );
        } else {
            self.retain_effect_projection(effects, "", self.wall_now_seconds(), false);
        }
        let scoped_group = scoped_to_group.then_some(group_id);
        if let Err(error) = publish_failed {
            // The primary publish error must not skip committed route/state
            // checkpoints or consume their one-shot scheduling edge.
            if self
                .flush_send_applied_effects_for_scope(scoped_group, scoped_sync_yield)
                .await
                .and_then(|()| self.save_state_with_pending_local_group_deletion_frontier_clears())
                .is_err()
            {
                self.pending_runtime_group_subscription_refresh = true;
            }
            return Err(error);
        }
        if (!self.pending_applied_effects.is_empty() || !effects.events.is_empty())
            && self.pending_applied_effects_are_app_storage_only()
        {
            let mut released_deliveries = Vec::new();
            let mut deferred_prunes = Vec::new();
            let mut route_refresh_failed = false;
            let mut routes_changed_in_tx = false;
            let tx_result = self.with_app_storage_tx(|this| {
                if batch_pq_scan {
                    this.note_peer_pq_keys(effects);
                }
                this.refresh_group(group_id);
                // Completed deltas stay in the client through route, notification and
                // invitation awaits; only the returning caller transfers their owner.
                let routes_dirty = this.retry_applied_effect_projections_buffered_sync(
                    &mut released_deliveries,
                    &mut deferred_prunes,
                )?;
                let other_group_projected = scoped_group
                    .is_some_and(|target| this.has_pending_group_projection_update_outside(target));
                let route_refresh = this.refresh_group_routes_for_scope(scoped_group);
                let routes_changed = match route_refresh {
                    Ok(refresh) => refresh.routing_changed,
                    Err(error) => {
                        route_refresh_failed = true;
                        return Err(error);
                    }
                };
                routes_changed_in_tx = routes_changed;
                let needs_sync = routes_dirty || routes_changed;
                if !needs_sync {
                    this.save_state_with_pending_local_group_deletion_frontier_clears()?;
                }
                Ok((needs_sync, routes_dirty, other_group_projected))
            });
            match tx_result {
                Ok((needs_sync, routes_dirty, other_group_projected)) => {
                    for id in released_deliveries {
                        self.adapter.release_account_delivery(&id);
                    }
                    self.queue_retention_prune_groups(deferred_prunes);
                    self.drain_ready_settled_scrub_groups();
                    if other_group_projected {
                        self.pending_runtime_group_subscription_refresh = true;
                    }
                    if needs_sync {
                        if let Some(target) = scoped_group {
                            self.sync_scoped_group_routes(target, routes_dirty, scoped_sync_yield)
                                .await?;
                        } else {
                            self.sync_runtime_groups().await?;
                        }
                        self.prune_plaintext_retention_for_group(group_id)?;
                        self.save_state_with_pending_local_group_deletion_frontier_clears()?;
                    } else {
                        self.prune_plaintext_retention_for_group(group_id)?;
                    }
                }
                Err(error) => {
                    if batch_pq_scan {
                        self.note_peer_pq_keys(effects);
                    }
                    if route_refresh_failed || routes_changed_in_tx {
                        self.pending_runtime_group_subscription_refresh = true;
                    }
                    if !route_refresh_failed {
                        self.note_retained_projection_failure(&error);
                    }
                    return Err(error);
                }
            }
        } else {
            if batch_pq_scan {
                self.note_peer_pq_keys(effects);
            }
            self.refresh_group(group_id);

            // Completed deltas stay in the client through route, notification and
            // invitation awaits; only the returning caller transfers their owner.
            let routes_dirty = self
                .retry_applied_effect_projections_buffered_for_scope(
                    scoped_group,
                    scoped_sync_yield,
                )
                .await?;
            if let Some(target) = scoped_group
                && self.has_pending_group_projection_update_outside(target)
            {
                self.pending_runtime_group_subscription_refresh = true;
            }
            let route_refresh = self.refresh_group_routes_for_scope(scoped_group);
            let routes_changed = match route_refresh {
                Ok(refresh) => refresh.routing_changed,
                Err(error) => {
                    self.pending_runtime_group_subscription_refresh = true;
                    return Err(error);
                }
            };
            if routes_dirty || routes_changed {
                if let Some(target) = scoped_group {
                    self.sync_scoped_group_routes(target, routes_dirty, scoped_sync_yield)
                        .await?;
                } else {
                    self.sync_runtime_groups().await?;
                }
            }
            self.prune_plaintext_retention_for_group(group_id)?;
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
        }
        self.publish_checkpointed_resumed_message_notifications()
            .await?;
        if self.has_in_place_recovery_runner() {
            self.convergence_schedule_state(group_id)?;
        }
        Ok(())
    }

    /// Dispatch only after source finalization and the account checkpoint. A
    /// failed row read retains the obligation for the quiet worker retry.
    async fn publish_checkpointed_resumed_message_notifications(&mut self) -> Result<(), AppError> {
        let ready = self
            .pending_resumed_message_notifications
            .iter()
            .filter(|(_, state)| **state == PendingMessageNotification::Ready)
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        let mut groups = HashSet::new();
        let mut completed = Vec::new();
        for (group, id) in ready {
            let group_hex = hex::encode(group.as_slice());
            let sent = self
                .app
                .account_storage(&self.state.label)?
                .app_storage()
                .app_message(&group_hex, &id)?;
            let wakes = match sent {
                Some(sent)
                    if super::push::event_wakes_members(sent.kind, &sent.tags, &sent.sender) =>
                {
                    // A new version of an agent item has no row of its own.
                    sent.kind == MARMOT_APP_EVENT_KIND_EDIT
                        || self
                            .app
                            .reaction_target(&self.state.label, &group_hex, &id)?
                            .is_some_and(|message| !message.deleted && !message.invalidated)
                }
                _ => false,
            };
            if wakes {
                groups.insert(group.clone());
            }
            completed.push((group, id));
        }
        for group in groups {
            self.publish_notification_trigger_best_effort(
                &group,
                notifications::NotificationTrigger::NewMessage,
            )
            .await;
            // Remove each dispatched group before awaiting another one.
            for key in completed
                .iter()
                .filter(|(candidate, _)| candidate == &group)
            {
                self.pending_resumed_message_notifications
                    .insert(key.clone(), PendingMessageNotification::Sent);
            }
        }
        for key in completed {
            if self.pending_resumed_message_notifications.get(&key)
                != Some(&PendingMessageNotification::Sent)
            {
                self.pending_resumed_message_notifications.remove(&key);
            }
        }
        self.retire_completed_message_notification_ownership()
    }

    /// A direct send owns the same wake as its later accepted-fanout cleanup.
    pub(super) fn remember_message_notification_sent(&mut self, group: &GroupId, id: &str) {
        self.pending_resumed_message_notifications.insert(
            (group.clone(), id.to_owned()),
            PendingMessageNotification::Sent,
        );
        if self
            .retire_completed_message_notification_ownership()
            .is_err()
        {
            self.pending_runtime_group_subscription_refresh = true;
        }
    }

    /// Acknowledgement may partly succeed or retain an incomplete fanout. Only
    /// its actual absence retires sent ownership, using the affected groups.
    fn retire_completed_message_notification_ownership(&mut self) -> Result<(), AppError> {
        let groups = self
            .pending_resumed_message_notifications
            .iter()
            .filter(|(_, state)| **state == PendingMessageNotification::Sent)
            .map(|((group, _), _)| group.clone())
            .collect::<HashSet<_>>();
        for group in groups {
            let fanouts = match self.runtime.outbound_fanouts_for_group(&group) {
                Ok(fanouts) => fanouts,
                Err(error) => {
                    self.pending_runtime_group_subscription_refresh = true;
                    return Err(error.into());
                }
            };
            let retained = fanouts
                .iter()
                .filter_map(|fanout| fanout.application_message())
                .map(|message| &message.app_event_id)
                .collect::<HashSet<_>>();
            self.pending_resumed_message_notifications
                .retain(|(candidate, id), state| {
                    candidate != &group
                        || *state != PendingMessageNotification::Sent
                        || retained.contains(id)
                });
        }
        Ok(())
    }

    /// Snapshot each affected group's durable local-delete frontier before any
    /// event in the effects batch mutates projection state. Every event is then
    /// classified against this same authority, independent of batch order.
    fn local_group_deletion_frontiers_at_batch_start(
        &self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<HashMap<String, u64>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?;
        let mut frontiers = HashMap::new();
        let mut seen_group_ids = HashSet::new();
        for event in &effects.events {
            let group_id = event_group_id(event);
            let group_id_hex = hex::encode(group_id.as_slice());
            if !seen_group_ids.insert(group_id_hex.clone()) {
                continue;
            }
            if let Some(frontier) = storage
                .app_storage()
                .local_group_deletion_frontier(&group_id_hex)?
            {
                frontiers.insert(group_id_hex, frontier);
            }
        }
        Ok(frontiers)
    }

    fn local_deleted_group_event_crosses_frontier(
        &self,
        event: &cgka_traits::engine::GroupEvent,
        frontier: u64,
        source_message_id_hex: &str,
        source_received_at: u64,
    ) -> Result<bool, AppError> {
        let group_id = event_group_id(event);
        if super::group_is_terminal(&self.runtime, group_id) {
            return Ok(false);
        }
        if matches!(event, cgka_traits::engine::GroupEvent::GroupJoined { .. }) {
            return Ok(true);
        }
        let cgka_traits::engine::GroupEvent::MessageReceived {
            group_id,
            message_id,
            sender,
            epoch,
            payload,
            retention,
            ..
        } = event
        else {
            return Ok(false);
        };
        // One delivery can release buffered effects for several groups, so its
        // outer timestamp is not valid provenance for every event in the batch.
        // The authenticated engine message id resolves to a durable local ingress
        // order. Strict app decoding then prevents malformed or sender-mismatched
        // payloads from resurrecting a deliberately hidden group.
        let sender_hex = hex::encode(sender.as_slice());
        let Some(message) = decode_received_event(
            payload,
            &sender_hex,
            None,
            group_id,
            epoch.0,
            *retention,
            source_message_id_hex,
            source_received_at,
            None,
            self.app.allow_loopback_blob_endpoints(),
        ) else {
            return Ok(false);
        };
        if !cgka_traits::is_chat_message(message.kind, &message.tags) {
            return Ok(false);
        }
        let group_id_hex = hex::encode(group_id.as_slice());
        Ok(self
            .app
            .account_storage(&self.state.label)?
            .app_storage()
            .local_group_deletion_message_is_newer_than(&group_id_hex, message_id, frontier)?)
    }

    fn prepare_local_group_deletion_frontier_clear(
        &mut self,
        event: &cgka_traits::engine::GroupEvent,
        frontier: u64,
    ) -> Result<bool, AppError> {
        let group_id = event_group_id(event);
        let group_id_hex = hex::encode(group_id.as_slice());
        if self
            .pending_local_group_deletion_frontier_clears
            .contains_key(&group_id_hex)
        {
            return Ok(true);
        }
        if !self.adopt_local_deleted_group_prior_routes(group_id)? {
            return Ok(false);
        }
        // A new Welcome crossing the frontier already ran
        // `note_invitation_admission` with its exact Welcome match. Any other
        // crossing event (a newer chat message) did not, so re-arm any
        // sibling decision set aside while this chat was deleted (mdk#3555).
        if !matches!(event, cgka_traits::engine::GroupEvent::GroupJoined { .. }) {
            self.owe_decision_set_aside_while_deleted(group_id)?;
        }
        self.pending_local_group_deletion_frontier_clears
            .entry(group_id_hex)
            .or_insert(frontier);
        Ok(true)
    }

    /// Record `message` and prune its group's expired plaintext.
    #[cfg(test)]
    fn project_received_message(
        &mut self,
        message: crate::ReceivedMessage,
        sender_leaf: Option<u32>,
        carried_media_secret: Option<&cgka_traits::EncryptedMediaSecret>,
        group_metadata: Option<&cgka_traits::Group>,
        summary: &mut SyncSummary,
    ) -> Result<(), AppError> {
        let mut retention_prunes = Vec::new();
        let mut scrub_groups = Vec::new();
        self.project_received_message_unpruned(
            message,
            sender_leaf,
            carried_media_secret,
            group_metadata,
            summary,
            &mut retention_prunes,
            &mut scrub_groups,
        )?;
        for group_id in retention_prunes {
            self.prune_plaintext_retention_for_group(&group_id)?;
        }
        for group_id in scrub_groups {
            self.scrub_settled_deleted_app_events_best_effort(&group_id);
        }
        Ok(())
    }

    /// Record `message`, leaving the prune of its group's expired plaintext
    /// owed in `retention_prunes`, its batch's, and any settled delete scrub
    /// owed in `scrub_groups`.
    #[expect(
        clippy::too_many_arguments,
        reason = "internal per-message projection threading batch prune and scrub queues"
    )]
    fn project_received_message_unpruned(
        &mut self,
        message: crate::ReceivedMessage,
        sender_leaf: Option<u32>,
        carried_media_secret: Option<&cgka_traits::EncryptedMediaSecret>,
        group_metadata: Option<&cgka_traits::Group>,
        summary: &mut SyncSummary,
        retention_prunes: &mut Vec<GroupId>,
        scrub_groups: &mut Vec<GroupId>,
    ) -> Result<(), AppError> {
        if notifications::is_push_gossip_kind(message.kind) {
            self.ingest_push_gossip_for_group(&message, sender_leaf, group_metadata);
            return Ok(());
        }
        let retains_encrypted_media =
            (matches!(
                message.kind,
                MARMOT_APP_EVENT_KIND_CHAT | MARMOT_APP_EVENT_KIND_REACTION
            ) || crate::messages::is_nip22_comment(message.kind, &message.tags))
                && media_imeta_tags_are_valid(
                    &message.tags,
                    self.app.allow_loopback_blob_endpoints(),
                );
        if let Err(error) = self
            .app
            .directory()
            .remember_directory_message_sender(&message.sender)
        {
            tracing::warn!(
                target: "marmot_app::client",
                method = "project_received_message",
                error_kind = error.privacy_safe_kind(),
                "projecting message without directory enrichment",
            );
        }
        let moderation_grant = message.authority.is_some_and(|a| a.moderation_grant);
        let message_projection = AppMessageProjection {
            authority: message.authority,
            message_id_hex: message.message_id_hex.clone(),
            source_message_id_hex: Some(message.source_message_id_hex.clone()),
            direction: "received".to_owned(),
            group_id_hex: hex::encode(message.group_id.as_slice()),
            sender: message.sender.clone(),
            plaintext: message.plaintext.clone(),
            kind: message.kind,
            tags: message.tags.clone(),
            source_epoch: Some(message.source_epoch),
            retention: message.retention,
            recorded_at: Some(message.recorded_at),
            origin_commit_id: None,
            moderation_grant,
        };
        // Unconditional: storage counts a reference from more messages than
        // `retains_encrypted_media` accepts.
        self.group_facts.unsettle_media(&message.group_id);
        // The engine's retained-anchor read can require a separate database
        // savepoint. Resolve it before taking the app write transaction, then
        // commit the available key together with its source slots.
        let source_media_secret = if retains_encrypted_media {
            match carried_media_secret {
                Some(secret) => Some(cgka_traits::SecretBytes::new(secret.as_bytes().to_vec())),
                None => match self
                    .exportable_encrypted_media_secret(&message.group_id, message.source_epoch)
                {
                    Ok(secret) => secret,
                    Err(error)
                        if matches!(&error, AppError::Storage(_))
                            || matches!(
                                error.as_engine_error(),
                                Some(cgka_traits::EngineError::Storage(_))
                            ) =>
                    {
                        return Err(error);
                    }
                    Err(error) => {
                        // Late/legacy events can outlive their retained source
                        // exporter. Preserve that content and any existing
                        // cached material when historic keys are unavailable.
                        tracing::warn!(
                            target: "marmot_app::media",
                            method = "project_received_message",
                            error_code = "encrypted_media_secret_cache_skipped",
                            error_kind = error.privacy_safe_kind(),
                            "source media key unavailable for a legacy received message",
                        );
                        None
                    }
                },
            }
        } else {
            None
        };
        let projection_update = if let Some(secret) = source_media_secret {
            // An acknowledged source must carry its available media key. A
            // required-key failure rolls back the source and leaves its durable
            // engine outbox event available after retry or restart.
            let storage = self.app.account_storage(&self.state.label)?;
            cgka_traits::StorageProvider::with_transaction(&storage, |_| {
                let update = self.app.record_account_app_event_at(
                    &self.state.label,
                    &message_projection,
                    message.received_at,
                )?;
                self.remember_received_encrypted_media_secret(
                    &message.group_id,
                    message.source_epoch,
                    &message.tags,
                    secret.as_slice(),
                )?;
                Ok::<_, AppError>(update)
            })?
        } else {
            self.app.record_account_app_event_at(
                &self.state.label,
                &message_projection,
                message.received_at,
            )?
        };
        let may_have_settled_delete = matches!(
            message.kind,
            cgka_traits::app_event::MARMOT_APP_EVENT_KIND_DELETE
                | cgka_traits::app_event::MARMOT_APP_EVENT_KIND_REMOVE
        ) || projection_update
            .timeline_messages
            .iter()
            .any(|row| row.deleted);
        summary.projection_updates.push(projection_update);
        if may_have_settled_delete {
            owe_settled_scrub(scrub_groups, &message.group_id);
        }
        // A recorded message moves no account answer; its group's entry is
        // checked again at the next publish (mdk#3805).
        self.mark_read_state_groups_dirty([&message.group_id]);
        owe_retention_prune(retention_prunes, &message.group_id);
        Ok(())
    }

    fn prepare_pending_application_event_ack(&mut self, event: &cgka_traits::engine::GroupEvent) {
        let event_id = match event {
            cgka_traits::engine::GroupEvent::MessageReceived { message_id, .. } => message_id,
            cgka_traits::engine::GroupEvent::GroupJoined { via_welcome, .. } => via_welcome,
            _ => return,
        };
        self.pending_application_event_acks.insert(event_id.clone());
    }

    pub(crate) fn save_state_with_pending_local_group_deletion_frontier_clears(
        &mut self,
    ) -> Result<(), AppError> {
        self.save_state_with_optional_created_chat_list_row(None)
            .map(|_| ())
    }

    pub(crate) fn save_state_with_created_chat_list_row(
        &mut self,
        group_id: &GroupId,
    ) -> Result<crate::ChatListRow, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        self.save_state_with_optional_created_chat_list_row(Some(&group_id_hex))?
            .ok_or(AppError::UnknownGroup(group_id_hex))
    }

    fn save_state_with_optional_created_chat_list_row(
        &mut self,
        created_group_id_hex: Option<&str>,
    ) -> Result<Option<crate::ChatListRow>, AppError> {
        let checkpoint_started = Instant::now();
        let changed_groups = self.pending_group_projection_updates.len();
        let pending_inputs = self.pending_seen_event_count;
        let pending_acks = self.pending_application_event_acks.len();
        let pending_frontiers = self.pending_local_group_deletion_frontier_clears.len();
        // Nothing to persist: maintenance saves after every tick. Skipping the
        // write also skips the chat-list stale mark and presentation wake,
        // which would otherwise force a full chat-list rebuild and set off
        // another attachment pass (mdk#2923).
        let max_cursor = self
            .wall_now_seconds()
            .saturating_add(crate::TRANSPORT_CURSOR_MAX_FUTURE_SKEW.as_secs());
        let storage = self.app.account_storage(&self.state.label);
        let nothing_to_persist = changed_groups == 0
            && pending_acks == 0
            && pending_frontiers == 0
            && created_group_id_hex.is_none()
            && self.checkpointed_transport_timestamp == self.saved_transport_timestamp
            // A cursor beyond the allowed future skew (the clock moved back)
            // still needs the save that clamps it, whether this client saved
            // it or another process did. Only a save that carries a cursor
            // can clamp a stored one: with none, the save leaves it as is, so
            // a stored future cursor alone does not force it.
            && self.saved_transport_timestamp.is_none_or(|cursor| {
                cursor <= max_cursor
                    && storage
                        .as_ref()
                        .map_err(|_| ())
                        .and_then(|storage| {
                            storage
                                .app_storage()
                                .stored_transport_cursor(&self.state.label)
                                .map_err(|_| ())
                        })
                        .is_ok_and(|stored| stored.is_none_or(|cursor| cursor <= max_cursor))
            });
        // Receipts synchronize once per save: released receipts can add seen
        // events, and a retry of a failed synchronization could succeed and
        // hide the failure. The save below reuses this result, so an error
        // still fails the save and records its span.
        let mut synchronized_seen_events = None;
        if nothing_to_persist {
            match self.transport_receipts() {
                Ok(receipts) => {
                    let seen_events = receipts.pending_seen_events();
                    if seen_events.is_empty() {
                        self.invalidate_chat_list_after_foreign_commit(storage.ok());
                        self.flush_live_v5_events();
                        return Ok(None);
                    }
                    synchronized_seen_events = Some(Ok(seen_events));
                }
                Err(error) => synchronized_seen_events = Some(Err(error)),
            }
        }
        let message_ref = (pending_acks == 1)
            .then(|| self.pending_application_event_acks.iter().next())
            .flatten()
            .and_then(|id| {
                marmot_forensics::v5::EngineMessageRef::from_message_id(id.as_slice()).ok()
            });
        let observation = self
            .runtime_telemetry
            .as_ref()
            .map(|t| t.observe(RuntimeOp::ProjectionCheckpoint));
        let audit_updates = self
            .audit_v5_probe
            .as_ref()
            .map(|probe| {
                probe.pending_updates(&self.state.groups, &self.pending_group_projection_updates)
            })
            .unwrap_or_default();
        let welcome_update_count = audit_updates.len();
        // A Welcome-owned checkpoint can also carry a separately received
        // application ack. Suppress the generic row only when its sole ack
        // identifies the Welcome that owns one of these group projections.
        let only_welcome_ack = self.pending_application_event_acks.iter().all(|ack| {
            let ack_hex = hex::encode(ack.as_slice());
            self.state.groups.iter().any(|group| {
                self.pending_group_projection_updates
                    .contains(&group.group_id_hex)
                    && group.via_welcome_message_id_hex.as_deref() == Some(ack_hex.as_str())
            })
        });
        // This fault exists only in unit-test binaries and occurs before any
        // projection checkpoint write; the engine's join is already committed.
        #[cfg(test)]
        let audit_fail_before_commit = !audit_updates.is_empty()
            && self
                .audit_v5_probe
                .as_mut()
                .is_some_and(|probe| probe.reject_checkpoints);
        #[cfg(not(test))]
        let audit_fail_before_commit = false;
        let mut known_not_committed = audit_fail_before_commit;
        // Sample the durable foreign app write epoch before the save and again
        // after it commits: any write to app-projection / chat-list tables by
        // another connection or external process before or during the save
        // advances the epoch and invalidates the warmed chat list, while our
        // own app connection's writes and protocol-only engine commits leave
        // it unchanged (mdk#2923, mdk#4517).
        let pre_save_commit_version = storage
            .as_ref()
            .ok()
            .and_then(|storage| storage.app_storage().foreign_app_write_epoch());
        let result = (|| {
            #[cfg(test)]
            if audit_fail_before_commit {
                return Err(AppError::BlockingTask(
                    "injected v5 probe checkpoint failure".into(),
                ));
            }
            let seen_events = match synchronized_seen_events.take().unwrap_or_else(|| {
                self.transport_receipts()
                    .map(|receipts| receipts.pending_seen_events())
            }) {
                Ok(seen_events) => seen_events,
                Err(error) => {
                    // This failed before either projection save entry point.
                    // The checkpoint itself therefore did not commit.
                    known_not_committed = true;
                    return Err(error);
                }
            };
            let frontiers_to_clear = self
                .pending_local_group_deletion_frontier_clears
                .iter()
                .map(|(group_id_hex, frontier)| (group_id_hex.clone(), *frontier))
                .collect::<Vec<_>>();
            let application_event_ids_to_ack = self
                .pending_application_event_acks
                .iter()
                .cloned()
                .collect::<Vec<_>>();
            let delta = AccountState {
                label: self.state.label.clone(),
                seen_events,
                last_transport_timestamp: self.checkpointed_transport_timestamp,
                groups: self
                    .state
                    .groups
                    .iter()
                    .filter(|group| {
                        self.pending_group_projection_updates
                            .contains(&group.group_id_hex)
                    })
                    .cloned()
                    .collect(),
            };
            let local_account_id_hex = hex::encode(self.adapter.account_id().as_slice());
            let created_chat_list_row = if let Some(group_id_hex) = created_group_id_hex {
                Some(
                    self.app
                        .save_state_delta_and_refresh_created_chat_list_row(
                            &delta,
                            &frontiers_to_clear,
                            &application_event_ids_to_ack,
                            &local_account_id_hex,
                            group_id_hex,
                        )?,
                )
            } else {
                self.app
                .save_state_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
                    &delta,
                    &frontiers_to_clear,
                    &application_event_ids_to_ack,
                    Some(&local_account_id_hex),
                )?;
                None
            };
            self.saved_transport_timestamp = self.checkpointed_transport_timestamp;
            self.pending_seen_event_count = 0;
            self.pending_group_projection_updates.clear();
            self.pending_local_group_deletion_frontier_clears.clear();
            self.pending_application_event_acks.clear();
            Ok(created_chat_list_row)
        })();
        if let Some(observation) = observation {
            observation.finish_app(&result);
        }
        #[cfg(test)]
        if let Some(hook) = self.test_after_checkpoint_save.take() {
            if let Ok(account_storage) = storage.as_ref() {
                use cgka_traits::storage::StorageProvider as _;
                account_storage.after_commit(Box::new(hook));
            } else {
                hook();
            }
        }
        if result.is_ok() {
            // Delta and created-row saves refresh only their touched group rows
            // (zero rows when `delta.groups` is empty) so they never force a
            // full-account chat-list rebuild on every checkpoint (mdk#4517).
            // Compare both pre- and post-save `foreign_app_write_epoch` samples
            // so any foreign app write before OR during the save invalidates
            // the warmed list, while our own writes and protocol-only engine
            // commits leave the epoch unchanged.
            if changed_groups != 0 || created_group_id_hex.is_some() {
                if storage.as_ref().is_ok_and(|account| {
                    account.app_storage().is_current_thread_transaction_owner()
                }) {
                    // `stitch_reinit_continuity_after_commit` acquires `prune_commit.write()`;
                    // defer until the outermost `with_app_storage_tx` releases SQLite so we
                    // never invert the `prune_commit` -> SQLite lock order.
                    self.pending_reinit_stitch_after_commit = true;
                } else {
                    let stitched = self.stitch_reinit_continuity_after_commit();
                    self.pending_projection_updates.extend(stitched);
                }
            }
            let post_save_commit_version = storage
                .as_ref()
                .ok()
                .and_then(|storage| storage.app_storage().foreign_app_write_epoch());
            if pre_save_commit_version.is_none()
                || post_save_commit_version.is_none()
                || self.observed_commit_version != pre_save_commit_version
                || post_save_commit_version != pre_save_commit_version
            {
                self.app.invalidate_chat_list_projection(&self.state.label);
            }
            self.observed_commit_version = post_save_commit_version;
        }
        if let Some(probe) = &mut self.audit_v5_probe {
            probe.finish_checkpoint(audit_updates, result.is_ok(), audit_fail_before_commit);
        }
        self.flush_live_v5_events();
        let welcome_only_checkpoint = result.is_ok()
            && changed_groups != 0
            && welcome_update_count == changed_groups
            && pending_acks <= 1
            && only_welcome_ack
            && pending_inputs <= 1
            && pending_frontiers == 0
            && created_group_id_hex.is_none();
        let has_checkpoint_work = changed_groups != 0
            || pending_inputs != 0
            || pending_acks != 0
            || pending_frontiers != 0
            || created_group_id_hex.is_some();
        // A committed save of seen inputs alone changed nothing an analyzer
        // follows. Every ignored relay replay ends in one, so recording it
        // would add a row per replayed message (mdk#3300). A failed save keeps
        // its row.
        let inputs_only_checkpoint = result.is_ok()
            && changed_groups == 0
            && pending_acks == 0
            && pending_frontiers == 0
            && created_group_id_hex.is_none();
        if has_checkpoint_work && !welcome_only_checkpoint && !inputs_only_checkpoint {
            self.record_v5_app_checkpoint(super::audit_v5_app_update::CheckpointObservation {
                message_ref,
                changed_groups,
                pending_inputs,
                pending_acks,
                pending_frontiers,
                created_row: created_group_id_hex.is_some(),
                error: result.as_ref().err(),
                elapsed: checkpoint_started.elapsed(),
                known_not_committed,
                // The injected checkpoint rejection has a known transaction
                // seam. A receipt setup failure is before that seam, and a
                // storage error can be uncertain; neither proves a stage.
                failure_stage: if audit_fail_before_commit {
                    marmot_forensics::v5::AppUpdateFailureStage::Transaction
                } else {
                    marmot_forensics::v5::AppUpdateFailureStage::Unknown
                },
            });
        }
        result
    }

    /// A skipped checkpoint still invalidates the chat list when another
    /// connection or external process wrote to an app-projection / chat-list
    /// table since the last checkpoint: the save it replaces marked the list
    /// stale, and that was how a change another runtime made, such as archiving
    /// a chat, reached this runtime's warmed list. The first skip after open,
    /// or after a closed/failed read, has no version to compare and invalidates
    /// too. Protocol-only engine commits leave `foreign_app_write_epoch`
    /// unchanged so ordinary sync traffic does not force full chat-list
    /// rebuilds (mdk#2923, mdk#4517).
    fn invalidate_chat_list_after_foreign_commit(
        &mut self,
        storage: Option<storage_sqlite::SqliteAccountStorage>,
    ) {
        let version = storage.and_then(|storage| storage.app_storage().foreign_app_write_epoch());
        // An unknown previous version, the first skip after open or after a
        // failed read, cannot rule out a foreign commit before it, so it
        // invalidates too: at most one extra rebuild per open.
        let invalidate = version.is_none() || self.observed_commit_version != version;
        if invalidate {
            self.app.invalidate_chat_list_projection(&self.state.label);
        }
        self.observed_commit_version = version;
        // Zero-duration counts: how often a skip still costs a chat-list
        // rebuild tells whether something commits on idle ticks.
        if let Some(telemetry) = self.runtime_telemetry.as_ref() {
            telemetry.record_runtime(
                if invalidate {
                    RuntimeOp::ProjectionCheckpointSkippedInvalidated
                } else {
                    RuntimeOp::ProjectionCheckpointSkipped
                },
                std::time::Duration::ZERO,
                TelemetryOutcome::Success,
            );
        }
    }

    /// Withdraw app rows when the engine actually discarded this device's queue.
    /// Later restoration never resurrects work purged by an earlier termination.
    fn invalidate_terminal_pending_sends(
        &self,
        event: &cgka_traits::engine::GroupEvent,
        summary: &mut SyncSummary,
        cleanup: &mut Option<Option<storage_sqlite::TimelineProjectionUpdate>>,
    ) -> Result<(), AppError> {
        let group_id = match event {
            cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated { group_id, .. }
            | cgka_traits::engine::GroupEvent::GroupStateChanged {
                group_id,
                change:
                    cgka_traits::engine::GroupStateChange::GroupDisbanded
                    | cgka_traits::engine::GroupStateChange::GroupReinitialized { .. },
                ..
            } => group_id,
            _ => return Ok(()),
        };
        // Storage invalidation commits before chat-list enrichment. Preserve
        // its exact update across conversion failures rather than sweeping
        // newer sends (or losing the original notification on an empty retry).
        if cleanup.is_none() {
            *cleanup = Some(
                self.app
                    .account_storage(&self.state.label)?
                    .app_storage()
                    .invalidate_pending_sent_app_events_for_group(
                        &hex::encode(group_id.as_slice()),
                        crate::LOCAL_PUBLISH_FAILED_REASON,
                    )?,
            );
        }
        if let Some(Some(update)) = cleanup {
            summary.projection_updates.push(
                self.app
                    .app_projection_update(&self.state.label, update.clone())?,
            );
        }
        Ok(())
    }

    /// The durable app-projection effects one observed [`GroupEvent`] implies,
    /// beyond the in-memory state [`observe_event`] maintains.
    ///
    /// Every seam that observes engine events runs this: live delivery and
    /// send-applied effects through [`Self::observe_account_device_effects`],
    /// and session-history replay through
    /// [`Self::observe_drained_session_events`]. Those seams legitimately differ
    /// in how they build a group projection and in what recovery evidence they
    /// arm, but not in what an event means for the timeline, for membership, or
    /// for a terminal group's notification destinations — so that part lives
    /// here once. It used to be copied into the live seam only, which is how a
    /// crash-replayed departure kept a departed member's push records and left
    /// the account unread aggregate stale.
    ///
    /// Retained batches track completed projection phases. This matters for
    /// group-wide pending-send cleanup: replaying a completed termination after
    /// restoration could otherwise invalidate sends accepted in the meantime.
    /// Hydration and crash replay separately reconcile durable terminal state.
    ///
    /// Returns whether the event forces a transport-route refresh.
    pub(crate) fn observe_event_projection_effects(
        &mut self,
        event: &cgka_traits::engine::GroupEvent,
        summary: &mut SyncSummary,
    ) -> Result<bool, AppError> {
        let reinit_origin = self.reinit_origin_for_event(event)?;
        let mut scrub_groups = Vec::new();
        let dirty = self.observe_event_projection_effects_with_cleanup(
            event,
            summary,
            &mut None,
            reinit_origin.as_ref(),
            &mut scrub_groups,
        )?;
        for group_id in scrub_groups {
            self.scrub_settled_deleted_app_events_best_effort(&group_id);
        }
        Ok(dirty)
    }

    fn observe_event_projection_effects_with_cleanup(
        &mut self,
        event: &cgka_traits::engine::GroupEvent,
        summary: &mut SyncSummary,
        cleanup: &mut Option<Option<storage_sqlite::TimelineProjectionUpdate>>,
        reinit_origin: Option<&super::projection::VerifiedReInitOrigin>,
        scrub_groups: &mut Vec<GroupId>,
    ) -> Result<bool, AppError> {
        let mut routes_dirty = false;
        // Timeline invalidation dispatch: `AppMessageInvalidated` withdraws
        // the delivered source row; `GroupStateInvalidated` withdraws every
        // kind-1210 system row stamped with the superseded commit's
        // `origin_commit_id`. The engine pairs `GroupStateInvalidated`
        // with the commit-rollback seam (`CommitRolledBack` on the
        // stored-convergence path), so that event no longer triggers
        // tombstoning here — the explicit withdrawal event is the single
        // authoritative signal and one rollback produces exactly one
        // projection update.
        if let Some(projection_update) = self
            .app
            .projection_update_for_invalidation_event(&self.state.label, event)?
        {
            summary.projection_updates.push(projection_update);
        }
        if let cgka_traits::engine::GroupEvent::GroupStateRevalidated { group_id, .. } = event
            && let Some(projection_update) = self.app.revalidate_timeline_sent_messages(
                &self.state.label,
                &hex::encode(group_id.as_slice()),
            )?
        {
            summary.projection_updates.push(projection_update);
        }
        match event {
            cgka_traits::engine::GroupEvent::GroupMemberLeavesRemoved {
                group_id,
                leaves,
                departed_members,
                ..
            } => {
                self.app.remove_group_push_tokens_for_leaves(
                    &self.state.label,
                    &hex::encode(group_id.as_slice()),
                    leaves,
                    departed_members,
                )?;
                let leaves = leaves
                    .iter()
                    .map(|leaf| leaf.leaf_index)
                    .collect::<Vec<_>>();
                self.forget_push_repair_leaves(group_id, &leaves);
            }
            cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated {
                group_id,
                voluntary,
            } => {
                let group_id_hex = hex::encode(group_id.as_slice());
                let existing = self
                    .app
                    .stored_group_self_membership(&self.state.label, &group_id_hex)?;
                let membership = if *voluntary || existing == Some(SelfMembership::Left) {
                    SelfMembership::Left
                } else if self.account_keeps_a_leaf(group_id)? {
                    SelfMembership::DeviceRemoved
                } else {
                    SelfMembership::Removed
                };
                self.app
                    .set_group_self_membership(&self.state.label, &group_id_hex, membership)?;
                self.forget_push_gossip_memory_for_group(group_id);
                if let Some(group) = self.state.groups.get_hex_mut(&group_id_hex) {
                    group.self_membership = membership;
                }
                self.mark_group_projection_dirty(group_id);
                // A terminated copy cannot publish a new removal rumor.
                // Voluntary leave drains it while MLS is active; peers use
                // their own authenticated leaf-departure effect for cleanup.
                // Native leaf-departure effects own token cleanup. A local
                // termination alone says nothing about surviving peer leaves.
                routes_dirty = true;
            }
            // Engine restoration respects independent deletion and leave intent.
            cgka_traits::engine::GroupEvent::LocalGroupCopyRestored { group_id }
                if !self.has_local_group_deletion_frontier(group_id)?
                    && !self
                        .runtime
                        .leave_in_progress(group_id)
                        .map_err(marmot_session::SessionError::from)? =>
            {
                routes_dirty |= self.restore_canonical_self_membership(group_id)?;
                if self.is_post_join_projected(group_id) {
                    self.wake_post_join_if_newly_projected(group_id);
                }
                self.cleanup_stale_push_v2_tokens_best_effort(group_id);
            }
            _ => {}
        }
        // Every canonical branch application: a new tip, or a same-height
        // branch switch, which rolls back the losing commits without moving
        // the epoch. Either can withdraw a removal and restore a binding.
        if let cgka_traits::engine::GroupEvent::EpochChanged { group_id, .. }
        | cgka_traits::engine::GroupEvent::CommitRolledBack { group_id, .. } = event
        {
            self.cleanup_stale_push_v2_tokens_best_effort(group_id);
            owe_settled_scrub(scrub_groups, group_id);
        }
        if let cgka_traits::engine::GroupEvent::GroupStateChanged {
            group_id, change, ..
        } = event
        {
            match change {
                cgka_traits::engine::GroupStateChange::GroupDisbanded => {
                    routes_dirty = true;
                    let group_id_hex = hex::encode(group_id.as_slice());
                    // Terminal groups never advertise notification destinations
                    // again. Queue the current registration's removal and discard
                    // every cached peer token immediately; publishing the removal
                    // rumor remains restart-safe in the normal outbox.
                    let _ = self.queue_current_push_registration_removal_for_group(group_id);
                    let _ = self.app.remove_stale_group_push_tokens(
                        &self.state.label,
                        &group_id_hex,
                        &[],
                    );
                    owe_settled_scrub(scrub_groups, group_id);
                }
                cgka_traits::engine::GroupStateChange::GroupReinitialized { .. } => {
                    routes_dirty = true;
                    self.retire_reinitialized_group_push_and_state(group_id)?;
                    owe_settled_scrub(scrub_groups, group_id);
                    self.wake_held_external_ratchet_tree_welcomes()?;
                }
                _ => {}
            }
        }
        if let Some(origin) = reinit_origin {
            let retire = match event {
                cgka_traits::engine::GroupEvent::GroupCreated { group_id } => {
                    *group_id == origin.edge.successor_group_id
                }
                cgka_traits::engine::GroupEvent::GroupJoined { group_id, .. } => {
                    *group_id == origin.edge.successor_group_id && origin.welcome_verified
                }
                _ => false,
            };
            if retire {
                self.retire_reinitialized_group_push_and_state(&origin.edge.predecessor_group_id)?;
            }
        }
        if let Some(group_id) = super::push::member_add_group(event) {
            self.queue_push_registration_share_after_member_added(group_id)?;
        }
        self.note_own_member_add(event);
        self.invalidate_terminal_pending_sends(event, summary, cleanup)?;
        if let Some(group_id) = self_arrival_group(event) {
            routes_dirty |= self.restore_joined_self_membership(event, group_id, summary)?;
            if matches!(event, cgka_traits::engine::GroupEvent::GroupJoined { .. }) {
                self.forget_push_gossip_memory_for_group(group_id);
            }
            self.cleanup_stale_push_v2_tokens_best_effort(group_id);
        }
        Ok(routes_dirty)
    }

    /// Whether this device's copy of the group is removed while the account
    /// still has a leaf in it: a removal of this device alone, which is not a
    /// removal of the account from the group (mdk#2628 D62). A removed copy
    /// keeps the members the removal left.
    pub(crate) fn account_keeps_a_leaf(&self, group_id: &GroupId) -> Result<bool, AppError> {
        let record = self.runtime.group_record(group_id)?;
        let self_id = self.runtime.self_id();
        Ok(record.removed && record.members.iter().any(|member| member.id == self_id))
    }

    /// Restore departed projections from canonical local-device state, without a timeline invitation.
    /// An outstanding local leave remains a departure intent even before its proposal merges.
    pub(crate) fn reconcile_canonical_self_membership(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        if !self
            .app
            .stored_group_self_membership(&self.state.label, &group_id_hex)?
            .is_some_and(SelfMembership::departed)
            || self.runtime.group_record(group_id)?.is_terminal()
            || self.has_local_group_deletion_frontier(group_id)?
            || self
                .runtime
                .leave_in_progress(group_id)
                .map_err(marmot_session::SessionError::from)?
        {
            return Ok(false);
        }
        if self
            .runtime
            .canonical_group_membership(group_id)?
            .local_leaf_active
        {
            self.commit_canonical_self_membership(group_id)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Canonical restoration repairs membership while preserving local archive intent.
    fn restore_canonical_self_membership(&mut self, group_id: &GroupId) -> Result<bool, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let departed = self
            .app
            .stored_group_self_membership(&self.state.label, &group_id_hex)?
            .is_some_and(SelfMembership::departed);
        if !departed {
            return Ok(false);
        }
        self.commit_canonical_self_membership(group_id)?;
        Ok(true)
    }

    /// Commit an already-validated departed-to-active transition without another read.
    fn commit_canonical_self_membership(&mut self, group_id: &GroupId) -> Result<(), AppError> {
        self.app.set_group_self_membership(
            &self.state.label,
            &hex::encode(group_id.as_slice()),
            SelfMembership::Member,
        )?;
        self.finish_membership_restoration(group_id);
        Ok(())
    }

    /// An explicit create/Welcome arrival also clears the departed copy's archive flag.
    ///
    /// Another member's Welcome back into a chat the account was removed from
    /// or left also records that member's add of the account, the row the
    /// adder's own copy shows. It commits with the restore, so a replayed
    /// Welcome, which finds the account a member again, adds no second row.
    fn restore_joined_self_membership(
        &mut self,
        event: &cgka_traits::engine::GroupEvent,
        group_id: &GroupId,
        summary: &mut SyncSummary,
    ) -> Result<bool, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let self_id = self.runtime.self_id();
        let storage = self.app.account_storage(&self.state.label)?;
        let (restored, readded) =
            cgka_traits::StorageProvider::with_transaction(&storage, |storage| {
                // A sibling's Welcome (this account's own) names no adder at
                // the epoch the add happened, so it records none. A Welcome
                // cannot tell an account add from a later add of another of
                // its devices: a device invited directly after its sibling
                // rejoined also records the add, at its own epoch.
                let readded = match event {
                    cgka_traits::engine::GroupEvent::GroupJoined {
                        welcomer: Some(welcomer),
                        ..
                    } if *welcomer != self_id
                        && matches!(
                            storage.app_storage().group_self_membership(&group_id_hex)?,
                            Some(SelfMembership::Removed | SelfMembership::Left)
                        ) =>
                    {
                        self.record_readded_system_row(storage, group_id, welcomer, &self_id)?
                    }
                    _ => None,
                };
                let restored = storage
                    .app_storage()
                    .restore_group_self_membership(&group_id_hex)?;
                Ok::<_, AppError>((restored, readded))
            })?;
        summary.projection_updates.extend(readded);
        if restored {
            if let Some(group) = self.state.groups.get_hex_mut(&group_id_hex) {
                group.archived = false;
            }
            self.finish_membership_restoration(group_id);
        }
        Ok(restored)
    }

    /// The kind-1210 row for `welcomer` adding this account at the epoch the
    /// joined copy starts at, the epoch the adder's row names, shown at the
    /// Welcome's authenticated creation time when known (or the local observation
    /// time for `kind 442` PQ Welcomes, whose outer rumor timestamp is
    /// randomized and whose `local_copy_welcome_created_at` holds only a lower
    /// bound from KeyPackage wrap-key creation). None when the engine holds no
    /// record of that epoch.
    fn record_readded_system_row(
        &self,
        storage: &storage_sqlite::SqliteAccountStorage,
        group_id: &GroupId,
        welcomer: &cgka_traits::MemberId,
        self_id: &cgka_traits::MemberId,
    ) -> Result<Option<crate::AppProjectionUpdate>, AppError> {
        let group = match cgka_traits::storage::GroupStorage::get_group(storage, group_id) {
            Ok(group) if group.local_copy_install_epoch.0 != 0 => group,
            Ok(_) | Err(cgka_traits::StorageError::NotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let epoch = group.local_copy_install_epoch;
        let received_at = self.wall_now_seconds();
        let recorded_at = group
            .exact_welcome_created_at()
            .map_or(received_at, |created_at| created_at.0);
        let Ok(projection) = super::projection::build_group_system_projection(
            group_id,
            epoch.0,
            Some(welcomer),
            &cgka_traits::engine::GroupStateChange::MemberAdded {
                member: self_id.clone(),
            },
            recorded_at,
            None,
        ) else {
            return Ok(None);
        };
        self.app
            .record_account_app_event_at(&self.state.label, &projection, received_at)
            .map(Some)
    }

    /// Keep the worker's next save consistent with the durable membership write.
    fn finish_membership_restoration(&mut self, group_id: &GroupId) {
        let group_id_hex = hex::encode(group_id.as_slice());
        if let Some(group) = self.state.groups.get_hex_mut(&group_id_hex) {
            group.self_membership = SelfMembership::Member;
        }
        self.mark_group_projection_dirty(group_id);
        // The durable restore already changed what the chat-list row shows:
        // rebuild it on the next read instead of after the next save.
        self.app.invalidate_chat_list_projection(&self.state.label);
    }

    fn display_names_for_events(
        &self,
        events: &[cgka_traits::engine::GroupEvent],
    ) -> HashMap<String, String> {
        let senders = events
            .iter()
            .filter_map(|event| match event {
                cgka_traits::engine::GroupEvent::MessageReceived { sender, .. } => {
                    Some(hex::encode(sender.as_slice()))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        // Enrichment must not discard effects the engine already consumed.
        match self.app.directory().display_names_for_account_ids(&senders) {
            Ok(names) => names,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "display_names_for_events",
                    error_kind = error.privacy_safe_kind(),
                    "projecting events without display names",
                );
                HashMap::new()
            }
        }
    }

    /// Fence fresh observations behind retained batches and transfer their
    /// committed notifications into the caller's summary before newer deltas.
    #[cfg(test)]
    pub(crate) async fn observe_account_device_effects(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
        summary: &mut SyncSummary,
        source_message_id_hex: &str,
        source_received_at: u64,
    ) -> Result<bool, AppError> {
        self.prepend_pending_applied_summary(summary);
        if let Err(error) = self.retry_applied_effect_projections(summary).await {
            self.retain_effect_projection(
                effects,
                source_message_id_hex,
                source_received_at,
                false,
            );
            return Err(error);
        }
        self.retain_effect_projection(effects, source_message_id_hex, source_received_at, false);
        let started = Instant::now();
        let result = self.retry_applied_effect_projections(summary).await;
        if let Err(error) = &result {
            self.record_v5_event_projection_failure(&effects.events, error, started.elapsed());
        }
        result
    }

    fn project_retained_events(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
        summary: &mut SyncSummary,
        source_message_id_hex: Option<&str>,
        source_received_at: u64,
        progress: &mut EffectProjectionProgress,
        deferred_retention_prunes: Option<&mut Vec<GroupId>>,
    ) -> Result<bool, AppError> {
        // A crash or batch failure can interrupt live projection after the
        // engine drains a disband. During hydration, `restore_disband_tombstone`
        // replays the stored group's `GroupDisbanded` once. Drained batches
        // must run the same terminal sweep as live batches in
        // `observe_event_projection_effects`. At account open,
        // `sweep_terminal_groups_from_guards` reconciles the durable writes
        // that cannot depend on that one replay.
        let drained = source_message_id_hex.is_none();
        let display_names = self.display_names_for_events(&effects.events);
        if progress.frontiers.is_none() {
            progress.frontiers = Some(self.local_group_deletion_frontiers_at_batch_start(effects)?);
        }
        let local_group_deletion_frontiers =
            progress.frontiers.as_ref().expect("captured frontier");
        progress
            .events
            .resize_with(effects.events.len(), EventProjectionProgress::default);
        for (event, event_progress) in effects.events.iter().zip(&mut progress.events) {
            if event_progress.completed {
                continue;
            }
            if defer_event_projection(
                event,
                &progress.deferred_groups,
                event_progress.projected,
                summary,
                |group_id| self.host_may_see_group(group_id),
            ) {
                event_progress.completed = true;
                continue;
            }
            // A replayed application event has no outer relay envelope, but its
            // durable engine outbox key is stable and unique. Use that key as
            // the synthetic source so a crash can replay several pending
            // events in one drain without colliding on an empty source id.
            let event_source =
                event_source_message_id_hex(event, source_message_id_hex.unwrap_or_default());
            // Effects identify authenticated content, not its enclosing relay
            // event. Even a single event can have been released by a later
            // envelope. Skip the optional skew diagnostic without an explicit
            // origin mapping; never read fallible storage just to emit a warning.
            let event_outer_transport_at = None;
            let group_id = event_group_id(event);
            let batch_start_frontier = local_group_deletion_frontiers
                .get(&hex::encode(group_id.as_slice()))
                .copied();
            let crosses_frontier = if let Some(crosses) = event_progress.crosses_frontier {
                crosses
            } else {
                match batch_start_frontier {
                    Some(frontier) => self.local_deleted_group_event_crosses_frontier(
                        event,
                        frontier,
                        &event_source,
                        source_received_at,
                    )?,
                    None => false,
                }
            };
            event_progress.crosses_frontier = Some(crosses_frontier);
            if !event_progress.projected {
                let mut event_summary = SyncSummary::default();
                if !crosses_frontier
                    && let Some(changed) =
                        self.suppress_local_deleted_group_event(event, batch_start_frontier)?
                {
                    progress.routes_dirty |= changed;
                    self.prepare_pending_application_event_ack(event);
                    event_progress.completed = true;
                    continue;
                }
                let before = self.state.groups.len();
                let was_projected = self.state.groups.contains(group_id);
                let plain_message = plain_message_on_mirrored_group(
                    event,
                    &self.state.groups,
                    &self.stale_projection_groups,
                );
                let previous_group = (!plain_message)
                    .then(|| self.state_group_record(group_id))
                    .flatten();
                let group_metadata = self.runtime.group_record(group_id).ok();
                // A Welcome and terminal commit can be released together before
                // this app has ever projected the group. There are no retained
                // display components to load, and terminal MLS state is gone.
                let terminal_without_projection = !drained
                    && group_metadata.as_ref().is_some_and(|group| {
                        group.disbanded.is_some() || group.reinitialized.is_some()
                    })
                    && previous_group.is_none()
                    && self
                        .app
                        .exact_group(&self.state.label, &hex::encode(group_id.as_slice()))?
                        .is_none();
                let group_projection = if terminal_without_projection || plain_message {
                    None
                } else if drained || self.skips_quarantined_group_reads(group_id) {
                    // A quarantined group's components are unreadable until it
                    // rehydrates. A strict read would retain this batch at the
                    // head of the account queue and stall every receive.
                    self.event_group_projection_best_effort(group_id, group_metadata.as_ref())
                } else {
                    Some(self.event_group_projection(group_id, group_metadata.as_ref())?)
                };
                let projection_started = drained.then(Instant::now);
                let observed_message = observe_event(
                    &mut self.state,
                    &display_names,
                    &mut event_summary,
                    event,
                    group_projection.as_ref(),
                    &event_source,
                    source_received_at,
                    event_outer_transport_at,
                    self.app.allow_loopback_blob_endpoints(),
                );
                if !was_projected && self.state.groups.contains(group_id) {
                    self.wake_post_join_if_newly_projected(group_id);
                }
                // A mirrored group whose projection failed (or whose admin
                // policy lookup was incomplete, including on initial join)
                // keeps taking the full projection, its messages included,
                // until one succeeds and refreshes its record (mdk#3805).
                if !plain_message && self.state.groups.contains(group_id) {
                    if group_projection
                        .as_ref()
                        .is_some_and(|projection| !projection.admin_policy_incomplete)
                    {
                        self.stale_projection_groups.remove(group_id);
                    } else {
                        self.stale_projection_groups.insert(group_id.clone());
                    }
                }
                if let Some(message) = observed_message {
                    self.project_received_message_unpruned(
                        message,
                        event_sender_leaf(event),
                        event_encrypted_media_secret(event),
                        group_metadata.as_ref(),
                        &mut event_summary,
                        &mut progress.retention_prunes,
                        &mut progress.scrub_groups,
                    )
                    .inspect_err(|error| {
                        if let Some(started) = projection_started {
                            self.record_v5_event_projection_failure(
                                std::slice::from_ref(event),
                                error,
                                started.elapsed(),
                            );
                        }
                    })?;
                }
                match event {
                    cgka_traits::engine::GroupEvent::GroupJoined {
                        group_id,
                        via_welcome,
                        forwarded,
                        ..
                    } => self.note_invitation_admission(group_id, Some(via_welcome), forwarded)?,
                    cgka_traits::engine::GroupEvent::GroupCreated { group_id } => {
                        self.note_invitation_admission(group_id, None, &Default::default())?
                    }
                    _ => {}
                }
                let reinit_origin = self.reinit_origin_for_event(event)?;
                self.apply_reinit_auto_accept_if_eligible(
                    event,
                    previous_group.as_ref(),
                    reinit_origin.as_ref(),
                )?;
                let updated_group = (!plain_message)
                    .then(|| self.state_group_record(group_id))
                    .flatten();
                if previous_group != updated_group {
                    self.mark_group_projection_dirty(group_id);
                }
                self.audit_observed_group_event(
                    event,
                    previous_group.as_ref(),
                    updated_group.as_ref(),
                    &event_source,
                );
                if previous_group != updated_group
                    && let Some(probe) = &mut self.audit_v5_probe
                    && (cfg!(test) || (!drained && self.audit.records_v5()))
                {
                    use marmot_forensics::v5::UpdateCause;
                    probe.projected(
                        event,
                        if drained {
                            UpdateCause::RetainedEventReplay
                        } else {
                            UpdateCause::WelcomeJoin
                        },
                    );
                }
                progress.routes_dirty |= self
                    .observe_event_projection_effects_with_cleanup(
                        event,
                        &mut event_summary,
                        &mut event_progress.terminal_cleanup,
                        reinit_origin.as_ref(),
                        &mut progress.scrub_groups,
                    )
                    .inspect_err(|error| {
                        if let Some(started) = projection_started {
                            self.record_v5_event_projection_failure(
                                std::slice::from_ref(event),
                                error,
                                started.elapsed(),
                            );
                        }
                    })?;
                if self.state.groups.len() != before {
                    progress.routes_dirty = true;
                    // A group gone from the mirror owes no projection repair.
                    let groups = &self.state.groups;
                    self.stale_projection_groups
                        .retain(|group_id| groups.contains(group_id));
                }
                summary.merge(event_summary);
                event_progress.projected = true;
            }
            let can_ack_application_event = if crosses_frontier {
                self.prepare_local_group_deletion_frontier_clear(
                    event,
                    batch_start_frontier.expect("crossing event has a frontier"),
                )?
            } else {
                true
            };
            if can_ack_application_event {
                self.prepare_pending_application_event_ack(event);
                if !drained
                    && cfg!(feature = "test-policy-overrides")
                    && self
                        .app
                        .inner
                        .config
                        .dev_fail_ingest_after_application_event_ack
                {
                    return Err(AppError::BlockingTask(
                        "injected failure after application-event acknowledgement".to_owned(),
                    ));
                }
            }
            event_progress.completed = true;
        }
        // Each group the batch recorded messages for prunes its expired
        // plaintext once, after the last of them (mdk#3805). A failed prune
        // keeps the rest owed to the batch's retry. When running inside a
        // batched `app_storage` transaction, defer secure-delete pruning until
        // right after commit so `PRAGMA secure_delete = ON` + WAL truncation
        // run outside any enclosing transaction.
        if !drained && let Some(deferred) = deferred_retention_prunes {
            while let Some(group_id) = progress.retention_prunes.pop() {
                owe_retention_prune(deferred, &group_id);
            }
        } else {
            while let Some(group_id) = progress.retention_prunes.last().cloned() {
                self.prune_plaintext_retention_for_group(&group_id)?;
                progress.retention_prunes.pop();
            }
        }
        if !progress.terminal_frontiers_cleared {
            self.clear_terminal_local_group_deletion_frontiers(effects)?;
            progress.terminal_frontiers_cleared = true;
        }
        // Both paths write kind-1210 system rows for authenticated changes.
        // Drained events have no envelope, so `source_received_at` records
        // when the drain observed them.
        // The row id is derived from the change and its epoch, never from the
        // stamp, so a crash that replays the batch re-upserts the same row.
        self.try_project_group_system_rows(
            &effects.events,
            source_received_at,
            &mut summary.projection_updates,
            &mut progress.system_row_cursor,
        )?;
        Ok(!drained && progress.routes_dirty)
    }

    /// Advance the persisted transport cursor from an inbound message unless
    /// this runtime was constructed with
    /// [`CursorPersistence::Frozen`](crate::CursorPersistence), in which case
    /// this is a no-op, or the account route has already recorded a queue
    /// omission whose marker/control record is still in flight.
    ///
    /// `timestamp` is the sender-controlled Nostr `created_at` of the outer
    /// kind-445 event and is never validated upstream. The cursor is a
    /// monotonic-max, persisted value that becomes a relay-level `since` filter
    /// on subscription rebuild and account open, so an unbounded far-future
    /// value would push `since` into the future and silently halt all message
    /// reception across restarts (mdk#182). Clamp the advance to local
    /// wall-clock plus a bounded skew so a hostile or clock-skewed sender can
    /// move the cursor no further than `now + TRANSPORT_CURSOR_MAX_FUTURE_SKEW`.
    fn remember_transport_cursor(&mut self, timestamp: u64) {
        if self.adapter.pending_delivery_overflow().is_some() {
            return;
        }
        self.state.last_transport_timestamp = next_transport_cursor(
            self.app.cursor_persistence(),
            self.state.last_transport_timestamp,
            timestamp,
            self.wall_now_seconds(),
            TRANSPORT_CURSOR_MAX_FUTURE_SKEW.as_secs(),
        );
    }
}

/// Apply the runtime's [`CursorPersistence`] policy to a candidate inbound
/// timestamp: the policy seam behind `remember_transport_cursor`.
///
/// Under [`CursorPersistence::Frozen`] (the wake-collection posture — see the
/// enum docs in `config.rs` for the full semantics) the cursor is returned
/// unchanged, `None` included: the pass still ingests, decrypts, and projects
/// everything, but the durable `since` floor never ratchets, so `save_state`
/// writes back the loaded value and the storage-side clamp-then-max merge
/// keeps a concurrent `Advance` runtime's progress intact. Deliberate
/// consequences visible in the forensic audit rows: a frozen pass's
/// `sync_drain` records `cursor_before == cursor_after`, and its
/// `subscription_rebuild` rows keep recording the loaded floor — exactly the
/// evidence that a wake pass did not move the floor.
///
/// Under [`CursorPersistence::Advance`] this delegates to
/// [`clamped_transport_cursor`] unchanged.
fn next_transport_cursor(
    policy: crate::CursorPersistence,
    current: Option<u64>,
    candidate: u64,
    now: u64,
    max_future_skew_secs: u64,
) -> Option<u64> {
    match policy {
        crate::CursorPersistence::Frozen => current,
        crate::CursorPersistence::Advance => Some(clamped_transport_cursor(
            current,
            candidate,
            now,
            max_future_skew_secs,
        )),
    }
}

/// Compute the next persisted transport cursor from a candidate inbound
/// timestamp.
///
/// `candidate` is the sender-controlled Nostr `created_at` and is untrusted. It
/// is first clamped to `now + max_future_skew_secs` so a far-future value
/// cannot poison the cursor (which would push the relay `since` filter into the
/// future and silently halt message reception — mdk#182), then folded
/// into the existing monotonic-max cursor. The existing `current` is clamped
/// the same way before the max, so a cursor that was already poisoned before
/// this guard existed is *healed* back down to `now + max_future_skew_secs`
/// here instead of being preserved forever by the monotonic max. A benign
/// in-range timestamp is unaffected; the skew margin tolerates ordinary sender
/// clock drift.
///
/// The clamp itself is [`storage_sqlite::clamp_to_max_future_skew`] — the one
/// definition shared with the save-time durable-cursor merge in
/// `save_account_projection_state`, so ingest and persistence can never
/// disagree on the ceiling.
fn clamped_transport_cursor(
    current: Option<u64>,
    candidate: u64,
    now: u64,
    max_future_skew_secs: u64,
) -> u64 {
    let clamped = clamp_to_max_future_skew(candidate, now, max_future_skew_secs);
    current
        .map(|current| clamp_to_max_future_skew(current, now, max_future_skew_secs).max(clamped))
        .unwrap_or(clamped)
}

/// Only explicit device creation and Welcome admission are arrivals.
/// Adding a sibling leaf is neither an arrival nor a canonical restoration of this copy.
fn self_arrival_group(event: &cgka_traits::engine::GroupEvent) -> Option<&GroupId> {
    match event {
        cgka_traits::engine::GroupEvent::GroupJoined { group_id, .. }
        | cgka_traits::engine::GroupEvent::GroupCreated { group_id } => Some(group_id),
        _ => None,
    }
}

#[cfg(test)]
mod live_cursor_checkpoint_tests {
    use super::SyncSummary;
    use crate::tests::{
        LiveCursorFixture, inject_epoch_gap_probe, run_composed_app_runtime_test,
        run_composed_app_runtime_test_on_one_thread,
    };

    /// Queue a newer delivery ahead of an older one, as relays replay stored
    /// history newest-first, and arm the older one's ingest to fail. Returns
    /// the older probe.
    async fn queue_newest_first_with_a_failing_older(
        fixture: &mut LiveCursorFixture,
    ) -> transport_nostr_peeler::NostrTransportEvent {
        let cursor_before = fixture.cursor_before;
        let older = fixture.probe(cursor_before + 1_000, "older");
        fixture.client.fail_ingest_of = Some(fixture.delivery(older.clone()).await.message.id);
        queue_in_order(
            fixture,
            [fixture.probe(cursor_before + 4_000, "newer"), older.clone()],
        )
        .await;
        older
    }

    /// The cursor a failed ingest's checkpoint persisted still lets a
    /// restart fetch `failed`, and after a stop the account admits it when
    /// the restart's subscriptions serve it again.
    async fn a_stop_still_admits(
        fixture: LiveCursorFixture,
        failed: transport_nostr_peeler::NostrTransportEvent,
    ) {
        let persisted = fixture.persisted();
        assert_eq!(
            persisted,
            Some(failed.created_at + 120),
            "the checkpoint stops where a restart fetches the failed delivery"
        );
        let mut fixture = fixture.reopen().await;
        assert!(
            fixture
                .client
                .subscription_rebuild_since()
                .is_some_and(|since| since.0 <= failed.created_at),
            "the restart's subscriptions start at or below it"
        );
        inject_epoch_gap_probe(&fixture.app, failed.clone()).await;
        fixture.client.sync().await.unwrap();
        assert!(
            fixture
                .client
                .transport_receipts()
                .unwrap()
                .contains(&failed.id)
        );
    }

    /// Exercise ordinary queue/taken pins at the router boundary. Native group
    /// producer ordering has its own real-MLS coverage.
    async fn queue_in_order(
        fixture: &LiveCursorFixture,
        events: impl IntoIterator<Item = transport_nostr_peeler::NostrTransportEvent>,
    ) {
        let mut queued = 0;
        for event in events {
            let delivery = fixture.delivery(event).await;
            fixture
                .app
                .inner
                .relay_plane
                .route_account_delivery_for_test(delivery);
            queued += 1;
        }
        fixture.wait_for_queue_depth(queued).await;
    }

    // A nonblocking seal may defer. Retry ordinary live ingest with already-held
    // input, without settling the raised floor as a drain checkpoint would.
    async fn retry_live_cursor(
        fixture: &mut LiveCursorFixture,
        event: &transport_nostr_peeler::NostrTransportEvent,
        expected: u64,
    ) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while fixture.persisted() != Some(expected) {
                tokio::task::yield_now().await;
                let delivery = fixture.delivery(event.clone()).await;
                fixture
                    .client
                    .ingest_received_delivery(delivery)
                    .await
                    .unwrap();
            }
        })
        .await
        .expect("the unfenced live promotion becomes durable");
    }

    // A retry may persist the old cursor, but the first advance must be exact.
    // Checkpointing itself never releases an outstanding delivery pin.
    async fn retry_drain_cursor(fixture: &mut LiveCursorFixture, expected: u64) {
        let before = fixture.persisted();
        if before == Some(expected) {
            return;
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                fixture
                    .client
                    .checkpoint_sync_prefix(&mut SyncSummary::default(), false, 0)
                    .await
                    .unwrap_or_else(|_| panic!("the checkpoint saves"));
                let current = fixture.persisted();
                if current != before {
                    assert_eq!(current, Some(expected));
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the unfenced drain checkpoint becomes durable");
    }

    /// A delivery stops capping the cursor once its ingest is durable, or
    /// once it is skipped because the account already holds it, in a drain
    /// and on the live path alike, so the cursor still reaches what the
    /// account ingested.
    #[test]
    fn ingested_and_already_held_deliveries_stop_capping_the_cursor() {
        run_composed_app_runtime_test("live-cursor-releases", || async {
            let mut fixture = LiveCursorFixture::open().await;
            let cursor_before = fixture.cursor_before;
            let held = fixture.probe(cursor_before + 1_000, "held");
            queue_in_order(&fixture, [held.clone()]).await;
            fixture.ingest_next_live_delivery().await;
            retry_live_cursor(&mut fixture, &held, cursor_before + 1_000).await;
            assert_eq!(fixture.persisted(), Some(cursor_before + 1_000));

            // A drain: newest first, then an older new event, then the held
            // one served again.
            let newest = fixture.probe(cursor_before + 4_000, "newest");
            queue_in_order(
                &fixture,
                [
                    newest.clone(),
                    fixture.probe(cursor_before + 3_000, "older"),
                    held,
                ],
            )
            .await;
            fixture
                .client
                .sync_sdk_relay(None)
                .await
                .unwrap_or_else(|_| panic!("the drain completes"));
            retry_drain_cursor(&mut fixture, cursor_before + 4_000).await;
            assert_eq!(
                fixture.persisted(),
                Some(cursor_before + 4_000),
                "the checkpoint passes what the drain ingested or already held"
            );

            // Live: the newest one served again, ahead of a newer arrival.
            let live = fixture.probe(cursor_before + 5_000, "live");
            queue_in_order(&fixture, [newest, live.clone()]).await;
            fixture.ingest_next_live_delivery().await;
            retry_live_cursor(&mut fixture, &live, cursor_before + 5_000).await;
            assert_eq!(
                fixture.persisted(),
                Some(cursor_before + 5_000),
                "the promotion passes the delivery the receive skipped as held"
            );
        });
    }

    /// A catch-up drain ingests the newer delivery first, so it remembers a
    /// cursor above the older one before that one fails to ingest. The failed
    /// delivery stays taken, so the checkpoint the failure runs is capped
    /// where a restart fetches it again.
    #[test]
    fn a_drain_checkpoint_after_a_failed_older_ingest_still_covers_it() {
        run_composed_app_runtime_test("drain-failed-older-ingest", || async {
            let mut fixture = LiveCursorFixture::open().await;
            let cursor_before = fixture.cursor_before;
            let older = queue_newest_first_with_a_failing_older(&mut fixture).await;
            assert!(
                fixture.client.sync_sdk_relay(None).await.is_err(),
                "the older delivery's ingest fails the drain"
            );
            assert_eq!(
                fixture.client.state.last_transport_timestamp,
                Some(cursor_before + 4_000),
                "the drain remembered the newer delivery before the failure"
            );
            a_stop_still_admits(fixture, older).await;
        });
    }

    /// A drain checkpoint a fence held reaches nothing of its own. The cursor
    /// it re-persists came from an earlier live promotion, so it must not
    /// become the settled floor, or the router would queue what only that
    /// promotion stopped a restart from fetching.
    #[test]
    fn a_fenced_drain_checkpoint_keeps_spilling_what_live_promotion_exposed() {
        run_composed_app_runtime_test("live-cursor-fenced-drain", || async {
            let mut fixture = LiveCursorFixture::open().await;
            let (spill_gate, writing) = fixture.hold_spill_writes();
            let cursor_before = fixture.cursor_before;
            let promoting = fixture.probe(cursor_before + 4_000, "promoting");
            queue_in_order(&fixture, [promoting.clone()]).await;
            fixture.ingest_next_live_delivery().await;
            retry_live_cursor(&mut fixture, &promoting, cursor_before + 4_000).await;
            assert_eq!(fixture.persisted(), Some(cursor_before + 4_000));

            let first = fixture
                .delivery(fixture.probe(cursor_before + 1_000, "first"))
                .await;
            let second = fixture
                .delivery(fixture.probe(cursor_before + 1_001, "second"))
                .await;
            // Hold the real spill write through the checkpoint. Even a writer
            // scheduled immediately must leave its hand-off fencing the cursor.
            fixture
                .app
                .inner
                .relay_plane
                .route_account_delivery_for_test(first);
            tokio::time::timeout(std::time::Duration::from_secs(5), writing.notified())
                .await
                .expect("the spill writer reaches its store gate");
            assert!(fixture.client.adapter.delivery_loss_blocks_cursor());
            fixture.client.state.last_transport_timestamp = Some(cursor_before + 5_000);
            fixture
                .client
                .checkpoint_sync_prefix(&mut SyncSummary::default(), false, 0)
                .await
                .unwrap_or_else(|_| panic!("the checkpoint saves"));
            assert_eq!(fixture.persisted(), Some(cursor_before + 4_000));

            fixture
                .app
                .inner
                .relay_plane
                .route_account_delivery_for_test(second);
            assert!(
                fixture
                    .client
                    .adapter
                    .try_receive_account_delivery()
                    .is_none(),
                "a delivery only the live promotion exposed is still spilled"
            );
            drop(spill_gate);
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while fixture
                    .app
                    .inner
                    .relay_plane
                    .relay_health()
                    .await
                    .account_delivery_spilled
                    < 2
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("both deliveries become durable spill rows");
        });
    }

    async fn assert_checkpoint_spills_late(mut fixture: LiveCursorFixture, floor_message: &str) {
        let cursor_before = fixture.cursor_before;
        let late_at = cursor_before + 1_000;
        let late = fixture.probe(late_at, "late");
        let delivery = fixture.delivery(late.clone()).await;
        fixture.land_during_seal(crate::client::CursorSeal::After, delivery);
        fixture
            .client
            .checkpoint_sync_prefix(&mut SyncSummary::default(), false, 1)
            .await
            .unwrap_or_else(|_| panic!("the checkpoint saves"));

        let persisted = fixture.persisted();
        assert_eq!(persisted, Some(cursor_before + 4_000));
        assert!(
            fixture
                .app
                .inner
                .relay_plane
                .subscription_rebuild_since(persisted)
                .is_some_and(|since| since.0 > late_at),
            "the regression needs a restart floor above the late delivery"
        );
        assert!(
            fixture
                .client
                .adapter
                .try_receive_account_delivery()
                .is_none(),
            "{floor_message}"
        );
        fixture.wait_for_spilled(&late.id).await;
        fixture.reopen_and_admit_spilled(&late.id).await;
    }

    /// A drain checkpoint moves the cursor as far as a live promotion does.
    /// A delivery that arrives while its save runs, older than the floor that
    /// save commits, must not wait in the queue: a stop before its ingest
    /// would lose it, since the restart re-subscribes above it.
    #[test]
    fn a_delivery_arriving_during_a_drain_checkpoint_save_survives_a_stop() {
        run_composed_app_runtime_test_on_one_thread(
            "drain-checkpoint-arrival-during-save",
            || async {
                let mut fixture = LiveCursorFixture::open().await;
                let cursor_before = fixture.cursor_before;
                // A drained prefix: admitted without promoting, as a drain's
                // ingests are until its checkpoint.
                let drained = fixture
                    .delivery(fixture.probe(cursor_before + 4_000, "drained"))
                    .await;
                fixture
                    .client
                    .admit_recovered_delivery(
                        &drained,
                        crate::client::sync::InventoryWrite::Immediate,
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    fixture.client.state.last_transport_timestamp,
                    Some(cursor_before + 4_000)
                );
                assert_eq!(fixture.persisted(), Some(cursor_before));

                assert_checkpoint_spills_late(
                    fixture,
                    "the queue never holds a delivery below the checkpoint's floor",
                )
                .await;
            },
        );
    }

    /// Before its first cursor an account's restart relies on its
    /// comparison for everything, so the first cursor it persists stops a
    /// restart from fetching any older delivery, however old. One that
    /// arrives while that first checkpoint saves is spilled, and a stop still
    /// admits it.
    #[test]
    fn an_older_arrival_during_an_accounts_first_checkpoint_survives_a_stop() {
        run_composed_app_runtime_test_on_one_thread("first-cursor-arrival-during-save", || async {
            let mut fixture = LiveCursorFixture::open_without_cursor().await;
            let cursor_before = fixture.cursor_before;
            let drained = fixture
                .delivery(fixture.probe(cursor_before + 4_000, "drained"))
                .await;
            fixture
                .client
                .admit_recovered_delivery(&drained, crate::client::sync::InventoryWrite::Immediate)
                .await
                .unwrap();
            assert_eq!(fixture.persisted(), None);

            assert_checkpoint_spills_late(
                fixture,
                "the queue never holds a delivery below the first cursor's floor",
            )
            .await;
        });
    }

    /// An account that never persisted a cursor does not promote it live: it
    /// would have to spill every older arrival, such as each joined group's
    /// history, until a settled floor exists. Its first drain checkpoint
    /// sets one, capped by what is still queued, and live promotion follows.
    #[test]
    fn a_new_account_promotes_live_only_after_its_first_drain_checkpoint() {
        run_composed_app_runtime_test("first-cursor-live-waits", || async {
            let mut fixture = LiveCursorFixture::open_without_cursor().await;
            let cursor_before = fixture.cursor_before;
            queue_in_order(&fixture, [fixture.probe(cursor_before + 4_000, "live")]).await;
            fixture.ingest_next_live_delivery().await;
            assert_eq!(
                fixture.client.state.last_transport_timestamp,
                Some(cursor_before + 4_000)
            );
            assert_eq!(
                fixture.persisted(),
                None,
                "no live promotion before a settled floor"
            );

            // Queued before the first seal, below any floor, it caps it.
            let queued = fixture.probe(cursor_before + 1_000, "queued");
            queue_in_order(&fixture, [queued.clone()]).await;
            retry_drain_cursor(&mut fixture, cursor_before + 1_000 + 120).await;

            fixture.ingest_next_live_delivery().await;
            retry_live_cursor(&mut fixture, &queued, cursor_before + 4_000).await;
            assert_eq!(
                fixture.persisted(),
                Some(cursor_before + 4_000),
                "once a settled floor exists the next live ingest promotes"
            );
        });
    }
}

#[cfg(test)]
mod fixtures {
    use super::{AppClient, GroupId, PerformanceRecorder};
    use crate::MarmotApp;
    use crate::client::boxed;
    use crate::tests::ScriptedPushRelayClient;
    use marmot_account::{AccountHome, AccountSummary};
    use std::sync::Arc;

    pub(super) fn scripted_account(
        url: &str,
    ) -> (
        tempfile::TempDir,
        AccountSummary,
        Arc<ScriptedPushRelayClient>,
        MarmotApp,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay(dir.path(), url).with_test_relay_client(relay.clone());
        (dir, account, relay, app)
    }

    pub(super) fn solo_group<'a>(
        client: &'a mut AppClient,
        name: &'a str,
    ) -> impl Future<Output = GroupId> + 'a {
        boxed(|| async move {
            client
                .create_group(name, &[])
                .await
                .unwrap()
                .operation
                .expect("eligible fixture members")
        })
    }

    pub(super) fn pending_route<'a>(
        client: &'a mut AppClient,
        name: &'a str,
        telemetry: &'a PerformanceRecorder,
    ) -> impl Future<Output = GroupId> + 'a {
        boxed(|| async move {
            client
                .create_group_with_options_and_telemetry(name, &[], Default::default(), telemetry)
                .await
                .unwrap()
                .operation
                .expect("eligible fixture members")
                .group_id
        })
    }
}

#[cfg(test)]
mod runtime_group_subscription_refresh_tests {
    use super::fixtures::{pending_route, scripted_account, solo_group};
    use super::{SyncCheckpointError, SyncSummary};
    use marmot_observability::PerformanceRecorder;

    /// A send can release a peer's route update without changing membership.
    /// Its retained observer must install that route and retry a failed rebuild.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retained_send_route_change_refreshes_subscriptions() {
        use cgka_traits::TransportEndpoint;
        use cgka_traits::app_components::{
            AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, encode_nostr_routing_v1,
        };
        use cgka_traits::engine::SendIntent;

        for fail_subscription in [false, true] {
            let (_dir, _, relay, app) = scripted_account("wss://old.example");
            let mut client = app.client("alice").await.unwrap();
            let group_id = solo_group(&mut client, "retained routing").await;
            let routes_before = client.routing.snapshot().group_routes;
            let subscriptions_before = relay.subscription_count();
            let next_route =
                NostrRoutingV1::new([0x22; 32], vec!["wss://next.example".into()]).unwrap();
            // Apply the authenticated component through the real engine, leaving
            // its one-shot effects for the application-send publication seam.
            let effects = client
                .runtime
                .send(SendIntent::UpdateAppComponents {
                    group_id: group_id.clone(),
                    updates: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(&next_route).unwrap(),
                    }],
                })
                .await
                .unwrap();
            assert!(effects.failures.is_empty());
            assert!(!effects.events.is_empty());
            assert_eq!(client.routing.snapshot().group_routes, routes_before);
            client
                .observe_recovery_evidence_then_gate_send_publish(
                    &effects,
                    &group_id,
                    "unrelated-successful-send",
                )
                .await
                .unwrap();
            assert!(client.has_pending_effect_projections());
            if fail_subscription {
                relay.fail_next_subscribe();
            }
            client.retry_send_applied_effects_best_effort().await;
            assert!(!client.has_pending_effect_projections());
            assert!(client.routing.snapshot().group_routes.iter().any(|route| {
                route.group_id == group_id
                    && route.transport_group_id == vec![0x22; 32]
                    && route.endpoints == vec![TransportEndpoint("wss://next.example".into())]
            }));
            assert_eq!(
                client.has_pending_runtime_group_subscription_refresh(),
                fail_subscription,
            );
            if fail_subscription {
                // The routing table has already changed, so the retry flag is
                // the only remaining reason to rebuild the subscriptions.
                assert!(!client.refresh_group_routes().unwrap().routing_changed);
                client
                    .retry_pending_runtime_group_subscription_refresh()
                    .await
                    .unwrap();
                assert!(!client.has_pending_runtime_group_subscription_refresh());
            }
            assert!(relay.subscription_count() > subscriptions_before);
        }
    }

    /// Regression for #5128: scoped convergence observation (`scoped_to_group =
    /// true`) must arm `pending_runtime_group_subscription_refresh` both when a
    /// target route rotation fails to subscribe (`routes_changed &&
    /// !routes_dirty`) and when a retained batch dirties another group's route
    /// while the target group's scoped sync succeeds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scoped_convergence_observation_arms_subscription_refresh_on_failure_and_retained_dirty_batch()
     {
        use cgka_traits::TransportEndpoint;
        use cgka_traits::app_components::{
            AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, encode_nostr_routing_v1,
        };
        use cgka_traits::engine::{GroupEvent, SendIntent};

        // Case 1: target routing rotation (`routes_changed = true`,
        // `routes_dirty = false`) whose scoped subscribe fails must arm the
        // retry flag and recover on retry.
        {
            let (_dir, _, relay, app) = scripted_account("wss://old.example");
            let mut client = app.client("alice").await.unwrap();
            let group_id = solo_group(&mut client, "scoped routing rotation").await;
            let subscriptions_before = relay.subscription_count();
            let next_route =
                NostrRoutingV1::new([0x33; 32], vec!["wss://next.example".into()]).unwrap();
            let effects = client
                .runtime
                .send(SendIntent::UpdateAppComponents {
                    group_id: group_id.clone(),
                    updates: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(&next_route).unwrap(),
                    }],
                })
                .await
                .unwrap();
            assert!(effects.failures.is_empty());
            assert!(!effects.events.is_empty());
            assert!(!client.has_pending_runtime_group_subscription_refresh());

            relay.fail_next_subscribe();
            let err = client
                .observe_scheduled_convergence_effects_inner(&group_id, &effects, true, None)
                .await;
            assert!(
                matches!(
                    err,
                    Err(crate::AppError::Transport(
                        cgka_traits::TransportAdapterError::Subscription(_)
                    ))
                ),
                "failed scoped subscribe must return the injected subscription error, got {err:?}"
            );
            assert!(
                client.has_pending_runtime_group_subscription_refresh(),
                "failed scoped subscribe on a routing-only change must arm retry"
            );
            assert!(
                !client
                    .refresh_group_route(&group_id)
                    .unwrap()
                    .routing_changed,
                "routing table already reflects the new route, so the retry flag is required"
            );

            client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .unwrap();
            assert!(!client.has_pending_runtime_group_subscription_refresh());
            assert!(client.routing.snapshot().group_routes.iter().any(|route| {
                route.group_id == group_id
                    && route.transport_group_id == vec![0x33; 32]
                    && route.endpoints == vec![TransportEndpoint("wss://next.example".into())]
            }));
            assert!(relay.subscription_count() > subscriptions_before);
        }

        // Case 2: a retained batch that dirties an unrelated group's route
        // replayed during a succeeding scoped pass on `target_group` must leave
        // `pending_runtime_group_subscription_refresh` armed for the other group.
        {
            let (_dir, _, _, app) = scripted_account("wss://relay.example");
            let mut client = app.client("alice").await.unwrap();
            let target_group = solo_group(&mut client, "scoped target").await;
            let other_group = solo_group(&mut client, "other dirty group").await;
            assert!(!client.has_pending_runtime_group_subscription_refresh());

            let retained = marmot_session::AccountDeviceEffects {
                events: vec![GroupEvent::GroupStateChanged {
                    group_id: other_group.clone(),
                    epoch: cgka_traits::EpochId(1),
                    actor: None,
                    change: cgka_traits::engine::GroupStateChange::GroupDisbanded,
                    origin_commit_id: None,
                }],
                ..Default::default()
            };
            client.retain_applied_effects(&retained);
            assert!(client.has_pending_effect_projections());

            let empty = marmot_session::AccountDeviceEffects::default();
            client
                .observe_scheduled_convergence_effects_inner(&target_group, &empty, true, None)
                .await
                .unwrap();
            assert!(!client.has_pending_effect_projections());
            assert!(
                client.has_pending_runtime_group_subscription_refresh(),
                "replaying a retained dirty batch during scoped convergence must keep account subscription refresh armed"
            );
        }

        // Case 3: a retained `EpochChanged` routing rotation for an unrelated
        // group (`routes_dirty == false`) replayed during scoped observation
        // (both success and publish-failure paths) must arm the account-wide
        // subscription refresh so the worker installs the rotated route without
        // retiring unrelated expired routes during catch-up.
        for publish_fails in [false, true] {
            let (_dir, _, relay, app) = scripted_account("wss://old.example");
            let mut client = app.client("alice").await.unwrap();
            let target_group = solo_group(&mut client, "scoped target").await;
            let other_group = solo_group(&mut client, "other routing rotation").await;
            let subscriptions_before = relay.subscription_count();

            let next_route =
                NostrRoutingV1::new([0x44; 32], vec!["wss://rotated-other.example".into()])
                    .unwrap();
            let other_effects = client
                .runtime
                .send(SendIntent::UpdateAppComponents {
                    group_id: other_group.clone(),
                    updates: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(&next_route).unwrap(),
                    }],
                })
                .await
                .unwrap();
            assert!(other_effects.failures.is_empty());
            assert!(!other_effects.events.is_empty());
            assert!(!client.has_pending_runtime_group_subscription_refresh());
            client.retain_applied_effects(&other_effects);
            assert!(client.has_pending_effect_projections());

            let mut target_effects = marmot_session::AccountDeviceEffects::default();
            if publish_fails {
                target_effects
                    .failures
                    .push(marmot_session::PublishFailure {
                        message_id: cgka_traits::MessageId::new([0x66u8; 32].to_vec()),
                        reason: "injected target publish refusal".to_owned(),
                        oversized: None,
                        no_usable_relay: false,
                    });
            }
            let outcome = client
                .observe_scheduled_convergence_effects_inner(
                    &target_group,
                    &target_effects,
                    true,
                    None,
                )
                .await;
            if publish_fails {
                assert!(
                    matches!(
                        outcome,
                        Err(crate::AppError::Publish(ref message))
                            if message.contains("injected target publish refusal")
                    ),
                    "expected injected publish failure, got {outcome:?}"
                );
            } else {
                outcome.unwrap();
            }
            assert!(!client.has_pending_effect_projections());
            assert!(
                client.has_pending_runtime_group_subscription_refresh(),
                "replaying an unrelated group's EpochChanged routing update during scoped observation (publish_fails={publish_fails}) must arm account-wide subscription refresh"
            );

            // Ordinary account-wide retry installs `other_group`'s rotated route.
            client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .unwrap();
            assert!(!client.has_pending_runtime_group_subscription_refresh());
            assert!(client.routing.snapshot().group_routes.iter().any(|route| {
                route.group_id == other_group
                    && route.transport_group_id == vec![0x44; 32]
                    && route.endpoints
                        == vec![TransportEndpoint("wss://rotated-other.example".into())]
            }));
            assert!(relay.subscription_count() > subscriptions_before);
        }

        // Case 4: a retained ordinary drained batch (`drained = true`) replayed
        // during scoped convergence must stay scoped to `target_group` without
        // retiring an unrelated group's expired prior route, while preserving
        // durable checkpointing and arming account-wide subscription refresh
        // for the unrelated group's rotated route.
        {
            let (_dir, _, relay, app) = scripted_account("wss://old.example");
            let mut client = app.client("alice").await.unwrap();
            let target_group = solo_group(&mut client, "scoped target drain").await;
            let other_group = solo_group(&mut client, "unrelated expired drain").await;

            // Advance `other_group` past the prior-route retention window so an
            // epoch-0 retained route is expired for account-wide `refresh_group_routes`.
            let policy = marmot_session::CanonicalizationPolicy::default();
            let retained_depth = policy
                .convergence
                .max_rewind_commits
                .max(policy.app_message_past_epoch_limit);
            for step in 0..=retained_depth {
                client
                    .update_group_profile(&other_group, Some(&format!("other-{step}")), None)
                    .await
                    .unwrap();
            }
            let expired_route = crate::AppPriorNostrRoute {
                nostr_group_id_hex: hex::encode([0x55u8; 32]),
                relays: vec!["wss://old.example".to_owned()],
                last_epoch: 0,
                replaced_at: Some(crate::unix_now_seconds().saturating_sub(60)),
            };
            {
                let other = client
                    .state
                    .groups
                    .get_mut(&other_group)
                    .expect("other group in state");
                let epoch = client.runtime.group_record(&other_group).unwrap().epoch.0;
                other.prior_nostr_routes = vec![expired_route.clone()];
                assert!(other.has_expired_prior_nostr_routes(epoch));
            }
            app.save_state(&client.state).unwrap();

            // Queue a retained ordinary drained batch (`drained = true`) for
            // `other_group` containing an `EpochChanged` routing update.
            let next_route =
                NostrRoutingV1::new([0x56; 32], vec!["wss://drained-other.example".into()])
                    .unwrap();
            let drained_effects = client
                .runtime
                .send(SendIntent::UpdateAppComponents {
                    group_id: other_group.clone(),
                    updates: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(&next_route).unwrap(),
                    }],
                })
                .await
                .unwrap();
            assert!(!client.has_pending_runtime_group_subscription_refresh());
            client.retain_effect_projection(&drained_effects, "", crate::unix_now_seconds(), true);
            assert!(client.has_pending_effect_projections());

            let empty = marmot_session::AccountDeviceEffects::default();
            client
                .observe_scheduled_convergence_effects_inner(&target_group, &empty, true, None)
                .await
                .unwrap();
            assert!(!client.has_pending_effect_projections());
            assert!(
                client.has_pending_runtime_group_subscription_refresh(),
                "scoped replay of a retained drained batch must arm account-wide subscription refresh"
            );
            assert!(
                client
                    .state
                    .groups
                    .get(&other_group)
                    .expect("other group in memory")
                    .prior_nostr_routes
                    .contains(&expired_route),
                "scoped retained drain checkpoint must not prune unrelated group's expired prior route in memory"
            );
            assert!(
                app.load_state("alice")
                    .unwrap()
                    .groups
                    .get(&other_group)
                    .expect("other group on disk")
                    .prior_nostr_routes
                    .contains(&expired_route),
                "scoped retained drain checkpoint must not retire unrelated group's expired prior route on disk"
            );

            // Ordinary account-wide retry installs `other_group`'s rotated route.
            let subs_before = relay.subscription_count();
            client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .unwrap();
            assert!(!client.has_pending_runtime_group_subscription_refresh());
            assert!(client.routing.snapshot().group_routes.iter().any(|route| {
                route.group_id == other_group
                    && route.transport_group_id == vec![0x56; 32]
                    && route.endpoints
                        == vec![TransportEndpoint("wss://drained-other.example".into())]
            }));
            assert!(relay.subscription_count() > subs_before);
        }

        // Case 5: a blocked scoped subscription rebuild must yield promptly
        // when the catch-up pass's stop/deadline signal fires and leave
        // `pending_runtime_group_subscription_refresh` armed for ordinary retry.
        {
            use futures::FutureExt as _;

            let (_dir, _, relay, app) = scripted_account("wss://old.example");
            let mut client = app.client("alice").await.unwrap();
            let group_id = solo_group(&mut client, "blocked scoped subscribe").await;
            let subscriptions_before = relay.subscription_count();
            let next_route =
                NostrRoutingV1::new([0x77; 32], vec!["wss://blocked-next.example".into()]).unwrap();
            let effects = client
                .runtime
                .send(SendIntent::UpdateAppComponents {
                    group_id: group_id.clone(),
                    updates: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(&next_route).unwrap(),
                    }],
                })
                .await
                .unwrap();
            assert!(effects.failures.is_empty());
            assert!(!client.has_pending_runtime_group_subscription_refresh());

            relay.block_next_subscribe();
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
            let yield_signal: super::ScopedSyncYield = async move {
                let _ = stop_rx.await;
            }
            .boxed()
            .shared();

            {
                let observe = client.observe_scheduled_convergence_effects_inner(
                    &group_id,
                    &effects,
                    true,
                    Some(&yield_signal),
                );
                tokio::pin!(observe);

                tokio::select! {
                    res = &mut observe => panic!("scoped observe unexpectedly finished before subscribe blocked: {res:?}"),
                    () = relay.wait_for_blocked_subscribe() => {}
                }

                // Trigger stop/deadline while subscribe is blocked on the relay.
                stop_tx.send(()).unwrap();
                tokio::time::timeout(std::time::Duration::from_secs(2), observe)
                    .await
                    .expect("blocked scoped subscribe must yield promptly on stop/deadline")
                    .unwrap();
            }
            assert!(
                client.has_pending_runtime_group_subscription_refresh(),
                "yielded scoped subscribe must leave pending_runtime_group_subscription_refresh armed"
            );

            // Release the blocked relay and verify ordinary retry finishes the rebuild.
            relay.release_subscribe();
            client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .unwrap();
            assert!(!client.has_pending_runtime_group_subscription_refresh());
            assert!(relay.subscription_count() > subscriptions_before);
        }

        // Case 6: staged catch-up admission (`admit_recovered_delivery_with_flush`
        // with `scope_group = Some(&target_group)`) replaying a retained ordinary
        // drain must defer subscription rebuilds instead of blocking on a
        // stalled relay subscribe, while leaving the retry flag armed.
        {
            let (_dir, _, relay, app) = scripted_account("wss://old.example");
            let mut client = app.client("alice").await.unwrap();
            let target_group = solo_group(&mut client, "admit target").await;
            let next_route =
                NostrRoutingV1::new([0x88; 32], vec!["wss://admit-drained.example".into()])
                    .unwrap();
            let drained_effects = client
                .runtime
                .send(SendIntent::UpdateAppComponents {
                    group_id: target_group.clone(),
                    updates: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(&next_route).unwrap(),
                    }],
                })
                .await
                .unwrap();
            assert!(!client.has_pending_runtime_group_subscription_refresh());
            client.retain_effect_projection(&drained_effects, "", crate::unix_now_seconds(), true);
            assert!(client.has_pending_effect_projections());

            // An unknown-route delivery reaches `IngestOutcome::Ignored` and
            // drives `retry_applied_effect_projections_for_scope` inside
            // `ingest_delivery_for_scope`.
            let delivery = cgka_traits::TransportDelivery {
                account_id: client.runtime.self_id(),
                group_id_hint: Some(target_group.clone()),
                message: cgka_traits::transport::TransportMessage {
                    id: cgka_traits::MessageId::new([0x99u8; 32].to_vec()),
                    payload: vec![0u8; 4],
                    timestamp: cgka_traits::transport::Timestamp(crate::unix_now_seconds()),
                    causal_deps: Vec::new(),
                    source: cgka_traits::transport::TransportSource("nostr".to_owned()),
                    envelope: cgka_traits::transport::TransportEnvelope::GroupMessage {
                        transport_group_id: vec![0x11u8; 32],
                    },
                },
                received_at: cgka_traits::transport::Timestamp(crate::unix_now_seconds()),
                source: cgka_traits::TransportDeliverySource {
                    transport: cgka_traits::transport::TransportSource("nostr".to_owned()),
                    plane: cgka_traits::TransportDeliveryPlane::Group,
                    endpoint: None,
                    subscription_id: None,
                    wire: None,
                },
            };

            relay.block_next_subscribe();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                client.admit_recovered_delivery_with_flush(
                    &delivery,
                    super::InventoryWrite::Immediate,
                    super::DeliveryFlush::Deferred,
                    Some(&target_group),
                ),
            )
            .await
            .expect("scoped staged admission must not block on a stalled retained-drain subscribe")
            .unwrap();
            assert!(
                !client.has_pending_effect_projections(),
                "staged admission must replay and checkpoint the retained drained batch"
            );
            assert!(
                client.has_pending_runtime_group_subscription_refresh(),
                "deferred retained-drain subscribe during staged admission must leave retry armed"
            );

            let subs_before = relay.subscription_count();
            {
                let retry = client.retry_pending_runtime_group_subscription_refresh();
                tokio::pin!(retry);
                tokio::select! {
                    res = &mut retry => panic!(
                        "ordinary retry should hit the still-armed blocked subscribe, proving staged admission never awaited subscribe: {res:?}"
                    ),
                    () = relay.wait_for_blocked_subscribe() => {}
                }
                relay.release_subscribe();
                tokio::time::timeout(std::time::Duration::from_secs(2), retry)
                    .await
                    .expect("ordinary retry completes once subscribe unblocks")
                    .unwrap();
            }
            assert!(!client.has_pending_runtime_group_subscription_refresh());
            assert!(relay.subscription_count() > subs_before);
        }
    }

    /// Forgetting one copy must remove only its retained native events: other
    /// groups in the same batch still replay, with the later Welcome last.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forget_group_local_preserves_other_groups_in_retained_batches() {
        use cgka_traits::engine::GroupEvent;
        let (_dir, _, _, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        let forgotten = solo_group(&mut client, "forgotten").await;
        let kept = solo_group(&mut client, "kept").await;
        let kept_hex = hex::encode(kept.as_slice());
        let connection = crate::tests::fault_connection(&app);
        connection.execute_batch(&format!("CREATE TRIGGER fail_kept_removal BEFORE UPDATE OF self_membership ON account_groups
            WHEN NEW.group_id_hex = '{kept_hex}' AND NEW.self_membership = 'removed'
            BEGIN SELECT RAISE(FAIL, 'injected kept removal failure'); END;")).unwrap();
        let mixed = marmot_session::AccountDeviceEffects {
            events: [forgotten.clone(), kept.clone()]
                .into_iter()
                .map(|group_id| GroupEvent::LocalGroupCopyTerminated {
                    group_id,
                    voluntary: false,
                })
                .collect(),
            ..Default::default()
        };
        let mut summary = SyncSummary::default();
        assert!(
            client
                .observe_account_device_effects(&mixed, &mut summary, "first-source", 111,)
                .await
                .is_err()
        );
        let forgotten_only = marmot_session::AccountDeviceEffects {
            events: vec![GroupEvent::LocalGroupCopyRestored {
                group_id: forgotten.clone(),
            }],
            ..Default::default()
        };
        client.retain_effect_projection(&forgotten_only, "forgotten-source", 112, true);
        let welcome = marmot_session::AccountDeviceEffects {
            events: vec![GroupEvent::GroupJoined {
                group_id: kept.clone(),
                via_welcome: cgka_traits::MessageId::new(vec![0x75; 32]),
                welcomer: None,
                explicitly_confirmed: true,
                forwarded: Default::default(),
            }],
            ..Default::default()
        };
        assert!(
            client
                .observe_account_device_effects(&welcome, &mut summary, "last-source", 222,)
                .await
                .is_err()
        );
        client
            .pending_push_leaf_reconciliations
            .insert(forgotten.clone());
        client
            .pending_push_leaf_reconciliations
            .insert(kept.clone());
        assert!(client.forget_group_local(&forgotten).await.unwrap());
        assert!(
            !client
                .pending_push_leaf_reconciliations
                .contains(&forgotten)
        );
        assert!(client.pending_push_leaf_reconciliations.contains(&kept));
        assert_eq!(client.pending_applied_effects.len(), 2);
        let first = client.pending_applied_effects.front().unwrap();
        assert_eq!(first.source_message_id_hex, "first-source");
        assert_eq!(first.received_at, 111);
        assert!(!first.drained);
        assert_eq!(first.effects.events, vec![mixed.events[1].clone()]);
        let last = client.pending_applied_effects.back().unwrap();
        assert_eq!(last.source_message_id_hex, "last-source");
        assert_eq!(last.received_at, 222);
        connection
            .execute_batch("DROP TRIGGER fail_kept_removal")
            .unwrap();
        client
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .unwrap();
        assert!(client.pending_applied_effects.is_empty());
        assert_eq!(
            app.stored_group_self_membership("alice", &kept_hex)
                .unwrap(),
            Some(storage_sqlite::SelfMembership::Member)
        );
        assert!(
            app.group("alice", &hex::encode(forgotten.as_slice()))
                .unwrap()
                .is_none()
        );
        let buffered = client.take_pending_applied_sync_summary();
        assert!(buffered.joined_groups.contains(&kept));
        assert!(
            buffered
                .events
                .iter()
                .all(|event| crate::groups::event_group_id(event) != &forgotten)
        );
        assert!(
            buffered
                .projection_updates
                .iter()
                .all(|update| update.group_id_hex == kept_hex)
        );
        assert!(client.take_pending_applied_sync_summary().events.is_empty());
    }

    /// Both retry entry points must deliver successful source finalization and
    /// native activity once, even when their route/retention/checkpoint tail fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn convergence_retry_preserves_summary_after_tail_failure() {
        use cgka_traits::app_event::{AppMessageRetentionDecision, MARMOT_APP_EVENT_KIND_CHAT};
        use cgka_traits::engine::{GroupEvent, GroupStateChange};
        for manual in [false, true] {
            for fault in ["routes", "retention", "checkpoint"] {
                let (_dir, account, relay, app) = scripted_account("wss://relay.example");
                let mut client = app.client("alice").await.unwrap();
                client.prepare_transport().await.unwrap();
                let telemetry = PerformanceRecorder::default();
                let group = pending_route(&mut client, "retry", &telemetry).await;
                // Leave the second route pending so this observer must install it.
                pending_route(&mut client, "survivor", &telemetry).await;
                let group_hex = hex::encode(group.as_slice());
                for (id, retention) in [
                    ("published-before-tail", None),
                    (
                        "expired-before-tail",
                        Some(AppMessageRetentionDecision::new(1, 1)),
                    ),
                ] {
                    app.record_account_app_event(
                        "alice",
                        &crate::AppMessageProjection {
                            authority: None,
                            message_id_hex: id.into(),
                            source_message_id_hex: None,
                            direction: "sent".into(),
                            group_id_hex: group_hex.clone(),
                            sender: account.account_id_hex.clone(),
                            plaintext: "fixture".into(),
                            kind: MARMOT_APP_EVENT_KIND_CHAT,
                            tags: vec![],
                            source_epoch: Some(1),
                            retention,
                            recorded_at: Some(1),
                            origin_commit_id: None,
                            moderation_grant: false,
                        },
                    )
                    .unwrap();
                }
                let event = if fault == "routes" {
                    GroupEvent::LocalGroupCopyTerminated {
                        group_id: group.clone(),
                        voluntary: true,
                    }
                } else {
                    GroupEvent::GroupStateChanged {
                        group_id: group.clone(),
                        epoch: cgka_traits::EpochId(1),
                        actor: Some(cgka_traits::MemberId::new(
                            hex::decode(&account.account_id_hex).unwrap(),
                        )),
                        change: GroupStateChange::GroupRenamed {
                            name: "retained native activity".into(),
                            previous_name: None,
                        },
                        origin_commit_id: Some(cgka_traits::MessageId::new(vec![0x76; 32])),
                    }
                };
                let effects = marmot_session::AccountDeviceEffects {
                    events: vec![event.clone()],
                    published_app_messages: vec![marmot_session::PublishedApplicationMessage {
                        publication_observation: None,
                        group_id: group.clone(),
                        app_event_id: "published-before-tail".into(),
                        message_id: cgka_traits::MessageId::new(vec![0x77; 32]),
                        source_epoch: cgka_traits::EpochId(1),
                        retention: AppMessageRetentionDecision::new(1, 0),
                        authority: None,
                    }],
                    ..Default::default()
                };
                let connection = crate::tests::fault_connection(&app);
                match fault {
                    "routes" => relay.fail_next_subscribe(),
                    "retention" => connection.execute_batch("CREATE TRIGGER fail_retry_tail BEFORE DELETE ON app_events WHEN OLD.message_id_hex = 'expired-before-tail' BEGIN SELECT RAISE(FAIL, 'injected retention tail failure'); END;").unwrap(),
                    _ => connection.execute_batch("CREATE TRIGGER fail_retry_tail BEFORE INSERT ON account_state BEGIN SELECT RAISE(FAIL, 'injected checkpoint tail failure'); END;").unwrap(),
                }
                client.mark_group_projection_dirty(&group);
                let result = if manual {
                    client
                        .observe_convergence_retry_effects(&group, &effects)
                        .await
                        .map(|_| SyncSummary::default())
                } else {
                    client
                        .finish_scheduled_convergence_effects(&group, &effects)
                        .await
                };
                let error = result.expect_err(fault);
                if fault != "routes" {
                    assert!(error.to_string().contains("injected"), "{fault}: {error}");
                    connection
                        .execute_batch("DROP TRIGGER fail_retry_tail")
                        .unwrap();
                } else {
                    assert!(client.has_pending_runtime_group_subscription_refresh());
                }
                let buffered = client.take_pending_applied_sync_summary();
                assert_eq!(buffered.events, vec![event]);
                let finalized: Vec<_> = buffered
                    .projection_updates
                    .iter()
                    .flat_map(|update| &update.timeline_changes)
                    .filter_map(|change| match change {
                        crate::TimelineMessageChange::Upsert {
                            trigger: crate::TimelineUpdateTrigger::DeliveryOrSendStateChanged,
                            message,
                        } if message.message_id_hex == "published-before-tail" => Some(message),
                        _ => None,
                    })
                    .collect();
                assert_eq!(finalized.len(), 1, "{fault} manual={manual}");
                assert_eq!(finalized[0].source_message_id_hex, Some("77".repeat(32)));
                assert!(
                    client
                        .take_pending_applied_sync_summary()
                        .projection_updates
                        .is_empty()
                );
                assert!(
                    client.take_pending_projection_updates().is_empty(),
                    "the same finalized update must not be buffered twice"
                );
                client
                    .retry_pending_runtime_group_subscription_refresh()
                    .await
                    .unwrap();
                client.prune_plaintext_retention_for_group(&group).unwrap();
                client
                    .save_state_with_pending_local_group_deletion_frontier_clears()
                    .unwrap();
                assert!(
                    client
                        .finalize_published_app_message_source_retention(&effects)
                        .unwrap()
                        .is_empty(),
                    "idempotent finalization cannot reconstruct the lost notification"
                );
            }
        }
    }

    /// A later Welcome cannot overtake a retained removal batch. This pins the
    /// projection seam's ordering while the engine already holds the live tree.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retained_termination_cannot_overtake_later_welcome() {
        use cgka_traits::engine::GroupEvent;
        let (_dir, _, _, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        client.prepare_transport().await.unwrap();
        let group = solo_group(&mut client, "rejoined").await;
        let blocked = solo_group(&mut client, "blocked").await;
        let group_hex = hex::encode(group.as_slice());
        let blocked_hex = hex::encode(blocked.as_slice());
        let connection = crate::tests::fault_connection(&app);
        connection.execute_batch(&format!("CREATE TRIGGER fail_second_termination BEFORE UPDATE OF self_membership ON account_groups
            WHEN NEW.group_id_hex = '{blocked_hex}' AND NEW.self_membership = 'removed'
            BEGIN SELECT RAISE(FAIL, 'injected second termination failure'); END;")).unwrap();
        let effects = marmot_session::AccountDeviceEffects {
            events: vec![
                GroupEvent::LocalGroupCopyTerminated {
                    group_id: group.clone(),
                    voluntary: false,
                },
                GroupEvent::LocalGroupCopyTerminated {
                    group_id: blocked,
                    voluntary: false,
                },
            ],
            ..Default::default()
        };
        client
            .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
            .await
            .unwrap();
        let rejoin = marmot_session::AccountDeviceEffects {
            events: vec![GroupEvent::GroupJoined {
                group_id: group.clone(),
                via_welcome: cgka_traits::MessageId::new(vec![0x77; 32]),
                welcomer: None,
                explicitly_confirmed: true,
                forwarded: Default::default(),
            }],
            ..Default::default()
        };
        let source = "88".repeat(32);
        // Scheduled publication finalization has already committed before it
        // enters this observer. The older blocked batch must not eat its update.
        let finalized = app
            .record_account_app_event(
                "alice",
                &crate::AppMessageProjection {
                    authority: None,
                    message_id_hex: "finalized-before-queue".into(),
                    source_message_id_hex: None,
                    direction: "sent".into(),
                    group_id_hex: group_hex.clone(),
                    sender: app.account_home().account("alice").unwrap().account_id_hex,
                    plaintext: "committed before blocked queue".into(),
                    kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
                    tags: Vec::new(),
                    source_epoch: Some(1),
                    retention: None,
                    recorded_at: Some(123),
                    origin_commit_id: None,
                    moderation_grant: false,
                },
            )
            .unwrap();
        let mut incoming_summary = SyncSummary::default();
        incoming_summary.projection_updates.push(finalized.clone());
        assert!(
            client
                .observe_account_device_effects(&rejoin, &mut incoming_summary, &source, 123,)
                .await
                .is_err()
        );
        assert!(incoming_summary.projection_updates.contains(&finalized));
        assert!(
            client
                .take_pending_applied_sync_summary()
                .projection_updates
                .is_empty(),
            "the caller owns the committed prefix, even on failure"
        );
        assert_eq!(client.pending_applied_effects.len(), 2);
        let retained = client.pending_applied_effects.back().unwrap();
        assert_eq!(retained.source_message_id_hex, source);
        assert_eq!(retained.received_at, 123);
        assert_eq!(
            app.stored_group_self_membership("alice", &group_hex)
                .unwrap(),
            Some(storage_sqlite::SelfMembership::Removed)
        );
        connection
            .execute_batch("DROP TRIGGER fail_second_termination")
            .unwrap();
        client
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .unwrap();
        assert_eq!(
            app.stored_group_self_membership("alice", &group_hex)
                .unwrap(),
            Some(storage_sqlite::SelfMembership::Member)
        );
        assert_eq!(
            app.stored_group_self_membership("alice", &blocked_hex)
                .unwrap(),
            Some(storage_sqlite::SelfMembership::Removed)
        );
        assert!(client.pending_applied_effects.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn catch_up_checkpoint_arms_refresh_after_durable_subscription_failure() {
        let (_dir, _, relay, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        client.prepare_transport().await.unwrap();
        let telemetry = PerformanceRecorder::default();
        pending_route(&mut client, "catch-up retry intent", &telemetry).await;

        relay.fail_next_subscribe();
        let mut summary = SyncSummary::default();
        let error = client
            .checkpoint_sync_prefix(&mut summary, true, 0)
            .await
            .expect_err("the injected post-checkpoint subscription rebuild must fail");
        assert!(matches!(error, SyncCheckpointError::AfterPersistence(_)));
        assert!(client.has_pending_runtime_group_subscription_refresh());

        assert!(
            !client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .unwrap()
        );
        assert!(!client.has_pending_runtime_group_subscription_refresh());
    }

    /// A failed runner preparation keeps the worker's runner out only until a
    /// preparation succeeds. The paced refresh retry prepares again; a group
    /// subscription that still fails after it keeps that refresh armed, but
    /// not the runner out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_runner_preparation_waits_only_for_the_next_preparation() {
        let (_dir, _, relay, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        client.prepare_transport().await.unwrap();
        pending_route(
            &mut client,
            "runner preparation retry",
            &PerformanceRecorder::default(),
        )
        .await;
        assert!(client.recovery_runner_due());

        client.fail_next_runner_preparation = true;
        assert!(client.spawn_recovery_runner().await.is_none());
        assert!(client.has_pending_runtime_group_subscription_refresh());
        assert!(
            !client.recovery_runner_due(),
            "a failed preparation keeps the runner out"
        );

        relay.fail_next_subscribe();
        client
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .expect_err("the group subscription still fails after the preparation");
        assert!(client.has_pending_runtime_group_subscription_refresh());
        assert!(
            client.recovery_runner_due(),
            "the retry prepared ownership, so the worker starts its runner"
        );
        assert!(client.spawn_recovery_runner().await.is_some());
    }

    /// Secondary route failures preserve command success and primary publication
    /// errors, including committed activity and buffered subscriber updates.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn canonical_publish_result_survives_native_route_refresh_failure() {
        use crate::AppError;
        use cgka_traits::engine::{GroupEvent, GroupStateChange};

        enum Seam {
            Command,
            Drain,
            Retry,
        }
        for (seam, failed) in [
            (Seam::Command, false),
            (Seam::Command, true),
            (Seam::Drain, true),
            (Seam::Retry, true),
        ] {
            let (_dir, account, relay, app) = scripted_account("wss://relay.example");
            let mut client = app.client("alice").await.unwrap();
            client.prepare_transport().await.unwrap();
            let telemetry = PerformanceRecorder::default();
            let group = pending_route(&mut client, "command observation", &telemetry).await;
            pending_route(&mut client, "pending install", &telemetry).await;
            let group_hex = hex::encode(group.as_slice());
            // Explicit projection fixture: force the post-canonical observer's
            // rebuild, independently of the requested command's publication.
            let mut effects = marmot_session::AccountDeviceEffects {
                events: vec![GroupEvent::LocalGroupCopyTerminated {
                    group_id: group.clone(),
                    voluntary: true,
                }],
                ..Default::default()
            };
            if failed {
                effects.events.push(GroupEvent::GroupStateChanged {
                    group_id: group.clone(),
                    epoch: cgka_traits::EpochId(1),
                    actor: Some(cgka_traits::MemberId::new(
                        hex::decode(&account.account_id_hex).unwrap(),
                    )),
                    change: GroupStateChange::GroupRenamed {
                        name: "committed before unrelated failure".into(),
                        previous_name: None,
                    },
                    origin_commit_id: Some(cgka_traits::MessageId::new(vec![0x73; 32])),
                });
                effects.failures.push(marmot_session::PublishFailure {
                    oversized: None,
                    no_usable_relay: false,
                    message_id: cgka_traits::MessageId::new(vec![0x74; 32]),
                    reason: "primary publication failure".into(),
                });
            }
            relay.fail_next_subscribe();
            let result = match seam {
                Seam::Command => {
                    client
                        .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                        .await
                }
                Seam::Drain => client
                    .observe_drained_session_events(&effects)
                    .await
                    .map(|_| ()),
                Seam::Retry => client
                    .observe_convergence_retry_effects(&group, &effects)
                    .await
                    .map(|_| ()),
            };
            if failed {
                assert!(
                    matches!(result, Err(AppError::Publish(ref reason)) if reason == "primary publication failure")
                );
            } else {
                result.expect("an observation failure must not fail a successful publication");
            }
            assert!(client.has_pending_runtime_group_subscription_refresh());
            assert_eq!(
                app.stored_group_self_membership("alice", &group_hex)
                    .unwrap(),
                Some(crate::SelfMembership::Left)
            );
            let buffered = client.take_pending_applied_sync_summary();
            assert!(
                buffered
                    .events
                    .iter()
                    .any(|event| matches!(event, GroupEvent::LocalGroupCopyTerminated { .. })),
                "already applied subscriber updates must survive the failed rebuild"
            );
            let rows = app
                .timeline_messages_with_query(
                    "alice",
                    crate::TimelineMessageQuery {
                        group_id_hex: Some(group_hex.clone()),
                        ..Default::default()
                    },
                )
                .unwrap()
                .messages;
            assert_eq!(
                rows.iter()
                    .filter(|row| row
                        .group_system
                        .as_ref()
                        .is_some_and(|event| event.system_type == "group_renamed"))
                    .count(),
                usize::from(failed)
            );
            let before = relay.subscription_count();
            client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .unwrap();
            assert!(!client.has_pending_runtime_group_subscription_refresh());
            assert!(relay.subscription_count() > before);
            client
                .save_state_with_pending_local_group_deletion_frontier_clears()
                .unwrap();
            assert!(client.pending_group_projection_updates.is_empty());
        }
    }

    /// The drained seam's subscription rebuild owes the same retry edge.
    ///
    /// Both edges that could re-fire the rebuild are spent by the pass that
    /// failed: `drain()` empties the engine's in-memory event buffer one-shot,
    /// so the `routes_dirty` event is gone, and `refresh_group_routes` reports
    /// `routing_changed` only while the in-memory routing table is actually
    /// mutating. Without an explicit arm the account's ordinary group
    /// subscriptions stay stale until some unrelated delivery happens to dirty
    /// the routes again — and a stale group subscription is exactly what stops
    /// those deliveries from arriving.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drained_epilogue_arms_refresh_after_failed_subscription_rebuild() {
        let (_dir, account, relay, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        client.prepare_transport().await.unwrap();
        let telemetry = PerformanceRecorder::default();
        // The managed-runtime create, which defers the relay-side subscription
        // install to a later refresh (the worker performs it after replying).
        // The second group is that outstanding install: the drained disband
        // below dirties the routes, and the rebuild it triggers is the one the
        // relay refuses.
        let group_id = pending_route(&mut client, "drained retry intent", &telemetry).await;
        pending_route(&mut client, "drained retry bystander", &telemetry).await;

        let effects = marmot_session::AccountDeviceEffects {
            events: vec![cgka_traits::engine::GroupEvent::GroupStateChanged {
                group_id,
                epoch: cgka_traits::EpochId(2),
                actor: Some(cgka_traits::MemberId::new(
                    hex::decode(&account.account_id_hex).unwrap(),
                )),
                change: cgka_traits::engine::GroupStateChange::GroupDisbanded,
                origin_commit_id: None,
            }],
            ..Default::default()
        };
        relay.fail_next_subscribe();
        client
            .observe_drained_session_events(&effects)
            .await
            .expect_err("the injected group subscription rebuild must fail the drain");
        assert!(client.has_pending_runtime_group_subscription_refresh());

        // Nothing is left to re-derive the intent from: the drained batch that
        // dirtied the routes is consumed, and the routing table reports no
        // further change, so the armed flag is the only surviving re-fire edge.
        assert!(!client.refresh_group_routes().unwrap().routing_changed);

        let subscriptions_before = relay.subscription_count();
        assert!(
            !client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .unwrap()
        );
        assert!(!client.has_pending_runtime_group_subscription_refresh());
        assert!(
            relay.subscription_count() > subscriptions_before,
            "the armed retry must actually re-issue the rebuild the drain lost"
        );
    }
}

#[cfg(test)]
mod transport_cursor_tests {
    use super::{clamped_transport_cursor, next_transport_cursor};
    use crate::CursorPersistence;

    const SKEW: u64 = 5 * 60;
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn frozen_policy_never_moves_the_cursor() {
        // A wake-collection runtime ingests but must
        // not ratchet the durable floor. Under `Frozen` the cursor is exactly
        // the loaded value regardless of what the delivery carries — a newer
        // in-range timestamp, an older one, or a far-future one.
        let loaded = Some(NOW - 100);
        assert_eq!(
            next_transport_cursor(CursorPersistence::Frozen, loaded, NOW, NOW, SKEW),
            loaded,
            "a newer in-range delivery must not advance a frozen cursor"
        );
        assert_eq!(
            next_transport_cursor(CursorPersistence::Frozen, loaded, NOW - 500, NOW, SKEW),
            loaded,
            "an older delivery must not move a frozen cursor either"
        );
        // A store that has never advanced stays `None`: `Frozen` means "never
        // advance", not "initialize". The save-time merge treats a `None`
        // in-memory side as "keep stored", so this can never wipe a
        // concurrently-advanced durable cursor.
        assert_eq!(
            next_transport_cursor(CursorPersistence::Frozen, None, NOW, NOW, SKEW),
            None,
            "a frozen cursor that never existed must stay absent"
        );
    }

    #[test]
    fn advance_policy_is_the_unchanged_clamped_monotonic_max() {
        // `Advance` is byte-for-byte the historical behavior: delegate to
        // `clamped_transport_cursor` (monotonic max with the mdk#182
        // future-skew clamp and poison heal, pinned by the tests below).
        assert_eq!(
            next_transport_cursor(CursorPersistence::Advance, Some(NOW - 100), NOW, NOW, SKEW),
            Some(NOW),
            "an in-range delivery advances the cursor under Advance"
        );
        assert_eq!(
            next_transport_cursor(CursorPersistence::Advance, None, NOW, NOW, SKEW),
            Some(NOW),
            "a first delivery initializes the cursor under Advance"
        );
        let poisoned = NOW + 10 * 365 * 24 * 60 * 60;
        assert_eq!(
            next_transport_cursor(CursorPersistence::Advance, Some(NOW), poisoned, NOW, SKEW),
            Some(NOW + SKEW),
            "the future-skew clamp still bounds a hostile created_at"
        );
    }

    #[test]
    fn in_range_timestamp_advances_cursor_unchanged() {
        // A normal present-dated message advances the cursor to its own value.
        assert_eq!(
            clamped_transport_cursor(Some(NOW - 100), NOW, NOW, SKEW),
            NOW
        );
        assert_eq!(clamped_transport_cursor(None, NOW, NOW, SKEW), NOW);
    }

    #[test]
    fn far_future_timestamp_is_clamped_to_now_plus_skew() {
        // A malicious far-future created_at must not move the cursor past
        // now + skew, so the relay `since` filter can never jump into the
        // future and halt reception (mdk#182).
        let poisoned = NOW + 10 * 365 * 24 * 60 * 60; // ~10 years ahead
        assert_eq!(
            clamped_transport_cursor(Some(NOW - 100), poisoned, NOW, SKEW),
            NOW + SKEW
        );
        assert_eq!(
            clamped_transport_cursor(None, poisoned, NOW, SKEW),
            NOW + SKEW
        );
    }

    #[test]
    fn cursor_stays_monotonic_against_older_timestamps() {
        // An older message never rewinds the persisted cursor.
        assert_eq!(
            clamped_transport_cursor(Some(NOW), NOW - 500, NOW, SKEW),
            NOW
        );
    }

    #[test]
    fn timestamp_just_inside_skew_window_is_accepted() {
        let within = NOW + SKEW - 1;
        assert_eq!(
            clamped_transport_cursor(Some(NOW), within, NOW, SKEW),
            within
        );
    }

    #[test]
    fn already_poisoned_cursor_is_healed_down_not_preserved() {
        // A cursor poisoned before this guard existed (a far-future value
        // persisted by a vulnerable version) must not be preserved forever by
        // the monotonic max. When a present-dated message arrives, the stored
        // cursor is clamped back to now + skew and then folded in, so the
        // account recovers to wall-clock instead of staying degraded
        // (mdk#182 — blocking adversarial finding).
        let poisoned = NOW + 10 * 365 * 24 * 60 * 60; // ~10 years ahead
        assert_eq!(
            clamped_transport_cursor(Some(poisoned), NOW, NOW, SKEW),
            NOW + SKEW,
            "a present-dated message must heal a poisoned future cursor down to now + skew"
        );
        // Once wall-clock advances past the healed value, a present-dated
        // message advances the cursor normally, proving the account is no
        // longer stuck in the future.
        let healed = clamped_transport_cursor(Some(poisoned), NOW, NOW, SKEW);
        let later = healed + 1_000;
        assert_eq!(
            clamped_transport_cursor(Some(healed), later, later, SKEW),
            later,
            "after healing, the cursor tracks present-dated messages again"
        );
    }
}

/// Wall clock for the epoch-stall detector's two time gates.
///
/// Wall clock rather than [`Instant`] because both gates have to survive a
/// restart: a device wedged for six hours must not buy a re-arm by being
/// force-killed, and a monotonic clock that restarts at zero would hand it one.
/// Read here rather than inside the detector, which stays I/O-free so its
/// policy can be unit-tested in isolation.
pub(crate) fn epoch_stall_now_ms() -> u64 {
    crate::notifications::unix_now_ms().max(0) as u64
}

/// Whether `retain_effect_projection` -> `observe_recovery_evidence` already
/// observed this ingest's `TransportDeferredCapacity` refusal via its matching
/// `GroupEvent::TransportObjectResourceRefused`, so `detect_epoch_stall` must
/// not observe the same refusal a second time.
fn ingest_outcome_already_observed_as_capacity_refusal(
    effects: &marmot_session::AccountIngestEffects,
) -> bool {
    match &effects.outcome {
        IngestOutcome::ResourceRefused {
            group_id,
            resource: cgka_traits::ingest::InboundResourceLimit::TransportDeferredCapacity,
        } => effects.effects.events.iter().any(|event| {
            matches!(
                event,
                cgka_traits::engine::GroupEvent::TransportObjectResourceRefused {
                    group_id: event_group,
                    resource: cgka_traits::ingest::InboundResourceLimit::TransportDeferredCapacity,
                    ..
                } if event_group == group_id
            )
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{scripted_account, solo_group};
    use super::{incomplete_full_history_repair, transport_reconciliation_record};
    use crate::tests::{
        ScriptedPushRelayClient, armed_group_ids, client_on_app_relay_plane, make_group_terminal,
    };
    use crate::{MarmotApp, SyncFailureStage, SyncSummary};
    use marmot_account::AccountHome;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    #[cfg(feature = "test-policy-overrides")]
    mod epoch_gap_retirement_tests;

    fn recovery_client(
        url: &str,
    ) -> impl Future<Output = (tempfile::TempDir, MarmotApp, crate::AppClient)> {
        crate::client::boxed(|| async move {
            let dir = tempfile::tempdir().unwrap();
            AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap();
            let app = MarmotApp::with_relay_and_config(
                dir.path(),
                url,
                crate::MarmotAppConfig::white_noise(),
            )
            .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
            let client = client_on_app_relay_plane(&app, "alice").await;
            (dir, app, client)
        })
    }

    /// #2151: the projection must preserve the source key carried by an
    /// authenticated reaction after retention retired the previous cached key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn received_reaction_preserves_its_carried_media_source_key() {
        let (_dir, account, _, app) = scripted_account("wss://reaction-projection.example");
        let mut client = app.client("alice").await.unwrap();
        let group = solo_group(&mut client, "reaction key").await;
        let (source, secret) = client.encrypted_media_secret(&group).unwrap();
        let carried = cgka_traits::EncryptedMediaSecret::new(secret);
        let reference = crate::MediaAttachmentReference {
            locators: vec![crate::MediaLocator {
                kind: "blossom-v1".into(),
                value: "https://media.example/party".into(),
            }],
            ciphertext_sha256: "11".repeat(32),
            plaintext_sha256: "22".repeat(32),
            nonce_hex: "33".repeat(12),
            file_name: "party.png".into(),
            media_type: "image/png".into(),
            version: "encrypted-media-v2".into(),
            source_epoch: source,
            source_epoch_identity: None,
            dim: None,
            thumbhash: None,
        };
        let storage = app.account_storage("alice").unwrap();
        let group_hex = hex::encode(group.as_slice());
        // Retention can retire the current epoch's cached key before another
        // attachment arrives in that same epoch. Use the real storage sweep to
        // reach that state rather than inventing a future source epoch.
        storage
            .app_storage()
            .record_app_event_with_retention(
                &storage_sqlite::StoredAppEvent {
                    group_id_hex: group_hex.clone(),
                    message_id_hex: "51".repeat(32),
                    source_message_id_hex: Some("52".repeat(32)),
                    source_epoch: Some(source),
                    direction: "received".into(),
                    sender: account.account_id_hex.clone(),
                    plaintext: String::new(),
                    kind: 9,
                    tags: vec![reference.imeta_tag()],
                    recorded_at: 1,
                    received_at: 1,
                    origin_commit_id: None,
                    moderation_grant: false,
                },
                Some(cgka_traits::app_event::AppMessageRetentionDecision {
                    retention_seconds: 1,
                    expires_at: Some(2),
                }),
            )
            .unwrap();
        storage
            .app_storage()
            .secure_prune_expired_app_events(&group_hex, 2, &account.account_id_hex, &|_, _| false)
            .unwrap();
        assert!(
            storage
                .app_storage()
                .encrypted_media_epoch_secret(
                    &hex::encode(group.as_slice()),
                    cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
                    source
                )
                .unwrap()
                .is_none()
        );
        client
            .project_received_message(
                crate::ReceivedMessage {
                    authority: None,
                    message_id_hex: "41".repeat(32),
                    source_message_id_hex: "42".repeat(32),
                    sender: account.account_id_hex,
                    sender_display_name: None,
                    group_id: group.clone(),
                    source_epoch: source,
                    retention: None,
                    plaintext: ":party:".into(),
                    kind: 7,
                    tags: vec![
                        vec!["e".into(), "43".repeat(32)],
                        vec![
                            "emoji".into(),
                            "party".into(),
                            "https://media.example/party".into(),
                        ],
                        reference.imeta_tag(),
                    ],
                    recorded_at: 1,
                    received_at: 1,
                },
                None,
                Some(&carried),
                None,
                &mut SyncSummary::default(),
            )
            .unwrap();
        let remembered = storage
            .app_storage()
            .encrypted_media_epoch_secret(
                &hex::encode(group.as_slice()),
                cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
                source,
            )
            .unwrap();
        assert!(
            remembered.as_deref() == Some(carried.as_bytes()),
            "reaction-only media must retain the authenticated source key"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn contested_fork_evidence_keeps_independent_recovery_demand() {
        use crate::client::history_recovery::epoch_stall::BackfillDecision;
        use cgka_traits::ingest::{DeferralLineage, IngestOutcome};
        use marmot_forensics::EpochStallBackfillTrigger;
        let (_dir, app, mut client) = recovery_client("wss://relay.example").await;
        let group = solo_group(&mut client, "evidence policy").await;
        let epoch = client.runtime.group_record(&group).unwrap().epoch.0;
        let storage = app.account_storage("alice").unwrap().app_storage();
        let fork = IngestOutcome::TransportDeferred {
            group_id: group.clone(),
            lineage: DeferralLineage::ContestedFork,
        };
        for index in 0..10 {
            client.detect_epoch_stall(
                Some(group.clone()),
                &format!("fork-{index}"),
                &fork,
                cgka_traits::transport::Timestamp(crate::unix_now_seconds()),
            );
        }
        assert!(client.pending_convergence_groups.contains(&group));
        assert!(
            storage.pending_epoch_backfill_intents().unwrap().is_empty(),
            "a pure fork schedules local work without inventing a missing input"
        );
        client.apply_backfill_decision(
            &group,
            epoch,
            BackfillDecision::Arm,
            EpochStallBackfillTrigger::UndecryptableThreshold,
        );
        assert_eq!(
            client.refresh_pending_recovery().await.unwrap(),
            super::EpochBackfillRunOutcome::Deferred
        );
        client.pending_convergence_groups.clear();
        client.detect_epoch_stall(
            Some(group.clone()),
            "fork-again",
            &fork,
            cgka_traits::transport::Timestamp(crate::unix_now_seconds()),
        );
        assert!(client.pending_convergence_groups.contains(&group));
        assert_eq!(storage.pending_epoch_backfill_intents().unwrap().len(), 1);
    }

    /// A resource refusal arms an ordinary epoch gap whose first runner visit
    /// begins at once. Every later refusal at that epoch, skipped or paced into
    /// a local reassessment, leaves the gap's demand and visit to the runner's
    /// own schedule: no re-arm, no wait, no wake.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_resource_refusal_arms_one_ordinary_runner_visit() {
        use cgka_traits::ingest::{InboundResourceLimit, IngestOutcome};
        let (_dir, app, mut client) = recovery_client("wss://relay.example").await;
        let group = solo_group(&mut client, "refused").await;
        let storage = app.account_storage("alice").unwrap().app_storage();
        let refused = IngestOutcome::ResourceRefused {
            group_id: group.clone(),
            resource: InboundResourceLimit::TransportDeferredCapacity,
        };
        let wake = client.routing.recovery_runner_wake();
        let wakes = || *wake.borrow();
        let gap = || {
            let demand = storage
                .pending_recovery_demands()
                .unwrap()
                .into_iter()
                .find(|demand| demand.cause == storage_sqlite::RecoveryCause::EpochGap)
                .expect("the refusal armed an epoch gap");
            let visit = storage.recovery_epoch_gap_retry(demand.ticket).unwrap();
            (demand.ticket, demand.eligibility, visit)
        };
        let before = wakes();
        client.detect_epoch_stall(
            Some(group.clone()),
            "refused-0",
            &refused,
            cgka_traits::transport::Timestamp(crate::unix_now_seconds()),
        );
        let (ticket, eligibility, visit) = gap();
        assert_eq!(eligibility, storage_sqlite::RecoveryEligibility::Ready);
        assert!(
            visit.is_some_and(|visit| visit.in_progress && visit.visits == 1),
            "the refusal's arm begins the runner's first visit"
        );
        assert_eq!(wakes(), before + 1);
        assert!(
            client
                .history_recovery
                .test_state()
                .pending_recovery_arm_writes
                .is_empty()
        );

        // The cap stays full, so every further message is refused too: first
        // skipped, then paced into a local reassessment on every refusal.
        let refuse = |client: &mut crate::AppClient, index| {
            client.detect_epoch_stall(
                Some(group.clone()),
                &format!("refused-{index}"),
                &refused,
                cgka_traits::transport::Timestamp(crate::unix_now_seconds()),
            );
        };
        for index in 1..10 {
            refuse(&mut client, index);
        }
        client.pending_convergence_groups.clear();
        client.history_recovery.test_state().epoch_stall =
            std::mem::take(&mut client.history_recovery.test_state().epoch_stall)
                .with_wedge_rearm_interval_ms(0);
        for index in 10..20 {
            refuse(&mut client, index);
        }
        assert!(client.pending_convergence_groups.contains(&group));
        let (after, eligibility, still) = gap();
        assert!(after == ticket, "a repeated refusal never re-arms the gap");
        assert_eq!(eligibility, storage_sqlite::RecoveryEligibility::Ready);
        assert_eq!(still, visit, "the runner alone moves its visit on");
        assert_eq!(
            wakes(),
            before + 1,
            "repeated refusals never wake the runner"
        );
        assert!(
            client
                .history_recovery
                .test_state()
                .pending_recovery_arm_writes
                .is_empty()
        );
    }

    /// A refusal arms its epoch gap even when it is stamped near this copy's
    /// Welcome, where a retained deferral would not count (mdk#3536). The
    /// engine kept nothing, and a refused recovery fetch leaves its second
    /// covered, so the gap is what fetches the event again once the backlog
    /// drains.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refusal_near_this_copys_welcome_still_arms_an_epoch_gap() {
        use cgka_traits::ingest::{InboundResourceLimit, IngestOutcome};
        use cgka_traits::storage::GroupStorage;
        let (_dir, app, mut client) = recovery_client("wss://relay.example").await;
        let group = solo_group(&mut client, "refused").await;
        // Model a Welcome-installed copy; one this device created has no
        // Welcome time to compare against.
        let storage = app.account_storage("alice").unwrap();
        let welcome_at = crate::unix_now_seconds();
        let mut record = storage.get_group(&group).unwrap();
        record.local_copy_welcome_created_at = Some(cgka_traits::transport::Timestamp(welcome_at));
        storage.put_group(&record).unwrap();

        client.detect_epoch_stall(
            Some(group.clone()),
            "near-the-welcome",
            &IngestOutcome::ResourceRefused {
                group_id: group.clone(),
                resource: InboundResourceLimit::TransportDeferredCapacity,
            },
            cgka_traits::transport::Timestamp(welcome_at - 60),
        );
        assert!(client.has_pending_epoch_backfill());
    }

    /// A commit or retry can release several retained messages in one effects batch.
    /// Each row needs its own source identity, including when no relay envelope
    /// triggered the batch. Replay must remain idempotent across observation seams.
    enum ReleasedBatchObservation {
        Scheduled,
        Send,
        Inbound,
    }

    async fn assert_released_message_batch_projects(observation: ReleasedBatchObservation) {
        use crate::messages::{AppMessageIntent, build_inner_event};
        use crate::{TimelineMessageQuery, unix_now_seconds};
        use cgka_traits::MemberId;
        let (_dir, account, _, app) = scripted_account("wss://batch-projection.example");
        let mut client = app.client("alice").await.unwrap();
        let group_id = solo_group(&mut client, "batch projection").await;
        let mut effects = marmot_session::AccountDeviceEffects::default();
        let mut sources = HashMap::new();
        for index in 0..3 {
            let payload = crate::messages::encode_inner_event(
                &build_inner_event(
                    &AppMessageIntent::Chat {
                        content: format!("released message {index}"),
                    },
                    &account.account_id_hex,
                    unix_now_seconds(),
                )
                .unwrap(),
            )
            .unwrap();
            let sent = client
                .runtime
                .send(cgka_traits::engine::SendIntent::AppMessage {
                    group_id: group_id.clone(),
                    payload: payload.clone(),
                    expected_epoch: None,
                    only_to_members: None,
                })
                .await
                .unwrap();
            assert!(sent.failures.is_empty());
            sources.insert(
                format!("released message {index}"),
                hex::encode(sent.reports[0].message_id.as_slice()),
            );
            effects
                .events
                .push(cgka_traits::engine::GroupEvent::MessageReceived {
                    authority: None,
                    group_id: group_id.clone(),
                    message_id: sent.reports[0].message_id.clone(),
                    sender: MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
                    sender_leaf_index: None,
                    epoch: client.runtime.group_record(&group_id).unwrap().epoch,
                    payload,
                    retention: None,
                    encrypted_media_secret: None,
                });
        }
        // A corrupt sender profile must not lose any already-ingested message,
        // including during drained-event replay below.
        app.shared_storage()
            .unwrap()
            .put_public_directory_user(&storage_sqlite::PublicDirectoryUserRecord {
                account_id_hex: account.account_id_hex.clone(),
                npub: String::new(),
                profile_json: Some("{".into()),
                relay_lists_json: serde_json::to_string(&crate::AccountRelayListStatus::empty())
                    .unwrap(),
                key_package_json: None,
                event_id_hex: None,
                event_kind: None,
                event_created_at: None,
                follows: Vec::new(),
                follows_created_at: 0,
            })
            .unwrap();
        assert!(
            app.directory()
                .display_names_for_account_ids(std::slice::from_ref(&account.account_id_hex))
                .is_err()
        );
        match observation {
            ReleasedBatchObservation::Scheduled => {
                client
                    .observe_scheduled_convergence_effects(&group_id, &effects)
                    .await
                    .unwrap();
            }
            ReleasedBatchObservation::Send => {
                client.observe_send_applied_effects(&effects).await.unwrap();
            }
            ReleasedBatchObservation::Inbound => {
                // Timestamp diagnostics must not read an unrelated retained row.
                // Corruption there must not prevent these authenticated effects
                // from projecting, including every later event in the batch.
                use cgka_traits::storage::MessageStorage;
                let storage = app.account_storage("alice").unwrap();
                let id = &effects
                    .events
                    .iter()
                    .find_map(|event| match event {
                        cgka_traits::engine::GroupEvent::MessageReceived { message_id, .. } => {
                            Some(message_id.clone())
                        }
                        _ => None,
                    })
                    .unwrap();
                let mut record = storage.get_message(id).unwrap();
                record.payload = vec![0xff];
                storage.put_message(&record).unwrap();
                // Simulate the explicit fetch and SDK notification overlap.
                // Both observations carry the same authenticated event identities.
                for _ in 0..2 {
                    client
                        .observe_account_device_effects(
                            &effects,
                            &mut SyncSummary::default(),
                            &sources["released message 2"],
                            unix_now_seconds(),
                        )
                        .await
                        .unwrap();
                }
            }
        }
        let timeline = app
            .timeline_messages_with_query(
                "alice",
                TimelineMessageQuery {
                    group_id_hex: Some(hex::encode(group_id.as_slice())),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(timeline.messages.len(), 3);
        for message in &timeline.messages {
            assert_eq!(
                message.source_message_id_hex.as_ref(),
                sources.get(&message.plaintext)
            );
        }
        let messages = app.messages("alice").unwrap();
        assert_eq!(messages.len(), 3);
        for index in 0..3 {
            assert!(
                messages
                    .iter()
                    .any(|m| m.plaintext == format!("released message {index}"))
            );
        }
        // Reopen uses the drained-event seam. Its stable identities must agree
        // with live projection, so the same durable events cannot create duplicates.
        client
            .observe_drained_session_events(&effects)
            .await
            .unwrap();
        let replayed = app.messages("alice").unwrap();
        assert_eq!(replayed.len(), messages.len());
        for (actual, mut expected) in replayed.into_iter().zip(messages) {
            // Re-observation stamps a fresh local receipt time. Stable message
            // identity, insertion order and contents must survive replay even
            // when it crosses a wall-clock second boundary.
            expected.received_at = actual.received_at;
            assert_eq!(actual, expected);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scheduled_convergence_projects_every_released_message() {
        assert_released_message_batch_projects(ReleasedBatchObservation::Scheduled).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_applied_effects_project_every_released_message() {
        assert_released_message_batch_projects(ReleasedBatchObservation::Send).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inbound_effects_project_every_released_message() {
        assert_released_message_batch_projects(ReleasedBatchObservation::Inbound).await;
    }

    fn armed_backfill(
        group_id: &cgka_traits::GroupId,
        stalled_epoch: u64,
    ) -> Vec<storage_sqlite::StoredEpochBackfillIntent> {
        vec![storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group_id.as_slice()),
            stalled_epoch,
        }]
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn released_receipts_preserve_only_the_surviving_unsaved_tail() {
        use cgka_traits::storage::MessageStorage;
        use cgka_traits::{EpochId, MessageId, MessageRecord, MessageState};

        for (pending_count, released_indices, expected_count) in [
            (3, vec![0, 3], 2),
            (0, vec![0], 0),
            (2, vec![3, 4], 0),
            (5, vec![0, 3], 3),
        ] {
            let (_dir, _, _, app) = scripted_account("wss://backfill.example");
            let mut client = app.client("alice").await.unwrap();
            let group = solo_group(&mut client, "seen tail").await;
            let storage = app.account_storage("alice").unwrap();
            let ids = (0..5)
                .map(|i| MessageId::new(vec![i; 32]))
                .collect::<Vec<_>>();
            let ring = ids
                .iter()
                .map(|id| hex::encode(id.as_slice()))
                .collect::<Vec<_>>();
            client.state.seen_events = ring.clone();
            client.seen_events_index = ring.iter().cloned().collect();
            client.pending_seen_event_count = pending_count;
            let expected_tail = ring[5 - pending_count..]
                .iter()
                .filter(|id| !released_indices.iter().any(|index| **id == ring[*index]))
                .cloned()
                .collect::<Vec<_>>();
            for index in &released_indices {
                let raw = MessageRecord {
                    id: ids[*index].clone(),
                    group_id: group.clone(),
                    epoch: EpochId(0),
                    state: MessageState::PeelDeferred,
                    payload: Vec::new(),
                    deferred_peel: None,
                };
                storage.put_message(&raw).unwrap();
                storage.release_message_for_replay(&raw).unwrap();
            }
            client.reconcile_released_transport_receipts().unwrap();
            assert_eq!(client.pending_seen_event_count, expected_count);
            let start = client.state.seen_events.len() - client.pending_seen_event_count;
            assert_eq!(client.state.seen_events[start..], expected_tail);
            assert_eq!(client.seen_events_index.len(), 5 - released_indices.len());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn released_backfill_restore_preserves_buffered_demand_for_the_next_pass() {
        let (_dir, app, mut client) = recovery_client("wss://backfill.example").await;
        let durable = solo_group(&mut client, "durable demand").await;
        let buffered = solo_group(&mut client, "failed persistence").await;
        let storage = app.account_storage("alice").unwrap().app_storage();
        storage
            .arm_epoch_backfill_intents(&armed_backfill(&durable, 5))
            .unwrap();
        client
            .history_recovery
            .test_state()
            .pending_recovery_arm_writes
            .insert(buffered.clone(), 8);
        client.restore_persisted_epoch_backfill_intents(
            storage.pending_epoch_backfill_intents().unwrap(),
        );
        assert_eq!(
            client
                .history_recovery
                .test_state()
                .pending_recovery_arm_writes
                .get(&buffered),
            Some(&8)
        );
        assert_eq!(
            client.refresh_pending_recovery().await.unwrap(),
            super::EpochBackfillRunOutcome::Deferred
        );
        assert!(
            client
                .history_recovery
                .test_state()
                .pending_recovery_arm_writes
                .is_empty()
        );
        let intents = storage.pending_epoch_backfill_intents().unwrap();
        let stalled_epoch = |group: &[u8]| {
            let group_id_hex = hex::encode(group);
            intents
                .iter()
                .find(|intent| intent.group_id_hex == group_id_hex)
                .map(|intent| intent.stalled_epoch)
        };
        assert_eq!(
            stalled_epoch(durable.as_slice()),
            Some(5),
            "flushing buffered demand must keep the durable intent"
        );
        assert_eq!(
            stalled_epoch(buffered.as_slice()),
            Some(8),
            "the buffered demand must reach storage on the next pass"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn released_backfill_reload_retries_after_consumption_without_reopen() {
        use cgka_traits::storage::MessageStorage;
        use cgka_traits::{EpochId, MessageId, MessageRecord, MessageState};

        let (_dir, _, _, app) = scripted_account("wss://backfill.example");
        let mut client = app.client("alice").await.unwrap();
        let group = solo_group(&mut client, "reload failure").await;
        let storage = app.account_storage("alice").unwrap();
        let raw = MessageRecord {
            id: MessageId::new(vec![0xfd; 32]),
            group_id: group.clone(),
            epoch: EpochId(client.group_mls_state(&group).unwrap().epoch),
            state: MessageState::PeelDeferred,
            payload: Vec::new(),
            deferred_peel: None,
        };
        let id_hex = hex::encode(raw.id.as_slice());
        client.seen_events_index.insert(id_hex.clone());
        client.state.seen_events.push(id_hex.clone());
        storage.put_message(&raw).unwrap();
        storage.release_message_for_replay(&raw).unwrap();
        client.fail_next_released_backfill_reload = true;
        assert!(matches!(
            client.reconcile_released_transport_receipts(),
            Err(crate::AppError::Storage(
                cgka_traits::storage::StorageError::Busy(_)
            ))
        ));
        assert!(
            client
                .history_recovery
                .test_state()
                .released_backfill_reload_pending
        );
        assert!(!client.seen_events_index.contains(&id_hex));
        assert!(!client.state.seen_events.contains(&id_hex));
        assert!(
            storage
                .consume_released_transport_receipts()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            storage
                .app_storage()
                .pending_epoch_backfill_intents()
                .unwrap()
                .len(),
            1
        );
        assert!(
            client.has_pending_epoch_backfill(),
            "durable demand remains visible even when the advisory reload fails"
        );

        // No new release and no reopen: the same client must retry the read
        // after acknowledgment has already emptied the durable journal.
        assert!(
            client
                .reconcile_released_transport_receipts()
                .unwrap()
                .is_empty()
        );
        assert!(client.has_pending_epoch_backfill());
        assert!(
            !client
                .history_recovery
                .test_state()
                .released_backfill_reload_pending
        );
        let pending = storage
            .app_storage()
            .pending_epoch_backfill_intents()
            .unwrap();
        assert_eq!(pending[0].group_id_hex, hex::encode(group.as_slice()));
        assert_eq!(pending[0].stalled_epoch, raw.epoch.0);

        // Successful reload disarms the flag: steady-state empty reconciles
        // must not pay for a full pending-intent read on every delivery.
        client.fail_next_released_backfill_reload = true;
        assert!(
            client
                .reconcile_released_transport_receipts()
                .unwrap()
                .is_empty()
        );
        assert!(client.fail_next_released_backfill_reload);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ingest_delivery_receipt_reload_failure_retains_committed_effects_and_runs_pq_scan() {
        use cgka_traits::storage::MessageStorage;
        use cgka_traits::{EpochId, MessageId, MessageRecord, MessageState};

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        AccountHome::open(dir_a.path())
            .create_account("alice")
            .unwrap();
        let bob_account = AccountHome::open(dir_b.path())
            .create_account("bob")
            .unwrap();
        let app_a = MarmotApp::with_relay(dir_a.path(), "wss://receipt-fault.example")
            .with_test_relay_client(relay.clone());
        let app_b = MarmotApp::with_relay(dir_b.path(), "wss://receipt-fault.example")
            .with_test_relay_client(relay.clone());
        let mut alice = app_a.client("alice").await.unwrap();
        let mut bob = app_b.client("bob").await.unwrap();
        alice.publish_key_package().await.unwrap();
        bob.publish_key_package().await.unwrap();

        let before_events = relay.published_events.lock().unwrap().len();
        let group_id = alice
            .create_group("receipt-fault-join", &[bob_account.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("created");
        let group_hex = hex::encode(group_id.as_slice());

        // Find the published gift-wrapped Welcome event addressed to Bob and
        // decode it through the adapter into a TransportDelivery.
        let welcome_event = relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .skip(before_events)
            .find(|event| event.kind == 1059)
            .cloned()
            .expect("published Welcome gift wrap");
        let delivery = bob
            .adapter
            .recovered_deliveries(transport_nostr_adapter::NostrRelayEvent {
                endpoint: cgka_traits::TransportEndpoint("wss://receipt-fault.example".into()),
                subscription_id: Some("receipt-fault-test".into()),
                event: welcome_event,
            })
            .await
            .unwrap()
            .pop()
            .expect("account inbox accepts Welcome gift wrap");

        // Arm `fail_next_released_backfill_reload` before taking the initial
        // admission receipt view (an empty reconcile leaves the flag armed),
        // then enqueue a released receipt on an existing group so the
        // post-ingest `client.transport_receipts()` call inside
        // `ingest_delivery` fails.
        let dummy_group = bob
            .create_group("dummy-receipt-group", &[])
            .await
            .unwrap()
            .operation
            .expect("created dummy group");
        bob.fail_next_released_backfill_reload = true;
        let initial_receipts = bob.transport_receipts().unwrap();
        let bob_storage = app_b.account_storage("bob").unwrap();
        let scanned = || {
            bob_storage
                .app_storage()
                .pq_key_scanned_groups()
                .unwrap()
                .contains(&group_hex)
        };
        assert!(!scanned());
        let raw = MessageRecord {
            id: MessageId::new(vec![0xfc; 32]),
            group_id: dummy_group,
            epoch: EpochId(0),
            state: MessageState::PeelDeferred,
            payload: Vec::new(),
            deferred_peel: None,
        };
        bob_storage.put_message(&raw).unwrap();
        bob_storage.release_message_for_replay(&raw).unwrap();

        let mut summary = SyncSummary::default();
        let err = crate::AppClient::ingest_delivery(
            initial_receipts,
            &delivery,
            &mut summary,
            super::InventoryWrite::Immediate,
        )
        .await
        .err();
        assert!(
            matches!(
                err,
                Some(crate::AppError::Storage(
                    cgka_traits::storage::StorageError::Busy(_)
                ))
            ),
            "expected injected receipt reload failure from ingest_delivery, got {err:?}"
        );
        assert_eq!(
            bob.pending_applied_effects.len(),
            1,
            "committed GroupJoined effects must stay queued when transport_receipts() fails"
        );
        assert!(
            scanned(),
            "note_peer_pq_keys must still populate group_pq_key_scans on receipt reload failure"
        );

        // Retry without re-delivering the Welcome: the retained batch must
        // project the joined group cleanly.
        bob.observe_drained_session_events(&Default::default())
            .await
            .unwrap();
        assert!(bob.pending_applied_effects.is_empty());
        assert_eq!(
            bob.state
                .groups
                .get(&group_id)
                .map(|group| group.profile.name.as_str()),
            Some("receipt-fault-join")
        );
    }

    /// The mixed case, observed through the production recovery seam: the
    /// live group survives the pass and stays owed to the recovery runner.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_backfill_run_drops_every_group_that_became_terminal() {
        let (_dir, _, _, app) = scripted_account("wss://backfill.example");
        let mut client = app.client("alice").await.unwrap();
        let live = solo_group(&mut client, "still a member").await;
        let departed = solo_group(&mut client, "departed").await;
        let queued_departed = solo_group(&mut client, "queued departed").await;
        let storage = app.account_storage("alice").unwrap().app_storage();
        let epoch = client.group_mls_state(&live).unwrap().epoch;

        let mut primary = armed_backfill(&live, epoch);
        primary.extend(armed_backfill(&departed, epoch));
        let queued = armed_backfill(&queued_departed, epoch);
        client.persist_epoch_backfill_intent(&primary).unwrap();
        client.persist_epoch_backfill_intent(&queued).unwrap();

        // Both groups turn terminal only after their intents were armed.
        make_group_terminal(&client, &departed, false);
        make_group_terminal(&client, &queued_departed, true);

        assert_eq!(
            client.refresh_pending_recovery().await.unwrap(),
            super::EpochBackfillRunOutcome::Deferred
        );
        assert_eq!(
            armed_group_ids(&client),
            vec![live.clone()],
            "only the group this device is still a member of may stay armed"
        );
        assert_eq!(
            storage
                .pending_epoch_backfill_intents()
                .unwrap()
                .iter()
                .map(|intent| intent.group_id_hex.clone())
                .collect::<Vec<_>>(),
            vec![hex::encode(live.as_slice())],
            "terminal groups must not keep a durable recovery marker"
        );
    }

    /// The production restore call site is the released-receipt seam, which
    /// already holds an account storage handle. Exercise it end to end so the
    /// durable clear cannot regress into a self-deadlock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn released_receipt_restore_retires_a_terminal_group_intent() {
        use cgka_traits::storage::MessageStorage;
        use cgka_traits::{EpochId, MessageId, MessageRecord, MessageState};

        let (_dir, _, _, app) = scripted_account("wss://backfill.example");
        let mut client = app.client("alice").await.unwrap();
        let departed = solo_group(&mut client, "departed").await;
        let storage = app.account_storage("alice").unwrap();
        let epoch = client.group_mls_state(&departed).unwrap().epoch;
        client
            .persist_epoch_backfill_intent(&armed_backfill(&departed, epoch))
            .unwrap();
        make_group_terminal(&client, &departed, false);

        let raw = MessageRecord {
            id: MessageId::new(vec![0xfc; 32]),
            group_id: departed.clone(),
            epoch: EpochId(epoch),
            state: MessageState::PeelDeferred,
            payload: Vec::new(),
            deferred_peel: None,
        };
        storage.put_message(&raw).unwrap();
        storage.release_message_for_replay(&raw).unwrap();
        client.reconcile_released_transport_receipts().unwrap();

        assert!(
            !client.has_pending_epoch_backfill(),
            "a released receipt must not re-arm a group this device is terminal in"
        );
        assert!(
            storage
                .app_storage()
                .pending_epoch_backfill_intents()
                .unwrap()
                .is_empty()
        );
    }

    /// The durable arm can sit at a later epoch than the in-memory intent
    /// holding it, so the clear must not key off the intent's epoch. Retiring
    /// the group's row retires it whatever epoch storage holds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn terminal_group_row_clears_whatever_epoch_storage_holds() {
        let (_dir, _, _, app) = scripted_account("wss://backfill.example");
        let mut client = app.client("alice").await.unwrap();
        let departed = solo_group(&mut client, "departed").await;
        let storage = app.account_storage("alice").unwrap().app_storage();

        client
            .persist_epoch_backfill_intent(&armed_backfill(&departed, 5))
            .unwrap();
        client
            .history_recovery
            .test_state()
            .pending_recovery_arm_writes
            .insert(departed.clone(), 5);
        // A later durable observation supersedes an older failed-write fact.
        // Terminal retirement must remove both without relying on epoch equality.
        storage
            .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
                group_id_hex: hex::encode(departed.as_slice()),
                stalled_epoch: 9,
            }])
            .unwrap();
        make_group_terminal(&client, &departed, false);

        client.refresh_pending_recovery().await.unwrap();
        assert!(!client.has_pending_epoch_backfill());
        assert!(
            storage.pending_epoch_backfill_intents().unwrap().is_empty(),
            "the terminal group keeps no intent at any epoch"
        );
    }

    fn arm_refusal(client: &mut crate::AppClient, departed: &cgka_traits::GroupId, epoch: u64) {
        use marmot_forensics::EpochStallBackfillTrigger;
        // The detector opens the run; `apply_backfill_decision` only consumes
        // the decision it returns.
        let decision = client
            .history_recovery
            .test_state()
            .epoch_stall
            .observe_resource_refusal(
                departed.clone(),
                cgka_traits::EpochId(epoch),
                crate::client::sync::epoch_stall_now_ms(),
            );
        client.apply_backfill_decision(
            departed,
            epoch,
            decision,
            EpochStallBackfillTrigger::ResourceRefusal,
        );
    }

    /// Dropping the intent and retiring the recovery run are two invariants. A
    /// group this device is terminal in must keep neither: an orphaned run goes
    /// on accumulating fruitless-completion evidence, and its durable evidence
    /// row is retired by nothing else.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_a_terminal_intent_also_retires_its_recovery_run() {
        let (_dir, _, _, app) = scripted_account("wss://backfill.example");
        let mut client = app.client("alice").await.unwrap();
        let departed = solo_group(&mut client, "departed").await;
        let storage = app.account_storage("alice").unwrap().app_storage();
        let epoch = client.group_mls_state(&departed).unwrap().epoch;

        arm_refusal(&mut client, &departed, epoch);
        assert!(
            client
                .history_recovery
                .test_state()
                .epoch_stall
                .has_signalled_at(&departed, cgka_traits::EpochId(epoch)),
            "the arm must open a recovery run to retire"
        );
        assert_eq!(
            storage.pending_epoch_backfill_intents().unwrap().len(),
            1,
            "the arm must persist the epoch-gap row"
        );

        make_group_terminal(&client, &departed, false);
        client.refresh_pending_recovery().await.unwrap();
        assert!(!client.has_pending_epoch_backfill());

        assert!(
            !client
                .history_recovery
                .test_state()
                .epoch_stall
                .has_signalled_at(&departed, cgka_traits::EpochId(epoch)),
            "the in-memory recovery run must be retired with the intent"
        );
        assert!(
            storage.pending_epoch_backfill_intents().unwrap().is_empty(),
            "the durable epoch-gap row must be retired with the intent"
        );
    }

    /// A quiet chat that missed a commit holds a message or two it cannot read,
    /// and never gets the threshold's worth. Once one is old enough it arms the
    /// recovery, also when a previous process retained it. What came before the
    /// newest message the chat read at its epoch arms nothing: the chat was not
    /// behind then.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_quiet_chat_recovers_from_one_message_that_stays_unreadable() {
        use crate::client::history_recovery::epoch_stall::EPOCH_STALL_QUIET_ARM_DELAY_MS;
        const DELAY: u64 = EPOCH_STALL_QUIET_ARM_DELAY_MS / 1_000;
        // Seconds ago: each unreadable message, the message read between or
        // after them, and the unreadable one the next look waits for.
        for (case, unreadable, read, arms, waits_for) in [
            ("old", &[DELAY + 60][..], None, 1, None),
            ("recent", &[60], None, 0, Some(60)),
            ("up to date", &[DELAY + 60], Some(DELAY + 30), 0, None),
            (
                "behind since",
                &[DELAY + 120, DELAY + 60],
                Some(DELAY + 90),
                1,
                None,
            ),
            (
                "maybe behind since",
                &[DELAY + 120, 60],
                Some(DELAY + 90),
                0,
                Some(60),
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let relay = Arc::new(ScriptedPushRelayClient::default());
            let (app, mut client, route) = crate::tests::undecryptable_probe_route(
                &dir,
                &relay,
                crate::MarmotAppConfig::white_noise(),
            )
            .await;
            let now = crate::unix_now_seconds();
            for age in unreadable {
                client
                    .ingest_received_delivery(route.probe(now - age, &format!("unreadable {age}")))
                    .await
                    .unwrap();
            }
            let epoch = client.group_mls_state(&route.group_id).unwrap().epoch;
            let storage = app.account_storage("alice").unwrap().app_storage();
            if let Some(age) = read {
                storage
                    .record_app_event(&storage_sqlite::StoredAppEvent {
                        group_id_hex: hex::encode(route.group_id.as_slice()),
                        message_id_hex: "51".repeat(32),
                        source_message_id_hex: Some("52".repeat(32)),
                        source_epoch: Some(epoch),
                        direction: "received".into(),
                        sender: "ee".repeat(32),
                        plaintext: "readable".into(),
                        kind: 9,
                        tags: Vec::new(),
                        // From a sender whose clock is a day fast.
                        recorded_at: now - age + 86_400,
                        received_at: now - age,
                        origin_commit_id: None,
                        moderation_grant: false,
                    })
                    .unwrap();
            }
            drop(client);

            let mut client = client_on_app_relay_plane(&app, "alice").await;
            client.refresh_pending_recovery().await.unwrap();
            let pending = storage.pending_epoch_backfill_intents().unwrap();
            assert_eq!(pending.len(), arms, "{case}");
            assert!(pending.iter().all(|gap| gap.stalled_epoch == epoch));
            assert_eq!(
                client.next_quiet_stall_arm_seconds(),
                waits_for.map(|age: u64| now - age + DELAY),
                "{case}: when the worker looks again"
            );
        }
    }

    /// A terminal transition while the gap is owed retires both demand and
    /// stall evidence, even without EOSE, and keeps what was admitted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replay_that_ends_terminal_escalates_nothing_and_leaves_no_evidence() {
        use crate::client::history_recovery::epoch_stall::BackfillDecision;
        use marmot_forensics::EpochStallBackfillTrigger;
        for (disbanded, admit_prefix) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let dir = tempfile::tempdir().unwrap();
            let relay = Arc::new(ScriptedPushRelayClient::default());
            let (app, mut client, route) = crate::tests::undecryptable_probe_route(
                &dir,
                &relay,
                crate::MarmotAppConfig::white_noise(),
            )
            .await;
            let group = route.group_id.clone();
            let epoch = client.group_mls_state(&group).unwrap().epoch;
            let storage = app.account_storage("alice").unwrap().app_storage();
            let _ = client
                .history_recovery
                .test_state()
                .epoch_stall
                .observe_resource_refusal(
                    group.clone(),
                    cgka_traits::EpochId(epoch),
                    super::epoch_stall_now_ms(),
                );
            client.apply_backfill_decision(
                &group,
                epoch,
                BackfillDecision::Arm,
                EpochStallBackfillTrigger::UndecryptableThreshold,
            );
            assert_eq!(storage.pending_epoch_backfill_intents().unwrap().len(), 1);
            let admitted_id = if admit_prefix {
                let delivery = route.probe(
                    crate::unix_now_seconds().saturating_sub(1),
                    "terminal-admitted-prefix",
                );
                let id = hex::encode(delivery.message.id.as_slice());
                client.ingest_received_delivery(delivery).await.unwrap();
                Some(id)
            } else {
                None
            };
            make_group_terminal(&client, &group, disbanded);
            client.queue_epoch_gap_handoffs();
            assert!(
                client
                    .history_recovery
                    .test_state()
                    .pending_epoch_stall_escalations
                    .is_empty()
            );
            assert!(
                !client
                    .history_recovery
                    .test_state()
                    .epoch_stall
                    .has_signalled_at(&group, cgka_traits::EpochId(epoch))
            );
            assert!(storage.pending_epoch_backfill_intents().unwrap().is_empty());
            if let Some(id) = admitted_id {
                assert!(
                    app.load_state("alice").unwrap().seen_events.contains(&id),
                    "terminal retirement cannot discard the admitted prefix"
                );
            }
        }
    }

    /// The retry the drop's ordering exists for. A failed durable retire must
    /// leave the intent row behind, because that row is the only thing that
    /// brings the group back through restore into the drop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_retire_keeps_the_intent_row_so_the_next_restore_retries() {
        let (_dir, _, _, app) = scripted_account("wss://backfill.example");
        let mut client = app.client("alice").await.unwrap();
        let departed = solo_group(&mut client, "departed").await;
        let storage = app.account_storage("alice").unwrap().app_storage();
        let epoch = client.group_mls_state(&departed).unwrap().epoch;

        arm_refusal(&mut client, &departed, epoch);
        assert_eq!(storage.pending_epoch_backfill_intents().unwrap().len(), 1);
        make_group_terminal(&client, &departed, false);

        client.fail_next_terminal_recovery_retire = true;
        client.restore_persisted_epoch_backfill_intents(
            storage.pending_epoch_backfill_intents().unwrap(),
        );
        assert!(
            armed_group_ids(&client).contains(&departed),
            "failed retirement must remain visible to the authoritative owner"
        );
        assert_eq!(
            storage.pending_epoch_backfill_intents().unwrap().len(),
            1,
            "a failed retire must keep the intent row that drives the retry"
        );
        assert!(
            client
                .history_recovery
                .test_state()
                .epoch_stall
                .has_signalled_at(&departed, cgka_traits::EpochId(epoch)),
            "the in-memory run stays until the durable retire succeeds"
        );

        // The next restore re-admits the surviving row and completes both.
        client.restore_persisted_epoch_backfill_intents(
            storage.pending_epoch_backfill_intents().unwrap(),
        );
        assert!(
            storage.pending_epoch_backfill_intents().unwrap().is_empty(),
            "the retried pass clears the intent row"
        );
        assert!(
            !client
                .history_recovery
                .test_state()
                .epoch_stall
                .has_signalled_at(&departed, cgka_traits::EpochId(epoch)),
            "the retried pass retires the in-memory run"
        );
    }

    #[test]
    fn capacity_refusal_dedup_matches_only_same_group_deferred_capacity_event() {
        use cgka_traits::engine::GroupEvent;
        use cgka_traits::ingest::{InboundResourceLimit, IngestOutcome};
        use cgka_traits::{GroupId, MessageId};

        let group_a = GroupId::new(vec![0xaa; 16]);
        let group_b = GroupId::new(vec![0xbb; 16]);
        let refusal_event = |group_id: GroupId, resource: InboundResourceLimit| {
            GroupEvent::TransportObjectResourceRefused {
                group_id,
                message_id: MessageId::new(vec![0x11; 32]),
                resource,
            }
        };

        let matching = marmot_session::AccountIngestEffects {
            outcome: IngestOutcome::ResourceRefused {
                group_id: group_a.clone(),
                resource: InboundResourceLimit::TransportDeferredCapacity,
            },
            effects: marmot_session::AccountDeviceEffects {
                events: vec![refusal_event(
                    group_a.clone(),
                    InboundResourceLimit::TransportDeferredCapacity,
                )],
                ..Default::default()
            },
            left_object_unpersisted: true,
            deferred_ratchet_tree_welcome: None,
        };
        assert!(super::ingest_outcome_already_observed_as_capacity_refusal(
            &matching
        ));

        let without_event = marmot_session::AccountIngestEffects {
            outcome: IngestOutcome::ResourceRefused {
                group_id: group_a.clone(),
                resource: InboundResourceLimit::TransportDeferredCapacity,
            },
            effects: marmot_session::AccountDeviceEffects::default(),
            left_object_unpersisted: true,
            deferred_ratchet_tree_welcome: None,
        };
        assert!(!super::ingest_outcome_already_observed_as_capacity_refusal(
            &without_event
        ));

        let other_group = marmot_session::AccountIngestEffects {
            outcome: IngestOutcome::ResourceRefused {
                group_id: group_a.clone(),
                resource: InboundResourceLimit::TransportDeferredCapacity,
            },
            effects: marmot_session::AccountDeviceEffects {
                events: vec![refusal_event(
                    group_b,
                    InboundResourceLimit::TransportDeferredCapacity,
                )],
                ..Default::default()
            },
            left_object_unpersisted: true,
            deferred_ratchet_tree_welcome: None,
        };
        assert!(!super::ingest_outcome_already_observed_as_capacity_refusal(
            &other_group
        ));

        let other_limit = marmot_session::AccountIngestEffects {
            outcome: IngestOutcome::ResourceRefused {
                group_id: group_a.clone(),
                resource: InboundResourceLimit::TransportDeferredCapacity,
            },
            effects: marmot_session::AccountDeviceEffects {
                events: vec![refusal_event(
                    group_a,
                    InboundResourceLimit::TransportDeferredRetryBudget,
                )],
                ..Default::default()
            },
            left_object_unpersisted: true,
            deferred_ratchet_tree_welcome: None,
        };
        assert!(!super::ingest_outcome_already_observed_as_capacity_refusal(
            &other_limit
        ));
    }

    #[test]
    fn durable_skip_record_requires_a_validated_route_hint() {
        let account = cgka_traits::MemberId::new(vec![0x11; 32]);
        let route_id = [0x22; 32];
        let mut delivery = cgka_traits::TransportDelivery {
            account_id: account.clone(),
            group_id_hint: Some(cgka_traits::GroupId::new(vec![0x33; 16])),
            message: cgka_traits::transport::TransportMessage {
                id: cgka_traits::MessageId::new(vec![0x44; 32]),
                payload: vec![0x55],
                timestamp: cgka_traits::transport::Timestamp(1_700_000_000),
                causal_deps: Vec::new(),
                source: cgka_traits::transport::TransportSource("nostr".to_owned()),
                envelope: cgka_traits::transport::TransportEnvelope::GroupMessage {
                    transport_group_id: route_id.to_vec(),
                },
            },
            received_at: cgka_traits::transport::Timestamp(1_700_000_001),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".to_owned()),
                plane: cgka_traits::TransportDeliveryPlane::Group,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        };

        assert_eq!(
            transport_reconciliation_record(&delivery),
            Some((
                storage_sqlite::TransportReconciliationRoute::Group(route_id),
                storage_sqlite::TransportReconciliationItem {
                    event_id: [0x44; 32],
                    created_at: 1_700_000_000,
                },
            ))
        );
        delivery.group_id_hint = None;
        assert_eq!(transport_reconciliation_record(&delivery), None);
    }

    fn held_subscriptions() -> impl Future<
        Output = (
            tempfile::TempDir,
            MarmotApp,
            Arc<ScriptedPushRelayClient>,
            crate::AppClient,
        ),
    > {
        crate::client::boxed(|| async {
            let dir = tempfile::tempdir().unwrap();
            AccountHome::open(dir.path())
                .create_account("alice")
                .unwrap();
            let relay = Arc::new(ScriptedPushRelayClient::default());
            relay.hold_replies(Some(crate::tests::every_reply));
            let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
                .with_test_relay_client(relay.clone());
            relay.connect_relays(&["wss://relay.example"]).await;
            let mut client = client_on_app_relay_plane(&app, "alice").await;
            client.sync_runtime_groups().await.unwrap();
            (dir, app, relay, client)
        })
    }

    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn eose_shortens_quiet_drain() {
        // The first drain runs before any relay has answered.
        let (_dir, _app, relay, mut client) = held_subscriptions().await;
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        client.sync_sdk_relay(None).await.unwrap();
        assert!(started.elapsed() >= crate::SDK_FIRST_SYNC_WAIT);
        assert!(started.elapsed() <= crate::SDK_FIRST_SYNC_WAIT + Duration::from_millis(1));
        relay.answer_held_replies().await;
        assert!(client.adapter.account_subscription_eose().await.complete());
        let started = tokio::time::Instant::now();
        client.sync_sdk_relay(None).await.unwrap();
        assert!(started.elapsed() >= super::EOSE_QUIET_WAIT);
        assert!(started.elapsed() <= super::EOSE_QUIET_WAIT + Duration::from_millis(1));
    }

    /// A relay that refuses a subscription for good will never report its
    /// end of stored events, so the drain stops waiting for it once every
    /// other relay has answered. The refusal is not evidence that history
    /// was served, so the replay stays incomplete and the live cursor is not
    /// promoted past it.
    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn dropped_refusal_shortens_quiet_drain_without_completing_replay() {
        // One REQ is refused instead of answered.
        let (_dir, _app, relay, mut client) = held_subscriptions().await;
        tokio::time::pause();
        client.sync_sdk_relay(None).await.unwrap();
        let subscriptions = relay.accepted_subscriptions();
        let refused = subscriptions
            .first()
            .expect("the account holds a subscription");
        for endpoint in refused.endpoints() {
            relay
                .close_subscription(
                    endpoint,
                    &refused.subscription_id(),
                    "restricted: not served here",
                )
                .await;
        }
        // Every other relay answers.
        let refused_id = refused.subscription_id();
        relay
            .release_held_replies(|subscription, _| subscription.subscription_id() != refused_id)
            .await;
        let progress = client.adapter.account_subscription_eose().await;
        assert!(progress.settled());
        assert!(!progress.complete());
        assert!(!client.live_cursor_promotion_ready().await.unwrap());
        let started = tokio::time::Instant::now();
        client.sync_sdk_relay(None).await.unwrap();
        assert!(started.elapsed() >= super::EOSE_QUIET_WAIT);
        assert!(started.elapsed() <= super::EOSE_QUIET_WAIT + Duration::from_millis(1));
    }

    /// Run `drain` while `input` keeps arriving, and return its slice and how
    /// long it took. Each `input` is 40 ms after the last, well inside every
    /// quiet wait, for three seconds of paused time.
    async fn drain_amid<F: Future<Output = ()>>(
        drain: impl Future<Output = super::DrainSliceOutput>,
        mut input: impl FnMut() -> F,
    ) -> (super::DrainSliceOutput, Duration) {
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let arrivals = async {
            for _ in 0..75 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                input().await;
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            drained = drain => (drained, started.elapsed()),
            () = arrivals => unreachable!("arrivals never end"),
        }
    }

    const ANSWERING: &str = "wss://relay.example";
    const SILENT: &str = "wss://silent.example";

    /// An account connected to a relay that answers and one that leaves every
    /// REQ unanswered.
    async fn client_with_a_silent_relay() -> (
        tempfile::TempDir,
        MarmotApp,
        Arc<ScriptedPushRelayClient>,
        crate::AppClient,
    ) {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        relay.hold_replies(Some(|_, endpoint| endpoint.as_str() == SILENT));
        let app =
            MarmotApp::with_relay(dir.path(), ANSWERING).with_test_relay_client(relay.clone());
        relay.connect_relays(&[ANSWERING, SILENT]).await;
        let client = client_on_app_relay_plane(&app, "alice").await;
        (dir, app, relay, client)
    }

    /// The route of the newest group REQ on the answering relay, and a sender
    /// of live messages on it, each handled before it resolves.
    fn live_group_messages(
        relay: &Arc<ScriptedPushRelayClient>,
    ) -> (
        [u8; 32],
        impl FnMut() -> futures::future::BoxFuture<'static, ()> + use<>,
    ) {
        use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag};

        let (request, route) = relay
            .accepted_subscriptions()
            .iter()
            .rev()
            .find_map(|subscription| match subscription {
                transport_nostr_adapter::NostrSubscription::GroupBatch { routes, .. }
                    if subscription
                        .endpoints()
                        .iter()
                        .any(|endpoint| endpoint.as_str() == ANSWERING) =>
                {
                    Some((
                        subscription.subscription_id(),
                        routes[0].transport_group_id.clone(),
                    ))
                }
                _ => None,
            })
            .expect("the group is subscribed");
        let route = <[u8; 32]>::try_from(route.as_slice()).unwrap();
        let relay = relay.clone();
        let keys = Keys::generate();
        let mut sent = 0;
        let live = move || {
            sent += 1;
            let event = transport_nostr_peeler::NostrTransportEvent::from_nostr_event(
                &EventBuilder::new(Kind::Custom(445), format!("{sent:064}"))
                    .tag(Tag::parse(["h", &hex::encode(route)]).unwrap())
                    .finalize(&keys)
                    .unwrap(),
            )
            .unwrap();
            let relay = relay.clone();
            let request = request.clone();
            Box::pin(async move {
                relay.deliver_relay_event(
                    &cgka_traits::TransportEndpoint(ANSWERING.to_owned()),
                    &request,
                    &event,
                );
                relay.replies_handled().await;
            }) as futures::future::BoxFuture<'static, ()>
        };
        (route, live)
    }

    /// Hold every live message of `route`, as the recovery runner does while
    /// it owes the group older history.
    async fn fence_live_messages(client: &crate::AppClient, route: [u8; 32]) {
        let ticket = client.adapter.replay_admission().await.fence_ticket();
        client
            .adapter
            .fence_replay(&transport_nostr_adapter::ReplayFencePlan {
                ticket,
                fences: vec![transport_nostr_adapter::ReplayFence {
                    route,
                    release_before: 0,
                }],
            })
            .await;
    }

    /// Live messages a fence holds cannot be admitted until the recovery
    /// runner answers it, so they do not keep a drain open (mdk#4967).
    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn live_messages_held_by_a_fence_do_not_extend_a_drain() {
        let (_dir, _app, relay, mut client) = client_with_a_silent_relay().await;
        client.create_group("fenced", &[]).await.unwrap();
        client.sync().await.unwrap();
        relay.replies_handled().await;
        let (route, mut live) = live_group_messages(&relay);
        fence_live_messages(&client, route).await;
        live().await;
        let observed = client.adapter.replay_admission().await;
        assert_eq!(
            observed.held_frames().map(|(route, _)| route).next(),
            Some(&route)
        );
        assert!(!observed.pending, "nothing but the fence holds it");
        drop(observed);
        assert!(client.adapter.account_subscription_input().await.settled);

        let (drained, took) = drain_amid(
            async {
                client
                    .sync_sdk_relay_bounded(None, super::OrdinaryDrainQuantum::default(), None)
                    .await
                    .unwrap()
            },
            &mut live,
        )
        .await;
        assert_eq!(drained.completion, super::DrainCompletion::Quiet);
        assert!(
            took <= super::EOSE_QUIET_WAIT + Duration::from_millis(1),
            "held messages kept the drain open for {took:?}"
        );
    }

    /// Live messages of one group keep arriving while a relay has not answered
    /// at all, and a drain that no slice bounds still ends after its first
    /// quiet wait. A fence holds the messages, or, when not `fenced`, their
    /// own group waits for the silent relay. The recovery owner hears of each.
    async fn drain_while_a_relay_is_silent(fenced: bool) {
        let (_dir, _app, relay, mut client) = client_with_a_silent_relay().await;
        let mut relays = vec![SILENT.to_owned()];
        if fenced {
            client.create_group("fenced", &[]).await.unwrap();
        } else {
            relays.push(ANSWERING.to_owned());
        }
        client
            .create_group_with_options(
                "silent",
                &[],
                crate::AppCreateGroupOptions {
                    relays: Some(relays),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        client.sync_runtime_groups().await.unwrap();
        relay.replies_handled().await;
        let (route, mut live) = live_group_messages(&relay);
        if fenced {
            fence_live_messages(&client, route).await;
        }
        live().await;
        let observed = client.adapter.replay_admission().await;
        assert_eq!(observed.held_frames().next().is_some(), fenced);
        assert!(observed.pending, "the silent relay still owes its history");
        let held = observed.fence_held_generation();
        drop(observed);
        assert!(!client.adapter.account_subscription_input().await.settled);
        let mut owner = client.adapter.replay_changes().await.unwrap();
        owner.mark_unchanged();

        let (drained, took) = drain_amid(
            async { client.sync_sdk_relay_inner(None, None, None).await.unwrap() },
            &mut live,
        )
        .await;
        assert_eq!(drained.completion, super::DrainCompletion::Quiet);
        assert!(
            took <= crate::SDK_FIRST_SYNC_WAIT + Duration::from_millis(1),
            "waiting messages kept the drain open for {took:?}"
        );
        assert!(owner.has_changed().unwrap(), "the recovery owner is told");
        let observed = client.adapter.replay_admission().await;
        assert_eq!(observed.fence_held_generation() != held, fenced);
    }

    /// A silent relay in one group does not let the messages a fence holds in
    /// another keep a drain open (mdk#4967).
    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn held_messages_do_not_extend_a_drain_while_another_group_waits() {
        drain_while_a_relay_is_silent(true).await;
    }

    /// Nor do a group's own live messages, which wait there for its silent
    /// relay (mdk#4967).
    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn messages_waiting_for_a_silent_relay_do_not_extend_a_drain() {
        drain_while_a_relay_is_silent(false).await;
    }

    /// Replay that keeps moving with nothing to admit, as history does before
    /// its relay ends the reply, ends the slice at its budget, not the drain:
    /// the worker gets its turn and comes back (mdk#4967).
    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn replay_with_nothing_to_admit_yields_the_slice() {
        let (_dir, _app, _relay, mut client) = held_subscriptions().await;
        let adapter = client.adapter.clone();
        let (drained, took) = drain_amid(
            async {
                client
                    .sync_sdk_relay_bounded(None, super::OrdinaryDrainQuantum::default(), None)
                    .await
                    .unwrap()
            },
            || adapter.change_replay_sources_for_test(),
        )
        .await;
        assert_eq!(drained.completion, super::DrainCompletion::Yielded);
        assert!(took >= super::ORDINARY_DRAIN_MAX_ELAPSED);
        assert!(
            took <= super::ORDINARY_DRAIN_MAX_ELAPSED + Duration::from_millis(1),
            "a slice with no work held the worker for {took:?}"
        );

        let resumed = tokio::time::Instant::now();
        let drained = client
            .sync_sdk_relay_bounded(None, super::OrdinaryDrainQuantum::for_slice(false), None)
            .await
            .unwrap();
        assert_eq!(drained.completion, super::DrainCompletion::Quiet);
        assert!(resumed.elapsed() <= crate::SDK_DRAIN_WAIT + Duration::from_millis(1));
    }

    type DrainFixture = (
        tempfile::TempDir,
        MarmotApp,
        crate::AppClient,
        u64,
        Vec<cgka_traits::TransportDelivery>,
        Vec<String>,
    );

    async fn build_two_party_drain_fixture(message_count: usize) -> DrainFixture {
        build_two_party_drain_fixture_with_config(
            message_count,
            crate::MarmotAppConfig::default(),
            false,
        )
        .await
    }

    async fn build_two_party_drain_fixture_with_config(
        message_count: usize,
        config: crate::MarmotAppConfig,
        audited: bool,
    ) -> DrainFixture {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let bob = home.create_account("bob").unwrap();
        let (published_events, texts) = {
            let setup_relay = Arc::new(ScriptedPushRelayClient::default());
            let setup_app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
                .with_test_relay_client(setup_relay.clone());
            setup_relay.connect_relays(&["wss://relay.example"]).await;
            crate::tests::remember_test_member_inbox(
                &setup_app,
                &bob.account_id_hex,
                "wss://relay.example",
            );
            let mut bob_client = client_on_app_relay_plane(&setup_app, "bob").await;
            bob_client.publish_key_package().await.unwrap();
            let mut alice = client_on_app_relay_plane(&setup_app, "alice").await;
            let group = alice
                .create_group("bounded-drain", &[bob.account_id_hex.as_str()])
                .await
                .unwrap()
                .operation
                .expect("eligible fixture members");
            bob_client.sync().await.unwrap();
            drop(alice);
            let published_before = setup_relay.published_events.lock().unwrap().len();
            let mut texts = Vec::with_capacity(message_count);
            for index in 0..message_count {
                let text = format!("bounded-msg-{index}");
                bob_client.send(&group, text.as_bytes()).await.unwrap();
                texts.push(text);
            }
            let published_events: Vec<transport_nostr_peeler::NostrTransportEvent> = setup_relay
                .published_events
                .lock()
                .unwrap()
                .iter()
                .skip(published_before)
                .filter(|event| event.kind == 445)
                .cloned()
                .collect();
            assert_eq!(published_events.len(), message_count);
            drop(bob_client);
            setup_app.close_storage().unwrap();
            (published_events, texts)
        };

        // Open Alice on a fresh app and scripted relay with a realistic cursor
        // rebuild lookback so subscriptions settle quietly with EOSE and live
        // cursor promotion eligibility matches production.
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let mut app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config)
            .with_test_relay_client(relay.clone());
        app.inner_mut().relay_plane =
            transport_nostr::MarmotRelayPlane::new_with_directory_fetcher_for_test(
                Some(Duration::from_secs(120)),
                relay.clone(),
                relay.clone(),
                false,
            );
        if audited {
            app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
                .unwrap();
        }
        relay.connect_relays(&["wss://relay.example"]).await;
        let cursor_before = crate::unix_now_seconds().saturating_sub(10_000);
        app.ensure_account_state("alice").unwrap();
        let mut seeded = app.load_state("alice").unwrap();
        seeded.last_transport_timestamp = Some(cursor_before);
        app.save_state(&seeded).unwrap();

        let mut alice = client_on_app_relay_plane(&app, "alice").await;
        alice.sync_runtime_groups().await.unwrap();
        relay.replies_handled().await;
        assert!(
            alice.adapter.account_subscription_eose().await.complete(),
            "fresh alice subscriptions settle EOSE"
        );
        alice.synchronize_native_replay().await.unwrap();
        assert_eq!(
            queue_depth(&app).await,
            0,
            "alice queue must start empty before controlled injection"
        );
        let mut deliveries = Vec::with_capacity(message_count);
        for event in published_events {
            let delivery = alice
                .adapter
                .recovered_deliveries(transport_nostr_adapter::NostrRelayEvent {
                    endpoint: cgka_traits::TransportEndpoint("wss://relay.example".to_owned()),
                    subscription_id: Some("bounded-drain-test".to_owned()),
                    event,
                })
                .await
                .unwrap()
                .pop()
                .expect("group route accepts bob message");
            deliveries.push(delivery);
        }
        (dir, app, alice, cursor_before, deliveries, texts)
    }

    async fn queue_depth(app: &MarmotApp) -> usize {
        app.inner
            .relay_plane
            .relay_health()
            .await
            .account_delivery_queue_depth
    }

    async fn queue_and_wait<'a>(
        app: &MarmotApp,
        deliveries: impl IntoIterator<Item = &'a cgka_traits::TransportDelivery>,
        expected: usize,
        reason: &str,
    ) {
        for delivery in deliveries {
            app.inner
                .relay_plane
                .route_account_delivery_for_test(delivery.clone());
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while queue_depth(app).await < expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect(reason);
    }

    fn assert_cursor_advanced(app: &MarmotApp, cursor_before: u64) {
        assert!(
            app.load_state("alice")
                .unwrap()
                .last_transport_timestamp
                .is_some_and(|ts| ts > cursor_before),
            "final quiet slice must advance and settle the durable cursor"
        );
    }

    async fn assert_first_slice_yields(alice: &mut crate::AppClient) {
        let slice1 = crate::client::boxed(|| {
            alice.sync_sdk_relay_bounded(
                None,
                super::OrdinaryDrainQuantum {
                    max_elapsed: super::ORDINARY_DRAIN_MAX_ELAPSED,
                    max_items: 2,
                    first_wait: true,
                },
                None,
            )
        })
        .await
        .expect("slice 1 yields cleanly");
        assert_eq!(slice1.completion, super::DrainCompletion::Yielded);
    }

    // Pauses the clock so CPU load cannot trip the elapsed cap before the
    // item-count cap under test.
    #[tokio::test(flavor = "current_thread")]
    async fn ordinary_drain_quantum_bounds_novel_skipped_and_mixed_input() {
        let (_dir, app, mut alice, cursor_before, deliveries, texts) =
            build_two_party_drain_fixture(32).await;
        let novel_20 = &deliveries[..20];
        let extra_12 = &deliveries[20..32];

        // 1. Continuous novel input (20 queued > ORDINARY_DRAIN_MAX_ITEMS=16):
        //    first slice must bound work without settling/advancing the
        //    persisted cursor or dropping input.
        queue_and_wait(&app, novel_20, 20, "20 novel deliveries queued").await;
        tokio::time::pause();

        let first_slice = alice.sync_sdk_relay(None).await.unwrap();
        assert_eq!(
            first_slice.messages.len() as u64,
            super::ORDINARY_DRAIN_MAX_ITEMS,
            "first slice must stop at ORDINARY_DRAIN_MAX_ITEMS"
        );
        assert!(
            queue_depth(&app).await > 0,
            "remaining novel deliveries must stay queued for the next slice"
        );
        assert_eq!(
            app.load_state("alice").unwrap().last_transport_timestamp,
            Some(cursor_before),
            "a yielded slice must not settle or advance the durable cursor prematurely"
        );

        let mut applied_texts: std::collections::HashSet<String> = first_slice
            .messages
            .into_iter()
            .map(|msg| msg.plaintext)
            .collect();
        let mut slices = 1usize;
        while queue_depth(&app).await > 0
            || app.load_state("alice").unwrap().last_transport_timestamp == Some(cursor_before)
        {
            slices += 1;
            assert!(slices <= 10, "bounded slices must converge");
            let next = alice.sync_sdk_relay(None).await.unwrap();
            applied_texts.extend(next.messages.into_iter().map(|msg| msg.plaintext));
        }
        for expected in &texts[..20] {
            assert!(
                applied_texts.contains(expected),
                "every novel delivery must be applied across slices: missing {expected}"
            );
        }
        assert_cursor_advanced(&app, cursor_before);

        // 2. Continuous already-received (skipped) input (20 queued): skip loop
        //    path must also obey the work quantum.
        tokio::time::resume();
        queue_and_wait(&app, novel_20, 20, "20 skipped deliveries queued").await;
        tokio::time::pause();

        let skipped_slice = alice.sync_sdk_relay(None).await.unwrap();
        assert!(skipped_slice.messages.is_empty());
        assert!(
            queue_depth(&app).await > 0,
            "skip-only loop path must also be bounded by the work quantum"
        );
        while queue_depth(&app).await > 0 {
            let _ = alice.sync_sdk_relay(None).await.unwrap();
        }

        // 3. Mixed novel (12) + already-received (12) input interleaved (24 total).
        tokio::time::resume();
        let mixed = novel_20
            .iter()
            .zip(extra_12)
            .flat_map(|(old, new)| [old, new]);
        queue_and_wait(&app, mixed, 24, "24 mixed deliveries queued").await;
        tokio::time::pause();

        let mixed_first = alice.sync_sdk_relay(None).await.unwrap();
        assert!(
            !mixed_first.messages.is_empty() && mixed_first.messages.len() < 12,
            "mixed novel+skipped slice must bound total work, got {} novel",
            mixed_first.messages.len()
        );
        assert!(
            queue_depth(&app).await > 0,
            "mixed traffic must leave remaining deliveries queued"
        );
        let mut mixed_texts: std::collections::HashSet<String> = mixed_first
            .messages
            .into_iter()
            .map(|msg| msg.plaintext)
            .collect();
        while queue_depth(&app).await > 0 {
            let next = alice.sync_sdk_relay(None).await.unwrap();
            mixed_texts.extend(next.messages.into_iter().map(|msg| msg.plaintext));
        }
        for expected in &texts[20..32] {
            assert!(
                mixed_texts.contains(expected),
                "every novel delivery in mixed traffic must be applied: missing {expected}"
            );
        }
    }

    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn ordinary_drain_elapsed_quantum_bounds_steady_stream_without_settling_cursor() {
        let (_dir, app, mut alice, cursor_before, deliveries, texts) =
            build_two_party_drain_fixture(12).await;
        tokio::time::pause();
        let plane = app.inner.relay_plane.clone();
        let producer = tokio::spawn(async move {
            for delivery in deliveries {
                // Arrive faster than EOSE_QUIET_WAIT (100ms) and SDK_DRAIN_WAIT (250ms)
                // so an unbounded drain would stay open for all 12 deliveries (900ms+).
                tokio::time::sleep(Duration::from_millis(75)).await;
                plane.route_account_delivery_for_test(delivery);
            }
        });

        let started = tokio::time::Instant::now();
        let first_slice = alice.sync_sdk_relay(None).await.unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed <= Duration::from_millis(600),
            "elapsed quantum must bound steady <SDK_DRAIN_WAIT stream, took {elapsed:?}"
        );
        assert!(
            !first_slice.messages.is_empty() && first_slice.messages.len() < 12,
            "steady stream must yield mid-stream, got {} messages",
            first_slice.messages.len()
        );
        assert_eq!(
            app.load_state("alice").unwrap().last_transport_timestamp,
            Some(cursor_before),
            "elapsed-bounded yielded slice must not settle/advance the durable cursor"
        );

        let mut applied_texts: std::collections::HashSet<String> = first_slice
            .messages
            .into_iter()
            .map(|msg| msg.plaintext)
            .collect();
        while !producer.is_finished()
            || queue_depth(&app).await > 0
            || app.load_state("alice").unwrap().last_transport_timestamp == Some(cursor_before)
        {
            let next = alice.sync_sdk_relay(None).await.unwrap();
            applied_texts.extend(next.messages.into_iter().map(|msg| msg.plaintext));
        }
        producer.await.unwrap();
        for expected in &texts {
            assert!(
                applied_texts.contains(expected),
                "every steady-stream delivery must be applied: missing {expected}"
            );
        }
        assert_cursor_advanced(&app, cursor_before);
    }

    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn one_shot_drain_cancellation_preserves_ingested_summary_on_client() {
        let (_dir, app, mut alice, _cursor_before, deliveries, texts) =
            build_two_party_drain_fixture(20).await;
        queue_and_wait(&app, &deliveries, 20, "20 deliveries queued").await;
        tokio::time::pause();

        // Cut off the one-shot drain, as `run_key_package_catch_up` does after
        // 15 s, during the post-delivery quiet wait after more than
        // `ORDINARY_DRAIN_MAX_ITEMS` deliveries have been ingested. Every
        // ingested delivery must remain parked on the client for publication.
        let cancelled = alice
            .sync_automatically_within(Duration::from_millis(50))
            .await;
        assert!(
            cancelled.is_err(),
            "drain should still be in its quiet wait when cancelled"
        );

        let retained = alice.take_pending_applied_sync_summary();
        let retained_texts: std::collections::HashSet<String> = retained
            .messages
            .into_iter()
            .map(|msg| msg.plaintext)
            .collect();
        for expected in &texts {
            assert!(
                retained_texts.contains(expected),
                "cancelling a one-shot drain must not drop earlier ingested deliveries: missing {expected}"
            );
        }
    }

    /// Cut off a one-shot drain that has handled one message and is no longer
    /// waiting for the next: the adapter's state is locked against it, so it
    /// hangs in a native turn after a second message, or without one, at its
    /// `closing` checkpoint. The wait for the next message cannot hang like
    /// this, because it has a time limit of its own.
    async fn cut_off_outside_the_wait(closing: bool) {
        let (_dir, app, mut alice, _cursor_before, deliveries, texts) =
            build_two_party_drain_fixture(2).await;
        queue_and_wait(&app, &deliveries[..1], 1, "the first message queued").await;
        let adapter = alice.adapter.clone();
        tokio::time::pause();
        let lock = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _reader = adapter.replay_admission().await;
            if closing {
                // Every later reader queues behind this writer.
                adapter.change_replay_sources_for_test().await;
            }
            app.inner
                .relay_plane
                .route_account_delivery_for_test(deliveries[1].clone());
            std::future::pending::<()>().await;
        };
        let cut_off = tokio::select! {
            cut_off = alice.sync_automatically_within(Duration::from_secs(5)) => cut_off,
            () = lock => unreachable!("the lock is held for good"),
        };
        assert!(cut_off.is_err(), "the drain hangs until it is cut off");

        let kept = alice.take_pending_applied_sync_summary().messages;
        let kept = kept.into_iter().map(|message| message.plaintext);
        let handled = if closing { 1 } else { 2 };
        assert_eq!(kept.collect::<Vec<_>>(), texts[..handled]);
    }

    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn one_shot_drain_cut_off_in_a_native_turn_keeps_its_messages() {
        cut_off_outside_the_wait(false).await;
    }

    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn one_shot_drain_cut_off_at_its_closing_checkpoint_keeps_its_messages() {
        cut_off_outside_the_wait(true).await;
    }

    #[cfg(feature = "test-policy-overrides")]
    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn failed_checkpoint_after_yielded_slice_audits_durable_cursor_bounds() {
        let config = crate::MarmotAppConfig::default().with_dev_fail_sync_before_boundary_save(2);
        let (_dir, app, mut alice, cursor_before, deliveries, _texts) =
            build_two_party_drain_fixture_with_config(6, config, true).await;

        queue_and_wait(&app, &deliveries, 6, "6 deliveries queued").await;
        tokio::time::pause();

        // Slice 1 yields at 2 deliveries (`2 > 2` is false, so its non-settling
        // checkpoint succeeds). In-memory `last_transport_timestamp` advances
        // while durable `checkpointed_transport_timestamp` remains `cursor_before`.
        assert_first_slice_yields(&mut alice).await;
        assert!(
            alice
                .state
                .last_transport_timestamp
                .is_some_and(|ts| ts > cursor_before),
            "yielded slice should advance in-memory transport timestamp"
        );
        assert_eq!(alice.checkpointed_transport_timestamp, Some(cursor_before));

        // Slice 2 processes the remaining 4 deliveries (`4 > 2`), tripping the
        // `BeforePersistence` checkpoint failure. Its `sync_drain` audit row
        // must report the durable cursor (`cursor_before`) for both bounds, not
        // the unpersisted in-memory timestamp learned in Slice 1.
        let err = alice
            .sync_sdk_relay_bounded(
                None,
                super::OrdinaryDrainQuantum {
                    max_elapsed: super::ORDINARY_DRAIN_MAX_ELAPSED,
                    max_items: 16,
                    first_wait: false,
                },
                None,
            )
            .await
            .err()
            .expect("slice 2 must fail checkpoint before persistence");
        assert!(
            err.source
                .to_string()
                .contains("injected catch-up boundary save failure"),
            "unexpected checkpoint error: {}",
            err.source
        );

        let rows = crate::client::recorded_v5_rows(&app, "sync_drain");
        let last_two = &rows[rows.len().saturating_sub(2)..];
        assert_eq!(last_two.len(), 2, "expected both slice audit rows");
        for row in last_two {
            assert_eq!(
                row["event"]["cursor_before_secs"],
                serde_json::json!(cursor_before),
                "sync_drain cursor_before_secs must report durable cursor: {row}"
            );
            assert_eq!(
                row["event"]["cursor_after_secs"],
                serde_json::json!(cursor_before),
                "sync_drain cursor_after_secs must stay at durable cursor on yield/failure: {row}"
            );
        }
    }

    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn native_turn_between_yielded_slices_cannot_promote_unsettled_ordinary_cursor() {
        let (_dir, app, mut alice, cursor_before, deliveries, _texts) =
            build_two_party_drain_fixture(2).await;

        queue_and_wait(&app, &deliveries, 2, "2 deliveries queued").await;
        tokio::time::pause();

        // Slice 1 yields at 2 deliveries, emptying the ordinary queue while
        // raising in-memory `state.last_transport_timestamp` above the durable
        // cursor `cursor_before` without settling it.
        assert_first_slice_yields(&mut alice).await;
        assert!(alice.ordinary_drain_yielded_cursor_fence);
        assert!(
            alice
                .state
                .last_transport_timestamp
                .is_some_and(|ts| ts > cursor_before)
        );
        assert_eq!(alice.checkpointed_transport_timestamp, Some(cursor_before));

        // Confirm every non-fence promotion prerequisite holds so both native
        // and live cursor promotion would otherwise proceed without the fence.
        assert_eq!(
            alice.app.cursor_persistence(),
            crate::CursorPersistence::Advance
        );
        assert!(
            alice
                .relay_plane
                .subscription_rebuild_lookback_secs()
                .is_some(),
            "fixture must configure a rebuild lookback so live promotion eligibility is tested"
        );
        assert!(
            alice.adapter.transport_cursor_settled(),
            "fixture must have a settled cursor floor before the yielded slice"
        );
        assert!(!alice.delivery_loss_blocks_cursor());
        let admission = alice.adapter.replay_admission().await;
        let generation = admission.generation();
        assert!(!admission.pending && !admission.spill_pending);
        drop(admission);
        alice.synchronize_native_replay().await.unwrap();
        assert!(
            alice.recovery_owner.native_replay_authorizes(generation),
            "fixture must satisfy native replay authorization so the fence is the sole blocker"
        );
        assert!(
            !alice.live_cursor_promotion_ready().await.unwrap(),
            "yielded ordinary drain fence must also block live cursor promotion"
        );
        // Positive control: clearing only the yielded-drain fence makes live
        // cursor promotion ready, proving the fence is the sole blocker.
        alice.ordinary_drain_yielded_cursor_fence = false;
        assert!(
            alice.live_cursor_promotion_ready().await.unwrap(),
            "clearing only the yielded-drain fence must make live cursor promotion ready"
        );
        alice.ordinary_drain_yielded_cursor_fence = true;
        assert!(
            !alice.live_cursor_promotion_ready().await.unwrap(),
            "re-arming the yielded-drain fence must block live cursor promotion again"
        );

        // Even when the ordinary queue is empty and a native cursor target is
        // armed, a native admission turn between yielded slices must NOT seal
        // or persist the unsettled ordinary cursor candidate.
        alice.recovery_owner.native_cursor_target = alice.state.last_transport_timestamp;
        let _ = alice.admit_native_turn(None).await.unwrap();
        assert_eq!(
            alice.checkpointed_transport_timestamp,
            Some(cursor_before),
            "native turn must not promote cursor while an ordinary drain slice is yielded"
        );
        assert_eq!(
            app.load_state("alice").unwrap().last_transport_timestamp,
            Some(cursor_before),
            "persisted cursor must stay at cursor_before until ordinary drain settles"
        );

        // Once the follow-up slice reaches Quiet, the fence clears and the
        // ordinary checkpoint settles the cursor durably.
        let slice2 = alice
            .sync_sdk_relay_bounded(None, super::OrdinaryDrainQuantum::for_slice(false), None)
            .await
            .expect("slice 2 settles cleanly");
        assert_eq!(slice2.completion, super::DrainCompletion::Quiet);
        assert!(!alice.ordinary_drain_yielded_cursor_fence);
        assert!(
            alice.live_cursor_promotion_ready().await.unwrap(),
            "live cursor promotion must resume once the quiet ordinary checkpoint clears the fence"
        );
        assert!(
            app.load_state("alice")
                .unwrap()
                .last_transport_timestamp
                .is_some_and(|ts| ts > cursor_before),
            "quiet ordinary checkpoint must settle the cursor and clear the fence"
        );
    }

    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn idle_drain_skips_directory() {
        let (_dir, _, _, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        app.shared_storage()
            .unwrap()
            .put_public_directory_user(&storage_sqlite::PublicDirectoryUserRecord {
                account_id_hex: "ab".repeat(32),
                npub: String::new(),
                profile_json: Some("{".into()),
                relay_lists_json: serde_json::to_string(&crate::AccountRelayListStatus::empty())
                    .unwrap(),
                key_package_json: None,
                event_id_hex: None,
                event_kind: None,
                event_created_at: None,
                follows: Vec::new(),
                follows_created_at: 0,
            })
            .unwrap();
        let before = app.directory_handle_acquire_count_for_test();
        assert!(
            app.directory().directory_entries().is_err(),
            "unrelated profile is corrupt"
        );
        let after_read = app.directory_handle_acquire_count_for_test();
        assert!(after_read > before);
        tokio::time::pause();
        let summary = client.sync_sdk_relay(None).await.unwrap();
        assert!(summary.messages.is_empty());
        assert_eq!(app.directory_handle_acquire_count_for_test(), after_read);
    }

    #[test]
    fn incomplete_full_history_repair_names_why_it_stayed_incomplete() {
        use crate::FullHistoryRepairIncompleteReason as Reason;
        for reason in [
            Reason::CoverageUnproven,
            Reason::Cancelled,
            Reason::Deadline,
        ] {
            let partial = SyncSummary {
                joined_groups: vec![cgka_traits::GroupId::new(vec![0x42])],
                ..SyncSummary::default()
            };
            let error = incomplete_full_history_repair(partial.clone(), reason, false);
            assert_eq!(*error.partial_summary, partial);
            assert!(
                error.source.to_string().contains(reason.as_str()),
                "the caller must be able to distinguish why the repair stayed incomplete",
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn repair_before_the_worker_seats_its_runner_is_coverage_unproven() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        // The actual local-open stage precedes the worker's fallible runner
        // preparation. It has no network or runner yet.
        let mut client = app
            .local_client_with_relay_plane("alice", &app.inner.relay_plane, None)
            .await
            .unwrap();
        for cancelled in [false, true] {
            let error = client
                .repair_full_history_cancellable(&|| cancelled, None)
                .await
                .unwrap_err();
            let expected = if cancelled {
                crate::FullHistoryRepairIncompleteReason::Cancelled
            } else {
                crate::FullHistoryRepairIncompleteReason::CoverageUnproven
            };
            assert!(matches!(
                error.source,
                crate::AppError::FullHistoryRepairIncomplete {
                    reason,
                    delivery_loss_pending: false,
                } if reason == expected
            ));
            assert_eq!(*error.partial_summary, SyncSummary::default());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn uncertified_full_history_repair_keeps_the_buffered_prefix() {
        let (_dir, _, _, app) = scripted_account("wss://relay.example");
        let mut client = client_on_app_relay_plane(&app, "alice").await;
        let ingested = SyncSummary {
            joined_groups: vec![cgka_traits::GroupId::new(vec![0x42])],
            ..SyncSummary::default()
        };
        client.pending_failed_sync_summary.merge(ingested.clone());

        let failure = client
            .repair_full_history()
            .await
            .expect_err("without a comparison backend nothing certifies full history");

        assert_eq!(
            failure.classification().failure_stage,
            SyncFailureStage::RelayReceive
        );
        assert!(
            failure
                .source
                .to_string()
                .contains("full_history_coverage_unproven")
        );
        // The repair checkpoints nothing of the live tail: the durable prefix
        // stays buffered for the next checkpoint instead of being dropped.
        let mut buffered = *failure.partial_summary;
        buffered.merge(std::mem::take(&mut client.pending_failed_sync_summary));
        assert_eq!(buffered, ingested);
    }
}

#[cfg(test)]
mod own_echo_tests;

#[cfg(test)]
mod queued_outbound_schedule_tests;

#[cfg(test)]
mod routed_loss_observation_tests {
    use std::sync::Arc;

    use storage_sqlite::{RecoveryLossCause, TransportReconciliationRoute};

    use crate::client::history_recovery::recovery_coverage::scenario_tests::{
        fixture, relay, routes,
    };

    /// Under an overflow storm the marker writer is usually mid-write when
    /// the worker observes a generation, so the observation runs past the
    /// durable count. It carries the router's routes, so the generation stays
    /// routed: only the route that lost deliveries loses coverage, from the
    /// earliest one dropped there, and the inbox keeps its live boundary.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_observation_past_the_durable_count_keeps_the_routers_routes() {
        let mut fixture = fixture().await;
        let app = fixture.storage.app_storage();
        let group = routes(&fixture.client)
            .into_iter()
            .find(|route| matches!(route, TransportReconciliationRoute::Group(_)))
            .unwrap();
        let TransportReconciliationRoute::Group(group_id) = group else {
            unreachable!()
        };
        let inbox = TransportReconciliationRoute::Inbox;
        let dropped_at = crate::unix_now_seconds() - 20;
        for route in [&inbox, &group] {
            assert!(
                app.recovery_coverage_covers(route, &[relay()], dropped_at, dropped_at)
                    .unwrap(),
                "a live boundary covers each route"
            );
        }
        let inbox_before = app.recovery_coverage_ranges(&inbox, &relay()).unwrap();

        // No marker write ever lands, so the whole generation is past the
        // durable count.
        let relay_plane = fixture.client.app.inner.relay_plane.clone();
        let account = fixture.client.adapter.account_id().clone();
        assert!(relay_plane.disable_account_delivery_spill_for_test(&account));
        assert!(relay_plane.set_account_delivery_recovery_marker_for_test(
            &account,
            Arc::new(|_, _, _, _| {
                Err(transport_nostr::AccountDeliveryRecoveryMarkerError::Retryable)
            }),
        ));
        for index in 0..=transport_nostr::ACCOUNT_DELIVERY_BUFFER {
            let delivery = fixture
                .client
                .adapter
                .recovered_deliveries(transport_nostr_adapter::NostrRelayEvent {
                    endpoint: cgka_traits::TransportEndpoint("wss://relay.example".into()),
                    subscription_id: None,
                    event: crate::tests::epoch_gap_probe(
                        &hex::encode(group_id),
                        dropped_at,
                        &format!("storm-{index}"),
                    ),
                })
                .await
                .unwrap()
                .pop()
                .expect("the group route receives the probe");
            relay_plane.route_account_delivery_for_test(delivery);
        }
        let observed = fixture.client.adapter.pending_delivery_overflow().unwrap();
        assert!(observed.dropped > 0);
        fixture.client.observe_delivery_overflow(observed).unwrap();

        let reach = app
            .recovery_loss_reach("alice", RecoveryLossCause::Queue)
            .unwrap();
        assert_eq!(reach.every_route_from, None, "the generation stays routed");
        assert_eq!(reach.routes, [(group.clone(), dropped_at)].into());
        assert_eq!(
            app.recovery_coverage_ranges(&inbox, &relay()).unwrap(),
            inbox_before,
            "the inbox lost nothing"
        );
        assert!(
            !app.recovery_coverage_covers(&group, &[relay()], dropped_at, dropped_at)
                .unwrap(),
            "the group owes from its earliest drop"
        );
    }
}

#[cfg(test)]
mod projection_retry_tests;

#[cfg(test)]
mod ingest_product_outcome_tests {
    use cgka_traits::InputRejectionCategory as Category;
    use cgka_traits::ingest::IngestOutcome;

    /// A Welcome naming another KeyPackage of this account is counted apart
    /// from a copy this device already has: a device that sees only its
    /// siblings' Welcomes cannot join, and counting those as copies hid it.
    #[test]
    fn a_welcome_for_another_device_is_not_counted_as_a_copy() {
        let ignored =
            |category| super::ingest_product_outcome(&IngestOutcome::Ignored { category });
        assert_eq!(ignored(Category::NotAddressedToThisDevice), Some("absent"));
        assert_eq!(ignored(Category::Duplicate), Some("duplicate"));
        assert_eq!(ignored(Category::OwnEcho), Some("duplicate"));
    }
}

#[cfg(test)]
mod idle_checkpoint_tests {
    use super::fixtures::scripted_account;

    /// An idle sync prefix (no delivery, nothing pending) still checks for a
    /// commit another connection made: the chat list a foreign archive changed
    /// is rebuilt, never served stale (mdk#3805 review).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_sync_checkpoint_still_sees_a_foreign_commit() {
        let (_dir, _, _, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group("archived elsewhere", &[])
            .await
            .unwrap()
            .operation
            .unwrap();
        let probe = crate::tests::fault_connection(&app);
        async fn idle_checkpoint(app: &crate::MarmotApp, client: &mut crate::AppClient) -> bool {
            {
                let context = app.account_context("alice");
                let mut list = context.open.chat_list.lock();
                let generation = list.generation();
                list.record_prepared(generation);
            }
            assert!(
                client
                    .checkpoint_sync_prefix(&mut crate::SyncSummary::default(), false, 0)
                    .await
                    .is_ok()
            );
            app.account_context("alice")
                .open
                .chat_list
                .lock()
                .is_stale()
        }
        // Settle what the open and the create left pending.
        client
            .save_state_with_pending_local_group_deletion_frontier_clears()
            .unwrap();
        idle_checkpoint(&app, &mut client).await;
        assert!(
            !idle_checkpoint(&app, &mut client).await,
            "nothing changed: the list stays warm"
        );

        probe
            .execute(
                "UPDATE account_groups SET archived = 1 WHERE group_id_hex = ?1",
                [hex::encode(group.as_slice())],
            )
            .unwrap();
        assert!(
            idle_checkpoint(&app, &mut client).await,
            "the foreign archive invalidates the chat list"
        );
    }
}

#[cfg(test)]
mod stale_projection_tests {
    use super::fixtures::scripted_account;
    use cgka_traits::engine::GroupEvent;
    use cgka_traits::types::MemberId;

    fn drained(events: Vec<GroupEvent>) -> marmot_session::AccountDeviceEffects {
        marmot_session::AccountDeviceEffects {
            events,
            ..Default::default()
        }
    }

    /// A projection that fails leaves the mirrored record as it was, so the
    /// group's messages take the full projection until one succeeds, which
    /// refreshes the record (mdk#3805 review): the fast path for plain
    /// messages never keeps a stale record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_projection_heals_on_the_next_message() {
        let (_dir, _, _, app) = scripted_account("wss://relay.example");
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group("current", &[])
            .await
            .unwrap()
            .operation
            .unwrap();
        // A refresh that never landed left the mirrored name behind.
        client.state.groups.get_mut(&group).unwrap().profile.name = "behind".into();
        let epoch = client.runtime.group_record(&group).unwrap().epoch;

        client.force_event_group_projection_unavailable = true;
        client.enqueue_effect_projection(
            &drained(vec![GroupEvent::EpochChanged {
                group_id: group.clone(),
                from: epoch,
                to: epoch,
            }]),
            "",
            crate::unix_now_seconds(),
            true,
        );
        client
            .retry_applied_effect_projections(&mut super::SyncSummary::default())
            .await
            .unwrap();
        assert!(client.stale_projection_groups.contains(&group));
        assert!(!super::plain_message_on_mirrored_group(
            &GroupEvent::MessageReceived {
                authority: None,
                group_id: group.clone(),
                message_id: cgka_traits::MessageId::new(vec![1; 32]),
                sender: MemberId::new(vec![2; 32]),
                sender_leaf_index: None,
                epoch,
                payload: Vec::new(),
                retention: None,
                encrypted_media_secret: None,
            },
            &client.state.groups,
            &client.stale_projection_groups,
        ));

        client.force_event_group_projection_unavailable = false;
        let sender_hex = app.account_home().account("alice").unwrap().account_id_hex;
        let payload = crate::messages::encode_inner_event(
            &crate::messages::build_inner_event(
                &crate::messages::AppMessageIntent::Chat {
                    content: "heals".to_owned(),
                },
                &sender_hex,
                crate::unix_now_seconds(),
            )
            .unwrap(),
        )
        .unwrap();
        client.enqueue_effect_projection(
            &drained(vec![GroupEvent::MessageReceived {
                authority: None,
                group_id: group.clone(),
                message_id: cgka_traits::MessageId::new(vec![3; 32]),
                sender: MemberId::new(hex::decode(&sender_hex).unwrap()),
                sender_leaf_index: None,
                epoch,
                payload,
                retention: None,
                encrypted_media_secret: None,
            }]),
            "",
            crate::unix_now_seconds(),
            true,
        );
        client
            .retry_applied_effect_projections(&mut super::SyncSummary::default())
            .await
            .unwrap();
        assert!(client.stale_projection_groups.is_empty());
        assert_eq!(
            client.state.groups.get(&group).unwrap().profile.name,
            "current"
        );
    }

    /// Regression test for mdk#4079: scheduled convergence ticks with no
    /// observable effects (including yielded continuation slices) must skip
    /// best-effort invite recovery scans, while effectful passes still run them.
    #[tokio::test]
    async fn noop_scheduled_convergence_skips_invite_recovery_scan() {
        use cgka_traits::OutboundIntentStorage;

        let dir = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        home.create_account("bob").unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://noop-convergence.example");
        let mut bob = app.client("bob").await.unwrap();
        let key_package = bob.runtime.prepare_fresh_key_package(vec![]).await.unwrap();
        drop(bob);
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group("noop-skip-invite-recovery", &[])
            .await
            .unwrap()
            .operation
            .expect("group created");

        let commit_id = cgka_traits::MessageId::new(vec![0xd4; 32]);
        app.account_storage("alice")
            .unwrap()
            .put_own_commit_intent(&cgka_traits::storage::OwnCommitIntent {
                commit_id: commit_id.clone(),
                group_id: group.clone(),
                source_epoch: cgka_traits::EpochId(0),
                intent: cgka_traits::engine::SendIntent::Invite {
                    group_id: group.clone(),
                    key_packages: vec![key_package],
                    initial_admins: vec![],
                },
                baseline: cgka_traits::storage::OwnCommitBaseline::None,
                reinvite: Some(cgka_traits::storage::ReinviteRetry::default()),
                reissue_attempts: 0,
                created_at_ms: 0,
            })
            .unwrap();

        let lookup_attempts = || {
            app.account_storage("alice")
                .unwrap()
                .list_own_commit_intents(Some(&group))
                .unwrap()
                .into_iter()
                .find(|record| record.commit_id == commit_id)
                .and_then(|record| record.reinvite)
                .map(|retry| retry.lookup_attempts)
                .unwrap()
        };

        let empty = marmot_session::AccountDeviceEffects::default();
        assert!(!super::effects_have_observable_work(&empty));
        client
            .finish_scheduled_convergence_effects(&group, &empty)
            .await
            .unwrap();
        assert_eq!(
            lookup_attempts(),
            0,
            "empty convergence tick must skip invite recovery scan"
        );

        let yielded_only = marmot_session::AccountDeviceEffects {
            pending_convergence: vec![group.clone()],
            ..Default::default()
        };
        assert!(!super::effects_have_observable_work(&yielded_only));
        client
            .finish_scheduled_convergence_effects(&group, &yielded_only)
            .await
            .unwrap();
        assert_eq!(
            lookup_attempts(),
            0,
            "continuation-only convergence slice must skip invite recovery scan"
        );

        let effectful = marmot_session::AccountDeviceEffects {
            events: vec![GroupEvent::EpochChanged {
                group_id: group.clone(),
                from: cgka_traits::EpochId(0),
                to: cgka_traits::EpochId(1),
            }],
            ..Default::default()
        };
        assert!(super::effects_have_observable_work(&effectful));
        client
            .finish_scheduled_convergence_effects(&group, &effectful)
            .await
            .unwrap();
        assert_eq!(
            lookup_attempts(),
            1,
            "effectful convergence pass must still run invite recovery"
        );
    }
}

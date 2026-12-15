use zeroize::Zeroizing;

use crate::RuntimePerformanceOperation as RuntimeOp;
use marmot_observability::Outcome as TelemetryOutcome;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{
    Arc, Mutex as StdMutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

use cgka_traits::engine::GroupEvent;
use cgka_traits::storage::{KeyPackageBundleStorage, MaintenanceStorage};
use cgka_traits::transport_adapter::TransportEndpointRejectionCategory;
use cgka_traits::{GroupId, MemberId, SecretBytes, TransportAdapterError, TransportEndpoint};
use futures::stream::{FuturesUnordered, StreamExt};
use marmot_account::{
    AccountHome, AccountHomeError, AccountSetupKind, AccountSetupPhase, AccountSummary,
    ExternalSetupOrigin, Nip46Removal,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, broadcast, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};

use crate::client::read_state::read_state_channel;
use crate::client::sign_out::{SiblingSignOut, SignOutAdminLeave, SignOutLeave};
use crate::directory_resources::directory_account;
use crate::ids::{account_id_hex_from_ref, normalize_group_id_hex_app};
use crate::messages::AppMessageIntent;
use crate::notifications;
use crate::performance_timer::PerformanceTimer;
use crate::{
    ACCOUNT_SETUP_ADVISORY_WAIT, APP_RUNTIME_ACCOUNT_READY_WAIT, APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT,
    APP_RUNTIME_LOCAL_WORKER_RESPONSE_WAIT, APP_RUNTIME_LONG_WORKER_RESPONSE_WAIT,
    APP_RUNTIME_RELAY_REBUILD_LOOKBACK, APP_RUNTIME_WORKER_RESPONSE_WAIT, AccountCatchUpFailure,
    AccountKeyPackageInventoryEntry, AccountKeyPackageRecord, AccountKeyPackageRelayEvent,
    AccountRelayListBootstrap, AccountRelayListStatus, AccountUnread, AppBlobEndpoint,
    AppCreateGroupOptions, AppDisbandRequest, AppError, AppGroupConversationSnapshot,
    AppGroupMemberRecord, AppGroupMlsState, AppGroupRecord, AppGroupRoster, AppMessageQuery,
    AppMessageRecord, AppProjectionUpdate, AppQuarantinedGroup, AuditLogDeleteOutcome,
    AuditLogFile, AuditLogRetention, AuditLogSettings, AuditLogSource, AuditLogTrackerUpdateResult,
    BackgroundNotificationCollection, BackupSettings, ChatListRow, ChatNotificationMode,
    ChatNotificationSettings, ChatPinState, ExistingDirectConversation, GroupInviteDeclineResult,
    GroupPushDebugInfo, MAX_SEEN_EVENT_IDS, MarmotApp, MarmotRelayPlane, MarmotServiceEndpoints,
    MediaAttachmentReference, MediaDownloadResult, MediaUploadRequest, MediaUploadResult,
    MessageDraft, MessageDraftAttachment, MessageDraftSummary, NotificationCollectionStatus,
    NotificationSettings, NotificationUpdate, NotificationWakeSource, PendingWelcomeDelivery,
    PushPlatform, PushRegistration, PushRegistrationShareOutcome, PushRegistrationSyncResult,
    PushServerKemConfig, ReceivedMessage, RecoveryWords, RelayTelemetryExportConfig,
    RelayTelemetryRuntimeConfig, RelayTelemetrySettings, RetentionSweepReport,
    SecureDeleteExpiredResult, SendSummary, TimelineMessageQuery, TimelineMessageRecord,
    TimelinePage, UserDirectoryRefresh, UserProfileMetadata, WELCOME_WAVE_SHUTDOWN_WAIT,
    default_profile_pseudonym, unix_now_seconds,
};
use marmot_observability::{
    AppPerformanceOperation, AppPerformanceTelemetry, SyncErrorClass, SyncFailureClassification,
    SyncFailureStage, bounded_advisory_step,
};
use nostr::prelude::PublicKey;
use nostr_directory::DirectorySyncHandle;

const MEDIA_COMMAND_QUEUE_LIMIT: usize = 8;
const MEDIA_REPLAY_LIMIT: usize = 4;
/// Attachment downloads in flight at once across every account of a runtime.
pub(crate) const ATTACHMENT_TRANSFER_LIMIT: usize = 4;

fn drain_window_invalidations<T: Clone>(receiver: &mut broadcast::Receiver<T>) {
    // Receiver::len includes messages already overwritten after lag. Bound drain
    // attempts even when a paused consumer missed millions of invalidations.
    const LIMIT: usize = 1024;
    for _ in 0..receiver.len().min(LIMIT) {
        let _ = receiver.try_recv();
    }
}
mod account_attention;
pub(crate) mod account_worker;
mod audit_delivery_status;
mod audit_otlp_delivery;
pub use audit_otlp_delivery::AuditOtlpAttemptOutcome;
pub(crate) use audit_otlp_delivery::{AttemptStatus, attempt_audit_otlp_once};
mod audit_tracker;
pub use account_attention::{
    AccountAttentionEntry, AccountAttentionSnapshot, AccountAttentionState, AccountAttentionTotal,
    AccountAttentionUnavailable, RuntimeAccountAttentionSubscription,
};
mod chat_list_selection;
mod chat_list_window;
mod conversation_window;
mod worker_startup;
pub use conversation_window::{
    CONVERSATION_WINDOW_MAX_ROWS, ConversationAnchor, ConversationOpenAnchorOutcome,
    ConversationOpenQuery, ConversationOpenReadState, ConversationOpenTarget,
    ConversationPageDirection, ConversationWindowError, ConversationWindowHandle,
    ConversationWindowRevision, ConversationWindowSnapshot, RuntimeConversationWindowSubscription,
};
pub(crate) use conversation_window::{SendCapture, publish_conversation_captures_from_session};
pub(crate) mod attachment_controls;
pub(crate) mod attachment_permission;
pub use attachment_controls::{
    AttachmentBodyRemoval, AttachmentBodyRemovalPage, AttachmentBodyRemovalState,
    AttachmentControl, AttachmentDownloadPolicy, AttachmentTransferState, AttachmentTransferStatus,
    RuntimeAttachmentTransferSubscription,
};
pub use attachment_permission::{AttachmentAutomaticPermission, AutomaticAttachmentRequest};
mod attachment_access;
mod attachment_history;
mod attachment_storage;
pub use attachment_access::{
    AttachmentAssetRef, AttachmentLocalAsset, AttachmentLocalTarget, MAX_ATTACHMENT_ASSET_LOOKUPS,
    MAX_ATTACHMENT_LOCAL_READ_BYTES, RetainedAttachmentAsset,
};
pub use attachment_storage::{
    AttachmentKeepMedia, AttachmentMigrationState, AttachmentStorageUsage, ChatAttachmentUsage,
    ChatUsageCursor, RetainedAttachmentSummary, RetainedSizeCursor,
};
mod avatar;
pub use attachment_history::{
    AttachmentCategory, AttachmentEntry, AttachmentHistoryCursor, AttachmentHistoryVersion,
    AttachmentPage, AttachmentPageRead, AttachmentRole, MAX_ATTACHMENT_HISTORY_PAGE,
};
mod avatar_access;
pub use avatar_access::{LocalAvatarRead, MAX_AVATAR_BATCH_BYTES, MAX_AVATAR_BATCH_ITEMS};
mod commands;
mod draft_files;
pub use draft_files::{
    MAX_MESSAGE_DRAFT_ATTACHMENT_FILE_BYTES, MAX_MESSAGE_DRAFT_ATTACHMENTS,
    MessageDraftAttachmentFileRequest,
};
mod event_routing;
mod local_submission_queue;
mod local_submissions;
mod nip46;
mod onboarding;
mod presentation;
mod presented_chat_list;
mod reactions;
mod relay_liveness;
pub use chat_list_window::{
    CHAT_LIST_WINDOW_INITIAL_ROWS, CHAT_LIST_WINDOW_MAX_ROWS, ChatListAnchorOutcome,
    ChatListCondition, ChatListFilter, ChatListFilterNode, ChatListPageDirection,
    ChatListQueryError, ChatListView, ChatListViewQuery, ChatListWindowError, ChatListWindowHandle,
    ChatListWindowSnapshot, MAX_CHAT_LIST_FILTER_DEPTH, MAX_CHAT_LIST_FILTER_GROUP_IDS,
    MAX_CHAT_LIST_FILTER_NODES, MAX_CHAT_LIST_FILTER_TEXT_BYTES, RuntimeChatListWindowSubscription,
};
pub use onboarding::*;
pub use presented_chat_list::{PresentedChatListUpdate, RuntimePresentedChatListSubscription};
pub use relay_liveness::RuntimeRelayLivenessSubscription;
mod subscriptions;
mod user_blocks;
pub use user_blocks::RuntimeBlockListSubscription;

// Re-export the public surface so `crate::runtime::Item` and the
// `marmot_app::...` paths in `lib.rs` resolve unchanged after the split.
pub use subscriptions::{
    ChatListUpdateTrigger, RuntimeChatListSubscription, RuntimeChatListUpdate,
    RuntimeChatsSubscription, RuntimeEventsSubscription, RuntimeGroupStateSubscription,
    RuntimeMessagesSubscription, RuntimeNotificationsSubscription, RuntimeTimelineMessageUpdate,
    RuntimeTimelineMessagesSubscription, TimelineWindowHandle,
};

// Bring split-out items the orchestration core references back into scope.
pub(crate) use account_worker::{
    AccountStartupProgress, AccountWorkerCommand, AccountWorkerRuntime, Emit, ManagedAccountWorker,
    ReadClass, ReadReply, Unpublished, WorkerCommands, WorkerLane, WorkerUnitGauge,
    observe_on_account_worker, publish_app_runtime_group_state_updated,
    spawn_app_runtime_account_worker,
};
#[cfg(test)]
pub(crate) use account_worker::{TestWorkerReceiver, test_worker_channel};
pub(crate) use audit_tracker::{
    AuditLogTrackerUploader, post_audit_log_tracker_update_for_runtime,
};
pub(crate) use onboarding::{
    onboarding_defers_key_package_maintenance, try_onboarding_defers_key_package_maintenance,
};

// Surface the split-out `pub(crate)` items the test modules reach for: the
// crate-root `src/tests.rs` via `crate::runtime::Item`, and `runtime/tests.rs`
// (a child of this module) via `super::*`. Test-only, so gate them out of the
// production build to avoid unused-import noise.
#[cfg(test)]
pub(crate) use account_worker::{
    AccountWorkerReconnectBackoff, STARTUP_HYDRATION_BATCH_SIZE_FOR_TEST,
};
#[cfg(test)]
pub(crate) use subscriptions::{
    TIMELINE_WINDOW_LIMIT, TimelineOrder, TimelineQueryFn, TimelineSubscriptionSignal,
    TimelineWindow, TimelineWindowEdge, apply_projection_to_window, chat_list_row_fingerprint,
    merge_timeline_window_with_order, messages_recovery_query, received_message_update_from_record,
    reconcile_chat_list_snapshot, recovery_row_is_pre_subscription, send_atomic_chat_list_snapshot,
    send_chat_list_remove_update,
};
// External items `runtime/tests.rs` reaches through `super::*` that the
// orchestration core itself no longer references after the split.
#[cfg(test)]
use crate::TimelineMessageChange;

#[derive(Clone)]
pub struct MarmotAppRuntime {
    pub(crate) events: RuntimeEventSender,
    /// The listener every notification wake of a wake-collection runtime
    /// (`CursorPersistence::Frozen`) drains; `None` for any other runtime,
    /// whose wakes each listen for themselves. See `WakeNotificationListener`.
    wake_listener: Option<Arc<Mutex<WakeNotificationListener>>>,
    shared: RuntimeSharedServices,
    accounts: AccountManager,
    setup: onboarding::SetupState,
    follow_list_updates: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    initial_directory_sync: Arc<Mutex<Option<JoinHandle<()>>>>,
    #[cfg(test)]
    shutdown_test_hook: Arc<StdMutex<Option<ShutdownTestHook>>>,
    #[cfg(test)]
    shutdown_grace_wait_for_test: Arc<StdMutex<Duration>>,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShutdownTestPhase {
    StorageClose,
    DirectorySync,
    InitialDirectorySync,
    AccountWorkers,
    RelayPlane,
    AuditTracker,
    AccountOpens,
}

#[cfg(test)]
#[derive(Clone)]
struct ShutdownTestHook {
    phase: ShutdownTestPhase,
    entered: Arc<Semaphore>,
    release: Arc<Semaphore>,
}

#[cfg(test)]
pub(crate) struct ShutdownTestStall {
    entered: Arc<Semaphore>,
    release: Arc<Semaphore>,
}

#[cfg(test)]
impl ShutdownTestStall {
    pub(crate) async fn wait_until_entered(&self) {
        self.entered
            .acquire()
            .await
            .expect("shutdown test hook semaphore must stay open")
            .forget();
    }

    pub(crate) fn was_entered(&self) -> bool {
        self.entered.available_permits() > 0
    }

    pub(crate) fn release(&self) {
        self.release.add_permits(1);
    }
}

#[derive(Clone)]
pub struct AccountManager {
    app: MarmotApp,
    events: RuntimeEventSender,
    shared: RuntimeSharedServices,
    workers: Arc<Mutex<HashMap<String, ManagedAccountWorker>>>,
    worker_reapers: Arc<StdMutex<Vec<TrackedWorkerReaper>>>,
    tearing_down: Arc<StdMutex<HashSet<String>>>,
    worker_transactions: Arc<Mutex<()>>,
    startup_retries: Arc<StdMutex<worker_startup::WorkerStartupRetries>>,
    /// Account setup's state, held for its three hooks only: reconcile,
    /// removal and the two shutdown phases.
    setup: onboarding::SetupState,
    #[cfg(test)]
    reconcile_invocations: Arc<std::sync::atomic::AtomicU64>,
    invite_catch_up_tasks: Arc<StdMutex<InviteCatchUpTasks>>,
    nip46_adoption_owner: Arc<()>,
}

#[derive(Clone)]
pub(crate) struct RuntimeEventSender {
    events: broadcast::Sender<MarmotAppEvent>,
    notification_events: broadcast::Sender<NotificationInput>,
}

#[derive(Clone)]
enum NotificationInput {
    Event(Box<MarmotAppEvent>),
    CatchUpCompleted(u64),
}

impl RuntimeEventSender {
    pub(crate) fn channel(capacity: usize) -> (Self, broadcast::Receiver<MarmotAppEvent>) {
        let (events, receiver) = broadcast::channel(capacity);
        let (notification_events, _) = broadcast::channel(capacity);
        (
            Self {
                events,
                notification_events,
            },
            receiver,
        )
    }

    pub(crate) fn send(
        &self,
        event: MarmotAppEvent,
    ) -> Result<usize, broadcast::error::SendError<()>> {
        // Skip the clone when nobody has opted in. A subscriber registers
        // under the catch-up sequence lock before any pass it can certify
        // begins, so every event from such a pass sees the new receiver.
        let notification_readers = if self.notification_events.receiver_count() == 0 {
            0
        } else {
            self.notification_events
                .send(NotificationInput::Event(Box::new(event.clone())))
                .unwrap_or_default()
        };
        match self.events.send(event) {
            Ok(readers) => Ok(readers + notification_readers),
            Err(_) if notification_readers > 0 => Ok(notification_readers),
            Err(_) => Err(broadcast::error::SendError(())),
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<MarmotAppEvent> {
        self.events.subscribe()
    }

    #[cfg(test)]
    fn receiver_count(&self) -> usize {
        self.events.receiver_count()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.events.is_empty() && self.notification_events.is_empty()
    }
}

#[derive(Default)]
struct CatchUpSequenceState {
    last_completed: u64,
    last_started: u64,
    /// Bounded `(catch_up_id, start_seq)` ledger for recently published
    /// completions, kept sorted by `catch_up_id`.
    completed_start_seqs: std::collections::VecDeque<(u64, u64)>,
}

#[derive(Clone, Default)]
pub(crate) struct CatchUpSequenceTracker(Arc<StdMutex<CatchUpSequenceState>>);

impl CatchUpSequenceTracker {
    const RETAINED_COMPLETIONS: usize = RUNTIME_EVENT_CAPACITY * 2;

    pub(crate) fn begin_pass(&self) -> u64 {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.last_started = state
            .last_started
            .checked_add(1)
            .expect("catch-up start sequence overflow");
        state.last_started
    }

    pub(crate) fn publish_completed(&self, events: &RuntimeEventSender, start_seq: u64) -> u64 {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.last_completed = state
            .last_completed
            .checked_add(1)
            .expect("catch-up id overflow");
        let catch_up_id = state.last_completed;
        state
            .completed_start_seqs
            .push_back((catch_up_id, start_seq));
        while state.completed_start_seqs.len() > Self::RETAINED_COMPLETIONS {
            state.completed_start_seqs.pop_front();
        }
        let _ = events
            .notification_events
            .send(NotificationInput::CatchUpCompleted(catch_up_id));
        catch_up_id
    }

    fn subscribe_with_baseline<T>(
        &self,
        event_sender: &broadcast::Sender<T>,
    ) -> (broadcast::Receiver<T>, u64, u64) {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            event_sender.subscribe(),
            state.last_completed,
            state.last_started,
        )
    }

    pub(crate) fn lag_watermarks(&self) -> (u64, u64) {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.last_completed, state.last_started)
    }

    pub(crate) fn start_seq_for(&self, catch_up_id: u64) -> Option<u64> {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .completed_start_seqs
            .binary_search_by_key(&catch_up_id, |(id, _)| *id)
            .ok()
            .map(|idx| state.completed_start_seqs[idx].1)
    }
}

#[derive(Default)]
struct WorkerReconcileReport {
    // Internal IDs select only the requested account's outcome. They never
    // reach logs, telemetry, or public error text.
    failures: BTreeMap<String, AppError>,
}

impl WorkerReconcileReport {
    fn into_result(self) -> Result<(), AppError> {
        self.failures.into_values().next().map_or(Ok(()), Err)
    }

    fn for_account(mut self, account_id: &str) -> Result<(), AppError> {
        self.failures.remove(account_id).map_or(Ok(()), Err)
    }
}

pub(super) struct AccountTeardownGuard<'a> {
    manager: &'a AccountManager,
    account_id: String,
}

pub(super) struct Nip46RemovalGuard {
    _transaction: tokio::sync::OwnedMutexGuard<()>,
    adoptions: Arc<StdMutex<crate::Nip46Adoptions>>,
    account_id: String,
}

impl Drop for Nip46RemovalGuard {
    fn drop(&mut self) {
        let mut adoptions = self
            .adoptions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = adoptions.removing.get_mut(&self.account_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                adoptions.removing.remove(&self.account_id);
            }
        }
    }
}

#[derive(Clone)]
struct TrackedWorkerReaper {
    account_id: String,
    handle: Arc<Mutex<JoinHandle<Result<(), AppError>>>>,
}

impl<'a> AccountTeardownGuard<'a> {
    pub(super) fn new(manager: &'a AccountManager, account_id: String) -> Self {
        manager.set_account_tearing_down(&account_id, true);
        Self {
            manager,
            account_id,
        }
    }
}

impl Drop for AccountTeardownGuard<'_> {
    fn drop(&mut self) {
        self.manager
            .set_account_tearing_down(&self.account_id, false);
    }
}

/// Canonical per-account teardown fence acquisition helper shared by
/// `remove_account`, `remove_account_fenced`, `reset_incomplete_account_setup`,
/// and `deactivate_account_marking` (mdk#3801).
///
/// Every teardown acquires fences in the same order before taking
/// `AccountManager::worker_transactions`:
/// 1. Generated-setup fence (`fence_generated_teardown` for removals/resets, or
///    the re-entrant `fence_generated_setup` for deactivations whose caller may
///    already hold `onboarding_transaction`).
/// 2. Moderation-report fence (`fence_moderation_reports`, or
///    `close_moderation_report_admission` for `reset_incomplete_account_setup`).
/// 3. Generated-removal preparation fence (`fence_generated_removal`, for
///    destructive removals/resets).
struct AccountLifecycleFences<'a> {
    _generated_teardown: Option<onboarding::GeneratedTeardownFence>,
    _generated_setup: Option<onboarding::GeneratedSetupFence>,
    _moderation_reports: Option<crate::moderation_reports::ModerationReportFence>,
    _generated_removal: Option<tokio::sync::MutexGuard<'a, ()>>,
}

impl<'a> AccountLifecycleFences<'a> {
    async fn acquire_for_deactivation(
        manager: &'a AccountManager,
        account_ref: &str,
    ) -> Result<(Self, Result<(), AppError>), AppError> {
        let generated_setup = manager.fence_generated_setup(account_ref).await?;
        let (moderation_reports, report_purge) =
            manager.fence_moderation_reports(account_ref).await;
        Ok((
            Self {
                _generated_teardown: None,
                _generated_setup: generated_setup,
                _moderation_reports: moderation_reports,
                _generated_removal: None,
            },
            report_purge,
        ))
    }

    async fn acquire_for_removal(
        manager: &'a AccountManager,
        expected: &AccountSummary,
    ) -> Result<Self, AppError> {
        let generated_teardown = manager
            .setup
            .fence_generated_teardown(manager, &expected.account_id_hex)
            .await;
        // A label may have been reused while foreground setup finished.
        // Check before purging reports and again after taking worker_transactions.
        manager.resolve_original(expected)?;
        let (moderation_reports, _) = manager.fence_moderation_reports(&expected.label).await;
        let generated_removal = manager
            .setup
            .fence_generated_removal(&generated_teardown)
            .await;
        Ok(Self {
            _generated_teardown: Some(generated_teardown),
            _generated_setup: None,
            _moderation_reports: moderation_reports,
            _generated_removal: Some(generated_removal),
        })
    }

    async fn acquire_for_reset(
        manager: &'a AccountManager,
        expected: &AccountSummary,
    ) -> Result<Self, AppError> {
        let generated_teardown = manager
            .setup
            .fence_generated_teardown(manager, &expected.account_id_hex)
            .await;
        // A label may have been reused while foreground setup finished.
        // Check before fencing reports and again after taking worker_transactions.
        manager.resolve_original(expected)?;
        // Close report admission and drain in-flight work without purging rows
        // yet, so a reset rejected by precondition re-checks leaves reports
        // untouched; a committed reset deletes the account directory anyway.
        let moderation_reports = manager
            .close_moderation_report_admission(&expected.label)
            .await;
        let generated_removal = manager
            .setup
            .fence_generated_removal(&generated_teardown)
            .await;
        Ok(Self {
            _generated_teardown: Some(generated_teardown),
            _generated_setup: None,
            _moderation_reports: moderation_reports,
            _generated_removal: Some(generated_removal),
        })
    }

    async fn acquire_for_removal_with_teardown(
        manager: &'a AccountManager,
        expected: &AccountSummary,
        teardown: &onboarding::GeneratedTeardownFence,
    ) -> Result<Self, AppError> {
        // A label may have been reused while foreground setup finished.
        // Check before purging reports and again after taking worker_transactions.
        manager.resolve_original(expected)?;
        // Stop and delete the account's moderation reports, and admit none
        // until the removal below has committed (every removal entry point).
        // Fenced before the global lock: the purge may open account storage.
        // Removing the directory deletes the rows even if this purge fails.
        let (moderation_reports, _) = manager.fence_moderation_reports(&expected.label).await;
        let generated_removal = manager.setup.fence_generated_removal(teardown).await;
        Ok(Self {
            _generated_teardown: None,
            _generated_setup: None,
            _moderation_reports: moderation_reports,
            _generated_removal: Some(generated_removal),
        })
    }
}

struct InviteCatchUpTasks {
    accepting: bool,
    handles: Vec<JoinHandle<()>>,
}

// Existing-account discovery includes two relay-list hops and an advisory
// profile read, each bounded by connection and fetch budgets (5s + 3s).
const ACCOUNT_DIRECTORY_PREFLIGHT_WAIT: Duration = Duration::from_secs(26);
const ACCOUNT_CATCH_UP_TRANSIENT_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_secs(1),
    Duration::from_secs(3),
];

#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct OrdinaryDeliveryDropTarget {
    pub(crate) account_label: String,
    pub(crate) event_id: [u8; 32],
}

/// Result of awaiting one existing or newly admitted due background backup pass.
/// A finished attempt may have failed and does not prove pointer publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundBackupOutcome {
    /// Current conditions, due state, role or capacity admitted no pass.
    NotStarted,
    /// The admitted pass and its serialized settlement attempt finished.
    FinishedAttempt,
}

#[derive(Clone, Copy, Debug, Default)]
struct BackupBackgroundConditions {
    wifi: bool,
    charging: bool,
}

impl BackupBackgroundConditions {
    fn allowed(self) -> bool {
        self.wifi && self.charging
    }
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LiveReceiptFaultTarget {
    pub(crate) account_label: String,
    /// `Some(route)` matches a group delivery for that 32-byte transport route;
    /// `None` matches an account-inbox (`Welcome`) delivery.
    pub(crate) transport_group_id: Option<Vec<u8>>,
}

type PublicationReply = oneshot::Sender<Result<usize, AppError>>;

// A starting worker can claim the waiting caller's reply before catch-up.
// A claimed slot stays reserved until the caller leaves, including cancellation.
#[derive(Default)]
struct SetupPublications(StdMutex<HashMap<String, Option<PublicationReply>>>);

struct SetupWaiter<'a> {
    pending: &'a SetupPublications,
    label: &'a str,
}

impl Drop for SetupWaiter<'_> {
    fn drop(&mut self) {
        self.pending
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(self.label);
    }
}

impl SetupPublications {
    fn take(&self, label: &str) -> Option<PublicationReply> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(label)?
            .take()
    }
}

#[derive(Clone)]
pub struct RuntimeSharedServices {
    setup_publications: Arc<SetupPublications>,
    /// Orders worker drains, subscription attachment and completion markers.
    catch_up_sequence: CatchUpSequenceTracker,
    /// Every production runtime points at the same process capacity. The
    /// indirection permits explicit isolation of capacity-sensitive fixtures.
    recovery_credits: Arc<StdMutex<Arc<account_worker::recovery_credits::RecoveryCreditPool>>>,
    /// One exact ordinary SDK delivery may be omitted before worker ingest.
    #[cfg(test)]
    pub(crate) ordinary_drop_once: Arc<StdMutex<Option<OrdinaryDeliveryDropTarget>>>,
    /// One exact live group delivery may hit a transient `StorageError::Busy`
    /// during receipt synchronization at the ingest boundary (mdk#4018).
    #[cfg(test)]
    pub(crate) fail_live_receipt_check_once: Arc<StdMutex<Option<LiveReceiptFaultTarget>>>,
    #[cfg(test)]
    pub(crate) isolation_probe:
        Arc<std::sync::OnceLock<Arc<account_worker::isolation_tests::Probe>>>,
    #[cfg(test)]
    pub(crate) ordinary_drop_witness: Arc<StdMutex<Option<String>>>,
    #[cfg(test)]
    pub(crate) ordinary_delivery_dropped: Arc<Notify>,
    #[cfg(test)]
    pub(crate) after_external_setup_lookup: Arc<StdMutex<Option<ExternalSetupLookupHook>>>,
    local_submission_wakeups: watch::Sender<()>,
    // Private bounded observations and weak per-account gate lookup. This
    // global mutex is never held during storage, engine, or network work.
    local_submission_queue: Arc<StdMutex<local_submission_queue::LocalSubmissionQueue>>,
    media_submission_gates: Arc<StdMutex<local_submissions::MediaSubmissionGates>>,
    media_replay_slots: Arc<Semaphore>,
    attachment_transfer: Arc<tokio::sync::Semaphore>,
    /// The largest attachment transfer limit any account admitted under.
    attachment_limit_bound: Arc<std::sync::atomic::AtomicU64>,
    attachment_updates: attachment_controls::AttachmentUpdates,
    attachment_cancellations: watch::Sender<()>,
    /// Latest platform facts survive an interval with no workers/receivers.
    backup_background_conditions: watch::Sender<BackupBackgroundConditions>,
    attachment_permissions: attachment_permission::Permissions,
    /// The recording handle: the app's product collector, shared, and this runtime's own
    /// performance recorder.
    observer: marmot_observability::Observer,
    product_worker: Arc<StdMutex<Option<JoinHandle<()>>>>,
    diagnostics_executor: Arc<StdMutex<Option<tokio::runtime::Handle>>>,
    relay_plane: MarmotRelayPlane,
    lifecycle: RuntimeLifecycle,
    relay_telemetry_exporter: Arc<StdMutex<Option<JoinHandle<()>>>>,
    relay_telemetry_runtime_config: Arc<StdMutex<RelayTelemetryRuntimeConfig>>,
    audit_otlp_sender: Arc<StdMutex<Option<Arc<marmot_observability::AuditOtlpSender>>>>,
    service_endpoints: MarmotServiceEndpoints,
    audit_log_tracker_uploader: Option<AuditLogTrackerUploader>,
    audit_retention: Option<crate::audit_log::AuditRetentionWorker>,
    /// Test-only barrier the detached post-create-group catch-up waits on, so
    /// integration tests can observe the caller boundary without depending on
    /// scheduler timing. Consulted only with the `test-policy-overrides`
    /// feature; always `None` in production.
    create_group_catch_up_barrier: Arc<StdMutex<Option<Arc<tokio::sync::Notify>>>>,
    #[cfg(any(test, feature = "test-policy-overrides"))]
    next_startup_sync_barrier: Arc<StdMutex<Option<Arc<tokio::sync::Barrier>>>>,
    #[cfg(any(test, feature = "test-policy-overrides"))]
    next_scheduled_convergence_barrier: Arc<StdMutex<Option<Arc<tokio::sync::Barrier>>>>,
    #[cfg(any(test, feature = "test-policy-overrides"))]
    next_catch_up_barrier: Arc<StdMutex<Option<AccountCatchUpBarrier>>>,
}

/// One account's held catch-up: its account id and the rendezvous barrier.
#[cfg(any(test, feature = "test-policy-overrides"))]
type AccountCatchUpBarrier = (String, Arc<tokio::sync::Barrier>);

#[cfg(test)]
type ExternalSetupLookupHook = Box<dyn FnOnce() + Send>;

const MESSAGE_SUBSCRIPTION_SEEN_ID_LIMIT: usize = MAX_SEEN_EVENT_IDS;

/// Capacity of the runtime's event channel, and of the events a notification
/// wake listener holds for a later wake.
const RUNTIME_EVENT_CAPACITY: usize = 1024;

#[derive(Debug)]
struct MessageSubscriptionSeenIds {
    ids: HashSet<String>,
    order: VecDeque<String>,
    limit: usize,
}

impl MessageSubscriptionSeenIds {
    fn with_limit(limit: usize) -> Self {
        Self {
            ids: HashSet::new(),
            order: VecDeque::new(),
            limit,
        }
    }

    fn from_ids(ids: impl IntoIterator<Item = String>, limit: usize) -> Self {
        let mut seen = Self::with_limit(limit);
        for id in ids {
            seen.insert(id);
        }
        seen
    }

    fn insert(&mut self, id: String) -> bool {
        if id.is_empty() {
            return true;
        }
        if !self.ids.insert(id.clone()) {
            return false;
        }
        self.order.push_back(id);
        while self.ids.len() > self.limit {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.ids.remove(&oldest);
        }
        true
    }

    /// Apply the shared live/recovery subscription dedupe rule. Empty ids are
    /// emitted without entering the seen set, so one malformed update cannot
    /// suppress later distinct updates that also lack a canonical id.
    fn should_emit(&mut self, id: String) -> bool {
        id.is_empty() || self.insert(id)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.ids.len()
    }

    #[cfg(test)]
    fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }
}

impl Default for RuntimeSharedServices {
    fn default() -> Self {
        Self {
            setup_publications: Arc::default(),
            catch_up_sequence: CatchUpSequenceTracker::default(),
            recovery_credits: Arc::new(StdMutex::new(
                account_worker::recovery_credits::shared_recovery_credit_pool(),
            )),
            #[cfg(test)]
            ordinary_drop_once: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            fail_live_receipt_check_once: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            isolation_probe: Default::default(),
            #[cfg(test)]
            ordinary_drop_witness: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            ordinary_delivery_dropped: Arc::new(Notify::new()),
            #[cfg(test)]
            after_external_setup_lookup: Default::default(),
            attachment_transfer: Arc::new(tokio::sync::Semaphore::new(ATTACHMENT_TRANSFER_LIMIT)),
            attachment_limit_bound: Default::default(),
            local_submission_wakeups: watch::channel(()).0,
            local_submission_queue: Arc::new(StdMutex::new(Default::default())),
            media_submission_gates: Arc::new(StdMutex::new(Default::default())),
            media_replay_slots: Arc::new(Semaphore::new(MEDIA_REPLAY_LIMIT)),
            attachment_updates: Default::default(),
            attachment_cancellations: watch::channel(()).0,
            backup_background_conditions: watch::channel(BackupBackgroundConditions::default()).0,
            attachment_permissions: attachment_permission::Permissions::default(),
            relay_plane: MarmotRelayPlane::runtime_default(APP_RUNTIME_RELAY_REBUILD_LOOKBACK),
            observer: marmot_observability::Observer::default(),
            product_worker: Arc::new(StdMutex::new(None)),
            diagnostics_executor: Arc::new(StdMutex::new(None)),
            lifecycle: RuntimeLifecycle::new(),
            relay_telemetry_exporter: Arc::new(StdMutex::new(None)),
            relay_telemetry_runtime_config: Arc::new(StdMutex::new(
                RelayTelemetryRuntimeConfig::default(),
            )),
            audit_otlp_sender: Arc::new(StdMutex::new(None)),
            service_endpoints: MarmotServiceEndpoints::default(),
            audit_log_tracker_uploader: None,
            audit_retention: None,
            create_group_catch_up_barrier: Arc::new(StdMutex::new(None)),
            #[cfg(any(test, feature = "test-policy-overrides"))]
            next_startup_sync_barrier: Arc::new(StdMutex::new(None)),
            #[cfg(any(test, feature = "test-policy-overrides"))]
            next_scheduled_convergence_barrier: Arc::new(StdMutex::new(None)),
            #[cfg(any(test, feature = "test-policy-overrides"))]
            next_catch_up_barrier: Arc::new(StdMutex::new(None)),
        }
    }
}

impl RuntimeSharedServices {
    #[cfg(test)]
    fn run_external_setup_hook(&self) {
        let hook = self.after_external_setup_lookup.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn report_backup_background_conditions(
        &self,
        wifi: bool,
        charging: bool,
    ) -> Result<(), AppError> {
        self.lifecycle.ensure_running()?;
        self.backup_background_conditions
            .send_replace(BackupBackgroundConditions { wifi, charging });
        Ok(())
    }

    fn local_submission_gate(&self, account: &str) -> Arc<Mutex<()>> {
        self.local_submission_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .account_gate(account)
    }

    pub(crate) fn recovery_credit_pool(
        &self,
    ) -> Arc<account_worker::recovery_credits::RecoveryCreditPool> {
        self.recovery_credits.lock().unwrap().clone()
    }

    #[cfg(test)]
    pub(in crate::runtime) fn use_private_recovery_credit_pool_for_test(
        &self,
    ) -> Arc<account_worker::recovery_credits::RecoveryCreditPool> {
        let pool = account_worker::recovery_credits::private_recovery_credit_pool_for_test();
        self.set_recovery_credit_pool_for_test(pool.clone());
        pool
    }

    #[cfg(test)]
    pub(in crate::runtime) fn set_recovery_credit_pool_for_test(
        &self,
        pool: Arc<account_worker::recovery_credits::RecoveryCreditPool>,
    ) {
        *self.recovery_credits.lock().unwrap() = pool;
    }

    fn for_app(app: &MarmotApp) -> Self {
        marmot_observability::wiring::telemetry_origin(
            &app.inner.product_analytics,
            app.service_endpoints()
                .relay_telemetry_otlp_endpoint
                .as_deref(),
        );
        marmot_observability::wiring::silence(
            &app.inner.product_analytics,
            app.inner.config.usage_diagnostics_silent
                || app.inner.config.cursor_persistence == crate::CursorPersistence::Frozen,
        );
        let lifecycle = RuntimeLifecycle::new();
        let audit_otlp_sender = Arc::new(StdMutex::new(None));
        let audit_retention = crate::audit_log::AuditRetentionWorker::new(app.clone());
        let audit_log_tracker_uploader = AuditLogTrackerUploader::new(
            app.clone(),
            audit_otlp_sender.clone(),
            lifecycle.clone(),
            audit_retention.clone(),
        );
        Self {
            setup_publications: Arc::default(),
            catch_up_sequence: CatchUpSequenceTracker::default(),
            recovery_credits: Arc::new(StdMutex::new(
                account_worker::recovery_credits::shared_recovery_credit_pool(),
            )),
            #[cfg(test)]
            ordinary_drop_once: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            fail_live_receipt_check_once: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            isolation_probe: Default::default(),
            #[cfg(test)]
            ordinary_drop_witness: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            ordinary_delivery_dropped: Arc::new(Notify::new()),
            #[cfg(test)]
            after_external_setup_lookup: Default::default(),
            attachment_transfer: Arc::new(tokio::sync::Semaphore::new(ATTACHMENT_TRANSFER_LIMIT)),
            attachment_limit_bound: Default::default(),
            attachment_updates: Default::default(),
            local_submission_wakeups: watch::channel(()).0,
            local_submission_queue: Arc::new(StdMutex::new(Default::default())),
            media_submission_gates: Arc::new(StdMutex::new(Default::default())),
            media_replay_slots: Arc::new(Semaphore::new(MEDIA_REPLAY_LIMIT)),
            attachment_cancellations: watch::channel(()).0,
            backup_background_conditions: watch::channel(BackupBackgroundConditions::default()).0,
            attachment_permissions: attachment_permission::Permissions::default(),
            relay_plane: app.inner.relay_plane.clone(),
            observer: marmot_observability::Observer::sharing(&app.inner.product_analytics),
            product_worker: Arc::new(StdMutex::new(None)),
            diagnostics_executor: Arc::new(StdMutex::new(None)),
            lifecycle,
            relay_telemetry_exporter: Arc::new(StdMutex::new(None)),
            relay_telemetry_runtime_config: Arc::new(StdMutex::new(
                RelayTelemetryRuntimeConfig::default(),
            )),
            audit_otlp_sender,
            service_endpoints: app.service_endpoints().clone(),
            audit_log_tracker_uploader: Some(audit_log_tracker_uploader),
            audit_retention: Some(audit_retention),
            create_group_catch_up_barrier: Arc::new(StdMutex::new(None)),
            #[cfg(any(test, feature = "test-policy-overrides"))]
            next_startup_sync_barrier: Arc::new(StdMutex::new(None)),
            #[cfg(any(test, feature = "test-policy-overrides"))]
            next_scheduled_convergence_barrier: Arc::new(StdMutex::new(None)),
            #[cfg(any(test, feature = "test-policy-overrides"))]
            next_catch_up_barrier: Arc::new(StdMutex::new(None)),
        }
    }

    pub fn relay_plane(&self) -> &MarmotRelayPlane {
        &self.relay_plane
    }

    pub fn app_performance_telemetry(&self) -> AppPerformanceTelemetry {
        AppPerformanceTelemetry::clone(self.observer.performance())
    }

    /// Test-only hook: install the barrier the detached post-create-group
    /// catch-up waits on before touching account workers. Honored only with
    /// the `test-policy-overrides` feature. Not a production entry point;
    /// hidden from the public API docs.
    #[doc(hidden)]
    pub fn set_create_group_catch_up_barrier(&self, barrier: Option<Arc<tokio::sync::Notify>>) {
        *self.create_group_catch_up_barrier.lock().unwrap() = barrier;
    }

    fn create_group_catch_up_barrier(&self) -> Option<Arc<tokio::sync::Notify>> {
        self.create_group_catch_up_barrier.lock().unwrap().clone()
    }

    /// Test-only hook: rendezvous once when the next worker reaches initial
    /// sync, then again to release it after read assertions. Consumed once so
    /// later restarts cannot inherit it.
    #[cfg(any(test, feature = "test-policy-overrides"))]
    #[doc(hidden)]
    pub fn set_next_startup_sync_barrier(&self, barrier: Arc<tokio::sync::Barrier>) {
        *self.next_startup_sync_barrier.lock().unwrap() = Some(barrier);
    }

    #[cfg(any(test, feature = "test-policy-overrides"))]
    fn take_next_startup_sync_barrier(&self) -> Option<Arc<tokio::sync::Barrier>> {
        self.next_startup_sync_barrier.lock().unwrap().take()
    }

    /// Test-only hook: hold the next scheduled convergence pass between two
    /// rendezvous so public read responsiveness can be checked deterministically.
    #[cfg(any(test, feature = "test-policy-overrides"))]
    #[doc(hidden)]
    pub fn set_next_scheduled_convergence_barrier(&self, barrier: Arc<tokio::sync::Barrier>) {
        *self.next_scheduled_convergence_barrier.lock().unwrap() = Some(barrier);
    }

    #[cfg(any(test, feature = "test-policy-overrides"))]
    fn take_next_scheduled_convergence_barrier(&self) -> Option<Arc<tokio::sync::Barrier>> {
        self.next_scheduled_convergence_barrier
            .lock()
            .unwrap()
            .take()
    }

    /// Test-only hook: hold one account's next explicit catch-up between two
    /// rendezvous, while its command owns the account client, so the commands
    /// it answers meanwhile can be checked deterministically.
    #[cfg(any(test, feature = "test-policy-overrides"))]
    #[doc(hidden)]
    pub fn set_next_catch_up_barrier(
        &self,
        account_id_hex: &str,
        barrier: Arc<tokio::sync::Barrier>,
    ) {
        *self.next_catch_up_barrier.lock().unwrap() = Some((account_id_hex.to_owned(), barrier));
    }

    #[cfg(any(test, feature = "test-policy-overrides"))]
    fn take_next_catch_up_barrier(
        &self,
        account_id_hex: &str,
    ) -> Option<Arc<tokio::sync::Barrier>> {
        let mut slot = self.next_catch_up_barrier.lock().unwrap();
        if slot
            .as_ref()
            .is_some_and(|(account, _)| account == account_id_hex)
        {
            slot.take().map(|(_, barrier)| barrier)
        } else {
            None
        }
    }

    pub(crate) fn lifecycle(&self) -> RuntimeLifecycle {
        self.lifecycle.clone()
    }

    fn diagnostics_executor(&self) -> Option<tokio::runtime::Handle> {
        let executor = self
            .diagnostics_executor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if executor.is_none() {
            tracing::warn!(
                target: "marmot_app::runtime",
                method = "diagnostics_executor",
                "diagnostics executor unavailable; exporter not started"
            );
        }
        executor
    }

    fn configure_relay_telemetry_exporter(&self, config: RelayTelemetryExportConfig) {
        self.stop_relay_telemetry_exporter();
        #[cfg(feature = "otlp-export")]
        {
            let Some(permit) = self.observer.product().permit() else {
                return;
            };
            let Some(executor) = self.diagnostics_executor() else {
                return;
            };
            if let Some(exporter) =
                crate::RelayTelemetryExporter::new(&self.relay_plane, config, permit)
            {
                let shutdown = self.lifecycle.subscribe_shutdown();
                #[cfg(any(test, feature = "app-performance-telemetry"))]
                let handle = executor.spawn(
                    exporter.run_with_app_performance(shutdown, self.app_performance_telemetry()),
                );
                #[cfg(not(any(test, feature = "app-performance-telemetry")))]
                let handle = executor.spawn(exporter.run(shutdown));
                *self
                    .relay_telemetry_exporter
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(handle);
            }
        }
        #[cfg(not(feature = "otlp-export"))]
        {
            if config.enabled {
                tracing::warn!(
                    target: "marmot_app::runtime",
                    method = "configure_relay_telemetry_exporter",
                    "relay telemetry export requested, but marmot-app was built without otlp-export",
                );
            }
        }
    }

    fn relay_telemetry_runtime_config(&self) -> RelayTelemetryRuntimeConfig {
        self.relay_telemetry_runtime_config
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn service_endpoints(&self) -> &MarmotServiceEndpoints {
        &self.service_endpoints
    }

    fn set_relay_telemetry_runtime_config(&self, config: RelayTelemetryRuntimeConfig) {
        *self
            .relay_telemetry_runtime_config
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = config;
    }

    fn audit_otlp_sender(&self) -> Option<Arc<marmot_observability::AuditOtlpSender>> {
        self.audit_otlp_sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn stop_relay_telemetry_exporter(&self) {
        if let Some(handle) = self
            .relay_telemetry_exporter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            handle.abort();
        }
    }

    fn schedule_audit_log_tracker_update(&self, trigger: &'static str) {
        if self.lifecycle.is_stopping() {
            tracing::debug!(
                target: "marmot_app::audit_log",
                method = "schedule_audit_log_tracker_update",
                trigger,
                skipped_reason = "runtime_stopping",
                "skipped forensic audit log tracker update"
            );
            return;
        }
        // Recording activity seals segments whether or not anything uploads.
        if let Some(retention) = &self.audit_retention {
            retention.request_budget_check();
        }
        // Delivery runs only toward a configured v5 OTLP destination.
        if self.audit_otlp_sender().is_none() {
            tracing::debug!(
                target: "marmot_app::audit_log",
                method = "schedule_audit_log_tracker_update",
                trigger,
                skipped_reason = "audit_otlp_destination_missing",
                "skipped forensic audit log tracker update"
            );
            return;
        }
        if let Some(uploader) = &self.audit_log_tracker_uploader {
            uploader.schedule(trigger);
        }
    }

    async fn shutdown_audit_log_tracker_uploader(&self) {
        if let Some(retention) = &self.audit_retention {
            retention.shutdown().await;
        }
        if let Some(uploader) = &self.audit_log_tracker_uploader {
            uploader.shutdown().await;
        }
    }
}

#[derive(Clone)]
pub(crate) struct RuntimeLifecycle {
    inner: Arc<RuntimeLifecycleInner>,
}

struct RuntimeLifecycleInner {
    stopping: AtomicBool,
    running: AtomicBool,
    stop_tx: watch::Sender<bool>,
    /// When shutdown began: Welcome waves in flight get the shutdown bound
    /// from here (mdk#3466 L3).
    shutdown_began: std::sync::OnceLock<tokio::time::Instant>,
    active_account_opens: AtomicUsize,
    active_account_opens_by_id: StdMutex<HashMap<String, usize>>,
    account_opens_drained: Notify,
}

pub(crate) struct RuntimeAccountOpenPermit {
    lifecycle: RuntimeLifecycle,
    account_id_hex: String,
    started_at: Instant,
}

impl RuntimeLifecycle {
    fn new() -> Self {
        let (stop_tx, _) = watch::channel(false);
        Self {
            inner: Arc::new(RuntimeLifecycleInner {
                stopping: AtomicBool::new(false),
                running: AtomicBool::new(false),
                stop_tx,
                shutdown_began: std::sync::OnceLock::new(),
                active_account_opens: AtomicUsize::new(0),
                active_account_opens_by_id: StdMutex::new(HashMap::new()),
                account_opens_drained: Notify::new(),
            }),
        }
    }

    pub(crate) fn begin_shutdown(&self) -> bool {
        // Record the start before the latch, so every caller that sees the
        // runtime stopping, a concurrent one included, sees the same
        // Welcome-wave deadline (mdk#3466 L3).
        self.inner
            .shutdown_began
            .get_or_init(tokio::time::Instant::now);
        let was_stopping = self.inner.stopping.swap(true, Ordering::AcqRel);
        self.inner.running.store(false, Ordering::Release);
        if !was_stopping {
            self.inner.stop_tx.send_replace(true);
        }
        !was_stopping
    }

    /// When the Welcome waves still in flight are cancelled: the shutdown
    /// bound after shutdown began, shared by the runtime and every worker
    /// (mdk#3466 L3). None before shutdown begins.
    pub(crate) fn welcome_wave_deadline(&self) -> Option<tokio::time::Instant> {
        self.inner
            .shutdown_began
            .get()
            .map(|began| *began + WELCOME_WAVE_SHUTDOWN_WAIT)
    }

    pub(crate) fn mark_running(&self) {
        self.inner.running.store(true, Ordering::Release);
    }

    pub(crate) fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::Acquire) && !self.is_stopping()
    }

    pub(crate) fn is_stopping(&self) -> bool {
        self.inner.stopping.load(Ordering::Acquire)
    }

    pub(crate) fn ensure_running(&self) -> Result<(), AppError> {
        if self.is_stopping() {
            Err(AppError::RuntimeStopping)
        } else {
            Ok(())
        }
    }

    pub(crate) fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.inner.stop_tx.subscribe()
    }

    pub(crate) fn begin_account_open(
        &self,
        account_id_hex: &str,
    ) -> Result<RuntimeAccountOpenPermit, AppError> {
        self.ensure_running()?;
        {
            let mut by_id = self
                .inner
                .active_account_opens_by_id
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *by_id.entry(account_id_hex.to_owned()).or_insert(0) += 1;
        }
        self.inner
            .active_account_opens
            .fetch_add(1, Ordering::AcqRel);
        if self.is_stopping() {
            self.finish_account_open(account_id_hex, Instant::now());
            return Err(AppError::RuntimeStopping);
        }
        Ok(RuntimeAccountOpenPermit {
            lifecycle: self.clone(),
            account_id_hex: account_id_hex.to_owned(),
            started_at: Instant::now(),
        })
    }

    pub(crate) async fn wait_for_account_opens_for_account_to_drain(
        &self,
        account_id_hex: &str,
        wait: Duration,
    ) -> bool {
        if self.active_account_opens_for_account(account_id_hex) == 0 {
            return true;
        }
        if wait.is_zero() {
            return false;
        }
        timeout(wait, async {
            loop {
                let notified = self.inner.account_opens_drained.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.active_account_opens_for_account(account_id_hex) == 0 {
                    break;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }

    pub(crate) async fn wait_for_account_opens_to_drain(&self, wait: Duration) -> bool {
        if self.active_account_opens() == 0 {
            return true;
        }
        if wait.is_zero() {
            tracing::warn!(
                target: "marmot_app::runtime",
                method = "shutdown",
                active_account_opens = self.active_account_opens(),
                "runtime account opens still running when shutdown budget expired",
            );
            return false;
        }

        let started_at = Instant::now();
        let drained = timeout(wait, async {
            loop {
                // `notify_waiters` does not retain a permit. Register the
                // waiter before observing the counter so the final account
                // open cannot finish in between the check and registration.
                let notified = self.inner.account_opens_drained.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.active_account_opens() == 0 {
                    break;
                }
                notified.await;
            }
        })
        .await
        .is_ok();
        let elapsed_ms = started_at.elapsed().as_millis() as u64;
        if drained {
            tracing::debug!(
                target: "marmot_app::runtime",
                method = "shutdown",
                elapsed_ms,
                "runtime account opens drained during shutdown",
            );
        } else {
            tracing::warn!(
                target: "marmot_app::runtime",
                method = "shutdown",
                elapsed_ms,
                active_account_opens = self.active_account_opens(),
                "runtime account opens did not drain before shutdown budget expired",
            );
        }
        drained
    }

    fn active_account_opens(&self) -> usize {
        self.inner.active_account_opens.load(Ordering::Acquire)
    }

    fn active_account_opens_for_account(&self, account_id_hex: &str) -> usize {
        self.inner
            .active_account_opens_by_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(account_id_hex)
            .copied()
            .unwrap_or(0)
    }

    fn finish_account_open(&self, account_id_hex: &str, started_at: Instant) {
        let account_remaining = {
            let mut by_id = self
                .inner
                .active_account_opens_by_id
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let remaining = by_id
                .get_mut(account_id_hex)
                .map(|count| {
                    *count = count.saturating_sub(1);
                    *count
                })
                .unwrap_or(0);
            if remaining == 0 {
                by_id.remove(account_id_hex);
            }
            remaining
        };
        let previous = self
            .inner
            .active_account_opens
            .fetch_sub(1, Ordering::AcqRel);
        let remaining = previous.saturating_sub(1);
        if remaining == 0 || account_remaining == 0 {
            self.inner.account_opens_drained.notify_waiters();
        }
        tracing::debug!(
            target: "marmot_app::runtime",
            method = "runtime_account_open",
            elapsed_ms = started_at.elapsed().as_millis() as u64,
            active_account_opens = remaining,
            "runtime account open finished",
        );
    }
}

impl Drop for RuntimeAccountOpenPermit {
    fn drop(&mut self) {
        self.lifecycle
            .finish_account_open(&self.account_id_hex, self.started_at);
    }
}

async fn wait_for_runtime_shutdown(stopping: &mut watch::Receiver<bool>) {
    if *stopping.borrow() {
        return;
    }
    while stopping.changed().await.is_ok() {
        if *stopping.borrow() {
            return;
        }
    }
}

/// How often `sign_out_and_wipe` checks whether its `leaving` commit is
/// confirmed (mdk#2628 D67).
const SIGN_OUT_LEAVING_POLL: Duration = Duration::from_millis(250);

fn runtime_shutdown_requested(stopping: &watch::Receiver<bool>) -> bool {
    *stopping.borrow()
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManagedAccount {
    pub label: String,
    pub account_id_hex: String,
    pub local_signing: bool,
    pub external_signing: bool,
    pub signed_out: bool,
    pub running: bool,
    /// The account's device group removed this device after its link was
    /// made. The account is signed out here for good: show that this device
    /// was unlinked from the account, and offer `sign_out_and_wipe`, after
    /// which signing in again is a new link (mdk#2628 D67).
    pub unlinked: bool,
}

/// Structured outcome of [`MarmotAppRuntime::sign_out_and_wipe`].
///
/// Every stage of the destructive sign-out is reported independently so the
/// app can render progress and a partial-failure sheet. The network-bound
/// stages (group leave, KeyPackage deletion) are best-effort and may report
/// per-target failures without aborting the wipe; the local-cleanup stage is
/// all-or-nothing (see the type-level invariant on
/// [`MarmotAppRuntime::sign_out_and_wipe`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WipeOutcome {
    /// Active MLS groups whose member Leave completed its submission.
    /// Queued member Leaves appear in `group_leave_failures`.
    /// An admin Leave or an already pending Leave counts once the device
    /// sees its removal. A peer must commit a member's SelfRemove to remove it.
    /// Chats already removed from this device or disbanded are skipped.
    pub groups_left: u32,
    /// Per-group leave failures. Best-effort: the wipe does not abort on these.
    pub group_leave_failures: Vec<GroupLeaveFailure>,
    /// `1` when relays accepted the deletion of this device's KeyPackage slot,
    /// otherwise `0`. Other devices' slots are never deleted.
    pub key_packages_deleted: u32,
    /// KeyPackage slot deletion failures. Best-effort.
    pub key_package_failures: Vec<RelayFailure>,
    /// Whether the local cleanup stage (MLS DB, media cache, SQL account row,
    /// secret-store nsec, ephemeral relay/subscription state) completed.
    pub local_cleanup: LocalCleanupReport,
    /// Chats this device did not leave itself because another of the
    /// account's devices takes it out of them: it signed out through its
    /// siblings, and each of these chats takes a same-account removal from a
    /// sibling that is in it (mdk#2628 D67).
    #[serde(default)]
    pub groups_left_to_siblings: u32,
    /// This device could not ask its siblings to take it out within about
    /// 30 seconds, or the runtime began shutting down before it could ask.
    /// It tried to leave every chat itself; one it could not leave is in
    /// `group_leave_failures`. Tell the user its other devices
    /// could not be asked: they may still list it until the user removes it
    /// from one of them.
    #[serde(default)]
    pub siblings_not_reached: bool,
}

/// A failed attempt to leave a single MLS group during the wipe.
///
/// `reason` is a privacy-safe, human-readable summary — it MUST NOT contain
/// relay URLs, pubkeys, payloads, or key material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupLeaveFailure {
    pub group_id_hex: String,
    pub reason: String,
}

/// A failed relay-side operation (currently KeyPackage deletion) during sign-out
/// or the wipe. `event_id_hex` identifies the KeyPackage event the deletion
/// targeted, and is empty when it targeted this device's whole slot. `reason`
/// is a privacy-safe summary — it MUST NOT contain relay URLs, pubkeys,
/// payloads, or key material.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayFailure {
    pub event_id_hex: String,
    pub reason: String,
}

/// Local-cleanup stage result. In mdk, removing the account directory
/// atomically drops the SQLCipher session database (MLS state + projections),
/// the cached media/source-epoch secrets, the on-disk KeyPackage material, the
/// SQL account record, and the secret-store nsec; the in-memory caches,
/// subscriptions, and the managed account worker are torn down first. The wipe
/// only marks this stage `completed` once that removal returns `Ok`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCleanupReport {
    /// Whether local cleanup finished. When `false`, `reason` carries the
    /// failure summary and the account ref may still be partially valid.
    pub completed: bool,
    /// Failure summary when `completed` is `false`. Privacy-safe.
    pub reason: Option<String>,
}

/// Options for the non-destructive sign-out path
/// ([`MarmotAppRuntime::sign_out`]).
///
/// Unlike the destructive [`MarmotAppRuntime::sign_out_and_wipe`], a plain
/// sign-out keeps the encrypted local databases (app SQL + MLS state) and the
/// secret-store nsec on device so the same identity can be re-activated from
/// the account picker with its groups, history, and drafts intact
/// (mdk#477, parent mdk-android#347).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignOutOptions {
    /// Ask the relays to delete this device's KeyPackage slot, so inviters stop
    /// selecting a device that is signed out. Other devices of the account
    /// keep theirs. Defaults to `true`; the app exposes it as a toggle in the
    /// sign-out sheet.
    pub delete_key_packages: bool,
}

impl Default for SignOutOptions {
    fn default() -> Self {
        // Relay key-package hygiene is on by default per the issue spec; the
        // app may still surface a toggle to turn it off.
        Self {
            delete_key_packages: true,
        }
    }
}

/// Structured result of the non-destructive [`MarmotAppRuntime::sign_out`].
///
/// `local_cleanup` reports the always-run teardown of the managed worker,
/// active subscriptions, and in-memory caches — it does NOT remove the account
/// directory, MLS state DB, or secret-store nsec (that is the destructive
/// [`WipeOutcome`] path). The KeyPackage-deletion counters mirror the wipe
/// outcome's shape so the app can render the same per-relay partial-failure
/// sheet.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignOutOutcome {
    /// `1` when relays accepted the deletion of this device's KeyPackage slot,
    /// otherwise `0`. Always `0` when `delete_key_packages` was `false`.
    pub key_packages_deleted: u32,
    /// KeyPackage slot deletion failures. Best-effort: a failure here never
    /// blocks local cleanup. No durable remote-deletion retry is implied by
    /// this outcome.
    pub key_package_failures: Vec<RelayFailure>,
    /// Result of the always-run local teardown (worker shutdown, subscription
    /// deactivation, in-memory cache eviction). An incomplete cleanup
    /// includes a privacy-safe reason and does not undo the sign-out.
    pub local_cleanup: LocalCleanupReport,
}

/// Map an [`AppError`] to a stable, privacy-safe failure category for the
/// app-facing [`WipeOutcome`] reports.
///
/// The wipe report fields are surfaced to the app (and over FFI) for a
/// partial-failure sheet, so they must obey the same privacy contract as
/// tracing: no relay URLs, pubkeys, group/account/message ids, paths,
/// payloads, ciphertext, plaintext, or key material. Many `AppError` variants
/// wrap transparent transport/storage/IO errors whose `Display` text can embed
/// exactly those identifiers, so we never interpolate `err` here — we classify
/// it into a fixed phrase instead.
pub(crate) fn wipe_failure_reason(err: &AppError) -> String {
    if err.as_oversized_event().is_some() {
        return "relay publish failed".to_owned();
    }
    // An engine failure gets one phrase whichever lower-stack layer carried
    // it (mdk#2602).
    if let Some(engine) = err.as_engine_error() {
        let category = match engine {
            cgka_traits::EngineError::Storage(_) => "local storage error",
            cgka_traits::EngineError::UnknownGroup(_) => "unknown local group",
            // A leave refused because the admin list changed after stage 1
            // read it (mdk#2818): the last admin cannot step down, and an
            // account that became an admin cannot send a plain Leave.
            cgka_traits::EngineError::AdminDepletion { .. } => {
                crate::client::sign_out::SIGN_OUT_LAST_ADMIN
            }
            cgka_traits::EngineError::AdminCannotSelfRemove { .. } => {
                crate::client::sign_out::SIGN_OUT_ADMIN
            }
            _ => "session error",
        };
        return category.to_owned();
    }
    let category = match err {
        AppError::RuntimeStopping => "runtime is shutting down",
        AppError::Transport(transport) => {
            if let Some(reason) = transport_publish_endpoint_failures_app_reason(transport) {
                return reason;
            }
            if matches!(transport, TransportAdapterError::PublishEndpoints(_)) {
                return "relay publish failed".to_owned();
            }
            return "transport error".to_owned();
        }
        AppError::TransportClosed => "transport error",
        AppError::Publish(_) | AppError::EventTooLarge { .. } | AppError::NoUsableRelay => {
            "relay publish failed"
        }
        AppError::RatchetTreeBlobUploadFailed => "ratchet tree blob upload failed",
        AppError::Storage(_) | AppError::Sqlite(_) | AppError::SqlcipherKeyDerivation(_) => {
            "local storage error"
        }
        AppError::Io(_) => "filesystem error",
        AppError::Account(_) | AppError::AccountHome(_) => "account error",
        AppError::UnknownGroup(_) => "unknown local group",
        AppError::MissingKeyPackage { .. } => "no published key package",
        _ => "operation failed",
    };
    category.to_owned()
}

fn transport_rejection_category_app_reason(
    category: Option<TransportEndpointRejectionCategory>,
) -> String {
    match category {
        Some(category) => format!("relay rejected event ({})", category.as_str()),
        None => "relay publish failed".to_owned(),
    }
}

fn transport_publish_endpoint_failures_app_reason(
    transport: &TransportAdapterError,
) -> Option<String> {
    let failures = transport.publish_endpoint_failures();
    if failures.is_empty() {
        return None;
    }
    let mut unique = Vec::new();
    for failure in failures {
        let reason = transport_rejection_category_app_reason(failure.rejection_category);
        if !unique.contains(&reason) {
            unique.push(reason);
        }
    }
    Some(unique.join("; "))
}

#[derive(Default, PartialEq, Eq)]
pub struct AccountSetupRequest {
    /// Public `npub` / hex identity for import. Never holds an `nsec`.
    pub identity: Option<String>,
    /// Private key material for local account import. Moved into setup, not cloned.
    pub import_nsec: Option<Zeroizing<String>>,
    pub default_relays: Vec<TransportEndpoint>,
    pub bootstrap_relays: Vec<TransportEndpoint>,
    /// Relays for a published kind-10050 inbox list. Empty uses
    /// `default_relays`, which otherwise declare both the NIP-65 and the
    /// inbox list.
    pub inbox_relays: Vec<TransportEndpoint>,
    /// Public directory indexers. Existing accounts use them for reads;
    /// generated accounts also copy relay lists and kind-0 metadata to them.
    pub discovery_relays: Vec<TransportEndpoint>,
    pub publish_missing_relay_lists: bool,
    pub publish_initial_key_package: bool,
    /// Keep this account off public indexers, now and after setup: ignore
    /// `discovery_relays`, and never publish relay lists because the other
    /// relays have none. `false` leaves an existing account's saved choice
    /// (see [`MarmotApp::set_account_selected_relays_only`]).
    pub selected_relays_only: bool,
}

impl std::fmt::Debug for AccountSetupRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountSetupRequest")
            .field("identity", &debug_identity_field(&self.identity))
            .field(
                "import_nsec",
                &self
                    .import_nsec
                    .as_ref()
                    .map(|_| &"**redacted**" as &dyn std::fmt::Debug),
            )
            .field("default_relays", &self.default_relays)
            .field("bootstrap_relays", &self.bootstrap_relays)
            .field("inbox_relays", &self.inbox_relays)
            .field("discovery_relays", &self.discovery_relays)
            .field(
                "publish_missing_relay_lists",
                &self.publish_missing_relay_lists,
            )
            .field(
                "publish_initial_key_package",
                &self.publish_initial_key_package,
            )
            .field("selected_relays_only", &self.selected_relays_only)
            .finish()
    }
}

impl AccountSetupRequest {
    /// Copies relay and publish options for another setup attempt.
    ///
    /// **Clears** [`Self::identity`] and [`Self::import_nsec`]; use only when
    /// starting a fresh account setup with the same relay configuration.
    pub fn relay_options_only(&self) -> Self {
        Self {
            identity: None,
            import_nsec: None,
            default_relays: self.default_relays.clone(),
            bootstrap_relays: self.bootstrap_relays.clone(),
            inbox_relays: self.inbox_relays.clone(),
            discovery_relays: self.discovery_relays.clone(),
            publish_missing_relay_lists: self.publish_missing_relay_lists,
            publish_initial_key_package: self.publish_initial_key_package,
            selected_relays_only: self.selected_relays_only,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSetupResult {
    pub account: AccountSummary,
    pub relay_lists: AccountRelayListStatus,
    /// Size of the initial KeyPackage when its publication was requested.
    /// `None` never represents a published package.
    pub key_package_bytes: Option<usize>,
    pub profile: Option<UserProfileMetadata>,
    pub readiness: AccountSetupReadiness,
}

enum ExternalSetupSigner {
    Host(Arc<dyn crate::ExternalAccountSigner>),
    Nip46 {
        session: crate::Nip46Session,
        generation: u64,
    },
}

struct Nip46Binding {
    session: crate::Nip46Session,
    generation: u64,
    previous: marmot_account::Nip46SessionWrite,
    previous_signer: Option<Arc<dyn crate::ExternalAccountSigner>>,
}

/// Host-visible readiness for account setup. Local readiness is sufficient
/// for local reads and profile rendering but is deliberately not evidence that another
/// user can fetch this account's KeyPackage yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountSetupReadiness {
    Initializing,
    LocalReady,
    Publishing,
    NetworkReady,
    RecoveryRequired,
}

/// Which generated identity a setup request without an identity or nsec
/// may use.
#[derive(Clone, Copy, Debug)]
pub(crate) enum GeneratedIdentity<'a> {
    /// Select a resumable setup, or create a new identity.
    ResumeOrCreate,
    /// Admission selected fresh creation; never scan for resumable setup again.
    Fresh,
    /// Continue this account's pending setup only; never another identity.
    Continue(&'a str),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct GeneratedAccountSetupContext {
    default_relays: Vec<String>,
    bootstrap_relays: Vec<String>,
    // Absent from contexts persisted before separate inbox relays existed.
    #[serde(default)]
    inbox_relays: Vec<String>,
    discovery_relays: Vec<String>,
    publish_missing_relay_lists: bool,
    publish_initial_key_package: bool,
}

impl GeneratedAccountSetupContext {
    fn from_request(request: &AccountSetupRequest) -> Self {
        Self {
            default_relays: request
                .default_relays
                .iter()
                .map(|endpoint| endpoint.0.clone())
                .collect(),
            bootstrap_relays: request
                .bootstrap_relays
                .iter()
                .map(|endpoint| endpoint.0.clone())
                .collect(),
            inbox_relays: request
                .inbox_relays
                .iter()
                .map(|endpoint| endpoint.0.clone())
                .collect(),
            discovery_relays: request
                .discovery_relays
                .iter()
                .map(|endpoint| endpoint.0.clone())
                .collect(),
            publish_missing_relay_lists: request.publish_missing_relay_lists,
            publish_initial_key_package: request.publish_initial_key_package,
        }
    }

    fn request(&self) -> AccountSetupRequest {
        AccountSetupRequest {
            identity: None,
            import_nsec: None,
            default_relays: self
                .default_relays
                .iter()
                .cloned()
                .map(TransportEndpoint)
                .collect(),
            bootstrap_relays: self
                .bootstrap_relays
                .iter()
                .cloned()
                .map(TransportEndpoint)
                .collect(),
            inbox_relays: self
                .inbox_relays
                .iter()
                .cloned()
                .map(TransportEndpoint)
                .collect(),
            discovery_relays: self
                .discovery_relays
                .iter()
                .cloned()
                .map(TransportEndpoint)
                .collect(),
            publish_missing_relay_lists: self.publish_missing_relay_lists,
            publish_initial_key_package: self.publish_initial_key_package,
            // The account's saved choice governs a resumed setup.
            selected_relays_only: false,
        }
    }

    /// The NIP-65 relays this setup's bootstrap declares, which its prepared
    /// initial KeyPackage also targets.
    pub(crate) fn outbox_relays(&self) -> Vec<TransportEndpoint> {
        self.default_relays
            .iter()
            .cloned()
            .map(TransportEndpoint)
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeMessageReceived {
    pub account_id_hex: String,
    pub account_label: String,
    pub message: ReceivedMessage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeGroupEvent {
    pub account_id_hex: String,
    pub account_label: String,
    pub event: GroupEvent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeProjectionUpdate {
    pub account_id_hex: String,
    pub account_label: String,
    pub update: AppProjectionUpdate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeAccountError {
    pub account_id_hex: String,
    pub account_label: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeMessageUpdate {
    Message(RuntimeMessageReceived),
}

impl RuntimeMessageUpdate {
    pub fn account_id_hex(&self) -> &str {
        match self {
            Self::Message(update) => &update.account_id_hex,
        }
    }

    pub fn message(&self) -> &ReceivedMessage {
        match self {
            Self::Message(update) => &update.message,
        }
    }
}
#[expect(
    clippy::large_enum_variant,
    reason = "boxing the heavier variants would ripple through every public consumer of this event"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MarmotAppEvent {
    GroupJoined {
        account_id_hex: String,
        account_label: String,
        group_id: GroupId,
    },
    GroupStateUpdated {
        account_id_hex: String,
        account_label: String,
        group_id: GroupId,
    },
    /// Ordinary ingress commits the source before this notification, so a
    /// retained, visible message can be read with [`MarmotAppRuntime::message_by_id`].
    /// An edit to an erased target can have no stored row. Recovery can announce
    /// existing rows, so the stream can revisit earlier insertion positions.
    /// Drain [`MarmotAppRuntime::messages_after_insert_order`] from the last
    /// processed position on startup, notification and receiver lag.
    MessageReceived(RuntimeMessageReceived),
    ProjectionUpdated(RuntimeProjectionUpdate),
    GroupEvent(RuntimeGroupEvent),
    AccountError(RuntimeAccountError),
    /// A canonical create or confirmed Add still owes a Welcome to `recipient_hex`;
    /// this does not prove whether the recipient received it (mdk#352).
    /// Emitted so a UI/CLI/UniFFI subscriber learns delivery remains pending
    /// without polling `pending_welcome_deliveries`. The
    /// durable record backs a later `redeliver_welcome(message_id_hex)`.
    WelcomeDeliveryPending {
        account_id_hex: String,
        account_label: String,
        group_id: GroupId,
        message_id_hex: String,
        recipient_hex: String,
        /// Coarse size refusal on the observed attempt; earlier legacy exposure
        /// can be unknown. None means Unknown, not non-delivery. This notice
        /// stays once per process/Welcome; query pending deliveries for later causes.
        size_class: Option<cgka_traits::EventSizeClass>,
    },
    /// The delivery state of an invite of this account changed (mdk#1706):
    /// `delivery` is the invited account's answer for its group as it stands
    /// now, as [`MarmotAppRuntime::invite_deliveries`] would read it. Its
    /// `RelayAccepted` means a relay stored the Welcome, not that the
    /// recipient received it or joined. The query is the source of truth: a
    /// missed, late or repeated event is harmless, since a host can always
    /// read it again.
    InviteDeliveryChanged {
        account_id_hex: String,
        account_label: String,
        delivery: crate::InviteDelivery,
    },
    /// This device has armed `arms` epoch-gap backfills for `group_id` without
    /// catching up: it is still stalled at `stalled_epoch` while the group has
    /// moved on, and full-history replay is not repairing it. Emitted once per
    /// unrecovered run (see [`crate::EpochStallEscalation`]) so a UI/CLI/UniFFI
    /// subscriber can surface "this group cannot catch up; re-syncing is
    /// recommended" and offer the stronger repair — rotating this device's key
    /// package and re-activating transport. MDK reports; the app decides.
    EpochStallEscalated {
        account_id_hex: String,
        account_label: String,
        group_id: GroupId,
        stalled_epoch: u64,
        arms: u32,
    },
    /// Convergence superseded a commit this device authored after its command
    /// had already returned success (mdk#1734). `outcome` says what became of
    /// the change: re-queued and about to be re-issued, or dropped for the
    /// stated `reason` (the winner changed the same field, the request is
    /// already satisfied, an invite needs fresh material, or the engine gave
    /// up). Hosts should tell the user when a change they saw saved was not
    /// re-applied.
    GroupChangeSuperseded {
        account_id_hex: String,
        account_label: String,
        group_id: GroupId,
        commit_id_hex: String,
        kind: cgka_traits::engine::SupersededIntentKind,
        outcome: cgka_traits::engine::SupersededIntentOutcome,
        reason: &'static str,
    },
    /// The account's "history may be incomplete" notices changed: recovery
    /// parked, new evidence re-armed a parked occurrence, or the user
    /// dismissed one. Re-read `history_notices`. Carries no notice or group
    /// identities; a group whose own notices changed also gets
    /// `GroupStateUpdated`.
    HistoryNoticesChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's recovery status may have changed: which groups and
    /// whether the inbox are still catching up, or its notices. Re-read
    /// `account_recovery_status`. Carries no group identities, and fires at
    /// most once per publication seam. Not raised until the recovery runner
    /// owns history (mdk#2660).
    RecoveryStatusChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's linked devices may have changed: re-read
    /// `linked_devices`. The device group's own events never reach hosts, so
    /// this is their only cue. Also fires once each time the account's worker
    /// opens or reconnects. Carries no device or group identities, and may
    /// fire with no visible change.
    LinkedDevicesChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// Whether this device's KeyPackage refresh is overdue may have changed:
    /// re-read `key_package_refresh_overdue`. Also fires once each time the
    /// account's worker opens or reconnects, and may fire with no change.
    KeyPackageRefreshOverdueChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's relay health changed: re-read
    /// [`MarmotAppRuntime::account_relay_health`]. Fires when its answer,
    /// apart from each row's liveness, `checked_at_unix` and `checking`,
    /// differs from the one last announced, which a change to the account's
    /// held relay lists or a state an inbox check established causes, and
    /// once each time the account's worker starts. It follows the relay lists
    /// and check results, not connects and disconnects: connection changes
    /// come from `subscribe_relay_liveness`. A check that confirms every
    /// state, or starts, fires nothing; the check commands return the answer.
    /// Only a running account worker sends it: a list that changes while
    /// none runs (an external-signer account whose signer is not registered,
    /// say) announces nothing, so read the query when the account starts and
    /// when the relay screen opens.
    /// Carries no relays. A missed, late or repeated event is harmless: the
    /// query is the source of truth.
    RelayHealthChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's unrecognized sign-ins may have changed: re-read
    /// `unrecognized_sign_ins`. Fires when a check finds a new sign-in or a
    /// change in one, after an answer, when the device group's roster
    /// changes, and once each time the account's worker opens or reconnects.
    /// Carries no slots, and may fire with no visible change.
    UnrecognizedSignInsChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's compromise warning may have changed: re-read
    /// `compromise_warning`. Fires when something new joins it or leaves it
    /// unseen, after a dismissal, and once each time the account's worker
    /// opens or reconnects. Carries no slots, and may fire with no visible
    /// change.
    CompromiseWarningChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's peer post-quantum key alerts may have changed: re-read
    /// `peer_pq_key_alerts` (mdk#4157). Fires when a scan or KeyPackage
    /// check raises or drops one, and after a confirmation or dismissal.
    /// Carries no peer or group identities, and may fire with no visible
    /// change.
    PeerPqKeyAlertsChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's consent-pending external ratchet-tree invites may have
    /// changed: re-read `pending_external_tree_invites` (mdk#4312). Carries no
    /// host, sender, or group identities, and may fire with no visible change.
    PendingExternalTreeInvitesChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// Linking a new device may have changed as this device shows it:
    /// re-read `device_link_snapshot`. Also fires once each time the
    /// account's worker opens or reconnects. Live comparison sessions are
    /// lost then; admitted moves resume from durable progress. Carries no
    /// device, session or group identities, and may fire with no visible
    /// change.
    DeviceLinkChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// Incoming link activity changed: re-read `device_link_activity`. Fires
    /// as soon as the worker has the new activity, before it waits on an
    /// external signer or relay to send its pairing reply, so a host can
    /// show a notice that a device asked to link. Also fires when a
    /// reconnect drops the account's client, whose requests then read as
    /// unavailable, and once each time the account's worker opens or
    /// reconnects. Carries no device, session or group identities.
    DeviceLinkActivityChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// `chat_history_imports` answers differently; re-read it. Fires when a
    /// held chat's delivery from another of this account's devices arrives,
    /// is imported, first fails to fetch, or goes; when imported rows go, as
    /// retention prunes them or the chat is deleted; when a source device is
    /// renamed or removed; and when a chat whose delivery arrived first is
    /// joined. Also fires once each time the account's worker opens or
    /// reconnects, whatever the answer. Carries no chat or device identities.
    ChatHistoryImportsChanged {
        account_id_hex: String,
        account_label: String,
    },
    /// The account's device group removed this device after its link was
    /// made, so the account stopped here and is signed out for good: re-read
    /// `accounts` and show the device-level notice. Fires once, after the
    /// runtime has signed out the account whose removal the device found;
    /// `ManagedAccount::unlinked` then says so (mdk#2628 D62, D67).
    DeviceUnlinked {
        account_id_hex: String,
        account_label: String,
    },
}

impl MarmotAppRuntime {
    pub fn new(app: MarmotApp) -> Self {
        let (events, _) = RuntimeEventSender::channel(RUNTIME_EVENT_CAPACITY);
        let wake_listener = (app.cursor_persistence() == crate::CursorPersistence::Frozen)
            .then(|| Arc::new(Mutex::new(WakeNotificationListener::new(&events))));
        let shared = RuntimeSharedServices::for_app(&app);
        let setup = onboarding::SetupState::new();
        let accounts = AccountManager::new(app, events.clone(), shared.clone(), setup.clone());
        Self {
            events,
            wake_listener,
            shared,
            accounts,
            setup,
            follow_list_updates: Arc::new(Mutex::new(HashMap::new())),
            initial_directory_sync: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            shutdown_test_hook: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            shutdown_grace_wait_for_test: Arc::new(StdMutex::new(
                APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT,
            )),
        }
    }

    pub fn open(app: MarmotApp) -> Self {
        Self::new(app)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<MarmotAppEvent> {
        self.events.subscribe()
    }

    pub fn subscribe_events(&self) -> RuntimeEventsSubscription {
        RuntimeEventsSubscription {
            events: self.events.subscribe(),
            stopping: self.shared.lifecycle().subscribe_shutdown(),
        }
    }

    pub fn display_name_for_account_id(&self, account_id_hex: &str) -> Option<String> {
        self.accounts
            .app
            .display_name_for_account_id(account_id_hex)
            .ok()
            .flatten()
    }

    pub fn display_names_for_account_ids(
        &self,
        account_id_hexes: &[String],
    ) -> Result<HashMap<String, String>, AppError> {
        Ok(self
            .accounts
            .app
            .directory()
            .display_names_for_account_ids(account_id_hexes)?)
    }

    pub fn cached_identity_projections_for_account_ids(
        &self,
        account_id_hexes: &[String],
    ) -> Result<Vec<crate::CachedIdentityProjection>, AppError> {
        Ok(self
            .accounts
            .app
            .directory()
            .cached_identity_projections_for_account_ids(account_id_hexes)?)
    }

    /// Fetch and cache Nostr kind:0 profiles for up to
    /// [`crate::MAX_CACHED_IDENTITY_PAGE_SIZE`] account IDs in one batched
    /// relay lookup using MDK-selected relays for `account_ref`, returning one
    /// refreshed [`crate::CachedIdentityProjection`] row per input in order.
    pub async fn refresh_profiles_for_account_ids(
        &self,
        account_ref: &str,
        account_id_hexes: &[String],
    ) -> Result<Vec<crate::CachedIdentityProjection>, AppError> {
        let accounts = self.accounts.clone();
        let account_ref = account_ref.to_owned();
        let account = blocking_app_task(move || accounts.resolve(&account_ref)).await?;
        Ok(self
            .accounts
            .app
            .directory()
            .refresh_profiles_for_account_ids(&account.account_id_hex, account_id_hexes)
            .await?)
    }

    pub fn accounts(&self) -> AccountManager {
        self.accounts.clone()
    }

    /// Account setup: interactive onboarding, its recovery and its sign-in
    /// notices. Generated setup stays on the runtime (`create_identity` and
    /// the other setup methods).
    pub fn account_setup(&self) -> AccountSetup<'_> {
        AccountSetup::new(&self.setup, &self.accounts)
    }

    pub fn shared_services(&self) -> RuntimeSharedServices {
        self.shared.clone()
    }

    /// Record the fixed app-performance sample for the UniFFI
    /// `groupDetails` DTO builder.
    pub fn record_group_details_read(&self, duration: Duration, success: bool) {
        self.shared.observer.performance().record(
            AppPerformanceOperation::GroupDetailsRead,
            duration,
            success,
        );
    }

    /// Record the fixed app-performance sample for the UniFFI combined
    /// conversation snapshot builder.
    pub fn record_group_conversation_snapshot_read(&self, duration: Duration, success: bool) {
        self.shared.observer.performance().record(
            AppPerformanceOperation::GroupConversationSnapshotRead,
            duration,
            success,
        );
    }

    /// Record the fixed app-performance sample for the UniFFI single chat-list
    /// row read.
    pub fn record_chat_list_row_read(&self, duration: Duration, success: bool) {
        self.shared.observer.performance().record(
            AppPerformanceOperation::ChatListRowRead,
            duration,
            success,
        );
    }

    /// Record the fixed app-performance sample for the UniFFI existing
    /// direct-conversation lookup.
    pub fn record_existing_direct_conversation_read(&self, duration: Duration, success: bool) {
        self.shared.observer.performance().record(
            AppPerformanceOperation::ExistingDirectConversationRead,
            duration,
            success,
        );
    }

    pub fn is_stopping(&self) -> bool {
        self.shared.lifecycle().is_stopping()
    }

    /// [`MarmotApp::set_network_policy`] for runtime work: refused with
    /// [`AppError::RuntimeStopping`] once shutdown has started, so a terminal
    /// [`Self::shutdown_and_close`] cannot race a save into the root it is
    /// releasing. An admitted save keeps the app's storage admission, which
    /// the close waits for.
    pub fn set_network_policy(
        &self,
        policy: &crate::NetworkPolicy,
    ) -> Result<crate::NetworkPolicySave, AppError> {
        self.shared.lifecycle().ensure_running()?;
        self.accounts.app.set_network_policy(policy)
    }

    /// [`MarmotApp::load_network_policy`] with the same runtime admission as
    /// [`Self::set_network_policy`].
    pub fn load_network_policy(&self) -> Result<Option<crate::NetworkPolicy>, AppError> {
        self.shared.lifecycle().ensure_running()?;
        self.accounts.app.load_network_policy()
    }

    /// Starts the runtime through local account readiness.
    ///
    /// A successful return guarantees that persisted account state is
    /// hydrated and worker-routed local reads are available. Relay activation,
    /// group-subscription registration, directory synchronization, and initial
    /// catch-up continue asynchronously after this method returns.
    pub async fn start(&self) -> Result<(), AppError> {
        self.shared.lifecycle().ensure_running()?;
        attachment_controls::default_policy(&self.accounts.app.inner.config)
            .validate()
            .map_err(|_| {
                AppError::InvalidEncryptedMedia("invalid attachment download policy".into())
            })?;
        *self
            .shared
            .diagnostics_executor
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(tokio::runtime::Handle::current());
        if self.accounts.app.restore_usage_diagnostics().is_err() {
            tracing::warn!(
                target: "marmot_app::runtime",
                method = "start",
                "usage diagnostics consent unavailable; diagnostics disabled"
            );
        }
        let started_at = Instant::now();
        let result: Result<RelayTelemetryExportConfig, AppError> = async {
            self.shared.lifecycle().ensure_running()?;
            let app = self.accounts.app.clone();
            blocking_app_task(move || app.warm_directory_storage()).await?;
            marmot_observability::wiring::telemetry_origin(
                self.shared.observer.product(),
                self.shared
                    .relay_telemetry_runtime_config()
                    .otlp_endpoint
                    .as_deref()
                    .or(self
                        .shared
                        .service_endpoints
                        .relay_telemetry_otlp_endpoint
                        .as_deref()),
            );
            self.refresh_diagnostics_exporters()?;
            let config = self
                .accounts
                .app
                .relay_telemetry_settings()?
                .export_config_with_runtime_and_endpoints(
                    self.shared.relay_telemetry_runtime_config(),
                    self.shared.service_endpoints(),
                );
            self.restore_nip46_sessions().await?;
            self.resume_generated_account_setup().await?;
            self.reconcile_accounts().await?;
            self.shared.lifecycle().mark_running();
            Ok(config)
        }
        .await;
        self.shared.observer.performance().record(
            AppPerformanceOperation::AppStart,
            started_at.elapsed(),
            result.is_ok(),
        );
        let config = result?;
        self.shared.configure_relay_telemetry_exporter(config);
        self.restart_product_worker();
        if let Some(retention) = &self.shared.audit_retention {
            retention.start(self.shared.lifecycle());
        }
        self.schedule_user_directory_subscription_sync().await;
        Ok(())
    }

    async fn schedule_user_directory_subscription_sync(&self) {
        let directory_sync = self.ensure_directory_sync_worker().await;
        let telemetry = self.shared.observer.performance().clone();
        let handle = tokio::spawn(async move {
            let started_at = PerformanceTimer::start();
            let result = directory_sync.request_rebuild_and_wait().await;
            telemetry.record(
                AppPerformanceOperation::DirectorySubscriptionSync,
                started_at.elapsed(),
                result.is_ok(),
            );
            if let Err(error) = result {
                tracing::warn!(
                    target: "marmot_app::runtime",
                    method = "schedule_user_directory_subscription_sync",
                    error_kind = error.privacy_safe_kind(),
                    "initial directory subscription sync deferred after startup"
                );
            }
        });
        let previous = self.initial_directory_sync.lock().await.replace(handle);
        if let Some(previous) = previous {
            previous.abort();
            let _ = previous.await;
        }
    }

    async fn ensure_directory_sync_worker(&self) -> DirectorySyncHandle {
        self.accounts.app.directory().sync_worker()
    }

    pub async fn reconcile_accounts(&self) -> Result<(), AppError> {
        self.accounts.reconcile().await
    }

    pub async fn restart_account(&self, account_id_hex: &str) -> Result<(), AppError> {
        self.accounts.restart_account(account_id_hex).await
    }

    pub async fn sign_in_account(&self, account_ref: &str) -> Result<ManagedAccount, AppError> {
        let account = self.accounts.sign_in_account(account_ref).await?;
        // A generated setup its sign-out stopped carries on.
        self.continue_pending_generated_setup(&account.account_id_hex);
        Ok(account)
    }

    pub async fn catch_up_accounts(&self) -> Result<(), AppError> {
        self.catch_up_accounts_reporting().await.map(|_| ())
    }

    /// Notify every running account worker that the host has observed usable
    /// connectivity after an outage. This interrupts transport retry backoff
    /// for already-durable work; callers may separately request catch-up when
    /// they also need inbound relay synchronization.
    pub async fn notify_connectivity_restored(&self) -> Result<(), AppError> {
        self.accounts.notify_connectivity_restored().await
    }

    /// Catch up every running account worker and report how many account
    /// workers were considered. Used by reconciliation drivers that expose
    /// aggregate per-pass work telemetry (mdk#1380).
    pub async fn catch_up_accounts_reporting(&self) -> Result<CatchUpAccountsSummary, AppError> {
        let result = self.accounts.catch_up_accounts().await;
        self.spawn_moderation_report_retries();
        result
    }

    /// Explicitly repair a potentially incomplete incremental history.
    ///
    /// This public application operation performs one account-wide
    /// full-history relay query and uses the same ingest, convergence, and
    /// projection path as ordinary catch-up. It is intended for user- or
    /// diagnostics-directed repair; normal startup remains cursor-based.
    pub async fn repair_full_history(&self, account_ref: &str) -> Result<(), AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Sync,
            "full_history",
            crate::ProductUnit::Action,
        );
        let work = async move { self.accounts.repair_full_history(account_ref).await };
        observed
            .run_async(work, marmot_observability::success_or_failure)
            .await
    }

    pub async fn collect_notifications_after_wake(
        &self,
        max_wait_ms: u32,
        _source: NotificationWakeSource,
    ) -> BackgroundNotificationCollection {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Notification,
            "schedule",
            crate::ProductUnit::Attempt,
        );
        let work = async move {
            let max_wait = Duration::from_millis(u64::from(max_wait_ms.max(1)));
            let started = Instant::now();
            let mut held_listener;
            let mut wake_listener;
            let listener = match &self.wake_listener {
                // Wakes take the runtime's listener in turn, within their
                // own budget, so no two drain it at once.
                Some(shared) => match timeout(max_wait, shared.lock()).await {
                    Ok(guard) => {
                        held_listener = guard;
                        &mut *held_listener
                    }
                    Err(_) => {
                        return BackgroundNotificationCollection {
                            status: NotificationCollectionStatus::Failed,
                            notifications: Vec::new(),
                            error: Some("notification wake collection timed out".into()),
                        };
                    }
                },
                None => {
                    wake_listener = WakeNotificationListener::new(&self.events);
                    &mut wake_listener
                }
            };
            let catch_up = timeout(
                max_wait.saturating_sub(started.elapsed()),
                self.catch_up_accounts(),
            )
            .await;
            let remaining = max_wait.saturating_sub(started.elapsed());
            match catch_up {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    // Catch-up failed, but events already published into this
                    // receiver must still be projected so a partial ingest is not
                    // discarded as an empty failure.
                    let notifications = listener.collect(&self.accounts.app, Duration::ZERO).await;
                    if notifications.is_empty() {
                        return BackgroundNotificationCollection {
                            status: NotificationCollectionStatus::Failed,
                            notifications: Vec::new(),
                            error: Some(err.to_string()),
                        };
                    }
                    return BackgroundNotificationCollection {
                        status: NotificationCollectionStatus::NewData,
                        notifications,
                        error: None,
                    };
                }
                Err(_) => {
                    // Catch-up timed out, but events already published into this
                    // receiver must still be projected. A background wake often
                    // exhausts its budget on cold sockets after messages have
                    // already landed.
                    let notifications = listener.collect(&self.accounts.app, Duration::ZERO).await;
                    let timed_out = notifications.is_empty();
                    return BackgroundNotificationCollection {
                        status: if timed_out {
                            NotificationCollectionStatus::Failed
                        } else {
                            NotificationCollectionStatus::NewData
                        },
                        notifications,
                        error: timed_out.then(|| "notification wake collection timed out".into()),
                    };
                }
            }

            // A live delivery can arrive after this catch-up pass. Keep receiving
            // throughout the wake budget because the triggering event is unknown.
            let notifications = listener.collect(&self.accounts.app, remaining).await;
            BackgroundNotificationCollection {
                status: if notifications.is_empty() {
                    NotificationCollectionStatus::NoData
                } else {
                    NotificationCollectionStatus::NewData
                },
                notifications,
                error: None,
            }
        };
        observed
            .run_async(work, |collection: &BackgroundNotificationCollection| {
                if collection.error.is_none() {
                    "success"
                } else {
                    "failure"
                }
            })
            .await
    }

    /// Start or reuse a direct conversation with one peer (hex or `npub`).
    ///
    /// Lookup and creation run together on the account worker. New unnamed
    /// groups include both accounts as admins in the founding state and Welcome.
    /// Reuse follows [`Self::existing_direct_conversation`], including archived
    /// and pending-confirmation conversations, and never changes admin roles.
    /// Legacy groups have no immutable direct-conversation provenance, so even
    /// a creator-side reuse preserves their authoritative admin policy.
    ///
    /// Returns the locally canonical MLS group id, not a delivery acknowledgement.
    /// Once admitted to the worker, cancellation detaches the caller without
    /// cancelling creation or retained Welcome delivery. Retry re-reads canonical
    /// state and repairs a missing projection before creating anything. A matching
    /// canonical group eligible for reuse that cannot hydrate causes an error, not
    /// a new group. Same-account starts converge locally. Simultaneous starts by
    /// different accounts can create separate groups, each with both participants
    /// as admins.
    /// See [`Self::pending_welcome_deliveries`] for delivery failures.
    ///
    /// Equivalent to [`Self::start_direct_conversation_with_options`] with
    /// default options: a new group has disappearing messages disabled.
    pub async fn start_direct_conversation(
        &self,
        account_ref: &str,
        peer_account_id: &str,
    ) -> Result<GroupId, AppError> {
        self.start_direct_conversation_with_options(
            account_ref,
            peer_account_id,
            crate::DirectConversationOptions::default(),
        )
        .await
    }

    /// [`Self::start_direct_conversation`] with founding options for a new
    /// group. A nonzero `disappearing_message_secs` is written into the
    /// founding MLS state and Welcome, with no follow-up retention commit.
    /// Options never change a reused or retried conversation: its group id,
    /// duration and roles stay as founded, whatever duration the retry
    /// proposes. A nonzero duration also requires the peer's KeyPackages to
    /// support message retention, exactly as [`Self::create_group_with_options`]
    /// does; a peer without it fails the start and nothing is created.
    pub async fn start_direct_conversation_with_options(
        &self,
        account_ref: &str,
        peer_account_id: &str,
        options: crate::DirectConversationOptions,
    ) -> Result<GroupId, AppError> {
        self.accounts
            .start_direct_conversation(account_ref, peer_account_id, options)
            .await
    }

    /// Create a locally canonical group from eligible accounts. A nonempty
    /// request with no eligible accounts returns no operation; an empty roster
    /// creates a creator-only group. Member outcomes report selection, not
    /// Welcome delivery; subscribe for
    /// [`MarmotAppEvent::WelcomeDeliveryPending`] or query
    /// [`Self::pending_welcome_deliveries`] before presenting invite success.
    pub async fn create_group(
        &self,
        account_ref: &str,
        name: &str,
        members: &[String],
        description: Option<String>,
    ) -> Result<crate::GroupMemberResult<GroupId>, AppError> {
        self.accounts
            .create_group(account_ref, name, members, description)
            .await
    }

    pub async fn prewarm_group_member_key_packages(
        &self,
        account_ref: &str,
        members: &[String],
    ) -> Result<crate::MemberKeyPackagePrewarmSummary, AppError> {
        self.accounts
            .prewarm_group_member_key_packages(account_ref, members)
            .await
    }

    /// Return member selection and, when created, the exact durable chat-list
    /// row available at the response boundary.
    pub async fn create_group_detailed(
        &self,
        account_ref: &str,
        name: &str,
        members: &[String],
        description: Option<String>,
    ) -> Result<crate::GroupMemberResult<crate::CreatedGroup>, AppError> {
        self.accounts
            .create_group_detailed(account_ref, name, members, description)
            .await
    }

    pub async fn create_group_with_initial_image(
        &self,
        account_ref: &str,
        name: &str,
        members: &[String],
        description: Option<String>,
        initial_image: Option<crate::AppInitialGroupImage>,
    ) -> Result<crate::GroupMemberResult<GroupId>, AppError> {
        self.accounts
            .create_group_with_initial_image(account_ref, name, members, description, initial_image)
            .await
    }

    pub async fn create_group_with_options(
        &self,
        account_ref: &str,
        name: &str,
        members: &[String],
        options: AppCreateGroupOptions,
    ) -> Result<crate::GroupMemberResult<GroupId>, AppError> {
        self.accounts
            .create_group_with_options(account_ref, name, members, options)
            .await
    }

    /// Validate and durably stage a founding image without network I/O.
    pub async fn stage_prepared_group_image(
        &self,
        account_ref: &str,
        plaintext: Vec<u8>,
        media_type: String,
    ) -> Result<crate::AppPreparedGroupImageUpload, AppError> {
        self.accounts
            .stage_prepared_group_image(account_ref, plaintext, media_type)
            .await
    }

    /// Upload a staged founding image. Retrying the same opaque id reuses the
    /// exact encrypted bytes and content hash; an already uploaded artifact is
    /// returned without another HTTP request. A transfer failure is persisted
    /// as `Failed` for status/resume queries and is also returned as `Err`.
    pub async fn upload_prepared_group_image(
        &self,
        account_ref: &str,
        upload_id: String,
    ) -> Result<crate::AppPreparedGroupImageUpload, AppError> {
        self.accounts
            .upload_prepared_group_image(account_ref, upload_id)
            .await
    }

    /// Benchmark/test seam for routing a prepared upload to a local Blossom
    /// server. Loopback remains subject to the construction-time blob-endpoint
    /// safety gate; production hosts should use [`Self::upload_prepared_group_image`].
    #[doc(hidden)]
    pub async fn upload_prepared_group_image_to_server_for_test(
        &self,
        account_ref: &str,
        upload_id: String,
        server: String,
    ) -> Result<crate::AppPreparedGroupImageUpload, AppError> {
        self.accounts
            .upload_prepared_group_image_to_server(account_ref, upload_id, Some(server))
            .await
    }

    pub async fn prepared_group_image_status(
        &self,
        account_ref: &str,
        upload_id: String,
    ) -> Result<crate::AppPreparedGroupImageUpload, AppError> {
        self.accounts
            .prepared_group_image_status(account_ref, upload_id)
            .await
    }

    /// Enumerate the bounded SQLCipher-backed artifact set so a restarted host
    /// can resume uploads without maintaining its own durable operation cache.
    pub async fn prepared_group_images(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::AppPreparedGroupImageUpload>, AppError> {
        self.accounts.prepared_group_images(account_ref).await
    }

    /// Create with an already-uploaded founding-image artifact. The image
    /// component is part of epoch-zero metadata; this method performs no
    /// Blossom transfer and is idempotent for a consumed `upload_id`.
    pub async fn create_group_with_prepared_initial_image(
        &self,
        account_ref: &str,
        name: &str,
        members: &[String],
        description: Option<String>,
        upload_id: String,
    ) -> Result<crate::GroupMemberResult<GroupId>, AppError> {
        self.accounts
            .create_group_with_prepared_initial_image(
                account_ref,
                name,
                members,
                description,
                upload_id,
            )
            .await
    }

    pub async fn create_group_with_initial_image_detailed(
        &self,
        account_ref: &str,
        name: &str,
        members: &[String],
        description: Option<String>,
        initial_image: Option<crate::AppInitialGroupImage>,
    ) -> Result<crate::GroupMemberResult<crate::CreatedGroup>, AppError> {
        self.accounts
            .create_group_with_initial_image_detailed(
                account_ref,
                name,
                members,
                description,
                initial_image,
            )
            .await
    }

    pub async fn create_group_with_options_detailed(
        &self,
        account_ref: &str,
        name: &str,
        members: &[String],
        options: AppCreateGroupOptions,
    ) -> Result<crate::GroupMemberResult<crate::CreatedGroup>, AppError> {
        self.accounts
            .create_group_with_options_detailed(account_ref, name, members, options)
            .await
    }

    /// Stream cached public matches and provider discovery immediately, resolving
    /// group co-members only on the independent graph-enrichment path.
    pub async fn search_users(
        &self,
        params: crate::UserSearchParams,
    ) -> Result<crate::UserSearchSubscription, AppError> {
        let runtime = self.clone();
        let searcher = params.searcher_account_id_hex.clone();
        let include_groups = params.radius_end >= 1;
        self.accounts
            .app
            .directory()
            .search_users_with_seeds(params, async move {
                if include_groups {
                    // The worker's error travels through the directory unchanged.
                    runtime
                        .group_co_members(&searcher)
                        .await
                        .map_err(nostr_directory::error::DirectoryError::from)
                } else {
                    Ok(Vec::new())
                }
            })
            .await
            .map_err(AppError::from)
    }

    /// Accounts the searcher currently shares a group with.
    ///
    /// Feeds [`UserSearchParams::radius_one_seeds`]: sharing a group is social
    /// proximity even when neither person has followed the other. It lives here
    /// rather than in the directory because membership is live MLS state held
    /// by the per-account worker, so reading it needs a running runtime —
    /// keeping it out of `MarmotApp::search_users` is what lets search stay a
    /// pure function of its parameters.
    ///
    /// Only groups the local account is still a member of contribute, so a
    /// group left, declined, or not yet accepted brings nobody. Archived
    /// groups do contribute: archival is a presentation choice, not a change
    /// in who you know.
    ///
    /// The groups' saved rows and their members come from one version of the
    /// worker's published read state, so a group whose row was saved since
    /// that version is not counted until the next one.
    pub async fn group_co_members(&self, account_ref: &str) -> Result<Vec<String>, AppError> {
        self.accounts.group_co_members(account_ref).await
    }

    pub async fn group_members(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<Vec<AppGroupMemberRecord>, AppError> {
        self.accounts.group_members(account_ref, group_id).await
    }

    /// Identifier-only membership and admin identifiers for a bounded page of
    /// groups, served in one per-account worker command without profile
    /// enrichment.
    pub async fn group_member_ids_page(
        &self,
        account_ref: &str,
        group_ids: &[GroupId],
    ) -> Result<Vec<crate::AppGroupMemberIds>, AppError> {
        self.accounts
            .group_member_ids_page(account_ref, group_ids)
            .await
    }

    /// Count groups the worker session has seeded but not fully hydrated,
    /// without issuing a read that would promote them (mdk#1337).
    #[cfg(test)]
    pub(crate) async fn unhydrated_group_count_for_test(
        &self,
        account_ref: &str,
    ) -> Result<usize, AppError> {
        self.accounts
            .unhydrated_group_count_for_test(account_ref)
            .await
    }

    pub async fn group_mls_state(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<AppGroupMlsState, AppError> {
        self.accounts.group_mls_state(account_ref, group_id).await
    }

    pub async fn group_roster(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<AppGroupRoster, AppError> {
        let started_at = PerformanceTimer::start();
        let result = self.accounts.group_roster(account_ref, group_id).await;
        self.shared.observer.performance().record(
            AppPerformanceOperation::GroupRosterRead,
            started_at.elapsed(),
            result.is_ok(),
        );
        result
    }

    pub async fn group_conversation_snapshot(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<AppGroupConversationSnapshot, AppError> {
        self.accounts
            .group_conversation_snapshot(account_ref, group_id)
            .await
    }

    pub async fn enable_group_disbanding(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .enable_group_disbanding(account_ref, group_id)
            .await
    }

    /// What turning on account-devices in `group_id` waits on, as this
    /// account may be told; see [`crate::AppAccountDevicesReadiness`].
    pub async fn account_devices_activation(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<crate::AppAccountDevicesReadiness, AppError> {
        self.accounts
            .account_devices_activation(account_ref, group_id)
            .await
    }

    /// Turn on account-devices in `group_id` in one admin Commit now. While
    /// device groups are on, an admin's device also turns it on by itself
    /// once the group is eligible, after a random delay of up to 15 minutes.
    pub async fn enable_account_devices(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .enable_account_devices(account_ref, group_id)
            .await
    }

    pub async fn disband_group(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<AppDisbandRequest, AppError> {
        self.accounts.disband_group(account_ref, group_id).await
    }

    pub async fn acknowledge_disband_failure(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        self.accounts
            .acknowledge_disband_failure(account_ref, group_id)
            .await
    }

    /// Stored groups that failed session-open hydration and were skipped
    /// (mdk#151 / #417). Backs the per-group recovery surface
    /// (mdk#426).
    pub async fn quarantined_groups(
        &self,
        account_ref: &str,
    ) -> Result<Vec<AppQuarantinedGroup>, AppError> {
        self.accounts.quarantined_groups(account_ref).await
    }

    /// Re-attempt hydration of a single quarantined group (mdk#426).
    /// `Ok(true)` if it recovered and is now live, `Ok(false)` if still
    /// unhealthy.
    pub async fn retry_hydrate_quarantined_group(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        self.accounts
            .retry_hydrate_quarantined_group(account_ref, group_id)
            .await
    }

    pub async fn safe_export_secret(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        component_id: cgka_traits::AppComponentId,
    ) -> Result<SecretBytes, AppError> {
        self.accounts
            .safe_export_secret(account_ref, group_id, component_id)
            .await
    }

    /// See [`MarmotApp::reveal_nsec`]. mdk#543. `caller_context` is the
    /// privacy-safe surface label recorded in the reveal audit entry.
    pub fn reveal_nsec(
        &self,
        account_ref: &str,
        caller_context: &str,
    ) -> Result<Zeroizing<String>, AppError> {
        self.accounts.reveal_nsec(account_ref, caller_context)
    }

    /// See [`MarmotApp::export_encrypted_secret_key`]. mdk#544.
    /// `caller_context` is the privacy-safe surface label recorded in the
    /// encrypted-export audit entry.
    pub fn export_encrypted_secret_key(
        &self,
        account_ref: &str,
        passphrase: &str,
        caller_context: &str,
    ) -> Result<String, AppError> {
        self.accounts
            .export_encrypted_secret_key(account_ref, passphrase, caller_context)
    }

    /// Invite eligible accounts from `members` atomically in a single `Add` Commit.
    ///
    /// Preserves single-Commit atomic refusal semantics for callers that do not
    /// consume durable [`AppInvitePlan`] outcomes (refusing oversized or
    /// conflicted invites rather than partially completing). Use
    /// [`Self::invite_members_with_plan`] for durable multi-batch execution.
    pub async fn invite_members(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        members: &[String],
    ) -> Result<crate::GroupMemberResult<SendSummary>, AppError> {
        self.invite_members_with_initial_admins(
            account_ref,
            group_id,
            members,
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
    }

    /// Invite `members` and promote `initial_admins` atomically in a single
    /// `Add` Commit. Use [`Self::invite_members_with_plan`] for durable
    /// multi-batch execution and per-invitee execution failures.
    pub async fn invite_members_with_initial_admins(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        members: &[String],
        initial_admins: &[String],
        member_resolution: crate::MemberResolutionPolicy,
    ) -> Result<crate::GroupMemberResult<SendSummary>, AppError> {
        self.accounts
            .invite_members_with_initial_admins(
                account_ref,
                group_id,
                members,
                initial_admins,
                member_resolution,
            )
            .await
    }

    /// Invites members and returns any durable batched [`AppInvitePlan`]
    /// created by the call alongside the ordinary [`GroupMemberResult`].
    ///
    /// On the single-Commit fast path, `plan` is `None`. When batching or
    /// queueing behind an active plan produces a durable plan, `plan` carries
    /// `plan_id` and per-invitee statuses so callers can correlate
    /// `SendSummary::message_ids` and poll [`Self::invite_plan`].
    pub async fn invite_members_with_plan(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        members: &[String],
        initial_admins: &[String],
        member_resolution: crate::MemberResolutionPolicy,
    ) -> Result<crate::AppInviteMembersOutcome, AppError> {
        self.accounts
            .invite_members_with_plan(
                account_ref,
                group_id,
                members,
                initial_admins,
                member_resolution,
            )
            .await
    }

    pub async fn remove_members(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        members: &[String],
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .remove_members(account_ref, group_id, members)
            .await
    }

    pub async fn leave_group(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<SendSummary, AppError> {
        self.accounts.leave_group(account_ref, group_id).await
    }

    /// Cancel this account's blocked leave on this device (mdk#3014). Only a
    /// leave the engine finds blocked is cancelled; any other state returns
    /// `EngineError::LeaveNotBlocked`. The chat reads as joined again. A
    /// shared Decline written by Leave with device groups on is untouched.
    pub async fn cancel_leave(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        self.accounts.cancel_leave(account_ref, group_id).await
    }

    /// Dismiss the "successor group not received" notice of a reinitialized
    /// group, on this device. Offer it while the group's
    /// [`crate::AppGroupRecord::successor_status`] is
    /// [`crate::AppReInitSuccessorStatus::NotReceived`]; afterwards it reads
    /// `Dismissed`. The successor can no longer be joined here, and an
    /// ordinary invitation can bring the account back. `group_id` is the
    /// reinitialized group's own id. A group that was not reinitialized is
    /// refused (`EngineError::ReInitAuthorizationFailed`); nothing is
    /// published.
    pub async fn dismiss_reinit_successor_notice(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<(), AppError> {
        self.accounts
            .dismiss_reinit_successor_notice(account_ref, group_id)
            .await
    }

    pub async fn forget_group_local(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        self.accounts
            .forget_group_local(account_ref, group_id)
            .await
    }

    /// Delete local chat data while retaining MLS membership and state.
    /// Fresh group traffic may recreate the chat; use `forget_group_local`
    /// to discard an unusable MLS copy and wait for a fresh invitation.
    pub async fn delete_group_local(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        self.accounts
            .delete_group_local(account_ref, group_id)
            .await
    }

    /// Durable recovery snapshot; refresh on GroupStateUpdated. Undecryptable
    /// evidence is advisory and never grants permission to replace MLS state.
    pub async fn group_recovery_status(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<crate::GroupRecoveryStatus, AppError> {
        self.accounts
            .group_recovery_status(account_ref, group_id)
            .await
    }

    /// The account's "history may be incomplete" notices, oldest first: each
    /// is one occurrence of automatic recovery parking because it could not
    /// prove some history complete. Durable and local; refresh on
    /// `HistoryNoticesChanged`. Group-scoped occurrences also appear in that
    /// group's `GroupRecoveryStatus`.
    pub async fn history_notices(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::HistoryNotice>, AppError> {
        self.accounts.history_notices(account_ref).await
    }

    /// The account's recovery status: the groups whose history is still
    /// being fetched, whether the inbox's is, and every notice as
    /// `history_notices` lists them. Refresh on `RecoveryStatusChanged`.
    /// Until the recovery runner owns history (mdk#2660), nothing is ever
    /// catching up.
    pub async fn account_recovery_status(
        &self,
        account_ref: &str,
    ) -> Result<crate::AccountRecoveryStatus, AppError> {
        self.accounts.account_recovery_status(account_ref).await
    }

    /// This account's own devices, from the roster of the device group this
    /// device trusts: this device first, then by when each was linked. Empty
    /// until this device trusts a device group, and unless the host
    /// turns device groups on. Refresh on `LinkedDevicesChanged`.
    /// An unreadable roster is `DeviceGroupRefused("roster_unavailable")`.
    pub async fn linked_devices(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::LinkedDevice>, AppError> {
        self.accounts.linked_devices(account_ref).await
    }

    /// The held chats whose history from another of this account's devices
    /// is arriving or has arrived (mdk#2628 4.2d): `Receiving` while a
    /// delivery waits to be imported, with `retrying` once an attempt to
    /// get its bundle failed, then `Imported` with the device it came from and when.
    /// Facts only: an empty history sends nothing, and an expired delivery
    /// leaves nothing. Empty while device groups are off. Refresh on
    /// `ChatHistoryImportsChanged`; a device's name follows
    /// `LinkedDevicesChanged`.
    pub async fn chat_history_imports(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::ChatHistoryImport>, AppError> {
        self.accounts.chat_history_imports(account_ref).await
    }

    /// Whether this device's KeyPackage refresh is overdue because its device
    /// group can't take the announcement that must come first. While it is,
    /// the device keeps its old KeyPackage in its slot, and after 30 days
    /// inviters stop treating it as fresh, so a host warns the user. True
    /// once its publication is a week old with the refresh still held back;
    /// a routine refresh never shows.
    /// Always false until this device trusts a device group, and unless the
    /// host turns device groups on. Refresh on
    /// `KeyPackageRefreshOverdueChanged`.
    pub async fn key_package_refresh_overdue(&self, account_ref: &str) -> Result<bool, AppError> {
        self.accounts.key_package_refresh_overdue(account_ref).await
    }

    /// Sign-ins of this account that this device does not recognize, the
    /// earliest to appear first (mdk#2628 3.2). Each is a fresh, valid
    /// KeyPackage in a slot neither this device nor its device group's roster
    /// knows. One that `before_this_device` was signed in before this device
    /// was; ask whether the user still has it. Any other is new; ask whether
    /// it was them. Always empty unless the host turns device groups
    /// on. Refresh on `UnrecognizedSignInsChanged`.
    pub async fn unrecognized_sign_ins(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::UnrecognizedSignIn>, AppError> {
        self.accounts.unrecognized_sign_ins(account_ref).await
    }

    /// Answer the unrecognized sign-in in `slot_id_hex`. `NotNow` keeps it
    /// listed without a prompt; `Reject` records it as not the user's in the
    /// device group's roster, now or once that is possible; `Dismiss` ends a
    /// prompt another device already answered. Linking one is device
    /// pairing's. Refusals are `DeviceGroupRefused` with `sign_in_unknown`,
    /// `sign_in_answered`, `sign_in_answered_elsewhere`, `sign_in_unanswered`
    /// (Dismiss before any device answered), or `roster_unsupported`.
    pub async fn answer_sign_in(
        &self,
        account_ref: &str,
        slot_id_hex: &str,
        response: crate::SignInResponse,
    ) -> Result<(), AppError> {
        self.accounts
            .answer_sign_in(account_ref, slot_id_hex, response)
            .await
    }

    /// Check the account's KeyPackage slots for new sign-ins now, rather than
    /// at the next scheduled check, and return the list after it. A read that
    /// reached no relay is `DeviceGroupRefused("key_packages_unreachable")`.
    pub async fn check_sign_ins(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::UnrecognizedSignIn>, AppError> {
        self.accounts.check_sign_ins(account_ref).await
    }

    /// Start this device without the devices its first check found (mdk#2628
    /// 3.7a, "No, start fresh"): every sign-in from before this device is
    /// answered Not now, now and when one is listed later. It rejects nothing
    /// and raises no warning, so one of those devices can still link this
    /// one. Refusals are `DeviceGroupRefused` with `sign_ins_unchecked`
    /// (before the first check), `device_group_exists` (this device trusts a
    /// device group), or `roster_unsupported`.
    pub async fn start_fresh(&self, account_ref: &str) -> Result<(), AppError> {
        self.accounts.start_fresh(account_ref).await
    }

    /// Whether this device started fresh and still has no device group, so
    /// the host can say that only chats it is invited to from now on are
    /// here. Always false unless the host turns device groups on.
    /// Refresh on `UnrecognizedSignInsChanged`.
    pub async fn started_fresh(&self, account_ref: &str) -> Result<bool, AppError> {
        self.accounts.started_fresh(account_ref).await
    }

    /// The account's open compromise warning on this device (mdk#2628 3.7a):
    /// each rejection the user has not seen here, the earliest gathered
    /// first, with its reason and when it was made. Empty when no warning is
    /// open. A rejection means someone holding the account's signing key, or
    /// a session with its remote signer, published where the account's
    /// devices did not; the host writes the wording and never says the
    /// account's devices stopped them. Rejections already in the first
    /// roster this device trusts count as seen. Always empty unless the host
    /// turns device groups on. Refresh on
    /// `CompromiseWarningChanged`.
    pub async fn compromise_warning(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::CompromiseWarningItem>, AppError> {
        self.accounts.compromise_warning(account_ref).await
    }

    /// Dismiss the compromise warning on this device: everything it gathers
    /// now is seen here, and it stays closed until something new arrives.
    /// Other devices' warnings are unchanged. Refused with
    /// `DeviceGroupRefused("roster_unsupported")` while device groups are off.
    pub async fn dismiss_compromise_warning(&self, account_ref: &str) -> Result<(), AppError> {
        self.accounts.dismiss_compromise_warning(account_ref).await
    }

    /// The peer post-quantum key alerts on this device (mdk#4157), the
    /// earliest first: each peer account seen with another `ML-DSA-44` key
    /// than the one this device pinned for it on first contact, or without a
    /// `0x8011` proof while pinned. It may be a key substitution by someone
    /// holding the peer's `secp256k1` key, or a contact who lost their key
    /// and made a new one; the host asks the user to check with them. While
    /// an invite's group holds such a leaf, `accept_group_invite` is refused
    /// with `PeerPqKeyUnconfirmed`, and a KeyPackage with such a key is not
    /// used to invite. An alert from a Commit stays until its leaf goes or
    /// the user answers. Refresh on `PeerPqKeyAlertsChanged`.
    pub async fn peer_pq_key_alerts(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::PeerPqKeyAlert>, AppError> {
        self.accounts.peer_pq_key_alerts(account_ref).await
    }

    /// Accept the key an alert observed for `peer_account_id_hex`: pin
    /// `observed_pq_key_hash_hex`, or for `None` (no `0x8011` seen) forget
    /// the pin until the account shows a key again. Drops the account's
    /// alerts for that key; a held invite can then be accepted.
    pub async fn confirm_peer_pq_key(
        &self,
        account_ref: &str,
        peer_account_id_hex: &str,
        observed_pq_key_hash_hex: Option<&str>,
    ) -> Result<(), AppError> {
        self.accounts
            .confirm_peer_pq_key(account_ref, peer_account_id_hex, observed_pq_key_hash_hex)
            .await
    }

    /// Hide the alerts for `observed_pq_key_hash_hex` on
    /// `peer_account_id_hex` without accepting the key: the pin stays, so a
    /// held invite stays refused and its KeyPackages stay unused.
    pub async fn dismiss_peer_pq_key_alert(
        &self,
        account_ref: &str,
        peer_account_id_hex: &str,
        observed_pq_key_hash_hex: Option<&str>,
    ) -> Result<(), AppError> {
        self.accounts
            .dismiss_peer_pq_key_alert(account_ref, peer_account_id_hex, observed_pq_key_hash_hex)
            .await
    }

    /// Rename one of this account's devices, this one included, by its
    /// `slot_id_hex` from `linked_devices`: one roster commit in the device
    /// group. Any device may rename any device. The label is at most 64
    /// bytes of UTF-8; empty clears it. Refused with
    /// `DeviceGroupRefused`: `roster_unsupported` (device groups are off),
    /// `label_too_long`, `no_device_group`, `unknown_device`,
    /// `roster_unavailable`, or `device_group_busy` while the device group
    /// has an earlier change in flight (retry later). A rename whose commit
    /// loses a fork is made again on a later maintenance pass, unless another
    /// user edit of that device won; refresh on `LinkedDevicesChanged`.
    pub async fn rename_linked_device(
        &self,
        account_ref: &str,
        slot_id_hex: String,
        label: String,
    ) -> Result<(), AppError> {
        self.accounts
            .rename_linked_device(account_ref, slot_id_hex, label)
            .await
    }

    /// Change the supplied settings of any linked device, this one included.
    /// None leaves a setting unchanged; values are read on the account worker.
    /// Add-to-all permits the available linked-device Add flow; disabling it
    /// leaves joined chats alone. History applies to future sibling Adds and
    /// transfers still owed, without retroactive backfill. Keep-while-inactive
    /// prevents automatic inactivity removal, not explicit removal or sign-out.
    /// Earlier lost user edits recover first; retry `device_group_busy` while
    /// one remains unsettled. Other refusals match `rename_linked_device`,
    /// except label validation. Refresh on `LinkedDevicesChanged`.
    pub async fn update_linked_device_settings(
        &self,
        account_ref: &str,
        slot_id_hex: String,
        add_to_all_chats: Option<bool>,
        bring_history: Option<bool>,
        keep_while_inactive: Option<bool>,
    ) -> Result<(), AppError> {
        self.accounts
            .update_linked_device_settings(
                account_ref,
                slot_id_hex,
                add_to_all_chats,
                bring_history,
                keep_while_inactive,
            )
            .await
    }

    /// Remove another of this account's devices, by its `slot_id_hex` from
    /// `linked_devices`, from the device group and every chat, and delete its
    /// KeyPackage slot so inviters stop adding it (mdk#2628 item 3.6b). The
    /// decision is recorded at once and carried out as the device group
    /// allows, so a busy device group only delays it; `linked_devices` shows
    /// the device with `removal_pending` until the device group takes it.
    /// Chats that can't take a same-account removal keep the device's leaf;
    /// `removed_device_leftover_chats` counts them. Refused with
    /// `DeviceGroupRefused`: `roster_unsupported` (device groups are off),
    /// `no_device_group`, `unknown_device`, `this_device` (sign out
    /// instead), `device_link_pending` while the device's link may still
    /// fail, or `roster_unavailable`. Refresh on `LinkedDevicesChanged`.
    pub async fn remove_linked_device(
        &self,
        account_ref: &str,
        slot_id_hex: String,
    ) -> Result<(), AppError> {
        self.accounts
            .remove_linked_device(account_ref, slot_id_hex)
            .await
    }

    /// How many chats this device is in still hold a device this account no
    /// longer has, because the chat doesn't take a same-account removal; a
    /// chat admin can remove it. The device is one this account removed, or
    /// one its device group stopped listing, as after a failed link. Zero
    /// until this device trusts a device group, and unless the host
    /// turns device groups on. Read it when showing the
    /// device list; it is not evented.
    pub async fn removed_device_leftover_chats(&self, account_ref: &str) -> Result<u32, AppError> {
        self.accounts
            .removed_device_leftover_chats(account_ref)
            .await
    }

    /// The chats this device is in that can't take any device of this
    /// account, linked or not, each with its reason: they don't require
    /// `marmot.group.account-devices.v1` (`activation` says what turning it
    /// on waits on there), name no relays a sibling Welcome can carry, or
    /// already hold this account's limit of 20 leaves (mdk#2628 item 3.5c,
    /// mdk#3858). Once a link this device approved is made, the new device
    /// is added to this device's other chats when its "add to all my chats"
    /// setting is on, for a week after the link, and its link progress
    /// counts these as `closed`. A chat that can take this account's devices
    /// but whose requirements the new device's KeyPackages don't meet is
    /// passed over and not listed, so an empty list does not mean the new
    /// device reaches every chat. A chat admin can turn the component on;
    /// removing a device frees its leaves.
    /// Empty until this device trusts a device group, and unless the host
    /// turns device groups on. Read it when
    /// showing the device list; it is not evented.
    pub async fn chats_closed_to_linked_devices(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::ChatClosedToLinkedDevices>, AppError> {
        self.accounts
            .chats_closed_to_linked_devices(account_ref)
            .await
    }

    /// What a device-group security screen shows: the device group this
    /// device trusts (its ciphersuite, required app components, and the
    /// account post-quantum key each roster device's leaf carries), this
    /// device's own account post-quantum key, and each of its KeyPackage
    /// slots, primary first. Keys are SHA-256 hashes, as peer key alerts
    /// show them; nothing secret is read. `device_group` is `None` until this
    /// device trusts one, and unless the host turns device groups on. An
    /// unreadable roster is `DeviceGroupRefused("roster_unavailable")`.
    /// Refresh on `LinkedDevicesChanged`; it is not otherwise evented.
    pub async fn device_security_status(
        &self,
        account_ref: &str,
    ) -> Result<crate::DeviceSecurityStatus, AppError> {
        self.accounts.device_security_status(account_ref).await
    }

    /// Make new recovery words for the account's backups (mdk#2628 item
    /// 4.4a), in place of any not yet confirmed. Show the 12 words once, then
    /// ask for the words at `confirm_positions` and pass them to
    /// `confirm_recovery_words`. MDK keeps the words in memory only, so a
    /// restart starts over with new ones. Refused with `DeviceGroupRefused`:
    /// `roster_unsupported` (device groups are off).
    pub async fn begin_recovery_words(&self, account_ref: &str) -> Result<RecoveryWords, AppError> {
        self.accounts.begin_recovery_words(account_ref).await
    }

    /// Confirm the words `begin_recovery_words` made with the words the user
    /// typed at its confirm positions, in order; case and surrounding spaces
    /// are ignored. Their key becomes the account's recovery key, in its
    /// device group's roster, or kept by this device until it has one, and
    /// the words are forgotten once their commit went out. Refused with
    /// `DeviceGroupRefused`, keeping the words for another try:
    /// `roster_unsupported` (device groups are off), `recovery_words_not_started`,
    /// `recovery_words_mismatch`, `device_group_busy` (retry later) or
    /// `roster_unavailable`. Any other error keeps them too; trying again
    /// with them commits nothing if the roster already holds their key.
    pub async fn confirm_recovery_words(
        &self,
        account_ref: &str,
        answers: Vec<String>,
    ) -> Result<(), AppError> {
        self.accounts
            .confirm_recovery_words(account_ref, answers)
            .await
    }

    /// Forget recovery words not yet confirmed, if any.
    pub async fn cancel_recovery_words(&self, account_ref: &str) -> Result<(), AppError> {
        self.accounts.cancel_recovery_words(account_ref).await
    }

    /// Turn the account's backups off (mdk#2628 D75): clear the device
    /// group roster's account entry, its recovery key and backup writer, or,
    /// with no device group, forget the key this device keeps. Backups
    /// already written stay until deleted. Turning them on again takes new
    /// words through `begin_recovery_words`. Off already is not an error.
    /// Refused with `DeviceGroupRefused`, changing nothing:
    /// `roster_unsupported` (device groups are off), `device_group_busy` (retry
    /// later) or `roster_unavailable`.
    pub async fn turn_off_backups(&self, account_ref: &str) -> Result<(), AppError> {
        self.accounts.turn_off_backups(account_ref).await
    }

    /// Report platform facts once for this runtime, including before workers
    /// exist. Both facts must be true for new background backup admission.
    /// Reports survive account-worker replacement; a new runtime starts closed.
    /// Admitted work settles after false. Manual restore is unaffected.
    /// This performs no account, worker-start or network work.
    pub fn set_runtime_backup_background_conditions(
        &self,
        wifi: bool,
        charging: bool,
    ) -> Result<(), AppError> {
        self.shared
            .report_backup_background_conditions(wifi, charging)
    }

    /// Compatibility wrapper for runtime-wide platform facts. The account
    /// must be active, signable and fully onboarded; validation precedes the
    /// report and never starts its worker. Prefer the runtime-wide setter.
    pub async fn set_backup_background_conditions(
        &self,
        account_ref: &str,
        wifi: bool,
        charging: bool,
    ) -> Result<(), AppError> {
        self.accounts
            .set_backup_background_conditions(account_ref, wifi, charging)
            .await
    }

    /// Join an admitted background backup pass or try existing due admission
    /// once. This waits outside the account worker through serialized finish
    /// and credit release. It does not force a backup, wait for future due work,
    /// or prove publication; cancellation detaches only this caller's wait.
    /// Worker stop/replacement closes the wait with TransportClosed. Disabled
    /// device-group builds return NotStarted without acquiring a worker.
    pub async fn run_due_backup_pass(
        &self,
        account_ref: &str,
    ) -> Result<BackgroundBackupOutcome, AppError> {
        self.accounts.run_due_backup_pass(account_ref).await
    }

    /// Begin an ephemeral, history-only restore with user-supplied words.
    /// Completion is observed through the status/watch APIs; secrets are never
    /// persisted or resumed after reconnect/close. Backups/settings are unchanged.
    pub async fn begin_backup_restore(
        &self,
        account_ref: &str,
        words: crate::BackupRestoreWords,
    ) -> Result<crate::BackupRestoreStatus, AppError> {
        self.accounts.begin_backup_restore(account_ref, words).await
    }

    /// Stop this operation, dropping its secrets; committed history stays.
    pub async fn cancel_backup_restore(
        &self,
        account_ref: &str,
        operation: crate::BackupRestoreId,
    ) -> Result<bool, AppError> {
        self.accounts
            .cancel_backup_restore(account_ref, operation)
            .await
    }

    pub async fn backup_restore_status(
        &self,
        account_ref: &str,
    ) -> Result<crate::BackupRestoreStatus, AppError> {
        self.accounts.backup_restore_status(account_ref).await
    }

    /// Progress and payload-free availability changes, including actual joins.
    /// Query availability only for the current chat; metadata never joins one.
    pub async fn watch_backup_restore(
        &self,
        account_ref: &str,
    ) -> Result<crate::BackupRestoreWatch, AppError> {
        self.accounts.watch_backup_restore(account_ref).await
    }

    /// The complete source for an application's content-derived event id,
    /// not its transport id. A backup source never asserts device authorship.
    pub async fn history_import_provenance(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        event_id: &str,
    ) -> Result<Option<crate::HistoryImportProvenance>, AppError> {
        self.accounts
            .history_import_provenance(account_ref, group_id, event_id)
            .await
    }

    pub async fn backup_history_availability(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<Vec<crate::BackupHistoryAvailability>, AppError> {
        self.accounts
            .backup_history_availability(account_ref, group_id)
            .await
    }

    /// Where the account's backups stand: whether they are on and whether
    /// this device writes them, as the device group's roster holds them now
    /// (with no device group, as this device keeps them). A change a fork
    /// dropped and the engine could not re-issue shows here as not made; the
    /// user can make it again. Refused with `DeviceGroupRefused`:
    /// `roster_unsupported` (device groups are off) or `roster_unavailable`. Read it
    /// when showing backup settings; it is not evented.
    pub async fn backup_settings(&self, account_ref: &str) -> Result<BackupSettings, AppError> {
        self.accounts.backup_settings(account_ref).await
    }

    /// Record that the user accepts the risk of changing a group that is still
    /// catching up, after a group change failed with
    /// [`AppError::GroupCatchingUp`] (mdk#2258). The device may be behind its
    /// group, so the change can split the group for everyone. Retry the change
    /// afterwards. The acknowledgement admits one group change attempt at the
    /// device's current epoch, consumed even if that attempt fails, and is not
    /// persisted. Returns false, recording nothing, when the group is not
    /// catching up.
    pub async fn acknowledge_group_catching_up(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        self.accounts
            .acknowledge_group_catching_up(account_ref, group_id)
            .await
    }

    /// Record that the user accepts changing a group whose changes have not
    /// reached every group relay, after a group change failed with
    /// [`AppError::GroupCommitUndelivered`] (mdk#2255, mdk#2333). Members who
    /// read only the owed or refusing relays may not have those changes, and
    /// the new change builds on them. Retry the change afterwards. Every relay
    /// refusal in the group is dismissed for good: it no longer warns or gates,
    /// including across restarts. The acknowledgement also admits one group
    /// change attempt, consumed even if that attempt fails and not persisted,
    /// while only the changes owed or refused now gate. Returns false,
    /// recording nothing, when no relay is owed or has refused a change of
    /// yours.
    pub async fn acknowledge_group_commit_undelivered(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        self.accounts
            .acknowledge_group_commit_undelivered(account_ref, group_id)
            .await
    }

    /// The group's oldest change of yours that a group relay refused, until
    /// the user acknowledges it, or else the oldest one some group relays have
    /// not accepted yet; `None` once no relay is owed a change of yours and
    /// every relay refusal has been acknowledged (mdk#2255, mdk#2333). MDK
    /// keeps retrying the owed relays; a refusal is final, and members who
    /// read only that relay may not have the change. Both are reported
    /// immediately. Group changes fail with
    /// [`AppError::GroupCommitUndelivered`] at once on a refusal, and on an
    /// owed relay only once `since` is two minutes old: a healthy relay cut
    /// off at the first acknowledgement is retried after 30 seconds. A local
    /// read; no event announces delivery completing, so poll while showing it.
    pub async fn group_commit_delivery(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<Option<crate::GroupCommitDelivery>, AppError> {
        self.accounts
            .group_commit_delivery(account_ref, group_id)
            .await
    }

    /// The group's changes of yours that were not applied (mdk#2332), oldest
    /// first. Each one's call got an unresolved answer (`CompletionUnknown`,
    /// or a queued change's `AcceptedPending`), and its commit was then rolled
    /// back: no relay received it, none would take it, or every relay refused
    /// it. Nothing reached members and MDK does not send it again. A record
    /// stays until [`Self::acknowledge_change_not_delivered`] or the group's
    /// local state is removed; another change confirming does not clear it.
    /// A direct change is also announced by
    /// [`GroupEvent::GroupChangeNotDelivered`] and a queued one by
    /// [`GroupEvent::QueuedIntentRefused`], but the events are only
    /// notifications: read this on start to catch any you missed. A local
    /// read.
    ///
    /// [`GroupEvent::GroupChangeNotDelivered`]: cgka_traits::engine::GroupEvent::GroupChangeNotDelivered
    /// [`GroupEvent::QueuedIntentRefused`]: cgka_traits::engine::GroupEvent::QueuedIntentRefused
    pub async fn group_changes_not_delivered(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<Vec<crate::GroupChangeNotDelivered>, AppError> {
        self.accounts
            .group_changes_not_delivered(account_ref, group_id)
            .await
    }

    /// The group's own commit that has not confirmed yet, if any (mdk#2332).
    /// It is `Sending`, or `Stuck` once it is ten minutes past its first
    /// attempt while some relay may hold it and none has acknowledged it:
    /// MDK keeps sending it and never gives it up. While it is pending, group
    /// changes fail with [`AppError::GroupCommitPending`]; disbanding and an
    /// admin's leave are still accepted. It ends by confirming, which needs
    /// no signal, or by being given up, which
    /// [`Self::group_changes_not_delivered`] records for a change of yours.
    /// Poll while showing it. A local read.
    pub async fn group_pending_commit(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<Option<crate::GroupPendingCommit>, AppError> {
        self.accounts
            .group_pending_commit(account_ref, group_id)
            .await
    }

    /// Delete one of [`Self::group_changes_not_delivered`] by its
    /// `commit_id_hex` once the user has seen it (mdk#2332). Returns false,
    /// changing nothing, when the group holds no such record. A malformed id
    /// is an `AppError::Hex`.
    pub async fn acknowledge_change_not_delivered(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        commit_id_hex: &str,
    ) -> Result<bool, AppError> {
        self.accounts
            .acknowledge_change_not_delivered(account_ref, group_id, commit_id_hex)
            .await
    }

    /// Dismiss one notice after the user accepts that this history may be
    /// incomplete. The dismissal is durable and is recorded as its own
    /// outcome, never as recovered history. Returns false, changing nothing,
    /// for a stale id: new evidence re-armed recovery, or the notice was
    /// already dismissed. Dismissing a delivery-loss notice lets the transport
    /// cursor advance again once no loss recovery remains pending. New loss,
    /// a higher missing epoch or a new repair request later raises a new
    /// notice with a new id. A malformed id is an `AppError::Hex`.
    pub async fn dismiss_history_notice(
        &self,
        account_ref: &str,
        notice_id: &str,
    ) -> Result<bool, AppError> {
        self.accounts
            .dismiss_history_notice(account_ref, notice_id)
            .await
    }

    /// Call only after showing the authenticated inviter and receiving an
    /// explicit user decision to discard the active copy and rejoin. Pass the
    /// exact offer id and local-state token from the reviewed snapshot.
    pub async fn confirm_group_rejoin(
        &self,
        account_ref: &str,
        welcome_id: &cgka_traits::MessageId,
        token: &[u8],
    ) -> Result<crate::GroupRecoveryStatus, AppError> {
        self.accounts
            .confirm_group_rejoin(account_ref, welcome_id, token)
            .await
    }

    pub async fn decline_group_rejoin(
        &self,
        account_ref: &str,
        welcome_id: &cgka_traits::MessageId,
    ) -> Result<(), AppError> {
        self.accounts
            .decline_group_rejoin(account_ref, welcome_id)
            .await
    }

    /// List incoming invites whose external ratchet tree is hosted only outside
    /// the deployment's media servers and therefore await explicit user consent
    /// before any external host is contacted (`marmot-protocol/mdk#4312`).
    /// Refresh on `PendingExternalTreeInvitesChanged`.
    pub async fn pending_external_tree_invites(
        &self,
        account_ref: &str,
    ) -> Result<Vec<crate::PendingExternalTreeInvite>, AppError> {
        self.accounts
            .pending_external_tree_invites(account_ref)
            .await
    }

    /// Consent to fetch the external ratchet tree for `delivery_id_hex` from
    /// its external host(s) and complete the MLS join (`marmot-protocol/mdk#4312`).
    ///
    /// Call only after showing the user the invite's `external_hosts` and
    /// explaining that the group metadata cannot be MLS-authenticated until the
    /// fetch succeeds. If the fetch fails transiently, the invite remains
    /// pending and retryable.
    pub async fn accept_external_tree_invite(
        &self,
        account_ref: &str,
        delivery_id_hex: &str,
    ) -> Result<crate::ExternalTreeInviteAcceptOutcome, AppError> {
        self.accounts
            .accept_external_tree_invite(account_ref, delivery_id_hex)
            .await
    }

    /// Decline a consent-pending external ratchet-tree invite without
    /// contacting any external host or consuming any KeyPackage
    /// (`marmot-protocol/mdk#4312`).
    pub async fn decline_external_tree_invite(
        &self,
        account_ref: &str,
        delivery_id_hex: &str,
    ) -> Result<bool, AppError> {
        self.accounts
            .decline_external_tree_invite(account_ref, delivery_id_hex)
            .await
    }

    pub async fn accept_group_invite(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<AppGroupRecord, AppError> {
        self.accounts
            .accept_group_invite(account_ref, group_id)
            .await
    }

    pub async fn decline_group_invite(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<GroupInviteDeclineResult, AppError> {
        self.accounts
            .decline_group_invite(account_ref, group_id)
            .await
    }

    pub async fn update_group_profile(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        name: Option<String>,
        description: Option<String>,
    ) -> Result<SendSummary, AppError> {
        let summary = self
            .accounts
            .update_group_profile(account_ref, group_id, name, description)
            .await?;
        let account = match self.accounts.resolve(account_ref) {
            Ok(account) => account,
            Err(_) => return Ok(summary),
        };
        let group_id_hex = hex::encode(group_id.as_slice());
        let chat_list_row = match self
            .accounts
            .app
            .refresh_chat_list_row(&account.label, &group_id_hex)
        {
            Ok(row) => row,
            Err(_) => return Ok(summary),
        };
        self.publish_chat_list_projection_update(
            account.account_id_hex,
            account.label,
            group_id_hex,
            chat_list_row,
            ChatListUpdateTrigger::SnapshotRefresh,
        );
        Ok(summary)
    }

    pub async fn update_group_image(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        plaintext: Vec<u8>,
        media_type: String,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .update_group_image(account_ref, group_id, plaintext, media_type)
            .await
    }

    pub async fn download_group_blossom_image(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<Vec<u8>, AppError> {
        self.accounts
            .download_group_blossom_image(account_ref, group_id)
            .await
    }

    /// Read application-owned state. None means absent; Some(empty) is
    /// present. Refresh after group events, including convergence changes.
    /// Ids below `APP_OWNED_APP_COMPONENT_ID_START` are protocol space.
    pub async fn group_app_component(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        component_id: u16,
    ) -> Result<Option<Vec<u8>>, AppError> {
        self.accounts
            .group_app_component(account_ref, group_id, component_id)
            .await
    }

    /// Admin-only replacement of optional application-owned state. Ids below
    /// `APP_OWNED_APP_COMPONENT_ID_START`, required components, and data over
    /// `APP_COMPONENT_DATA_MAX_LEN` are rejected. Apps own their schema and id
    /// allocation within the application range. Empty bytes are stored, not
    /// removed. Normal commit publication and convergence apply, including
    /// GroupChangeSuperseded notifications.
    pub async fn update_app_component(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        component_id: u16,
        data: Vec<u8>,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .update_app_component(account_ref, group_id, component_id, data)
            .await
    }

    pub async fn update_message_retention(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        disappearing_message_secs: u64,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .update_message_retention(account_ref, group_id, disappearing_message_secs)
            .await
    }

    pub async fn replace_encrypted_media_blob_endpoints(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        endpoints: Vec<AppBlobEndpoint>,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .replace_encrypted_media_blob_endpoints(account_ref, group_id, endpoints)
            .await
    }

    pub async fn update_group_avatar_url(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        url: Option<String>,
        dim: Option<String>,
        thumbhash: Option<String>,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .update_group_avatar_url(account_ref, group_id, url, dim, thumbhash)
            .await
    }

    pub async fn promote_admin(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        member_ref: &str,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .promote_admin(account_ref, group_id, member_ref)
            .await
    }

    pub async fn demote_admin(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        member_ref: &str,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .demote_admin(account_ref, group_id, member_ref)
            .await
    }

    pub async fn self_demote_admin(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<SendSummary, AppError> {
        self.accounts.self_demote_admin(account_ref, group_id).await
    }

    pub async fn send_message(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        payload: Vec<u8>,
    ) -> Result<SendSummary, AppError> {
        let summary = self
            .accounts
            .send_message(account_ref, group_id, payload)
            .await?;
        let _ = self.publish_chat_list_projection_refresh(
            account_ref,
            &hex::encode(group_id.as_slice()),
            ChatListUpdateTrigger::NewLastMessage,
        );
        Ok(summary)
    }

    /// Send kind-9 text that also carries application tags, such as NIP-30
    /// `emoji` tags. `imeta` rows are rejected; attachments use
    /// [`Self::send_tagged_media`].
    pub async fn send_tagged_text(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        content: String,
        tags: Vec<Vec<String>>,
    ) -> Result<SendSummary, AppError> {
        let summary = self
            .accounts
            .send_app_event(
                account_ref,
                group_id,
                AppMessageIntent::TaggedChat { content, tags },
            )
            .await?;
        let _ = self.publish_chat_list_projection_refresh(
            account_ref,
            &hex::encode(group_id.as_slice()),
            ChatListUpdateTrigger::NewLastMessage,
        );
        Ok(summary)
    }

    pub async fn send_group_system_event(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        system_type: String,
        text: String,
        data: Option<serde_json::Value>,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .send_group_system_event(account_ref, group_id, system_type, text, data)
            .await
    }

    /// Send an app-defined event with an arbitrary non-reserved kind. `tags`
    /// and `content` pass through verbatim; kinds MDK owns (chat, reaction,
    /// edit, delete, agent, group system, push token) are rejected so an app
    /// cannot forge protocol events. Custom events project into the timeline
    /// as standalone rows with the `custom_event` trigger but do not bump the
    /// chat-list preview or raise push notifications. A kind-1111 thread
    /// message (a lowercase `e` naming its parent) is the exception: it is chat
    /// activity like kind 9. New code sends those with
    /// [`Self::send_thread_message`].
    pub async fn send_custom_event(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: String,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .send_custom_event(account_ref, group_id, kind, tags, content)
            .await
    }

    /// Create an encrypted NIP-88 poll in a direct or group conversation.
    pub async fn create_poll(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        question: String,
        options: Vec<String>,
        poll_type: cgka_traits::PollType,
        ends_at: Option<u64>,
    ) -> Result<SendSummary, AppError> {
        self.create_tagged_poll(
            account_ref,
            group_id,
            question,
            options,
            poll_type,
            ends_at,
            Vec::new(),
        )
        .await
    }

    /// Create a poll with reply, thread, or effect tags. Caller tags cannot
    /// contain poll fields or `imeta`; the complete poll is limited to 32 tags.
    #[expect(
        clippy::too_many_arguments,
        reason = "public API: one argument per poll field"
    )]
    pub async fn create_tagged_poll(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        question: String,
        options: Vec<String>,
        poll_type: cgka_traits::PollType,
        ends_at: Option<u64>,
        message_tags: Vec<Vec<String>>,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .send_app_event(
                account_ref,
                group_id,
                AppMessageIntent::Poll {
                    question,
                    options,
                    poll_type,
                    ends_at,
                    message_tags,
                },
            )
            .await
    }

    /// Cast or replace this account's current selection for an accepted open
    /// poll. A poll remains votable if the conversation is later classified as
    /// direct.
    pub async fn cast_poll_vote(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        poll_event_id: String,
        option_ids: Vec<String>,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .send_poll_response(account_ref, group_id, poll_event_id, Some(option_ids))
            .await
    }

    /// Clear this account's selection for an accepted open poll.
    pub async fn withdraw_poll_vote(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        poll_event_id: String,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .send_poll_response(account_ref, group_id, poll_event_id, None)
            .await
    }

    pub async fn share_push_registration(
        &self,
        account_ref: &str,
    ) -> Result<PushRegistrationShareOutcome, AppError> {
        self.accounts.share_push_registration(account_ref).await
    }

    pub async fn remove_push_registration(
        &self,
        account_ref: &str,
        registration: PushRegistration,
    ) -> Result<usize, AppError> {
        self.accounts
            .remove_push_registration(account_ref, registration)
            .await
    }

    pub fn notification_settings(
        &self,
        account_ref: &str,
    ) -> Result<NotificationSettings, AppError> {
        self.accounts.app.notification_settings(account_ref)
    }

    pub fn chat_notification_settings(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<ChatNotificationSettings, AppError> {
        let (account, _permit) = self.open_chat_notification_account(account_ref)?;
        self.accounts
            .app
            .chat_notification_settings(&account.label, group_id_hex)
    }

    // Even a settings read can reopen storage. Register before checking teardown
    // so removal either drains this operation or we reject it before opening.
    fn open_chat_notification_account(
        &self,
        account_ref: &str,
    ) -> Result<(AccountSummary, RuntimeAccountOpenPermit), AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let permit = self
            .shared
            .lifecycle()
            .begin_account_open(&account.account_id_hex)?;
        if self
            .accounts
            .account_is_tearing_down(&account.account_id_hex)
        {
            return Err(AccountHomeError::UnknownAccount(account.label).into());
        }
        Ok((self.accounts.resolve_original(&account)?, permit))
    }

    pub fn message_draft_attachment_if_revision(
        &self,
        account: &str,
        revision: &crate::MessageDraftRevision,
        attachment: &str,
    ) -> Result<Option<Vec<u8>>, AppError> {
        self.accounts
            .app
            .message_draft_attachment_if_revision(account, revision, attachment)
    }
    pub fn selected_message_draft(
        &self,
        account: &str,
        group: &str,
    ) -> Result<crate::SelectedMessageDraft, AppError> {
        self.accounts.app.selected_message_draft(account, group)
    }
    pub fn save_message_draft_if_revision(
        &self,
        account: &str,
        expected: &crate::MessageDraftRevision,
        content: &str,
        reply: Option<&str>,
        attachments: Vec<MessageDraftAttachment>,
    ) -> Result<crate::SelectedMessageDraft, AppError> {
        self.accounts.app.save_message_draft_if_revision(
            account,
            expected,
            content,
            reply,
            attachments,
        )
    }
    pub fn save_message_draft_inputs_if_revision(
        &self,
        account: &str,
        expected: &crate::MessageDraftRevision,
        content: &str,
        reply: Option<&str>,
        attachments: Vec<crate::MessageDraftAttachmentInput>,
    ) -> Result<crate::SelectedMessageDraft, AppError> {
        self.accounts.app.save_message_draft_inputs_if_revision(
            account,
            expected,
            content,
            reply,
            attachments,
        )
    }
    pub fn clear_message_draft_if_revision(
        &self,
        account: &str,
        expected: &crate::MessageDraftRevision,
    ) -> Result<crate::SelectedMessageDraft, AppError> {
        self.accounts
            .app
            .clear_message_draft_if_revision(account, expected)
    }
    pub fn subscribe_message_draft_changes(
        &self,
    ) -> tokio::sync::broadcast::Receiver<crate::MessageDraftInvalidation> {
        self.accounts.app.subscribe_message_draft_changes()
    }
    pub async fn send_message_draft(
        &self,
        account: &str,
        group: &GroupId,
        revision: crate::MessageDraftRevision,
        attachments: Vec<MediaAttachmentReference>,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .send_message_draft(account, group, revision, attachments)
            .await
    }

    pub fn message_drafts(&self, account_ref: &str) -> Result<Vec<MessageDraftSummary>, AppError> {
        self.accounts.app.message_drafts(account_ref)
    }

    pub fn message_draft(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Option<MessageDraft>, AppError> {
        self.accounts.app.message_draft(account_ref, group_id_hex)
    }

    pub fn save_message_draft(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        content: &str,
        reply_to_message_id_hex: Option<&str>,
        media_attachments: Vec<MessageDraftAttachment>,
    ) -> Result<MessageDraft, AppError> {
        self.accounts.app.save_message_draft(
            account_ref,
            group_id_hex,
            content,
            reply_to_message_id_hex,
            media_attachments,
        )
    }

    pub fn delete_message_draft(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<(), AppError> {
        self.accounts
            .app
            .delete_message_draft(account_ref, group_id_hex)
    }

    pub fn usage_diagnostics_settings(&self) -> Result<crate::UsageDiagnosticsSettings, AppError> {
        self.accounts.app.usage_diagnostics_settings()
    }

    /// Read the saved decision for local administration without evaluating this
    /// process's destination/registry or starting collectors. Export authorization
    /// still uses `usage_diagnostics_settings` and the active generation gate.
    pub fn stored_usage_diagnostics_settings(
        &self,
    ) -> Result<crate::UsageDiagnosticsSettings, AppError> {
        self.accounts.app.stored_usage_diagnostics_settings()
    }

    pub fn set_usage_diagnostics_consent(
        &self,
        enabled: bool,
    ) -> Result<crate::UsageDiagnosticsSettings, AppError> {
        self.shared.lifecycle().ensure_running()?;
        self.shared.stop_relay_telemetry_exporter();
        let receipt = self.accounts.app.set_usage_diagnostics_consent(enabled)?;
        self.refresh_diagnostics_exporters()?;
        Ok(receipt)
    }

    pub fn usage_diagnostics_status(&self) -> crate::UsageDiagnosticsStatus {
        let mut status = self.shared.observer.product().status();
        status.telemetry = if self.shared.observer.product().permit().is_none() {
            crate::DiagnosticsExporterStatus::Disabled
        } else if marmot_observability::wiring::telemetry_rejected(self.shared.observer.product()) {
            crate::DiagnosticsExporterStatus::ConfigurationRejected
        } else if !cfg!(feature = "otlp-export") {
            crate::DiagnosticsExporterStatus::UnsupportedBuild
        } else if self
            .accounts
            .app
            .relay_telemetry_settings()
            .is_ok_and(|settings| {
                transport_nostr::RelayExportGate::export_allowed(
                    &settings.export_config_with_runtime_and_endpoints(
                        self.shared.relay_telemetry_runtime_config(),
                        self.shared.service_endpoints(),
                    ),
                )
            })
        {
            crate::DiagnosticsExporterStatus::Ready
        } else {
            crate::DiagnosticsExporterStatus::Unconfigured
        };
        status
    }

    fn restart_product_worker(&self) {
        let mut worker = self
            .shared
            .product_worker
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(old) = worker.take() {
            old.abort();
        }
        if self.shared.lifecycle().is_running() && self.shared.observer.product().permit().is_some()
        {
            let Some(executor) = self.shared.diagnostics_executor() else {
                return;
            };
            *worker = Some(
                executor.spawn(marmot_observability::wiring::delivery_worker(
                    self.shared.observer.product(),
                    self.shared.relay_plane().clone(),
                )),
            );
        }
    }

    fn refresh_diagnostics_exporters(&self) -> Result<(), AppError> {
        let mut runtime = self.shared.relay_telemetry_runtime_config();
        if let Some(resource) = &mut runtime.resource {
            resource.service_instance_id =
                self.accounts.app.telemetry_install_id().unwrap_or_default();
        }
        self.shared
            .set_relay_telemetry_runtime_config(runtime.clone());
        let settings = self.accounts.app.relay_telemetry_settings()?;
        if self.shared.lifecycle().is_running() {
            self.shared.configure_relay_telemetry_exporter(
                settings.export_config_with_runtime_and_endpoints(
                    runtime,
                    self.shared.service_endpoints(),
                ),
            );
        }
        self.restart_product_worker();
        Ok(())
    }

    /// Update the in-memory product configuration and refresh consent/exporters.
    /// On a running runtime, unreadable consent is returned as an error and
    /// delivery stays disabled; optional startup's error suppression does not apply.
    pub fn set_product_analytics_runtime_config(
        &self,
        mut config: crate::ProductAnalyticsRuntimeConfig,
    ) -> Result<(), AppError> {
        self.shared.lifecycle().ensure_running()?;
        config.events_endpoint = config.events_endpoint.or_else(|| {
            self.shared
                .service_endpoints
                .product_analytics_events_endpoint
                .clone()
        });
        let origin = config
            .events_endpoint
            .as_deref()
            .and_then(|v| url::Url::parse(v).ok())
            .map(|v| v.origin().ascii_serialization())
            .unwrap_or_default();
        marmot_observability::wiring::configure(self.shared.observer.product(), config, origin)?;
        if self.shared.lifecycle().is_running() {
            self.accounts.app.restore_usage_diagnostics()?;
        }
        self.refresh_diagnostics_exporters()
    }

    pub fn begin_product_operation(
        &self,
        family: crate::ProductFamily,
        operation: &'static str,
        unit: crate::ProductUnit,
    ) -> Option<crate::ProductObservation> {
        if self.is_stopping() {
            return None;
        }
        self.shared
            .observer
            .product()
            .begin(family, operation, unit)
    }

    pub fn record_product_event(
        &self,
        event: crate::ProductEvent,
    ) -> Result<crate::ProductRecordResult, AppError> {
        if self.is_stopping() {
            return Ok(crate::ProductRecordResult::IgnoredDisabled);
        }
        Ok(self.shared.observer.product().record(event)?)
    }

    /// Record an app-defined timing through the consent-gated product exporter.
    /// Register `name` with `elapsed: DurationBucket` and an `outcome` enum
    /// containing `success` and `failure`. Durations are bucketed before admission;
    /// these events do not enter the OTLP app-performance snapshot.
    pub fn record_host_timing(
        &self,
        name: String,
        duration: Duration,
        outcome: crate::HostPerformanceOutcome,
    ) -> Result<crate::ProductRecordResult, AppError> {
        let outcome = match outcome {
            crate::HostPerformanceOutcome::Success => "success",
            crate::HostPerformanceOutcome::Failure
            | crate::HostPerformanceOutcome::Cancelled
            | crate::HostPerformanceOutcome::Timeout
            | crate::HostPerformanceOutcome::Unavailable => "failure",
        };
        self.record_product_event(crate::ProductEvent {
            name,
            properties: std::collections::BTreeMap::from([
                (
                    "elapsed".into(),
                    crate::product_duration_bucket(duration).into(),
                ),
                ("outcome".into(), outcome.into()),
            ]),
        })
    }

    pub async fn set_product_analytics_activity(&self, activity: crate::ProductAnalyticsActivity) {
        if self.is_stopping() {
            return;
        }
        let background = activity == crate::ProductAnalyticsActivity::Background;
        self.shared.observer.product().activity(activity);
        if background {
            self.shared.observer.product().flush().await;
        }
    }
    pub async fn flush_product_analytics(&self) {
        if self.is_stopping() {
            return;
        }
        marmot_observability::wiring::seal_partial(self.shared.observer.product());
        self.shared.observer.product().flush().await;
    }

    pub fn relay_telemetry_settings(&self) -> Result<RelayTelemetrySettings, AppError> {
        self.accounts.app.relay_telemetry_settings()
    }

    pub fn telemetry_install_id(&self) -> Result<String, AppError> {
        self.accounts.app.telemetry_install_id()
    }

    /// Record a duration measured by the host application for one of MDK's
    /// approved, low-cardinality performance milestones.
    pub fn record_host_performance(
        &self,
        operation: crate::HostPerformanceOperation,
        duration: Duration,
        outcome: crate::HostPerformanceOutcome,
    ) {
        self.shared
            .observer
            .performance()
            .record_host_performance(operation, duration, outcome);
    }

    /// Read the process-wide app-performance snapshot for debug/diagnostics
    /// surfaces and on-demand support dumps.
    ///
    /// Without `app-performance-telemetry`, counters are zero, histograms
    /// and runtime series are empty, and host recordings do not populate this snapshot.
    ///
    /// Read-only and privacy-safe by construction: cumulative counters and
    /// fixed-bucket millisecond histograms per reviewed operation. No account,
    /// group, message, relay, URL, pubkey, payload, or key material — the same
    /// posture as the opt-in OTLP export.
    pub fn app_performance_snapshot(&self) -> crate::AppPerformanceSnapshot {
        self.shared.observer.performance().snapshot()
    }

    /// Deprecated consent control: use `set_usage_diagnostics_consent` instead.
    /// Disable revokes both exporters; enable requires an existing combined grant.
    /// Retained for interval configuration and source compatibility.
    pub fn set_relay_telemetry_settings(
        &self,
        settings: RelayTelemetrySettings,
    ) -> Result<RelayTelemetrySettings, AppError> {
        let settings = self.accounts.app.set_relay_telemetry_settings(settings)?;
        if self.shared.lifecycle().is_running() {
            self.shared.configure_relay_telemetry_exporter(
                settings.export_config_with_runtime_and_endpoints(
                    self.shared.relay_telemetry_runtime_config(),
                    self.shared.service_endpoints(),
                ),
            );
        }
        Ok(settings)
    }

    pub fn set_relay_telemetry_runtime_config(
        &self,
        config: RelayTelemetryRuntimeConfig,
    ) -> Result<RelayTelemetryRuntimeConfig, AppError> {
        let mut config = config;
        // The host's cached identity is never an identity authority.
        if let Some(resource) = &mut config.resource {
            resource.service_instance_id =
                self.accounts.app.telemetry_install_id().unwrap_or_default();
        }
        let config = marmot_observability::wiring::normalize_runtime_config(config)
            .map_err(AppError::InvalidRelayTelemetrySettings)?;
        self.shared
            .set_relay_telemetry_runtime_config(config.clone());
        marmot_observability::wiring::telemetry_origin(
            self.shared.observer.product(),
            config.otlp_endpoint.as_deref().or(self
                .shared
                .service_endpoints
                .relay_telemetry_otlp_endpoint
                .as_deref()),
        );
        if self.shared.lifecycle().is_running() {
            self.accounts.app.restore_usage_diagnostics()?;
        }
        marmot_observability::wiring::clear_telemetry_rejection(self.shared.observer.product());
        self.refresh_diagnostics_exporters()?;
        Ok(self.shared.relay_telemetry_runtime_config())
    }

    pub fn audit_log_settings(&self) -> Result<AuditLogSettings, AppError> {
        self.accounts.app.audit_log_settings()
    }

    /// Persist the local forensic audit-logging switch and apply it to any
    /// already-running sessions in place (no reopen): enabling installs a live
    /// recorder, disabling swaps in a no-op recorder and closes the file.
    /// Sessions apply the stored switch, so overlapping calls end with the last
    /// stored value whatever order their applies reach a session in.
    pub async fn set_audit_log_settings(
        &self,
        settings: AuditLogSettings,
    ) -> Result<AuditLogSettings, AppError> {
        let stored = self.accounts.app.set_audit_log_settings(settings)?;
        self.accounts.apply_audit_recording_to_workers().await;
        Ok(stored)
    }

    pub fn audit_log_retention(&self) -> Result<AuditLogRetention, AppError> {
        self.accounts.app.audit_log_retention()
    }

    /// Persist the local audit retention policy, clamped to 1-30 days and a
    /// minimum per-account budget, and sweep under it soon.
    pub fn set_audit_log_retention(
        &self,
        retention: AuditLogRetention,
    ) -> Result<AuditLogRetention, AppError> {
        let stored = self.accounts.app.set_audit_log_retention(retention)?;
        if let Some(worker) = &self.shared.audit_retention {
            worker.request_sweep();
        }
        Ok(stored)
    }

    pub fn audit_log_files(&self) -> Result<Vec<AuditLogFile>, AppError> {
        self.accounts.app.audit_log_files()
    }

    /// Set the non-persisted source metadata (system hardware model,
    /// platform, app version) recorded in each audit recorder opened after
    /// this call, and return the stored, trimmed value. Set it before account
    /// sessions open; already-running recorders keep the source they opened
    /// with.
    pub fn set_audit_log_source(&self, source: AuditLogSource) -> Result<AuditLogSource, AppError> {
        self.accounts.app.set_audit_log_source(source)
    }

    /// The audit source metadata later recorder opens will record.
    pub fn audit_log_source(&self) -> AuditLogSource {
        self.accounts.app.audit_log_source()
    }

    /// Configure a dedicated v5 OTLP audit destination in memory. Recording
    /// remains controlled by `AuditLogSettings`; `None` removes delivery
    /// configuration. A change fences any in-flight attempt before it can
    /// acknowledge a prepared range under the previous destination.
    pub fn set_audit_otlp_sender(
        &self,
        sender: Option<marmot_observability::AuditOtlpSender>,
    ) -> Result<(), AppError> {
        self.shared.lifecycle.ensure_running()?;
        let _mutation = self.accounts.app.inner.audit_export_lifecycle.mutate_all();
        *self
            .shared
            .audit_otlp_sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = sender.map(Arc::new);
        Ok(())
    }

    /// Run one manual v5 OTLP delivery pass now. `enabled` reports the audit
    /// switch; `v5` is `None` when no destination is configured. A manual
    /// pass also retries accounts whose automatic delivery is paused.
    pub async fn post_audit_log_tracker_update(
        &self,
    ) -> Result<AuditLogTrackerUpdateResult, AppError> {
        let sender = self.shared.audit_otlp_sender();
        let result = post_audit_log_tracker_update_for_runtime(
            &self.accounts.app,
            sender.as_deref(),
            &self.shared.audit_otlp_sender,
            &self.shared.lifecycle(),
        )
        .await;
        // Delivered segments are now evictable under the size budget.
        if let Some(retention) = &self.shared.audit_retention {
            retention.request_budget_check();
        }
        result
    }

    /// Per-account v5 audit OTLP delivery status: the last success, the last
    /// typed failure, whether automatic delivery is paused for the configured
    /// destination, and the last measured backlog. Reads small local files
    /// only; it never dials or touches the delivery cursor. A paused account
    /// resumes when the host changes the destination configuration or calls
    /// [`Self::post_audit_log_tracker_update`].
    pub fn audit_delivery_status(&self) -> Result<Vec<crate::AuditDeliveryStatus>, AppError> {
        let sender = self.shared.audit_otlp_sender();
        audit_delivery_status::audit_delivery_status_for_app(&self.accounts.app, sender.as_deref())
    }

    /// Test-only per-runtime window override; production keeps the 30-second default.
    #[cfg(any(test, feature = "test-policy-overrides"))]
    pub fn set_audit_log_batch_window_for_test(&self, duration: Duration) {
        if let Some(uploader) = &self.shared.audit_log_tracker_uploader {
            uploader.set_batch_window_for_test(duration);
        }
    }

    /// Test seam: fire one tracker trigger through the same scheduling path
    /// ordinary send/receive/convergence activity uses, so a burst can be
    /// observed coalescing instead of queueing N runs (mdk#1181).
    #[cfg(any(test, feature = "test-policy-overrides"))]
    pub fn schedule_audit_log_tracker_update_for_test(&self, trigger: &'static str) {
        self.shared.schedule_audit_log_tracker_update(trigger);
    }

    /// Delete one local JSONL audit log file. When a session for the file's
    /// account is live and audit logging is on, the recorder rotates to a fresh
    /// file and keeps recording; otherwise the file is simply removed.
    pub async fn delete_audit_log_file(
        &self,
        path: &str,
    ) -> Result<AuditLogDeleteOutcome, AppError> {
        self.accounts.delete_audit_log_file(path).await
    }

    pub fn set_local_notifications_enabled(
        &self,
        account_ref: &str,
        enabled: bool,
    ) -> Result<NotificationSettings, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Notification,
            if enabled {
                "local_enable"
            } else {
                "local_disable"
            },
            crate::ProductUnit::Action,
        );
        let work = || -> Result<NotificationSettings, AppError> {
            self.accounts
                .app
                .set_local_notifications_enabled(account_ref, enabled)
        };
        observed.run(work, marmot_observability::success_or_failure)
    }

    pub fn set_chat_muted(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        muted_until_ms: Option<i64>,
    ) -> Result<ChatNotificationSettings, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Notification,
            "mute",
            crate::ProductUnit::Action,
        );
        let work = || -> Result<ChatNotificationSettings, AppError> {
            let (account, _permit) = self.open_chat_notification_account(account_ref)?;
            let settings =
                self.accounts
                    .app
                    .set_chat_muted(&account.label, group_id_hex, muted_until_ms)?;
            self.publish_chat_mute_change(account, settings)
        };
        observed.run(work, marmot_observability::success_or_failure)
    }

    pub fn clear_chat_muted(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<ChatNotificationSettings, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Notification,
            "unmute",
            crate::ProductUnit::Action,
        );
        let work = || -> Result<ChatNotificationSettings, AppError> {
            let (account, _permit) = self.open_chat_notification_account(account_ref)?;
            let settings = self
                .accounts
                .app
                .clear_chat_muted(&account.label, group_id_hex)?;
            self.publish_chat_mute_change(account, settings)
        };
        observed.run(work, marmot_observability::success_or_failure)
    }

    fn publish_chat_mute_change(
        &self,
        account: AccountSummary,
        settings: ChatNotificationSettings,
    ) -> Result<ChatNotificationSettings, AppError> {
        let row = self
            .accounts
            .app
            .refresh_chat_list_row(&account.label, &settings.group_id_hex)?;
        self.publish_chat_list_projection_update(
            account.account_id_hex,
            account.label,
            settings.group_id_hex.clone(),
            row,
            ChatListUpdateTrigger::MuteChanged,
        );
        Ok(settings)
    }

    /// Set a chat's notification mode (mdk#4318). `All` is stored too, so a
    /// later `ReInit` stitch cannot replace it; the mute is left as it is.
    /// Chat-list rows do not carry the mode, so no chat-list update is
    /// published.
    pub fn set_chat_notification_mode(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        mode: ChatNotificationMode,
    ) -> Result<ChatNotificationSettings, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Notification,
            "set_mode",
            crate::ProductUnit::Action,
        );
        let work = || -> Result<ChatNotificationSettings, AppError> {
            let (account, _permit) = self.open_chat_notification_account(account_ref)?;
            self.accounts
                .app
                .set_chat_notification_mode(&account.label, group_id_hex, mode)
        };
        observed.run(work, marmot_observability::success_or_failure)
    }

    pub async fn set_native_push_enabled(
        &self,
        account_ref: &str,
        enabled: bool,
    ) -> Result<NotificationSettings, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Notification,
            if enabled {
                "native_enable"
            } else {
                "native_disable"
            },
            crate::ProductUnit::Action,
        );
        let work = async move {
            self.accounts
                .set_native_push_enabled(account_ref, enabled)
                .await
        };
        observed
            .run_async(work, marmot_observability::success_or_failure)
            .await
    }

    pub fn push_registration(
        &self,
        account_ref: &str,
    ) -> Result<Option<PushRegistration>, AppError> {
        self.accounts.app.push_registration(account_ref)
    }

    pub fn push_server_kem_config(
        &self,
        account_ref: &str,
        server_pubkey_hex: &str,
    ) -> Result<Option<PushServerKemConfig>, AppError> {
        self.accounts
            .app
            .push_server_kem_config(account_ref, server_pubkey_hex)
    }

    pub async fn set_push_server_kem_public_key(
        &self,
        account_ref: &str,
        server_pubkey_hex: &str,
        server_kem_pk: &[u8],
    ) -> Result<PushServerKemConfig, AppError> {
        self.accounts
            .set_push_server_kem_public_key(account_ref, server_pubkey_hex, server_kem_pk)
            .await
    }

    pub async fn upsert_push_registration(
        &self,
        account_ref: &str,
        platform: PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        relay_hint: Option<String>,
    ) -> Result<PushRegistrationSyncResult, AppError> {
        self.accounts
            .upsert_push_registration(
                account_ref,
                platform,
                raw_token,
                server_pubkey_hex,
                relay_hint,
            )
            .await
    }

    pub async fn upsert_push_registration_v2(
        &self,
        account_ref: &str,
        platform: PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        server_kem_pk: Option<&[u8]>,
        relay_hint: Option<String>,
    ) -> Result<PushRegistrationSyncResult, AppError> {
        self.accounts
            .upsert_push_registration_v2(
                account_ref,
                platform,
                raw_token,
                server_pubkey_hex,
                server_kem_pk,
                relay_hint,
            )
            .await
    }

    pub async fn clear_push_registration(
        &self,
        account_ref: &str,
    ) -> Result<PushRegistrationShareOutcome, AppError> {
        self.accounts.clear_push_registration(account_ref).await
    }

    pub async fn group_push_debug_info(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<GroupPushDebugInfo, AppError> {
        self.accounts
            .group_push_debug_info(account_ref, group_id)
            .await
    }

    pub async fn react_to_message(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        target_message_id: &str,
        emoji: &str,
    ) -> Result<SendSummary, AppError> {
        self.react_with_media(
            account_ref,
            group_id,
            target_message_id,
            emoji,
            Vec::new(),
            Vec::new(),
        )
        .await
    }

    /// React with a custom emoji: `attachments` are already-uploaded images
    /// (emitted as `imeta`) and `tags` name them, e.g. NIP-30
    /// `["emoji", shortcode, url]` for `emoji` == `:shortcode:`.
    pub async fn react_with_media(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        target_message_id: &str,
        emoji: &str,
        tags: Vec<Vec<String>>,
        attachments: Vec<MediaAttachmentReference>,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .send_app_event(
                account_ref,
                group_id,
                AppMessageIntent::Reaction {
                    target_message_id: target_message_id.to_owned(),
                    emoji: emoji.to_owned(),
                    tags,
                    attachments,
                },
            )
            .await
    }

    pub async fn send_sticker(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        sticker_ref: crate::AppStickerRef,
    ) -> Result<SendSummary, AppError> {
        self.send_tagged_sticker(account_ref, group_id, sticker_ref, Vec::new())
            .await
    }

    /// Send an authorized sticker with reply, thread, or effect tags.
    /// Additional `sticker` and `imeta` tags are rejected.
    pub async fn send_tagged_sticker(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        sticker_ref: crate::AppStickerRef,
        message_tags: Vec<Vec<String>>,
    ) -> Result<SendSummary, AppError> {
        let summary = self
            .accounts
            .send_app_event(
                account_ref,
                group_id,
                AppMessageIntent::Sticker {
                    sticker_ref,
                    message_tags,
                },
            )
            .await?;
        let _ = self.publish_chat_list_projection_refresh(
            account_ref,
            &hex::encode(group_id.as_slice()),
            ChatListUpdateTrigger::NewLastMessage,
        );
        Ok(summary)
    }

    pub async fn unreact_from_message(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        target_message_id: &str,
    ) -> Result<SendSummary, AppError> {
        self.unreact_from_message_matching(account_ref, group_id, target_message_id, None)
            .await
    }

    pub async fn unreact_from_message_matching(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        target_message_id: &str,
        emoji: Option<&str>,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .send_app_event(
                account_ref,
                group_id,
                AppMessageIntent::Unreact {
                    target_message_id: target_message_id.to_owned(),
                    emoji: emoji.map(str::to_owned),
                },
            )
            .await
    }

    pub async fn reply_to_message(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        target_message_id: &str,
        text: &str,
    ) -> Result<SendSummary, AppError> {
        let summary = self
            .accounts
            .send_app_event(
                account_ref,
                group_id,
                AppMessageIntent::Reply {
                    target_message_id: target_message_id.to_owned(),
                    text: text.to_owned(),
                    tags: Vec::new(),
                },
            )
            .await?;
        let _ = self.publish_chat_list_projection_refresh(
            account_ref,
            &hex::encode(group_id.as_slice()),
            ChatListUpdateTrigger::NewLastMessage,
        );
        Ok(summary)
    }

    pub async fn delete_message(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        target_message_id: &str,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .send_app_event(
                account_ref,
                group_id,
                AppMessageIntent::Delete {
                    target_message_id: target_message_id.to_owned(),
                },
            )
            .await
    }

    /// Drop a failed own send from this device, publishing nothing. Use this,
    /// not [`Self::delete_message`], to remove a message that never left the
    /// device: a delete would tell the group about a message nobody received.
    ///
    /// Only a row that reports `local_publish_failed` qualifies; anything else
    /// returns [`DiscardFailedSendOutcome::NotFailedSend`] and changes nothing.
    /// While the group still has a send the engine may publish, the call
    /// returns [`DiscardFailedSendOutcome::StillSending`], because that send
    /// could be this one. A discarded send's row, edits and media references
    /// are securely deleted, and subscribers receive the row's removal with
    /// reason `Cleared`.
    ///
    /// [`DiscardFailedSendOutcome::NotFailedSend`]: crate::DiscardFailedSendOutcome::NotFailedSend
    /// [`DiscardFailedSendOutcome::StillSending`]: crate::DiscardFailedSendOutcome::StillSending
    pub async fn discard_failed_send(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        message_id_hex: &str,
    ) -> Result<crate::DiscardFailedSendResult, AppError> {
        self.accounts
            .discard_failed_send(account_ref, group_id, message_id_hex)
            .await
    }

    /// Edit a prior message: publish a kind-1009 event whose single `e` tag
    /// references `target_message_id` and whose content is the replacement
    /// text. Recipients honor an edit only when its authenticated author
    /// matches the target's author. As a fail-fast check against this device's
    /// current view, the send refuses with [`AppError::InvalidEditTarget`]
    /// unless the target is an available chat or NIP-22 comment this account sent
    /// (kind 1111 with a numeric lowercase `k` or a lowercase `e` tag);
    /// recipients remain authoritative. Competing edits resolve by `created_at`,
    /// then the larger event id. The chat-list preview is
    /// intentionally left untouched so an edit doesn't reorder the
    /// conversation list.
    pub async fn edit_message(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        target_message_id: &str,
        content: &str,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .send_app_event(
                account_ref,
                group_id,
                AppMessageIntent::Edit {
                    target_message_id: target_message_id.to_owned(),
                    content: content.to_owned(),
                    tags: Vec::new(),
                },
            )
            .await
    }

    /// Send a media attachment as a kind-9 chat carrying a NIP-92 `imeta` tag.
    pub async fn send_media_attachments(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        attachments: Vec<MediaAttachmentReference>,
        caption: Option<String>,
    ) -> Result<SendSummary, AppError> {
        self.send_tagged_media(account_ref, group_id, attachments, caption, Vec::new())
            .await
    }

    pub async fn upload_media(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        request: MediaUploadRequest,
    ) -> Result<MediaUploadResult, AppError> {
        self.accounts
            .upload_media(account_ref, group_id, request)
            .await
    }

    pub async fn upload_media_files(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        request: crate::MediaFileUploadRequest,
        control: std::sync::Arc<crate::MediaFileTransferControl>,
    ) -> Result<MediaUploadResult, AppError> {
        self.accounts
            .upload_media_files(account_ref, group_id, request, control)
            .await
    }

    /// Send already-uploaded attachments as one kind-9 chat that also carries
    /// application tags, such as NIP-30 `emoji` tags naming those attachments.
    pub async fn send_tagged_media(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        attachments: Vec<MediaAttachmentReference>,
        caption: Option<String>,
        message_tags: Vec<Vec<String>>,
    ) -> Result<SendSummary, AppError> {
        let summary = self
            .accounts
            .send_app_event(
                account_ref,
                group_id,
                AppMessageIntent::Media {
                    message_tags,
                    attachments,
                    caption,
                },
            )
            .await?;
        let _ = self.publish_chat_list_projection_refresh(
            account_ref,
            &hex::encode(group_id.as_slice()),
            ChatListUpdateTrigger::NewLastMessage,
        );
        Ok(summary)
    }

    /// Send a NIP-22 thread message (kind 1111) answering `parent_message_id`:
    /// text, already-uploaded attachments, or both, plus application tags
    /// such as NIP-30 `emoji`. MDK finds the parent's thread in this device's
    /// timeline and builds the `E`/`K`/`P` root and `e`/`k` parent tags;
    /// callers cannot pass those. An inline reply stays
    /// [`Self::reply_to_message`] (kind 9), also when it answers a thread
    /// message.
    pub async fn send_thread_message(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        parent_message_id: &str,
        content: String,
        attachments: Vec<MediaAttachmentReference>,
        message_tags: Vec<Vec<String>>,
    ) -> Result<SendSummary, AppError> {
        let summary = self
            .accounts
            .send_app_event(
                account_ref,
                group_id,
                AppMessageIntent::ThreadMessage {
                    parent_message_id: parent_message_id.to_owned(),
                    content,
                    attachments,
                    message_tags,
                    placement: None,
                },
            )
            .await?;
        let _ = self.publish_chat_list_projection_refresh(
            account_ref,
            &hex::encode(group_id.as_slice()),
            ChatListUpdateTrigger::NewLastMessage,
        );
        Ok(summary)
    }

    /// Build an authenticated `imeta` tag for an optimistic host-side record
    /// without publishing it. The account worker derives the target group's
    /// media profile and rejects a reference from the other media version.
    pub async fn build_media_imeta_tag(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        reference: MediaAttachmentReference,
    ) -> Result<Vec<String>, AppError> {
        self.accounts
            .build_media_imeta_tag(account_ref, group_id, reference)
            .await
    }

    /// Fetch and decrypt one encrypted-media reference. MDK refuses the fetch
    /// with [`AppError::HeldForBlockedAccount`] while this account blocks the
    /// author of the message carrying it, reading the block list right before
    /// the transfer starts (mdk#4230); a transfer already running when the
    /// block lands may finish. `message_id_hex` names that message; `None`
    /// (an agent's request) finds it by the reference's ciphertext in the
    /// chat's attachment history. A reference no stored message carries fails
    /// with [`AppError::MediaUnfetchable`].
    pub async fn download_media(
        &self,
        account_ref: &str,
        group_id: &GroupId,
        message_id_hex: Option<&str>,
        reference: MediaAttachmentReference,
    ) -> Result<MediaDownloadResult, AppError> {
        self.accounts
            .download_media(account_ref, group_id, message_id_hex, reference)
            .await
    }

    /// Securely scrub and prune expired disappearing-message plaintext for this
    /// group. The returned media hashes are the encrypted blob identifiers from
    /// pruned media messages, for host-side decrypted-cache purges.
    pub async fn secure_delete_expired_plaintext(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<SecureDeleteExpiredResult, AppError> {
        self.accounts
            .secure_delete_expired_plaintext(account_ref, group_id)
            .await
    }

    /// Apply the engine-owned disappearing-message sweep policy to every
    /// retention-enabled group in one account. `now_ms` is supplied by the host
    /// scheduler so skew handling and tests use one deterministic clock value.
    pub async fn sweep_expired_retention(
        &self,
        account_ref: &str,
        now_ms: u64,
    ) -> Result<RetentionSweepReport, AppError> {
        self.accounts
            .sweep_expired_retention(account_ref, now_ms)
            .await
    }

    /// When the account's disappearing-message sweep next has work to do, in
    /// Unix milliseconds, so the host can schedule the sweep rather than poll
    /// it: `None` when nothing will expire, at or before `now_ms` when a sweep
    /// would prune now. Expired rows the sweep defers as unread wait for a
    /// read and are left out (mdk#3986). See
    /// [`crate::AppClient::next_retention_sweep_due`].
    pub async fn next_retention_sweep_due(
        &self,
        account_ref: &str,
        now_ms: u64,
    ) -> Result<Option<u64>, AppError> {
        self.accounts
            .next_retention_sweep_due(account_ref, now_ms)
            .await
    }

    pub async fn retry_group_convergence(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .retry_group_convergence(account_ref, group_id)
            .await
    }

    /// Welcomes a confirmed create/invite could not deliver and that still await
    /// re-delivery for `account_ref` (mdk#352), oldest first. The read waits
    /// for the Welcome deliveries already under way when the account worker
    /// takes it up (mdk#3466), so after a create or invite returns it reports
    /// that delivery's first attempt.
    pub async fn pending_welcome_deliveries(
        &self,
        account_ref: &str,
    ) -> Result<Vec<PendingWelcomeDelivery>, AppError> {
        self.accounts.pending_welcome_deliveries(account_ref).await
    }

    /// Durable sender-side expired invitation notices (`R12`, `#3516` PR 5)
    /// for `group_id` (or across all visible groups when `group_id` is `None`).
    pub async fn expired_invitations(
        &self,
        account_ref: &str,
        group_id: Option<&GroupId>,
    ) -> Result<Vec<crate::AppExpiredInvitation>, AppError> {
        self.accounts
            .expired_invitations(account_ref, group_id)
            .await
    }

    /// Dismiss one durable sender-side expired invitation notice (`R12`).
    pub async fn dismiss_expired_invitation(
        &self,
        account_ref: &str,
        custody_id: &str,
    ) -> Result<(), AppError> {
        self.accounts
            .dismiss_expired_invitation(account_ref, custody_id)
            .await
    }

    /// Whether each of this account's invites reached the invited account's
    /// inbox relays (mdk#1706): one answer per group and invited account, for
    /// `group_id` or every group, read from durable records. `RelayAccepted`
    /// means a relay stored the Welcome, not that the recipient received it
    /// or joined. [`MarmotAppEvent::InviteDeliveryChanged`] reports changes.
    pub async fn invite_deliveries(
        &self,
        account_ref: &str,
        group_id: Option<&GroupId>,
    ) -> Result<Vec<crate::InviteDelivery>, AppError> {
        self.accounts.invite_deliveries(account_ref, group_id).await
    }

    /// Durable batched invite plans for `group_id`, or all active durable
    /// invite plans for `account_ref` when `group_id` is `None`.
    pub async fn invite_plans(
        &self,
        account_ref: &str,
        group_id: Option<&GroupId>,
    ) -> Result<Vec<crate::AppInvitePlan>, AppError> {
        self.accounts.invite_plans(account_ref, group_id).await
    }

    /// Read one durable invite plan by `plan_id`.
    pub async fn invite_plan(
        &self,
        account_ref: &str,
        plan_id: &str,
    ) -> Result<Option<crate::AppInvitePlan>, AppError> {
        self.accounts.invite_plan(account_ref, plan_id).await
    }

    /// Re-publish a previously undelivered welcome (identified by its stored MLS
    /// message id) without re-committing (mdk#352). Clears the pending record on
    /// success; a repeated failure leaves it queued.
    pub async fn redeliver_welcome(
        &self,
        account_ref: &str,
        message_id_hex: &str,
    ) -> Result<SendSummary, AppError> {
        self.accounts
            .redeliver_welcome(account_ref, message_id_hex)
            .await
    }

    pub async fn publish_key_package(&self, account_ref: &str) -> Result<usize, AppError> {
        self.accounts.publish_key_package(account_ref).await
    }

    /// Linking a new device of this account (mdk#2628 item 3.3b), on the new
    /// device: ask a device already signed in to link this one. When this
    /// device already trusts a group, the confirmed link moves only this
    /// device to the answering group, keeping old trust until Made. Refused unless
    /// the host turns device groups on.
    pub async fn start_device_link(
        &self,
        account_ref: &str,
    ) -> Result<crate::DeviceLinkSnapshot, AppError> {
        self.device_link(account_ref, crate::DeviceLinkOp::Start)
            .await
    }

    /// Explicitly discard this device's quiet trusted device-group copy
    /// before fresh code pairing. Preserves this account's credentials, slot
    /// and ordinary chat data. Old link-bound preparation is abandoned;
    /// shared state/security can resync. No removal or membership repair.
    /// Refuses active pairing/Move or unsettled native work with
    /// `device_group_busy`; settlement may take indefinitely. Cancellation
    /// after reset does not restore the discarded copy. Requires device groups.
    pub async fn reset_device_group_for_repair(
        &self,
        account_ref: &str,
    ) -> Result<crate::DeviceLinkSnapshot, AppError> {
        self.device_link(account_ref, crate::DeviceLinkOp::ResetForRepair)
            .await
    }

    /// On the new device: the user says both screens show the same emoji.
    pub async fn confirm_device_link_match(
        &self,
        account_ref: &str,
    ) -> Result<crate::DeviceLinkSnapshot, AppError> {
        self.device_link(account_ref, crate::DeviceLinkOp::ConfirmMatch)
            .await
    }

    /// On the new device: cancel the link.
    pub async fn cancel_device_link(
        &self,
        account_ref: &str,
    ) -> Result<crate::DeviceLinkSnapshot, AppError> {
        self.device_link(account_ref, crate::DeviceLinkOp::Cancel)
            .await
    }

    /// On a device already signed in: Link device, with the new device's
    /// label and settings.
    pub async fn link_device(
        &self,
        account_ref: &str,
        prompt_id: &str,
        choices: crate::DeviceLinkChoices,
    ) -> Result<crate::DeviceLinkSnapshot, AppError> {
        self.device_link(
            account_ref,
            crate::DeviceLinkOp::Link {
                prompt_id: prompt_id.to_owned(),
                choices,
            },
        )
        .await
    }

    /// On a device already signed in: Not now.
    pub async fn decline_device_link(
        &self,
        account_ref: &str,
        prompt_id: &str,
    ) -> Result<crate::DeviceLinkSnapshot, AppError> {
        self.device_link(
            account_ref,
            crate::DeviceLinkOp::Decline {
                prompt_id: prompt_id.to_owned(),
            },
        )
        .await
    }

    /// Dismiss one private old-sibling recognition hint from a made move.
    /// This changes only local presentation; it never links or rejects a slot.
    pub async fn dismiss_device_group_move_sibling(
        &self,
        account_ref: &str,
        move_id: &str,
        slot_id_hex: &str,
    ) -> Result<crate::DeviceLinkSnapshot, AppError> {
        self.device_link(
            account_ref,
            crate::DeviceLinkOp::DismissMoveSibling {
                move_id: move_id.to_owned(),
                slot_id_hex: slot_id_hex.to_owned(),
            },
        )
        .await
    }

    /// Linking as this device shows it now: its own new-device session and
    /// the prompts for sign-ins it can link.
    pub async fn device_link_snapshot(
        &self,
        account_ref: &str,
    ) -> Result<crate::DeviceLinkSnapshot, AppError> {
        self.device_link(account_ref, crate::DeviceLinkOp::Read)
            .await
    }

    /// Observe an existing account worker's last published incoming link requests.
    ///
    /// No worker is started and no pairing, signing, publication, or storage
    /// work is scheduled. `None` means the activity view is unavailable, as
    /// while a reconnect waits to reopen the account's client. A present
    /// empty list means the worker knows of no incoming requests.
    /// Re-read on `DeviceLinkActivityChanged`. This is an in-memory view, not an audit log.
    pub async fn device_link_activity(
        &self,
        account_ref: &str,
    ) -> Result<Option<Vec<crate::DeviceLinkAttempt>>, AppError> {
        self.accounts.device_link_activity(account_ref).await
    }

    async fn device_link(
        &self,
        account_ref: &str,
        op: crate::DeviceLinkOp,
    ) -> Result<crate::DeviceLinkSnapshot, AppError> {
        self.accounts.device_link(account_ref, op).await
    }

    pub async fn rotate_key_package(&self, account_ref: &str) -> Result<usize, AppError> {
        self.accounts.rotate_key_package(account_ref).await
    }

    pub async fn key_package_maintenance_status(
        &self,
        account_ref: &str,
    ) -> Result<Option<cgka_traits::KeyPackageLifecycleState>, AppError> {
        self.accounts
            .key_package_maintenance_status(account_ref)
            .await
    }

    /// Read KeyPackage maintenance status from an already-running worker only.
    ///
    /// `Ok(None)` means no worker is running. This path never calls `reconcile`,
    /// starts an account, publishes, syncs, or schedules maintenance.
    pub async fn diagnostic_key_package_maintenance_status(
        &self,
        account_ref: &str,
    ) -> Result<Option<Option<cgka_traits::KeyPackageLifecycleState>>, AppError> {
        self.accounts
            .diagnostic_key_package_maintenance_status(account_ref)
            .await
    }

    /// Read group MLS state from an already-running worker only.
    pub async fn diagnostic_group_mls_state(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<Option<AppGroupMlsState>, AppError> {
        self.accounts
            .diagnostic_group_mls_state(account_ref, group_id)
            .await
    }

    #[cfg(test)]
    pub async fn reconcile_invocation_count(&self) -> u64 {
        self.accounts
            .reconcile_invocations
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub async fn durably_owned_key_packages(
        &self,
        account_ref: &str,
    ) -> Result<Vec<cgka_traits::engine::KeyPackage>, AppError> {
        self.accounts.durably_owned_key_packages(account_ref).await
    }

    pub async fn publish_new_key_package(&self, account_ref: &str) -> Result<usize, AppError> {
        self.rotate_key_package(account_ref).await
    }

    pub async fn maintenance_status(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<cgka_traits::GroupMaintenanceStatus, AppError> {
        self.accounts
            .maintenance_status(account_ref, group_id)
            .await
    }

    pub async fn schedule_manual_self_update(
        &self,
        account_ref: &str,
        group_id: &GroupId,
    ) -> Result<String, AppError> {
        self.accounts
            .schedule_manual_self_update(account_ref, group_id)
            .await
    }

    pub async fn periodic_maintenance_policy(
        &self,
        account_ref: &str,
    ) -> Result<cgka_traits::PeriodicMaintenancePolicy, AppError> {
        self.accounts.periodic_maintenance_policy(account_ref).await
    }

    pub async fn set_periodic_maintenance_policy(
        &self,
        account_ref: &str,
        policy: cgka_traits::PeriodicMaintenancePolicy,
    ) -> Result<(), AppError> {
        self.accounts
            .set_periodic_maintenance_policy(account_ref, policy)
            .await
    }

    pub async fn pause_maintenance(&self, account_ref: &str) -> Result<(), AppError> {
        self.accounts.pause_maintenance(account_ref).await
    }

    pub async fn resume_maintenance(&self, account_ref: &str) -> Result<(), AppError> {
        self.accounts.resume_maintenance(account_ref).await
    }

    pub async fn run_due_maintenance(
        &self,
        account_ref: &str,
    ) -> Result<crate::MaintenanceRunSummary, AppError> {
        self.accounts.run_due_maintenance(account_ref).await
    }

    /// Wait for every background generated setup task to end on its own.
    #[cfg(test)]
    pub(crate) async fn join_generated_setup_tasks_for_test(&self) {
        self.setup.join_generated_setup_tasks_for_test().await;
    }

    pub async fn account_key_packages(
        &self,
        account_ref: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<Vec<AccountKeyPackageRecord>, AppError> {
        self.accounts
            .account_key_packages(account_ref, bootstrap_relays)
            .await
    }

    /// Local-storage KeyPackage inventory. Does not wait for network startup,
    /// issue a worker RPC, or start a directory query. The read is synchronous
    /// SQLCipher I/O on the caller's thread; hosts should keep it off a UI or
    /// main thread.
    pub fn local_account_key_packages(
        &self,
        account_ref: &str,
    ) -> Result<Vec<AccountKeyPackageInventoryEntry>, AppError> {
        self.accounts.local_account_key_packages(account_ref)
    }

    /// Fetch validated relay observations, then merge a fresh local snapshot.
    ///
    /// Empty `bootstrap_relays` remains network-enabled. On failure, callers
    /// should keep a previously rendered local result.
    pub async fn refresh_account_key_packages(
        &self,
        account_ref: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<Vec<AccountKeyPackageInventoryEntry>, AppError> {
        self.accounts
            .refresh_account_key_packages(account_ref, bootstrap_relays)
            .await
    }

    #[cfg(test)]
    pub(crate) fn set_inventory_snapshot_between_reads_for_test(
        &self,
        hook: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    ) {
        self.accounts
            .set_inventory_snapshot_between_reads_for_test(hook);
    }

    #[cfg(test)]
    pub(crate) fn app_for_test(&self) -> &crate::MarmotApp {
        self.accounts.app_for_test()
    }

    pub async fn account_key_package_relay_events(
        &self,
        account_ref: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<Vec<AccountKeyPackageRelayEvent>, AppError> {
        self.accounts
            .account_key_package_relay_events(account_ref, bootstrap_relays)
            .await
    }

    pub async fn delete_key_package(
        &self,
        account_ref: &str,
        event_id_hex: &str,
        relays: Vec<TransportEndpoint>,
    ) -> Result<usize, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::KeyPackage,
            "retire",
            crate::ProductUnit::Action,
        );
        let work = async move {
            self.accounts
                .delete_key_package(account_ref, event_id_hex, relays)
                .await
        };
        observed
            .run_async(work, marmot_observability::success_or_failure)
            .await
    }

    /// Delete this device's KeyPackage slot, and only it, for a sign-out
    /// (`foundation/key-packages.md`, "Stopping publication"). Counts it as
    /// deleted only when a relay accepted the request.
    async fn withdraw_own_key_package_slot(
        &self,
        account_ref: &str,
        deleted: &mut u32,
        failures: &mut Vec<RelayFailure>,
    ) {
        match self.accounts.withdraw_key_package_slot(account_ref).await {
            Ok(0) => {}
            Ok(_) => *deleted += 1,
            Err(err) => failures.push(RelayFailure {
                event_id_hex: String::new(),
                reason: format!(
                    "key package slot deletion failed: {}",
                    wipe_failure_reason(&err)
                ),
            }),
        }
    }

    /// Non-destructive sign-out: deactivate the account on this device and
    /// (optionally) delete this device's KeyPackage slot, while keeping all
    /// local state so the same identity can be signed back in later.
    ///
    /// This is the reversible counterpart to [`sign_out_and_wipe`]. It
    /// implements the engine half of the "Sign Out" action in
    /// mdk#477 / parent mdk-android#347.
    ///
    /// Steps:
    /// 1. **KeyPackage hygiene (when `delete_key_packages`).** Ask the relays
    ///    to delete this device's KeyPackage slot, and only it
    ///    (`foundation/key-packages.md`, "Stopping publication"), so inviters
    ///    stop selecting a device that is signed out. The account's other
    ///    devices keep their slots. Signing back in republishes.
    /// 2. **Local teardown (always).** Persist sign-out, then shut down the
    ///    worker and its subscriptions and evict the account's in-memory caches.
    ///    The account directory and signing secret stay on disk.
    ///    The account remains a live record in the picker and can be
    ///    re-activated with its groups, message history, and drafts intact.
    ///
    /// An error before sign-out is persisted is returned to the caller. Once
    /// persisted, a teardown error is reported in [`SignOutOutcome::local_cleanup`]
    /// and the account stays signed out.
    ///
    /// # Invariants
    /// - The MLS state DB is never touched — that is the "sign back in and
    ///   resume" contract.
    /// - KeyPackage cleanup is best-effort: a deletion no relay accepted is
    ///   recorded in [`SignOutOutcome::key_package_failures`], never counted as
    ///   deleted, and never blocks the local teardown. The runtime does not
    ///   persist a remote-deletion retry queue.
    /// - The KeyPackage step runs **before** the worker teardown, inside the
    ///   account worker, so it is ordered with KeyPackage maintenance and the
    ///   worker publishes nothing into the slot after it. An account already
    ///   signed out has no worker; its session opens for the step alone.
    /// - The account ref stays valid after this returns (unlike a wipe).
    /// - Every account that can sign — local or external-signer — can sign
    ///   out. Only tracked-only (npub) accounts are rejected.
    ///
    /// [`sign_out_and_wipe`]: Self::sign_out_and_wipe
    pub async fn sign_out(
        &self,
        account_ref: &str,
        options: SignOutOptions,
    ) -> Result<SignOutOutcome, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Account,
            "logout",
            crate::ProductUnit::Action,
        );
        let work = async move {
            self.shared.lifecycle().ensure_running()?;
            let account = self.accounts.resolve(account_ref)?;
            if !account.can_sign() {
                // Only a tracked-only (npub) account is rejected: it has no signing
                // key of any kind, never published a KeyPackage from this device,
                // and never joined a group, so there is nothing to sign out.
                // External-signer accounts do all three and sign out like local
                // ones — the kind:5 publish resolves its signer the same way every
                // other publish does. Surface the same error the worker path uses.
                return Err(AccountHomeError::SecretNotFound(account.account_id_hex).into());
            }

            // Stop background setup and finish admitted foreground setup
            // before withdrawing the KeyPackage slot.
            let _generated_setup_fence = self
                .setup
                .fence_generated_teardown(&self.accounts, &account.account_id_hex)
                .await;
            self.accounts.resolve_original(&account)?;
            let mut outcome = SignOutOutcome::default();

            // Step 1 (KeyPackage hygiene): delete this device's slot before
            // tearing the worker down; the worker does it, and publishes nothing
            // after. A failure must not abort the sign-out. This mirrors stage 2
            // of `sign_out_and_wipe`.
            if options.delete_key_packages {
                self.withdraw_own_key_package_slot(
                    account_ref,
                    &mut outcome.key_packages_deleted,
                    &mut outcome.key_package_failures,
                )
                .await;
            }

            // Only cleanup errors after the durable write belong in the report.
            match self
                .accounts
                .deactivate_account_marking(account_ref, false)
                .await?
            {
                Ok(()) => {
                    outcome.local_cleanup = LocalCleanupReport {
                        completed: true,
                        reason: None,
                    };
                }
                Err(err) => {
                    outcome.local_cleanup = LocalCleanupReport {
                        completed: false,
                        reason: Some(wipe_failure_reason(&err)),
                    };
                }
            }

            Ok(outcome)
        };
        observed
            .run_async(work, marmot_observability::success_or_failure)
            .await
    }

    /// Destructive sign-out: fully remove the account's footprint from this
    /// device and from the relays the engine controls publishing to.
    ///
    /// Stages run in the order the spec (mdk#478) mandates:
    /// 0. Signing out through siblings (mdk#2628 D67), when this device
    ///    trusts a device group, its link is made and another device that is
    ///    not leaving is listed: commit its own roster entry as `leaving` and
    ///    wait about 30 seconds for that commit to be confirmed. Once it is,
    ///    stage 1 skips each chat a sibling takes this device out of
    ///    (`groups_left_to_siblings`); if it is not, stage 1 leaves every
    ///    chat and `siblings_not_reached` is set. From here on a removal
    ///    from the device group does not unlink this device, and no
    ///    maintenance pass or pairing drive runs.
    /// 1. Best-effort leave for every active MLS group. Failures are collected
    ///    per group and do not abort the wipe. This MUST happen while MLS state
    ///    still exists — once the session DB is wiped the engine can no longer
    ///    sign leave messages. "Active" here means *locally MLS-joined*, which
    ///    in mdk includes groups still marked `pending_confirmation`: an
    ///    incoming Welcome auto-joins MLS state before the user accepts, so a
    ///    pending invite is a real committed membership this device must leave
    ///    (the decline path leaves such groups too). Group-enumeration failures
    ///    are surfaced as a recorded failure rather than silently dropped.
    ///    In a chat its account administers with another account, where no
    ///    other of its devices has a leaf, it sends `StepDownAndLeave`: the
    ///    engine records the leave, steps the account down and then leaves.
    ///    A chat this device is already leaving gets nothing new and joins
    ///    them. One more wait of about 30 seconds covers all such chats, and
    ///    each counts as left only once this device sees the commit that
    ///    removes it (mdk#2818). It keeps its leaf, and reports why, in any
    ///    other chat its account is an active admin of.
    ///    A new member Leave still in the outbound queue is reported as
    ///    unfinished before the wipe proceeds.
    /// 2. Best-effort deletion of this device's KeyPackage slot, always (no
    ///    toggle): one kind 5 naming only that slot, so the account's other
    ///    devices keep theirs.
    /// 3. Local cleanup (stages 3-5 of the spec): tear down the managed worker
    ///    and in-memory caches, then remove the account directory. In mdk
    ///    `remove_account` first **atomically renames** the live account
    ///    directory out of the active namespace and only then deletes the
    ///    tombstoned bytes (the SQLCipher session database holding MLS state,
    ///    projections, and cached media/source-epoch secrets, the on-disk
    ///    KeyPackage material, and the SQL account record) plus the secret-store
    ///    nsec. Ephemeral relay/subscription state is held by the worker that was
    ///    just shut down.
    ///
    /// # Invariants
    /// - Stage 3 (local MLS-DB wipe) is all-or-nothing: `remove_account`
    ///   atomically renames the account directory out of the live namespace as
    ///   its single commit point, so the MLS database is never observably left
    ///   partially wiped — a live account either still fully exists (rename not
    ///   done) or is entirely gone (rename done). `local_cleanup.completed` is
    ///   only `false` when that rename never happened (nothing was wiped); once
    ///   it succeeds the wipe completes even if deleting the orphaned tombstone
    ///   bytes later fails.
    /// - After a successful wipe the `account_ref` is no longer valid for any
    ///   further runtime/FFI call.
    /// - Stages 1 and 2 are network-bound; their per-target failures are
    ///   surfaced for the app's partial-failure sheet and never block local
    ///   cleanup.
    /// - An unlinked account (`ManagedAccount::unlinked`) skips stages 0, 1
    ///   and 2: its device group already removed this device.
    /// - This device never leaves its device group: its account is that
    ///   group's only admin, so a sibling removes it there.
    /// - Every account that can sign — local or external-signer — can be
    ///   wiped. Only tracked-only (npub) accounts are rejected. An external
    ///   signer that is unavailable at wipe time degrades stages 1 and 2 to
    ///   recorded failures; the local wipe still completes, so a device is
    ///   never stuck holding an account it cannot remove.
    pub async fn sign_out_and_wipe(&self, account_ref: &str) -> Result<WipeOutcome, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        if !account.can_sign() {
            // Only a tracked-only (npub) account is rejected: with no signing
            // key of any kind it never joined a group or published a KeyPackage
            // from this device, so there is nothing device-side to tear down.
            // External-signer accounts have both and are wiped like local ones;
            // stages 1 and 2 sign through the account's registered external
            // signer, and an unavailable signer degrades to a recorded
            // best-effort failure instead of blocking the local wipe. Surface
            // the same error the worker path uses.
            return Err(AccountHomeError::SecretNotFound(account.account_id_hex).into());
        }

        // Finish foreground setup as well as fencing background attempts
        // before stage 2 withdraws the slot (whitenoise-ios#1302).
        let generated_setup_fence = self
            .setup
            .fence_generated_teardown(&self.accounts, &account.account_id_hex)
            .await;
        let account = self.accounts.resolve_original(&account)?;
        let mut outcome = WipeOutcome::default();

        // From here until the wipe returns, the device group's removal of
        // this device does not unlink it: the sign-out finishes what it has
        // left. The mark drops with this future, finished or cancelled.
        let _signing_out = (!account.unlinked)
            .then(|| self.accounts.app.begin_signing_out(&account.account_id_hex));

        // An unlinked device skips stages 0 to 2. Its device group removed
        // it: its siblings took its leaves out of the chats that allow it and
        // deleted its slot, and the account stays in every chat through them,
        // so a leave here would speak for an account that is not leaving
        // (mdk#2628 D67).
        if !account.unlinked {
            // Stage 0: ask the siblings to take this device out of the chats
            // they can, and of its device group.
            let left_to_siblings = self
                .sign_out_through_siblings(account_ref, &mut outcome)
                .await;

            // Stage 1: best-effort leave for every active MLS group. We read the
            // group set directly from the in-memory account state (no relay round
            // trip). We attempt the leave for *every* group with local MLS
            // membership, including ones still marked `pending_confirmation`: in
            // mdk an incoming Welcome auto-joins MLS state while the app
            // keeps the invite pending until the user accepts, so a
            // pending-confirmation group is already a committed MLS member this
            // device can — and must — leave before its state is wiped (mirroring
            // `decline_group_invite`, which leaves the group before archiving). If
            // we skipped them, signing out before accepting an invite would wipe
            // the local MLS state without ever publishing a leave, and the engine
            // could never sign one afterwards. A failure to enumerate groups is a
            // recorded failure, not a silent "no groups" — it must not let the wipe
            // skip remote leaves without surfacing why.
            let groups = match self.accounts.app.groups(&account.label) {
                Ok(groups) => groups,
                Err(err) => {
                    outcome.group_leave_failures.push(GroupLeaveFailure {
                        group_id_hex: String::new(),
                        reason: format!("group discovery failed: {}", wipe_failure_reason(&err)),
                    });
                    Vec::new()
                }
            };
            let storage = self.accounts.app.account_storage(&account.label).ok();
            let mut waiting = Vec::new();
            for group in groups {
                let group_id_hex = group.group_id_hex.clone();
                if left_to_siblings.contains(&group_id_hex) {
                    outcome.groups_left_to_siblings += 1;
                    continue;
                }
                let group_id = match hex::decode(&group_id_hex) {
                    Ok(bytes) => GroupId::new(bytes),
                    Err(_) => {
                        outcome.group_leave_failures.push(GroupLeaveFailure {
                            group_id_hex,
                            reason: "invalid group id".to_owned(),
                        });
                        continue;
                    }
                };
                // A chat whose copy here is removed or disbanded holds no
                // leaf of this device to leave: a sibling or an admin
                // already took it out, maybe while this sign-out waited.
                if storage.as_ref().is_some_and(|storage| {
                    cgka_traits::storage::GroupStorage::get_group(storage, &group_id)
                        .is_ok_and(|group| group.is_terminal())
                }) {
                    continue;
                }
                // In a chat its account is an active admin of, an admin's
                // SelfRemove is refused: it steps down first where another
                // account is an admin too, and keeps its leaf otherwise
                // (mdk#2818).
                match self
                    .accounts
                    .leave_group_for_sign_out(account_ref, &group_id)
                    .await
                {
                    Ok(SignOutLeave::Left) => outcome.groups_left += 1,
                    Ok(SignOutLeave::Recorded) => waiting.push((group_id, group_id_hex)),
                    Ok(SignOutLeave::Unfinished) => {
                        outcome.group_leave_failures.push(GroupLeaveFailure {
                            group_id_hex,
                            reason: "leave was still queued".to_owned(),
                        });
                    }
                    Ok(SignOutLeave::Kept(kept)) => {
                        outcome.group_leave_failures.push(GroupLeaveFailure {
                            group_id_hex,
                            reason: kept.reason().to_owned(),
                        });
                    }
                    Err(err) => outcome.group_leave_failures.push(GroupLeaveFailure {
                        group_id_hex,
                        reason: wipe_failure_reason(&err),
                    }),
                }
            }
            self.finish_admin_sign_out_leaves(account_ref, waiting, &mut outcome)
                .await;

            // Stage 2: delete this device's KeyPackage slot while its private
            // material still exists. A failure must not abort the wipe.
            self.withdraw_own_key_package_slot(
                account_ref,
                &mut outcome.key_packages_deleted,
                &mut outcome.key_package_failures,
            )
            .await;
        }

        // Stages 3-5: local cleanup. `remove_account` shuts the worker down,
        // drops in-memory caches, and removes the account directory (MLS DB,
        // media, KeyPackage material, SQL row) plus the secret-store nsec in a
        // single all-or-nothing step.
        match self
            .accounts
            .remove_account_fenced(&account, &generated_setup_fence)
            .await
        {
            Ok(()) => {
                outcome.local_cleanup = LocalCleanupReport {
                    completed: true,
                    reason: None,
                };
            }
            Err(err) => {
                outcome.local_cleanup = LocalCleanupReport {
                    completed: false,
                    reason: Some(wipe_failure_reason(&err)),
                };
            }
        }

        Ok(outcome)
    }

    /// Wait for the chats whose leave stage 1 recorded, or found already in
    /// progress, to remove this device (mdk#2818). One deadline, the
    /// sign-out's `leaving` wait, covers them all and is polled first, as in
    /// signing out through siblings: the account worker keeps receiving and
    /// draining between polls, so the engine stages each step-down and then
    /// its SelfRemove from the leave request, and a member's commit of it
    /// removes this device. A chat counts in `groups_left` only once a poll
    /// reads that commit; any other is reported with where its leave stood
    /// when last read. A runtime shutdown also ends the wait, at once: a chat
    /// no poll read yet is reported as not accepted in time, whatever its
    /// state, since the device wipes either way.
    async fn finish_admin_sign_out_leaves(
        &self,
        account_ref: &str,
        chats: Vec<(GroupId, String)>,
        outcome: &mut WipeOutcome,
    ) {
        if chats.is_empty() {
            return;
        }
        let deadline = tokio::time::Instant::now() + self.accounts.app.sign_out_leaving_wait();
        let mut stopping = self.shared.lifecycle().subscribe_shutdown();
        let mut pending = chats
            .into_iter()
            .map(|(group_id, group_id_hex)| {
                (group_id, group_id_hex, SignOutAdminLeave::SteppingDown)
            })
            .collect::<Vec<_>>();
        let mut settled = Vec::new();
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => {}
            () = wait_for_runtime_shutdown(&mut stopping) => {}
            () = self.poll_admin_sign_out_leaves(account_ref, &mut pending, &mut settled) => {}
        }
        for (_, group_id_hex, leave) in settled.into_iter().chain(pending) {
            match leave.failure_reason() {
                None => outcome.groups_left += 1,
                Some(reason) => outcome.group_leave_failures.push(GroupLeaveFailure {
                    group_id_hex,
                    reason: reason.to_owned(),
                }),
            }
        }
    }

    /// Poll each pending admin chat until all have settled, moving each
    /// settled one to `settled`; the caller's deadline ends it otherwise. A
    /// chat whose poll fails keeps its last answer and is polled again.
    async fn poll_admin_sign_out_leaves(
        &self,
        account_ref: &str,
        pending: &mut Vec<(GroupId, String, SignOutAdminLeave)>,
        settled: &mut Vec<(GroupId, String, SignOutAdminLeave)>,
    ) {
        let mut logged = false;
        loop {
            let mut index = 0;
            while index < pending.len() {
                match self
                    .accounts
                    .sign_out_admin_leave(account_ref, &pending[index].0)
                    .await
                {
                    Ok(leave) if leave.settled() => {
                        let mut chat = pending.swap_remove(index);
                        chat.2 = leave;
                        settled.push(chat);
                        continue;
                    }
                    Ok(leave) => pending[index].2 = leave,
                    Err(err) => {
                        if !logged {
                            tracing::warn!(
                                target: "marmot_app::runtime",
                                method = "poll_admin_sign_out_leaves",
                                error_kind = err.privacy_safe_kind(),
                                "could not read an admin chat's sign-out leave; retrying"
                            );
                            logged = true;
                        }
                    }
                }
                index += 1;
            }
            if pending.is_empty() {
                return;
            }
            sleep(SIGN_OUT_LEAVING_POLL).await;
        }
    }

    /// Ask this device's siblings to take it out of the account's groups
    /// (mdk#2628 D67): commit its own roster entry as `leaving`, and wait
    /// about 30 seconds for that commit to be confirmed. Returns the chats a
    /// sibling takes it out of, as hex group ids, which stage 1 does not
    /// leave. Empty when it signs out on its own, and when the commit was not
    /// confirmed in time, which `siblings_not_reached` reports.
    ///
    /// One deadline covers all of it, the worker's start included, and it is
    /// polled first: once it has passed, no answer is taken, a confirmation
    /// included, however busy the worker is. Dropping the attempt there is
    /// safe at each await. A worker start left unsettled is reaped and
    /// replaced by the next lookup. A step in flight runs to its end on the
    /// worker, ahead of stage 1's leaves, and stores nothing when it
    /// confirms; its only network wait is its `leaving` commit's publish,
    /// which the Nostr relay plane gives up on after 20 seconds.
    async fn sign_out_through_siblings(
        &self,
        account_ref: &str,
        outcome: &mut WipeOutcome,
    ) -> HashSet<String> {
        // Without device groups no sibling can take this device out.
        if !self.accounts.app.device_groups_enabled() {
            return HashSet::new();
        }
        let deadline = tokio::time::Instant::now() + self.accounts.app.sign_out_leaving_wait();
        let mut stopping = self.shared.lifecycle().subscribe_shutdown();
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => {
                outcome.siblings_not_reached = true;
                HashSet::new()
            }
            () = wait_for_runtime_shutdown(&mut stopping) => {
                outcome.siblings_not_reached = true;
                HashSet::new()
            }
            left_to_siblings = self.ask_siblings_to_sign_out(account_ref) => left_to_siblings,
        }
    }

    /// Take steps of signing out through siblings until one confirms the
    /// `leaving` commit or finds this device signs out on its own; the
    /// caller's deadline ends it otherwise. A step that fails is taken
    /// again, so a passing error does not cost the sibling path. An account
    /// that reconciliation excludes from running a worker signs out on its
    /// own at once, as does unfinished onboarding that permits setup traffic
    /// but refuses ordinary commands. Other failures to acquire an eligible
    /// worker retry within the same deadline as a failed step (mdk#2839).
    async fn ask_siblings_to_sign_out(&self, account_ref: &str) -> HashSet<String> {
        let mut logged = false;
        loop {
            match async {
                let account = self.accounts.resolve(account_ref)?;
                if !self.accounts.account_worker_eligible(&account)? {
                    return Ok(SiblingSignOut::OnItsOwn);
                }
                self.accounts
                    .sign_out_through_siblings_step(account_ref)
                    .await
            }
            .await
            {
                Ok(SiblingSignOut::Confirmed { left_to_siblings }) => {
                    return left_to_siblings.into_iter().collect();
                }
                Ok(SiblingSignOut::OnItsOwn) => return HashSet::new(),
                // A setup worker may be admitted while ordinary commands
                // remain permanently gated on the user's onboarding action.
                Err(AppError::OnboardingRequired) => return HashSet::new(),
                Ok(SiblingSignOut::Pending) => {}
                Err(err) => {
                    if !logged {
                        tracing::warn!(
                            target: "marmot_app::runtime",
                            method = "ask_siblings_to_sign_out",
                            error_kind = err.privacy_safe_kind(),
                            "could not take a sign-out step; retrying"
                        );
                        logged = true;
                    }
                }
            }
            sleep(SIGN_OUT_LEAVING_POLL).await;
        }
    }

    /// Read the selected account's current published kind-0 profile through the
    /// same validated directory path used by app clients. Relay failures remain
    /// errors so callers can distinguish them from a confirmed absence.
    pub async fn fetch_current_user_profile_for_account_id(
        &self,
        account_id_hex: &str,
        source_relays: Vec<TransportEndpoint>,
    ) -> Result<Option<UserProfileMetadata>, AppError> {
        Ok(self
            .accounts
            .app
            .directory()
            .fetch_current_user_profile_for_account_id(account_id_hex, source_relays)
            .await?)
    }

    pub async fn publish_user_profile(
        &self,
        account_ref: &str,
        profile: UserProfileMetadata,
        bootstrap: AccountRelayListBootstrap,
    ) -> Result<UserProfileMetadata, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let merge_source_relays = bootstrap.bootstrap_relays.clone();
        let publish_endpoints = self.accounts.app.outbox_endpoints(
            &account.account_id_hex,
            crate::key_package_records::publish_endpoints_from_bootstrap(&bootstrap),
        );
        self.publish_user_profile_to_selected_endpoints(
            &account,
            profile,
            &merge_source_relays,
            publish_endpoints,
            bootstrap.indexer_relays,
            bootstrap
                .default_relays
                .into_iter()
                .chain(bootstrap.bootstrap_relays)
                .collect(),
        )
        .await
    }

    /// Publish kind-0 metadata using the selected account's own relay-list
    /// projection. The projection is captured once at the operation boundary;
    /// profile merge reads and publication use endpoints derived from that same
    /// snapshot, so a concurrent directory refresh cannot mix configurations.
    pub async fn publish_user_profile_using_account_relays(
        &self,
        account_ref: &str,
        profile: UserProfileMetadata,
    ) -> Result<UserProfileMetadata, AppError> {
        self.publish_user_profile_using_account_relays_and_indexers(
            account_ref,
            profile,
            Vec::new(),
        )
        .await
    }

    pub async fn publish_user_profile_using_account_relays_and_indexers(
        &self,
        account_ref: &str,
        profile: UserProfileMetadata,
        indexer_relays: Vec<TransportEndpoint>,
    ) -> Result<UserProfileMetadata, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        if account.signed_out {
            return Err(AppError::RelayDirectory("account is signed out".into()));
        }
        let relay_lists = self
            .accounts
            .app
            .directory()
            .account_relay_list_status_for_account_id(&account.account_id_hex)?;
        let endpoints = self
            .accounts
            .app
            .account_profile_publish_endpoints(&relay_lists)?;
        self.publish_user_profile_to_selected_endpoints(
            &account,
            profile,
            &endpoints,
            endpoints.clone(),
            indexer_relays,
            relay_lists
                .nip65
                .relays
                .iter()
                .chain(&relay_lists.nip65.read_relays)
                .chain(&relay_lists.nip65.write_relays)
                .chain(&relay_lists.inbox.relays)
                .chain(&relay_lists.bootstrap_relays)
                .chain(&relay_lists.default_relays)
                .cloned()
                .map(TransportEndpoint)
                .collect(),
        )
        .await
    }

    async fn publish_user_profile_to_selected_endpoints(
        &self,
        account: &AccountSummary,
        mut profile: UserProfileMetadata,
        merge_source_relays: &[TransportEndpoint],
        publish_endpoints: Vec<TransportEndpoint>,
        indexer_relays: Vec<TransportEndpoint>,
        declared_relays: Vec<TransportEndpoint>,
    ) -> Result<UserProfileMetadata, AppError> {
        if let Some(current) = self
            .latest_known_user_profile_for_publish(&account.account_id_hex, merge_source_relays)
            .await?
        {
            profile = merge_user_profile_update(current, profile);
        }
        // Cache the published event's own `created_at`. FFI callers pass
        // `created_at == 0` (see `UserProfileMetadataFfi -> UserProfileMetadata`),
        // which loses to any fetched kind-0 in `remember_directory_profile_if_newer`,
        // and rapid saves author timestamps that run ahead of the clock. Either
        // way, a stale or intermediate relay copy could otherwise revert the
        // local edit on the next directory refresh.
        stamp_published_profile_created_at(&mut profile, unix_now_seconds());
        profile.created_at = self
            .accounts
            .app
            .publish_user_profile_to_endpoints_and_indexers(
                &account.label,
                profile.clone(),
                publish_endpoints,
                indexer_relays,
                declared_relays,
            )
            .await?;
        self.accounts
            .app
            .directory()
            .remember_directory_profile(&account.account_id_hex, &profile)?;
        Ok(profile)
    }

    /// Fetch `profile_account_id_hex`'s kind:0 `picture` URL with MDK's
    /// dial-safe HTTPS policy, address pinning and bounded streaming, as the
    /// viewing account `account_ref`. While that account blocks the profile's
    /// owner MDK refuses with [`AppError::HeldForBlockedAccount`] and dials
    /// nothing (mdk#4230): the URL is the blocked account's choice. The block
    /// list is read right before the fetch starts.
    pub async fn download_profile_image(
        &self,
        account_ref: &str,
        profile_account_id_hex: &str,
        url: String,
        max_bytes: u64,
    ) -> Result<Vec<u8>, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.accounts.resolve(account_ref)?;
        let owner = crate::parse_account_id_hex(profile_account_id_hex)?;
        let app = self.accounts.app.clone();
        let blocked = blocking_app_task(move || {
            Ok::<_, AppError>(
                app.account_storage(&account.label)?
                    .app_storage()
                    .is_user_blocked(&owner)?,
            )
        })
        .await?;
        if blocked {
            return Err(AppError::HeldForBlockedAccount);
        }
        crate::media::download_profile_image(url, max_bytes).await
    }

    pub async fn upload_profile_image(
        &self,
        account_ref: &str,
        data: Vec<u8>,
        media_type: &str,
        blossom_server: Option<&str>,
    ) -> Result<String, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let signer = self.accounts.app.account_signer_for_summary(&account)?;
        let signer = signer.as_nostr_signer();
        let server = self
            .accounts
            .app
            .deployment()
            .profile_image_endpoint_for(blossom_server)?;
        crate::media::upload_profile_image_with_policy(
            &data,
            media_type,
            &server,
            signer.as_ref(),
            self.accounts.app.allow_loopback_blob_endpoints(),
        )
        .await
    }

    async fn latest_known_user_profile_for_publish(
        &self,
        account_id_hex: &str,
        source_relays: &[TransportEndpoint],
    ) -> Result<Option<UserProfileMetadata>, AppError> {
        let cached = self
            .accounts
            .app
            .directory()
            .directory_entry_for_account_id(account_id_hex)?
            .and_then(|entry| entry.profile);
        match self
            .accounts
            .app
            .directory()
            .fetch_current_user_profile_for_account_id(account_id_hex, source_relays.to_vec())
            .await
        {
            Ok(fetched) => Ok(newest_user_profile(cached, fetched)),
            Err(error) => {
                tracing::debug!(
                    target: "marmot_app::runtime",
                    method = "latest_known_user_profile_for_publish",
                    error_kind = error.privacy_safe_kind(),
                    "falling back to cached profile before publish"
                );
                Ok(cached)
            }
        }
    }

    pub async fn publish_account_follow_list(
        &self,
        account_ref: &str,
        follows: &[String],
        bootstrap: AccountRelayListBootstrap,
    ) -> Result<(), AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let update_lock = self.follow_list_update_lock(&account.account_id_hex).await;
        let _update_guard = update_lock.lock().await;
        self.publish_account_follow_list_unlocked(&account, follows, bootstrap)
            .await
    }

    async fn publish_account_follow_list_unlocked(
        &self,
        account: &AccountSummary,
        follows: &[String],
        bootstrap: AccountRelayListBootstrap,
    ) -> Result<(), AppError> {
        let follow_refs = follows.iter().map(String::as_str).collect::<Vec<_>>();
        self.accounts
            .app
            .publish_account_follow_list(&account.label, &follow_refs, bootstrap)
            .await
    }

    /// Return the locally cached kind-3 follow list for a local account.
    ///
    /// This is intentionally network-free for profile/search-row rendering.
    /// Successful directory refreshes and follow-list publishes update the
    /// cache before returning.
    pub fn account_follows(&self, account_ref: &str) -> Result<Vec<String>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let mut follows = self
            .accounts
            .app
            .directory()
            .directory_entry_for_account_id(&account.account_id_hex)?
            .map(|entry| entry.follows)
            .unwrap_or_default();
        follows.sort();
        follows.dedup();
        Ok(follows)
    }

    /// Network-free, keyset-paged availability of this account's direct follows.
    pub fn follow_availability_page(
        &self,
        account_ref: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<crate::FollowAvailabilityPage, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        Ok(self.accounts.app.directory().follow_availability_page(
            &directory_account(&account),
            after,
            limit,
        )?)
    }

    /// Refresh direct-follow availability without occupying an account worker.
    pub async fn refresh_follow_availability(
        &self,
        account_ref: &str,
    ) -> Result<crate::FollowAvailabilityRefreshStatus, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        Ok(self
            .accounts
            .app
            .directory()
            .refresh_follow_availability(&directory_account(&account))
            .await?)
    }

    pub fn follow_availability_status(
        &self,
        account_ref: &str,
    ) -> Result<crate::FollowAvailabilityRefreshStatus, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        Ok(self
            .accounts
            .app
            .directory()
            .follow_availability_status(&account.account_id_hex))
    }

    /// Cancel only the operation the caller observed. Committed rows remain readable.
    pub fn cancel_follow_availability(
        &self,
        account_ref: &str,
        operation_id: u64,
    ) -> Result<bool, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        Ok(self
            .accounts
            .app
            .directory()
            .cancel_follow_availability(&account.account_id_hex, operation_id))
    }

    /// Network-free cached previews of public events referenced from message
    /// content, one per reference (at most 16) in input order. Unparseable
    /// references come back `Unsupported`. A cold call may open the account's
    /// encrypted cache, so warm it off the UI thread.
    pub fn cached_public_event_previews(
        &self,
        account_ref: &str,
        references: &[String],
    ) -> Result<Vec<crate::PublicEventPreviewRead>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        Ok(self
            .accounts
            .app
            .directory()
            .cached_public_event_previews(&directory_account(&account), references)?)
    }

    /// Fetch one referenced public event from relays when it is missing or
    /// stale, then return its local state. An event-ID preview refetches after
    /// 30 minutes if relay coverage was incomplete or the preview predates
    /// relay hint retention. `naddr` previews also refetch after 30 minutes.
    /// Repeat calls within 30 seconds of a finished fetch return local state. A reference the
    /// operational relays miss is looked up once more on the deployment's
    /// discovery indexers and the author's NIP-65 write relays.
    pub async fn resolve_public_event_preview(
        &self,
        account_ref: &str,
        reference: &str,
    ) -> Result<crate::PublicEventPreviewRead, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        // The deployment's discovery indexers reach public notes the
        // operational relays do not carry. They feed this lookup only, never
        // the directory relays block-list, backup, sync and KeyPackage reads use.
        let discovery_indexers = self.accounts.app.discovery_indexer_relays();
        Ok(self
            .accounts
            .app
            .directory()
            .resolve_public_event_preview(
                &directory_account(&account),
                reference,
                &discovery_indexers,
            )
            .await?)
    }

    /// Fast, network-free membership check against [`Self::account_follows`].
    pub fn is_following(
        &self,
        account_ref: &str,
        user_account_id_hex: &str,
    ) -> Result<bool, AppError> {
        Ok(self
            .account_follows(account_ref)?
            .binary_search_by(|follow| follow.as_str().cmp(user_account_id_hex))
            .is_ok())
    }

    /// Add one account to the current kind-3 list without replacing unrelated
    /// follows.
    pub async fn follow_user(
        &self,
        account_ref: &str,
        user_account_id_hex: &str,
    ) -> Result<Vec<String>, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Directory,
            "follow",
            crate::ProductUnit::Action,
        );
        let work = async move {
            self.set_following(account_ref, user_account_id_hex, true)
                .await
        };
        observed
            .run_async(work, marmot_observability::success_or_failure)
            .await
    }

    /// Remove one account from the current kind-3 list without replacing
    /// unrelated follows.
    pub async fn unfollow_user(
        &self,
        account_ref: &str,
        user_account_id_hex: &str,
    ) -> Result<Vec<String>, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Directory,
            "unfollow",
            crate::ProductUnit::Action,
        );
        let work = async move {
            self.set_following(account_ref, user_account_id_hex, false)
                .await
        };
        observed
            .run_async(work, marmot_observability::success_or_failure)
            .await
    }

    async fn set_following(
        &self,
        account_ref: &str,
        user_account_id_hex: &str,
        following: bool,
    ) -> Result<Vec<String>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        // Kind-3 is a whole-list replaceable event. Serialize updates for
        // this account so two local actions cannot both fetch the same
        // snapshot and then overwrite one another.
        let update_lock = self.follow_list_update_lock(&account.account_id_hex).await;
        let _update_guard = update_lock.lock().await;
        let status = self
            .accounts
            .app
            .directory()
            .account_relay_list_status_for_account_id(&account.account_id_hex)?;
        let mut source_relays = status
            .nip65
            .relays
            .into_iter()
            .map(TransportEndpoint)
            .collect::<Vec<_>>();
        for endpoint in self.accounts.app.directory().directory_source_relays(&[]) {
            if !source_relays.contains(&endpoint) {
                source_relays.push(endpoint);
            }
        }
        let fallback = self.accounts.app.directory().directory_source_relays(&[]);
        self.accounts
            .app
            .update_account_follow_list(
                &account.label,
                user_account_id_hex,
                following,
                source_relays,
                AccountRelayListBootstrap::new(fallback.clone(), fallback),
            )
            .await
    }

    /// Follow or unfollow one account through
    /// [`MarmotApp::update_account_follow_list`], fetching the current list
    /// from `source_relays` and publishing through `bootstrap`, serialized
    /// with this account's other follow-list updates.
    pub async fn update_account_follow_list(
        &self,
        account_ref: &str,
        user_account_id_hex: &str,
        following: bool,
        source_relays: Vec<TransportEndpoint>,
        bootstrap: AccountRelayListBootstrap,
    ) -> Result<Vec<String>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let update_lock = self.follow_list_update_lock(&account.account_id_hex).await;
        let _update_guard = update_lock.lock().await;
        self.accounts
            .app
            .update_account_follow_list(
                &account.label,
                user_account_id_hex,
                following,
                source_relays,
                bootstrap,
            )
            .await
    }

    async fn follow_list_update_lock(&self, account_id_hex: &str) -> Arc<Mutex<()>> {
        let mut locks = self.follow_list_updates.lock().await;
        locks
            .entry(account_id_hex.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub async fn refresh_user_directory_for_account_id(
        &self,
        account_id_hex: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<UserDirectoryRefresh, AppError> {
        self.accounts
            .app
            .directory()
            .refresh_user_directory_for_account_id(account_id_hex, bootstrap_relays)
            .await
            .map_err(AppError::from)
    }

    pub async fn publish_account_relay_list_kind(
        &self,
        account_ref: &str,
        relay_type: &str,
        relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .publish_account_relay_list_kind(&account.label, relay_type, relays, bootstrap_relays)
            .await
    }

    pub async fn publish_account_nip65_relay_set(
        &self,
        account_ref: &str,
        read_relays: Vec<TransportEndpoint>,
        write_relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .publish_account_nip65_relay_set(
                &account.label,
                read_relays,
                write_relays,
                bootstrap_relays,
            )
            .await
    }

    pub fn account_nip65_relays(&self, account_ref: &str) -> Result<Vec<String>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts.app.account_nip65_relays(&account.label)
    }

    pub fn account_inbox_relays(&self, account_ref: &str) -> Result<Vec<String>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts.app.account_inbox_relays(&account.label)
    }

    pub async fn set_account_nip65_relays(
        &self,
        account_ref: &str,
        relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        self.set_account_nip65_relays_with_indexers(
            account_ref,
            relays,
            bootstrap_relays,
            Vec::new(),
        )
        .await
    }

    pub async fn set_account_nip65_relays_with_indexers(
        &self,
        account_ref: &str,
        relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
        indexer_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .set_account_nip65_relays_with_indexers(
                &account.label,
                relays,
                bootstrap_relays,
                indexer_relays,
            )
            .await
    }

    pub async fn set_account_inbox_relays(
        &self,
        account_ref: &str,
        relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        self.set_account_inbox_relays_with_indexers(
            account_ref,
            relays,
            bootstrap_relays,
            Vec::new(),
        )
        .await
    }

    pub async fn set_account_inbox_relays_with_indexers(
        &self,
        account_ref: &str,
        relays: Vec<TransportEndpoint>,
        bootstrap_relays: Vec<TransportEndpoint>,
        indexer_relays: Vec<TransportEndpoint>,
    ) -> Result<AccountRelayListStatus, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .set_account_inbox_relays_with_indexers(
                &account.label,
                relays,
                bootstrap_relays,
                indexer_relays,
            )
            .await
    }

    pub fn messages_with_query(
        &self,
        account_ref: &str,
        query: AppMessageQuery,
    ) -> Result<Vec<AppMessageRecord>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts.app.messages_with_query(&account.label, query)
    }

    /// Read a page of visible sources in device-local insertion order, applying
    /// group, kind and expiry filters before the limit. See
    /// [`MarmotApp::messages_after_insert_order`] for cursor semantics.
    pub fn messages_after_insert_order(
        &self,
        account_ref: &str,
        query: AppMessageQuery,
        after: i64,
    ) -> Result<Vec<AppMessageRecord>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .messages_after_insert_order(&account.label, query, after)
    }

    /// The insert position of the newest stored row in the group, or across the account. See
    /// [`MarmotApp::latest_message_insert_order`].
    pub fn latest_message_insert_order(
        &self,
        account_ref: &str,
        group_id_hex: Option<&str>,
    ) -> Result<i64, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .latest_message_insert_order(&account.label, group_id_hex)
    }

    pub fn message_by_id(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Option<AppMessageRecord>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .message_by_id(&account.label, group_id_hex, message_id_hex)
    }

    pub fn message_target(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Option<storage_sqlite::TimelineMessageTarget>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .reaction_target(&account.label, group_id_hex, message_id_hex)
    }

    pub fn timeline_messages_with_query(
        &self,
        account_ref: &str,
        query: TimelineMessageQuery,
    ) -> Result<TimelinePage, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .timeline_messages_with_query(&account.label, query)
    }

    pub fn message_edit_history(
        &self,
        account_ref: &str,
        group: &str,
        target: &str,
        before: Option<(u64, String)>,
        limit: usize,
    ) -> Result<crate::TimelineEditHistoryPage, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .message_edit_history(&account.label, group, target, before, limit)
    }

    /// One page of each voter's effective selection for one visible poll; see
    /// `SqliteAppStorage::poll_votes` for the tally, block and cursor rules.
    pub fn poll_votes(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        poll_event_id: &str,
        after: Option<(u64, String)>,
        limit: usize,
    ) -> Result<crate::PollVotePage, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .poll_votes(&account.label, group_id_hex, poll_event_id, after, limit)
    }

    pub fn timeline_message(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Option<TimelineMessageRecord>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .timeline_message(&account.label, group_id_hex, message_id_hex)
    }

    pub fn chat_list(
        &self,
        account_ref: &str,
        include_archived: bool,
    ) -> Result<Vec<ChatListRow>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .chat_list(&account.label, include_archived)
    }

    /// Local MLS group IDs with an unread message tagged with this account's public key.
    pub fn folder_unread_mentions(&self, account_ref: &str) -> Result<Vec<String>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts.app.folder_unread_mentions(&account)
    }

    /// Local MLS group IDs with queued or unpublished sends, regardless of the chat preview.
    pub fn folder_pending_sends(&self, account_ref: &str) -> Result<Vec<String>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts.app.folder_pending_sends(&account)
    }

    /// Read the durable chat-list projection row for a single group (unread
    /// state, last-message preview, last-read marker). Read-only counterpart to
    /// [`Self::chat_list`], used to enrich the per-group `chats subscribe`
    /// snapshot and update feed without re-querying the whole list.
    pub fn chat_list_row(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Option<ChatListRow>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .chat_list_row(&account.label, group_id_hex)
    }

    /// Look up the reusable existing direct conversation with `peer_account_id`.
    ///
    /// `peer_account_id` accepts hex or `npub`. The read is keyed by this
    /// account plus that peer: it does not return the full chat list, and
    /// membership is loaded only for peer-index hits that still look reusable.
    /// Upgrade backfill of the peer index runs once on account open, not on
    /// this read. Until that completion marker is set, this returns
    /// [`AppError::DirectConversationIndexNotReady`] instead of `Ok(None)` so
    /// a first open after migration 50 cannot be mistaken for a miss.
    /// See [`storage_sqlite::select_reusable_direct_conversation`] for the
    /// reuse policy and activity-order tie-break.
    pub async fn existing_direct_conversation(
        &self,
        account_ref: &str,
        peer_account_id: &str,
    ) -> Result<Option<ExistingDirectConversation>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let peer_account_id_hex = account_id_hex_from_ref(peer_account_id)?;
        if peer_account_id_hex == account.account_id_hex {
            return Ok(None);
        }
        if !self.accounts.app.account_import_marker(
            &account.label,
            crate::DIRECT_CONVERSATION_MEMBERS_BACKFILL_MARKER,
        )? {
            return Err(AppError::DirectConversationIndexNotReady);
        }
        let candidates = self
            .accounts
            .app
            .direct_conversation_candidates(&account.label, &peer_account_id_hex)?;
        let memberships = self
            .direct_conversation_memberships(account_ref, &candidates)
            .await?;
        Ok(storage_sqlite::select_reusable_direct_conversation(
            &candidates,
            &account.account_id_hex,
            &peer_account_id_hex,
            &memberships,
        ))
    }

    async fn direct_conversation_memberships(
        &self,
        account_ref: &str,
        candidates: &[ChatListRow],
    ) -> Result<HashMap<String, Vec<String>>, AppError> {
        let eligible = candidates
            .iter()
            .filter(|row| {
                row.conversation_kind == crate::ChatConversationKind::Direct
                    && row.self_membership == crate::SelfMembership::Member
                    && !matches!(
                        row.lifecycle_state,
                        cgka_traits::GroupLifecycleState::Disbanded
                            | cgka_traits::GroupLifecycleState::Reinitialized
                    )
                    && !row.disbanding
                    && row.leave_requested_at_ms.is_none()
            })
            .collect::<Vec<_>>();
        if eligible.is_empty() {
            return Ok(HashMap::new());
        }
        let mut group_ids = Vec::with_capacity(eligible.len());
        for row in &eligible {
            let bytes = hex::decode(&row.group_id_hex)?;
            if bytes.is_empty() {
                return Err(AppError::InvalidGroupMembershipPage(
                    "direct conversation group id is empty".to_owned(),
                ));
            }
            group_ids.push(GroupId::new(bytes));
        }
        // The candidates are stored rows and their members come from A, so
        // the read first waits for a version that holds every candidate: a
        // group whose row committed before the read began, such as a create
        // still sending its sibling Welcomes or a catch-up between
        // publishes, then answers its members rather than failing as
        // unknown, and is never skipped into a miss (mdk#3273 PR 4).
        self.accounts
            .wait_for_published_groups(account_ref, &group_ids)
            .await?;
        let mut memberships = HashMap::new();
        for chunk in group_ids.chunks(crate::MAX_GROUP_MEMBER_IDS_PAGE_SIZE) {
            let page = self
                .direct_conversation_member_ids_page(account_ref, chunk)
                .await?;
            for item in page {
                memberships.insert(item.group_id_hex, item.member_ids_hex);
            }
        }
        for row in eligible {
            if !memberships.contains_key(&row.group_id_hex) {
                return Err(AppError::InvalidGroupMembershipPage(
                    "direct conversation membership page omitted a requested group".to_owned(),
                ));
            }
        }
        Ok(memberships)
    }

    async fn direct_conversation_member_ids_page(
        &self,
        account_ref: &str,
        group_ids: &[GroupId],
    ) -> Result<Vec<crate::AppGroupMemberIds>, AppError> {
        match self.group_member_ids_page(account_ref, group_ids).await {
            Ok(page) => {
                let mut seen = HashMap::new();
                for item in page {
                    seen.insert(item.group_id_hex.clone(), item);
                }
                let mut ordered = Vec::with_capacity(group_ids.len());
                for group_id in group_ids {
                    let group_id_hex = hex::encode(group_id.as_slice());
                    match seen.remove(&group_id_hex) {
                        Some(item) => ordered.push(item),
                        None => {
                            return Err(AppError::InvalidGroupMembershipPage(
                                "direct conversation membership page omitted a requested group"
                                    .to_owned(),
                            ));
                        }
                    }
                }
                Ok(ordered)
            }
            Err(_) => {
                let mut page = Vec::with_capacity(group_ids.len());
                for group_id in group_ids {
                    let members = self.group_members(account_ref, group_id).await?;
                    page.push(crate::AppGroupMemberIds {
                        group_id_hex: hex::encode(group_id.as_slice()),
                        member_ids_hex: members
                            .into_iter()
                            .map(|member| member.member_id_hex)
                            .collect(),
                        admin_ids_hex: Vec::new(),
                    });
                }
                Ok(page)
            }
        }
    }

    /// Pin or unpin one unarchived chat in an account-device's local store.
    ///
    /// Returns the complete authoritative pin order after the transaction and
    /// publishes an atomic chat-list snapshot to live subscribers.
    pub fn set_chat_pinned(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        pinned: bool,
    ) -> Result<ChatPinState, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let group_id_hex = normalize_group_id_hex_app(group_id_hex)?;
        let (state, group_id_hex) = self.accounts.app.set_chat_pinned_resolving_head(
            &account.label,
            &group_id_hex,
            pinned,
        )?;
        let row = self
            .accounts
            .app
            .chat_list_row(&account.label, &group_id_hex)?;
        self.publish_chat_list_projection_update(
            account.account_id_hex,
            account.label,
            group_id_hex,
            row,
            ChatListUpdateTrigger::PinOrderChanged,
        );
        Ok(state)
    }

    /// Atomically replace an account-device's complete pinned chat order.
    ///
    /// The input must contain every currently pinned group exactly once.
    /// Successful mutations publish an atomic chat-list snapshot.
    pub fn set_pinned_chat_order(
        &self,
        account_ref: &str,
        ordered_group_ids: Vec<String>,
    ) -> Result<ChatPinState, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let raw_ids = ordered_group_ids
            .into_iter()
            .map(|group_id_hex| normalize_group_id_hex_app(&group_id_hex))
            .collect::<Result<Vec<_>, _>>()?;
        let state = self
            .accounts
            .app
            .set_pinned_chat_order(&account.label, &raw_ids)?;
        if let Some(group_id_hex) = state.ordered_group_ids.first() {
            let row = self
                .accounts
                .app
                .chat_list_row(&account.label, group_id_hex)?;
            self.publish_chat_list_projection_update(
                account.account_id_hex,
                account.label,
                group_id_hex.clone(),
                row,
                ChatListUpdateTrigger::PinOrderChanged,
            );
        }
        Ok(state)
    }

    /// Per-account unread aggregate for the account-switcher and application
    /// badge (mdk#461, mdk#1460). Computed from each account's materialized
    /// chat-list projection without loading a full session/timeline, so
    /// accounts that are not the active/running one are reported too.
    pub fn account_unread_summary(&self) -> Result<Vec<AccountUnread>, AppError> {
        self.accounts.app.account_unread_summary()
    }

    /// Archive or unarchive a chat, then tell hosts with `ArchiveChanged` and a
    /// group-state update. The commit and its notifications run in a
    /// runtime-owned task, so a caller that stops waiting (a dropped host-side
    /// FFI future, say) cannot leave a committed archive unannounced.
    pub async fn set_group_archived(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        archived: bool,
    ) -> Result<AppGroupRecord, AppError> {
        let runtime = self.clone();
        let account_ref = account_ref.to_owned();
        let group_id_hex = group_id_hex.to_owned();
        tokio::spawn(async move {
            runtime
                .set_group_archived_and_notify(&account_ref, &group_id_hex, archived)
                .await
        })
        .await
        .map_err(|err| AppError::BlockingTask(format!("archive task failed: {err}")))?
    }

    async fn set_group_archived_and_notify(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        archived: bool,
    ) -> Result<AppGroupRecord, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let app = self.accounts.app.clone();
        let label = account.label.clone();
        let requested_hex = normalize_group_id_hex_app(group_id_hex)?;
        let group_id_hex = blocking_app_task(move || {
            app.resolve_reinit_lineage_head_hex_rw(&label, &requested_hex)
        })
        .await?;
        let group_id = GroupId::new(hex::decode(&group_id_hex)?);
        // An account that signs on a worker archives through it, so the
        // worker's in-memory `AccountState` changes in place (mdk#178,
        // mdk#3318); only an account that runs none writes storage directly.
        let (group, unpublished) = self
            .accounts
            .set_group_archived_on_worker(account_ref, &group_id, archived)
            .await?;
        let app = self.accounts.app.clone();
        let label = account.label.clone();
        let refresh_hex = group_id_hex.clone();
        let chat_list_row =
            blocking_app_task(move || app.refresh_chat_list_row(&label, &refresh_hex)).await?;
        self.publish_chat_list_projection_update(
            account.account_id_hex.clone(),
            account.label.clone(),
            group_id_hex,
            chat_list_row,
            ChatListUpdateTrigger::ArchiveChanged,
        );
        publish_app_runtime_group_state_updated(
            Emit::Unpublished(unpublished),
            &self.events,
            &account.account_id_hex,
            &account.label,
            &group_id,
        );
        Ok(group)
    }

    pub fn initialize_chat_read_state(
        &self,
        account_ref: &str,
        group_id_hex: &str,
    ) -> Result<Option<ChatListRow>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        self.accounts
            .app
            .initialize_chat_read_state(&account.label, group_id_hex)
    }

    pub fn mark_timeline_message_read(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        message_id_hex: &str,
    ) -> Result<Option<ChatListRow>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let row = self.accounts.app.mark_timeline_message_read(
            &account.label,
            group_id_hex,
            message_id_hex,
        )?;
        if let Some(ref resolved_row) = row {
            self.publish_chat_list_projection_update(
                account.account_id_hex,
                account.label,
                resolved_row.group_id_hex.clone(),
                row.clone(),
                ChatListUpdateTrigger::UnreadChanged,
            );
        }
        Ok(row)
    }

    pub fn set_chat_manually_unread(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        manually_unread: bool,
    ) -> Result<Option<ChatListRow>, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let row = self.accounts.app.set_chat_manually_unread(
            &account.label,
            group_id_hex,
            manually_unread,
        )?;
        if let Some(ref resolved_row) = row {
            self.publish_chat_list_projection_update(
                account.account_id_hex,
                account.label,
                resolved_row.group_id_hex.clone(),
                row.clone(),
                ChatListUpdateTrigger::ManualUnreadChanged,
            );
        }
        Ok(row)
    }

    fn publish_chat_list_projection_refresh(
        &self,
        account_ref: &str,
        group_id_hex: &str,
        trigger: ChatListUpdateTrigger,
    ) -> Result<(), AppError> {
        let account = self.accounts.resolve(account_ref)?;
        let row = self
            .accounts
            .app
            .refresh_chat_list_row(&account.label, group_id_hex)?;
        self.publish_chat_list_projection_update(
            account.account_id_hex,
            account.label,
            group_id_hex.to_owned(),
            row,
            trigger,
        );
        Ok(())
    }

    fn publish_chat_list_projection_update(
        &self,
        account_id_hex: String,
        account_label: String,
        group_id_hex: String,
        chat_list_row: Option<ChatListRow>,
        chat_list_trigger: ChatListUpdateTrigger,
    ) {
        let group_id_hex = chat_list_row
            .as_ref()
            .map_or(group_id_hex, |row| row.group_id_hex.clone());
        let _ = self
            .events
            .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
                account_id_hex,
                account_label,
                update: AppProjectionUpdate {
                    group_id_hex,
                    timeline_messages: Vec::new(),
                    timeline_changes: Vec::new(),
                    chat_list_row,
                    chat_list_trigger,
                },
            }));
    }

    pub async fn create_identity(
        &self,
        mut request: AccountSetupRequest,
    ) -> Result<AccountSetupResult, AppError> {
        validate_account_setup_request(&request, AccountSetupOperation::CreateIdentityOnly)?;
        request.identity = None;
        self.create_generated_account_network_ready(request).await
    }

    /// Create a generated identity and return once its local artifacts are
    /// durable, while relay publication continues in the background.
    pub async fn create_identity_local_ready(
        &self,
        mut request: AccountSetupRequest,
    ) -> Result<AccountSetupResult, AppError> {
        validate_account_setup_request(&request, AccountSetupOperation::CreateIdentityOnly)?;
        request.identity = None;
        self.create_generated_account_local_ready(
            request,
            true,
            None,
            GeneratedIdentity::ResumeOrCreate,
        )
        .await
    }

    /// Create a generated identity whose first public kind-0 is `profile`.
    ///
    /// The profile replaces the key-derived default before any bootstrap
    /// record can reach a relay, so recipients never see a temporary name.
    /// A setup resumed past its first local step ignores `profile`, because a
    /// background bootstrap may already hold the profile it publishes, and
    /// returns that profile; later changes are ordinary profile edits.
    pub async fn create_identity_local_ready_with_initial_profile(
        &self,
        mut request: AccountSetupRequest,
        profile: UserProfileMetadata,
    ) -> Result<AccountSetupResult, AppError> {
        validate_account_setup_request(&request, AccountSetupOperation::CreateIdentityOnly)?;
        request.identity = None;
        self.create_generated_account_local_ready(
            request,
            true,
            Some(profile),
            GeneratedIdentity::ResumeOrCreate,
        )
        .await
    }

    pub async fn login(
        &self,
        identity: impl Into<String>,
        mut request: AccountSetupRequest,
    ) -> Result<AccountSetupResult, AppError> {
        let identity = identity.into();
        if crate::is_nostr_secret(&identity) {
            return Err(AppError::UnexpectedPrivateKey);
        }
        request.identity = Some(identity);
        validate_account_setup_request(&request, AccountSetupOperation::Login)?;
        self.accounts.create_or_import_account(request).await
    }

    pub async fn login_external_signer<S>(
        &self,
        public_key: impl Into<String>,
        signer: S,
        request: AccountSetupRequest,
    ) -> Result<AccountSetupResult, AppError>
    where
        S: crate::ExternalAccountSigner + 'static,
    {
        self.accounts
            .login_external_signer(public_key.into(), signer, request)
            .await
    }

    pub async fn register_external_signer<S>(
        &self,
        account_ref: impl AsRef<str>,
        signer: S,
    ) -> Result<(), AppError>
    where
        S: crate::ExternalAccountSigner + 'static,
    {
        self.accounts
            .register_external_signer(account_ref.as_ref(), signer)
            .await
    }

    pub async fn create_or_import_account(
        &self,
        request: AccountSetupRequest,
    ) -> Result<AccountSetupResult, AppError> {
        if request.identity.is_none() && request.import_nsec.is_none() {
            return self.create_generated_account_network_ready(request).await;
        }
        self.create_or_import_account_network_ready(request).await
    }

    pub fn account_setup_readiness(
        &self,
        account_ref: &str,
    ) -> Result<AccountSetupReadiness, AppError> {
        let account = self.accounts.resolve(account_ref)?;
        if self
            .account_setup()
            .onboarding_snapshot(account_ref)?
            .is_some_and(|s| !s.ready || s.cancellation_pending)
        {
            return Ok(AccountSetupReadiness::Initializing);
        }
        if self
            .accounts
            .app
            .legacy_incomplete_setup_requires_recovery(&account.label)?
        {
            return Ok(AccountSetupReadiness::RecoveryRequired);
        }
        let Some(state) = self
            .accounts
            .app
            .account_home()
            .account_setup_state(&account.label)?
        else {
            return Ok(AccountSetupReadiness::NetworkReady);
        };
        Ok(match state.phase {
            AccountSetupPhase::LocalStateCreated => AccountSetupReadiness::Initializing,
            AccountSetupPhase::LocalReady => AccountSetupReadiness::LocalReady,
            AccountSetupPhase::BootstrapPublicationStarted
            | AccountSetupPhase::BootstrapPublicationConfirmed
            | AccountSetupPhase::KeyPackagePublicationStarted
            | AccountSetupPhase::KeyPackagePublicationConfirmed => {
                AccountSetupReadiness::Publishing
            }
        })
    }

    async fn create_or_import_account_network_ready(
        &self,
        request: AccountSetupRequest,
    ) -> Result<AccountSetupResult, AppError> {
        self.accounts.create_or_import_account(request).await
    }

    pub async fn reset_incomplete_account_setup(
        &self,
        nsec: &str,
        acknowledge_possible_key_package_orphan: bool,
    ) -> Result<(), AppError> {
        self.accounts
            .reset_incomplete_account_setup(nsec, acknowledge_possible_key_package_orphan)
            .await
    }

    /// Consent-gated compatibility recovery followed by an immediate retry of
    /// the same setup request. Keeping both operations inside the runtime
    /// prevents a host crash from turning reset into a separate manual step.
    pub async fn recover_incomplete_account_setup(
        &self,
        mut request: AccountSetupRequest,
        acknowledge_possible_key_package_orphan: bool,
    ) -> Result<AccountSetupResult, AppError> {
        let nsec = request
            .import_nsec
            .as_deref()
            .ok_or(AppError::UnexpectedPrivateKey)?;
        // The reset removes the saved choice with the account.
        request.selected_relays_only |= self
            .accounts
            .remove_incomplete_account(nsec, acknowledge_possible_key_package_orphan)
            .await?;
        self.accounts.create_or_import_account(request).await
    }

    /// Wait until in-flight create/invite Welcome fanout has finished on every
    /// managed worker, while the relay plane is still live.
    pub async fn drain_in_flight_work(&self) -> Result<(), AppError> {
        self.accounts.drain_in_flight_work().await
    }

    #[cfg(test)]
    pub(crate) fn stall_shutdown_for_test(&self, phase: ShutdownTestPhase) -> ShutdownTestStall {
        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        *self
            .shutdown_test_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ShutdownTestHook {
            phase,
            entered: entered.clone(),
            release: release.clone(),
        });
        ShutdownTestStall { entered, release }
    }

    #[cfg(test)]
    pub(crate) fn set_shutdown_grace_wait_for_test(&self, wait: Duration) {
        *self
            .shutdown_grace_wait_for_test
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = wait;
    }

    fn shutdown_grace_wait(&self) -> Duration {
        #[cfg(test)]
        {
            return *self
                .shutdown_grace_wait_for_test
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        #[cfg(not(test))]
        {
            APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT
        }
    }

    #[cfg(test)]
    async fn stall_shutdown_phase_for_test(&self, phase: ShutdownTestPhase) {
        let hook = self
            .shutdown_test_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(hook) = hook.filter(|hook| hook.phase == phase) else {
            return;
        };
        hook.entered.add_permits(1);
        hook.release
            .acquire()
            .await
            .expect("shutdown test hook semaphore must stay open")
            .forget();
    }

    pub async fn shutdown(&self) {
        let started_at = Instant::now();
        self.shared.lifecycle().begin_shutdown();
        self.accounts
            .finish_nip46_adoptions(nip46::Nip46AdoptionScope::Runtime)
            .await;
        #[cfg(any(test, feature = "app-performance-telemetry"))]
        self.shared
            .local_submission_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.accounts.app.stop_emoji_set_installs();
        for task in self.accounts.app.abort_all_public_indexer_copies() {
            let _ = task.await;
        }
        self.shared.stop_relay_telemetry_exporter();
        #[cfg(test)]
        self.stall_shutdown_phase_for_test(ShutdownTestPhase::DirectorySync)
            .await;
        if let Some(directory_sync) = self.accounts.app.directory().take_sync_worker() {
            directory_sync.shutdown().await;
        }
        #[cfg(test)]
        self.stall_shutdown_phase_for_test(ShutdownTestPhase::InitialDirectorySync)
            .await;
        if let Some(initial_directory_sync) = self.initial_directory_sync.lock().await.take() {
            let _ = initial_directory_sync.await;
        }
        let accounts = async {
            #[cfg(test)]
            self.stall_shutdown_phase_for_test(ShutdownTestPhase::AccountWorkers)
                .await;
            self.accounts.shutdown().await;
        };
        let relay_plane = async {
            // Welcome waves publish through the relay plane: keep it up
            // until none counts or the shutdown bound passes (mdk#3466 L3).
            // A create's or invite's wave counts from before its host was
            // answered, so a shutdown begun from that answer waits for it.
            if let Some(deadline) = self.shared.lifecycle().welcome_wave_deadline() {
                self.accounts
                    .app
                    .inner
                    .welcome_waves_in_flight
                    .ended_by(deadline)
                    .await;
            }
            #[cfg(test)]
            self.stall_shutdown_phase_for_test(ShutdownTestPhase::RelayPlane)
                .await;
            self.shared.relay_plane.shutdown().await;
        };
        tokio::join!(accounts, relay_plane);
        #[cfg(test)]
        self.stall_shutdown_phase_for_test(ShutdownTestPhase::AuditTracker)
            .await;
        self.shared.shutdown_audit_log_tracker_uploader().await;
        #[cfg(test)]
        self.stall_shutdown_phase_for_test(ShutdownTestPhase::AccountOpens)
            .await;
        self.shared
            .lifecycle()
            .wait_for_account_opens_to_drain(
                APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT.saturating_sub(started_at.elapsed()),
            )
            .await;
        self.shared.observer.product().observe(
            crate::ProductFamily::Runtime,
            "shutdown",
            "success",
            crate::ProductUnit::Attempt,
            Some(started_at.elapsed()),
        );
        marmot_observability::wiring::seal_partial(self.shared.observer.product());
        self.shared.observer.product().flush().await;
        marmot_observability::wiring::revoke_memory(self.shared.observer.product());
        self.restart_product_worker();
        tracing::debug!(
            target: "marmot_app::runtime",
            method = "shutdown",
            elapsed_ms = started_at.elapsed().as_millis() as u64,
            "runtime shutdown completed",
        );
    }

    /// Stop admitting runtime work, settle NIP-46 adoption, close every SQLite
    /// database and release the root runtime lease, then drain graceful
    /// shutdown work. When this returns, nothing this process owns holds a file
    /// lock inside the Marmot root.
    ///
    /// This is the operation a host needs before its process can be suspended.
    /// [`Self::shutdown`] alone is not enough: it stops workers but takes
    /// `&self`, so it cannot drop anything. Each account has two connections
    /// to `session.sqlite`, the app's cached one and the one its engine opened,
    /// and each lives behind `Arc`s shared with the OpenMLS adapter and its
    /// other users. A WAL connection holds a lock on its `-shm` sidecar for its
    /// entire lifetime, so "the workers stopped" and "the store is unlocked"
    /// are different facts, and only the second one keeps an iOS app alive
    /// across suspension (`0xdead10cc`, raised for holding a lock in a shared
    /// App Group container).
    ///
    /// Ordering is the point of this method: the lifecycle stop latch closes
    /// admission first. NIP-46 network waits are interrupted and local credential
    /// mutations settle before storage closes. Closure takes priority over graceful
    /// draining. This is deliberately different from [`Self::shutdown`]. A
    /// host suspension deadline cannot safely sit behind directory, worker,
    /// relay, or audit cleanup that may be awaiting network or task progress.
    /// Storage closure closes every connection, the engines' included, while a
    /// worker or an account open may still hold one. SQLite completes the
    /// statement holding a connection guard and rolls an uncommitted
    /// transaction back on close; later work sees `Closed` and cannot reopen
    /// storage.
    ///
    /// Welcome waves still publishing, or about to after their create or
    /// invite answered, keep the relay plane up in the graceful
    /// phase, until none counts or `WELCOME_WAVE_SHUTDOWN_WAIT` after shutdown
    /// began (mdk#3466 L3), so the close never waits for them. A wave that
    /// settles there meets closed storage: a Welcome it delivered stays owed,
    /// and the next start sends it once more. A recipient who already joined
    /// drops that duplicate.
    ///
    /// **Terminal.** This runtime and the [`MarmotApp`] it came from are done:
    /// every later database access fails with
    /// [`StorageError::Closed`][cgka_traits::storage::StorageError::Closed]
    /// rather than reopening, because reopening would re-lock the container the
    /// host has just been told is clear. Build a fresh `MarmotApp` and runtime
    /// to use the root again — which is what a foregrounding app does anyway.
    ///
    /// Safe to call twice, safe to call concurrently, and safe to call with or
    /// without a preceding [`Self::shutdown`]. The terminal operation runs in a
    /// runtime-owned task, so cancelling the caller (including a host-side FFI
    /// future) cannot cancel storage closure. Graceful draining is bounded by
    /// `APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT`; the close itself waits only for an
    /// already-admitted database open or SQLite statement.
    pub async fn shutdown_and_close(&self) -> Result<(), AppError> {
        let runtime = self.clone();
        tokio::spawn(async move { runtime.run_terminal_shutdown_and_close().await })
            .await
            .map_err(|err| {
                AppError::BlockingTask(format!("terminal shutdown task failed: {err}"))
            })?
    }

    async fn run_terminal_shutdown_and_close(self) -> Result<(), AppError> {
        self.shared.lifecycle().begin_shutdown();
        // Finish Native local rollback before storage and its root lease close.
        self.accounts
            .finish_nip46_adoptions(nip46::Nip46AdoptionScope::App)
            .await;
        #[cfg(any(test, feature = "app-performance-telemetry"))]
        self.shared
            .local_submission_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        let indexer_copies = self.accounts.app.abort_all_public_indexer_copies();
        #[cfg(test)]
        self.stall_shutdown_phase_for_test(ShutdownTestPhase::StorageClose)
            .await;

        // Close first. Every graceful subsystem is allowed to retain `MarmotApp`
        // clones after its deadline, but terminal storage closure makes those
        // clones inert and releases the suspension-sensitive root lease.
        let app = self.accounts.app.clone();
        let close_observation = self.shared.observer.product().begin(
            crate::ProductFamily::Storage,
            "close",
            crate::ProductUnit::Attempt,
        );
        let close_result = blocking_app_task(move || app.close_storage()).await;
        for task in indexer_copies {
            let _ = task.await;
        }
        if let Some(observation) = close_observation {
            observation.finish(if close_result.is_ok() {
                "success"
            } else {
                "failure"
            });
        }

        marmot_observability::wiring::seal_partial(self.shared.observer.product());
        self.shared.observer.product().flush().await;
        marmot_observability::wiring::revoke_memory(self.shared.observer.product());
        self.restart_product_worker();
        let graceful_wait = self.shutdown_grace_wait();
        if timeout(graceful_wait, self.shutdown()).await.is_err() {
            tracing::warn!(
                target: "marmot_app::runtime",
                method = "shutdown_and_close",
                graceful_wait_ms = graceful_wait.as_millis() as u64,
                "graceful runtime shutdown exceeded its budget after storage was closed",
            );
        }
        close_result
    }

    /// Whether this runtime's storage has been closed by
    /// [`Self::shutdown_and_close`].
    #[must_use]
    pub fn storage_is_closed(&self) -> bool {
        self.accounts.app.storage_is_closed()
    }

    #[cfg(test)]
    pub(crate) fn generated_setup_fenced_for_test(&self, account_id: &str) -> bool {
        self.setup.generated_setup_fenced_for_test(account_id)
    }
}

/// Aggregate result of one [`MarmotAppRuntime::catch_up_accounts_reporting`]
/// pass. Privacy-safe: counts only, no account/group identifiers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CatchUpAccountsSummary {
    /// Number of running account workers that received a catch-up command.
    pub accounts_considered: usize,
    /// Monotonically increasing identifier assigned after every running account
    /// worker answered this pass (mdk#3863). The opt-in notification stream can
    /// report [`crate::NotificationSubscriptionEvent::DrainedThrough`] for this ID.
    pub catch_up_id: u64,
}

fn is_transient_account_catch_up_error(error: &AppError) -> bool {
    match error {
        AppError::AccountCatchUp(failure) => {
            let classification = failure.classification();
            matches!(
                classification.failure_stage,
                SyncFailureStage::TransportActivation
                    | SyncFailureStage::GroupSubscriptionSync
                    | SyncFailureStage::RelayReceive
            ) && !matches!(
                classification.error_class,
                SyncErrorClass::Protocol
                    | SyncErrorClass::Crypto
                    | SyncErrorClass::Storage
                    | SyncErrorClass::Cancelled
            )
        }
        _ => false,
    }
}

async fn run_account_catch_up_pass(
    commands: Vec<WorkerCommands>,
    response_wait: Duration,
    earliest_start_seq: &mut Option<u64>,
) -> Vec<(WorkerCommands, Result<(), AppError>)> {
    let mut responses = Vec::with_capacity(commands.len());
    let mut outcomes = Vec::with_capacity(commands.len());
    for command in commands {
        let (respond, response) = oneshot::channel();
        if command
            .send(AccountWorkerCommand::CatchUp { respond })
            .await
            .is_err()
        {
            outcomes.push((command, Err(AppError::TransportClosed)));
        } else {
            responses.push((command, response));
        }
    }
    for (command, response) in responses {
        let outcome = match timeout(response_wait, response).await {
            Ok(Ok(outcome)) => {
                // A failed attempt can also have published a partial result.
                *earliest_start_seq = Some(
                    earliest_start_seq
                        .unwrap_or(outcome.start_seq)
                        .min(outcome.start_seq),
                );
                outcome.result.map_err(AppError::AccountCatchUp)
            }
            Ok(Err(_)) => Err(AppError::TransportClosed),
            Err(_) => Err(AppError::AccountCatchUp(AccountCatchUpFailure::new(
                "account worker catch-up timed out".into(),
                SyncFailureClassification::new(
                    SyncFailureStage::AccountWorker,
                    SyncErrorClass::Timeout,
                ),
            ))),
        };
        outcomes.push((command, outcome));
    }
    outcomes
}

async fn catch_up_account_commands_with_retry(
    commands: Vec<WorkerCommands>,
    response_wait: Duration,
    retry_delays: &[Duration],
) -> Result<Option<u64>, AppError> {
    let mut pending_commands = commands;
    let mut retry_delays = retry_delays.iter();
    let mut earliest_start_seq = None;
    let mut first_terminal_error = None;

    loop {
        let outcomes =
            run_account_catch_up_pass(pending_commands, response_wait, &mut earliest_start_seq)
                .await;
        let mut retry_commands = Vec::new();
        let mut first_retryable_error = None;
        for (command, outcome) in outcomes {
            let Err(error) = outcome else {
                continue;
            };
            if is_transient_account_catch_up_error(&error) {
                retry_commands.push(command);
                if first_retryable_error.is_none() {
                    first_retryable_error = Some(error);
                }
            } else if first_terminal_error.is_none() {
                first_terminal_error = Some(error);
            }
        }

        if retry_commands.is_empty() {
            return first_terminal_error.map_or(Ok(earliest_start_seq), Err);
        }
        let Some(retry_delay) = retry_delays.next() else {
            return Err(first_terminal_error
                .or(first_retryable_error)
                .expect("retry commands always carry an error"));
        };
        tracing::debug!(
            target: "marmot_app::runtime",
            method = "catch_up_accounts",
            retry_accounts = retry_commands.len(),
            retry_delay_ms = retry_delay.as_millis() as u64,
            "retrying transient account catch-up failures",
        );
        sleep(*retry_delay).await;
        pending_commands = retry_commands;
    }
}

impl MarmotApp {
    fn onboarding_transaction(&self, id: &str) -> Arc<Mutex<()>> {
        let mut locks = self
            .inner
            .onboarding_transactions
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(id).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(id.to_owned(), Arc::downgrade(&lock));
        lock
    }
}

// Account setup reaches the workers only through this surface. The worker
// transaction is a tokio `Mutex` and not reentrant, so every call keeps the lock
// state it had when onboarding lived on this type, and each says which it is:
// - takes the worker transaction: `lock_worker_transaction`,
//   `reconcile_for_account`, `retry_and_reconcile_for_account`,
//   `reset_startup_retry`;
// - assumes its caller holds it: `clear_startup_retry`,
//   `reconcile_locked_report_for`, `set_account_tearing_down`,
//   `take_worker_locked`.
// A worker setup takes out of the map is reaped through setup's own cancellation
// registry, which shutdown's second phase joins, never through `worker_reapers`.
impl AccountManager {
    /// Takes the worker transaction and hands back its guard.
    async fn lock_worker_transaction(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.worker_transactions.lock().await
    }

    /// Assumes the worker transaction is held. Takes the account's worker out
    /// of the map and hands it back; the caller registers its reap before any
    /// await.
    async fn take_worker_locked(&self, account_id: &str) -> Option<ManagedAccountWorker> {
        self.workers.lock().await.remove(account_id)
    }

    /// Setup's durable records, which hold the worker gate. Reading them never
    /// touches setup's in-memory state.
    fn setup_records(&self) -> onboarding::SetupRecords<'_> {
        onboarding::SetupRecords::new(&self.app)
    }

    /// Account setup paired with this manager, for unit tests that reach
    /// setup's private helpers. Hosts use `MarmotAppRuntime::account_setup`.
    #[cfg(test)]
    pub(crate) fn account_setup(&self) -> onboarding::AccountSetup<'_> {
        onboarding::AccountSetup::new(&self.setup, self)
    }

    #[cfg(test)]
    pub(crate) async fn onboarding_worker_tracked(&self, account_id: &str) -> bool {
        self.workers.lock().await.contains_key(account_id)
    }
}

impl AccountManager {
    fn new(
        app: MarmotApp,
        events: RuntimeEventSender,
        shared: RuntimeSharedServices,
        setup: onboarding::SetupState,
    ) -> Self {
        Self {
            app,
            events,
            shared,
            workers: Arc::new(Mutex::new(HashMap::new())),
            worker_reapers: Arc::new(StdMutex::new(Vec::new())),
            tearing_down: Arc::new(StdMutex::new(HashSet::new())),
            worker_transactions: Arc::new(Mutex::new(())),
            startup_retries: Arc::new(StdMutex::new(
                worker_startup::WorkerStartupRetries::default(),
            )),
            setup,
            #[cfg(test)]
            reconcile_invocations: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            invite_catch_up_tasks: Arc::new(StdMutex::new(InviteCatchUpTasks {
                accepting: true,
                handles: Vec::new(),
            })),
            nip46_adoption_owner: Arc::new(()),
        }
    }

    /// Attach a broadcast receiver and read `(last_completed, last_started)`
    /// under the same guard that serializes catch-up start and marker
    /// publication. Any pass already completed (`<= last_completed`) or already
    /// in flight (`<= last_started`) when the receiver attached may have
    /// published candidates before attachment, so the subscription withholds
    /// its `DrainedThrough` marker; passes that start after attachment are
    /// reported normally.
    fn subscribe_notifications_with_catch_up_baseline(
        &self,
    ) -> (broadcast::Receiver<NotificationInput>, u64, u64) {
        self.shared
            .catch_up_sequence
            .subscribe_with_baseline(&self.events.notification_events)
    }

    pub(crate) fn catch_up_sequence_tracker(&self) -> CatchUpSequenceTracker {
        self.shared.catch_up_sequence.clone()
    }

    fn publish_catch_up_completed_for(&self, start_seq: u64) -> u64 {
        self.shared
            .catch_up_sequence
            .publish_completed(&self.events, start_seq)
    }

    #[cfg(test)]
    pub(crate) fn begin_catch_up_pass_for_test(&self) -> u64 {
        self.shared.catch_up_sequence.begin_pass()
    }

    #[cfg(test)]
    pub(crate) fn publish_catch_up_completed_for_test(&self, start_seq: u64) -> u64 {
        self.publish_catch_up_completed_for(start_seq)
    }

    #[cfg(test)]
    pub(crate) fn publish_catch_up_completed(&self) -> u64 {
        let start_seq = self.shared.catch_up_sequence.begin_pass();
        self.publish_catch_up_completed_for(start_seq)
    }

    #[cfg(test)]
    pub(crate) fn set_inventory_snapshot_between_reads_for_test(
        &self,
        hook: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    ) {
        self.app.set_inventory_snapshot_between_reads_for_test(hook);
    }

    #[cfg(test)]
    pub(crate) fn app_for_test(&self) -> &crate::MarmotApp {
        &self.app
    }

    /// Called with the worker transaction held, which reconcile reads the marks
    /// under.
    fn set_account_tearing_down(&self, account_id_hex: &str, tearing_down: bool) {
        let mut accounts = self
            .tearing_down
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if tearing_down {
            accounts.insert(account_id_hex.to_owned());
        } else {
            accounts.remove(account_id_hex);
        }
        drop(accounts);
        self.app.inner.presentation_signals.catalog_changed();
    }

    fn account_is_tearing_down(&self, account_id_hex: &str) -> bool {
        self.tearing_down
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(account_id_hex)
    }

    async fn lock_worker_transaction_measured(&self) -> tokio::sync::MutexGuard<'_, ()> {
        let lock_wait = self
            .shared
            .observer
            .performance()
            .observe(RuntimeOp::LifecycleLockWait);
        let guard = self.lock_worker_transaction().await;
        lock_wait.finish(TelemetryOutcome::Success);
        guard
    }

    async fn remove_and_reap_worker_locked(&self, account_id: &str) -> Result<(), AppError> {
        if let Some(worker) = self.take_worker_locked(account_id).await {
            self.reap_removed_worker(account_id, worker).await?;
        }
        Ok(())
    }

    async fn reap_removed_worker(
        &self,
        account_id: &str,
        worker: ManagedAccountWorker,
    ) -> Result<(), AppError> {
        self.register_worker_reapers([(account_id.to_owned(), worker)]);
        self.ensure_worker_reaped(account_id).await
    }

    async fn shutdown_workers_for_account_ids(&self, account_ids: &[String]) {
        let workers = {
            let mut workers = self.workers.lock().await;
            account_ids
                .iter()
                .filter_map(|account_id| {
                    workers
                        .remove(account_id)
                        .map(|worker| (account_id.clone(), worker))
                })
                .collect::<Vec<_>>()
        };
        self.register_worker_reapers(workers);
        let _ = self.finish_worker_reapers().await;
    }

    fn register_worker_reapers(
        &self,
        workers: impl IntoIterator<Item = (String, ManagedAccountWorker)>,
    ) {
        // Register cleanup synchronously after removing workers from the map.
        // There must be no cancellation point that loses the owning handle.
        {
            let mut reapers = self
                .worker_reapers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for (account_id, worker) in workers {
                let relay_plane = self.shared.relay_plane().clone();
                let retired_account = account_id.clone();
                reapers.push(TrackedWorkerReaper {
                    account_id,
                    handle: Arc::new(Mutex::new(tokio::spawn(async move {
                        worker.shutdown().await;
                        let member = MemberId::new(hex::decode(retired_account)?);
                        relay_plane.deactivate_account_context(&member).await?;
                        Ok(())
                    }))),
                });
            }
        }
    }

    async fn finish_worker_reapers(&self) -> HashSet<String> {
        // Observe unrelated cleanup without making it hold the global worker
        // transaction. An unfinished reaper still fences its own account.
        let reapers = self
            .worker_reapers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        for reaper in reapers {
            let mut handle = reaper.handle.lock().await;
            let completed = handle.is_finished();
            if completed && let Ok(Err(error)) = (&mut *handle).await {
                tracing::warn!(
                    target: "marmot_app::runtime",
                    method = "finish_worker_reapers",
                    error_kind = error.privacy_safe_kind(),
                    "account transport retirement failed",
                );
            }
            drop(handle);
            if completed {
                self.worker_reapers
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .retain(|tracked| !Arc::ptr_eq(&tracked.handle, &reaper.handle));
            }
        }
        self.worker_reapers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .map(|reaper| reaper.account_id.clone())
            .collect()
    }

    async fn ensure_worker_reaped(&self, account_id: &str) -> Result<(), AppError> {
        // The worker gets five seconds to stop gracefully, then aborts and
        // releases its session guard. Give that abort a separate five-second
        // margin, while keeping a truly uncooperative task fenced and tracked.
        let deadline =
            tokio::time::Instant::now() + APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT.saturating_mul(2);
        let reapers = self
            .worker_reapers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter(|reaper| reaper.account_id == account_id)
            .cloned()
            .collect::<Vec<_>>();
        for reaper in reapers {
            let mut handle = reaper.handle.lock().await;
            let result = tokio::time::timeout_at(deadline, &mut *handle)
                .await
                .map_err(|_| {
                    AppError::BlockingTask("account worker cleanup still in progress".into())
                })?;
            drop(handle);
            self.worker_reapers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .retain(|tracked| !Arc::ptr_eq(&tracked.handle, &reaper.handle));
            result
                .map_err(|_| AppError::BlockingTask("account worker cleanup failed".into()))??;
        }
        Ok(())
    }

    /// Wait until every blocking `runtime_local_client` open for `account_id`
    /// has finished and dropped any uncollected `OpenedAccount` before
    /// teardown evicts caches or removes on-disk state (mdk#3801).
    async fn ensure_account_opens_drained(&self, account_id: &str) -> Result<(), AppError> {
        if self
            .shared
            .lifecycle()
            .wait_for_account_opens_for_account_to_drain(
                account_id,
                APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT,
            )
            .await
        {
            Ok(())
        } else {
            Err(AppError::BlockingTask(
                "account open still in progress".into(),
            ))
        }
    }

    async fn finish_worker_reapers_unbounded(&self) {
        loop {
            let reaper = self
                .worker_reapers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .first()
                .cloned();
            let Some(reaper) = reaper else { break };
            let mut handle = reaper.handle.lock().await;
            if let Ok(Err(error)) = (&mut *handle).await {
                tracing::warn!(
                    target: "marmot_app::runtime",
                    method = "finish_worker_reapers_unbounded",
                    error_kind = error.privacy_safe_kind(),
                    "account transport retirement failed",
                );
            }
            drop(handle);
            self.worker_reapers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .retain(|tracked| !Arc::ptr_eq(&tracked.handle, &reaper.handle));
        }
    }

    pub fn managed_accounts(&self) -> Result<Vec<ManagedAccount>, AppError> {
        let running = self
            .workers
            .try_lock()
            .ok()
            .map(|workers| workers.keys().cloned().collect::<HashSet<_>>())
            .unwrap_or_default();
        Ok(self
            .app
            .account_home()
            .accounts()?
            .into_iter()
            .filter(|account| account.can_sign())
            .map(|account| ManagedAccount {
                running: running.contains(&account.account_id_hex),
                label: account.label,
                account_id_hex: account.account_id_hex,
                local_signing: account.local_signing,
                external_signing: account.external_signing,
                signed_out: account.signed_out,
                unlinked: account.unlinked,
            })
            .collect())
    }

    pub fn resolve(&self, account_ref: &str) -> Result<AccountSummary, AppError> {
        Ok(self.app.account_home().account(account_ref)?)
    }

    fn resolve_original(&self, expected: &AccountSummary) -> Result<AccountSummary, AppError> {
        let account = self.app.account_home().account(&expected.label)?;
        if account.account_id_hex != expected.account_id_hex {
            return Err(AccountHomeError::UnknownAccount(expected.account_id_hex.clone()).into());
        }
        Ok(account)
    }

    fn schedule_audit_log_tracker_update(&self, trigger: &'static str) {
        self.shared.schedule_audit_log_tracker_update(trigger);
    }

    async fn lock_nip46_removal(
        &self,
        gate: Arc<Mutex<()>>,
        account_id: &str,
    ) -> Nip46RemovalGuard {
        let user = PublicKey::from_hex(account_id).ok();
        let acquisition = gate.lock_owned();
        tokio::pin!(acquisition);
        let ready = {
            let mut adoptions = self
                .app
                .inner
                .nip46_adoptions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // Queue before releasing admission: later adoptions must wait behind teardown.
            let ready = futures::FutureExt::now_or_never(acquisition.as_mut());
            for adoption in &adoptions.active {
                if Some(adoption.user) == user {
                    adoption.session.cancel();
                }
            }
            if ready.is_some() {
                *adoptions.removing.entry(account_id.to_owned()).or_default() += 1;
            }
            ready
        };
        let transaction = match ready {
            Some(guard) => guard,
            None => {
                let guard = acquisition.await;
                let mut adoptions = self
                    .app
                    .inner
                    .nip46_adoptions
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                *adoptions.removing.entry(account_id.to_owned()).or_default() += 1;
                guard
            }
        };
        Nip46RemovalGuard {
            _transaction: transaction,
            adoptions: Arc::clone(&self.app.inner.nip46_adoptions),
            account_id: account_id.to_owned(),
        }
    }

    pub async fn remove_account(&self, account_ref: &str) -> Result<(), AppError> {
        let account = self.app.account_home().account(account_ref)?;
        self.finish_nip46_account(&account).await;
        let fences = AccountLifecycleFences::acquire_for_removal(self, &account).await?;
        self.remove_account_with_fences(&account, fences).await
    }

    // Wipe already owns the account's foreground fence before its network
    // stages. Reuse it rather than taking that non-reentrant transaction again.
    async fn remove_account_fenced(
        &self,
        expected: &AccountSummary,
        fence: &onboarding::GeneratedTeardownFence,
    ) -> Result<(), AppError> {
        let fences =
            AccountLifecycleFences::acquire_for_removal_with_teardown(self, expected, fence)
                .await?;
        self.remove_account_with_fences(expected, fences).await
    }

    async fn remove_account_with_fences(
        &self,
        expected: &AccountSummary,
        _fences: AccountLifecycleFences<'_>,
    ) -> Result<(), AppError> {
        let _worker_transaction = self.lock_worker_transaction_measured().await;
        self.shared.lifecycle().ensure_running()?;
        let account = self.resolve_original(expected)?;
        for task in self
            .app
            .abort_public_indexer_copies_for_account(&account.account_id_hex)
        {
            let _ = task.await;
        }
        let audit_export = self.app.inner.audit_export_lifecycle.clone();
        let account_id = account.account_id_hex.clone();
        let _audit_export_mutation =
            blocking_app_task(move || Ok(audit_export.mutate_account(&account_id))).await?;
        self.ensure_worker_reaped(&account.account_id_hex).await?;
        let _teardown = AccountTeardownGuard::new(self, account.account_id_hex.clone());
        async {
            self.shared
                .attachment_permissions
                .forget_account(&account.account_id_hex);
            self.shared.attachment_cancellations.send_modify(|_| {});
            self.remove_and_reap_worker_locked(&account.account_id_hex)
                .await?;
            self.ensure_account_opens_drained(&account.account_id_hex)
                .await?;
            // Evict every in-memory handle and warm flag for this label BEFORE
            // the account directory is deleted. Otherwise the cached account
            // storage connection (and directory cache) keeps pointing at the
            // unlinked inode and a later re-import silently splits writes
            // across a stale handle.
            {
                // A committed removal and observation cancellation cannot be
                // overtaken by an already-owned local admission. No network
                // or async cleanup runs while this account gate is held.
                let gate = self.shared.local_submission_gate(&account.account_id_hex);
                let _admission = gate.lock().await;
                self.erase_nip46_session(&account.label, Nip46Removal::Recorded)?;
                self.app.drop_account_caches(&account.label);
                self.app
                    .remove_account_key_package_artifacts(&account.label)?;
                let removed = self.app.account_home().remove_account(&account.label);
                if removed.is_ok()
                    || matches!(
                        self.app.account_home().account(&account.label),
                        Err(AccountHomeError::UnknownAccount(_))
                    )
                {
                    // Secret cleanup may fail after the live-directory rename.
                    // Cancel only a confirmed removal, including that case;
                    // pre-commit and ambiguous failures retain live-row timing.
                    #[cfg(any(test, feature = "app-performance-telemetry"))]
                    self.shared
                        .local_submission_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .cancel_account(&account.account_id_hex);
                    // Nor does a removed account keep its publish stop, so a
                    // new link under this id publishes.
                    self.app
                        .forget_unlinked_publish_stop(&account.account_id_hex);
                }
                removed?;
            }
            for task in self
                .app
                .abort_public_indexer_copies_for_account(&account.account_id_hex)
            {
                let _ = task.await;
            }
            self.clear_startup_retry(&account.account_id_hex);
            // The account no longer exists on this device, so the host callback
            // handle it registered must not outlive it. This runs only after
            // the removal commit point: a removal that failed leaves the
            // account live, and a live external-signer account still needs its
            // signer to reconcile.
            self.app.forget_external_signer(&account.account_id_hex);
            self.setup.account_removed(&account.account_id_hex);
            Ok(())
        }
        .await
    }

    /// Pure metadata/keychain preflight that never opens `account_storage`, so
    /// a concurrent `remove_account` that already evicted caches cannot have
    /// its stale database connection repopulated before the directory rename
    /// (mdk#3801).
    fn validate_incomplete_account_setup_reset_preflight(
        &self,
        account_id: &str,
        account: &AccountSummary,
    ) -> Result<(), AppError> {
        if !account.local_signing
            || self
                .app
                .account_home()
                .load_signing_keys(&account.label)?
                .public_key()
                .to_hex()
                != account_id
        {
            return Err(AppError::IdentityKeyMismatch);
        }
        if self
            .app
            .account_home()
            .account_setup_state(&account.label)?
            .is_some()
        {
            return Err(AppError::AccountSetupRetryRequired);
        }
        if !self
            .app
            .key_package_cutover_replacement_pending(&account.label)
        {
            return Err(AppError::AccountSetupResetNotApplicable);
        }
        if self.app.key_package_record_path(&account.label).exists() {
            return Err(AppError::AccountSetupKeyPackageRecoveryAvailable);
        }
        Ok(())
    }

    /// Storage-backed reset validation, called strictly under
    /// `AccountLifecycleFences` and `worker_transactions` (mdk#3801).
    fn validate_incomplete_account_setup_reset_storage(
        &self,
        account: &AccountSummary,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&account.label)?;
        if storage
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
            .is_some()
            || !storage.stored_key_package_bundles()?.is_empty()
        {
            return Err(AppError::AccountSetupKeyPackageRecoveryAvailable);
        }
        Ok(())
    }

    /// Explicit recovery for an account created before durable setup journals.
    ///
    /// This is intentionally not automatic: without a lifecycle/legacy slot,
    /// local files cannot prove that an old KeyPackage was never exposed. The
    /// caller must present the matching nsec and explicitly acknowledge that
    /// resetting can orphan such an unknown publication. The credential is
    /// retained so the next `create_or_import_account` reuses it rather than
    /// creating a duplicate keychain entry.
    pub async fn reset_incomplete_account_setup(
        &self,
        nsec: &str,
        acknowledge_possible_key_package_orphan: bool,
    ) -> Result<(), AppError> {
        self.remove_incomplete_account(nsec, acknowledge_possible_key_package_orphan)
            .await
            .map(|_| ())
    }

    /// Returns whether the removed account was restricted to its selected relays.
    async fn remove_incomplete_account(
        &self,
        nsec: &str,
        acknowledge_possible_key_package_orphan: bool,
    ) -> Result<bool, AppError> {
        self.shared.lifecycle().ensure_running()?;
        if !acknowledge_possible_key_package_orphan {
            return Err(AppError::AccountSetupRecoveryRequired);
        }
        let account_id = AccountHome::account_id_for_secret(nsec)?;
        let expected = self.app.account_home().account(&account_id)?;
        // Validate read-only non-DB preconditions before fencing generated
        // setup or report admission so rejected calls never disturb a live
        // account and never repopulate evicted storage caches.
        self.validate_incomplete_account_setup_reset_preflight(&account_id, &expected)?;
        self.finish_nip46_account(&expected).await;
        let _fences = AccountLifecycleFences::acquire_for_reset(self, &expected).await?;
        let _worker_transaction = self.lock_worker_transaction_measured().await;
        self.shared.lifecycle().ensure_running()?;
        let account = self.resolve_original(&expected)?;
        self.validate_incomplete_account_setup_reset_preflight(&account_id, &account)?;
        self.validate_incomplete_account_setup_reset_storage(&account)?;

        self.ensure_worker_reaped(&account.account_id_hex).await?;

        let _teardown = AccountTeardownGuard::new(self, account.account_id_hex.clone());
        async {
            if let Some(worker) = self.workers.lock().await.remove(&account.account_id_hex) {
                self.reap_removed_worker(&account.account_id_hex, worker)
                    .await?;
            }
            self.ensure_account_opens_drained(&account.account_id_hex)
                .await?;
            {
                let gate = self.shared.local_submission_gate(&account.account_id_hex);
                let _admission = gate.lock().await;
                self.app.drop_account_caches(&account.label);
                self.app
                    .remove_account_key_package_artifacts(&account.label)?;
                let removed = self
                    .app
                    .account_home()
                    .reset_incomplete_setup_preserving_credential(&account.label);
                #[cfg(any(test, feature = "app-performance-telemetry"))]
                if removed.is_ok()
                    || matches!(
                        self.app.account_home().account(&account.label),
                        Err(AccountHomeError::UnknownAccount(_))
                    )
                {
                    self.shared
                        .local_submission_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .cancel_account(&account.account_id_hex);
                }
                Ok(removed?)
            }
        }
        .await
    }

    /// Fence `account_ref`'s moderation reports for a teardown. An unknown
    /// account has none; the teardown reports that itself.
    async fn fence_moderation_reports(
        &self,
        account_ref: &str,
    ) -> (
        Option<crate::moderation_reports::ModerationReportFence>,
        Result<(), AppError>,
    ) {
        let Ok(account) = self.app.account_home().account(account_ref) else {
            return (None, Ok(()));
        };
        let (fence, purged) = self.app.fence_moderation_reports(&account.label).await;
        (Some(fence), purged.map(|_| ()))
    }

    async fn close_moderation_report_admission(
        &self,
        account_ref: &str,
    ) -> Option<crate::moderation_reports::ModerationReportFence> {
        let Ok(account) = self.app.account_home().account(account_ref) else {
            return None;
        };
        Some(
            self.app
                .close_moderation_report_admission(&account.label)
                .await,
        )
    }

    /// Stop `account_ref`'s generated setup for a teardown, before the
    /// worker transaction: no background attempt is in flight once this
    /// returns, and none starts while the fence is held. Only an account
    /// known to be unknown goes unfenced; the teardown reports that itself.
    /// Any other lookup failure fails the teardown rather than letting it
    /// run beside an attempt.
    async fn fence_generated_setup(
        &self,
        account_ref: &str,
    ) -> Result<Option<onboarding::GeneratedSetupFence>, AppError> {
        let account = match self.app.account_home().account(account_ref) {
            Ok(account) => account,
            Err(AccountHomeError::UnknownAccount(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(Some(
            self.setup
                .fence_generated_setup(&account.account_id_hex)
                .await,
        ))
    }

    /// Persist sign-out, stop the account worker and evict its caches without
    /// removing its account directory. Reconciliation cannot restart the
    /// worker until explicit sign-in clears the durable marker, even if
    /// cleanup is cancelled or returns an error.
    pub async fn deactivate_account(&self, account_ref: &str) -> Result<(), AppError> {
        self.deactivate_account_marking(account_ref, false).await?
    }

    /// The outer result covers persisting sign-out intent; the inner result
    /// covers cleanup after the write. When `unlinked` (D67), the same write
    /// records both flags.
    async fn deactivate_account_marking(
        &self,
        account_ref: &str,
        unlinked: bool,
    ) -> Result<Result<(), AppError>, AppError> {
        let account = self.resolve(account_ref)?;
        self.finish_nip46_account(&account).await;
        // Acquire teardown fences in the same canonical order as removal
        // (generated setup before moderation reports, both before
        // `worker_transactions`). A failed report purge does not stop the
        // sign-out, but it is reported: reports left on disk would be retried
        // at the next sign-in.
        let (_fences, report_purge) =
            AccountLifecycleFences::acquire_for_deactivation(self, account_ref).await?;
        let _worker_transaction = self.lock_worker_transaction_measured().await;
        self.shared.lifecycle().ensure_running()?;
        let account = self.resolve_original(&account)?;

        // Hold the worker map lock so the write and handoff to the reaper
        // cannot be interrupted. If the write fails, leave the worker alone.
        let mut workers = self.workers.lock().await;
        let home = self.app.account_home();
        if unlinked {
            home.mark_account_unlinked(&account.label)?;
            self.app
                .stop_unlinked_account_publishing(&account.account_id_hex);
        } else {
            home.set_account_signed_out(&account.label, true)?;
        }
        let _teardown = AccountTeardownGuard::new(self, account.account_id_hex.clone());
        let worker = workers.remove(&account.account_id_hex);
        drop(workers);
        if let Some(worker) = worker {
            self.register_worker_reapers([(account.account_id_hex.clone(), worker)]);
        }

        let cleanup = async {
            self.ensure_worker_reaped(&account.account_id_hex).await?;
            self.ensure_account_opens_drained(&account.account_id_hex)
                .await?;
            self.erase_nip46_session(&account.label, Nip46Removal::Recorded)?;
            self.clear_startup_retry(&account.account_id_hex);
            self.shared
                .attachment_permissions
                .forget_account(&account.account_id_hex);
            self.shared.attachment_cancellations.send_modify(|_| {});
            self.app.drop_account_caches(&account.label);
            report_purge
        }
        .await;
        Ok(cleanup)
    }

    /// Deactivate the account once its worker reports that the device group
    /// unlinked this device, then tell hosts. The worker stopped and tried to
    /// mark the account unlinked; deactivation reaps it, makes the mark again
    /// as it signs the account out, so a failed mark never leaves a plain
    /// sign-out, and drops what the account holds in memory. Hosts hear
    /// `DeviceUnlinked` only after that, so a host that wipes the account and
    /// signs in again on hearing it never races this deactivation into the
    /// new record. A worker that ends any other way drops the sender, and
    /// this task ends with it.
    fn deactivate_when_unlinked(
        &self,
        account_id_hex: String,
        account_label: String,
        unlinked: oneshot::Receiver<()>,
    ) {
        let accounts = self.clone();
        tokio::spawn(async move {
            if unlinked.await.is_err() {
                return;
            }
            if let Err(error) = accounts
                .deactivate_account_marking(&account_label, true)
                .await
                .and_then(std::convert::identity)
            {
                tracing::warn!(
                    target: "marmot_app::runtime",
                    method = "deactivate_when_unlinked",
                    error_kind = error.privacy_safe_kind(),
                    "could not deactivate an unlinked account; its next start stops it again"
                );
            }
            let _ = accounts.events.send(MarmotAppEvent::DeviceUnlinked {
                account_id_hex,
                account_label,
            });
        });
    }

    async fn restore_signed_out_after_key_package_failure(&self, account_ref: &str) {
        if let Err(error) = self.deactivate_account(account_ref).await {
            tracing::warn!(
                target: "marmot_app::runtime",
                method = "restore_signed_out_after_key_package_failure",
                error_kind = error.privacy_safe_kind(),
                "failed to restore signed-out state after key package publication failure"
            );
        }
    }

    /// Explicitly re-activate a reversibly signed-out local account.
    pub async fn sign_in_account(&self, account_ref: &str) -> Result<ManagedAccount, AppError> {
        let account = self.resolve(account_ref)?;
        let gate = self.app.onboarding_transaction(&account.account_id_hex);
        let _transaction = gate.lock().await;
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Account,
            "login",
            crate::ProductUnit::Action,
        );
        let work = async move {
            let _worker_transaction = self.lock_worker_transaction_measured().await;
            self.shared.lifecycle().ensure_running()?;
            let account = self
                .app
                .account_home()
                .set_account_signed_out(account_ref, false)?;
            self.clear_startup_retry(&account.account_id_hex);
            self.reconcile_locked_report_for(Some(&account.account_id_hex))
                .await?
                .for_account(&account.account_id_hex)?;
            let running = self
                .workers
                .lock()
                .await
                .contains_key(&account.account_id_hex);
            Ok(ManagedAccount {
                label: account.label,
                account_id_hex: account.account_id_hex,
                local_signing: account.local_signing,
                external_signing: account.external_signing,
                signed_out: account.signed_out,
                running,
                unlinked: account.unlinked,
            })
        };
        observed
            .run_async(work, marmot_observability::success_or_failure)
            .await
    }

    pub async fn reconcile(&self) -> Result<(), AppError> {
        #[cfg(test)]
        self.reconcile_invocations
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _worker_transaction = self.lock_worker_transaction_measured().await;
        self.reconcile_locked().await
    }

    /// Takes the worker transaction and reconciles one account.
    async fn reconcile_for_account(&self, account_id: &str) -> Result<(), AppError> {
        self.reconcile_for_account_inner(account_id, false).await
    }

    /// Takes the worker transaction, resets the account's startup retry and
    /// reconciles it.
    async fn retry_and_reconcile_for_account(&self, account_id: &str) -> Result<(), AppError> {
        self.reconcile_for_account_inner(account_id, true).await
    }

    async fn reconcile_for_account_inner(
        &self,
        account_id: &str,
        reset_retry: bool,
    ) -> Result<(), AppError> {
        let _worker_transaction = self.lock_worker_transaction_measured().await;
        if reset_retry {
            self.clear_startup_retry(account_id);
        }
        self.reconcile_locked_report_for(Some(account_id))
            .await?
            .for_account(account_id)
    }

    /// Takes the worker transaction and resets the account's startup retry.
    async fn reset_startup_retry(&self, account_id: &str) {
        let _worker_transaction = self.worker_transactions.lock().await;
        self.clear_startup_retry(account_id);
    }

    /// Assumes the worker transaction is held.
    fn clear_startup_retry(&self, account_id: &str) {
        self.startup_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear(account_id);
    }

    async fn reconcile_locked(&self) -> Result<(), AppError> {
        self.reconcile_locked_report().await?.into_result()
    }

    async fn reconcile_locked_report(&self) -> Result<WorkerReconcileReport, AppError> {
        self.reconcile_locked_report_for(None).await
    }

    /// Share worker admission with sibling sign-out, separately from ordinary
    /// command permission. An eligible account's temporary startup failure
    /// must not mean it has no worker.
    fn account_worker_eligible(&self, account: &AccountSummary) -> Result<bool, AppError> {
        if self.account_is_tearing_down(&account.account_id_hex) || !self.signs_on_worker(account) {
            return Ok(false);
        }
        self.setup_records()
            .onboarding_worker_allowed(&account.label)
    }

    /// Whether `account` signs on a worker: an active local signer, or a
    /// signed-in external signer whose signer is registered. Its group writes
    /// go through that worker, which keeps the account's state in memory and
    /// saves each dirty group's whole record (mdk#178, mdk#3318).
    pub(super) fn signs_on_worker(&self, account: &AccountSummary) -> bool {
        account.is_active_local_signing()
            || (account.external_signing
                && !account.signed_out
                && self.app.has_external_signer(&account.account_id_hex))
    }

    /// Run `write` on the storage of an account that signs on no worker, with
    /// the worker transaction held, and hand back the account it read. `None`,
    /// with nothing written, if the account signs on a worker by then: the
    /// caller goes through that worker instead.
    ///
    /// A write beside a running, starting or retiring worker is undone by
    /// that worker's next save and leaves its reads stale (mdk#178,
    /// mdk#3318). Every worker start, sign-in and sign-out takes the worker
    /// transaction, so no worker starts during `write`. A worker kept from
    /// before the account stopped signing on one is retired first, as
    /// reconcile would, and any worker still retiring is reaped first; one
    /// onboarding is still reaping fails the call with nothing written.
    pub(super) async fn write_without_worker<T>(
        &self,
        account_ref: &str,
        write: impl FnOnce(&AccountSummary) -> Result<T, AppError>,
    ) -> Result<Option<(AccountSummary, T)>, AppError> {
        let _worker_transaction = self.lock_worker_transaction_measured().await;
        self.shared.lifecycle().ensure_running()?;
        let account = self.resolve(account_ref)?;
        if self.signs_on_worker(&account) {
            return Ok(None);
        }
        if let Some(worker) = self.take_worker_locked(&account.account_id_hex).await {
            self.register_worker_reapers([(account.account_id_hex.clone(), worker)]);
        }
        self.ensure_worker_reaped(&account.account_id_hex).await?;
        self.setup
            .ensure_worker_reap_settled(self, &account.account_id_hex)
            .await
            .map_err(|_| {
                AppError::BlockingTask("account worker cleanup still in progress".into())
            })?;
        // The write never stalls an async worker (mdk#3805), and still
        // completes in the poll that returns it: a caller cannot be dropped
        // between its commit and the events it then sends.
        let written = run_blocking_in_place(|| write(&account))?;
        Ok(Some((account, written)))
    }

    /// Assumes the worker transaction is held.
    async fn reconcile_locked_report_for(
        &self,
        target_account_id: Option<&str>,
    ) -> Result<WorkerReconcileReport, AppError> {
        self.app.inner.presentation_signals.catalog_changed();
        let started_at = PerformanceTimer::start();
        let result = async {
            self.shared.lifecycle().ensure_running()?;
            self.setup.reconcile_locked(self).await;
            let accounts = self
                .app
                .account_home()
                .accounts()?
                .into_iter()
                .filter(|account| match self.account_worker_eligible(account) {
                    Ok(allowed) => allowed,
                    Err(error) => {
                        tracing::warn!(target: "marmot_app::runtime", method = "reconcile",
                                error_kind = error.privacy_safe_kind(),
                                "gated one account with an unreadable onboarding checkpoint");
                        false
                    }
                })
                .collect::<Vec<_>>();
            let active_account_ids = accounts
                .iter()
                .map(|account| account.account_id_hex.clone())
                .collect::<HashSet<_>>();
            self.startup_retries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .retain_eligible(&active_account_ids);

            let (existing_account_ids, stale_workers) = {
                let mut workers = self.workers.lock().await;
                let stale_account_ids = workers
                    .iter()
                    .filter_map(|(account_id, worker)| {
                        // A previous cancelled reconcile may have left startup unsettled.
                        if active_account_ids.contains(account_id)
                            && worker.ready
                            && !worker.handle.is_finished()
                            && !worker.commands.is_closed()
                        {
                            None
                        } else {
                            Some(account_id.clone())
                        }
                    })
                    .collect::<Vec<_>>();
                let stale_workers = stale_account_ids
                    .into_iter()
                    .filter_map(|account_id| {
                        workers
                            .remove(&account_id)
                            .map(|worker| (account_id, worker))
                    })
                    .collect::<Vec<_>>();
                (
                    workers.keys().cloned().collect::<HashSet<_>>(),
                    stale_workers,
                )
            };
            // Finished tasks have already released their session guards and
            // can be joined immediately. Register still-running tasks before
            // any await so cancellation cannot lose their cleanup handles.
            let (finished_workers, running_workers): (Vec<_>, Vec<_>) = stale_workers
                .into_iter()
                .partition(|(_, worker)| worker.handle.is_finished());
            self.register_worker_reapers(running_workers);
            for (_, worker) in finished_workers {
                worker.shutdown().await;
            }
            if let Some(account_id) = target_account_id {
                let retry_allowed = self
                    .startup_retries
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .allows(account_id, tokio::time::Instant::now());
                if retry_allowed && let Err(error) = self.ensure_worker_reaped(account_id).await {
                    self.startup_retries
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .fail(account_id.to_owned(), tokio::time::Instant::now());
                    return Err(error);
                }
            }
            let pending_reapers = self.finish_worker_reapers().await;

            let pending = accounts
                .into_iter()
                .filter(|account| !existing_account_ids.contains(&account.account_id_hex))
                .collect::<Vec<_>>();

            let mut ready_receivers = Vec::new();
            let mut report = WorkerReconcileReport::default();
            {
                let mut workers = self.workers.lock().await;
                for account in pending {
                    if workers.contains_key(&account.account_id_hex)
                        || self.account_is_tearing_down(&account.account_id_hex)
                    {
                        continue;
                    }
                    if !self
                        .startup_retries
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .allows(&account.account_id_hex, tokio::time::Instant::now())
                    {
                        self.shared.observer.performance().record_runtime(
                            RuntimeOp::AccountStartupRetrySuppressed,
                            Duration::ZERO,
                            TelemetryOutcome::NotReady,
                        );
                        report.failures.insert(
                            account.account_id_hex,
                            AppError::BlockingTask(
                                "account worker startup retry deferred by backoff".into(),
                            ),
                        );
                        continue;
                    }
                    if pending_reapers.contains(&account.account_id_hex) {
                        report.failures.insert(
                            account.account_id_hex,
                            AppError::BlockingTask(
                                "account worker cleanup still in progress".into(),
                            ),
                        );
                        continue;
                    }
                    let account_id = account.account_id_hex.clone();
                    let (ready_tx, ready_rx) = oneshot::channel();
                    let startup_progress = AccountStartupProgress::new(
                        self.shared.observer.performance(),
                        self.app.account_open_progress(&account.label),
                    );
                    let (shutdown_tx, shutdown_rx) = oneshot::channel();
                    #[cfg(any(test, feature = "app-performance-telemetry"))]
                    let unit =
                        WorkerUnitGauge::recording(self.shared.observer.performance().clone());
                    #[cfg(not(any(test, feature = "app-performance-telemetry")))]
                    let unit = WorkerUnitGauge::default();
                    let (commands, command_rx) = WorkerCommands::host_channel(8, unit.clone());
                    let tasks = account_worker::WorkerTaskScope::new();
                    let (read_state_tx, read_state) = read_state_channel();
                    let (relay_checks_tx, relay_checks) = watch::channel(Default::default());
                    let (unlinked_tx, unlinked_rx) = oneshot::channel();
                    self.deactivate_when_unlinked(
                        account.account_id_hex.clone(),
                        account.label.clone(),
                        unlinked_rx,
                    );
                    let handle = spawn_app_runtime_account_worker(
                        AccountWorkerRuntime {
                            app: self.app.clone(),
                            account_label: account.label.clone(),
                            account_id_hex: account.account_id_hex.clone(),
                            relay_plane: self.shared.relay_plane().clone(),
                            events: self.events.clone(),
                            lifecycle: self.shared.lifecycle(),
                            shared: self.shared.clone(),
                            unlinked: unlinked_tx,
                            unit: unit.clone(),
                            read_state: read_state_tx,
                            relay_checks: relay_checks_tx,
                            tasks: tasks.clone(),
                        },
                        command_rx,
                        ready_tx,
                        startup_progress.clone(),
                        shutdown_rx,
                    );
                    workers.insert(
                        account.account_id_hex,
                        ManagedAccountWorker {
                            ready: false,
                            handle,
                            commands,
                            media_admission: Arc::new(Semaphore::new(MEDIA_COMMAND_QUEUE_LIMIT)),
                            shutdown: shutdown_tx,
                            unit,
                            read_state,
                            relay_checks,
                            tasks,
                        },
                    );
                    ready_receivers.push((account_id, Instant::now(), ready_rx, startup_progress));
                }
            }
            let mut ready_waits = FuturesUnordered::new();
            for (account_id, account_started_at, ready, startup_progress) in ready_receivers {
                ready_waits.push(async move {
                    // A startup gives up after a whole wait with no progress,
                    // not a whole wait in total (mdk#3145).
                    let ready_result = startup_progress
                        .wait_ready(ready, APP_RUNTIME_ACCOUNT_READY_WAIT)
                        .await;
                    (
                        account_id,
                        account_started_at.elapsed(),
                        ready_result,
                        startup_progress,
                    )
                });
            }
            let mut workers_to_stop = Vec::new();
            while let Some((account_id, account_open_elapsed, ready_result, startup_progress)) =
                ready_waits.next().await
            {
                let (mut outcome, mut classification) = match ready_result {
                    Ok(Ok(Ok(()))) => (Ok(()), None),
                    Ok(Ok(Err(error))) => {
                        let class = error.sync_error_class();
                        (
                            Err(error),
                            Some(SyncFailureClassification::new(
                                SyncFailureStage::AccountWorker,
                                class,
                            )),
                        )
                    }
                    Ok(Err(_)) => (
                        Err(AppError::TransportClosed),
                        Some(SyncFailureClassification::new(
                            SyncFailureStage::AccountWorker,
                            SyncErrorClass::TransportClosed,
                        )),
                    ),
                    Err(account_worker::StartupStalled) => {
                        // Name the pre-ready step the worker is blocked in
                        // (mdk#1911); the stage is the only context exported.
                        let stage = startup_progress.expire();
                        tracing::warn!(
                            target: "marmot_app::runtime",
                            method = "reconcile",
                            stage = stage.as_str(),
                            "account worker startup timed out"
                        );
                        (
                            Err(AppError::BlockingTask(format!(
                                "account worker startup timed out at {}",
                                stage.as_str()
                            ))),
                            Some(SyncFailureClassification::new(
                                SyncFailureStage::AccountWorker,
                                SyncErrorClass::Timeout,
                            )),
                        )
                    }
                };
                if outcome.is_ok() {
                    let mut workers = self.workers.lock().await;
                    match workers.get_mut(&account_id) {
                        Some(worker)
                            if !worker.handle.is_finished() && !worker.commands.is_closed() =>
                        {
                            worker.ready = true;
                        }
                        _ => {
                            outcome = Err(AppError::TransportClosed);
                            classification = Some(SyncFailureClassification::new(
                                SyncFailureStage::AccountWorker,
                                SyncErrorClass::TransportClosed,
                            ));
                        }
                    }
                }
                self.shared.observer.performance().record_classified_result(
                    AppPerformanceOperation::AccountOpen,
                    account_open_elapsed,
                    classification,
                );
                if let Err(error) = outcome {
                    workers_to_stop.push(account_id.clone());
                    if matches!(
                        error,
                        AppError::AccountHome(AccountHomeError::AccountUnlinked(_))
                    ) {
                        // This account stopped by design; its siblings may still start.
                        self.clear_startup_retry(&account_id);
                        if target_account_id == Some(account_id.as_str()) {
                            report.failures.insert(account_id, error);
                        }
                        continue;
                    }
                    self.startup_retries
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .fail(account_id.clone(), tokio::time::Instant::now());
                    report.failures.insert(account_id, error);
                } else {
                    self.clear_startup_retry(&account_id);
                }
            }
            if !workers_to_stop.is_empty() {
                self.shutdown_workers_for_account_ids(&workers_to_stop)
                    .await;
            }
            Ok(report)
        }
        .await;
        self.shared.observer.performance().record(
            AppPerformanceOperation::AccountReconcile,
            started_at.elapsed(),
            result
                .as_ref()
                .is_ok_and(|report| report.failures.is_empty()),
        );
        result
    }

    pub async fn restart_account(&self, account_id_hex: &str) -> Result<(), AppError> {
        let _worker_transaction = self.lock_worker_transaction_measured().await;
        self.shared.lifecycle().ensure_running()?;
        let account = self
            .app
            .account_home()
            .accounts()?
            .into_iter()
            .find(|account| account.account_id_hex == account_id_hex)
            .ok_or_else(|| AccountHomeError::UnknownAccount(account_id_hex.to_owned()))?;
        self.ensure_worker_reaped(&account.account_id_hex).await?;
        // The worker owns the AppClient and its account-session guard.
        // Await teardown before reconcile opens the replacement.
        self.remove_and_reap_worker_locked(account_id_hex).await?;
        self.clear_startup_retry(&account.account_id_hex);
        self.reconcile_locked_report_for(Some(&account.account_id_hex))
            .await?
            .for_account(&account.account_id_hex)
    }

    pub async fn catch_up_accounts(&self) -> Result<CatchUpAccountsSummary, AppError> {
        let observation = self
            .shared
            .observer
            .performance()
            .observe(RuntimeOp::CatchUpRequested);
        let started_at = Instant::now();
        let result = async {
            self.shared.lifecycle().ensure_running()?;
            let pass_start_seq = self.shared.catch_up_sequence.begin_pass();
            let reconcile_result = self.reconcile().await;
            let commands = self.running_account_commands().await;
            let accounts_considered = commands.len();
            let worker_start_seq = self.catch_up_account_commands(commands).await?;
            reconcile_result?;
            let earliest_start_seq = pass_start_seq.min(worker_start_seq.unwrap_or(pass_start_seq));
            let catch_up_id = self.publish_catch_up_completed_for(earliest_start_seq);
            Ok(CatchUpAccountsSummary {
                accounts_considered,
                catch_up_id,
            })
        }
        .await;
        self.shared.observer.performance().record_classified_result(
            AppPerformanceOperation::AccountCatchUp,
            started_at.elapsed(),
            result
                .as_ref()
                .err()
                .map(account_catch_up_metric_classification),
        );
        observation.finish_app(&result);
        result
    }

    pub async fn notify_connectivity_restored(&self) -> Result<(), AppError> {
        self.shared.lifecycle().ensure_running()?;
        let commands = self.running_account_commands().await;
        let mut responses = Vec::with_capacity(commands.len());
        for command in commands {
            let (respond, response) = oneshot::channel();
            command
                .send(AccountWorkerCommand::ConnectivityRestored { respond })
                .await
                .map_err(|_| AppError::TransportClosed)?;
            responses.push(response);
        }
        for response in responses {
            match timeout(APP_RUNTIME_ACCOUNT_READY_WAIT, response).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(error))) => return Err(error),
                Ok(Err(_)) => return Err(AppError::TransportClosed),
                Err(_) => {
                    return Err(AppError::BlockingTask(
                        "account worker connectivity-restored wake timed out".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    async fn running_account_commands(&self) -> Vec<WorkerCommands> {
        self.workers
            .lock()
            .await
            .values()
            .filter(|worker| {
                worker.ready && !worker.handle.is_finished() && !worker.commands.is_closed()
            })
            .map(|worker| worker.commands.clone())
            .collect()
    }

    async fn catch_up_account_commands(
        &self,
        commands: Vec<WorkerCommands>,
    ) -> Result<Option<u64>, AppError> {
        self.shared.lifecycle().ensure_running()?;
        catch_up_account_commands_with_retry(
            commands,
            APP_RUNTIME_ACCOUNT_READY_WAIT,
            &ACCOUNT_CATCH_UP_TRANSIENT_RETRY_DELAYS,
        )
        .await
    }

    /// Delete one local JSONL audit log file.
    ///
    /// If the owning account has a running worker whose live recorder is
    /// appending to this exact file, the recorder is rotated — the file is
    /// deleted and a fresh one is reopened — so the held file handle is never
    /// orphaned and (when audit logging is on) recording continues. Otherwise
    /// the file is removed directly. The returned outcome reports whether
    /// recording continues into a fresh file.
    pub async fn delete_audit_log_file(
        &self,
        path: &str,
    ) -> Result<AuditLogDeleteOutcome, AppError> {
        let (path, owner_account_id_hex) = self.app.resolve_audit_log_path(path)?;
        let audit_export = self.app.inner.audit_export_lifecycle.clone();
        let fence_owner = owner_account_id_hex.clone();
        let _audit_export_mutation = blocking_app_task(move || {
            Ok(match fence_owner.as_deref() {
                Some(account) => audit_export.mutate_account(account),
                None => audit_export.mutate_all(),
            })
        })
        .await?;
        if let Some(account_id_hex) = owner_account_id_hex {
            let commands = {
                let workers = self.workers.lock().await;
                workers
                    .get(&account_id_hex)
                    .map(|worker| worker.commands.clone())
            };
            if let Some(commands) = commands {
                let (respond, response) = oneshot::channel();
                // A send error means the worker channel is closed, so its
                // session — and thus any file handle — is gone; fall through to
                // a direct removal, which is then safe.
                let queued = commands
                    .send(AccountWorkerCommand::DeleteAuditLog {
                        path: path.clone(),
                        respond,
                    })
                    .await
                    .is_ok();
                #[cfg(test)]
                if queued {
                    self.app
                        .inner
                        .audit_export_lifecycle
                        .notify_delete_queued_for_test();
                }
                if queued && account_worker_response(response).await? {
                    // The live recorder owned this file and rotated it: old
                    // file gone, fresh file already recording.
                    return Ok(AuditLogDeleteOutcome {
                        still_recording: true,
                    });
                }
                // Otherwise the worker's recorder does not append here (audit
                // logging off, or a stale file): fall through to a direct
                // removal below.
            }
        }
        self.app.remove_audit_log_file(&path)?;
        Ok(AuditLogDeleteOutcome {
            still_recording: false,
        })
    }

    /// Apply the audit-logging switch to every running account worker by
    /// hot-swapping its recorder in place.
    ///
    /// Best-effort: workers that are not running pick the setting up at their
    /// next open, and per-worker send/response failures are ignored (the
    /// recorder is a non-fatal debug aid). The global flag is already persisted
    /// by the caller; this only updates live sessions.
    async fn apply_audit_recording_to_workers(&self) {
        let commands = {
            let workers = self.workers.lock().await;
            workers
                .values()
                .map(|worker| worker.commands.clone())
                .collect::<Vec<_>>()
        };
        for command in commands {
            let (respond, response) = oneshot::channel();
            if command
                .send(AccountWorkerCommand::ApplyAuditLogSetting { respond })
                .await
                .is_ok()
            {
                let _ = timeout(APP_RUNTIME_LOCAL_WORKER_RESPONSE_WAIT, response).await;
            }
        }
    }

    pub async fn account_key_packages(
        &self,
        account_ref: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<Vec<AccountKeyPackageRecord>, AppError> {
        Ok(self
            .refresh_account_key_packages(account_ref, bootstrap_relays)
            .await?
            .into_iter()
            .map(|entry| entry.record)
            .collect())
    }

    pub fn local_account_key_packages(
        &self,
        account_ref: &str,
    ) -> Result<Vec<AccountKeyPackageInventoryEntry>, AppError> {
        let account = self.resolve(account_ref)?;
        self.app
            .local_account_key_package_inventory_snapshot(&account.label)
    }

    pub async fn refresh_account_key_packages(
        &self,
        account_ref: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<Vec<AccountKeyPackageInventoryEntry>, AppError> {
        let account = self.resolve(account_ref)?;
        if account.can_sign() && !account.signed_out {
            self.wait_for_account_network_startup_to_settle(&account.label)
                .await?;
        }
        let relays = self
            .app
            .fetch_validated_account_key_package_records(
                &account.label,
                bootstrap_relays,
                "refresh_account_key_packages",
            )
            .await?;
        let locals = self
            .app
            .local_account_key_package_inventory_snapshot(&account.label)?;
        Ok(crate::key_package_records::merge_key_package_inventory(
            locals, relays,
        ))
    }

    pub async fn account_key_package_relay_events(
        &self,
        account_ref: &str,
        bootstrap_relays: Vec<TransportEndpoint>,
    ) -> Result<Vec<AccountKeyPackageRelayEvent>, AppError> {
        let account = self.resolve(account_ref)?;
        if account.can_sign() && !account.signed_out {
            self.wait_for_account_network_startup_to_settle(&account.label)
                .await?;
        }
        self.app
            .account_key_package_relay_events(&account.label, bootstrap_relays)
            .await
    }

    pub async fn delete_key_package(
        &self,
        account_ref: &str,
        event_id_hex: &str,
        relays: Vec<TransportEndpoint>,
    ) -> Result<usize, AppError> {
        let account = self.resolve(account_ref)?;
        self.app
            .delete_key_package_event(&account.label, event_id_hex, relays)
            .await
    }

    async fn worker_commands(&self, account_ref: &str) -> Result<WorkerCommands, AppError> {
        self.worker_lane(account_ref)
            .await
            .map(|lane| lane.commands)
    }

    /// The account's worker lane: its commands, with the gauge host reads
    /// sample when they are enqueued (mdk#3273 PR 0).
    pub(super) async fn worker_lane(&self, account_ref: &str) -> Result<WorkerLane, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.resolve(account_ref)?;
        self.setup_records()
            .require_onboarding_complete_for(&account)?;
        self.worker_commands_for_account(account)
            .await
            .map(|(lane, _)| lane)
    }

    /// Look up an already-running worker without starting or reconciling one.
    async fn existing_worker_commands(
        &self,
        account_ref: &str,
    ) -> Result<Option<WorkerLane>, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.resolve(account_ref)?;
        if !account.can_sign() {
            return Err(AccountHomeError::SecretNotFound(account.account_id_hex).into());
        }
        if account.signed_out {
            return Err(AppError::RelayDirectory("account is signed out".into()));
        }
        let workers = self.workers.lock().await;
        Ok(workers
            .get(&account.account_id_hex)
            .map(ManagedAccountWorker::lane))
    }

    async fn worker_commands_for_setup(
        &self,
        account_ref: &str,
    ) -> Result<WorkerCommands, AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.resolve(account_ref)?;
        self.worker_commands_for_account(account)
            .await
            .map(|(lane, _)| lane.commands)
    }

    async fn media_worker_commands(
        &self,
        account_ref: &str,
    ) -> Result<(WorkerCommands, OwnedSemaphorePermit), AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.resolve(account_ref)?;
        self.media_worker_commands_for_account(account).await
    }

    async fn media_worker_commands_for_account(
        &self,
        account: AccountSummary,
    ) -> Result<(WorkerCommands, OwnedSemaphorePermit), AppError> {
        self.shared.lifecycle().ensure_running()?;
        let account = self.resolve_original(&account)?;
        self.setup_records()
            .require_onboarding_complete_for(&account)?;
        let (lane, admission) = self.worker_commands_for_account(account).await?;
        let commands = lane.commands;
        // Wait outside the shared command lane, without holding the worker map lock.
        let permit = tokio::select! {
            _ = commands.closed() => return Err(AppError::TransportClosed),
            acquired = timeout(APP_RUNTIME_LONG_WORKER_RESPONSE_WAIT, admission.acquire_owned()) => {
                acquired
                    .map_err(|_| AppError::AccountWorkerResponseTimedOut)?
                    .map_err(|_| AppError::TransportClosed)?
            },
        };
        Ok((commands, permit))
    }

    async fn worker_commands_for_account(
        &self,
        account: AccountSummary,
    ) -> Result<(WorkerLane, Arc<Semaphore>), AppError> {
        self.shared
            .observer
            .performance()
            .measure_app(RuntimeOp::WorkerAcquire, async {
                if !account.can_sign() {
                    return Err(AccountHomeError::SecretNotFound(account.account_id_hex).into());
                }
                if account.signed_out {
                    return Err(AppError::RelayDirectory("account is signed out".into()));
                }
                {
                    let workers = self.workers.lock().await;
                    self.shared.lifecycle().ensure_running()?;
                    if let Some(worker) = workers.get(&account.account_id_hex)
                        && worker.ready
                        && !worker.handle.is_finished()
                        && !worker.commands.is_closed()
                        && !self.account_is_tearing_down(&account.account_id_hex)
                        && (!account.external_signing
                            || self.app.has_external_signer(&account.account_id_hex))
                        && self
                            .setup_records()
                            .onboarding_worker_allowed(&account.label)?
                    {
                        return Ok((worker.lane(), worker.media_admission.clone()));
                    }
                }
                self.reconcile_for_account(&account.account_id_hex).await?;
                let workers = self.workers.lock().await;
                self.shared.lifecycle().ensure_running()?;
                workers
                    .get(&account.account_id_hex)
                    .filter(|worker| {
                        worker.ready
                            && !worker.handle.is_finished()
                            && !worker.commands.is_closed()
                            && !self.account_is_tearing_down(&account.account_id_hex)
                            && (!account.external_signing
                                || self.app.has_external_signer(&account.account_id_hex))
                    })
                    .map(|worker| (worker.lane(), worker.media_admission.clone()))
                    .ok_or_else(|| {
                        AppError::RelayDirectory(
                            "managed account worker is not running for local signing account"
                                .into(),
                        )
                    })
            })
            .await
    }

    pub async fn create_or_import_account(
        &self,
        request: AccountSetupRequest,
    ) -> Result<AccountSetupResult, AppError> {
        self.create_or_import_account_as(request, GeneratedIdentity::ResumeOrCreate)
            .await
    }

    /// Continue the pending generated setup of `account_id_hex`, and only
    /// that account's: it fails with `UnknownAccount` once the account is
    /// removed, signed out or set up, instead of resuming or creating another
    /// identity (whitenoise-ios#1302).
    pub(super) fn continue_generated_account_setup<'a>(
        &'a self,
        account_id_hex: &'a str,
        request: AccountSetupRequest,
    ) -> impl Future<Output = Result<AccountSetupResult, AppError>> + Send + 'a {
        self.create_or_import_account_as(request, GeneratedIdentity::Continue(account_id_hex))
    }

    /// `account_id_hex` while its generated setup is still pending and may
    /// publish: present, signed in and journaled as a generated identity.
    pub(super) fn pending_generated_account(
        &self,
        account_id_hex: &str,
    ) -> Result<Option<AccountSummary>, AppError> {
        let home = self.app.account_home();
        let account = match home.account(account_id_hex) {
            Ok(account) => account,
            Err(AccountHomeError::UnknownAccount(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if account.account_id_hex != account_id_hex
            || account.signed_out
            || account.unlinked
            || !account.local_signing
        {
            return Ok(None);
        }
        Ok(home
            .account_setup_state(&account.label)?
            .filter(|state| state.kind == AccountSetupKind::GeneratedIdentity)
            .map(|_| account))
    }

    async fn create_or_import_account_as(
        &self,
        mut request: AccountSetupRequest,
        generated: GeneratedIdentity<'_>,
    ) -> Result<AccountSetupResult, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Account,
            if request.import_nsec.is_some() {
                "import"
            } else if request.identity.is_some() {
                "login"
            } else {
                "create"
            },
            crate::ProductUnit::Attempt,
        );
        let work = async move {
            let result = async {
                self.shared.lifecycle().ensure_running()?;
                validate_account_setup_request(&request, AccountSetupOperation::CreateOrImport)?;
                let imports_private_key = request.import_nsec.is_some();
                let creates_new_private_key =
                    request.identity.is_none() && request.import_nsec.is_none();
                let directory_bootstrap_relays = directory_bootstrap_relays_for_setup(&request);
                if let Some(nsec) = request.import_nsec.as_deref()
                    && self.legacy_incomplete_account_for_import(nsec)?
                {
                    return Err(AppError::AccountSetupRecoveryRequired);
                }
                let identity_key: Option<&str> = request
                    .import_nsec
                    .as_ref()
                    .map(|value| value.as_str())
                    .or(request.identity.as_deref());
                let mut account = if let Some(identity) = identity_key {
                    let account_id = if crate::is_nostr_secret(identity) {
                        AccountHome::account_id_for_secret(identity)?
                    } else {
                        AccountHome::account_id_for_public_key(identity)?
                    };
                    match self.app.account_home().account(&account_id) {
                        Ok(account) => {
                            refuse_unlinked(&account)?;
                            self.setup_records()
                                .require_onboarding_complete(&account.label)?;
                        }
                        Err(AccountHomeError::UnknownAccount(_)) => {}
                        Err(error) => return Err(error.into()),
                    }
                    match self.signed_out_account_for_identity(identity)? {
                        Some(account) => account,
                        None => self.create_nostr_account_from_setup(&request, generated)?,
                    }
                } else {
                    self.create_nostr_account_from_setup(&request, generated)?
                };
                if let Err(err) = self
                    .app
                    .apply_selected_relays_only(&account.label, &mut request)
                {
                    return self.rollback_import_after_setup_failure(&account, err);
                }
                let reactivating_existing = account.signed_out;
                let recent_relay_lists =
                    if imports_private_key || reactivating_existing || !account.local_signing {
                        // Resolve a pre-existing identity's profile from public indexers, not
                        // the app's own messaging relays, where its outbox metadata does not
                        // live. Runs before the relay-list setup below so discovery never
                        // clobbers, or is clobbered by, the publish-missing-relay-lists step.
                        // Advisory: bounded so a stalled indexer cannot hang import or
                        // reactivation, exactly like the external-signer login path.
                        bounded_advisory_step(
                            self.shared.observer.performance(),
                            ACCOUNT_DIRECTORY_PREFLIGHT_WAIT,
                            "import_directory_preflight",
                            self.preflight_existing_account_directory(
                                &account.account_id_hex,
                                directory_discovery_relays_for_setup(&request),
                            ),
                        )
                        .await
                        .flatten()
                    } else {
                        None
                    };

                let (relay_lists, profile) = if creates_new_private_key && account.local_signing {
                    match self
                        .setup_generated_account_bootstrap(&account, &request)
                        .await
                    {
                        Ok(result) => result,
                        Err(err) => {
                            return self.rollback_import_after_setup_failure(&account, err);
                        }
                    }
                } else {
                    let relay_lists = match self
                        .setup_relay_lists_for_account(
                            &account,
                            &request,
                            imports_private_key,
                            creates_new_private_key,
                            recent_relay_lists,
                            &crate::nip46::Login::default(),
                        )
                        .await
                    {
                        Ok(relay_lists) => relay_lists,
                        Err(err) => {
                            return self.rollback_import_after_setup_failure(&account, err);
                        }
                    };
                    (relay_lists, None)
                };

                let key_package_bytes = if request.publish_initial_key_package
                    && account.local_signing
                {
                    let setup_phase = self
                        .app
                        .account_home()
                        .account_setup_state(&account.label)?
                        .map(|state| state.phase);
                    let confirmed_bytes =
                        if setup_phase == Some(AccountSetupPhase::KeyPackagePublicationConfirmed) {
                            self.confirmed_setup_key_package_bytes(&account.label)?
                        } else {
                            None
                        };
                    if let Some(bytes) = confirmed_bytes {
                        Some(bytes)
                    } else {
                        self.shared.lifecycle().ensure_running()?;
                        if setup_phase.is_some()
                            && let Err(err) = self.app.account_home().set_account_setup_phase(
                                &account.label,
                                AccountSetupPhase::KeyPackagePublicationStarted,
                            )
                        {
                            return self.rollback_import_after_setup_failure(&account, err.into());
                        }
                        if account.signed_out {
                            account = self
                                .app
                                .account_home()
                                .set_account_signed_out(&account.label, false)?;
                            self.app.inner.presentation_signals.catalog_changed();
                        }
                        let publication =
                            self.publish_initial_key_package_for_account(&account).await;
                        match publication {
                            Ok(bytes) => {
                                if setup_phase.is_some() {
                                    self.app.account_home().set_account_setup_phase(
                                        &account.label,
                                        AccountSetupPhase::KeyPackagePublicationConfirmed,
                                    )?;
                                }
                                Some(bytes)
                            }
                            Err(err) => {
                                // Publication-started state plus the SQLCipher lifecycle
                                // is sufficient to retry safely after any ordinary error
                                // or task cancellation. Never delete possibly exposed
                                // exact bytes/private material here.
                                // A reactivation has no setup journal, so restore its
                                // durable signed-out state and stop the just-started
                                // worker. The same nsec can then resume this exact
                                // lifecycle attempt instead of failing AccountExists.
                                if reactivating_existing {
                                    self.restore_signed_out_after_key_package_failure(
                                        &account.label,
                                    )
                                    .await;
                                }
                                return Err(err);
                            }
                        }
                    }
                } else {
                    None
                };

                self.shared.lifecycle().ensure_running()?;
                if !creates_new_private_key {
                    // Generated setup already persisted the just-acknowledged empty
                    // follow list and profile locally. Only imported/existing accounts
                    // need a directory refresh here.
                    let _ = bounded_advisory_step(
                        self.shared.observer.performance(),
                        ACCOUNT_SETUP_ADVISORY_WAIT,
                        "import_directory_refresh",
                        self.app.directory().refresh_user_directory_for_account_id(
                            &account.account_id_hex,
                            directory_bootstrap_relays.clone(),
                        ),
                    )
                    .await;
                }
                if account.signed_out {
                    account = self
                        .app
                        .account_home()
                        .set_account_signed_out(&account.label, false)?;
                    self.app.inner.presentation_signals.catalog_changed();
                }
                self.retry_and_reconcile_for_account(&account.account_id_hex)
                    .await?;
                self.app
                    .complete_account_setup_and_wake(&account.label, &account.account_id_hex)?;
                Ok(AccountSetupResult {
                    account,
                    relay_lists,
                    key_package_bytes,
                    profile,
                    readiness: AccountSetupReadiness::NetworkReady,
                })
            }
            .await;
            self.app.inner.presentation_signals.catalog_changed();
            result
        };
        observed
            .run_async(work, marmot_observability::success_or_failure)
            .await
    }

    async fn wait_for_account_network_startup_to_settle(
        &self,
        account_ref: &str,
    ) -> Result<(), AppError> {
        let commands = self.worker_commands(account_ref).await?;
        let (respond, response) = oneshot::channel();
        commands
            .send(AccountWorkerCommand::NetworkStartupSettled { respond })
            .await
            .map_err(|_| AppError::TransportClosed)?;
        match timeout(APP_RUNTIME_ACCOUNT_READY_WAIT, response).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(AppError::TransportClosed),
            Err(_) => Err(AppError::BlockingTask(
                "account worker startup settlement timed out".into(),
            )),
        }
    }

    pub async fn login_external_signer<S>(
        &self,
        public_key: String,
        signer: S,
        request: AccountSetupRequest,
    ) -> Result<AccountSetupResult, AppError>
    where
        S: crate::ExternalAccountSigner + 'static,
    {
        self.login_with_external(
            public_key,
            ExternalSetupSigner::Host(Arc::new(signer)),
            request,
        )
        .await
    }

    async fn login_with_external(
        &self,
        public_key: String,
        signer: ExternalSetupSigner,
        request: AccountSetupRequest,
    ) -> Result<AccountSetupResult, AppError> {
        let observed = self.shared.observer.product().observed(
            crate::ProductFamily::Account,
            "external_signer",
            crate::ProductUnit::Attempt,
        );
        let work = async move {
            let mut login = crate::nip46::Login::default();
            let result = async {
                self.shared.lifecycle().ensure_running()?;
                let signer_public_key = match &signer {
                    ExternalSetupSigner::Host(signer) => signer
                        .get_public_key()
                        .await
                        .map_err(crate::external_signer_public_key_error)?,
                    ExternalSetupSigner::Nip46 { session, .. } => session.public_key()?,
                };
                let account_id_hex = AccountHome::account_id_for_public_key(&public_key)?;
                if signer_public_key.to_hex() != account_id_hex {
                    return Err(AppError::ExternalSignerMismatch);
                }
                let native_adoption = match &signer {
                    ExternalSetupSigner::Nip46 {
                        session,
                        generation,
                    } => Some((session.clone(), *generation)),
                    ExternalSetupSigner::Host(_) => None,
                };
                login = crate::nip46::Login::begin(native_adoption.as_ref())?;
                let gate = self.app.onboarding_transaction(&account_id_hex);
                let _transaction =
                    crate::Nip46Session::during_adoption(native_adoption.as_ref(), async {
                        Ok(gate.lock().await)
                    })
                    .await?;
                if native_adoption.is_some() {
                    self.shared.lifecycle().ensure_running()?;
                    self.app.ensure_storage_open("NIP-46 adoption")?;
                }
                login.phase("binding");
                let account_home = self.app.account_home();
                let previous_setup = match account_home.account(&account_id_hex).ok() {
                    Some(account) => {
                        refuse_unlinked(&account)?;
                        self.setup_records()
                            .require_onboarding_complete(&account.label)?;
                        let setup = account_home.account_setup_state(&account.label)?;
                        if account.external_signing && !account.local_signing && setup.is_none() {
                            return self
                                .rebind_external_account(
                                    account,
                                    signer_public_key,
                                    signer,
                                    request,
                                    &login,
                                )
                                .await;
                        }
                        setup
                    }
                    None => None,
                };
                #[cfg(test)]
                self.shared.run_external_setup_hook();
                let (mut account, origin) =
                    account_home.add_external_signer_account_with_origin(&public_key)?;
                self.app.inner.presentation_signals.catalog_changed();
                let reactivating_existing = account.signed_out;
                let mut binding = None;
                let mut readiness = AccountSetupReadiness::Initializing;
                let setup = async {
                    binding = self
                        .bind_external_signer(&account, signer_public_key, signer)
                        .await?;
                    if previous_setup.is_none() {
                        self.app.account_home().begin_account_setup_with(
                            &account,
                            false,
                            AccountSetupKind::ExternalSigner,
                            AccountSetupPhase::LocalStateCreated,
                        )?;
                    }
                    let network = async {
                        let directory_bootstrap_relays =
                            directory_bootstrap_relays_for_setup(&request);
                        let relay_lists = self
                            .resolve_external_relays(&account, &request, &login)
                            .await?;

                        let key_package_bytes = if request.publish_initial_key_package {
                            login.phase("key_package");
                            if account.signed_out {
                                account = self
                                    .app
                                    .account_home()
                                    .set_account_signed_out(&account.label, false)?;
                                self.app.inner.presentation_signals.catalog_changed();
                            }
                            self.app.account_home().set_account_setup_phase(
                                &account.label,
                                AccountSetupPhase::KeyPackagePublicationStarted,
                            )?;
                            match self.publish_initial_key_package_for_account(&account).await {
                                Ok(bytes) => {
                                    self.app.account_home().set_account_setup_phase(
                                        &account.label,
                                        AccountSetupPhase::KeyPackagePublicationConfirmed,
                                    )?;
                                    Some(bytes)
                                }
                                Err(err) => {
                                    // Session lifecycle state owns exact signed bytes and
                                    // private material before network exposure. Once
                                    // KeyPackage setup has started, deleting a freshly-added
                                    // external account could orphan an ambiguously accepted
                                    // publication; keep it for an exact-byte retry instead.
                                    // A previously signed-out account is different: restore
                                    // that durable state while retaining its setup journal.
                                    if reactivating_existing && native_adoption.is_none() {
                                        self.restore_signed_out_after_key_package_failure(
                                            &account.label,
                                        )
                                        .await;
                                    }
                                    return Err(err);
                                }
                            }
                        } else {
                            None
                        };

                        // Single-hop advisory refresh keeps the shorter profile-refresh bound.
                        login.phase("refreshing_directory");
                        let _ = bounded_advisory_step(
                            self.shared.observer.performance(),
                            ACCOUNT_SETUP_ADVISORY_WAIT,
                            "login_directory_refresh",
                            self.app.directory().refresh_user_directory_for_account_id(
                                &account.account_id_hex,
                                directory_bootstrap_relays,
                            ),
                        )
                        .await;
                        if account.signed_out {
                            account = self
                                .app
                                .account_home()
                                .set_account_signed_out(&account.label, false)?;
                            self.app.inner.presentation_signals.catalog_changed();
                        }
                        login.phase("finalizing");
                        self.retry_and_reconcile_for_account(&account.account_id_hex)
                            .await?;
                        // Journal cleanup may remove its first file before failing.
                        // A network-ready account and signer are already committed.
                        readiness = AccountSetupReadiness::NetworkReady;
                        self.app.complete_account_setup_and_wake(
                            &account.label,
                            &account.account_id_hex,
                        )?;

                        Ok((relay_lists, key_package_bytes))
                    };
                    crate::Nip46Session::during_adoption(native_adoption.as_ref(), network).await
                }
                .await;
                match setup {
                    Ok((relay_lists, key_package_bytes)) => Ok(AccountSetupResult {
                        account,
                        relay_lists,
                        key_package_bytes,
                        profile: None,
                        readiness,
                    }),
                    Err(error) => {
                        let restored = if native_adoption.is_some()
                            && reactivating_existing
                            && !account.signed_out
                            && readiness != AccountSetupReadiness::NetworkReady
                        {
                            self.app
                                .account_home()
                                .set_account_signed_out(&account.label, true)
                                .map(drop)
                        } else {
                            Ok(())
                        };
                        let durable_account = self.app.account_home().account(&account.label);
                        let setup_state =
                            self.app.account_home().account_setup_state(&account.label);
                        let credential_existed = binding.as_ref().is_some_and(|binding| {
                            matches!(
                                &binding.previous,
                                marmot_account::Nip46SessionWrite::Existing(_)
                            )
                        });
                        let unpublished = readiness != AccountSetupReadiness::NetworkReady
                            && setup_state.as_ref().is_ok_and(|state| {
                                state.as_ref().is_none_or(|state| {
                                    state.phase == AccountSetupPhase::LocalStateCreated
                                })
                            });
                        let rollback_account =
                            !reactivating_existing && unpublished && !credential_existed;
                        if let Some(binding) = binding {
                            let restore_signer = binding.previous_signer.is_some();
                            let signed_out = durable_account
                                .as_ref()
                                .is_ok_and(|account| account.signed_out);
                            if readiness != AccountSetupReadiness::NetworkReady
                                && (restore_signer || signed_out || rollback_account)
                            {
                                // Setup owns the handoff: retain committed retry material,
                                // otherwise restore the prior callback and credential record.
                                let cleanup = blocking_app_task(move || {
                                    binding
                                        .session
                                        .unbind_account(
                                            &binding.previous,
                                            binding.previous_signer,
                                            binding.generation,
                                        )
                                        .map_err(AppError::from)
                                })
                                .await;
                                let reconciliation =
                                    self.reconcile_nip46_cleanup(&account.account_id_hex).await;
                                cleanup?;
                                reconciliation?;
                            }
                        }
                        restored?;
                        durable_account?;
                        setup_state?;
                        if rollback_account {
                            return self.rollback_external_signer_setup(
                                &account.label,
                                origin,
                                error,
                            );
                        }
                        Err(error)
                    }
                }
            }
            .await;
            login.finish(&result);
            self.app.inner.presentation_signals.catalog_changed();
            result
        };
        observed
            .run_async(work, marmot_observability::success_or_failure)
            .await
    }

    async fn bind_external_signer(
        &self,
        account: &AccountSummary,
        public_key: nostr::prelude::PublicKey,
        signer: ExternalSetupSigner,
    ) -> Result<Option<Nip46Binding>, AppError> {
        match signer {
            ExternalSetupSigner::Nip46 {
                session,
                generation,
            } => {
                let accounts = self.clone();
                let label = account.label.clone();
                blocking_app_task(move || accounts.track_nip46_session(&label, session, generation))
                    .await
            }
            ExternalSetupSigner::Host(signer) => {
                self.app
                    .pin_external_signer(&account.account_id_hex, public_key, signer);
                Ok(None)
            }
        }
    }

    async fn resolve_external_relays(
        &self,
        account: &AccountSummary,
        request: &AccountSetupRequest,
        login: &crate::nip46::Login,
    ) -> Result<AccountRelayListStatus, AppError> {
        let mut request = request.relay_options_only();
        self.app
            .apply_selected_relays_only(&account.label, &mut request)?;
        // Discovery precedes default publication so existing relay lists are not clobbered.
        login.phase("discovering_relays");
        let recent = bounded_advisory_step(
            self.shared.observer.performance(),
            ACCOUNT_DIRECTORY_PREFLIGHT_WAIT,
            "login_directory_preflight",
            self.preflight_existing_account_directory(
                &account.account_id_hex,
                directory_discovery_relays_for_setup(&request),
            ),
        )
        .await
        .flatten();
        self.setup_relay_lists_for_account(account, &request, true, false, recent, login)
            .await
    }

    async fn rebind_external_account(
        &self,
        mut account: AccountSummary,
        public_key: nostr::prelude::PublicKey,
        signer: ExternalSetupSigner,
        request: AccountSetupRequest,
        login: &crate::nip46::Login,
    ) -> Result<AccountSetupResult, AppError> {
        let reactivating = account.signed_out;
        let native_adoption = match &signer {
            ExternalSetupSigner::Nip46 {
                session,
                generation,
            } => Some((session.clone(), *generation)),
            ExternalSetupSigner::Host(_) => None,
        };
        let binding = self
            .bind_external_signer(&account, public_key, signer)
            .await?;
        // A completed account owns no setup journal. Relay repair and signer adoption
        // must not turn its maintenance work into first-time provisioning.
        let adoption = async {
            let relay_lists = self
                .resolve_external_relays(&account, &request, login)
                .await?;
            if account.signed_out {
                account = self
                    .app
                    .account_home()
                    .set_account_signed_out(&account.label, false)?;
                self.app.inner.presentation_signals.catalog_changed();
            }
            let key_package_bytes = if request.publish_initial_key_package {
                login.phase("key_package");
                Some(
                    self.publish_initial_key_package_for_account(&account)
                        .await?,
                )
            } else {
                None
            };
            login.phase("refreshing_directory");
            let _ = bounded_advisory_step(
                self.shared.observer.performance(),
                ACCOUNT_SETUP_ADVISORY_WAIT,
                "login_directory_refresh",
                self.app.directory().refresh_user_directory_for_account_id(
                    &account.account_id_hex,
                    directory_bootstrap_relays_for_setup(&request),
                ),
            )
            .await;
            login.phase("finalizing");
            self.retry_and_reconcile_for_account(&account.account_id_hex)
                .await?;
            Ok((relay_lists, key_package_bytes))
        };
        let adoption =
            crate::Nip46Session::during_adoption(native_adoption.as_ref(), adoption).await;
        match adoption {
            Ok((relay_lists, key_package_bytes)) => Ok(AccountSetupResult {
                account,
                relay_lists,
                key_package_bytes,
                profile: None,
                readiness: AccountSetupReadiness::NetworkReady,
            }),
            Err(error) => {
                let restored = if reactivating && !account.signed_out {
                    self.app
                        .account_home()
                        .set_account_signed_out(&account.label, true)
                        .map(drop)
                } else {
                    Ok(())
                };
                let cleanup = if let Some(binding) = binding {
                    blocking_app_task(move || {
                        binding
                            .session
                            .unbind_account(
                                &binding.previous,
                                binding.previous_signer,
                                binding.generation,
                            )
                            .map_err(AppError::from)
                    })
                    .await
                } else {
                    Ok(())
                };
                let reconciliation = if native_adoption.is_some() {
                    self.reconcile_nip46_cleanup(&account.account_id_hex).await
                } else {
                    self.reconcile_for_account(&account.account_id_hex).await
                };
                restored?;
                cleanup?;
                reconciliation?;
                Err(error)
            }
        }
    }

    pub async fn register_external_signer<S>(
        &self,
        account_ref: &str,
        signer: S,
    ) -> Result<(), AppError>
    where
        S: crate::ExternalAccountSigner + 'static,
    {
        self.shared.lifecycle().ensure_running()?;
        self.app
            .register_external_signer(account_ref, signer)
            .await?;
        let account = self.resolve(account_ref)?;
        let _worker_transaction = self.worker_transactions.lock().await;
        self.clear_startup_retry(&account.account_id_hex);
        self.reconcile_locked_report_for(Some(&account.account_id_hex))
            .await?
            .for_account(&account.account_id_hex)
    }

    async fn preflight_existing_account_directory(
        &self,
        account_id_hex: &str,
        discovery_relays: Vec<TransportEndpoint>,
    ) -> Option<AccountRelayListStatus> {
        let status = match self
            .app
            .directory()
            .resolve_account_relay_list_status_for_account_id(account_id_hex, discovery_relays)
            .await
        {
            Ok(status) => status,
            Err(err) => {
                tracing::debug!(
                    target: "marmot_app::runtime",
                    method = "preflight_existing_account_directory",
                    error_kind = err.privacy_safe_kind(),
                    "existing account relay discovery failed during setup preflight"
                );
                return None;
            }
        };

        let profile_relays = status
            .nip65
            .relays
            .iter()
            .cloned()
            .map(TransportEndpoint)
            .collect::<Vec<_>>();
        if profile_relays.is_empty() {
            return Some(status);
        }
        if let Err(err) = self
            .app
            .directory()
            .refresh_profile_for_account_id(account_id_hex, profile_relays)
            .await
        {
            tracing::debug!(
                target: "marmot_app::runtime",
                method = "preflight_existing_account_directory",
                error_kind = err.privacy_safe_kind(),
                "existing account profile discovery failed during setup preflight"
            );
        }

        Some(status)
    }

    async fn setup_generated_account_bootstrap(
        &self,
        account: &AccountSummary,
        request: &AccountSetupRequest,
    ) -> Result<(AccountRelayListStatus, Option<UserProfileMetadata>), AppError> {
        let mut profile = if let Some(cached) = self
            .app
            .directory()
            .directory_entry_for_account_id(&account.account_id_hex)?
            .and_then(|entry| entry.profile)
        {
            cached
        } else {
            let pseudonym = default_profile_pseudonym(&account.account_id_hex);
            UserProfileMetadata {
                name: Some(pseudonym.clone()),
                display_name: Some(pseudonym),
                created_at: unix_now_seconds(),
                ..UserProfileMetadata::default()
            }
        };
        let bootstrap = AccountRelayListBootstrap::new(
            request.default_relays.clone(),
            request.bootstrap_relays.clone(),
        )
        .with_inbox_relays(request.inbox_relays.clone())
        .with_indexer_relays(request.discovery_relays.clone());
        // Validate before advancing the durable publication phase. The
        // publisher validates again at its own action boundary because it is
        // also called directly outside this setup orchestrator.
        if bootstrap.default_relays.is_empty() {
            return Err(AppError::MissingDefaultRelays);
        }
        self.app
            .validate_account_relay_list_declarations(&bootstrap, None)?;
        let phase = self
            .app
            .account_home()
            .account_setup_state(&account.label)?
            .map(|state| state.phase)
            .ok_or(AppError::AccountSetupRetryRequired)?;
        if matches!(
            phase,
            AccountSetupPhase::BootstrapPublicationConfirmed
                | AccountSetupPhase::KeyPackagePublicationStarted
                | AccountSetupPhase::KeyPackagePublicationConfirmed
        ) {
            let status = self.app.account_relay_list_status(&account.label)?;
            if let Some(cached) = self
                .app
                .directory()
                .directory_entry_for_account_id(&account.account_id_hex)?
                .and_then(|entry| entry.profile)
            {
                profile = cached;
            }
            if status.complete {
                // A prior attempt may have failed after confirming bootstrap
                // but before scheduling its best-effort indexer copy.
                match self
                    .app
                    .prepare_generated_account_indexer_copy(
                        &account.label,
                        &status,
                        &profile,
                        &request.discovery_relays,
                    )
                    .await
                {
                    Ok(Some(copy)) => self.app.spawn_public_indexer_copy(copy),
                    Ok(None) => {}
                    Err(err) => tracing::warn!(
                        target: "marmot_app::runtime",
                        method = "setup_generated_account_bootstrap",
                        error_kind = err.privacy_safe_kind(),
                        "could not prepare resumed public indexer copy"
                    ),
                }
                self.require_relay_lists_served(&account.label).await?;
                return Ok((status, Some(profile)));
            }
            // The durable publication phase is authoritative, but the local
            // directory projection can still be lost independently. These are
            // replaceable records, so rebuild the projection by republishing
            // the same bootstrap instead of trapping every retry here.
        }
        if phase == AccountSetupPhase::LocalStateCreated {
            return Err(AppError::AccountSetupRetryRequired);
        }
        if phase == AccountSetupPhase::LocalReady {
            self.app.account_home().set_account_setup_phase(
                &account.label,
                AccountSetupPhase::BootstrapPublicationStarted,
            )?;
        }
        self.shared.lifecycle().ensure_running()?;
        let publish_started_at = Instant::now();
        let publication = match self
            .app
            .publish_generated_account_bootstrap(&account.label, bootstrap, &profile)
            .await
        {
            Ok(publication) => {
                self.shared.observer.performance().record(
                    AppPerformanceOperation::AccountBootstrapRelayAndFollowPublish,
                    publication.relay_and_follow_duration,
                    true,
                );
                self.shared.observer.performance().record(
                    AppPerformanceOperation::AccountDefaultProfilePublish,
                    publication.default_profile_duration,
                    true,
                );
                publication
            }
            Err(error) => {
                let elapsed = publish_started_at.elapsed();
                self.shared.observer.performance().record(
                    AppPerformanceOperation::AccountBootstrapRelayAndFollowPublish,
                    elapsed,
                    false,
                );
                self.shared.observer.performance().record(
                    AppPerformanceOperation::AccountDefaultProfilePublish,
                    elapsed,
                    false,
                );
                return Err(error);
            }
        };
        self.mark_bootstrap_publication_confirmed(&account.label)?;
        // The copy must be scheduled before any later KeyPackage or reconcile
        // failure can drop it. Indexer publication itself stays off this path.
        if let Some(copy) = publication.indexer_copy {
            self.app.spawn_public_indexer_copy(copy);
        }
        self.require_relay_lists_served(&account.label).await?;
        Ok((publication.status, Some(publication.profile)))
    }

    /// Fail, leaving setup to retry, until an advertised relay is seen serving
    /// both acknowledged relay lists (mdk#4202). Retries read back the same
    /// signed lists; they never publish new ones.
    async fn require_relay_lists_served(&self, label: &str) -> Result<(), AppError> {
        self.shared.lifecycle().ensure_running()?;
        match self.app.replicate_relay_lists(label).await? {
            // No record (a setup from before mdk#4202, or a damaged file)
            // holds no signed lists to check: finish on the acknowledgements.
            crate::relay_list_replication::RelayListAvailability::Served
            | crate::relay_list_replication::RelayListAvailability::Untracked => Ok(()),
            crate::relay_list_replication::RelayListAvailability::Unconfirmed => {
                Err(AppError::Publish(
                    "no advertised relay serves the account's relay lists yet".into(),
                ))
            }
        }
    }

    async fn setup_relay_lists_for_account(
        &self,
        account: &AccountSummary,
        request: &AccountSetupRequest,
        imports_private_key: bool,
        creates_new_private_key: bool,
        recent_relay_lists: Option<AccountRelayListStatus>,
        login: &crate::nip46::Login,
    ) -> Result<AccountRelayListStatus, AppError> {
        if account.can_sign() {
            if creates_new_private_key && request.default_relays.is_empty() {
                return Err(AppError::MissingDefaultRelays);
            }
            if imports_private_key
                && request.default_relays.is_empty()
                && request.bootstrap_relays.is_empty()
            {
                return Err(AppError::MissingDefaultRelays);
            }
            // A restricted account looks for its lists first: publishing the
            // defaults unseen would replace lists it was never shown.
            if (imports_private_key || request.selected_relays_only)
                && (!request.default_relays.is_empty() || !request.bootstrap_relays.is_empty())
            {
                let bootstrap = AccountRelayListBootstrap::new(
                    request.default_relays.clone(),
                    request.bootstrap_relays.clone(),
                )
                .with_inbox_relays(request.inbox_relays.clone());
                let current_status = if let Some(status) = recent_relay_lists {
                    status
                } else {
                    match bounded_advisory_step(
                        self.shared.observer.performance(),
                        ACCOUNT_DIRECTORY_PREFLIGHT_WAIT,
                        "import_relay_list_status",
                        self.app
                            .directory()
                            .resolve_account_relay_list_status_for_account_id(
                                &account.account_id_hex,
                                directory_discovery_relays_for_setup(request),
                            ),
                    )
                    .await
                    {
                        Some(Ok(status)) => status,
                        Some(Err(error)) => {
                            tracing::debug!(
                                target: "marmot_app::runtime",
                                method = "setup_relay_lists_for_account",
                                error_kind = error.privacy_safe_kind(),
                                "import relay-list discovery failed; refusing to publish defaults"
                            );
                            return self
                                .complete_cached_relay_list_status(&account.label)
                                .or(Err(AppError::from(error)));
                        }
                        None => {
                            return self
                                .complete_cached_relay_list_status(&account.label)
                                .map_err(|_| {
                                    AppError::RelayDirectory(
                                        "relay-list discovery timed out".to_owned(),
                                    )
                                });
                        }
                    }
                };
                if current_status.complete {
                    Ok(current_status)
                } else if !request.publish_missing_relay_lists || request.default_relays.is_empty()
                {
                    Err(AppError::MissingRelayLists(current_status.missing.clone()))
                } else {
                    self.mark_bootstrap_publication_started(&account.label)?;
                    login.phase("publishing_relay_lists");
                    let status = self
                        .app
                        .publish_missing_account_relay_lists_from_status(
                            &account.label,
                            bootstrap,
                            current_status,
                        )
                        .await?;
                    self.mark_bootstrap_publication_confirmed(&account.label)?;
                    Ok(status)
                }
            } else {
                // Keep validation ahead of the durable publication-intent
                // marker; the private publisher repeats these guards at its
                // own boundary before it can be reused independently.
                if request.default_relays.is_empty() && request.bootstrap_relays.is_empty() {
                    return self.app.account_relay_list_status(&account.label);
                }
                if request.default_relays.is_empty() {
                    return Err(AppError::MissingDefaultRelays);
                }
                self.mark_bootstrap_publication_started(&account.label)?;
                let status = self
                    .publish_relay_lists_for_new_account(&account.label, request)
                    .await?;
                self.mark_bootstrap_publication_confirmed(&account.label)?;
                Ok(status)
            }
        } else {
            let bootstrap_relays = directory_bootstrap_relays_for_setup(request);
            if bootstrap_relays.is_empty() {
                return Err(AppError::MissingDefaultRelays);
            }
            Ok(self
                .app
                .directory()
                .resolve_account_relay_list_status_for_account_id(
                    &account.account_id_hex,
                    bootstrap_relays,
                )
                .await?)
        }
    }

    fn mark_bootstrap_publication_started(&self, label: &str) -> Result<(), AppError> {
        if self
            .app
            .account_home()
            .account_setup_state(label)?
            .is_some_and(|state| state.phase == AccountSetupPhase::LocalStateCreated)
        {
            self.app
                .account_home()
                .set_account_setup_phase(label, AccountSetupPhase::BootstrapPublicationStarted)?;
        }
        Ok(())
    }

    fn mark_bootstrap_publication_confirmed(&self, label: &str) -> Result<(), AppError> {
        if self
            .app
            .account_home()
            .account_setup_state(label)?
            .is_some_and(|state| state.phase == AccountSetupPhase::BootstrapPublicationStarted)
        {
            self.app
                .account_home()
                .set_account_setup_phase(label, AccountSetupPhase::BootstrapPublicationConfirmed)?;
        }
        Ok(())
    }

    fn complete_cached_relay_list_status(
        &self,
        label: &str,
    ) -> Result<AccountRelayListStatus, AppError> {
        let status = self.app.account_relay_list_status(label)?;
        if status.complete {
            Ok(status)
        } else {
            Err(AppError::MissingRelayLists(status.missing))
        }
    }

    async fn publish_relay_lists_for_new_account(
        &self,
        label: &str,
        request: &AccountSetupRequest,
    ) -> Result<AccountRelayListStatus, AppError> {
        if request.default_relays.is_empty() && request.bootstrap_relays.is_empty() {
            return self.app.account_relay_list_status(label);
        }
        if request.default_relays.is_empty() {
            return Err(AppError::MissingDefaultRelays);
        }
        self.app
            .publish_account_relay_lists(
                label,
                AccountRelayListBootstrap::new(
                    request.default_relays.clone(),
                    request.bootstrap_relays.clone(),
                )
                .with_inbox_relays(request.inbox_relays.clone()),
            )
            .await
    }

    async fn publish_initial_key_package_for_account(
        &self,
        account: &AccountSummary,
    ) -> Result<usize, AppError> {
        if self
            .app
            .legacy_incomplete_setup_requires_recovery(&account.label)?
        {
            let _ = self
                .app
                .mark_key_package_cutover_replacement_pending(&account.label);
            return Err(AppError::AccountSetupRecoveryRequired);
        }
        if account.external_signing {
            let pending = &self.shared.setup_publications;
            let label = account.label.as_str();
            let (send, receive) = oneshot::channel();
            {
                let mut slots = pending.0.lock().unwrap_or_else(|e| e.into_inner());
                if slots.contains_key(label) {
                    return Err(AppError::AccountSetupRecoveryRequired);
                }
                slots.insert(label.to_owned(), Some(send));
            }
            let _waiter = SetupWaiter { pending, label };
            let commands = self.worker_commands_for_setup(label).await?;
            // An already running worker takes the normal FIFO path.
            if let Some(respond) = pending.take(label) {
                commands
                    .send(AccountWorkerCommand::PublishSetupKeyPackage { respond })
                    .await
                    .map_err(|_| AppError::TransportClosed)?;
            }
            return account_worker_response(receive).await;
        }
        // Publishing through the managed worker avoids the former one-shot
        // session open followed by a second worker session open. The command's
        // `worker_commands` lookup reconciles before dispatch.
        self.publish_setup_key_package(&account.label).await
    }

    fn confirmed_setup_key_package_bytes(&self, label: &str) -> Result<Option<usize>, AppError> {
        Ok(self
            .app
            .account_storage(label)?
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
            .and_then(|lifecycle| lifecycle.current_key_package)
            .map(|key_package| key_package.bytes().len()))
    }

    fn signed_out_account_for_identity(
        &self,
        identity: &str,
    ) -> Result<Option<AccountSummary>, AppError> {
        let account_id = if crate::is_nostr_secret(identity) {
            AccountHome::account_id_for_secret(identity)?
        } else {
            AccountHome::account_id_for_public_key(identity)?
        };
        match self.app.account_home().account(&account_id) {
            Ok(account) if account.local_signing && account.signed_out => Ok(Some(account)),
            Ok(_) => Ok(None),
            Err(AccountHomeError::UnknownAccount(_)) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn legacy_incomplete_account_for_import(&self, nsec: &str) -> Result<bool, AppError> {
        let account_id = AccountHome::account_id_for_secret(nsec)?;
        let account = match self.app.account_home().account(&account_id) {
            Ok(account) if account.local_signing && !account.signed_out => account,
            Ok(_) | Err(AccountHomeError::UnknownAccount(_)) => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        if self
            .app
            .account_home()
            .account_setup_state(&account.label)?
            .is_none()
            && self.app.account_storage_path(&account.label).exists()
            && self
                .app
                .account_storage(&account.label)?
                .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)?
                .is_some_and(|lifecycle| lifecycle.pending_replacement.is_some())
        {
            // Pre-journal MDK could strand an account after persisting the exact
            // replacement but before returning from setup. Adopt that durable
            // attempt into the journal so same-nsec login resumes its bytes.
            // Validate the credential before changing any provenance state.
            if self
                .app
                .account_home()
                .load_signing_keys(&account.label)?
                .public_key()
                .to_hex()
                != account_id
            {
                return Err(AppError::IdentityKeyMismatch);
            }
            self.app.account_home().begin_account_setup_with(
                &account,
                false,
                AccountSetupKind::ImportedIdentity,
                AccountSetupPhase::KeyPackagePublicationStarted,
            )?;
            return Ok(false);
        }
        if !self
            .app
            .legacy_incomplete_setup_requires_recovery(&account.label)?
        {
            return Ok(false);
        }
        let _ = self
            .app
            .mark_key_package_cutover_replacement_pending(&account.label);
        Ok(true)
    }

    fn create_nostr_account_from_setup(
        &self,
        request: &AccountSetupRequest,
        generated: GeneratedIdentity<'_>,
    ) -> Result<AccountSummary, AppError> {
        let result = self.create_nostr_account_from_setup_inner(request, generated);
        self.app.inner.presentation_signals.catalog_changed();
        result
    }

    fn create_nostr_account_from_setup_inner(
        &self,
        request: &AccountSetupRequest,
        generated: GeneratedIdentity<'_>,
    ) -> Result<AccountSummary, AppError> {
        let account_home = self.app.account_home();
        if let Some(nsec) = request.import_nsec.as_deref() {
            let imported = account_home.import_nostr_account_idempotent(nsec)?;
            return Ok(imported.account().clone());
        }
        match request.identity.as_deref() {
            Some(value) => {
                let account = account_home.add_public_account(value)?;
                if let Err(error) = account_home.begin_account_setup_with(
                    &account,
                    false,
                    AccountSetupKind::PublicIdentity,
                    AccountSetupPhase::LocalStateCreated,
                ) {
                    let _ = account_home.remove_account(&account.label);
                    return Err(error.into());
                }
                Ok(account)
            }
            None => {
                let account = match generated {
                    GeneratedIdentity::ResumeOrCreate => {
                        match account_home.resumable_generated_account_setup()? {
                            Some(account) => account,
                            None => account_home.create_nostr_account_for_setup()?,
                        }
                    }
                    GeneratedIdentity::Fresh => account_home.create_nostr_account_for_setup()?,
                    GeneratedIdentity::Continue(account_id_hex) => self
                        .pending_generated_account(account_id_hex)?
                        .ok_or_else(|| {
                            AccountHomeError::UnknownAccount(account_id_hex.to_owned())
                        })?,
                };
                Ok(account)
            }
        }
    }

    /// Undo a failed external-signer setup — delete a freshly created account, or
    /// revert the external_signing promotion on a pre-existing tracked account,
    /// then surface the original error. Without this, a failed public→external
    /// login leaves a torn account: the promotion applied, but the relay-list and
    /// KeyPackage setup that should follow it did not.
    fn rollback_external_signer_setup<T>(
        &self,
        label: &str,
        origin: ExternalSetupOrigin,
        err: AppError,
    ) -> Result<T, AppError> {
        match origin {
            ExternalSetupOrigin::Created => {
                return self.rollback_account_after_setup_failure(label, err);
            }
            ExternalSetupOrigin::Promoted => {
                self.erase_nip46_session(label, Nip46Removal::Recorded)?;
                let account_id_hex = self
                    .app
                    .account_home()
                    .account(label)
                    .map(|account| account.account_id_hex);
                match account_id_hex {
                    Ok(account_id_hex) => {
                        self.app
                            .complete_account_setup_and_wake(label, &account_id_hex)?;
                    }
                    Err(_) => {
                        self.app.account_home().complete_account_setup(label)?;
                    }
                }
                self.app
                    .account_home()
                    .revert_external_signer_upgrade(label)?;
            }
            ExternalSetupOrigin::Existing => {}
        }
        Err(err)
    }

    fn rollback_account_after_setup_failure<T>(
        &self,
        account: &str,
        source: AppError,
    ) -> Result<T, AppError> {
        // Setup probes (e.g. `status()`) may have already cached this account's
        // storage/directory handles. Evict them before the directory is deleted
        // so a later re-import does not reuse a handle bound to the now-unlinked
        // inode. See `drop_account_caches` and mdk#220.
        self.erase_nip46_session(account, Nip46Removal::Recorded)?;
        self.app.drop_account_caches(account);
        if let Err(rollback) = self.app.remove_account_key_package_artifacts(account) {
            return Err(AppError::RelayDirectory(format!(
                "failed to roll back account after setup failure: {source}; rollback error: {rollback}"
            )));
        }
        match self.app.account_home().remove_account(account) {
            Ok(()) => Err(source),
            Err(rollback) => Err(AppError::RelayDirectory(format!(
                "failed to roll back account after setup failure: {source}; rollback error: {rollback}"
            ))),
        }
    }

    fn rollback_import_after_setup_failure<T>(
        &self,
        account: &AccountSummary,
        source: AppError,
    ) -> Result<T, AppError> {
        match self.app.rollback_unpublished_account_setup(account) {
            Ok(()) => Err(source),
            Err(rollback) => Err(AppError::RelayDirectory(format!(
                "failed to roll back account after setup failure: {source}; rollback error: {rollback}"
            ))),
        }
    }

    /// Wait until in-flight create/invite Welcome fanout has finished on every
    /// managed worker. One-shot CLI calls this before [`Self::shutdown`] so the
    /// relay plane is still available for that publish.
    pub async fn drain_in_flight_work(&self) -> Result<(), AppError> {
        let senders = {
            let workers = self.workers.lock().await;
            workers
                .values()
                .map(|worker| worker.commands.clone())
                .collect::<Vec<_>>()
        };
        let mut responses = Vec::with_capacity(senders.len());
        for commands in senders {
            let (respond, response) = oneshot::channel();
            commands
                .send(AccountWorkerCommand::Drain { respond })
                .await
                .map_err(|_| AppError::TransportClosed)?;
            responses.push(response);
        }
        for response in responses {
            response.await.map_err(|_| AppError::TransportClosed)?;
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        self.shared.lifecycle().begin_shutdown();
        #[cfg(any(test, feature = "app-performance-telemetry"))]
        self.shared
            .local_submission_queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.finish_nip46_adoptions(nip46::Nip46AdoptionScope::Runtime)
            .await;
        self.app.stop_emoji_set_installs();
        for task in self.app.abort_all_public_indexer_copies() {
            let _ = task.await;
        }
        self.setup.shutdown_first_phase().await;
        let invite_catch_up_tasks = {
            let mut tasks = self
                .invite_catch_up_tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tasks.accepting = false;
            std::mem::take(&mut tasks.handles)
        };
        // A catch-up may already have passed reconcile's lifecycle check and
        // still be replacing a stale worker. Reap every tracked catch-up
        // before the final worker-map drain so no replacement can escape
        // shutdown. This must run *before* taking `worker_transactions`:
        // catch-up tasks call `catch_up_accounts` -> `reconcile`, which
        // acquires that lock, so awaiting them while holding it would
        // deadlock.
        for task in invite_catch_up_tasks {
            let _ = task.await;
        }
        let _worker_transaction = self.lock_worker_transaction_measured().await;
        self.finish_worker_reapers_unbounded().await;
        // An admitted cancellation or reconcile can register a worker reaper
        // after the first handle snapshot. Cancellation tasks have now joined,
        // and this lock excludes every remaining reaper producer. Reapers do
        // not acquire worker_transactions, so they can safely be joined here.
        self.setup.shutdown_second_phase().await;
        let workers = {
            let mut workers = self.workers.lock().await;
            workers.drain().collect::<Vec<_>>()
        };
        self.register_worker_reapers(workers);
        self.finish_worker_reapers_unbounded().await;
        self.startup_retries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear_all();
    }
}

fn debug_identity_field(identity: &Option<String>) -> Option<&str> {
    identity.as_ref().map(|value| {
        if crate::is_nostr_secret(value) {
            "**redacted**"
        } else {
            value.as_str()
        }
    })
}

enum AccountSetupOperation {
    CreateOrImport,
    CreateIdentityOnly,
    Login,
}

fn validate_account_setup_request(
    request: &AccountSetupRequest,
    operation: AccountSetupOperation,
) -> Result<(), AppError> {
    if let Some(identity) = request.identity.as_deref()
        && crate::is_nostr_secret(identity)
    {
        return Err(AppError::UnexpectedPrivateKey);
    }

    match operation {
        AccountSetupOperation::CreateIdentityOnly | AccountSetupOperation::Login => {
            if request.import_nsec.is_some() {
                return Err(AppError::UnexpectedPrivateKey);
            }
        }
        AccountSetupOperation::CreateOrImport => {}
    }

    if let (Some(identity), Some(nsec)) =
        (request.identity.as_deref(), request.import_nsec.as_deref())
    {
        let from_identity = AccountHome::account_id_for_public_key(identity)?;
        let from_secret = AccountHome::account_id_for_secret(nsec)?;
        if from_identity != from_secret {
            return Err(AppError::IdentityKeyMismatch);
        }
    }

    Ok(())
}

/// Refuse to set up, import or log in to an account whose device group
/// unlinked this device, before anything is read, written or sent for it:
/// coming back is a wipe and a new link (D67).
fn refuse_unlinked(account: &AccountSummary) -> Result<(), AppError> {
    if account.unlinked {
        return Err(AppError::AccountHome(AccountHomeError::AccountUnlinked(
            account.label.clone(),
        )));
    }
    Ok(())
}

fn directory_bootstrap_relays_for_setup(request: &AccountSetupRequest) -> Vec<TransportEndpoint> {
    if request.bootstrap_relays.is_empty() {
        request.default_relays.clone()
    } else {
        request.bootstrap_relays.clone()
    }
}

/// Discovery relay set for the existing-account directory preflight.
///
/// Unions the caller-supplied setup relays with an explicit discovery set so
/// discovery reaches wherever a pre-existing identity actually published its
/// kind:10002/kind:0, without dropping any indexers a caller passes explicitly.
fn directory_discovery_relays_for_setup(request: &AccountSetupRequest) -> Vec<TransportEndpoint> {
    let mut relays = directory_bootstrap_relays_for_setup(request);
    for endpoint in &request.discovery_relays {
        if !relays.contains(endpoint) {
            relays.push(endpoint.clone());
        }
    }
    relays
}

pub(crate) async fn account_worker_response<T>(
    response: oneshot::Receiver<Result<T, AppError>>,
) -> Result<T, AppError> {
    account_worker_response_with_wait(response, APP_RUNTIME_WORKER_RESPONSE_WAIT).await
}

pub(crate) async fn local_account_worker_response<T>(
    response: oneshot::Receiver<Result<T, AppError>>,
) -> Result<T, AppError> {
    account_worker_response_with_wait(response, APP_RUNTIME_LOCAL_WORKER_RESPONSE_WAIT).await
}

pub(crate) async fn long_account_worker_response<T>(
    response: oneshot::Receiver<Result<T, AppError>>,
) -> Result<T, AppError> {
    account_worker_response_with_wait(response, APP_RUNTIME_LONG_WORKER_RESPONSE_WAIT).await
}

pub(crate) async fn long_account_worker_catch_up_response(
    response: oneshot::Receiver<Result<(), AccountCatchUpFailure>>,
) -> Result<(), AppError> {
    match timeout(APP_RUNTIME_LONG_WORKER_RESPONSE_WAIT, response).await {
        Ok(Ok(result)) => result.map_err(AppError::AccountCatchUp),
        Ok(Err(_)) => Err(AppError::TransportClosed),
        Err(_) => Err(AppError::AccountWorkerResponseTimedOut),
    }
}

fn account_catch_up_metric_classification(error: &AppError) -> SyncFailureClassification {
    match error {
        AppError::AccountCatchUp(failure) => failure.classification(),
        _ => SyncFailureClassification::new(
            SyncFailureStage::AccountWorker,
            error.sync_error_class(),
        ),
    }
}

pub(super) async fn account_worker_response_with_wait<T>(
    response: oneshot::Receiver<Result<T, AppError>>,
    wait: Duration,
) -> Result<T, AppError> {
    match timeout(wait, response).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(AppError::TransportClosed),
        Err(_) => Err(AppError::AccountWorkerResponseTimedOut),
    }
}

/// Run blocking storage work from async code without stalling a Tokio
/// worker: on a multi-thread runtime its other tasks move to another thread
/// first (`block_in_place`); a current-thread runtime has none to move, so the
/// work runs inline, as it did before (mdk#3805). Unlike
/// [`blocking_app_task`], it finishes inside the caller's poll.
pub(crate) fn run_blocking_in_place<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

/// Only call [`run_blocking_in_place`] when the owning worker opted in
/// (guaranteed spawned multi-thread Tokio worker task, never a `LocalSet`).
pub(crate) fn maybe_block_in_place<T>(enabled: bool, work: impl FnOnce() -> T) -> T {
    if enabled {
        run_blocking_in_place(work)
    } else {
        work()
    }
}

pub(crate) async fn blocking_app_task<T>(
    task: impl FnOnce() -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError>
where
    T: Send + 'static,
{
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|err| AppError::BlockingTask(err.to_string()))?
}

/// What a notification wake reports from: the runtime's events since the
/// listener was made, less what it already reported.
///
/// A wake-collection runtime (`CursorPersistence::Frozen`, the iOS NSE) keeps
/// one for its whole life, made with the runtime: its worker can read a
/// message over an open socket before that message's push wakes the runtime,
/// and the listener holds that event for the next wake (#3939). Any other
/// runtime makes one per wake, so a wake never reports again what the
/// foreground already received live.
///
/// The event channel is bounded (`RUNTIME_EVENT_CAPACITY`), so a listener
/// that falls behind lags rather than grows. A lagged wake rebuilds from the
/// stored messages received since the listener was made, as
/// `subscribe_notifications` does, and reports only what it has not reported.
struct WakeNotificationListener {
    events: broadcast::Receiver<MarmotAppEvent>,
    /// Events taken off `events` that no wake has finished projecting. They
    /// stay here, not in the wake, so a wake the host cancels leaves them to
    /// the next one.
    pending: WakeNotificationDrain,
    recovery_watermark: u64,
    reported: MessageSubscriptionSeenIds,
}

impl WakeNotificationListener {
    fn new(events: &RuntimeEventSender) -> Self {
        // Read before subscribing, so the receiver misses nothing newer.
        let recovery_watermark = notifications::unix_now_seconds();
        Self {
            events: events.subscribe(),
            pending: WakeNotificationDrain::default(),
            recovery_watermark,
            reported: MessageSubscriptionSeenIds::with_limit(MESSAGE_SUBSCRIPTION_SEEN_ID_LIMIT),
        }
    }

    async fn collect(&mut self, app: &MarmotApp, wait: Duration) -> Vec<NotificationUpdate> {
        drain_wake_notification_events(&mut self.events, &mut self.pending, wait).await;
        let mut notifications = project_wake_notification_events(
            app.clone(),
            self.pending.clone(),
            Some(self.recovery_watermark),
        )
        .await
        .unwrap_or_default();
        self.pending = WakeNotificationDrain::default();
        notifications.retain(|update| self.reported.should_emit(update.delivery_key.clone()));
        notifications
    }
}

#[derive(Clone, Default)]
struct WakeNotificationDrain {
    events: Vec<MarmotAppEvent>,
    lagged: bool,
}

impl WakeNotificationDrain {
    fn push(&mut self, event: MarmotAppEvent) {
        // Held events stay within the channel's bound; past it, the wake
        // rebuilds from storage as it does for a lag.
        if self.events.len() >= RUNTIME_EVENT_CAPACITY {
            self.events.clear();
            self.lagged = true;
        }
        self.events.push(event);
    }
}

async fn drain_wake_notification_events(
    events: &mut broadcast::Receiver<MarmotAppEvent>,
    drained: &mut WakeNotificationDrain,
    remaining: Duration,
) {
    let drain_until = Instant::now() + remaining;
    loop {
        match events.try_recv() {
            Ok(event) => drained.push(event),
            Err(broadcast::error::TryRecvError::Empty) => {
                if Instant::now() >= drain_until {
                    break;
                }
                match timeout(
                    drain_until.saturating_duration_since(Instant::now()),
                    events.recv(),
                )
                .await
                {
                    Ok(Ok(event)) => drained.push(event),
                    Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                        drained.lagged = true;
                        continue;
                    }
                    Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => break,
                }
            }
            Err(broadcast::error::TryRecvError::Lagged(_)) => {
                drained.lagged = true;
                continue;
            }
            Err(broadcast::error::TryRecvError::Closed) => break,
        }
    }
}

async fn project_wake_notification_events(
    app: MarmotApp,
    drain: WakeNotificationDrain,
    min_observed_at: Option<u64>,
) -> Result<Vec<NotificationUpdate>, AppError> {
    blocking_app_task(move || {
        // #639: one resolver shared across the drained batch so repeated
        // settings/group/directory-user lookups are memoized instead of
        // re-opening SQLCipher / directory caches per event.
        let mut resolver = notifications::NotificationResolver::default();
        let mut notifications = Vec::new();
        for event in &drain.events {
            collect_notification_update_from_event(&app, &mut resolver, event, &mut notifications);
        }
        if drain.lagged {
            notifications.extend(notifications::recover_notification_updates(
                &app,
                min_observed_at,
            )?);
        }
        Ok(notifications::dedupe_notification_updates(notifications))
    })
    .await
}

fn collect_notification_update_from_event(
    app: &MarmotApp,
    resolver: &mut notifications::NotificationResolver,
    event: &MarmotAppEvent,
    notifications: &mut Vec<NotificationUpdate>,
) {
    match notifications::notification_update_from_event_cached(app, resolver, event) {
        Ok(Some(update)) => notifications.push(update),
        Ok(None) | Err(AppError::NotificationsDisabled) => {}
        Err(_) => {
            tracing::warn!(
                target: "marmot_app::notifications",
                method = "collect_notifications_after_wake",
                error_code = "notification_projection_skipped",
                "notification projection skipped",
            );
        }
    }
}

/// Choose a generated account's setup profile and whether to cache it.
///
/// A caller-selected profile applies only in `LocalStateCreated`. After that a
/// background bootstrap may already hold its snapshot, taken off the setup
/// lock: the cached profile, or this same key-derived fallback when none was
/// cached. Ignoring the selection then keeps the result equal to what is
/// published; later changes are ordinary profile edits.
fn generated_setup_profile(
    account_id_hex: &str,
    phase: AccountSetupPhase,
    cached: Option<UserProfileMetadata>,
    initial: Option<UserProfileMetadata>,
    now: u64,
) -> (UserProfileMetadata, bool) {
    let initial = initial.filter(|_| phase == AccountSetupPhase::LocalStateCreated);
    match (initial, cached) {
        (Some(mut selected), _) => {
            stamp_published_profile_created_at(&mut selected, now);
            (selected, true)
        }
        (None, Some(cached)) => (cached, false),
        (None, None) => {
            let pseudonym = default_profile_pseudonym(account_id_hex);
            let profile = UserProfileMetadata {
                name: Some(pseudonym.clone()),
                display_name: Some(pseudonym),
                created_at: now,
                ..UserProfileMetadata::default()
            };
            (profile, true)
        }
    }
}

/// Stamp a just-published profile's `created_at` so the locally cached
/// own-account entry is protected against stale relay copies.
///
/// FFI callers construct `UserProfileMetadata` with `created_at == 0` (the
/// `From<UserProfileMetadataFfi>` impl hardcodes it). Caching a zero stamp via
/// `remember_directory_profile` makes the entry lose to *any* fetched kind-0 in
/// `remember_directory_profile_if_newer`, which only keeps the cache when
/// `cached.created_at > fetched.created_at`. A `now` stamp matches the authored
/// kind-0 event and keeps the local edit visible until the new event
/// propagates. Callers that already carry a non-zero `created_at` (e.g. the
/// default-profile path) are left untouched.
fn stamp_published_profile_created_at(profile: &mut UserProfileMetadata, now: u64) {
    if profile.created_at == 0 {
        profile.created_at = now;
    }
}

fn newest_user_profile(
    cached: Option<UserProfileMetadata>,
    fetched: Option<UserProfileMetadata>,
) -> Option<UserProfileMetadata> {
    match (cached, fetched) {
        (Some(cached), Some(fetched)) if cached.created_at >= fetched.created_at => Some(cached),
        (_, Some(fetched)) => Some(fetched),
        (cached, None) => cached,
    }
}

fn merge_user_profile_update(
    mut current: UserProfileMetadata,
    update: UserProfileMetadata,
) -> UserProfileMetadata {
    current.name = update.name;
    current.display_name = update.display_name;
    current.about = update.about;
    current.picture = update.picture;
    if update.banner.is_some() {
        current.banner = update.banner;
    }
    current.nip05 = update.nip05;
    current.lud16 = update.lud16;
    current.created_at = update.created_at;
    current.source_relays = update.source_relays;
    if !update.extra.is_empty() {
        current.extra = update.extra;
    }
    current
}

#[cfg(test)]
pub(crate) mod tests;

/// Whether a group's membership counts as social proximity for user search.
///
/// A group only speaks for who you know while you are actually in it: an
/// invite you have not accepted is not a relationship yet, and one you left or
/// were removed from has stopped being one. A group the engine froze cannot
/// answer for its membership at all.
pub(crate) fn group_contributes_co_members(group: &AppGroupRecord) -> bool {
    !group.pending_confirmation
        && !group.unrecoverable
        && matches!(group.self_membership, crate::SelfMembership::Member)
}

mod moderation;

mod account_attachment_history;
pub use account_attachment_history::{
    AccountAttachmentCursor, AccountAttachmentEntry, AccountAttachmentPage,
    AccountAttachmentPageRead, AccountAttachmentQuery, AccountAttachmentVersion,
};

#[cfg(test)]
mod network_policy_admission_tests;

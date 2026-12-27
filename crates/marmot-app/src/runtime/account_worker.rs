//! Per-account worker: command surface, the worker loop, reconnect backoff,
//! and the runtime-event publishing helpers the loop drives.

mod attachments;
mod fanout_tails;
#[cfg(test)]
#[path = "account_worker/tests/isolation_tests.rs"]
pub(crate) mod isolation_tests;
mod push_triggers;
mod read_queue;
pub(crate) mod recovery_credits;
mod relay_checks;
mod schedule;
mod sign_in_reads;
mod welcome_route_lookups;
mod welcome_runs;

#[cfg(any(test, feature = "app-performance-telemetry"))]
pub(crate) use read_queue::UnitKind;
#[cfg(any(test, feature = "app-performance-telemetry"))]
use read_queue::run_as_account_worker;
pub(crate) use read_queue::{
    HostCommandReceivers, QueuedCommand, ReadClass, ReadReply, WorkerCommands, WorkerInbox,
    WorkerLane, WorkerReply, WorkerUnit, WorkerUnitGauge, observe_on_account_worker,
};
#[cfg(test)]
pub(crate) use read_queue::{TestWorkerReceiver, test_worker_channel, test_worker_queue};

use crate::RuntimePerformanceOperation as RuntimeOp;
use marmot_observability::{Observation, Outcome as TelemetryOutcome};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_AGENT_STREAM_START;
use cgka_traits::engine::KeyPackage;
use cgka_traits::{GroupId, SecretBytes};
use futures::FutureExt;
use marmot_account::{AccountHomeError, AccountSetupKind, AccountSetupPhase, AccountSetupState};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
#[cfg(test)]
use tokio::time::timeout;
use tokio::time::{Instant as TokioInstant, MissedTickBehavior, Sleep, interval, sleep};
use zeroize::Zeroizing;

use super::conversation_window::{
    CapturedConversation, ConversationWindowError, capture_conversation,
};
use super::{
    MarmotAppEvent, RuntimeAccountError, RuntimeEventSender, RuntimeGroupEvent, RuntimeLifecycle,
    RuntimeMessageReceived, RuntimeProjectionUpdate, RuntimeSharedServices,
    runtime_shutdown_requested, wait_for_runtime_shutdown,
};
use crate::client::history_recovery::recovery_runner::host::{
    RunnerTurn, RunnerTurnKind, SpawnedRunner, next_runner_turn,
};
use crate::client::read_state::{ReadStateReader, ReadStateSender, UploadsInFlight};
use crate::client::{
    CommittedSyncProgress, DrainCompletion, EncryptedMediaUploadFinish,
    PreparedGroupImageUploadStart, RetainedSendWake,
};
use crate::messages::AppMessageIntent;
use crate::performance_timer::PerformanceTimer;
use crate::{
    ACCOUNT_WORKER_RECONNECT_BASE_DELAY, ACCOUNT_WORKER_RECONNECT_JITTER_MAX_MS,
    ACCOUNT_WORKER_RECONNECT_MAX_DELAY, APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT, AccountCatchUpFailure,
    AppBlobEndpoint, AppClient, AppCreateGroupOptions, AppDisbandRequest, AppError,
    AppGroupMemberRecord, AppGroupMlsState, AppGroupRecord, AppPreparedGroupImageUpload,
    AppProjectionUpdate, AppQuarantinedGroup, CanonicalCreatedGroup, ChatListUpdateTrigger,
    ClassifiedSyncFailure, ConvergenceScheduleState, EpochBackfillRunOutcome,
    GroupInviteDeclineResult, MaintenanceRunSummary, MarmotApp, MarmotRelayPlane,
    MediaAttachmentReference, MediaDownloadResult, MediaUploadResult, NotificationSettings,
    PendingWelcomeDelivery, PushPlatform, PushRegistration, PushRegistrationShareOutcome,
    PushRegistrationSyncResult, PushServerKemConfig, RetentionSweepReport,
    SecureDeleteExpiredResult, SendSummary, SyncSummary,
};
use marmot_observability::{AppPerformanceOperation, SyncFailureClassification, SyncFailureStage};

pub(crate) struct ManagedAccountWorker {
    pub(super) ready: bool,
    pub(crate) handle: JoinHandle<()>,
    pub(crate) commands: WorkerCommands,
    pub(crate) media_admission: Arc<Semaphore>,
    pub(crate) shutdown: oneshot::Sender<()>,
    /// Which long unit the worker is inside, for host-read telemetry.
    pub(crate) unit: WorkerUnitGauge,
    /// The worker's published read state, A, which the account reads
    /// answer from (mdk#3273).
    pub(crate) read_state: ReadStateReader,
    /// The worker's inbox checks' state, which `account_relay_health` reads.
    pub(crate) relay_checks: watch::Receiver<crate::relay_health::CheckSnapshot>,
    /// Tracks detached async/blocking tasks spawned for this worker so
    /// shutdown cancels and drains them even if the worker panics or is
    /// aborted at the shutdown timeout (mdk#3801).
    pub(crate) tasks: WorkerTaskScope,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayConfigWork {
    Idle,
    Ready,
    /// A failed update retries on the worker's schedule (mdk#3265).
    Retry,
}

impl ManagedAccountWorker {
    pub(crate) fn lane(&self) -> WorkerLane {
        WorkerLane::new(
            self.commands.clone(),
            self.unit.clone(),
            self.read_state.clone(),
        )
    }

    pub(crate) async fn shutdown(self) {
        self.shutdown_with_timeout(APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT)
            .await;
    }

    pub(crate) async fn shutdown_with_timeout(self, wait: Duration) {
        let _ = self.shutdown.send(());
        let mut handle = self.handle;
        tokio::select! {
            result = &mut handle => {
                if let Err(err) = result {
                    tracing::debug!(
                        target: "marmot_app::runtime",
                        method = "shutdown",
                        error_kind = if err.is_panic() { "panic" } else { "cancelled" },
                        "managed account worker exited during shutdown",
                    );
                }
            }
            _ = sleep(wait) => {
                tracing::warn!(
                    target: "marmot_app::runtime",
                    method = "shutdown",
                    "managed account worker shutdown timed out; aborting",
                );
                handle.abort();
                // Reaping is the ownership handoff: the task owns AppClient,
                // whose drop releases the account-session guard. Do not return
                // until cancellation has run its destructors, or a replacement
                // worker could race the still-live engine.
                let _ = handle.await;
            }
        }
        // Cancel and drain any worker-owned detached async/blocking tasks even
        // when the worker panicked or was aborted past the shutdown deadline.
        self.tasks.end().await;
    }
}

/// The pre-ready step an account worker is in (mdk#1911).
///
/// The startup path records nothing durable until the worker is ready, so
/// each step is an in-flight span on its runtime operation instead. The set is
/// closed and names only steps; it is exported as a runtime operation name,
/// never with account context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum AccountStartupStage {
    /// The worker task exists but has not submitted its blocking open.
    Spawned,
    /// The blocking open is waiting for a blocking-pool thread.
    OpenQueued,
    /// `ensure_account_state`: first account database open, under the
    /// process-wide account-state lock.
    AccountState,
    /// `open_account`: session-owner claim, SQLCipher key and session open,
    /// and seeded group hydration.
    SessionOpen,
    /// Synchronous account-storage restore after the session opened:
    /// recovery owner, startup history request, receipts and durable sweeps.
    ClientRestore,
    /// The worker holds its client and is recording open timings and reading
    /// the setup journal before it signals ready.
    ReadyHandoff,
}

impl AccountStartupStage {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Spawned => "spawned",
            Self::OpenQueued => "open_queued",
            Self::AccountState => "account_state",
            Self::SessionOpen => "session_open",
            Self::ClientRestore => "client_restore",
            Self::ReadyHandoff => "ready_handoff",
        }
    }

    /// The runtime operation that carries this stage's spans.
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    pub(crate) const fn operation(self) -> RuntimeOp {
        match self {
            Self::Spawned => RuntimeOp::AccountStartupSpawned,
            Self::OpenQueued => RuntimeOp::AccountStartupOpenQueued,
            Self::AccountState => RuntimeOp::AccountStartupAccountState,
            Self::SessionOpen => RuntimeOp::AccountStartupSessionOpen,
            Self::ClientRestore => RuntimeOp::AccountStartupClientRestore,
            Self::ReadyHandoff => RuntimeOp::AccountStartupReadyHandoff,
        }
    }
}

/// The stage a starting worker is in and its open span, shared by the worker,
/// its blocking open and its ready-waiter.
///
/// Entering a stage completes the previous span. The last clone to drop ends
/// an open span as cancelled, so a blocking open that outlives its aborted
/// worker keeps its stage in flight until the open itself moves on.
///
/// Entering a stage, and each migration an open of the account's database
/// applies, also counts as progress: the ready-waiter gives up only on a
/// startup that made none for its whole wait (mdk#3145).
#[derive(Clone, Debug)]
pub(crate) struct AccountStartupProgress {
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    telemetry: marmot_observability::PerformanceRecorder,
    state: Arc<Mutex<StartupStageState>>,
    account_open: Arc<AccountOpenProgress>,
}

/// When an open of one account's database last applied a migration,
/// whichever caller ran it. A fresh database's first open applies every
/// migration, and a relay-list publish or the directory's block-list
/// reconcile can be the one running it while the starting worker waits on the
/// database's open lock (mdk#3145).
#[derive(Debug, Default)]
pub(crate) struct AccountOpenProgress(Mutex<Option<TokioInstant>>);

impl AccountOpenProgress {
    pub(crate) fn migration_applied(&self) {
        *self.last_migration() = Some(TokioInstant::now());
    }

    fn last_migration(&self) -> std::sync::MutexGuard<'_, Option<TokioInstant>> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[derive(Debug)]
struct StartupStageState {
    stage: AccountStartupStage,
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    span: StageSpan,
    stage_entered: TokioInstant,
}

/// A starting worker made no progress for its whole ready-wait.
#[derive(Debug)]
pub(crate) struct StartupStalled;

#[cfg(any(test, feature = "app-performance-telemetry"))]
#[derive(Debug, Default)]
struct StageSpan {
    observation: Option<Observation>,
    /// The ready-wait expired in this stage: the span ends as a timeout,
    /// whenever and however it ends.
    expired: bool,
}

#[cfg(any(test, feature = "app-performance-telemetry"))]
impl StageSpan {
    fn end(&mut self, outcome: TelemetryOutcome) {
        if let Some(observation) = self.observation.take() {
            observation.finish(if self.expired {
                TelemetryOutcome::Timeout
            } else {
                outcome
            });
        }
    }
}

#[cfg(any(test, feature = "app-performance-telemetry"))]
impl Drop for StageSpan {
    fn drop(&mut self) {
        self.end(TelemetryOutcome::Cancelled);
    }
}

impl AccountStartupProgress {
    /// Open the `Spawned` span of a worker about to be spawned for the
    /// account whose database opens report to `account_open`.
    pub(crate) fn new(
        telemetry: &marmot_observability::PerformanceRecorder,
        account_open: Arc<AccountOpenProgress>,
    ) -> Self {
        #[cfg(not(any(test, feature = "app-performance-telemetry")))]
        let _ = telemetry;
        let stage = AccountStartupStage::Spawned;
        #[cfg(any(test, feature = "app-performance-telemetry"))]
        let span = StageSpan {
            observation: Some(telemetry.observe(stage.operation())),
            expired: false,
        };
        Self {
            #[cfg(any(test, feature = "app-performance-telemetry"))]
            telemetry: telemetry.clone(),
            state: Arc::new(Mutex::new(StartupStageState {
                stage,
                #[cfg(any(test, feature = "app-performance-telemetry"))]
                span,
                stage_entered: TokioInstant::now(),
            })),
            account_open,
        }
    }

    pub(crate) fn enter(&self, stage: AccountStartupStage) {
        #[cfg(any(test, feature = "app-performance-telemetry"))]
        let next = StageSpan {
            observation: Some(self.telemetry.observe(stage.operation())),
            expired: false,
        };
        let mut state = self.state();
        state.stage = stage;
        state.stage_entered = TokioInstant::now();
        #[cfg(any(test, feature = "app-performance-telemetry"))]
        {
            let mut previous = std::mem::replace(&mut state.span, next);
            drop(state);
            previous.end(TelemetryOutcome::Success);
        }
    }

    fn last_progress(&self) -> TokioInstant {
        let stage_entered = self.state().stage_entered;
        let migrated = *self.account_open.last_migration();
        migrated.map_or(stage_entered, |migrated| migrated.max(stage_entered))
    }

    /// Wait for the worker's ready signal until its startup has made no
    /// progress for `stall`. A long open that keeps moving, such as a fresh
    /// database applying every migration on a slow disk, is not stuck; the
    /// blocking open cannot be cancelled anyway, so giving up on it would only
    /// fail the caller of a startup that is about to finish.
    pub(crate) async fn wait_ready<T>(
        &self,
        mut ready: oneshot::Receiver<T>,
        stall: Duration,
    ) -> Result<Result<T, oneshot::error::RecvError>, StartupStalled> {
        loop {
            let deadline = self.last_progress() + stall;
            match tokio::time::timeout_at(deadline, &mut ready).await {
                Ok(result) => return Ok(result),
                Err(_) if self.last_progress() + stall > TokioInstant::now() => {}
                Err(_) => return Err(StartupStalled),
            }
        }
    }

    /// End the current stage's span: the worker signalled ready, or its open
    /// failed.
    pub(crate) fn finish(&self, outcome: TelemetryOutcome) {
        #[cfg(any(test, feature = "app-performance-telemetry"))]
        {
            let mut span = std::mem::take(&mut self.state().span);
            span.end(outcome);
        }
        #[cfg(not(any(test, feature = "app-performance-telemetry")))]
        let _ = outcome;
    }

    /// Mark the ready-wait expired in the current stage and name it. The span
    /// stays in flight for as long as the worker's open is in that stage.
    pub(crate) fn expire(&self) -> AccountStartupStage {
        #[cfg(any(test, feature = "app-performance-telemetry"))]
        {
            let mut state = self.state();
            state.span.expired = true;
            state.stage
        }
        #[cfg(not(any(test, feature = "app-performance-telemetry")))]
        {
            self.state().stage
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, StartupStageState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

pub(crate) struct AccountWorkerRuntime {
    pub(crate) app: MarmotApp,
    pub(crate) account_label: String,
    pub(crate) account_id_hex: String,
    pub(crate) relay_plane: MarmotRelayPlane,
    pub(crate) events: RuntimeEventSender,
    pub(crate) lifecycle: RuntimeLifecycle,
    pub(crate) shared: RuntimeSharedServices,
    /// Fired once when the device group unlinks this device and the worker
    /// stops, so the runtime deactivates the account (mdk#2628 D67).
    pub(crate) unlinked: oneshot::Sender<()>,
    /// The gauge the worker sets while it is inside a long unit.
    pub(crate) unit: WorkerUnitGauge,
    /// The sending half of A, which the client's publisher takes.
    pub(crate) read_state: ReadStateSender,
    /// Where the worker publishes its inbox checks' state for
    /// `account_relay_health`.
    pub(crate) relay_checks: watch::Sender<crate::relay_health::CheckSnapshot>,
    /// Shared task scope owned alongside the managed handle so forced shutdown
    /// can still cancel and drain detached worker tasks (mdk#3801).
    pub(crate) tasks: WorkerTaskScope,
}

pub(crate) enum GroupCreationRequest {
    Group {
        name: String,
        members: Vec<String>,
        prepared_image_upload_id: Option<String>,
    },
    Direct {
        peer_account_id_hex: String,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct AccountCatchUpOutcome {
    pub(crate) start_seq: u64,
    pub(crate) result: Result<(), AccountCatchUpFailure>,
}

pub(crate) enum AccountWorkerCommand {
    CatchUp {
        respond: oneshot::Sender<AccountCatchUpOutcome>,
    },
    /// The host observed usable connectivity after an outage. Interrupt
    /// transport-failure backoff for already-durable convergence work; this
    /// signal never creates or replays application work on its own.
    ConnectivityRestored {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    /// Startup-coalesced catch-up response held in the same FIFO as deferred
    /// mutations so later live reads cannot bypass those mutations.
    StartupCatchUpResult {
        outcome: AccountCatchUpOutcome,
        respond: oneshot::Sender<AccountCatchUpOutcome>,
    },
    RepairFullHistory {
        respond: oneshot::Sender<Result<(), AccountCatchUpFailure>>,
    },
    CreateGroup {
        queued_at: PerformanceTimer,
        request: Box<GroupCreationRequest>,
        options: Box<AppCreateGroupOptions>,
        respond: oneshot::Sender<Result<crate::GroupMemberResult<CanonicalCreatedGroup>, AppError>>,
    },
    StagePreparedGroupImage {
        plaintext: Vec<u8>,
        media_type: String,
        respond: oneshot::Sender<Result<AppPreparedGroupImageUpload, AppError>>,
    },
    UploadPreparedGroupImage {
        admission: OwnedSemaphorePermit,
        upload_id: String,
        server: Option<String>,
        respond: oneshot::Sender<Result<AppPreparedGroupImageUpload, AppError>>,
    },
    PreparedGroupImageStatus {
        upload_id: String,
        respond: ReadReply<Result<AppPreparedGroupImageUpload, AppError>>,
    },
    PreparedGroupImages {
        respond: ReadReply<Result<Vec<AppPreparedGroupImageUpload>, AppError>>,
    },
    Members {
        group_id: GroupId,
        respond: ReadReply<Result<Vec<AppGroupMemberRecord>, AppError>>,
    },
    /// `group_co_members` read live, for a read A can't answer exactly
    /// (before the first publish, or a failure with no exact copy).
    GroupCoMembers {
        respond: ReadReply<Result<Vec<String>, AppError>>,
    },
    MemberIdsPage {
        group_ids: Vec<GroupId>,
        respond: ReadReply<Result<Vec<crate::AppGroupMemberIds>, AppError>>,
    },
    CaptureConversation {
        queued: Option<Box<Observation>>,
        group_id: GroupId,
        query: Box<storage_sqlite::ConversationWindowQuery>,
        store_epoch: Vec<u8>,
        observer: Option<std::sync::Weak<super::SendCapture>>,
        respond: ReadReply<Result<CapturedConversation, ConversationWindowError>>,
    },
    GroupMlsState {
        group_id: GroupId,
        respond: ReadReply<Result<AppGroupMlsState, AppError>>,
    },
    GroupRoster {
        group_id: GroupId,
        respond: ReadReply<Result<crate::groups::AppGroupRosterSession, AppError>>,
    },
    /// A group read's hydration request (mdk#3273 PR 4): the read's version
    /// of A shows these groups seeded but not hydrated. The worker hydrates
    /// them in order at this command's queue position, publishes, and
    /// acknowledges with the version it published.
    HydrateGroups {
        group_ids: Vec<GroupId>,
        respond: ReadReply<Result<crate::client::read_state::HydrationAck, AppError>>,
    },
    EnableGroupDisbanding {
        group_id: GroupId,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    AccountDevicesActivation {
        group_id: GroupId,
        respond: ReadReply<Result<crate::AppAccountDevicesReadiness, AppError>>,
    },
    EnableAccountDevices {
        group_id: GroupId,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    DisbandGroup {
        group_id: GroupId,
        respond: oneshot::Sender<Result<AppDisbandRequest, AppError>>,
    },
    AcknowledgeDisbandFailure {
        group_id: GroupId,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    QuarantinedGroups {
        respond: ReadReply<Result<Vec<AppQuarantinedGroup>, AppError>>,
    },
    NetworkStartupSettled {
        respond: oneshot::Sender<()>,
    },
    /// Wait until in-flight create/invite Welcome fanout (and any mutations
    /// queued ahead of this command) have finished, then reply. One-shot CLI
    /// uses this before shutting the relay plane.
    Drain {
        respond: oneshot::Sender<()>,
    },
    RetryHydrateQuarantinedGroup {
        group_id: GroupId,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    SafeExportSecret {
        group_id: GroupId,
        component_id: cgka_traits::AppComponentId,
        respond: ReadReply<Result<SecretBytes, AppError>>,
    },
    ExporterSecret {
        group_id: GroupId,
        label: String,
        length: usize,
        respond: ReadReply<Result<SecretBytes, AppError>>,
    },
    InviteMembers {
        group_id: GroupId,
        members: Vec<String>,
        initial_admins: Vec<String>,
        member_resolution: crate::MemberResolutionPolicy,
        respond: oneshot::Sender<Result<crate::GroupMemberResult<SendSummary>, AppError>>,
    },
    InviteMembersWithPlan {
        group_id: GroupId,
        members: Vec<String>,
        initial_admins: Vec<String>,
        member_resolution: crate::MemberResolutionPolicy,
        respond: oneshot::Sender<Result<crate::AppInviteMembersOutcome, AppError>>,
    },
    RemoveMembers {
        group_id: GroupId,
        members: Vec<String>,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    LeaveGroup {
        group_id: GroupId,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    CancelLeave {
        group_id: GroupId,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    DismissReInitSuccessorNotice {
        group_id: GroupId,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    /// Stage 1 of `sign_out_and_wipe` for one chat (mdk#2818).
    LeaveGroupForSignOut {
        group_id: GroupId,
        respond: oneshot::Sender<Result<crate::client::sign_out::SignOutLeave, AppError>>,
    },
    /// Where an admin's sign-out leave from one chat stands (mdk#2818).
    SignOutAdminLeave {
        group_id: GroupId,
        respond: oneshot::Sender<Result<crate::client::sign_out::SignOutAdminLeave, AppError>>,
    },
    ForgetGroupLocal {
        group_id: GroupId,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },

    DeleteGroupLocal {
        group_id: GroupId,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    GroupRecoveryStatus {
        group_id: GroupId,
        respond: ReadReply<Result<crate::GroupRecoveryStatus, AppError>>,
    },
    HistoryNotices {
        respond: ReadReply<Result<Vec<crate::HistoryNotice>, AppError>>,
    },
    AccountRecoveryStatus {
        respond: ReadReply<Result<crate::AccountRecoveryStatus, AppError>>,
    },
    LinkedDevices {
        respond: ReadReply<Result<Vec<crate::LinkedDevice>, AppError>>,
    },
    ChatHistoryImports {
        respond: ReadReply<Result<Vec<crate::ChatHistoryImport>, AppError>>,
    },
    KeyPackageRefreshOverdue {
        respond: ReadReply<Result<bool, AppError>>,
    },
    UnrecognizedSignIns {
        respond: ReadReply<Result<Vec<crate::UnrecognizedSignIn>, AppError>>,
    },
    AnswerSignIn {
        slot_id_hex: String,
        response: crate::SignInResponse,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    CheckSignIns {
        respond: oneshot::Sender<Result<Vec<crate::UnrecognizedSignIn>, AppError>>,
    },
    /// Check the account's inbox and NIP-65 relays (relay health); refused with
    /// `RelayCheckRunning` while a check runs.
    CheckRelays {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    /// Re-evaluate announced relay health after a dismissal change so the
    /// worker's debounce cache stays coherent and `RelayHealthChanged` fires once.
    /// Replies `true` when the worker published the update and `false` if handled
    /// through the fallback arm while another unit held the client.
    RefreshRelayHealth {
        respond: oneshot::Sender<bool>,
    },
    StartFresh {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    StartedFresh {
        respond: ReadReply<Result<bool, AppError>>,
    },
    CompromiseWarning {
        respond: ReadReply<Result<Vec<crate::CompromiseWarningItem>, AppError>>,
    },
    DismissCompromiseWarning {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    PeerPqKeyAlerts {
        respond: ReadReply<Result<Vec<crate::PeerPqKeyAlert>, AppError>>,
    },
    ConfirmPeerPqKey {
        account_id_hex: String,
        observed_pq_key_hash_hex: Option<String>,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    DismissPeerPqKeyAlert {
        account_id_hex: String,
        observed_pq_key_hash_hex: Option<String>,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    RenameLinkedDevice {
        slot_id_hex: String,
        label: String,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    UpdateLinkedDeviceSettings {
        slot_id_hex: String,
        add_to_all_chats: Option<bool>,
        bring_history: Option<bool>,
        keep_while_inactive: Option<bool>,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    RemoveLinkedDevice {
        slot_id_hex: String,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    RemovedDeviceLeftoverChats {
        respond: ReadReply<Result<u32, AppError>>,
    },
    ChatsClosedToLinkedDevices {
        respond: ReadReply<Result<Vec<crate::ChatClosedToLinkedDevices>, AppError>>,
    },
    DeviceSecurityStatus {
        respond: ReadReply<Result<crate::DeviceSecurityStatus, AppError>>,
    },
    SignOutThroughSiblingsStep {
        respond: oneshot::Sender<Result<crate::client::sign_out::SiblingSignOut, AppError>>,
    },
    BeginRecoveryWords {
        respond: oneshot::Sender<Result<crate::RecoveryWords, AppError>>,
    },
    ConfirmRecoveryWords {
        answers: Zeroizing<Vec<String>>,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    CancelRecoveryWords {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    TurnOffBackups {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    RunDueBackupPass {
        respond: oneshot::Sender<Result<Option<watch::Receiver<bool>>, AppError>>,
    },
    BeginBackupRestore {
        words: crate::BackupRestoreWords,
        respond: oneshot::Sender<Result<crate::BackupRestoreStatus, AppError>>,
    },
    CancelBackupRestore {
        operation: crate::BackupRestoreId,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    BackupRestoreStatus {
        respond: ReadReply<Result<crate::BackupRestoreStatus, AppError>>,
    },
    WatchBackupRestore {
        respond: ReadReply<Result<crate::BackupRestoreWatch, AppError>>,
    },
    HistoryImportProvenance {
        group_id: GroupId,
        event_id: String,
        respond: ReadReply<Result<Option<crate::HistoryImportProvenance>, AppError>>,
    },
    BackupHistoryAvailability {
        group_id: GroupId,
        respond: ReadReply<Result<Vec<crate::BackupHistoryAvailability>, AppError>>,
    },
    BackupSettings {
        respond: ReadReply<Result<crate::BackupSettings, AppError>>,
    },
    DismissHistoryNotice {
        notice_id: String,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    AcknowledgeGroupCatchingUp {
        group_id: GroupId,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    AcknowledgeGroupCommitUndelivered {
        group_id: GroupId,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    GroupCommitDelivery {
        group_id: GroupId,
        respond: ReadReply<Result<Option<crate::GroupCommitDelivery>, AppError>>,
    },
    GroupChangesNotDelivered {
        group_id: GroupId,
        respond: ReadReply<Result<Vec<crate::GroupChangeNotDelivered>, AppError>>,
    },
    GroupPendingCommit {
        group_id: GroupId,
        respond: ReadReply<Result<Option<crate::GroupPendingCommit>, AppError>>,
    },
    AcknowledgeChangeNotDelivered {
        group_id: GroupId,
        commit_id_hex: String,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    ConfirmGroupRejoin {
        welcome_id: cgka_traits::MessageId,
        token: Vec<u8>,
        respond: oneshot::Sender<Result<crate::GroupRecoveryStatus, AppError>>,
    },
    DeclineGroupRejoin {
        welcome_id: cgka_traits::MessageId,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    PendingExternalTreeInvites {
        respond: oneshot::Sender<Result<Vec<crate::PendingExternalTreeInvite>, AppError>>,
    },
    AcceptExternalTreeInvite {
        delivery_id_hex: String,
        respond: oneshot::Sender<Result<crate::ExternalTreeInviteAcceptOutcome, AppError>>,
    },
    DeclineExternalTreeInvite {
        delivery_id_hex: String,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    AcceptGroupInvite {
        group_id: GroupId,
        respond: oneshot::Sender<Result<AppGroupRecord, AppError>>,
    },
    DeclineGroupInvite {
        group_id: GroupId,
        respond: oneshot::Sender<Result<GroupInviteDeclineResult, AppError>>,
    },
    SetGroupArchived {
        group_id: GroupId,
        archived: bool,
        respond: oneshot::Sender<Result<AppGroupRecord, AppError>>,
    },
    PromoteAdmin {
        group_id: GroupId,
        member_ref: String,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    DemoteAdmin {
        group_id: GroupId,
        member_ref: String,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    SelfDemoteAdmin {
        group_id: GroupId,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    UpdateGroupProfile {
        group_id: GroupId,
        name: Option<String>,
        description: Option<String>,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    UpdateGroupImage {
        group_id: GroupId,
        plaintext: Vec<u8>,
        media_type: String,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    DownloadGroupImage {
        admission: OwnedSemaphorePermit,
        group_id: GroupId,
        respond: oneshot::Sender<Result<Vec<u8>, AppError>>,
    },
    GroupAppComponent {
        group_id: GroupId,
        component_id: u16,
        respond: ReadReply<Result<Option<Vec<u8>>, AppError>>,
    },
    UpdateAppComponent {
        group_id: GroupId,
        component_id: u16,
        data: Vec<u8>,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    UpdateMessageRetention {
        group_id: GroupId,
        disappearing_message_secs: u64,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    ReplaceEncryptedMediaBlobEndpoints {
        group_id: GroupId,
        endpoints: Vec<AppBlobEndpoint>,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    UpdateGroupAvatarUrl {
        group_id: GroupId,
        url: Option<String>,
        dim: Option<String>,
        thumbhash: Option<String>,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    SendMessageDraft {
        enqueued_at: PerformanceTimer,
        queued: Option<Box<Observation>>,
        group_id: GroupId,
        revision: Box<crate::MessageDraftRevision>,
        attachments: Vec<MediaAttachmentReference>,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    SendMessage {
        queued: Option<Box<Observation>>,
        enqueued_at: PerformanceTimer,
        group_id: GroupId,
        payload: Vec<u8>,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    SendAppEvent {
        enqueued_at: PerformanceTimer,
        group_id: GroupId,
        intent: Box<AppMessageIntent>,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    BuildMediaImetaTag {
        group_id: GroupId,
        reference: Box<MediaAttachmentReference>,
        respond: ReadReply<Result<Vec<String>, AppError>>,
    },
    UploadMedia {
        admission: OwnedSemaphorePermit,
        group_id: GroupId,
        request: Box<crate::media::file_transfer::MediaUploadPayload>,
        respond: oneshot::Sender<Result<MediaUploadResult, AppError>>,
    },
    DownloadMedia {
        admission: OwnedSemaphorePermit,
        group_id: GroupId,
        /// The message that carries `reference`, whose author MDK checks
        /// against the block list right before dialing (mdk#4230).
        message_id_hex: Option<String>,
        reference: Box<MediaAttachmentReference>,
        enqueued_at: Instant,
        respond: oneshot::Sender<Result<MediaDownloadResult, AppError>>,
    },
    SecureDeleteExpiredPlaintext {
        group_id: GroupId,
        respond: oneshot::Sender<Result<SecureDeleteExpiredResult, AppError>>,
    },
    DiscardFailedSend {
        group_id: GroupId,
        message_id_hex: String,
        respond: oneshot::Sender<Result<crate::DiscardFailedSendResult, AppError>>,
    },
    SweepExpiredRetention {
        now_ms: u64,
        respond: oneshot::Sender<Result<RetentionSweepReport, AppError>>,
    },
    NextRetentionSweepDue {
        now_ms: u64,
        respond: ReadReply<Result<Option<u64>, AppError>>,
    },
    RetryGroupConvergence {
        group_id: GroupId,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    PendingWelcomeDeliveries {
        respond: ReadReply<Result<Vec<PendingWelcomeDelivery>, AppError>>,
    },
    InviteDeliveries {
        group_id: Option<GroupId>,
        respond: ReadReply<Result<Vec<crate::InviteDelivery>, AppError>>,
    },
    InvitePlans {
        group_id: Option<GroupId>,
        respond: ReadReply<Result<Vec<crate::AppInvitePlan>, AppError>>,
    },
    InvitePlan {
        plan_id: String,
        respond: ReadReply<Result<Option<crate::AppInvitePlan>, AppError>>,
    },
    ExpiredInvitations {
        group_id: Option<GroupId>,
        respond: ReadReply<Result<Vec<crate::AppExpiredInvitation>, AppError>>,
    },
    DismissExpiredInvitation {
        custody_id: String,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    RedeliverWelcome {
        message_id_hex: String,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    PublishKeyPackage {
        respond: oneshot::Sender<Result<usize, AppError>>,
    },
    /// Linking a new device of this account (mdk#2628 item 3.3b).
    DeviceLink {
        op: crate::DeviceLinkOp,
        respond: oneshot::Sender<Result<crate::DeviceLinkSnapshot, AppError>>,
    },
    /// Complete the exact KeyPackage publication authorized by the durable
    /// account-setup journal. This is deliberately distinct from the general
    /// publication command so no other mutation can enter the startup lane.
    PublishSetupKeyPackage {
        respond: oneshot::Sender<Result<usize, AppError>>,
    },
    RotateKeyPackage {
        respond: oneshot::Sender<Result<usize, AppError>>,
    },
    /// Delete this device's KeyPackage slot before sign-out tears the worker
    /// down. Answers with the number of relays that accepted.
    WithdrawKeyPackageSlot {
        respond: oneshot::Sender<Result<usize, AppError>>,
    },
    KeyPackageMaintenanceStatus {
        respond: ReadReply<Result<Option<cgka_traits::KeyPackageLifecycleState>, AppError>>,
    },
    DurablyOwnedKeyPackages {
        respond: ReadReply<Result<Vec<KeyPackage>, AppError>>,
    },
    MaintenanceStatus {
        group_id: GroupId,
        respond: ReadReply<Result<cgka_traits::GroupMaintenanceStatus, AppError>>,
    },
    ScheduleManualSelfUpdate {
        group_id: GroupId,
        respond: oneshot::Sender<Result<String, AppError>>,
    },
    PeriodicMaintenancePolicy {
        respond: ReadReply<Result<cgka_traits::PeriodicMaintenancePolicy, AppError>>,
    },
    SetPeriodicMaintenancePolicy {
        policy: cgka_traits::PeriodicMaintenancePolicy,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    PauseMaintenance {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    ResumeMaintenance {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    RunDueMaintenance {
        respond: oneshot::Sender<Result<MaintenanceRunSummary, AppError>>,
    },
    SharePushRegistration {
        respond: oneshot::Sender<Result<PushRegistrationShareOutcome, AppError>>,
    },
    SetPushServerKemPublicKey {
        server_pubkey_hex: String,
        server_kem_pk: Vec<u8>,
        respond: oneshot::Sender<Result<PushServerKemConfig, AppError>>,
    },
    UpsertPushRegistrationV2 {
        platform: PushPlatform,
        raw_token: Zeroizing<String>,
        server_pubkey_hex: String,
        server_kem_pk: Option<Vec<u8>>,
        relay_hint: Option<String>,
        respond: oneshot::Sender<Result<PushRegistrationSyncResult, AppError>>,
    },
    ClearPushRegistration {
        respond: oneshot::Sender<Result<PushRegistrationShareOutcome, AppError>>,
    },
    SetNativePushEnabled {
        enabled: bool,
        respond: oneshot::Sender<Result<NotificationSettings, AppError>>,
    },
    RemovePushRegistration {
        registration: Box<PushRegistration>,
        respond: oneshot::Sender<Result<usize, AppError>>,
    },
    GroupPushDebugInfo {
        group_id: GroupId,
        respond: ReadReply<Result<crate::GroupPushDebugInfo, AppError>>,
    },
    RetryPushRegistration {
        respond: oneshot::Sender<bool>,
    },
    RetryRuntimeGroupSubscriptions {
        respond: oneshot::Sender<bool>,
    },
    ReconnectRelay {
        canonical_url: String,
        respond: oneshot::Sender<Result<crate::RelayLiveness, AppError>>,
    },
    DeleteAuditLog {
        path: std::path::PathBuf,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    /// Apply the stored audit-log switch. The worker reads it rather than
    /// taking a value, so overlapping callers end with the last stored one.
    ApplyAuditLogSetting {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    #[cfg(test)]
    HoldMediaHttp {
        admission: OwnedSemaphorePermit,
        started: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
        respond: oneshot::Sender<Result<Vec<u8>, AppError>>,
    },
    /// Count seeded groups the session has not fully hydrated yet, without
    /// promoting them on demand (mdk#1337 regression probe).
    #[cfg(test)]
    UnhydratedGroupCount {
        respond: oneshot::Sender<usize>,
    },
    /// Unlink this device as the device group's removal would.
    #[cfg(test)]
    UnlinkDeviceForTest {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    /// End `old` in a seeded `ReInit` that `new` replaces and stitch it, as
    /// the tests' `record_and_stitch_reinit` does on a client, on the
    /// worker's own client so its published read state follows.
    #[cfg(test)]
    ReInitForTest {
        old: GroupId,
        new: GroupId,
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    /// Run maintenance once, so it checks every live group's components,
    /// then hold every group's component recheck overdue: the session's
    /// monotonic clock jumps an hour on, and each later run fails before
    /// session maintenance would check again (mdk#3265).
    #[cfg(test)]
    OverdueComponentRecheckForTest {
        respond: oneshot::Sender<Result<(), AppError>>,
    },
    /// Whether the worker runs a recovery runner, and if so one explicit pass
    /// of it, awaited off the worker. `None` without a runner.
    #[cfg(test)]
    RecoveryRunnerPassForTest {
        budget: Duration,
        respond:
            oneshot::Sender<Option<crate::client::history_recovery::recovery_runner::PassReport>>,
    },
    /// A receiver on the account's published read state (mdk#3273), `None`
    /// before the worker starts publishing it.
    #[cfg(test)]
    SubscribeReadStateForTest {
        respond:
            oneshot::Sender<Option<watch::Receiver<Arc<crate::client::read_state::ReadState>>>>,
    },
}

const _: () = assert!(std::mem::size_of::<AccountWorkerCommand>() <= 128);
const _: () = assert!(std::mem::size_of::<QueuedCommand>() <= 144);
const _: () = assert!(std::mem::size_of::<ReadReply<()>>() <= 16);

impl AccountWorkerCommand {
    /// Whether serving this command can change what session maintenance
    /// owes, so the worker re-reads its due time after it (mdk#3265). Reads
    /// cannot, nor can the transport's subscription retry, which runs about
    /// once a second while relays are out of reach; anything not listed here
    /// counts as a change. A read that hydrates a group is not listed — the
    /// group it makes live brings its own deadlines.
    fn may_change_maintenance(&self) -> bool {
        !matches!(
            self,
            Self::PreparedGroupImageStatus { .. }
                | Self::PreparedGroupImages { .. }
                | Self::QuarantinedGroups { .. }
                | Self::ExporterSecret { .. }
                | Self::HistoryNotices { .. }
                | Self::AccountRecoveryStatus { .. }
                | Self::LinkedDevices { .. }
                | Self::ChatHistoryImports { .. }
                | Self::KeyPackageRefreshOverdue { .. }
                | Self::UnrecognizedSignIns { .. }
                | Self::CompromiseWarning { .. }
                | Self::PeerPqKeyAlerts { .. }
                | Self::RemovedDeviceLeftoverChats { .. }
                | Self::ChatsClosedToLinkedDevices { .. }
                | Self::DeviceSecurityStatus { .. }
                | Self::BackupRestoreStatus { .. }
                | Self::WatchBackupRestore { .. }
                | Self::HistoryImportProvenance { .. }
                | Self::BackupHistoryAvailability { .. }
                | Self::BackupSettings { .. }
                | Self::GroupCommitDelivery { .. }
                | Self::PendingWelcomeDeliveries { .. }
                | Self::InviteDeliveries { .. }
                | Self::InvitePlans { .. }
                | Self::InvitePlan { .. }
                | Self::ExpiredInvitations { .. }
                | Self::KeyPackageMaintenanceStatus { .. }
                | Self::DurablyOwnedKeyPackages { .. }
                | Self::MaintenanceStatus { .. }
                | Self::PeriodicMaintenancePolicy { .. }
                | Self::NextRetentionSweepDue { .. }
                | Self::RetryRuntimeGroupSubscriptions { .. }
        )
    }

    /// Whether running this command via `handle_account_worker_command` after
    /// a `CursorPersistence::Frozen` startup drain invalidates reusing that
    /// startup drain for the first post-startup `CatchUp` (mdk#4669). Early
    /// worker-dispatched commands (`CheckRelays`, `RefreshRelayHealth`,
    /// `Drain`, `PendingWelcomeDeliveries`, `CheckSignIns`, and
    /// `RecoveryRunnerPassForTest`) handle reuse directly in their own arms.
    /// Pure reads, startup fences, and test read probes preserve reuse;
    /// mutations, connectivity edges, and subscription refreshes fail closed
    /// and invalidate it.
    fn invalidates_frozen_startup_drain(&self) -> bool {
        if !self.may_change_maintenance() {
            return matches!(self, Self::RetryRuntimeGroupSubscriptions { .. });
        }
        !matches!(
            self,
            Self::StartupCatchUpResult { .. }
                | Self::NetworkStartupSettled { .. }
                | Self::Members { .. }
                | Self::GroupCoMembers { .. }
                | Self::MemberIdsPage { .. }
                | Self::CaptureConversation { .. }
                | Self::GroupMlsState { .. }
                | Self::GroupRoster { .. }
                | Self::HydrateGroups { .. }
                | Self::AccountDevicesActivation { .. }
                | Self::SafeExportSecret { .. }
                | Self::GroupRecoveryStatus { .. }
                | Self::StartedFresh { .. }
                | Self::GroupChangesNotDelivered { .. }
                | Self::GroupPendingCommit { .. }
                | Self::PendingExternalTreeInvites { .. }
                | Self::GroupAppComponent { .. }
                | Self::BuildMediaImetaTag { .. }
                | Self::GroupPushDebugInfo { .. }
        ) && {
            #[cfg(test)]
            {
                !matches!(
                    self,
                    Self::UnhydratedGroupCount { .. } | Self::SubscribeReadStateForTest { .. }
                )
            }
            #[cfg(not(test))]
            {
                true
            }
        }
    }
}

impl AccountWorkerCommand {
    fn needs_media_slot(&self) -> bool {
        match self {
            Self::UploadPreparedGroupImage { .. }
            | Self::DownloadGroupImage { .. }
            | Self::UploadMedia { .. }
            | Self::DownloadMedia { .. } => true,
            #[cfg(test)]
            Self::HoldMediaHttp { .. } => true,
            _ => false,
        }
    }

    fn may_change_push_registration_work(&self) -> bool {
        matches!(
            self,
            Self::SharePushRegistration { .. }
                | Self::SetPushServerKemPublicKey { .. }
                | Self::UpsertPushRegistrationV2 { .. }
                | Self::ClearPushRegistration { .. }
                | Self::SetNativePushEnabled { .. }
                | Self::RemovePushRegistration { .. }
                | Self::ForgetGroupLocal { .. }
        )
    }
}

/// A command held back during the initial background catch-up, replayed in
/// arrival order once the catch-up completes.
///
/// Keeping `CatchUp` waiters inline in this sequence (rather than fulfilling
/// them all up front) preserves FIFO: a `CatchUp` enqueued after an earlier
/// deferred mutation is answered only after that mutation has run.
enum DeferredStartupCommand {
    /// A non-read command to run against the live session after catch-up. Boxed
    /// because `AccountWorkerCommand` is far larger than the `CatchUp` variant.
    Command(Box<QueuedCommand>),
    /// A `CatchUp` coalesced onto the initial catch-up, fulfilled with its
    /// result at this position in the sequence.
    CatchUp(oneshot::Sender<AccountCatchUpOutcome>),
}

/// While sync owns the live client, these mutations have not started. The
/// caller can retry them after sync without risking a second application.
fn defer_during_sync(
    command: AccountWorkerCommand,
    published: Option<&watch::Receiver<Arc<crate::client::read_state::ReadState>>>,
) -> Option<AccountWorkerCommand> {
    match command {
        AccountWorkerCommand::ConfirmGroupRejoin { respond, .. } => {
            let _ = answer_off_quiescent(respond, Err(AppError::AccountWorkerBusy));
        }
        AccountWorkerCommand::DeclineGroupRejoin { respond, .. } => {
            let _ = answer_off_quiescent(respond, Err(AppError::AccountWorkerBusy));
        }
        AccountWorkerCommand::AcceptExternalTreeInvite { respond, .. } => {
            let _ = answer_off_quiescent(respond, Err(AppError::AccountWorkerBusy));
        }
        AccountWorkerCommand::DeclineExternalTreeInvite { respond, .. } => {
            let _ = answer_off_quiescent(respond, Err(AppError::AccountWorkerBusy));
        }
        AccountWorkerCommand::AcceptGroupInvite { respond, .. } => {
            let _ = answer_off_quiescent(respond, Err(AppError::AccountWorkerBusy));
        }
        other => return answer_while_held(other, published),
    }
    None
}

/// The original startup command policy applies during both the initial sync
/// future and its off-worker comparison wait. Group reads answer from A
/// (mdk#3273 PR 4); mutations, catch-up and the reads still on the worker
/// keep their arrival order in `deferred`. A hydration request whose groups
/// the latest published version shows hydrated is acknowledged from it at
/// once, and otherwise joins that FIFO.
fn handle_startup_sync_command(
    queued: QueuedCommand,
    published: Option<&watch::Receiver<Arc<crate::client::read_state::ReadState>>>,
    deferred: &mut Vec<DeferredStartupCommand>,
    setup_key_package_result: &mut Option<Result<usize, AppError>>,
) {
    let Some(queued) = queued.serve_or_keep(|command| {
        let command = defer_during_sync(command, published)?;
        match command {
            AccountWorkerCommand::CatchUp { respond } => {
                // Join the initial catch-up at this FIFO position; do not start a
                // second acquisition while the startup grant is still owned.
                deferred.push(DeferredStartupCommand::CatchUp(respond));
                None
            }
            AccountWorkerCommand::PublishSetupKeyPackage { respond } => {
                match setup_key_package_result.take() {
                    Some(result) => {
                        let _ = answer_off_quiescent(respond, result);
                        None
                    }
                    None => Some(AccountWorkerCommand::PublishSetupKeyPackage { respond }),
                }
            }
            other => Some(other),
        }
    }) else {
        return;
    };
    deferred.push(DeferredStartupCommand::Command(Box::new(queued)));
}

#[cfg(any(test, feature = "app-performance-telemetry"))]
fn install_storage_telemetry(
    client: &AppClient,
    telemetry: &marmot_observability::PerformanceRecorder,
) {
    if let Ok(storage) = client.app.account_storage(&client.state.label) {
        let telemetry = telemetry.clone();
        storage.set_timing_observer(Some(Arc::new(move |operation, duration, success| {
            let operation = match operation {
                storage_sqlite::SqliteTimingOperation::ConnectionWait => {
                    RuntimeOp::StorageConnectionWait
                }
                storage_sqlite::SqliteTimingOperation::ReadOnlyConnectionWait => {
                    RuntimeOp::StorageReadOnlyConnectionWait
                }
                storage_sqlite::SqliteTimingOperation::Transaction => RuntimeOp::StorageTransaction,
                storage_sqlite::SqliteTimingOperation::WriteBegin => RuntimeOp::StorageWriteBegin,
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
        })));
    }
    // The engine has its own connection to the session database. Only its
    // writer transactions are recorded, under their own operation, so the
    // app database's timings keep their meaning (mdk#2923).
    let telemetry = telemetry.clone();
    client.engine_storage.set_timing_observer(Some(Arc::new(
        move |operation, duration, success| {
            if operation == storage_sqlite::SqliteTimingOperation::WriteBegin {
                telemetry.record_runtime(
                    RuntimeOp::StorageSessionWriteBegin,
                    duration,
                    if success {
                        TelemetryOutcome::Success
                    } else {
                        TelemetryOutcome::Failure
                    },
                );
            }
        },
    )));
}

pub(crate) fn spawn_app_runtime_account_worker(
    runtime: AccountWorkerRuntime,
    commands: HostCommandReceivers,
    ready: oneshot::Sender<Result<(), AppError>>,
    startup_progress: AccountStartupProgress,
    shutdown: oneshot::Receiver<()>,
) -> JoinHandle<()> {
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    let telemetry = runtime.shared.observer.performance().clone();
    let worker = crate::client::boxed(move || {
        run_app_runtime_account_worker(runtime, commands, ready, startup_progress, shutdown)
    });
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    let worker = run_as_account_worker(telemetry, worker);
    tokio::spawn(worker)
}

#[cfg(test)]
pub(crate) fn account_worker_future_size() -> usize {
    crate::client::future_size(|| {
        run_app_runtime_account_worker(
            crate::client::dummy_for_future_size(),
            crate::client::dummy_for_future_size(),
            crate::client::dummy_for_future_size(),
            crate::client::dummy_for_future_size(),
            crate::client::dummy_for_future_size(),
        )
    })
}

/// Stop the worker's recovery runner, if it runs one, while `client` is
/// still the account's: a quantum in flight settles on it
/// ([`SpawnedRunner::stop`]). Boxed like a command's future, so each of the
/// loop's exits adds a pointer to its stack, not the stop.
fn stop_recovery_runner<'a>(
    runner: &'a mut Option<SpawnedRunner>,
    client: &'a mut AppClient,
) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        if let Some(runner) = runner.take() {
            runner.stop(client).await;
        }
    })
}

/// Stop what runs beside the worker's writer, on a stop sent to this worker
/// alone. An `Err` means its manager is gone, so nothing is settled. Push
/// triggers are cancelled first, so none fires while the rest is waited for.
async fn stop_worker_runs(
    stop: Result<(), oneshot::error::RecvError>,
    client: &mut AppClient,
    publish: WorkerEvents<'_>,
    push_trigger_runs: &mut push_triggers::PushTriggerRuns,
    welcome_runs: &mut welcome_runs::WelcomeRuns,
    fanout_tail_runs: &mut fanout_tails::FanoutTailRuns,
    recovery_runner: &mut Option<SpawnedRunner>,
) {
    push_trigger_runs.cancel();
    if stop.is_ok() {
        welcome_runs.stop(client).await;
        fanout_tail_runs.cancel_and_join(Some(client)).await;
        // Leaving the loop, announce what the stop settled.
        publish.welcome_deliveries(client);
        client.finish_audit_recording();
    }
    stop_recovery_runner(recovery_runner, client).await;
}

async fn run_app_runtime_account_worker(
    runtime: AccountWorkerRuntime,
    host_commands: HostCommandReceivers,
    ready: oneshot::Sender<Result<(), AppError>>,
    startup_progress: AccountStartupProgress,
    mut shutdown: oneshot::Receiver<()>,
) {
    // The worker's own timers send on a channel of their own, so its
    // retries run even while it takes no host command (mdk#3466).
    let (mut commands, command_tx) = WorkerInbox::new_host(host_commands);
    let worker_started_at = Instant::now();
    let mut ready = Some(ready);
    let AccountWorkerRuntime {
        app,
        account_label,
        account_id_hex,
        relay_plane,
        events,
        lifecycle,
        shared,
        unlinked,
        unit,
        read_state,
        relay_checks: relay_check_state,
        tasks: worker_tasks,
    } = runtime;
    let publish = WorkerEvents::new(&events, &account_id_hex, &account_label);
    let mut lifecycle_shutdown = lifecycle.subscribe_shutdown();
    let mut relay_config_updates = app.inner.presentation_signals.profile_updates.subscribe();
    let mut relay_caps_learned_updates = app.inner.relay_caps.subscribe_learned_limit_changes();
    let mut device_group_wakes = app.inner.device_group_wakes.subscribe();
    let startup = Box::new(
        shared
            .observer
            .performance()
            .observe(RuntimeOp::AccountStartup),
    );
    let opened = {
        let mut open_client = crate::client::boxed(|| async {
            let mut client = app
                .runtime_local_client(
                    &account_label,
                    &relay_plane,
                    lifecycle.clone(),
                    Some(&startup_progress),
                    None,
                )
                .await?;
            if app.cursor_persistence() == crate::CursorPersistence::Frozen {
                client.follow_device_group_removal().await;
            } else {
                let authority = client.prepare_managed_start_authority().await;
                if !client.device_unlinked() {
                    authority?;
                }
            }
            Ok(client)
        });
        tokio::select! {
            _ = &mut shutdown => {
                release_startup_client_if_opened(open_client.as_mut()).await;
                if let Some(ready) = ready.take() {
                    let _ = ready.send(Err(AppError::BlockingTask(
                        "runtime startup cancelled".into(),
                    )));
                }
                return;
            }
            _ = wait_for_runtime_shutdown(&mut lifecycle_shutdown) => {
                release_startup_client_if_opened(open_client.as_mut()).await;
                if let Some(ready) = ready.take() {
                    let _ = ready.send(Err(AppError::BlockingTask(
                        "runtime startup cancelled".into(),
                    )));
                }
                return;
            }
            result = open_client.as_mut() => result,
        }
    };
    (*startup).finish_app(&opened);
    let mut client = match opened {
        Ok(client) => {
            startup_progress.enter(AccountStartupStage::ReadyHandoff);
            client
        }
        Err(err) => {
            startup_progress.finish(TelemetryOutcome::Failure);
            let message = account_error_message("runtime startup failed", &err);
            publish.account_error(Emit::Unpublished(Unpublished::NoClient), message.clone());
            if let Some(ready) = ready.take() {
                let _ = ready.send(Err(err));
            }
            return;
        }
    };
    if client.device_unlinked() {
        stop_unlinked_worker(&mut client, unlinked).await;
        startup_progress.finish(TelemetryOutcome::NotReady);
        if let Some(ready) = ready.take() {
            let _ = ready.send(Err(AppError::AccountHome(
                AccountHomeError::AccountUnlinked(account_label),
            )));
        }
        return;
    }
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    install_storage_telemetry(&client, shared.observer.performance());
    client.runtime_telemetry = Some(shared.observer.performance().clone());
    client.runtime.set_block_in_place_on_multi_thread(true);
    client
        .history_recovery
        .set_recovery_credits(shared.recovery_credit_pool());
    // A, the published read state, starts before readiness: a host that saw
    // the account ready reads at least the opened state (mdk#3273).
    let prepared_group_image_uploads = UploadsInFlight::default();
    client.start_read_state(read_state, prepared_group_image_uploads.clone());
    let mut scheduled_convergence = ScheduledConvergence::with_test_delay(
        convergence_settlement_delay(&app),
        scheduled_convergence_test_delay(&app),
    );
    let mut scheduled_push_retry = ScheduledRetry::new(RetryWork::PushRegistration);
    let mut scheduled_runtime_group_subscription_refresh =
        ScheduledRetry::new(RetryWork::GroupSubscriptions);

    // The local open has settled account authority and seeded the chats.
    // Neither transport activation nor an unrelated chat's MLS load gates
    // the host's local read state.
    {
        let open_timings = client.runtime.open_timings();
        let telemetry = shared.observer.performance().clone();
        telemetry.record(
            AppPerformanceOperation::AccountSessionOpen,
            open_timings.total,
            true,
        );
        telemetry.record(
            AppPerformanceOperation::AccountGroupHydration,
            open_timings.group_hydration,
            true,
        );
    }
    // Snapshot setup intent before publishing readiness. Generated-account
    // local readiness deliberately returns while bootstrap publication is
    // still background work, and that task may advance the journal as soon as
    // the ready signal is observed. Capturing here preserves the narrow
    // priority lane for the exact locally prepared KeyPackage.
    let setup_key_package_priority =
        setup_key_package_priority(app.account_home().account_setup_state(&account_label));
    if let Err(error) = &setup_key_package_priority {
        publish.failure(&client, "account setup state lookup failed", error);
    }
    // A restart is not consent to ask a remote signer again. Only the live
    // setup call can authorize this attempt and receive its result.
    let external_reply = matches!(
        setup_key_package_priority,
        Ok(SetupKeyPackagePriority::ExternalRequest)
    )
    .then(|| shared.setup_publications.take(&account_label))
    .flatten();
    if let Some(ready) = ready.take() {
        shared.observer.performance().record(
            AppPerformanceOperation::AccountWorkerReadiness,
            worker_started_at.elapsed(),
            true,
        );
        startup_progress.finish(TelemetryOutcome::Success);
        // Readiness answers the host's reconcile: publish what the open wrote.
        client.publish_read_state();
        let _ = ready.send(Ok(()));
    }

    // The durable setup journal records publication intent before the worker
    // is reconciled. That marker authorizes exactly one narrow startup action:
    // publish (or retry) the lifecycle-owned exact KeyPackage before unrelated
    // hydration and initial catch-up. General mutations, including the public
    // PublishKeyPackage command, remain on the ordinary startup FIFO.
    let mut setup_key_package_result = match setup_key_package_priority {
        Ok(SetupKeyPackagePriority::ExternalRequest) if external_reply.is_none() => None,
        Ok(
            SetupKeyPackagePriority::PublishExactDurableInitial
            | SetupKeyPackagePriority::ExternalRequest,
        ) => {
            let started_at = PerformanceTimer::start();
            let result = crate::client::boxed(|| async {
                let key_package = client.publish_setup_key_package().await?;
                Ok::<_, AppError>(key_package.bytes().len())
            })
            .await;
            shared.observer.performance().record(
                AppPerformanceOperation::AccountInitialKeyPackagePublish,
                started_at.elapsed(),
                result.is_ok(),
            );
            // The durable setup lane serializes these phases by design. Record
            // an explicit zero rather than omitting the sample so hosts can
            // distinguish "publication finished before sync" from "overlap
            // was not observed".
            shared.observer.performance().record(
                AppPerformanceOperation::AccountInitialSyncOverlap,
                Duration::ZERO,
                result.is_ok(),
            );
            if let Some(reply) = external_reply {
                let _ = reply.send(result);
                None
            } else {
                Some(result)
            }
        }
        Ok(SetupKeyPackagePriority::Skip) => None,
        Err(error) => Some(Err(error)),
    };

    let (media_http_tx, mut media_http_rx) = mpsc::unbounded_channel();
    let media_http = MediaHttpContext {
        product: shared.observer.product().clone(),
        tx: media_http_tx,
        permits: Arc::new(Semaphore::new(MEDIA_HTTP_IN_FLIGHT_LIMIT)),
        prepared_group_image_uploads,
        history_blobs: HistoryBlobFlights::default(),
        pending_confirm_rejoins: Mutex::new(VecDeque::new()),
        pending_accept_external_tree_invites: Mutex::new(VecDeque::new()),
        backup_background_conditions: shared.backup_background_conditions.clone(),
        tasks: worker_tasks.clone(),
    };
    // Keep recovery preparation behind the sweep. Interactive work needs
    // only account authority, live transport and its target chat.
    let mut startup_activation = None;
    let mut deferred: Vec<DeferredStartupCommand> = Vec::new();
    let mut pending = VecDeque::new();
    let mut attachment_admission = attachments::Admission::with_tasks(worker_tasks);
    let mut fanout_tail_runs = fanout_tails::FanoutTailRuns::default();
    match crate::client::boxed(|| {
        run_startup_hydration_pipeline(
            &mut client,
            AccountWorkerCommandContext {
                commands: &mut commands,
                pending: &mut pending,
                app: &app,
                publish,
                shared: &shared,
                media_http: &media_http,
                scheduled_convergence: &mut scheduled_convergence,
                recovery_runner: None,
                unit: &unit,
                sign_in_held: false,
            },
            &mut deferred,
            &mut media_http_rx,
            &mut attachment_admission,
            &mut fanout_tail_runs,
            &mut startup_activation,
            &mut setup_key_package_result,
            &mut shutdown,
            &lifecycle,
        )
    })
    .await
    {
        StartupHydrationOutcome::Completed => {}
        StartupHydrationOutcome::DeviceUnlinked => {
            stop_startup_fanout_tails(&mut client, &mut fanout_tail_runs, None).await;
            stop_unlinked_worker(&mut client, unlinked).await;
            return;
        }
        StartupHydrationOutcome::Shutdown { explicit } => {
            stop_startup_fanout_tails(
                &mut client,
                &mut fanout_tail_runs,
                lifecycle.welcome_wave_deadline(),
            )
            .await;
            if explicit {
                client.finish_audit_recording();
            }
            return;
        }
    }
    attachment_admission.release_transfer_wait();
    // A hydration drain may have confirmed a removal.
    client.follow_device_group_removal().await;
    if client.device_unlinked() {
        stop_startup_fanout_tails(&mut client, &mut fanout_tail_runs, None).await;
        stop_unlinked_worker(&mut client, unlinked).await;
        return;
    }

    // Keep the writer through transport preparation. The initial live drain
    // then runs as a normal catch-up on the worker scheduler.
    let published = publish_before_unit(&client);
    // Reopen the read-state unit before startup sync/recovery writes state
    // (`activate_startup_transport`, `prepare_startup_recovery`, frozen drain).
    client.open_read_state_unit();
    let mut local_submission_wakeups = shared.local_submission_wakeups.subscribe();
    let mut local_submission_due = true;
    let mut local_submission_retry_at = TokioInstant::now();
    let sync_started_at = Instant::now();
    let startup_start_seq = shared.catch_up_sequence.begin_pass();
    let mut startup_explicit_shutdown = false;
    let publish_startup_summary = |client: &mut AppClient, summary: &SyncSummary| {
        publish_app_runtime_summary_with_v5_at(
            Some(Unpublished::DrainProgress),
            client,
            &events,
            &account_id_hex,
            &account_label,
            summary,
        );
        if sync_summary_triggers_audit_tracker_update(summary) {
            shared.schedule_audit_log_tracker_update("startup_sync");
        }
    };
    let report_startup_join_errors = |live_error, history_error| {
        publish.join_errors(
            Emit::Unpublished(Unpublished::DrainProgress),
            live_error,
            history_error,
        );
    };
    let publish_startup_progress = CommittedSyncProgress {
        publish: &publish_startup_summary,
        post_join_errors: &report_startup_join_errors,
    };
    let startup_sync_result = {
        let _unit = unit.enter(WorkerUnit::StartupSync);
        let mut initial_sync = crate::client::boxed(|| async {
            #[cfg(any(test, feature = "test-policy-overrides"))]
            if let Some(barrier) = shared.take_next_startup_sync_barrier() {
                // First acknowledge entry, then hold sync until the test has
                // exercised the command loop below.
                barrier.wait().await;
                barrier.wait().await;
            }
            let state_persist = |error| {
                ClassifiedSyncFailure::at_stage(
                    SyncSummary::default(),
                    error,
                    SyncFailureStage::StatePersist,
                )
            };
            match startup_activation {
                Some(Ok(activated_routes)) => {
                    // Reconciliation can retire routes (for example after a
                    // departure) that were still seeded at early activation.
                    if client.routing.version() != activated_routes {
                        client.sync_runtime_groups().await.map_err(|error| {
                            ClassifiedSyncFailure::at_stage(
                                SyncSummary::default(),
                                error,
                                SyncFailureStage::GroupSubscriptionSync,
                            )
                        })?;
                    }
                }
                Some(Err(_)) | None => {
                    activate_startup_transport(&mut client, &shared).await?;
                }
            }
            client
                .prepare_startup_recovery()
                .await
                .map_err(state_persist)?;
            if app.cursor_persistence() != crate::CursorPersistence::Frozen {
                return Ok(None);
            }
            let summary = client
                .drain_frozen_startup(&publish_startup_progress)
                .await?;
            if !client.device_unlinked() {
                app.finish_client_open_network_maintenance(&mut client)
                    .await;
            }
            Ok::<_, ClassifiedSyncFailure>(Some(summary))
        });
        loop {
            let admit_host = deferred.len() < DEFERRED_COMMAND_LIMIT;
            tokio::select! {
                _ = wait_for_runtime_shutdown(&mut lifecycle_shutdown) => {
                    startup_explicit_shutdown = runtime_shutdown_requested(&lifecycle_shutdown);
                    break None;
                }
                stop = &mut shutdown => {
                    startup_explicit_shutdown = stop.is_ok();
                    break None;
                }
                result = &mut initial_sync => break Some(result),
                command = commands.recv_admitting(admit_host, admit_host) => {
                    match command {
                        None => break None,
                        Some(command) => handle_startup_sync_command(
                            command,
                            published.as_ref(),
                            &mut deferred,
                            &mut setup_key_package_result,
                        ),
                    }
                }
            }
        }
    };
    let Some(startup_sync_result) = startup_sync_result else {
        stop_startup_fanout_tails(
            &mut client,
            &mut fanout_tail_runs,
            lifecycle.welcome_wave_deadline(),
        )
        .await;
        if startup_explicit_shutdown {
            client.finish_audit_recording();
        }
        return;
    };
    let mut startup_sync_result = startup_sync_result;
    // A removal the catch-up applied stops the account before anything
    // else goes out (mdk#2628 D67).
    if client.device_unlinked() {
        stop_startup_fanout_tails(&mut client, &mut fanout_tail_runs, None).await;
        stop_unlinked_worker(&mut client, unlinked).await;
        return;
    }
    if let Err(failure) = &mut startup_sync_result {
        client.drain_epoch_stall_escalations(&mut failure.partial_summary);
    }
    if !matches!(startup_sync_result, Ok(None)) {
        shared.observer.performance().record_classified_result(
            AppPerformanceOperation::AccountSync,
            sync_started_at.elapsed(),
            startup_sync_result
                .as_ref()
                .err()
                .map(ClassifiedSyncFailure::classification),
        );
    }
    let startup_joined_groups = matches!(
        &startup_sync_result,
        Ok(Some(summary)) if !summary.joined_groups.is_empty()
    );
    let catch_up_result = match startup_sync_result {
        Ok(None) => None,
        Ok(Some(summary)) => {
            publish
                .catch_up(&mut client, &shared, "startup_sync", &summary)
                .await;
            Some(Ok(()))
        }
        Err(failure) => {
            // Readiness was already signalled. Report the failure and keep serving commands.
            let error = publish
                .catch_up_failure(
                    &mut client,
                    &shared,
                    "startup_sync",
                    "runtime startup receive failed",
                    &failure,
                )
                .await;
            project_startup_open_events(&mut client, publish).await;
            Some(Err(error))
        }
    };
    // Follow a stored removal even if transport preparation failed (mdk#2628 D67).
    client.follow_device_group_removal().await;
    if client.device_unlinked() {
        stop_startup_fanout_tails(&mut client, &mut fanout_tail_runs, None).await;
        stop_unlinked_worker(&mut client, unlinked).await;
        return;
    }
    let mut active_catch_up = match &catch_up_result {
        None => Some(ActiveCatchUp::startup(sync_started_at, startup_start_seq)),
        Some(result) => {
            wake_retained_sends_after_transport_start(
                &mut client,
                &mut scheduled_convergence,
                if result.is_ok() {
                    RetainedSendWake::BelowQuorum
                } else {
                    RetainedSendWake::AtDeadline
                },
                "startup_retained_send_wake",
            );
            None
        }
    };
    let mut backup_condition_updates = client
        .app
        .device_groups_enabled()
        .then(|| shared.backup_background_conditions.subscribe());
    let mut recovery_runner = if active_catch_up.is_none() {
        client.spawn_recovery_runner().await
    } else {
        None
    };
    // What the runner's survey finds catching up; only a runner changes it.
    // Each client has its own, so a reconnect subscribes again.
    let mut recovery_catching_up = client.routing.subscribe_recovery_runner_catching_up();
    // The sign-in slot read runs beside the writer, and a host check keeps
    // its place while it waits (mdk#3466).
    client.detach_sign_in_reads();
    let mut sign_in_reads = sign_in_reads::SignInReads::default();
    // The account's inbox relay check, beside the writer too.
    #[cfg(test)]
    let periodic_relay_check_override = app.inner.config.periodic_relay_check_interval;
    #[cfg(not(test))]
    let periodic_relay_check_override = None;
    #[cfg(test)]
    let caps_refresh_override = app.inner.config.caps_refresh_interval;
    #[cfg(not(test))]
    let caps_refresh_override = None;
    let mut relay_checks = relay_checks::RelayChecks::new(
        &account_id_hex,
        periodic_relay_check_override,
        caps_refresh_override,
    );
    let startup_catch_up_coalesced = deferred
        .iter()
        .any(|deferred_command| matches!(deferred_command, DeferredStartupCommand::CatchUp(_)));
    pending.extend(
        deferred
            .into_iter()
            .map(|deferred_command| match deferred_command {
                DeferredStartupCommand::CatchUp(respond) => {
                    QueuedCommand::unobserved(match &catch_up_result {
                        Some(result) => AccountWorkerCommand::StartupCatchUpResult {
                            outcome: AccountCatchUpOutcome {
                                start_seq: startup_start_seq,
                                result: result.clone(),
                            },
                            respond,
                        },
                        None => AccountWorkerCommand::CatchUp { respond },
                    })
                }
                DeferredStartupCommand::Command(command) => *command,
            }),
    );
    scheduled_runtime_group_subscription_refresh.observe_pending(
        client.has_pending_runtime_group_subscription_refresh(),
        &command_tx,
    );
    // Automatic gossip must not postpone the first durable drain behind
    // unrelated network I/O. The durable outbox arms the existing retry timer;
    // explicit registration and departure commands retain their own semantics.
    scheduled_push_retry.observe_pending(client.has_pending_push_registration_work(), &command_tx);
    publish.pending(&mut client);

    // Restore the deadlines of groups touched by hydration or early commands.
    schedule_pending_convergence_groups(&mut scheduled_convergence, &mut client);

    let mut reconnect_backoff = AccountWorkerReconnectBackoff::default();
    let product_backlog = shared.observer.product().backlog_source();
    let mut maintenance_tick = interval(Duration::from_secs(15));
    maintenance_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut legacy_message_promotion = LegacyMessagePromotionSchedule::new();
    let mut presentation_maintenance = super::presentation::PresentationMaintenance::default();
    let mut presentation_wakeups = app.inner.presentation_signals.subscribe_work();
    let mut relay_config_work = RelayConfigWork::Ready;
    // The relay health hosts last heard of; `None` until the first answer.
    let mut announced_relay_health = None;
    let mut account_wakeups = app
        .inner
        .presentation_signals
        .subscribe_account_work(&account_label);
    let mut presentation_due = true;
    let mut avatar_due = true;
    // Recovery and post-join work run on their own wakes and deadlines;
    // the tick only checks that none was missed (mdk#2923 step B).
    let mut schedule = schedule::Schedule::opened();
    #[cfg(test)]
    let started = (TokioInstant::now(), std::time::Instant::now());
    let mut maintenance_paused = client.runtime.maintenance_is_paused();
    if maintenance_paused {
        disarm_paused_maintenance_jobs(&mut schedule, &client, &attachment_admission);
    }
    // When session maintenance next has work is re-read once after anything
    // that may have moved it: a command that can change state, a receive, a
    // convergence pass, a recovery turn, a scheduled recovery, post-join,
    // KeyPackage catch-up or pairing drive, or a maintenance run (mdk#3265).
    let mut maintenance_due_dirty = true;
    let mut maintenance_last_run: Option<MaintenanceRun> = None;
    // The wall second the current plan aims at, for the watchdog.
    let mut maintenance_planned_wall: Option<u64> = None;
    let mut maintenance_due_read_at: Option<TokioInstant> = None;
    let mut avatar_resumed = false;
    let mut avatar_identities = super::avatar::IdentityAvatarMaintenance::default();

    // Detach Welcome waves and push-trigger retries before serving the
    // ordinary command queue. Start the background retry only once initial
    // catch-up has finished.
    client.detach_welcome_waves();
    client.detach_push_triggers();
    if active_catch_up.is_none() && app.cursor_persistence() != crate::CursorPersistence::Frozen {
        client.start_startup_welcome_retry();
    }
    let mut welcome_runs = welcome_runs::WelcomeRuns::default();
    let mut push_trigger_runs = push_triggers::PushTriggerRuns::default();
    // Lookups of invited recipients' inbox lists, beside the writer too
    // (mdk#2261).
    let mut welcome_route_lookups = welcome_route_lookups::WelcomeRouteLookups::default();

    let mut yield_to_convergence = false;
    let mut scheduled_starvation_turns: usize = 0;
    let mut replay_changes = client.adapter.replay_changes().await;
    let mut admission_retry = ReplayAdmissionRetry::default();
    let mut frozen_startup_drain = if app.cursor_persistence() == crate::CursorPersistence::Frozen
        && matches!(catch_up_result, Some(Ok(())))
        && !startup_catch_up_coalesced
        && client
            .adapter
            .account_subscriptions_reusable(!startup_joined_groups)
            .await
    {
        client
            .adapter
            .account_subscription_attempt()
            .await
            .map(|attempt| {
                if startup_joined_groups {
                    FrozenStartupDrainState::JoinedGroupNeedsDrain { attempt }
                } else {
                    FrozenStartupDrainState::Drained { attempt }
                }
            })
    } else {
        None
    };
    // The stop sent to this worker alone, once a wait below took it up.
    let mut stopped = None;
    'worker: loop {
        if let Some(stop) = stopped {
            client.open_read_state_unit();
            crate::client::boxed(|| {
                stop_worker_runs(
                    stop,
                    &mut client,
                    publish,
                    &mut push_trigger_runs,
                    &mut welcome_runs,
                    &mut fanout_tail_runs,
                    &mut recovery_runner,
                )
            })
            .await;
            break 'worker;
        }
        let startup_draining = active_catch_up
            .as_ref()
            .is_some_and(|active| active.startup);
        // The previous unit has ended: publish what it wrote (mdk#3273).
        // Its marks go with this publish (mdk#3805); a turn whose work could
        // write opens a unit again, at the step that runs it or the select
        // arm that takes it, so a turn that only wakes the loop reads
        // nothing here.
        client.close_read_state_unit();
        client.publish_read_state();
        // And announce every Welcome delivery notice it queued, whichever
        // path queued it: the startup pass, a command, a settled wave,
        // maintenance. A notice is held only in memory, and a later start
        // queues none for an expiry already recorded (mdk#3589).
        publish.welcome_deliveries(&mut client);
        #[cfg(test)]
        if !startup_draining {
            tests::welcome_wave_tests::held_after_notice_drain(&account_id_hex).await;
        }
        // And run beside the writer the Welcome waves, secondary fanout tails,
        // and bounded push-trigger retries/lookups it started.
        welcome_runs.adopt(&mut client);
        fanout_tail_runs.adopt(&mut client);
        push_trigger_runs.adopt(&mut client);
        // An unlinked device stops: no sends, commits, publications or
        // pairing answers once its device group removed it. The account is
        // already marked unlinked; the runtime deactivates it once this
        // worker has exited (mdk#2628 D67).
        if client.device_unlinked() {
            client.open_read_state_unit();
            push_trigger_runs.cancel();
            stop_recovery_runner(&mut recovery_runner, &mut client).await;
            // Its waves and secondary fanout tails stop before its audit recording closes.
            welcome_runs.stop(&mut client).await;
            fanout_tail_runs.cancel_and_join(Some(&mut client)).await;
            // Leaving the loop, announce what the stop settled.
            publish.welcome_deliveries(&mut client);
            stop_unlinked_worker(&mut client, unlinked).await;
            break 'worker;
        }
        // Take the scheduled sign-in check the last unit asked for, and
        // read again for a host check whose read a replacement dropped.
        if let Some(settled) = sign_in_reads.adopt(&mut client) {
            client.open_read_state_unit();
            maintenance_due_dirty = true;
            finish_sign_in_check(&mut client, settled, &shared, publish);
        }
        // Look up the inbox list of each recipient whose owed Welcome last
        // found no route, as the session owes after each paced attempt.
        welcome_route_lookups.adopt(&client);
        // An invitation answered here, or one a sibling's decision settled,
        // goes out and applies on this turn, not at the next maintenance
        // pass (mdk#3566). What it leaves owed retries with maintenance. Not
        // once shutdown is requested, as no scheduled job runs then: the
        // answer is saved, and the next start sends and applies it.
        // Nor once this worker alone is told to stop: the select below
        // takes that signal, which checking it here leaves in place.
        if client.invitation_turn_owed()
            && !lifecycle.is_stopping()
            && shutdown.is_empty()
            && {
                client.open_read_state_unit();
                true
            }
            && crate::client::boxed(|| client.drive_changed_invitation_decisions()).await
        {
            publish_settled_invitations(&mut client, &events, &account_id_hex, &account_label);
            maintenance_due_dirty = true;
        }
        // Pausing or resuming maintenance wakes post-join and history
        // dispatch: neither has a deadline while paused, so a resume must
        // re-read both.
        if client.runtime.maintenance_is_paused() != maintenance_paused {
            maintenance_paused = !maintenance_paused;
            schedule.wake(schedule::Job::PostJoin);
            schedule.wake(schedule::Job::HistoryDispatch);
            if maintenance_paused {
                disarm_paused_maintenance_jobs(&mut schedule, &client, &attachment_admission);
            } else {
                schedule.wake(schedule::Job::ContentBackfill);
                if legacy_message_promotion.status == LegacyMessagePromotionStatus::Pending {
                    schedule.wake(schedule::Job::LegacyPromotion);
                }
                schedule.wake(schedule::Job::Housekeeping);
            }
            // Device-group passes owe nothing while paused, and on resume
            // the next run finds what they owe (mdk#3265). Any open-time
            // automatic KeyPackage preparation deferred while paused also runs
            // now that maintenance has resumed.
            if !maintenance_paused {
                client.device_group_work_changed = true;
                if std::mem::take(&mut client.open_network_maintenance_deferred) {
                    // Every pre-select step that can write opens a read-state
                    // unit so published KeyPackage snapshots stay in sync.
                    client.open_read_state_unit();
                    crate::client::boxed(|| {
                        app.finish_client_open_network_maintenance(&mut client)
                    })
                    .await;
                }
            }
            maintenance_due_dirty = true;
        }
        // Tests turn this wake off to show the watchdog finds owed timing.
        #[cfg(test)]
        let push_turn_wake = client.test_push_turn_wake();
        #[cfg(not(test))]
        let push_turn_wake = true;
        if !startup_draining && recovery_runner.is_none() && client.recovery_runner_due() {
            client.open_read_state_unit();
            // A successful paced preparation retry starts the runner here,
            // even when that refresh failed afterwards. A failure re-arms
            // that retry rather than spinning in this loop.
            recovery_runner = client.spawn_recovery_runner().await;
        }
        // Activation may replace the source watch. Reacquire only a live
        // receiver; a closed activation must not turn this into a busy loop.
        if replay_changes.is_none() {
            replay_changes = client
                .adapter
                .replay_changes()
                .await
                .filter(|changes| changes.has_changed().is_ok());
            if replay_changes.is_some() {
                relay_config_work = RelayConfigWork::Ready;
            }
        }
        // Earlier pre-select steps (sign-in reads, invitation decisions,
        // spawning the recovery runner) may have opened a unit. Close and
        // publish them before native admission so a plain admitted message does
        // not inherit their full-rebuild mark (mdk#3805).
        client.publish_pending_read_state();
        // Native frames admit a few per turn; a failed turn paces its retry.
        let native_progress = match if !admission_retry.ready() {
            Ok(false)
        } else {
            let turn = admission_retry.admit_native_turn(&mut client, &unit);
            #[cfg(test)]
            let turn = isolation_tests::observe_native_turn(&shared, turn);
            turn.await
        } {
            // Only admitted input (or a failed turn) wrote anything: a turn
            // that found no ready frame marks nothing (mdk#3805). Admitted
            // input marks as a delivery does: its batches through
            // `note_effects_for_read_state`, the rest a recheck.
            Ok(true) => {
                client.mark_read_state_recheck();
                // Native admission can open or settle a session obligation.
                maintenance_due_dirty = true;
                true
            }
            Ok(false) => false,
            Err(error) => {
                client.open_read_state_unit();
                frozen_startup_drain = None;
                // A failed turn may still have ingested an earlier frame in
                // the batch and opened or settled a session obligation.
                maintenance_due_dirty = true;
                publish.failure(&client, "native replay admission failed", &error);
                false
            }
        };
        // Admission can apply this device's removal; the loop top stops.
        if client.device_unlinked() {
            continue 'worker;
        }
        // One recovery runner turn per pass of the loop, as native admission
        // gets one above, so ready commands and live input never starve the
        // runner (or a credit its quantum holds). What it admits publishes
        // below.
        if !client.has_pending_effect_projections()
            && let Some(turn) = recovery_runner.as_mut().and_then(SpawnedRunner::ready_turn)
        {
            #[cfg(any(test, feature = "app-performance-telemetry"))]
            let _turn_unit = unit.time(UnitKind::RunnerTurn);
            let is_debt = turn.kind() == RunnerTurnKind::Debt;
            // Tag before serving (matching the idle `next_runner_turn` arm) so
            // a `Debt` turn that already published via `emit` consumes its tag
            // there instead of being counted as skipped in
            // `publish_pending_read_state` (mdk#4264).
            #[cfg(test)]
            if is_debt {
                client.note_read_state_runner_turn();
            }
            crate::client::boxed(|| {
                serve_runner_turn(
                    turn,
                    &mut client,
                    &events,
                    &account_id_hex,
                    &account_label,
                    &mut maintenance_due_dirty,
                )
            })
            .await;
            if is_debt {
                client.publish_pending_read_state();
            }
        }
        // Native and runner admission may have advanced frames. Publish their
        // committed effects before live input.
        let admitted = client.take_pending_applied_sync_summary();
        let native_received = client.take_native_receive_need();
        #[cfg(test)]
        if !admitted.messages.is_empty() {
            client.note_read_state_message_delivery();
        }
        let announces = admitted != SyncSummary::default();
        emit_window(&mut client, announces, |client| {
            publish_app_runtime_summary_with_v5_at(
                announces.then_some(Unpublished::PublishedForSummary),
                client,
                &events,
                &account_id_hex,
                &account_label,
                &admitted,
            );
        });
        if native_received || admitted != SyncSummary::default() {
            if !admitted.joined_groups.is_empty()
                && let Some(state) = frozen_startup_drain.as_mut()
            {
                state.mark_joined_group();
            }
            // The receive seams below write what a recheck covers, as the
            // receive arm's do; a joined group opened the unit already.
            client.mark_read_state_recheck();
            // Native-admitted Welcomes and commits can schedule consumed-KP
            // replacement or session obligations, so re-read maintenance_due.
            maintenance_due_dirty = true;
            publish.publish_client_pending_projection_updates(&mut client);
            crate::client::boxed(|| {
                publish.start_post_join_history_after_visibility(&mut client, &admitted)
            })
            .await;
            // Native-owned live group frames have the same recovery follow-up
            // as ordinary receives, including frames with no visible summary.
            let _ = crate::client::boxed(|| {
                refresh_recovery_at_seam(
                    &mut client,
                    EpochBackfillReportContext {
                        publish,
                        shared: &shared,
                    },
                )
            })
            .await;
            let audit_tracker_update = sync_summary_triggers_audit_tracker_update(&admitted);
            let retry_push_registration = !admitted.joined_groups.is_empty();
            crate::client::boxed(|| {
                finish_receive_after_recovery(
                    &mut client,
                    ReceiveTailContext {
                        publish,
                        shared: &shared,
                        scheduled_push_retry: &mut scheduled_push_retry,
                        command_tx: &command_tx,
                    },
                    audit_tracker_update,
                    retry_push_registration,
                )
            })
            .await;
        }
        scheduled_runtime_group_subscription_refresh.observe_pending(
            client.has_pending_runtime_group_subscription_refresh(),
            &command_tx,
        );
        schedule_push_work_after_turn(&mut client, &mut scheduled_push_retry, &command_tx);
        refresh_push_job_schedule(&mut schedule, &client, push_turn_wake);
        schedule_pending_convergence_groups(&mut scheduled_convergence, &mut client);
        // Whichever seam parked or woke a convergence pass (mdk#2684), its
        // schedule read above queued the notice.
        for group_id in client.take_convergence_park_notices() {
            publish_app_runtime_group_state_updated(
                Emit::Quiescent(&client),
                &events,
                &account_id_hex,
                &account_label,
                &group_id,
            );
        }
        // Pre-select steps after native admission (recovery runner turns,
        // receive tails, push/convergence scheduling) may have opened a unit,
        // marked a recheck, or changed the mirror. Close and publish them
        // before computing `read_state_deadline` and entering `select!`, so A
        // holds their writes while the worker sleeps and their marks never
        // spill into a plain delivery or pure wake arm (mdk#3805).
        client.publish_pending_read_state();
        // Reconcile every schedule signal after all pre-select admission,
        // recovery-seam, post-join, and publication steps have finished,
        // immediately before computing sleep deadlines and entering `select!`
        // (mdk#2923, mdk#3265).
        adopt_schedule_signals(
            &mut schedule,
            &mut client,
            &mut maintenance_due_dirty,
            TokioInstant::now(),
        );
        // A changes with no write when a time-bound answer in it expires: wake
        // then, and the loop top publishes it (mdk#3273).
        let read_state_deadline = client.read_state_deadline();
        let draining_relay = active_catch_up.is_some();
        let submission_woke =
            draining_relay && local_submission_wakeups.has_changed().unwrap_or(false);
        if submission_woke {
            local_submission_wakeups.borrow_and_update();
            local_submission_due = true;
        }
        let local_submission_ready =
            local_submission_due && TokioInstant::now() >= local_submission_retry_at;
        // The first drain can inherit an outbox row whose wake preceded this
        // watch. Give it the same finite turn as a send woken during a slice.
        if submission_woke || (draining_relay && local_submission_ready) {
            commands.owe_submission_turn(&mut pending);
        }
        let local_submission_service_owed = commands.submission_owed();
        // A yielded slice or convergence pass gives the durable send a place
        // after its existing command prefix, not after every future window read.
        // During contention backoff keep admitting commands as usual.
        let predecessors_only = local_submission_ready && local_submission_service_owed;
        let ready_command = ready_command_index(
            &pending,
            &media_http,
            sign_in_reads.holds_place(),
            predecessors_only,
            startup_draining,
        );
        // Commands parked behind a waiting host check are not waiting
        // commands: group commands and the worker's own work go ahead of them.
        // At the parked bound the worker pauses only account-wide host
        // admissions until the host check is answered; group-scoped commands
        // and the worker's own sends still come in (mdk#3801).
        let parked = if sign_in_reads.holds_place() {
            count_waiting_behind_sign_in(&pending)
        } else {
            0
        };
        // A startup fence cannot run until the drain finishes. Bound the
        // number parked on it even when the relay keeps delivering.
        let admit_group_commands = !startup_draining
            || pending
                .iter()
                .filter(|queued| waits_for_startup_drain(queued.command()))
                .take(DEFERRED_COMMAND_LIMIT)
                .count()
                < DEFERRED_COMMAND_LIMIT;
        let admit_account_commands = admit_group_commands && parked < sign_in_reads::PARKED_LIMIT;
        let buffered_predecessor =
            commands.has_buffered_predecessor(admit_group_commands, admit_account_commands);
        let local_submission_can_run_now = local_submission_ready
            && (!local_submission_service_owed
                || (ready_command.is_none() && !buffered_predecessor));
        // Spaced, so a burst of deliveries reads it once, not once each.
        let due_read_ready =
            maintenance_due_read_at.is_none_or(|at| at.elapsed() >= MAINTENANCE_DUE_READ_SPACING);
        if !startup_draining && maintenance_due_dirty && due_read_ready {
            maintenance_due_dirty = false;
            maintenance_due_read_at = Some(TokioInstant::now());
            let step = shared
                .observer
                .performance()
                .observe(RuntimeOp::WorkerMaintenanceNextDue);
            match client.try_maintenance_due() {
                Ok(due) => {
                    step.finish(TelemetryOutcome::Success);
                    let plan = maintenance_plan(
                        due,
                        maintenance_last_run,
                        client.wall_now_seconds(),
                        TokioInstant::now(),
                    );
                    maintenance_planned_wall = plan.planned_wall;
                    schedule.reschedule(schedule::Job::SessionMaintenance, plan.at, plan.wall);
                    #[cfg(test)]
                    record_session_maintenance_planned_wall(
                        &account_id_hex,
                        maintenance_planned_wall,
                    );
                }
                Err(_) => {
                    step.finish(TelemetryOutcome::Failure);
                    let now_wall = client.wall_now_seconds();
                    let now = TokioInstant::now();
                    let fallback = maintenance_plan(
                        marmot_session::MaintenanceDue {
                            at: None,
                            retry_while_owed: true,
                        },
                        maintenance_last_run,
                        now_wall,
                        now,
                    );
                    let existing_at =
                        schedule.next_for_job_at(schedule::Job::SessionMaintenance, now, now_wall);
                    let fallback_at = maintenance_plan_effective_at(fallback, now, now_wall);
                    // Preserve any earlier effective timer so a transient
                    // due-read failure never pushes a closer deadline out to
                    // the 15 s retry fallback, while still replacing a wall
                    // timer pushed later by a backward clock jump (mdk#3265).
                    if !should_keep_earlier_maintenance_plan(existing_at, fallback_at) {
                        maintenance_planned_wall = fallback.planned_wall;
                        schedule.reschedule(
                            schedule::Job::SessionMaintenance,
                            fallback.at,
                            fallback.wall,
                        );
                    }
                }
            }
        }
        if client.take_invite_plan_wake_due() {
            schedule.wake(schedule::Job::SessionMaintenance);
        }
        let now = TokioInstant::now();
        let now_wall = client.wall_now_seconds();
        // Use the initial relay inventory before running background work.
        // Explicit attachment requests still get a turn during the drain.
        let (mut scheduled_at, job_due) = if startup_draining {
            let job = schedule::Job::AttachmentPass;
            (
                schedule.next_for_job_at(job, now, now_wall),
                schedule.due(job, now, now_wall),
            )
        } else {
            (
                schedule.next_at(now, now_wall),
                schedule.has_due(now, now_wall),
            )
        };
        if !startup_draining
            && maintenance_due_dirty
            && let Some(read_at) = maintenance_due_read_at
        {
            let reread = read_at + MAINTENANCE_DUE_READ_SPACING;
            scheduled_at = Some(scheduled_at.map_or(reread, |at| at.min(reread)));
        }
        let scheduled_due_now = !lifecycle.is_stopping() && job_due;
        if !scheduled_due_now {
            scheduled_starvation_turns = 0;
        }
        let force_scheduled_turn =
            scheduled_due_now && scheduled_starvation_turns >= SCHEDULED_FAIRNESS_TURN_LIMIT;
        if scheduled_due_now && !force_scheduled_turn {
            scheduled_starvation_turns = scheduled_starvation_turns.saturating_add(1);
        }
        #[cfg(test)]
        tests::secondary_retry_scheduler_tests::record_turn(
            &account_id_hex,
            pending.len(),
            commands.len(),
            yield_to_convergence,
        );
        let mut run_scheduled = false;
        let mut run_local_submission = false;
        debug_assert!(
            !client.post_join_advanced
                && !client.post_join_wake_owed
                && client.recovery_seam_owed.is_none()
                && !client.key_package_lifecycle_changed
                && !client.device_roster_changed_for_key_package
                && !client.maintenance_due_dirty_from_client,
            "pre-select schedule signals must be adopted before entering select!"
        );
        tokio::select! {
            biased;
            _ = wait_for_runtime_shutdown(&mut lifecycle_shutdown) => {
                client.open_read_state_unit();
                // Cancel sleeping push-trigger retries and lookups immediately
                // so none can fire during the Welcome/fan-out shutdown grace
                // period; `push_trigger_runs.end().await` joins them after the
                // loop exits.
                push_trigger_runs.cancel();
                // The waves in flight get the shutdown bound to finish
                // before exit cancels the rest (mdk#3466 L3). Their settles
                // are recorded before the audit stop row.
                if let Some(deadline) = lifecycle.welcome_wave_deadline() {
                    welcome_runs.settle_until(&mut client, &shared, deadline).await;
                    fanout_tail_runs.settle_until(&mut client, deadline).await;
                }
                // The rest are cancelled and joined before the audit closes.
                welcome_runs.cancel_and_join(Some(&mut client), false).await;
                fanout_tail_runs.cancel_and_join(Some(&mut client)).await;
                // Leaving the loop, announce what the stop settled.
                publish.welcome_deliveries(&mut client);
                client.finish_audit_recording();
                stop_recovery_runner(&mut recovery_runner, &mut client).await;
                break 'worker;
            }
            stop = &mut shutdown => {
                stopped = Some(stop);
                continue 'worker;
            }
            // Give due scheduled jobs a fair turn after a bounded burst of
            // higher-priority wakes, commands or deliveries so the biased
            // `select!` cannot starve session maintenance or recovery. Must
            // complete synchronously (not `yield_now()`) so ready arms below
            // cannot preempt it; the scheduled block yields to the executor
            // after running.
            () = std::future::ready(()), if force_scheduled_turn => {
                run_scheduled = true;
            }
            () = std::future::ready(()), if relay_config_work == RelayConfigWork::Ready => {
                client.open_read_state_unit();
                let mut routing_refresh_error = None;
                let key_package_routing_refreshed = match client.refresh_key_package_routing() {
                    Ok(changed) => {
                        if changed {
                            maintenance_due_dirty = true;
                        }
                        true
                    }
                    Err(error) if error.is_account_not_active() => false,
                    Err(error) => {
                        routing_refresh_error = Some(error);
                        false
                    }
                };
                let health_read = publish_relay_health_change(
                    &mut client,
                    &events,
                    &account_id_hex,
                    &account_label,
                    &relay_check_state,
                    &mut relay_checks,
                    &mut announced_relay_health,
                );
                // On worker start and every relay-list change, trigger bounded
                // non-blocking NIP-11 warming beside the worker (skips fresh
                // entries and respects offline/dial-safety policy), and once
                // per client start the worker's automatic check (local key only).
                if health_read {
                    relay_checks.start_warm(&client, &account_label);
                    if relay_checks.start_own(&client, &account_label) {
                        publish_relay_check_state(&relay_check_state, &client, &relay_checks);
                    }
                }
                relay_config_work = match client.sync_relay_liveness().await {
                    // A failed health or KeyPackage routing read still owes reconciliation.
                    Ok(_) if health_read && key_package_routing_refreshed => RelayConfigWork::Idle,
                    Ok(_) => {
                        if let Some(error) = routing_refresh_error {
                            publish.failure(
                                &client,
                                "relay configuration reconciliation failed",
                                &error,
                            );
                        }
                        RelayConfigWork::Retry
                    }
                    Err(error) if error.is_account_not_active() => RelayConfigWork::Retry,
                    Err(error) => {
                        publish.failure(
                            &client,
                            "relay configuration reconciliation failed",
                            &error,
                        );
                        RelayConfigWork::Retry
                    }
                };
                if relay_config_work == RelayConfigWork::Retry {
                    schedule.arm(
                        schedule::Job::RelayConfig,
                        Some(TokioInstant::now() + schedule::RETRY_WHILE_OWED),
                    );
                }
            }
            wake = device_group_wakes.recv() => {
                #[cfg(test)]
                client.note_read_state_wake();
                // A change made outside this worker that can make its
                // device-group maintenance owed (mdk#3265). A lagged
                // receiver may have missed one of this account's.
                let mut wakes = vec![wake];
                loop {
                    match device_group_wakes.try_recv() {
                        Err(broadcast::error::TryRecvError::Empty) => break,
                        next => wakes.push(next.map_err(|error| match error {
                            broadcast::error::TryRecvError::Lagged(missed) => {
                                broadcast::error::RecvError::Lagged(missed)
                            }
                            _ => broadcast::error::RecvError::Closed,
                        })),
                    }
                }
                for wake in wakes {
                    match wake {
                        Ok(crate::client::worker_due::DeviceGroupWake::SignInNudged(account))
                            if account == account_id_hex =>
                        {
                            maintenance_due_dirty = true;
                        }
                        Ok(crate::client::worker_due::DeviceGroupWake::SmallStateEdited(label))
                            if label == account_label =>
                        {
                            client.small_state_edited = true;
                            maintenance_due_dirty = true;
                        }
                        Ok(
                            crate::client::worker_due::DeviceGroupWake::MaintenanceStateChanged(
                                target,
                            ),
                        ) if target == account_id_hex => {
                            maintenance_due_dirty = true;
                            schedule.wake(schedule::Job::KeyPackageCatchUp);
                        }
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            client.small_state_edited = true;
                            maintenance_due_dirty = true;
                            schedule.wake(schedule::Job::KeyPackageCatchUp);
                        }
                        Err(broadcast::error::RecvError::Closed) => break 'worker,
                    }
                }
            }
            // Either a running relay check settled, or the periodic reachability
            // interval (6h + jitter) elapsed while idle.
            event = relay_checks.next_event() => {
                client.open_read_state_unit();
                match event {
                    relay_checks::RelayCheckEvent::Settled(outcome) => {
                        let answered = relay_checks.settle(&mut client, &account_label, outcome);
                        publish_relay_check_state(&relay_check_state, &client, &relay_checks);
                        let health_read = publish_relay_health_change(
                            &mut client,
                            &events,
                            &account_id_hex,
                            &account_label,
                            &relay_check_state,
                            &mut relay_checks,
                            &mut announced_relay_health,
                        );
                        if !health_read {
                            relay_config_work = RelayConfigWork::Ready;
                        }
                        if let Some((respond, result)) = answered {
                            let _ = reply(respond, result, &client);
                        }
                        // If an inbox list arrived while a NIP-65-only startup check was
                        // in flight, re-evaluate automatic checks now that it settled.
                        if health_read && relay_checks.start_own(&client, &account_label) {
                            publish_relay_check_state(&relay_check_state, &client, &relay_checks);
                        }
                    }
                    relay_checks::RelayCheckEvent::PeriodicDue => {
                        relay_checks.start_warm(&client, &account_label);
                        if relay_checks.start_periodic(&client, &account_label) {
                            publish_relay_check_state(&relay_check_state, &client, &relay_checks);
                        }
                    }
                    relay_checks::RelayCheckEvent::LocalWakeup => {
                        let health_read = publish_relay_health_change(
                            &mut client,
                            &events,
                            &account_id_hex,
                            &account_label,
                            &relay_check_state,
                            &mut relay_checks,
                            &mut announced_relay_health,
                        );
                        if !health_read {
                            relay_config_work = RelayConfigWork::Ready;
                        }
                    }
                    relay_checks::RelayCheckEvent::CapsWarmed => {
                        let health_read = publish_relay_health_change(
                            &mut client,
                            &events,
                            &account_id_hex,
                            &account_label,
                            &relay_check_state,
                            &mut relay_checks,
                            &mut announced_relay_health,
                        );
                        if !health_read {
                            relay_config_work = RelayConfigWork::Ready;
                        }
                        relay_checks.sync_caps_refresh(&client, &account_label);
                        relay_checks.finish_warm(&client, &account_label);
                    }
                    relay_checks::RelayCheckEvent::CapsRefreshDue => {
                        relay_checks.start_warm_refresh(&client, &account_label);
                    }
                }
            }
            Ok(()) = relay_caps_learned_updates.changed() => {
                let _ = relay_caps_learned_updates.borrow_and_update();
                client.open_read_state_unit();
                let health_read = publish_relay_health_change(
                    &mut client,
                    &events,
                    &account_id_hex,
                    &account_label,
                    &relay_check_state,
                    &mut relay_checks,
                    &mut announced_relay_health,
                );
                if !health_read {
                    relay_config_work = RelayConfigWork::Ready;
                }
            }
            result = relay_config_updates.recv() => {
                client.open_read_state_unit();
                let mut changed = match result {
                    Ok(account_id) => account_id == account_id_hex,
                    Err(broadcast::error::RecvError::Lagged(_)) => true,
                    Err(broadcast::error::RecvError::Closed) => break 'worker,
                };
                loop {
                    match relay_config_updates.try_recv() {
                        Ok(account_id) => changed |= account_id == account_id_hex,
                        Err(broadcast::error::TryRecvError::Lagged(_)) => changed = true,
                        Err(broadcast::error::TryRecvError::Empty) => break,
                        Err(broadcast::error::TryRecvError::Closed) => break 'worker,
                    }
                }
                if changed {
                    frozen_startup_drain = None;
                    relay_config_work = RelayConfigWork::Ready;
                }
            }
            // A Welcome wave's publishes returned: settle it on the writer.
            ended = welcome_runs.next(), if welcome_runs.is_running() => {
                client.open_read_state_unit();
                if let Some(ended) = ended {
                    let _unit = unit.enter(WorkerUnit::WelcomeFanout);
                    // A settled wave records its deliveries and their
                    // retries, which session maintenance can owe.
                    maintenance_due_dirty = true;
                    if welcome_runs.settle(&mut client, ended).await {
                        client
                            .retry_pending_push_registration_shares_best_effort()
                            .await;
                        scheduled_push_retry.observe_pending(
                            client.has_pending_push_registration_work(),
                            &command_tx,
                        );
                    }
                    publish.welcome_deliveries(&mut client);
                    schedule_pending_convergence_groups(&mut scheduled_convergence, &mut client);
                    #[cfg(test)]
                    tests::welcome_wave_tests::held_after_settle(&account_id_hex).await;
                    welcome_runs.answer_waiting(&client, &shared);
                }
            }
            // A detached quorum-met secondary relay tail returned: settle it on the writer.
            ended = fanout_tail_runs.next(), if fanout_tail_runs.is_running() => {
                client.open_read_state_unit();
                if let Some(ended) = ended {
                    maintenance_due_dirty = true;
                    fanout_tail_runs.settle(&mut client, ended);
                    schedule_pending_convergence_groups(&mut scheduled_convergence, &mut client);
                }
            }
            // Reap finished off-lane push-trigger retries and server kind-10050 lookups.
            () = push_trigger_runs.drive_next(), if push_trigger_runs.is_running() => {}
            // Consume completed blobs before admitting more commands.
            done = media_http_rx.recv() => {
                client.open_read_state_unit();
                match done {
                    Some(done) => {
                        let settled = crate::client::boxed(|| {
                            complete_media_http(&mut client, done, &shared, &media_http)
                        })
                        .await;
                        // A finished upload can send its message, which can
                        // leave relay retries the plan does not know yet.
                        maintenance_due_dirty = true;
                        // Ordinary transfers return the same credits used by
                        // restore; resume only after completion released one.
                        // Foreground external-tree rejoin confirmations take freed
                        // media slots ahead of background work.
                        dispatch_pending_confirm_rejoins(&media_http);
                        dispatch_pending_accept_external_tree_invites(&mut client, &media_http);
                        dispatch_backup_restore(&mut client, &media_http);
                        // A fetched history imports messages; show them, and
                        // the chat's history state, now, not at the next
                        // maintenance pass.
                        publish.pending(&mut client);
                        publish_device_group_changes(
                            &mut client,
                            &events,
                            &account_id_hex,
                            &account_label,
                        );
                        if let Some((respond, result)) = settled.confirm_rejoin_reply {
                            let _ = reply(respond, result, &client);
                        }
                        if let Some((respond, result)) = settled.accept_external_tree_invite_reply {
                            let _ = reply(respond, result, &client);
                        }
                        scheduled_runtime_group_subscription_refresh.observe_pending(
                            client.has_pending_runtime_group_subscription_refresh(),
                            &command_tx,
                        );
                        scheduled_push_retry.observe_pending(
                            client.has_pending_push_registration_work(),
                            &command_tx,
                        );
                        avatar_due = true;
                        schedule.wake(schedule::Job::AttachmentPass);
                        if settled.ratchet_tree_joined {
                            if let Some(state) = frozen_startup_drain.as_mut() {
                                state.mark_joined_group();
                            }
                            schedule.wake(schedule::Job::PostJoin);
                            schedule.wake(schedule::Job::Recovery);
                        }
                        // A freed slot wakes background admission. The schedule
                        // keeps these jobs pending until the initial relay drain ends.
                        schedule.wake(schedule::Job::RatchetTreeFetch);
                        schedule.wake(schedule::Job::RatchetTreeCustody);
                        // A slot freed, and a history transfer may have
                        // finished or backed off. One that failed and could
                        // not record its deferral is still due now: retry it
                        // in 15 s, never in a tight loop. A later completion
                        // wakes dispatch and may retry it sooner; it is still
                        // never more than once per completion.
                        if settled.history_unsettled {
                            schedule.arm(
                                schedule::Job::HistoryDispatch,
                                Some(TokioInstant::now() + schedule::RETRY_WHILE_OWED),
                            );
                        } else {
                            schedule.wake(schedule::Job::HistoryDispatch);
                        }
                        schedule_pending_convergence_groups(
                            &mut scheduled_convergence,
                            &mut client,
                        );
                    }
                    None => {
                        stop_recovery_runner(&mut recovery_runner, &mut client).await;
                        break 'worker;
                    }
                }
            }
            // Settle ready media before a platform wake admits more work.
            // Platform readiness wakes the same admission job as a freed slot.
            _ = async {
                backup_condition_updates
                    .as_mut()
                    .expect("enabled backup condition subscription")
                    .changed()
                    .await
            }, if backup_condition_updates.is_some() => {
                schedule.wake(schedule::Job::HistoryDispatch);
            }
            // Alternate a command and a ready recovery quantum. A permanently
            // nonempty command channel must not starve group convergence.
            // The sign-in slot read returned: its continuation runs on the
            // writer, against current state, as one unit.
            read = sign_in_reads.next(), if sign_in_reads.is_running() => {
                client.open_read_state_unit();
                let _unit = unit.enter(WorkerUnit::Maintenance);
                let settled =
                    crate::client::boxed(|| sign_in_reads.settle(&mut client, read)).await;
                // The continuation can replace this device's KeyPackage.
                maintenance_due_dirty = true;
                finish_sign_in_check(&mut client, settled, &shared, publish);
            }
            // An inbox lookup ended: install what it found, on the writer.
            // One that gives a route releases its recipient's retry, and
            // maintenance runs now to send the Welcome.
            ended = welcome_route_lookups.next(), if welcome_route_lookups.is_running() => {
                client.open_read_state_unit();
                let _unit = unit.enter(WorkerUnit::Maintenance);
                if welcome_route_lookups.settle(&client, ended) {
                    schedule.wake(schedule::Job::SessionMaintenance);
                    maintenance_due_dirty = true;
                }
            }
            command = async {
                match ready_command.and_then(|index| pending.remove(index)) {
                    Some(command) => Some(command),
                    None if predecessors_only => {
                        commands.try_recv_predecessor(admit_group_commands, admit_account_commands)
                    }
                    None => commands.recv_admitting(admit_group_commands, admit_account_commands).await,
                }
            }, if (!predecessors_only || ready_command.is_some() || buffered_predecessor)
                && (!yield_to_convergence || !scheduled_convergence.has_ready() || scheduled_convergence_held_for_test(&account_id_hex)) => {
                yield_to_convergence = true;
                let command = command.map(QueuedCommand::into_parts);
                client.open_read_state_unit();
                // A command that can change state can change what session
                // maintenance owes; a read cannot.
                if command
                    .as_ref()
                    .is_none_or(|(command, _)| command.may_change_maintenance())
                {
                    maintenance_due_dirty = true;
                }
                match command {
                    Some((command, wait)) => {
                        #[cfg(test)]
                        tests::secondary_retry_scheduler_tests::record_command(&account_id_hex, &command);
                        // A host check waits: a command that names no group
                        // keeps its order behind it. Parked commands are not
                        // ready until the check is answered.
                        if (sign_in_reads.holds_place() && command.waits_behind_sign_in_check())
                            || (startup_draining && waits_for_startup_drain(&command))
                        {
                            pending.push_back(QueuedCommand::from_parts(command, wait));
                            continue;
                        }
                        let command = match command {
                            AccountWorkerCommand::CheckRelays { respond } => {
                                wait.take_up();
                                take_relay_check_request(&mut relay_checks, &client, &account_label, respond, &relay_check_state);
                                continue;
                            }
                            AccountWorkerCommand::RefreshRelayHealth { respond } => {
                                wait.take_up();
                                let published = publish_relay_health_change(
                                    &mut client,
                                    &events,
                                    &account_id_hex,
                                    &account_label,
                                    &relay_check_state,
                                    &mut relay_checks,
                                    &mut announced_relay_health,
                                );
                                let _ = reply(respond, published, &client);
                                continue;
                            }
                            AccountWorkerCommand::CheckSignIns { respond } => {
                                wait.take_up();
                                frozen_startup_drain = None;
                                if let Some(settled) = sign_in_reads.check_now(&mut client, respond) {
                                    finish_sign_in_check(&mut client, settled, &shared, publish);
                                }
                                continue;
                            }
                            AccountWorkerCommand::Drain { respond } => {
                                wait.take_up();
                                // It waits for every Welcome wave started before it.
                                welcome_runs.adopt(&mut client);
                                welcome_runs.drain(respond, &client, &shared);
                                continue;
                            }
                            AccountWorkerCommand::PendingWelcomeDeliveries { respond } => {
                                wait.take_up();
                                // So does a read of what is undelivered (W8):
                                // it answers with each earlier wave settled.
                                welcome_runs.adopt(&mut client);
                                welcome_runs.read_pending_deliveries(respond, &client, &shared);
                                continue;
                            }
                            #[cfg(test)]
                            AccountWorkerCommand::RecoveryRunnerPassForTest { budget, respond } => {
                                wait.take_up();
                                match &recovery_runner {
                                    Some(runner) => {
                                        let handle = runner.handle().clone();
                                        tokio::spawn(async move {
                                            let _ = answer_off_quiescent(respond, handle.run_pass(budget).await);
                                        });
                                    }
                                    None => {
                                        let _ = reply(respond, None, &client);
                                    }
                                }
                                continue;
                            }
                            command => command,
                        };
                        let may_change_push_registration_work =
                            command.may_change_push_registration_work();
                        match command {
                            AccountWorkerCommand::CatchUp { respond } => {
                                wait.take_up();
                                if let Some(active) = active_catch_up.as_mut() {
                                    active.coalesce(respond, shared.observer.performance());
                                } else {
                                    let reuse = match frozen_startup_drain.take() {
                                        Some(startup_state) => {
                                            crate::client::boxed(|| {
                                                decide_frozen_startup_catch_up_reuse(
                                                    &mut client,
                                                    startup_state,
                                                )
                                            })
                                            .await
                                        }
                                        None => FrozenStartupCatchUpReuse::FullCatchUp,
                                    };
                                    // A reused drain includes startup events, even when
                                    // new deliveries require another slice.
                                    let active = match reuse {
                                        FrozenStartupCatchUpReuse::SatisfiedByStartup => {
                                            shared.observer.performance().record_runtime(
                                                RuntimeOp::CatchUpCoalesced,
                                                Duration::ZERO,
                                                TelemetryOutcome::Success,
                                            );
                                            publish.account_changes(&mut client);
                                            let outcome = AccountCatchUpOutcome {
                                                start_seq: startup_start_seq,
                                                result: Ok(()),
                                            };
                                            let _ = reply(respond, outcome, &client);
                                            None
                                        }
                                        FrozenStartupCatchUpReuse::DrainWithoutReactivation => Some(
                                            ActiveCatchUp::start_reusing_activation(
                                                respond,
                                                shared.observer.performance(),
                                                startup_start_seq,
                                            ),
                                        ),
                                        FrozenStartupCatchUpReuse::FullCatchUp => Some(
                                            ActiveCatchUp::start(
                                                respond,
                                                shared.observer.performance(),
                                                shared.catch_up_sequence.begin_pass(),
                                            ),
                                        ),
                                    };
                                    if let Some(active) = active {
                                        let outcome = crate::client::boxed(|| {
                                            run_account_worker_catch_up_slice(
                                                &mut client,
                                                active,
                                                &mut commands,
                                                &mut pending,
                                                &mut push_trigger_runs,
                                                Some(&mut shutdown),
                                                AccountWorkerCatchUpContext {
                                                    app: &app,
                                                    lifecycle: &lifecycle,
                                                    publish,
                                                    shared: &shared,
                                                    unit: &unit,
                                                    media_http: &media_http,
                                                    sign_in_held: sign_in_reads.holds_place(),
                                                    local_submission_due,
                                                    local_submission_service_owed,
                                                    local_submission_retry_at,
                                                },
                                            )
                                        })
                                        .await;
                                        active_catch_up = outcome.active;
                                        if outcome.local_submission_woke {
                                            wake_owed_submission(
                                                &mut commands,
                                                &mut pending,
                                                &mut local_submission_due,
                                                &mut local_submission_retry_at,
                                            );
                                        }
                                        if active_catch_up.is_none()
                                            && outcome.worker_stopped.is_none()
                                            && !lifecycle.is_stopping()
                                        {
                                            scheduled_push_retry.observe_pending(
                                                client.has_pending_push_registration_work(),
                                                &command_tx,
                                            );
                                        }
                                        if outcome.worker_stopped.is_some() {
                                            stopped = outcome.worker_stopped;
                                            continue 'worker;
                                        }
                                    }
                                }
                            }
                            AccountWorkerCommand::PublishSetupKeyPackage { respond }
                                if setup_key_package_result.is_some() =>
                            {
                                wait.take_up();
                                let _ = reply( respond,
                                    setup_key_package_result.take().expect("cached setup result"),&client,
                                );
                            }
                            command => {
                                if command.invalidates_frozen_startup_drain() {
                                    frozen_startup_drain = None;
                                }
                                crate::client::boxed(|| {
                                    handle_account_worker_command(
                                        &mut client,
                                        QueuedCommand::from_parts(command, wait),
                                        AccountWorkerCommandContext {
                                            commands: &mut commands,
                                            pending: &mut pending,
                                            app: &app,
                                            publish,
                                            shared: &shared,
                                            media_http: &media_http,
                                            scheduled_convergence: &mut scheduled_convergence,
                                            recovery_runner: recovery_runner.as_mut(),
                                            unit: &unit,
                                            sign_in_held: sign_in_reads.holds_place(),
                                        },
                                    )
                                })
                                .await;
                            }
                        }
                        schedule_pending_convergence_groups(
                            &mut scheduled_convergence,
                            &mut client,
                        );
                        scheduled_runtime_group_subscription_refresh.observe_pending(
                            client.has_pending_runtime_group_subscription_refresh(),
                            &command_tx,
                        );
                        if may_change_push_registration_work {
                            scheduled_push_retry.observe_pending(
                                client.has_pending_push_registration_work(),
                                &command_tx,
                            );
                        }
                    }
                    None => {
                        stop_recovery_runner(&mut recovery_runner, &mut client).await;
                        break 'worker;
                    }
                }
            }
            // A completed optional retry owes durable admission one turn once
            // its finite command predecessors have drained: the commands that
            // arrived before the cutoff, blocked ones aside. Newer commands
            // wait behind it.
            _ = tokio::time::sleep_until(local_submission_retry_at),
                if local_submission_service_owed && local_submission_due
                    && ready_command.is_none()
                    && !buffered_predecessor
                    && !lifecycle.is_stopping() => {
                client.open_read_state_unit();
                // A media permit can become available while the timer is polled.
                // No newly enqueued command can join the captured prefix.
                if ready_command_index(&pending, &media_http, sign_in_reads.holds_place(), true, startup_draining).is_some()
                {
                    continue 'worker;
                }
                run_local_submission = true;
            }
            _ = scheduled_convergence.timer.as_mut(), if !scheduled_convergence_held_for_test(&account_id_hex) => {
                client.open_read_state_unit();
                yield_to_convergence = false;
                maintenance_due_dirty = true;
                let Some(group_id) = scheduled_convergence.take_ready() else { continue };
                let local_submission_yield = wait_for_local_submission_or_shutdown(
                    app.clone(),
                    account_label.clone(),
                    shared.local_submission_gate(&account_id_hex),
                    shared.local_submission_wakeups.subscribe(),
                    lifecycle.subscribe_shutdown(),
                ).boxed().shared();
                let yield_observation = local_submission_yield.clone();
                let (send_waiting, send_requested) = oneshot::channel();
                let secondary_retry_yield = async move {
                    tokio::select! {
                        biased;
                        _ = local_submission_yield => {},
                        _ = send_requested => {},
                    }
                };
                let phase = shared.observer.performance().observe(RuntimeOp::WorkerConvergence);
                let _unit = unit.enter(WorkerUnit::Convergence);
                // Recovery owns the live client while its relay I/O waits;
                // group reads answer from A, and mutations retain worker FIFO
                // order.
                let published = publish_before_unit(&client);
                crate::client::boxed(|| defer_commands_until(
                        published,
                        async {
                        #[cfg(any(test, feature = "test-policy-overrides"))]
                        if let Some(barrier) = shared.take_next_scheduled_convergence_barrier() {
                            barrier.wait().await;
                            barrier.wait().await;
                        }
                        match client.retry_pending_runtime_group_subscription_refresh().await {
                            Ok(_) => {
                                // Shutdown is safe here: no engine snapshot guard is live.
                                if lifecycle.is_stopping() { return; }
                                let progress = Arc::new(ProjectionPublicationProgress::new(
                                    events.clone(), &account_id_hex, &account_label,
                                ));
                                let progress_sink = progress.clone();
                                let on_publication = Arc::new(move |update| {
                                    progress_sink.publish(update);
                                });
                                let result = client.advance_convergence_pass_with_projection_progress_and_yield(
                                    &group_id, Some(on_publication), secondary_retry_yield,
                                ).await;
                                record_runtime_publication(
                                    &client,
                                    marmot_forensics::v5::RuntimePublicationCategory::ProjectionUpdate,
                                    None,
                                    progress.take_publication(),
                                );
                                match result {
                                    Ok(outcome) => {
                                        let summary = outcome.summary;
                                        let summary_has_activity =
                                            sync_summary_has_activity(&summary);
                                        let pass_progress = if outcome.made_progress
                                            || summary_has_activity
                                        {
                                            ConvergencePassProgress::Progressed
                                        } else {
                                            ConvergencePassProgress::NoOp
                                        };
                                        publish.summary(&mut client, &summary);
                                        // A pass that superseded one of this
                                        // device's own commits reports it
                                        // through the client's pending
                                        // buffer; this arm is the only seam
                                        // that can observe such a pass
                                        // without a later command to drain
                                        // it (mdk#1734).
                                        publish.publish_client_pending_projection_updates(&mut client);
                                        match client.convergence_schedule_state(&group_id) {
                                            Ok(state) => scheduled_convergence
                                                .schedule_after_pass_outcome(
                                                    &group_id,
                                                    state,
                                                    pass_progress,
                                                ),
                                            Err(err) => {
                                                scheduled_convergence
                                                    .schedule_retry_groups([group_id.clone()]);
                                                publish.failure(
                                                    &client,
                                                    "convergence schedule state failed",
                                                    &err,
                                                );
                                            }
                                        }
                                        schedule_pending_convergence_groups(
                                            &mut scheduled_convergence,
                                            &mut client,
                                        );
                                        let audit_tracker_update = sync_summary_triggers_audit_tracker_update(&summary);
                                        if outcome.had_observable_effects
                                            || summary_has_activity
                                            || client.history_recovery.has_buffered_epoch_gap_arms()
                                        {
                                            let _ = refresh_recovery_at_seam(
                                                &mut client,
                                                EpochBackfillReportContext {
                                                    publish,
                                                    shared: &shared,
                                                },
                                            ).await;
                                        }
                                        if audit_tracker_update {
                                            shared.schedule_audit_log_tracker_update("scheduled_convergence");
                                        }
                                    }
                                    Err(err) => {
                                        let mut retry_groups = client.take_pending_convergence_groups();
                                        retry_groups.push(group_id.clone());
                                        scheduled_convergence.schedule_retry_groups(retry_groups);
                                        publish.failure(
                                            &client,
                                            "scheduled convergence failed",
                                            &err,
                                        );
                                        // A failure that spent the pass's budget
                                        // parks it (mdk#2684); the next turn
                                        // tells hosts to re-read the group.
                                        if let Ok(parked) = client.convergence_pass_parked(&group_id) {
                                            client.note_convergence_park(&group_id, parked);
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                scheduled_convergence.schedule_retry_groups([group_id]);
                                publish.failure(
                                    &client,
                                    "scheduled convergence sync failed",
                                    &err,
                                );
                            }
                        }
                    },
                    &mut commands,
                    &mut pending,
                    Some(send_waiting),
                    sign_in_reads.holds_place(),
                ))
                .await;
                #[cfg(test)]
                tests::secondary_retry_scheduler_tests::pass_tail(&account_id_hex).await;
                // Durable work can arrive after a direct send ended the relay
                // wait. Poll again before deciding whether it is owed a turn.
                if yield_observation.now_or_never().is_some() {
                    wake_owed_submission(
                        &mut commands, &mut pending, &mut local_submission_due, &mut local_submission_retry_at,
                    );
                }

                phase.finish(TelemetryOutcome::Success);
            }
            changed = wait_for_replay_change(&mut replay_changes) => {
                // Replay bookkeeping (cursors, coverage goals, the ledger) is no
                // answer of A; the loss obligations it imports move the
                // recovery-notice count, which a recheck checks (mdk#3805). A
                // recheck covers the rest.
                client.mark_read_state_recheck();
                if !changed {
                    replay_changes = None;
                    continue 'worker;
                }
                if let Err(error) = client.synchronize_native_replay().await {
                    publish.failure(
                        &client,
                        "native replay synchronization failed",
                        &error,
                    );
                }
                // The watch moves on every replay change: a new generation,
                // native progress, a fence armed or pruned, an EOSE. Each can
                // change what the recovery seam owes, and only the seam
                // imports replay loss, so each runs it once. A repeat pass on
                // an inactive adapter returns early (mdk#3238).
                schedule.wake(schedule::Job::Recovery);
                if push_turn_wake
                    && client.push_timing_owed()
                    && client.push_fetch_clock_awaiting_catch_up()
                {
                    schedule.wake(schedule::Job::Push);
                }
                publish.account_changes(&mut client);
            }
            // Resume a yielded bounded catch-up slice once commands, eligible
            // durable local submissions, and ready convergence turns have had
            // their turn, ahead of steady-state live receives so continuous
            // deliveries cannot starve catch-up completion (mdk#2356).
            _ = tokio::task::yield_now(), if active_catch_up.is_some()
                && !lifecycle.is_stopping()
                && !local_submission_can_run_now => {
                client.open_read_state_unit();
                maintenance_due_dirty = true;
                let active = active_catch_up
                    .take()
                    .expect("active catch-up present when resuming");
                let outcome = crate::client::boxed(|| {
                    run_account_worker_catch_up_slice(
                        &mut client,
                        active,
                        &mut commands,
                        &mut pending,
                        &mut push_trigger_runs,
                        Some(&mut shutdown),
                        AccountWorkerCatchUpContext {
                            app: &app,
                            lifecycle: &lifecycle,
                            publish,
                            shared: &shared,
                            unit: &unit,
                            media_http: &media_http,
                            sign_in_held: sign_in_reads.holds_place(),
                            local_submission_due,
                            local_submission_service_owed,
                            local_submission_retry_at,
                        },
                    )
                })
                .await;
                active_catch_up = outcome.active;
                if outcome.local_submission_woke {
                    wake_owed_submission(
                        &mut commands, &mut pending, &mut local_submission_due, &mut local_submission_retry_at,
                    );
                }
                if let Some(succeeded) = outcome.startup_finished
                    && !client.device_unlinked()
                    && !lifecycle.is_stopping()
                    && outcome.worker_stopped.is_none()
                {
                    wake_retained_sends_after_transport_start(
                        &mut client, &mut scheduled_convergence,
                        if succeeded { RetainedSendWake::BelowQuorum } else { RetainedSendWake::AtDeadline },
                        "startup_retained_send_wake",
                    );
                    client.start_startup_welcome_retry();
                    schedule.wake(schedule::Job::AttachmentPass);
                }
                schedule_pending_convergence_groups(&mut scheduled_convergence, &mut client);
                scheduled_runtime_group_subscription_refresh.observe_pending(
                    client.has_pending_runtime_group_subscription_refresh(),
                    &command_tx,
                );
                if active_catch_up.is_none()
                    && outcome.worker_stopped.is_none()
                    && !lifecycle.is_stopping()
                {
                    scheduled_push_retry.observe_pending(
                        client.has_pending_push_registration_work(),
                        &command_tx,
                    );
                }
                if outcome.worker_stopped.is_some() {
                    stopped = outcome.worker_stopped;
                    continue 'worker;
                }
            }
            received = client.receive_next_delivery(), if !client.has_pending_effect_projections() && active_catch_up.is_none() => {
                #[cfg(test)]
                if let Ok(transport_nostr::AccountDeliveryReceive::Delivery(delivery)) = &received
                    && let (Ok(event_id), Some(subscription_id)) = (
                        <[u8; 32]>::try_from(delivery.message.id.as_slice()),
                        delivery.source.subscription_id.as_ref(),
                    )
                {
                    if let Some(probe) = shared.isolation_probe.get() {
                        probe.delivery(&account_label, event_id);
                    }
                    let drop_this = shared
                        .ordinary_drop_once
                        .lock()
                        .unwrap()
                        .take_if(|target| {
                            target.account_label == account_label && target.event_id == event_id
                        })
                        .is_some();
                    if drop_this {
                        *shared.ordinary_drop_witness.lock().unwrap() =
                            Some(subscription_id.clone());
                        shared.ordinary_delivery_dropped.notify_one();
                        continue 'worker;
                    }
                }
                #[cfg(test)]
                if let Ok(transport_nostr::AccountDeliveryReceive::Delivery(delivery)) = &received {
                    let fail_receipt_check = shared
                        .fail_live_receipt_check_once
                        .lock()
                        .unwrap()
                        .take_if(|target| {
                            if target.account_label != account_label {
                                return false;
                            }
                            match (&target.transport_group_id, &delivery.message.envelope) {
                                (
                                    Some(expected_route),
                                    cgka_traits::transport::TransportEnvelope::GroupMessage {
                                        transport_group_id,
                                    },
                                ) => expected_route == transport_group_id,
                                (
                                    None,
                                    cgka_traits::transport::TransportEnvelope::Welcome { .. },
                                ) => true,
                                _ => false,
                            }
                        })
                        .is_some();
                    if fail_receipt_check {
                        client
                            .history_recovery
                            .test_state()
                            .released_backfill_reload_pending = true;
                        client.fail_next_released_backfill_reload = true;
                    }
                }
                // Only the transport wait participates in `select!`. Once a
                // delivery has been claimed, finish receipt checks, ingest,
                // incidental publish, and projection as one uncancelled worker
                // operation; commands remain queued until that durable sequence
                // lands or isolates a transient failure into durable spill.
                #[cfg(any(test, feature = "app-performance-telemetry"))]
                let delivery_started = matches!(&received, Ok(transport_nostr::AccountDeliveryReceive::Delivery(_)))
                    .then(PerformanceTimer::start);
                // A delivery unit covers a received delivery or overflow, not
                // a failed receive or the reconnect that follows a failure.
                #[cfg(any(test, feature = "app-performance-telemetry"))]
                let delivery_unit = received
                    .is_ok()
                    .then(|| unit.time(UnitKind::Delivery))
                    .flatten();
                let receive_observation = shared.observer.performance().observe(RuntimeOp::WorkerReceive);
                let received_overflow = matches!(
                    &received,
                    Ok(transport_nostr::AccountDeliveryReceive::Overflow(_))
                );
                let result = match received {
                    Ok(transport_nostr::AccountDeliveryReceive::Delivery(delivery)) => {
                        let ingested =
                            crate::client::boxed(|| client.ingest_live_received_delivery(*delivery))
                                .await;
                        if matches!(ingested, Ok(crate::client::LiveDeliveryOutcome::Ingested(_))) {
                            // Pairing messages arrive among the account's gift
                            // wraps; answer them while the other device waits.
                            if client.device_pairing_owed() {
                                client.open_read_state_unit();
                            }
                            drive_pairing_with_notifications(
                                &mut client, &events, &account_id_hex, &account_label,
                            ).await;
                        }
                        ingested
                    }
                    // receive_next_delivery persisted the loss. The owned
                    // comparison job dispatched below recovers it off the
                    // worker, never by replaying live subscriptions.
                    Ok(transport_nostr::AccountDeliveryReceive::Overflow(_)) => {
                        client.open_read_state_unit();
                        Ok(crate::client::LiveDeliveryOutcome::Ingested(
                            SyncSummary::default(),
                        ))
                    }
                    Err(err) => {
                        client.open_read_state_unit();
                        Err(err)
                    }
                };
                match result {
                    Ok(crate::client::LiveDeliveryOutcome::Skipped) => {
                        receive_observation.finish(marmot_observability::Outcome::Success);
                        #[cfg(any(test, feature = "app-performance-telemetry"))]
                        drop(delivery_unit);
                        continue 'worker;
                    }
                    Ok(crate::client::LiveDeliveryOutcome::DeferredToSpill(err)) => {
                        frozen_startup_drain = None;
                        client.mark_read_state_recheck();
                        maintenance_due_dirty = true;
                        #[cfg(any(test, feature = "app-performance-telemetry"))]
                        if let Some(started) = delivery_started {
                            shared.observer.performance().record(
                                AppPerformanceOperation::InboundDeliveryProjection,
                                started.elapsed(),
                                false,
                            );
                        }
                        receive_observation.finish(marmot_observability::Outcome::from(&err));
                        #[cfg(any(test, feature = "app-performance-telemetry"))]
                        drop(delivery_unit);
                        if client.arm_failed_receive_projection_retry() {
                            scheduled_runtime_group_subscription_refresh.observe_pending(
                                true,
                                &command_tx,
                            );
                        }
                        continue 'worker;
                    }
                    Ok(crate::client::LiveDeliveryOutcome::DeferredProjectionRetry(err)) => {
                        frozen_startup_drain = None;
                        client.mark_read_state_recheck();
                        maintenance_due_dirty = true;
                        #[cfg(any(test, feature = "app-performance-telemetry"))]
                        if let Some(started) = delivery_started {
                            shared.observer.performance().record(
                                AppPerformanceOperation::InboundDeliveryProjection,
                                started.elapsed(),
                                false,
                            );
                        }
                        receive_observation.finish(marmot_observability::Outcome::from(&err));
                        #[cfg(any(test, feature = "app-performance-telemetry"))]
                        drop(delivery_unit);
                        scheduled_runtime_group_subscription_refresh.observe_pending(
                            true,
                            &command_tx,
                        );
                        continue 'worker;
                    }
                    Ok(crate::client::LiveDeliveryOutcome::Ingested(summary)) => {
                        if received_overflow {
                            frozen_startup_drain = None;
                        } else if !summary.joined_groups.is_empty()
                            && let Some(state) = frozen_startup_drain.as_mut()
                        {
                            state.mark_joined_group();
                        }
                        // A delivery marks what it writes (mdk#3805): application
                        // messages for mirrored groups their groups, any other batch
                        // every answer (`note_effects_for_read_state`), and its
                        // seams below their own. The rest is what a recheck covers.
                        client.mark_read_state_recheck();
                        // An inbound commit or Welcome can open or settle an obligation.
                        maintenance_due_dirty = true;
                        receive_observation.finish(marmot_observability::Outcome::Success);
                        reconnect_backoff.reset();
                        let announces = summary != SyncSummary::default();
                        #[cfg(test)]
                        if !summary.messages.is_empty() {
                            client.note_read_state_message_delivery();
                        }
                        emit_window(&mut client, announces, |client| {
                            publish_app_runtime_summary_with_v5_at(
                                announces.then_some(Unpublished::PublishedForSummary),
                                client,
                                &events,
                                &account_id_hex,
                                &account_label,
                                &summary,
                            );
                            // An inline convergence pass on a delivered rival can
                            // supersede one of this device's own commits; the
                            // report waits in the client's pending buffer and this
                            // arm has no later command to drain it (mdk#1734).
                            publish.publish_client_pending_projection_updates(client);
                        });
                        // The receive tail's seams write recovery and
                        // invitation rows, which a recheck covers; a joined
                        // group's post-join history opened the unit already.
                        client.mark_read_state_recheck();
                        #[cfg(any(test, feature = "app-performance-telemetry"))]
                        if let Some(started) = delivery_started {
                            shared.observer.performance().record(
                                AppPerformanceOperation::InboundDeliveryProjection,
                                started.elapsed(),
                                true,
                            );
                        }
                        if client.device_unlinked() {
                            // Nothing more goes out; the next turn stops the worker.
                            continue 'worker;
                        }
                        crate::client::boxed(|| {
                            publish.start_post_join_history_after_visibility(&mut client, &summary)
                        })
                        .await;
                        scheduled_runtime_group_subscription_refresh.observe_pending(
                            client.has_pending_runtime_group_subscription_refresh(),
                            &command_tx,
                        );
                        schedule_pending_convergence_groups(
                            &mut scheduled_convergence,
                            &mut client,
                        );
                        let _ = crate::client::boxed(|| {
                            refresh_recovery_at_seam(
                                &mut client,
                                EpochBackfillReportContext {
                                    publish,
                                    shared: &shared,
                                },
                            )
                        })
                        .await;
                        let audit_tracker_update = sync_summary_triggers_audit_tracker_update(&summary);
                        let retry_push_registration = !summary.joined_groups.is_empty();
                        crate::client::boxed(|| {
                            finish_receive_after_recovery(
                                &mut client,
                                ReceiveTailContext {
                                    publish,
                                    shared: &shared,
                                    scheduled_push_retry: &mut scheduled_push_retry,
                                    command_tx: &command_tx,
                                },
                                audit_tracker_update, retry_push_registration,
                            )
                        })
                        .await;
                    }
                    Err(err) => {
                        frozen_startup_drain = None;
                        client.mark_read_state_recheck();
                        maintenance_due_dirty = true;
                        #[cfg(any(test, feature = "app-performance-telemetry"))]
                        if let Some(started) = delivery_started {
                            shared.observer.performance().record(
                                AppPerformanceOperation::InboundDeliveryProjection,
                                started.elapsed(),
                                false,
                            );
                        }
                        receive_observation.finish(marmot_observability::Outcome::from(&err));
                        #[cfg(any(test, feature = "app-performance-telemetry"))]
                        drop(delivery_unit);
                        publish.failure(
                            &client,
                            "runtime receive failed",
                            &err,
                        );
                        if client.arm_failed_receive_projection_retry() {
                            // Reopening cannot reconstruct consumed activity events
                            // or the output of a batch awaiting its state checkpoint.
                            // Keep the owning client for the bounded projection retry.
                            scheduled_runtime_group_subscription_refresh.observe_pending(
                                true, &command_tx,
                            );
                            continue 'worker;
                        }
                        // The account-session ownership guard is held by
                        // `AppClient`. Destroy the failed engine before the
                        // backoff as well as before hydrating its replacement;
                        // this leaves room for a one-shot client during a
                        // prolonged transport outage.
                        let transport_account = client.adapter.account_id().clone();
                        // Its Welcome waves belong to this client: settle
                        // each on it, so none reaches the reopened one, and
                        // answer their waits on it before the backoff.
                        welcome_runs.settle_all(&mut client, &shared).await;
                        fanout_tail_runs.settle_all(&mut client).await;
                        publish.welcome_deliveries(&mut client);
                        // Its turns need this client; the reopened one gets
                        // a runner of its own.
                        stop_recovery_runner(&mut recovery_runner, &mut client).await;
                        // A read belongs to its client: a waiting host check
                        // keeps its place, and the new client reads again.
                        sign_in_reads.replace();
                        // So does each inbox lookup; the new client's
                        // session owes its own.
                        welcome_route_lookups.replace();
                        push_trigger_runs.replace();
                        scheduled_push_retry.disarm();
                        // Cancel any in-flight check when replacing the client;
                        // persisted observations stay in `app-cache.sqlite3` and
                        // the replacement client runs a fresh automatic check.
                        relay_checks.replace();
                        relay_check_state.send_replace(Default::default());
                        // A outlives the client: its successor continues
                        // the versions (mdk#3273).
                        let mut read_state = take_read_state_of_dropped_client(
                            &mut client, &events, &account_id_hex, &account_label,
                        );
                        // The replacement starts with empty notice queues.
                        publish.welcome_deliveries(&mut client);
                        let was_maintenance_paused = client.runtime.maintenance_is_paused();
                        drop(client);
                        client = loop {
                            let reconnect_wait = shared.observer.performance().observe(RuntimeOp::WorkerReconnectWait);
                            let retry_started_at = Instant::now();
                            let mut retry_delay =
                                std::pin::pin!(sleep(reconnect_backoff.next_delay()));
                            loop {
                                tokio::select! {
                                    _ = wait_for_runtime_shutdown(&mut lifecycle_shutdown) => break 'worker,
                                    _ = &mut shutdown => break 'worker,
                                    _ = &mut retry_delay => break,
                                    command = commands.recv() => {
                                        match command.map(QueuedCommand::into_parts) {
                                            Some((
                                                command @ (AccountWorkerCommand::CatchUp { .. }
                                                | AccountWorkerCommand::ConnectivityRestored { .. }),
                                                wait,
                                            )) => {
                                                // Host recovery commands are meaningful without
                                                // an engine session: retain their responses and use
                                                // them to end only this stale sleep. Coalesce an
                                                // already queued burst into the same reopen attempt;
                                                // new signals can still interrupt later sleeps, so
                                                // extra attempts remain bounded by host signal rate
                                                // while the network stays unavailable.
                                                pending.push_back(QueuedCommand::from_parts(command, wait));
                                                while let Ok(command) = commands.try_recv() {
                                                    match command.into_parts() {
                                                        (command @ (AccountWorkerCommand::CatchUp { .. }
                                                        | AccountWorkerCommand::ConnectivityRestored { .. }), wait) => {
                                                            pending.push_back(QueuedCommand::from_parts(command, wait));
                                                        }
                                                        (AccountWorkerCommand::CaptureConversation { respond, queued, .. }, _) => {
                                                            capture_not_ready(queued, respond);
                                                        }
                                                        command => {
                                                            shared.observer.performance().record_runtime(RuntimeOp::ReconnectCommandRejected, Duration::ZERO, TelemetryOutcome::NotReady);
                                                            drop(command);
                                                        },
                                                    }
                                                }
                                                tracing::debug!(
                                                    target: "marmot_app::runtime",
                                                    method = "account_worker_reconnect",
                                                    phase = "backoff_wait",
                                                    outcome = "interrupted",
                                                    elapsed_ms = u64::try_from(
                                                        retry_started_at.elapsed().as_millis()
                                                    )
                                                    .unwrap_or(u64::MAX),
                                                    "host recovery interrupted account worker reconnect backoff",
                                                );
                                                break;
                                            }
                                            Some((AccountWorkerCommand::CaptureConversation { respond, queued, .. }, _)) => {
                                                capture_not_ready(queued, respond);
                                            }
                                            // There is deliberately no engine
                                            // session during this backoff.
                                            // Poll the bounded channel and
                                            // reject callers promptly by
                                            // dropping their response sender
                                            // instead of letting the queue fill
                                            // until host-side timeouts fire.
                                            Some(command) => {
                                                shared.observer.performance().record_runtime(RuntimeOp::ReconnectCommandRejected, Duration::ZERO, TelemetryOutcome::NotReady);
                                                drop(command);
                                            },
                                            None => break 'worker,
                                        }
                                    }
                                }
                            }
                            reconnect_wait.finish(TelemetryOutcome::Success);
                            let reopen = shared.observer.performance().observe(RuntimeOp::WorkerReopen);
                            let reopened_result = tokio::select! {
                                _ = wait_for_runtime_shutdown(&mut lifecycle_shutdown) => break 'worker,
                                _ = &mut shutdown => break 'worker,
                                result = crate::client::boxed(|| async {
                                    // The reopened session registers a new signer,
                                    // so retire the previous session's SDK context.
                                    relay_plane.retire_account_session_transport(&transport_account).await;
                                    app.runtime_local_client(
                                        &account_label,
                                        &relay_plane,
                                        lifecycle.clone(),
                                        None,
                                        Some(&media_http.tasks),
                                    )
                                    .await
                                }) => result,
                            };
                            reopen.finish_app(&reopened_result);
                            match reopened_result {
                                Ok(mut reopened) => {
                                    if was_maintenance_paused {
                                        reopened.pause_maintenance();
                                    }
                                    #[cfg(any(test, feature = "app-performance-telemetry"))]
                                    install_storage_telemetry(&reopened, shared.observer.performance());
                                    reopened.runtime_telemetry = Some(shared.observer.performance().clone());
                                    reopened.runtime.set_block_in_place_on_multi_thread(true);
                                    reopened.history_recovery.set_recovery_credits(shared.recovery_credit_pool());
                                    // A reconnect open is deferred like the
                                    // startup open; drain the hydration
                                    // eagerly here — the steady-state loop
                                    // below answers reads live and must not
                                    // hand out not-hydrated errors after a
                                    // mid-session reconnect (mdk#1161). The
                                    // reads that answer from A must not
                                    // either: A moves to the reopened client
                                    // only once it is drained.
                                    let hydration_result = if app.cursor_persistence()
                                        == crate::CursorPersistence::Frozen
                                    {
                                        // `local_client_with_relay_plane_and_hydration_scoped`
                                        // already prepared the frozen device group without
                                        // eagerly hydrating user chats.
                                        reopened.publish_read_state();
                                        Ok(())
                                    } else {
                                        tokio::select! {
                                            biased;
                                            _ = wait_for_runtime_shutdown(&mut lifecycle_shutdown) => {
                                                reopened.finish_audit_recording();
                                                break 'worker;
                                            }
                                            stop = &mut shutdown => {
                                                if stop.is_ok() {
                                                    reopened.finish_audit_recording();
                                                }
                                                break 'worker;
                                            }
                                            result = crate::client::boxed(|| drain_deferred_hydration(&mut reopened)) => result,
                                        }
                                    };
                                    if let Err(err) = hydration_result {
                                        publish.account_error(
                                            Emit::Unpublished(Unpublished::ReopenNotDrained),
                                            account_error_message(
                                                "runtime restart hydration failed",
                                                &err,
                                            ),
                                        );
                                        drop(reopened);
                                        continue;
                                    }
                                    reopened.resume_read_state(read_state.take());
                                    // Reconnect restores transport activation
                                    // and subscriptions, then resumes the live
                                    // receive tail. Do not block the command
                                    // loop on a full catch-up; the maintenance
                                    // path performs bounded repair syncs when
                                    // required.
                                    let telemetry = shared.observer.performance().clone();
                                    let prepare_transport = tokio::select! {
                                        _ = wait_for_runtime_shutdown(&mut lifecycle_shutdown) => {
                                            reopened.finish_audit_recording();
                                            break 'worker;
                                        }
                                        stop = &mut shutdown => {
                                            if stop.is_ok() {
                                                reopened.finish_audit_recording();
                                            }
                                            break 'worker;
                                        }
                                        result = crate::client::boxed(|| {
                                            reopened.prepare_transport_with_telemetry(Some(&telemetry))
                                        }) => result,
                                    };
                                    if let Err(transport_err) = prepare_transport {
                                        publish.failure(
                                            &reopened,
                                            "runtime restart transport failed",
                                            &transport_err,
                                        );
                                        read_state = take_read_state_of_dropped_client(
                                            &mut reopened, &events, &account_id_hex, &account_label,
                                        );
                                        drop(reopened);
                                        continue;
                                    }
                                    crate::client::boxed(|| {
                                        app.finish_client_open_network_maintenance(&mut reopened)
                                    })
                                    .await;
                                    match crate::client::boxed(|| reopened.drain_worker_open_events()).await {
                                        Ok(summary) => {
                                            publish.summary(&mut reopened, &summary);
                                            publish.publish_client_pending_projection_updates(&mut reopened);
                                            crate::client::boxed(|| {
                                                publish.start_post_join_history_after_visibility(&mut reopened, &summary)
                                            })
                                            .await;
                                        }
                                        Err(error) => {
                                            publish.failure(
                                                &reopened,
                                                "runtime restart queued-work wake failed",
                                                &error,
                                            );
                                        }
                                    }
                                    // Automatic gossip must not postpone durable sends across
                                    // reconnect behind unrelated network I/O; the timer is
                                    // re-armed after any pending durable send claims its turn.
                                    publish.applied_summary(&mut reopened);
                                    // An interrupted wave's Welcomes stay owed;
                                    // maintenance's fanout retry sends them.
                                    reopened.detach_welcome_waves();
                                    reopened.detach_push_triggers();
                                    break reopened;
                                }
                                Err(setup_err) => {
                                    publish.account_error(
                                        Emit::Unpublished(Unpublished::NoClient),
                                        account_error_message("runtime restart failed", &setup_err),
                                    );
                                }
                            }
                        };
                        relay_config_work = RelayConfigWork::Ready;
                        replay_changes = client.adapter.replay_changes().await;
                        client.detach_sign_in_reads();
                        recovery_runner = client.spawn_recovery_runner().await;
                        recovery_catching_up =
                            client.routing.subscribe_recovery_runner_catching_up();
                        // The new client owes what a fresh open owes: run
                        // every job once, as at startup, so none waits for
                        // the watchdog or counts as a missed wake.
                        schedule = schedule::Schedule::opened();
                        maintenance_paused = client.runtime.maintenance_is_paused();
                        if maintenance_paused {
                            disarm_paused_maintenance_jobs(
                                &mut schedule,
                                &client,
                                &attachment_admission,
                            );
                        }
                        wake_retained_sends_after_transport_start(
                            &mut client,
                            &mut scheduled_convergence,
                            RetainedSendWake::BelowQuorum,
                            "reopen_retained_send_wake",
                        );
                        let submission_woke =
                            local_submission_wakeups.has_changed().unwrap_or(false);
                        if submission_woke {
                            local_submission_wakeups.borrow_and_update();
                        }
                        if submission_woke || local_submission_due {
                            wake_owed_submission(
                                &mut commands,
                                &mut pending,
                                &mut local_submission_due,
                                &mut local_submission_retry_at,
                            );
                        }
                        scheduled_push_retry.observe_pending(
                            client.has_pending_push_registration_work(),
                            &command_tx,
                        );
                        continue 'worker;
                    }
                }
            }
            Ok(()) = recovery_catching_up.changed() => {
                #[cfg(test)]
                client.note_read_state_runner_turn();
                client.mark_read_state_recovery();
                client.history_recovery.owe_recovery_status();
                publish.account_changes(&mut client);
            }
            _ = tokio::task::yield_now(), if avatar_due && !lifecycle.is_stopping() => {
                client.open_read_state_unit();
                avatar_due = false;
                let step = shared.observer.performance().observe(RuntimeOp::WorkerAvatarPass);
                let identities = avatar_identities.run(&client, &account_id_hex);
                let acquisition =
                    schedule_avatar_acquisition(&client, &shared, &media_http, &mut avatar_resumed);
                step.finish(if identities.is_ok() && acquisition.is_ok() {
                    TelemetryOutcome::Success
                } else {
                    TelemetryOutcome::Failure
                });
                avatar_due |= identities.as_ref().is_ok_and(|more| *more)
                    || acquisition.as_ref().is_ok_and(|more| *more);
                let failed = identities.is_err() || acquisition.is_err();
                if failed {
                    tracing::warn!(target: "marmot_app::runtime", method = "avatar_acquisition",
                        "avatar maintenance failed; retrying in 15 s");
                }
                if !avatar_due {
                    let (retry, wall) = avatar_pass_next_at(&client, &shared.attachment_permissions, failed);
                    schedule.arm_timed(
                        schedule::Job::AvatarPass,
                        retry,
                        wall,
                        client.wall_now_seconds(),
                        TokioInstant::now(),
                    );
                }
            }
            _ = local_submission_wakeups.changed() => { local_submission_due = true; }
            _ = tokio::time::sleep_until(local_submission_retry_at),
                if local_submission_due && !local_submission_service_owed => {
                client.open_read_state_unit();
                run_local_submission = true;
            }
            result = presentation_wakeups.changed() => {
                if result.is_ok() {
                    presentation_due = true;
                    avatar_due = true;
                    schedule.wake(schedule::Job::AttachmentPass);
                }
            }
            result = account_wakeups.changed() => {
                if result.is_ok() {
                    presentation_due = true;
                    avatar_due = true;
                    schedule.wake(schedule::Job::AttachmentPass);
                }
            }
            _ = tokio::task::yield_now(), if presentation_due => {
                client.open_read_state_unit();
                if lifecycle.is_stopping() { continue 'worker; }
                avatar_due = true;
                let step = shared.observer.performance().observe(RuntimeOp::WorkerPresentationPass);
                let presentation = presentation_maintenance.run(&client, &account_id_hex);
                step.finish_app(&presentation);
                let failed = presentation.is_err();
                presentation_due = match presentation {
                    Ok(more) => more,
                    Err(_) => {
                        tracing::warn!(target: "marmot_app::runtime", method = "chat_presentation_maintenance",
                            "local chat presentation maintenance failed; retrying on the next wakeup or in 15 s");
                        false
                    }
                };
                if !presentation_due {
                    schedule.arm(
                        schedule::Job::PresentationPass,
                        presentation_pass_next_at(&client, failed),
                    );
                }
            }
            more = attachment_admission.ready(), if attachment_admission.is_waiting() => {
                if more {
                    schedule.wake(schedule::Job::AttachmentPass);
                }
            }
            // Native input still being admitted takes its next turn as soon as
            // commands and live input have had theirs, instead of waiting for
            // unrelated input; a paced retry wakes the loop when it is due.
            () = admission_retry.wait() => { continue 'worker; }
            _ = tokio::task::yield_now(), if admission_retry.ready() && native_progress => {
                continue 'worker;
            }
            () = sleep(read_state_deadline.unwrap_or_default()), if read_state_deadline.is_some() => {
                continue 'worker;
            }
            () = sleep_until_scheduled(scheduled_at), if scheduled_at.is_some() && !lifecycle.is_stopping() => {
                run_scheduled = true;
            }
            _ = maintenance_tick.tick(), if !startup_draining => {
                client.open_read_state_unit();
                // Every job runs on its own wakes and deadlines, session
                // maintenance included (mdk#3265). The tick only runs the
                // watchdog below, which checks that none was missed. Skip it
                // once shutdown is requested.
                if lifecycle.is_stopping() {
                    continue 'worker;
                }
                let phase = shared.observer.performance().observe(RuntimeOp::WorkerMaintenance);
                let _unit = unit.enter(WorkerUnit::Maintenance);
                let telemetry = shared.observer.performance().clone();
                // The watchdog: a job with work but no wake or deadline
                // pending was missed. Count it; it runs on the next turn.
                let owed_jobs = {
                    let flags = WatchdogFlags {
                        avatar_due,
                        presentation_due,
                        local_submission_due,
                        legacy_promotion_pending: legacy_message_promotion.status
                            == LegacyMessagePromotionStatus::Pending,
                        relay_config_retry: relay_config_work == RelayConfigWork::Retry,
                        admission: &attachment_admission,
                        permissions: &shared.attachment_permissions,
                    };
                    schedule::Job::ALL.map(|job| job_owed_now(job, &client, &flags))
                };
                for (job, owed) in schedule::Job::ALL.into_iter().zip(owed_jobs) {
                    let missed = if job == schedule::Job::SessionMaintenance {
                        // A re-read is already pending: nothing was missed.
                        if maintenance_due_dirty {
                            continue;
                        }
                        let step = telemetry.observe(RuntimeOp::WatchdogMaintenanceNextDue);
                        // Sample wall time before `try_maintenance_due` so a
                        // second boundary crossed during the scan cannot make
                        // a `now`-clamped due time look strictly earlier than
                        // `now_wall` (mdk#3265).
                        let watchdog_wall = client.wall_now_seconds();
                        let due = match client.try_maintenance_due() {
                            Ok(due) => {
                                step.finish(TelemetryOutcome::Success);
                                due
                            }
                            Err(_) => {
                                step.finish(TelemetryOutcome::Failure);
                                maintenance_due_dirty = true;
                                continue;
                            }
                        };
                        schedule.late(
                            job,
                            session_maintenance_late(
                                due,
                                maintenance_last_run.map(|run| run.wall),
                                maintenance_planned_wall,
                                watchdog_wall,
                            ),
                        )
                    } else {
                        schedule.missed(job, owed, TokioInstant::now(), client.wall_now_seconds())
                    };
                    let Some(first) = missed else {
                        continue;
                    };
                    telemetry.record_runtime(
                        watchdog_missed_wake_op(job),
                        Duration::ZERO,
                        TelemetryOutcome::Success,
                    );
                    if first {
                        tracing::warn!(target: "marmot_app::runtime", method = "maintenance_watchdog",
                            job = job.as_str(), "scheduled job had work with no wake pending");
                    }
                    match job {
                        schedule::Job::AvatarPass => avatar_due = true,
                        schedule::Job::PresentationPass => presentation_due = true,
                        schedule::Job::LocalSubmission => local_submission_due = true,
                        _ => schedule.wake(job),
                    }
                }
                phase.finish(TelemetryOutcome::Success);
            }
            // Idle wake only. The loop top already serves one queued recovery
            // turn before polling for sends and scheduled work.
            turn = next_runner_turn(&mut recovery_runner), if !client.has_pending_effect_projections() => {
                #[cfg(any(test, feature = "app-performance-telemetry"))]
                let _turn_unit = unit.time(UnitKind::RunnerTurn);
                #[cfg(test)]
                client.note_read_state_runner_turn();
                crate::client::boxed(|| {
                    serve_runner_turn(
                        turn,
                        &mut client,
                        &events,
                        &account_id_hex,
                        &account_label,
                        &mut maintenance_due_dirty,
                    )
                })
                .await;
            }
        }
        if run_local_submission {
            let retry = crate::client::boxed(|| {
                publish_next_local_submission(&mut client, &app, &shared, &unit, publish)
            })
            .await;
            if local_submission_service_owed {
                commands.took_submission_turn();
            }
            local_submission_due = retry.is_some();
            if let Some(delay) = retry {
                frozen_startup_drain = None;
                local_submission_retry_at = TokioInstant::now() + delay;
                schedule_pending_convergence_groups(&mut scheduled_convergence, &mut client);
            }
        }
        if run_scheduled {
            scheduled_starvation_turns = 0;
            client.open_read_state_unit();
            // These jobs ran inside the tick before, so reads queued behind
            // them still count as waiting behind maintenance.
            let _unit = unit.enter(WorkerUnit::Maintenance);
            let now = TokioInstant::now();
            let now_wall = client.wall_now_seconds();
            let context = EpochBackfillReportContext {
                publish,
                shared: &shared,
            };
            if schedule.due(schedule::Job::AttachmentPass, now, now_wall) {
                let job = schedule::Job::AttachmentPass;
                let step = shared
                    .observer
                    .performance()
                    .observe(RuntimeOp::WorkerAttachmentPass);
                let result = if startup_draining {
                    attachments::run_transfer_pass(
                        attachments::TransferPass::Startup(&mut client),
                        &shared,
                        &media_http,
                        &mut attachment_admission,
                    )
                } else {
                    attachments::schedule(&client, &shared, &media_http, &mut attachment_admission)
                };
                step.finish_app(&result);
                if matches!(result, Ok(true)) {
                    schedule.wake(job);
                } else if startup_draining {
                    schedule.ran(job, true, now);
                } else {
                    let (mut next, wall) =
                        attachments::next_pass_at(&client, &attachment_admission);
                    if result.is_err() {
                        tracing::warn!(target: "marmot_app::runtime", method = "attachment_acquisition",
                            "attachment maintenance failed; retrying on next wakeup or in 15 s");
                        next = next.min(TokioInstant::now() + schedule::RETRY_WHILE_OWED);
                    }
                    schedule.arm_timed(
                        job,
                        Some(next),
                        wall,
                        client.wall_now_seconds(),
                        TokioInstant::now(),
                    );
                }
                if !startup_draining && !maintenance_paused {
                    schedule.wake(schedule::Job::Housekeeping);
                }
            }
            if startup_draining {
                tokio::task::yield_now().await;
                continue 'worker;
            }
            if schedule.due(schedule::Job::Recovery, now, now_wall) {
                // Recovery applies inbound state, which can change what
                // session maintenance owes (mdk#3265).
                maintenance_due_dirty = true;
                let owed =
                    crate::client::boxed(|| run_scheduled_recovery(&mut client, context)).await;
                schedule.ran(schedule::Job::Recovery, owed, TokioInstant::now());
            }
            if schedule.due(schedule::Job::PostJoin, now, now_wall) {
                maintenance_due_dirty = true;
                let owed =
                    crate::client::boxed(|| run_scheduled_post_join(&mut client, context)).await;
                client.post_join_advanced = false;
                schedule.ran(schedule::Job::PostJoin, owed, TokioInstant::now());
            }
            // A pass's deadline sets it due; the pass arms its next one
            // when it runs.
            for (job, due) in [
                (schedule::Job::AvatarPass, &mut avatar_due),
                (schedule::Job::PresentationPass, &mut presentation_due),
                (schedule::Job::LocalSubmission, &mut local_submission_due),
            ] {
                if schedule.due(job, now, now_wall) {
                    schedule.arm(job, None);
                    *due = true;
                }
            }
            // The jobs the maintenance tick used to run, in its order.
            let telemetry = shared.observer.performance().clone();
            let retry = || Some(TokioInstant::now() + schedule::RETRY_WHILE_OWED);
            if schedule.due(schedule::Job::ContentBackfill, now, now_wall) {
                if maintenance_paused {
                    schedule.arm(schedule::Job::ContentBackfill, None);
                } else {
                    let step = telemetry.observe(RuntimeOp::WorkerMaintenanceContentBackfill);
                    let backfill =
                        crate::runtime::run_blocking_in_place(|| client.backfill_content_reports());
                    step.finish_app(&backfill);
                    let next = if backfill.is_err() {
                        tracing::warn!(target: "marmot_app::account_worker",
                            method = "report_backfill", "report backfill deferred");
                        retry()
                    } else {
                        // Pace consecutive background batches cooperatively so
                        // multi-batch backfills never spin on `marmotkit-rt`.
                        client
                            .content_report_backfill_owed()
                            .then(|| TokioInstant::now() + BACKGROUND_BATCH_PACE)
                    };
                    schedule.arm(schedule::Job::ContentBackfill, next);
                }
            }
            if schedule.due(schedule::Job::LegacyPromotion, now, now_wall) {
                if maintenance_paused {
                    schedule.arm(schedule::Job::LegacyPromotion, None);
                } else {
                    let step = telemetry.observe(RuntimeOp::WorkerMaintenanceLegacyPromotion);
                    let outcome = crate::runtime::run_blocking_in_place(|| {
                        run_legacy_message_promotion_batch(&client, &mut legacy_message_promotion)
                    });
                    step.finish(outcome);
                    let next = match legacy_message_promotion.status {
                        LegacyMessagePromotionStatus::Pending
                            if outcome == TelemetryOutcome::Failure =>
                        {
                            retry()
                        }
                        // Pace consecutive background batches cooperatively so
                        // multi-batch promotions never spin on `marmotkit-rt`.
                        LegacyMessagePromotionStatus::Pending => {
                            Some(TokioInstant::now() + BACKGROUND_BATCH_PACE)
                        }
                        LegacyMessagePromotionStatus::Complete
                        | LegacyMessagePromotionStatus::Halted => None,
                    };
                    schedule.arm(schedule::Job::LegacyPromotion, next);
                }
            }
            if schedule.due(schedule::Job::DevicePairing, now, now_wall) {
                // Pairing timers, KeyPackage retries and link settlement.
                // A link made here owes device-group maintenance
                // (mdk#3628).
                maintenance_due_dirty = true;
                drive_pairing_with_notifications(
                    &mut client,
                    &events,
                    &account_id_hex,
                    &account_label,
                )
                .await;
                if client.device_unlinked() {
                    // Nothing more goes out; the next turn stops the worker.
                    continue 'worker;
                }
                schedule.arm(
                    schedule::Job::DevicePairing,
                    if client.device_pairing_owed() {
                        retry()
                    } else {
                        None
                    },
                );
            }
            if schedule.due(schedule::Job::Housekeeping, now, now_wall) {
                #[cfg(test)]
                record_housekeeping_run(
                    &account_id_hex,
                    format!(
                        "held +{:?} real +{:?} trigger={} {}",
                        TokioInstant::now() - started.0,
                        started.1.elapsed(),
                        if schedule.woken(schedule::Job::Housekeeping) {
                            "wake"
                        } else {
                            "deadline"
                        },
                        attachments::housekeeping_reason(&client, &attachment_admission),
                    ),
                );
                if !maintenance_paused {
                    let step = telemetry.observe(RuntimeOp::WorkerMaintenanceCompaction);
                    crate::client::boxed(|| {
                        attachments::compact_if_due(&client, &shared, &mut attachment_admission)
                    })
                    .await;
                    step.finish(TelemetryOutcome::Success);
                }
                attachments::spawn_legacy_migration(
                    &client,
                    &shared,
                    &mut attachment_admission,
                    maintenance_paused,
                );
                schedule.arm(
                    schedule::Job::Housekeeping,
                    attachments::next_housekeeping_at(
                        &client,
                        &attachment_admission,
                        maintenance_paused,
                    ),
                );
            }
            if schedule.due(schedule::Job::KeyPackageCatchUp, now, now_wall) {
                let prev_deadline = schedule.monotonic_deadline(schedule::Job::KeyPackageCatchUp);
                let mut pre_next_at = schedule.wall_deadline(schedule::Job::KeyPackageCatchUp);
                let mut ran_catch_up = false;
                let plan_after = match client.key_package_catch_up_plan() {
                    Ok(plan) if plan.owed => {
                        ran_catch_up = true;
                        let next_wall = plan.next_due.map(|at| at.0);
                        pre_next_at = if plan.incomplete {
                            key_package_catch_up_merge_wall(pre_next_at, next_wall, now_wall)
                        } else {
                            next_wall
                        };
                        // The catch-up syncs inbound state and can consume
                        // or replace the KeyPackage (mdk#3265).
                        frozen_startup_drain = None;
                        maintenance_due_dirty = true;
                        crate::client::boxed(|| {
                            run_key_package_catch_up(
                                &mut client,
                                &shared,
                                &mut scheduled_convergence,
                                context,
                            )
                        })
                        .await;
                        if client.device_unlinked() {
                            // The catch-up applied this device's removal:
                            // nothing more goes out (D67).
                            continue 'worker;
                        }
                        client.key_package_catch_up_plan()
                    }
                    other => other,
                };
                client.last_key_package_catch_up_state = plan_after.as_ref().ok().copied();
                // The post-run plan read (or error retry) already accounts for
                // any lifecycle or roster changes observed during this turn;
                // consume both flags so `adopt_schedule_signals` does not
                // bypass the 15 s retry pacing (mdk#3265).
                client.key_package_lifecycle_changed = false;
                client.device_roster_changed_for_key_package = false;
                let arm_wall = client.wall_now_seconds();
                let arm_now = TokioInstant::now();
                let preserved_mono = (!ran_catch_up).then_some(prev_deadline).flatten();
                // Keep the earlier of the paced retry and any strictly future
                // suite deadline when catch-up remains owed, a secondary leaf
                // read was incomplete, or the plan read fails (preserving an
                // earlier already-armed monotonic timer only on an initial
                // incomplete/failed read, not after catch-up already ran);
                // `arm_timed` converts already-elapsed wall deadlines into the
                // 15 s retry instead of disarming (mdk#3265).
                let (retry_at, wall_at) = match plan_after {
                    Ok(plan) if plan.owed && plan.incomplete => (
                        retry(),
                        key_package_catch_up_merge_wall(
                            pre_next_at,
                            plan.next_due.map(|at| at.0),
                            arm_wall,
                        ),
                    ),
                    Ok(plan) if plan.owed => (retry(), plan.next_due.map(|at| at.0)),
                    Ok(plan) if plan.incomplete => (
                        key_package_catch_up_error_retry(preserved_mono, retry(), arm_now),
                        key_package_catch_up_merge_wall(
                            pre_next_at,
                            plan.next_due.map(|at| at.0),
                            arm_wall,
                        ),
                    ),
                    Ok(plan) => (None, plan.next_due.map(|at| at.0)),
                    Err(_) => (
                        key_package_catch_up_error_retry(preserved_mono, retry(), arm_now),
                        pre_next_at,
                    ),
                };
                schedule.arm_timed(
                    schedule::Job::KeyPackageCatchUp,
                    retry_at,
                    wall_at,
                    arm_wall,
                    arm_now,
                );
                #[cfg(test)]
                record_key_package_catch_up_arm(
                    &account_id_hex,
                    schedule.wall_deadline(schedule::Job::KeyPackageCatchUp),
                );
            }
            if schedule.due(schedule::Job::Push, now, now_wall) {
                // A join window ends once T has been counted since its
                // join completed, which only sampling fetch time shows.
                // Repair asks wait for the same clock, and replies for
                // their rank's slots.
                let step = telemetry.observe(RuntimeOp::WorkerMaintenancePush);
                crate::client::boxed(|| client.advance_push_join_windows()).await;
                client.decide_due_push_repairs();
                if client.has_due_push_snapshot()
                    || client.has_due_push_announce()
                    || client.has_due_push_repair()
                {
                    scheduled_push_retry.observe_pending_immediate(true, &command_tx);
                }
                step.finish(TelemetryOutcome::Success);
                let arm_now = TokioInstant::now();
                let arm_wall = client.wall_now_seconds();
                schedule.arm_timed(
                    schedule::Job::Push,
                    client.next_push_job_deadline(arm_now, retry()),
                    client.next_push_wall_deadline_secs(),
                    arm_wall,
                    arm_now,
                );
            }
            if schedule.due(schedule::Job::HistoryDispatch, now, now_wall) {
                let step = telemetry.observe(RuntimeOp::WorkerMaintenanceHistoryDispatch);
                dispatch_history_blobs(&mut client, &media_http);
                step.finish(TelemetryOutcome::Success);
                schedule.arm_wall(
                    schedule::Job::HistoryDispatch,
                    client.history_dispatch_next_at(),
                    client.wall_now_seconds(),
                    TokioInstant::now(),
                );
            }
            if schedule.due(schedule::Job::RatchetTreeFetch, now, now_wall) {
                let step = telemetry.observe(RuntimeOp::WorkerMaintenanceRatchetTreeFetch);
                dispatch_ratchet_tree_fetches(&mut client, &media_http);
                step.finish(TelemetryOutcome::Success);
                schedule.arm_wall(
                    schedule::Job::RatchetTreeFetch,
                    client.ratchet_tree_fetch_next_at(),
                    client.wall_now_seconds(),
                    TokioInstant::now(),
                );
            }
            if schedule.due(schedule::Job::RatchetTreeCustody, now, now_wall) {
                let step = telemetry.observe(RuntimeOp::WorkerMaintenanceRatchetTreeCustody);
                dispatch_ratchet_tree_custody(&mut client, &media_http);
                step.finish(TelemetryOutcome::Success);
                schedule.arm_wall(
                    schedule::Job::RatchetTreeCustody,
                    client.ratchet_tree_custody_next_at(),
                    client.wall_now_seconds(),
                    TokioInstant::now(),
                );
            }
            if schedule.due(schedule::Job::RelayConfig, now, now_wall) {
                if relay_config_work == RelayConfigWork::Retry {
                    relay_config_work = RelayConfigWork::Ready;
                }
                schedule.arm(schedule::Job::RelayConfig, None);
            }
            if schedule.due(schedule::Job::SessionMaintenance, now, now_wall) {
                maintenance_last_run = Some(MaintenanceRun {
                    wall: client.wall_now_seconds(),
                    at: TokioInstant::now(),
                });
                maintenance_planned_wall = None;
                crate::client::boxed(|| {
                    finish_periodic_maintenance(
                        &mut client,
                        publish,
                        &shared,
                        &product_backlog,
                        &mut scheduled_convergence,
                    )
                })
                .await;
                schedule.arm(schedule::Job::SessionMaintenance, None);
                maintenance_due_dirty = true;
            }
            // Return control to the Tokio executor after a scheduled turn so
            // multi-batch jobs (`ContentBackfill`, `LegacyPromotion`) and
            // forced turns cannot monopolize a runtime thread.
            tokio::task::yield_now().await;
        }
    }
    // Cancel any remaining push-trigger work immediately on any exit path
    // before joining Welcome waves and fanout tails.
    push_trigger_runs.cancel();
    // No Welcome wave or secondary fanout tail outlives the worker.
    welcome_runs.end().await;
    fanout_tail_runs.cancel_and_join(None).await;
    // A waiting host check gets the error a queued command gets; no read
    // outlives the worker.
    sign_in_reads.end().await;
    // No inbox lookup or push-trigger retry outlives the worker either.
    welcome_route_lookups.end().await;
    push_trigger_runs.end().await;
    // No inbox check outlives the worker either.
    relay_checks.end().await;
    // Cancel and drain all worker-spawned media HTTP, storage completion,
    // attachment housekeeping, and retry timer tasks before teardown evicts
    // account caches or removes the account directory (mdk#3801).
    scheduled_push_retry.end().await;
    scheduled_runtime_group_subscription_refresh.end().await;
    media_http.tasks.end().await;
    // Drop any unread media completions (for example `OutgoingUploads`) before
    // returning, then drain any release-on-drop blocking tasks they spawned.
    media_http_rx.close();
    while media_http_rx.try_recv().is_ok() {}
    media_http.tasks.end().await;
    // Each exit that still held the client stopped the runner on it; any
    // other exit's drop aborts the task and refunds the attempts it left
    // open. What a quantum staged stays durable.
    drop(recovery_runner);
}

/// Wait for coalesced source changes, including same-generation progress.
/// No active source watch leaves the select branch dormant.
async fn wait_for_replay_change(changes: &mut Option<watch::Receiver<u64>>) -> bool {
    match changes {
        Some(changes) => changes.changed().await.is_ok(),
        None => std::future::pending().await,
    }
}

/// Flush recovery observations at a worker seam (receive, convergence or
/// maintenance) and report the outcome. The recovery runner owns every history
/// fetch (mdk#2660 phase 4), so a seam only records what is owed.
async fn refresh_recovery_at_seam(
    client: &mut AppClient,
    context: EpochBackfillReportContext<'_>,
) -> Result<(), AccountCatchUpFailure> {
    let backfill_armed = client.has_pending_epoch_backfill();
    let observation = backfill_armed
        .then(|| {
            context.shared.observer.product().begin(
                crate::ProductFamily::Recovery,
                "backfill",
                crate::ProductUnit::Attempt,
            )
        })
        .flatten();
    let result = client.refresh_pending_recovery().await;
    report_pending_epoch_backfill_result(client, result, backfill_armed, observation, context)
}

/// Run the recovery seam for the worker's schedule, timed as
/// `worker_maintenance_recovery`. Whether it still has work afterwards; a
/// failure counts as work, so it retries (mdk#2923).
async fn run_scheduled_recovery(
    client: &mut AppClient,
    context: EpochBackfillReportContext<'_>,
) -> bool {
    let step = context
        .shared
        .observer
        .performance()
        .observe(RuntimeOp::WorkerMaintenanceRecovery);
    let result = refresh_recovery_at_seam(client, context).await;
    step.finish(if result.is_ok() {
        TelemetryOutcome::Success
    } else {
        TelemetryOutcome::Failure
    });
    // The seam's own answer, from the reads it already made.
    let owed = client.recovery_seam_owed.take();
    result.is_err() || owed.unwrap_or_else(|| client.recovery_owed())
}

/// Advance post-join history collection for the worker's schedule, timed as
/// `worker_maintenance_post_join`. Whether it still has work afterwards; a
/// failure counts as work, so it retries (mdk#2923).
async fn run_scheduled_post_join(
    client: &mut AppClient,
    context: EpochBackfillReportContext<'_>,
) -> bool {
    let step = context
        .shared
        .observer
        .performance()
        .observe(RuntimeOp::WorkerMaintenancePostJoin);
    let post_join = client.advance_post_join_maintenance_subscriptions().await;
    step.finish_app(&post_join);
    let failed = post_join.is_err();
    if let Err(err) = post_join {
        context
            .publish
            .failure(client, "post-join maintenance subscription failed", &err);
    }
    failed || client.post_join_owed()
}

/// When the avatar pass next runs on its own: by the worker's clock, in 15 s
/// after a failure or while the bootstrap still has rows; by wall time, at
/// the earliest acquisition `due`, which the schedule turns into 15 s for one
/// already due that waits for a free slot; otherwise only on a wake (mdk#2923
/// step B).
fn avatar_work_filter_for_client(
    client: &AppClient,
    permissions: &super::attachment_permission::Permissions,
    storage: &storage_sqlite::SqliteAppStorage,
) -> Result<storage_sqlite::AvatarWorkFilter, AppError> {
    let store_identity = storage.attachment_store_identity()?;
    let fetch_policy = storage.automatic_fetch_policy()?;
    let own_account_id_hex = client
        .app
        .account_home()
        .account(&client.state.label)?
        .account_id_hex;
    Ok(permissions.avatar_work_filter(
        &store_identity,
        &own_account_id_hex,
        &client.app.inner.config,
        fetch_policy,
    ))
}

fn avatar_pass_next_at(
    client: &AppClient,
    permissions: &super::attachment_permission::Permissions,
    failed: bool,
) -> (Option<TokioInstant>, Option<u64>) {
    let retry = TokioInstant::now() + schedule::RETRY_WHILE_OWED;
    let Ok((due, bootstrap)) =
        client
            .app
            .account_storage(&client.state.label)
            .and_then(|storage| {
                let app_storage = storage.app_storage();
                let filter = avatar_work_filter_for_client(client, permissions, &app_storage)?;
                Ok(app_storage.avatar_work_schedule_filtered(&filter)?)
            })
    else {
        return (Some(retry), None);
    };
    if failed || bootstrap {
        return (Some(retry), None);
    }
    // A wall-clock `due`; the schedule runs one already past in 15 s.
    (None, due)
}

/// The watchdog's read: whether the avatar pass has work due now.
fn avatar_pass_owed_now(
    client: &AppClient,
    permissions: &super::attachment_permission::Permissions,
) -> bool {
    client
        .app
        .account_storage(&client.state.label)
        .and_then(|storage| {
            let app_storage = storage.app_storage();
            let filter = avatar_work_filter_for_client(client, permissions, &app_storage)?;
            Ok(app_storage.avatar_work_schedule_filtered(&filter)?)
        })
        .map_or(true, |(due, bootstrap)| {
            bootstrap || due.is_some_and(|at| at <= client.wall_now_seconds())
        })
}

/// When the presentation pass next runs on its own. It has no timed work:
/// only rows it could not apply yet, or a failure, retry every 15 s, as the
/// tick retried them (mdk#2923 step B).
fn presentation_pass_next_at(client: &AppClient, failed: bool) -> Option<TokioInstant> {
    (failed || presentation_pass_owed_now(client))
        .then(|| TokioInstant::now() + schedule::RETRY_WHILE_OWED)
}

/// The watchdog's read: whether the presentation pass has rows left.
fn presentation_pass_owed_now(client: &AppClient) -> bool {
    client
        .app
        .account_storage(&client.state.label)
        .and_then(|storage| Ok(storage.app_storage().chat_presentation_work_pending()?))
        .unwrap_or(true)
}

/// The KeyPackage maintenance catch-up, capped at 15 s, and what it found.
/// Moved off the maintenance tick unchanged; the worker's schedule runs it
/// when it is due (mdk#2923 step B).
async fn run_key_package_catch_up(
    client: &mut AppClient,
    shared: &RuntimeSharedServices,
    scheduled_convergence: &mut ScheduledConvergence,
    context: EpochBackfillReportContext<'_>,
) {
    let EpochBackfillReportContext { publish, .. } = context;
    let step = shared
        .observer
        .performance()
        .observe(RuntimeOp::WorkerMaintenanceKeyPackageCatchUp);
    let observation = shared.observer.product().begin(
        crate::ProductFamily::Maintenance,
        "catch_up",
        crate::ProductUnit::Attempt,
    );
    let catch_up = client
        .sync_automatically_within(Duration::from_secs(15))
        .await;
    let outcome = match &catch_up {
        Ok(Ok(_)) => KeyPackageMaintenanceCatchUpOutcome::Completed,
        Ok(Err(_)) => KeyPackageMaintenanceCatchUpOutcome::Failed,
        Err(_) => KeyPackageMaintenanceCatchUpOutcome::TimedOut,
    };
    step.finish(match outcome {
        KeyPackageMaintenanceCatchUpOutcome::Completed => TelemetryOutcome::Success,
        KeyPackageMaintenanceCatchUpOutcome::Failed => TelemetryOutcome::Failure,
        KeyPackageMaintenanceCatchUpOutcome::TimedOut => TelemetryOutcome::Timeout,
    });
    if let Some(observation) = observation {
        observation.finish(outcome.as_str());
    }
    if client.device_unlinked() {
        return;
    }
    match catch_up {
        Ok(Ok(summary)) => {
            publish.summary(client, &summary);
            publish
                .start_post_join_history_after_visibility(client, &summary)
                .await;
            publish.publish_client_pending_projection_updates(client);
            schedule_pending_convergence_groups(scheduled_convergence, client);
        }
        Ok(Err(failure)) => {
            publish.summary_with_audit(
                client,
                &failure.partial_summary,
                shared,
                "key_package_maintenance_catch_up",
            );
            publish
                .start_post_join_history_after_visibility(client, &failure.partial_summary)
                .await;
            publish.failure(
                client,
                "key package maintenance catch-up failed",
                &failure.source,
            );
        }
        Err(_) => {
            if client.post_join_owed() {
                client.post_join_wake_owed = true;
            }
            tracing::warn!(
                target: "marmot_app::runtime",
                method = "key_package_maintenance_catch_up",
                "key package maintenance catch-up reached its time cap"
            );
        }
    }
}

/// What the watchdog's owed read needs besides the client: the due flags
/// the worker keeps for its passes and local submissions, legacy
/// promotion's state, and the attachment admission.
struct WatchdogFlags<'a> {
    avatar_due: bool,
    presentation_due: bool,
    local_submission_due: bool,
    legacy_promotion_pending: bool,
    relay_config_retry: bool,
    admission: &'a attachments::Admission,
    permissions: &'a super::attachment_permission::Permissions,
}

/// The watchdog's read of whether `job` has work due now (mdk#2923 step B).
/// A pass or submission already set due is not owed: it runs on the next
/// turn anyway.
fn job_owed_now(job: schedule::Job, client: &AppClient, flags: &WatchdogFlags<'_>) -> bool {
    match job {
        schedule::Job::Recovery => client.recovery_owed(),
        schedule::Job::PostJoin => client.post_join_owed(),
        schedule::Job::AttachmentPass => attachments::pass_owed_now(client, flags.admission),
        schedule::Job::AvatarPass => {
            !flags.avatar_due && avatar_pass_owed_now(client, flags.permissions)
        }
        schedule::Job::PresentationPass => {
            !flags.presentation_due && presentation_pass_owed_now(client)
        }
        schedule::Job::LocalSubmission => {
            !flags.local_submission_due && client.local_submission_pending()
        }
        schedule::Job::ContentBackfill => {
            !client.runtime.maintenance_is_paused() && client.content_report_backfill_owed()
        }
        schedule::Job::LegacyPromotion => {
            !client.runtime.maintenance_is_paused() && flags.legacy_promotion_pending
        }
        schedule::Job::DevicePairing => client.device_pairing_owed(),
        schedule::Job::Housekeeping => attachments::housekeeping_owed_now(
            client,
            flags.admission,
            client.runtime.maintenance_is_paused(),
        ),
        schedule::Job::KeyPackageCatchUp => client.key_package_maintenance_requires_catch_up(),
        schedule::Job::Push => client.push_timing_owed(),
        schedule::Job::HistoryDispatch => client
            .history_dispatch_next_at()
            .is_some_and(|at| at <= client.wall_now_seconds()),
        schedule::Job::RatchetTreeFetch => client
            .ratchet_tree_fetch_next_at()
            .is_some_and(|at| at <= client.wall_now_seconds()),
        schedule::Job::RatchetTreeCustody => client
            .ratchet_tree_custody_next_at()
            .is_some_and(|at| at <= client.wall_now_seconds()),
        schedule::Job::RelayConfig => flags.relay_config_retry,
        // Its own check compares its plan with its due time (mdk#3265).
        schedule::Job::SessionMaintenance => false,
    }
}

/// Cooperative delay between consecutive background storage-maintenance batches
/// (`ContentBackfill`, `LegacyPromotion`) so multi-batch backlogs yield room to
/// foreground commands and never spin on `marmotkit-rt`.
const BACKGROUND_BATCH_PACE: Duration = Duration::from_millis(25);

/// Clear wakes and deadlines for pure background storage-maintenance jobs while
/// `pause_maintenance` is active. Keep-media retention expiry stays armed on
/// its startup/hourly schedule so user-selected retention policies still run
/// while legacy migration and database compaction remain paused.
fn disarm_paused_maintenance_jobs(
    schedule: &mut schedule::Schedule,
    client: &AppClient,
    admission: &attachments::Admission,
) {
    schedule.arm(schedule::Job::ContentBackfill, None);
    schedule.arm(schedule::Job::LegacyPromotion, None);
    if attachments::keep_media_due_now(client, admission) {
        schedule.wake(schedule::Job::Housekeeping);
    } else {
        schedule.arm(
            schedule::Job::Housekeeping,
            attachments::next_housekeeping_at(client, admission, true),
        );
    }
}

/// How often the worker re-reads when session maintenance next has work, at
/// most. A due time cannot move before now, so a later read delays work by
/// at most this (mdk#3265).
const MAINTENANCE_DUE_READ_SPACING: Duration = Duration::from_secs(1);

/// Maximum consecutive non-scheduled worker turns allowed while a scheduled
/// job is already due before giving scheduled maintenance a fair turn right
/// after shutdown. Batched jobs that re-arm immediately (`ContentBackfill`,
/// `LegacyPromotion`) keep this bound engaged until their backlog drains.
const SCHEDULED_FAIRNESS_TURN_LIMIT: usize = 8;

/// When the last session maintenance run started: the wall second, which
/// stored due times compare against, and the worker's clock, which spaces
/// retries so a wall-clock step cannot stretch them (mdk#3265).
#[derive(Clone, Copy, Debug)]
struct MaintenanceRun {
    wall: u64,
    at: TokioInstant,
}

/// When session maintenance next runs (mdk#3265), from when it next has
/// work (`due`), its last run and the time now: `at` by the worker's clock,
/// `wall` a unix second the schedule reaches through
/// [`schedule::wall_deadline`], and `planned_wall`, the wall second the plan
/// aims at, for the watchdog.
/// - A stored time after the last run started runs then by wall time, or at
///   once if it has passed.
/// - A stored time the last run already saw but could not act on (a held
///   group, a pause, a gate), and work with no stored time, retry 15 s after
///   that run by the worker's clock, as the tick did, or at once before the
///   first run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MaintenancePlan {
    at: Option<TokioInstant>,
    wall: Option<u64>,
    planned_wall: Option<u64>,
}

fn maintenance_plan(
    due: marmot_session::MaintenanceDue,
    last_run: Option<MaintenanceRun>,
    now_wall: u64,
    now: TokioInstant,
) -> MaintenancePlan {
    let retry = last_run.map_or((now, now_wall), |run| {
        (
            run.at + schedule::RETRY_WHILE_OWED,
            run.wall
                .saturating_add(schedule::RETRY_WHILE_OWED.as_secs()),
        )
    });
    let mut by_clock = due.retry_while_owed.then_some(retry);
    let mut wall = None;
    if let Some(at) = due.at {
        match last_run {
            Some(run) if at.0 <= run.wall => by_clock = Some(retry),
            _ if at.0 <= now_wall => by_clock = Some((now, at.0)),
            _ => wall = Some(at.0),
        }
        if due.retry_while_owed && by_clock.is_some_and(|(clock, _)| clock > retry.0) {
            by_clock = Some(retry);
        }
    }
    // The wall second of whichever comes first by the worker's clock.
    let by_wall = wall.map(|wall| (schedule::wall_deadline(wall, now_wall, now), wall));
    MaintenancePlan {
        at: by_clock.map(|(at, _)| at),
        wall,
        planned_wall: by_clock
            .into_iter()
            .chain(by_wall)
            .min_by_key(|(at, _)| *at)
            .map(|(_, planned)| planned),
    }
}

/// Effective monotonic instant at which `plan` will fire, combining any
/// monotonic retry deadline and wall deadline under `(now, now_wall)`.
fn maintenance_plan_effective_at(
    plan: MaintenancePlan,
    now: TokioInstant,
    now_wall: u64,
) -> Option<TokioInstant> {
    let wall = plan
        .wall
        .map(|at| schedule::wall_deadline(at, now_wall, now));
    plan.at.into_iter().chain(wall).min()
}

/// Whether a transient `try_maintenance_due` read failure should preserve the
/// currently scheduled effective deadline instead of replacing it with the 15 s
/// retry fallback (mdk#3265).
fn should_keep_earlier_maintenance_plan(
    existing_at: Option<TokioInstant>,
    fallback_at: Option<TokioInstant>,
) -> bool {
    existing_at.is_some_and(|existing| fallback_at.is_none_or(|fallback| existing <= fallback))
}

/// The watchdog's check of session maintenance (mdk#3265), in wall seconds:
/// a stored time passed after the last run started, yet the plan aims later
/// than it, or there is owed work and no plan at all. Either means a change
/// moved what maintenance owes without a re-read. A plan that aims at or
/// before the due time is not late, even if its timer has not fired, as
/// after the device was suspended.
fn session_maintenance_late(
    due: marmot_session::MaintenanceDue,
    last_run_wall: Option<u64>,
    planned_wall: Option<u64>,
    now_wall: u64,
) -> bool {
    let timed = due.at.is_some_and(|at| {
        at.0 < now_wall
            && last_run_wall.is_none_or(|run| at.0 > run)
            && planned_wall.is_none_or(|planned| planned > at.0)
    });
    let untimed = due.retry_while_owed && planned_wall.is_none();
    timed || untimed
}

/// Serves [`AccountWorkerCommand::OverdueComponentRecheckForTest`].
#[cfg(test)]
async fn overdue_component_recheck_for_test(client: &mut AppClient) -> Result<(), AppError> {
    /// The system's monotonic clock, an hour ahead.
    #[derive(Debug, Default)]
    struct HourAhead(marmot_session::SystemMonotonicClock);
    impl marmot_session::MonotonicClock for HourAhead {
        fn elapsed(&self) -> Duration {
            self.0.elapsed() + Duration::from_secs(60 * 60)
        }
    }
    client.run_due_maintenance().await?;
    client
        .runtime
        .set_monotonic_clock_for_test(Arc::new(HourAhead::default()));
    client.test_fail_epoch_gap_read = true;
    Ok(())
}

#[cfg(test)]
mod maintenance_change_tests {
    use super::{AccountWorkerCommand, ReadReply};
    use cgka_traits::GroupId;

    /// A read that hydrates a group can make it live, which adds that group's
    /// deadlines, so the worker re-reads the due time after it (mdk#3265).
    #[test]
    fn hydrating_reads_may_change_maintenance() {
        let group_id = GroupId::new(vec![7; 32]);
        let hydrating = [
            AccountWorkerCommand::Members {
                group_id: group_id.clone(),
                respond: ReadReply::unobserved().0,
            },
            AccountWorkerCommand::MemberIdsPage {
                group_ids: vec![group_id.clone()],
                respond: ReadReply::unobserved().0,
            },
            AccountWorkerCommand::GroupMlsState {
                group_id: group_id.clone(),
                respond: ReadReply::unobserved().0,
            },
            AccountWorkerCommand::GroupRoster {
                group_id: group_id.clone(),
                respond: ReadReply::unobserved().0,
            },
            AccountWorkerCommand::GroupRecoveryStatus {
                group_id: group_id.clone(),
                respond: ReadReply::unobserved().0,
            },
            AccountWorkerCommand::GroupAppComponent {
                group_id: group_id.clone(),
                component_id: 1,
                respond: ReadReply::unobserved().0,
            },
            AccountWorkerCommand::GroupPushDebugInfo {
                group_id,
                respond: ReadReply::unobserved().0,
            },
        ];
        for (index, command) in hydrating.iter().enumerate() {
            assert!(command.may_change_maintenance(), "hydrating read {index}");
        }
        // A read that hydrates nothing still changes nothing.
        let quarantined = AccountWorkerCommand::QuarantinedGroups {
            respond: ReadReply::unobserved().0,
        };
        assert!(!quarantined.may_change_maintenance());
        // Nor does the next-sweep read a host may make after every sync
        // (mdk#3986).
        let next_sweep_due = AccountWorkerCommand::NextRetentionSweepDue {
            now_ms: 0,
            respond: ReadReply::unobserved().0,
        };
        assert!(!next_sweep_due.may_change_maintenance());
    }
}

#[cfg(test)]
mod maintenance_plan_tests {
    use super::{
        MaintenanceRun, maintenance_plan, maintenance_plan_effective_at, schedule,
        session_maintenance_late, should_keep_earlier_maintenance_plan,
    };
    use cgka_traits::Timestamp;
    use marmot_session::MaintenanceDue;
    use std::time::Duration;
    use tokio::time::Instant;

    fn due(at: Option<u64>, retry_while_owed: bool) -> MaintenanceDue {
        MaintenanceDue {
            at: at.map(Timestamp),
            retry_while_owed,
        }
    }

    /// When the plan runs, in seconds after `now`, as the schedule reaches
    /// it, and the wall second it aims at.
    fn plan(
        due: MaintenanceDue,
        last_run: Option<(u64, u64)>,
        now_wall: u64,
    ) -> Option<(u64, u64)> {
        let now = Instant::now();
        let last_run = last_run.map(|(wall, ago)| MaintenanceRun {
            wall,
            at: now - Duration::from_secs(ago),
        });
        let plan = maintenance_plan(due, last_run, now_wall, now);
        let wall = plan
            .wall
            .map(|wall| schedule::wall_deadline(wall, now_wall, now));
        let at = plan.at.into_iter().chain(wall).min()?;
        Some((
            at.saturating_duration_since(now).as_secs(),
            plan.planned_wall.expect("a plan aims at a wall second"),
        ))
    }

    /// A future stored time runs then; nothing owed waits for a wake; a far
    /// one is read again within the longest sleep.
    #[test]
    fn a_stored_due_time_runs_at_that_time() {
        assert_eq!(
            plan(due(Some(1_100), false), Some((900, 100)), 1_000),
            Some((100, 1_100))
        );
        assert_eq!(plan(due(None, false), Some((900, 100)), 1_000), None);
        let far = 1_000 + 24 * 60 * 60;
        assert_eq!(
            plan(due(Some(far), false), Some((900, 100)), 1_000),
            Some((schedule::LONGEST_WALL_SLEEP.as_secs(), far))
        );
    }

    /// Work that came due after the last run started runs at once; work
    /// that run already saw retries 15 s after it, so a gate that holds it
    /// cannot spin the worker.
    #[test]
    fn past_due_work_runs_at_once_unless_the_last_run_saw_it() {
        assert_eq!(
            plan(due(Some(950), false), Some((900, 100)), 1_000),
            Some((0, 950))
        );
        assert_eq!(plan(due(Some(950), false), None, 1_000), Some((0, 950)));
        assert_eq!(
            plan(due(Some(880), false), Some((900, 10)), 1_000),
            Some((5, 915))
        );
    }

    /// Work with no stored time retries 15 s after the last run by the
    /// worker's clock, not the wall clock, and runs at once before the
    /// first run. This is what stops a "due now" from re-running maintenance
    /// on every read.
    #[test]
    fn untimed_work_retries_15_s_after_the_last_run() {
        assert_eq!(
            plan(due(None, true), Some((900, 10)), 1_000),
            Some((5, 915))
        );
        assert_eq!(plan(due(None, true), None, 1_000), Some((0, 1_000)));
        // The wall clock stepped back an hour: the retry still comes 15 s
        // after the run by the worker's clock.
        assert_eq!(
            plan(due(None, true), Some((4_600, 10)), 1_000).map(|(at, _)| at),
            Some(5)
        );
        assert_eq!(
            plan(due(Some(1_003), true), Some((900, 10)), 1_000),
            Some((3, 1_003))
        );
    }

    /// A stored time that passed after the last run, with the plan aimed
    /// later, is late; aimed at it, it is not, even if the timer has not
    /// fired; owed work with no plan is late; work the last run saw is not.
    #[test]
    fn the_watchdog_counts_work_the_plan_does_not_reach() {
        assert!(session_maintenance_late(
            due(Some(950), false),
            Some(900),
            Some(1_500),
            1_000
        ));
        assert!(!session_maintenance_late(
            due(Some(950), false),
            Some(900),
            Some(950),
            1_000
        ));
        assert!(!session_maintenance_late(
            due(Some(880), false),
            Some(900),
            Some(915),
            1_000
        ));
        assert!(session_maintenance_late(
            due(None, true),
            Some(900),
            None,
            1_000
        ));
        assert!(!session_maintenance_late(
            due(None, true),
            Some(900),
            Some(915),
            1_000
        ));
        assert!(!session_maintenance_late(
            due(Some(1_100), false),
            Some(900),
            None,
            1_000
        ));
        assert!(!session_maintenance_late(
            due(Some(1_000), false),
            Some(900),
            Some(1_015),
            1_000
        ));
    }

    /// A transient `try_maintenance_due` read failure preserves any already
    /// armed timer whose effective instant is no later than the 15 s retry
    /// fallback, and replaces a wall timer pushed later by a backward clock
    /// step (mdk#3265).
    #[test]
    fn failed_maintenance_due_read_preserves_earlier_plan() {
        let now = Instant::now();
        let last_run = Some(MaintenanceRun {
            wall: 1_000,
            at: now - Duration::from_secs(4),
        });
        let fallback = maintenance_plan(due(None, true), last_run, 1_004, now);
        let fallback_at = maintenance_plan_effective_at(fallback, now, 1_004);
        assert_eq!(fallback_at, Some(now + Duration::from_secs(11)));

        // Earlier timer (5 s away) is preserved over 11 s fallback.
        assert!(should_keep_earlier_maintenance_plan(
            Some(now + Duration::from_secs(5)),
            fallback_at
        ));
        assert!(should_keep_earlier_maintenance_plan(
            fallback_at,
            fallback_at
        ));
        assert!(should_keep_earlier_maintenance_plan(
            Some(now + Duration::from_secs(5)),
            None
        ));
        // Later timer (30 s away) or absent timer adopts the 11 s fallback.
        assert!(!should_keep_earlier_maintenance_plan(
            Some(now + Duration::from_secs(30)),
            fallback_at
        ));
        assert!(!should_keep_earlier_maintenance_plan(None, fallback_at));

        // Backward wall-clock jump (1_000 -> 900) pushes a wall timer at 1_005
        // to 105 s from `now`; effective-instant comparison replaces it with
        // the 11 s monotonic retry instead of keeping the later wall timer.
        let jumped_existing = Some(schedule::wall_deadline(1_005, 900, now));
        let jumped_fallback = maintenance_plan(due(None, true), last_run, 900, now);
        let jumped_fallback_at = maintenance_plan_effective_at(jumped_fallback, now, 900);
        assert!(!should_keep_earlier_maintenance_plan(
            jumped_existing,
            jumped_fallback_at
        ));
    }

    /// When one KeyPackage suite is already owed (`owed == true`) and another
    /// suite has an earlier future deadline (e.g., expiry or dwell end within
    /// the 15 s retry window), `Schedule::arm_timed` keeps the earlier
    /// deadline while falling back to the 15 s paced retry for distant,
    /// absent, or already-past deadlines (mdk#3265).
    #[test]
    fn key_package_catch_up_arm_timed_keeps_earlier_future_deadline() {
        let now = Instant::now();
        let retry_at = Some(now + Duration::from_secs(15));
        let mut sched = schedule::Schedule::opened();

        sched.arm_timed(
            schedule::Job::KeyPackageCatchUp,
            retry_at,
            Some(1_005),
            1_000,
            now,
        );
        assert_eq!(
            sched.next_for_job_at(schedule::Job::KeyPackageCatchUp, now, 1_000),
            Some(now + Duration::from_secs(5)),
            "earlier future deadline must not be masked by the 15 s retry"
        );

        sched.arm_timed(
            schedule::Job::KeyPackageCatchUp,
            retry_at,
            Some(1_060),
            1_000,
            now,
        );
        assert_eq!(
            sched.next_for_job_at(schedule::Job::KeyPackageCatchUp, now, 1_000),
            retry_at
        );

        sched.arm_timed(
            schedule::Job::KeyPackageCatchUp,
            None,
            Some(1_000),
            1_000,
            now,
        );
        assert_eq!(
            sched.next_for_job_at(schedule::Job::KeyPackageCatchUp, now, 1_000),
            retry_at,
            "already-elapsed wall deadline arms 15 s retry instead of disarming"
        );

        sched.arm_timed(schedule::Job::KeyPackageCatchUp, retry_at, None, 1_000, now);
        assert_eq!(
            sched.next_for_job_at(schedule::Job::KeyPackageCatchUp, now, 1_000),
            retry_at
        );

        // Initial plan read failure preserves an earlier already-armed wall or
        // monotonic deadline instead of pushing it out to 15 s (mdk#3265).
        sched.arm_timed(
            schedule::Job::KeyPackageCatchUp,
            None,
            Some(1_005),
            1_000,
            now,
        );
        sched.wake(schedule::Job::KeyPackageCatchUp);
        let prev_wall = sched.wall_deadline(schedule::Job::KeyPackageCatchUp);
        let prev_mono = sched.monotonic_deadline(schedule::Job::KeyPackageCatchUp);
        let fallback = super::key_package_catch_up_error_retry(prev_mono, retry_at, now);
        sched.arm_timed(
            schedule::Job::KeyPackageCatchUp,
            fallback,
            prev_wall,
            1_000,
            now,
        );
        assert_eq!(
            sched.next_for_job_at(schedule::Job::KeyPackageCatchUp, now, 1_000),
            Some(now + Duration::from_secs(5)),
            "failed initial plan read must preserve an earlier armed wall deadline"
        );

        sched.arm_timed(
            schedule::Job::KeyPackageCatchUp,
            Some(now + Duration::from_secs(4)),
            None,
            1_000,
            now,
        );
        sched.wake(schedule::Job::KeyPackageCatchUp);
        let prev_wall = sched.wall_deadline(schedule::Job::KeyPackageCatchUp);
        let prev_mono = sched.monotonic_deadline(schedule::Job::KeyPackageCatchUp);
        let fallback = super::key_package_catch_up_error_retry(prev_mono, retry_at, now);
        sched.arm_timed(
            schedule::Job::KeyPackageCatchUp,
            fallback,
            prev_wall,
            1_000,
            now,
        );
        assert_eq!(
            sched.next_for_job_at(schedule::Job::KeyPackageCatchUp, now, 1_000),
            Some(now + Duration::from_secs(4)),
            "failed initial plan read must preserve an earlier armed monotonic deadline"
        );

        // Post-run plan read failure (after catch-up already ran on a wake)
        // drops the pre-run monotonic timer and arms the full 15 s retry so a
        // nearly-expired pre-run timer does not re-fire immediately (mdk#3265).
        let post_run_fallback = super::key_package_catch_up_error_retry(None, retry_at, now);
        sched.arm_timed(
            schedule::Job::KeyPackageCatchUp,
            post_run_fallback,
            None,
            1_000,
            now,
        );
        assert_eq!(
            sched.next_for_job_at(schedule::Job::KeyPackageCatchUp, now, 1_000),
            retry_at,
            "failed post-run plan read must arm the full 15 s retry"
        );

        // Incomplete plan (e.g. unreadable secondary device-group leaf) keeps
        // an earlier already-armed future wall deadline (t+3) ahead of a later
        // readable primary deadline (t+10), while ignoring an elapsed prior
        // wall deadline (t-1) so a near-term primary deadline (t+5) still wins.
        assert_eq!(
            super::key_package_catch_up_merge_wall(Some(1_003), Some(1_010), 1_000),
            Some(1_003),
            "incomplete plan must preserve an earlier armed future wall deadline"
        );
        assert_eq!(
            super::key_package_catch_up_merge_wall(Some(999), Some(1_005), 1_000),
            Some(1_005),
            "elapsed prior wall deadline must not mask a near-term primary deadline"
        );
        assert_eq!(
            super::key_package_catch_up_merge_wall(Some(1_004), Some(1_000), 1_000),
            Some(1_004),
            "elapsed readable primary deadline must not mask a still-future armed secondary deadline"
        );
    }

    /// Reconciling client schedule signals before `select!` adopts
    /// `post_join_wake_owed`, `maintenance_due_dirty_from_client`, and
    /// `key_package_lifecycle_changed` — waking `Job::PostJoin` immediately
    /// even when an earlier step in the same turn already set
    /// `post_join_advanced` — and clears every flag so none leak past
    /// `select!` (mdk#2923, mdk#3265).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn adopt_schedule_signals_wakes_post_join_and_clears_all_flags() {
        let dir = tempfile::tempdir().expect("tempdir");
        let relay = std::sync::Arc::new(crate::tests::ScriptedPushRelayClient::default());
        let app = crate::MarmotApp::with_relays(dir.path(), vec![]).with_test_relay_client(relay);
        app.account_home()
            .create_account("alice")
            .expect("create alice");
        let mut client = app.client("alice").await.expect("open alice");
        let now = Instant::now();
        let mut sched = schedule::Schedule::opened();
        sched.ran(schedule::Job::PostJoin, false, now);
        sched.ran(schedule::Job::KeyPackageCatchUp, false, now);
        sched.ran(schedule::Job::Recovery, false, now);
        assert!(!sched.woken(schedule::Job::PostJoin));
        assert!(!sched.woken(schedule::Job::KeyPackageCatchUp));
        assert!(!sched.pending(schedule::Job::Recovery));
        let mut maintenance_due_dirty = false;

        client.post_join_advanced = true;
        client.post_join_wake_owed = true;
        client.recovery_seam_owed = Some(true);
        client.key_package_lifecycle_changed = true;
        client.device_roster_changed_for_key_package = true;
        client.maintenance_due_dirty_from_client = true;

        super::adopt_schedule_signals(&mut sched, &mut client, &mut maintenance_due_dirty, now);

        assert!(maintenance_due_dirty);
        assert!(sched.woken(schedule::Job::PostJoin));
        assert!(sched.woken(schedule::Job::KeyPackageCatchUp));
        assert!(sched.pending(schedule::Job::Recovery));
        assert!(!client.post_join_advanced);
        assert!(!client.post_join_wake_owed);
        assert!(client.recovery_seam_owed.is_none());
        assert!(!client.key_package_lifecycle_changed);
        assert!(!client.device_roster_changed_for_key_package);
        assert!(!client.maintenance_due_dirty_from_client);

        // Coalesced roster changes whose catch-up state matches the worker's
        // last observed snapshot must not wake KeyPackageCatchUp and bypass
        // 15 s retry pacing.
        sched.ran(schedule::Job::KeyPackageCatchUp, true, now);
        client.last_key_package_catch_up_state = client.key_package_catch_up_state();
        assert!(client.last_key_package_catch_up_state.is_some());
        client.device_roster_changed_for_key_package = true;
        super::adopt_schedule_signals(&mut sched, &mut client, &mut maintenance_due_dirty, now);
        assert!(!client.device_roster_changed_for_key_package);
        assert!(
            !sched.woken(schedule::Job::KeyPackageCatchUp),
            "unchanged catch-up state on coalesced roster update must keep 15 s retry pacing"
        );
    }
}

/// The runtime operation that counts `job`'s missed wakes.
fn watchdog_missed_wake_op(job: schedule::Job) -> RuntimeOp {
    use schedule::Job;
    match job {
        Job::Recovery => RuntimeOp::WatchdogMissedWakeRecovery,
        Job::PostJoin => RuntimeOp::WatchdogMissedWakePostJoin,
        Job::AttachmentPass => RuntimeOp::WatchdogMissedWakeAttachmentPass,
        Job::AvatarPass => RuntimeOp::WatchdogMissedWakeAvatarPass,
        Job::PresentationPass => RuntimeOp::WatchdogMissedWakePresentationPass,
        Job::LocalSubmission => RuntimeOp::WatchdogMissedWakeLocalSubmission,
        Job::ContentBackfill => RuntimeOp::WatchdogMissedWakeContentBackfill,
        Job::LegacyPromotion => RuntimeOp::WatchdogMissedWakeLegacyPromotion,
        Job::DevicePairing => RuntimeOp::WatchdogMissedWakeDevicePairing,
        Job::Housekeeping => RuntimeOp::WatchdogMissedWakeHousekeeping,
        Job::KeyPackageCatchUp => RuntimeOp::WatchdogMissedWakeKeyPackageCatchUp,
        Job::Push => RuntimeOp::WatchdogMissedWakePush,
        Job::HistoryDispatch => RuntimeOp::WatchdogMissedWakeHistoryDispatch,
        Job::RatchetTreeFetch => RuntimeOp::WatchdogMissedWakeRatchetTreeFetch,
        Job::RatchetTreeCustody => RuntimeOp::WatchdogMissedWakeRatchetTreeCustody,
        Job::SessionMaintenance => RuntimeOp::WatchdogMissedWakeSessionMaintenance,
        Job::RelayConfig => RuntimeOp::WatchdogMissedWakeRelayConfig,
    }
}

/// Sleeps until the schedule's next job, or forever when every job rests.
async fn sleep_until_scheduled(at: Option<TokioInstant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Session and app maintenance (`run_due_maintenance`), run when its due
/// time comes on the worker's schedule (mdk#3265).
async fn finish_periodic_maintenance(
    client: &mut AppClient,
    publish: WorkerEvents<'_>,
    shared: &RuntimeSharedServices,
    product_backlog: &marmot_observability::ProductBacklogSource,
    scheduled_convergence: &mut ScheduledConvergence,
) {
    let WorkerEvents {
        events,
        account_id_hex,
        account_label,
    } = publish;
    let telemetry = shared.observer.performance();
    let backlog_permit = shared.observer.product().permit();
    let step = telemetry.observe(RuntimeOp::WorkerMaintenanceDue);
    let due = client.run_due_maintenance().await;
    step.finish_app(&due);
    publish_settled_invitations(client, events, account_id_hex, account_label);
    match due {
        Ok(summary) => {
            if let Some(permit) = &backlog_permit {
                product_backlog.sample(
                    permit,
                    crate::ProductFamily::Maintenance,
                    "pending",
                    u64::from(summary.deferred),
                );
                product_backlog.sample(
                    permit,
                    crate::ProductFamily::Maintenance,
                    "ambiguous",
                    u64::from(summary.ambiguous_exposure),
                );
                product_backlog.sample(
                    permit,
                    crate::ProductFamily::Maintenance,
                    "failed",
                    u64::from(client.maintenance_failed_backlog),
                );
                product_backlog.sample(
                    permit,
                    crate::ProductFamily::Recovery,
                    "quarantine",
                    client.runtime.quarantined_group_count() as u64,
                );
            }
            publish.pending(client);
            schedule_pending_convergence_groups(scheduled_convergence, client);
        }
        Err(err) => {
            publish.failure(client, "scheduled maintenance failed", &err);
        }
    }
}

/// Run one bounded slice of a steady-state catch-up while group reads keep
/// answering. The sync future exclusively borrows the live client; group reads
/// answer from A, published immediately before each slice and at each drain
/// turn (mdk#3273). Mutations retain FIFO order across yielded slices, and
/// additional catch-up requests received before a deferred command coalesce
/// onto the in-flight catch-up (mdk#2356).
struct AccountWorkerCatchUpContext<'a> {
    app: &'a MarmotApp,
    lifecycle: &'a RuntimeLifecycle,
    publish: WorkerEvents<'a>,
    shared: &'a RuntimeSharedServices,
    unit: &'a WorkerUnitGauge,
    media_http: &'a MediaHttpContext,
    sign_in_held: bool,
    local_submission_due: bool,
    local_submission_service_owed: bool,
    local_submission_retry_at: TokioInstant,
}

/// Resumable catch-up state owned by the main `'worker` loop across bounded
/// ordinary drain slices (mdk#2356). Responders are never answered until a
/// slice reaches quiescence, overflow, or failure.
struct ActiveCatchUp {
    responders: Vec<oneshot::Sender<AccountCatchUpOutcome>>,
    start_seq: u64,
    started_at: Instant,
    observation: Option<marmot_observability::Observation>,
    activated: bool,
    first_wait: bool,
    startup: bool,
}

impl ActiveCatchUp {
    fn start(
        respond: oneshot::Sender<AccountCatchUpOutcome>,
        telemetry: &marmot_observability::PerformanceRecorder,
        start_seq: u64,
    ) -> Self {
        Self {
            responders: vec![respond],
            start_seq,
            started_at: Instant::now(),
            observation: Some(telemetry.observe(RuntimeOp::WorkerCatchUp)),
            activated: false,
            first_wait: true,
            startup: false,
        }
    }

    fn start_reusing_activation(
        respond: oneshot::Sender<AccountCatchUpOutcome>,
        telemetry: &marmot_observability::PerformanceRecorder,
        start_seq: u64,
    ) -> Self {
        Self {
            activated: true,
            ..Self::start(respond, telemetry, start_seq)
        }
    }

    fn startup(started_at: Instant, start_seq: u64) -> Self {
        Self {
            responders: Vec::new(),
            start_seq,
            started_at,
            observation: None,
            activated: true,
            first_wait: true,
            startup: true,
        }
    }

    fn coalesce(
        &mut self,
        respond: oneshot::Sender<AccountCatchUpOutcome>,
        telemetry: &marmot_observability::PerformanceRecorder,
    ) {
        telemetry.record_runtime(
            RuntimeOp::CatchUpCoalesced,
            Duration::ZERO,
            TelemetryOutcome::Success,
        );
        self.responders.push(respond);
    }
}

struct CatchUpSliceOutcome {
    active: Option<ActiveCatchUp>,
    startup_finished: Option<bool>,
    local_submission_woke: bool,
    worker_stopped: Option<Result<(), oneshot::error::RecvError>>,
}

/// Unconsumed `CursorPersistence::Frozen` startup transport state available to
/// the first post-startup `CatchUp` (mdk#4669).
///
/// While startup sync is still in flight, an arriving `CatchUp` coalesces via
/// `DeferredStartupCommand::CatchUp`. Once startup finishes before
/// `collect_notifications_after_wake()` dispatches `CatchUp`, this records the
/// exact startup activation so the first post-startup `CatchUp` reuses it
/// instead of tearing down and reinstalling every relay subscription via
/// `require_fresh_activation()` and draining a second time. Any later `CatchUp`
/// on a reused Frozen runtime sees `None` and forces a fresh activation and
/// drain.
///
/// `decide_frozen_startup_catch_up_reuse` is the authoritative safety gate on
/// use (re-checking activation attempt, live subscription health, overflow/loss
/// state, routes, pending drain state, native ingress, and queued deliveries);
/// the per-site clears across the worker loop are fail-closed early exits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrozenStartupDrainState {
    /// Startup activated transport and drained relays to completion without
    /// installing new post-join group subscriptions afterwards.
    Drained {
        attempt: transport_nostr_adapter::SubscriptionAttempt,
    },
    /// Startup's live activation is still active, but post-join group route(s)
    /// were subscribed after `drain_frozen_startup()` finished and still need
    /// draining on the existing activation.
    JoinedGroupNeedsDrain {
        attempt: transport_nostr_adapter::SubscriptionAttempt,
    },
}

impl FrozenStartupDrainState {
    fn mark_joined_group(&mut self) {
        if let Self::Drained { attempt } = *self {
            *self = Self::JoinedGroupNeedsDrain { attempt };
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrozenStartupCatchUpReuse {
    /// Startup already activated transport and drained cleanly with no pending
    /// live deliveries, route changes, or loss since startup.
    SatisfiedByStartup,
    /// Startup's live activation is still active on the same attempt, but new
    /// deliveries, newly joined group routes, or pending route refreshes need
    /// draining without tearing down subscriptions.
    DrainWithoutReactivation,
    /// Startup's activation is no longer reusable: run a normal fresh catch-up.
    FullCatchUp,
}

async fn decide_frozen_startup_catch_up_reuse(
    client: &mut AppClient,
    startup_state: FrozenStartupDrainState,
) -> FrozenStartupCatchUpReuse {
    let (expected_attempt, joined_group_needs_drain) = match startup_state {
        FrozenStartupDrainState::Drained { attempt } => (attempt, false),
        FrozenStartupDrainState::JoinedGroupNeedsDrain { attempt } => (attempt, true),
    };
    if client.adapter.account_subscription_attempt().await != Some(expected_attempt) {
        return FrozenStartupCatchUpReuse::FullCatchUp;
    }
    if !client
        .adapter
        .account_subscriptions_reusable(!joined_group_needs_drain)
        .await
    {
        return FrozenStartupCatchUpReuse::FullCatchUp;
    }
    if client.adapter.delivery_overflow_signal_outstanding()
        || client.adapter.unpersisted_notification_loss().is_some()
        || client.adapter.pending_delivery_overflow().is_some()
    {
        return FrozenStartupCatchUpReuse::FullCatchUp;
    }
    let routing_changed = match client.refresh_sync_routes_recording_pending_refresh() {
        Ok(changed) => changed,
        Err(_) => return FrozenStartupCatchUpReuse::FullCatchUp,
    };
    let needs_drain = joined_group_needs_drain
        || routing_changed
        || client.has_pending_sync_drain_state()
        || client.has_pending_native_ingress().await
        || client.adapter.has_queued_account_delivery().await;
    if needs_drain {
        FrozenStartupCatchUpReuse::DrainWithoutReactivation
    } else {
        FrozenStartupCatchUpReuse::SatisfiedByStartup
    }
}

async fn run_account_worker_catch_up_slice(
    client: &mut AppClient,
    mut active: ActiveCatchUp,
    commands: &mut WorkerInbox,
    pending: &mut VecDeque<QueuedCommand>,
    push_trigger_runs: &mut push_triggers::PushTriggerRuns,
    mut shutdown: Option<&mut oneshot::Receiver<()>>,
    context: AccountWorkerCatchUpContext<'_>,
) -> CatchUpSliceOutcome {
    let _unit = context.unit.enter(if active.startup {
        WorkerUnit::StartupSync
    } else {
        WorkerUnit::CatchUp
    });
    let method = if active.startup {
        "startup_sync"
    } else {
        "catch_up"
    };
    let telemetry = context.shared.observer.performance();
    // Group reads answer from A while the sync holds the client (mdk#3273
    // PR 4): publish what they will see first.
    let published = publish_before_unit(client);
    let mut deferred: VecDeque<QueuedCommand> = VecDeque::new();
    let mut commands_open = true;
    let yield_signal = Arc::new(crate::client::DrainYieldSignal::default());
    let mut lifecycle_shutdown = context.lifecycle.subscribe_shutdown();
    let mut shutdown_triggered = *lifecycle_shutdown.borrow();
    // After a stop the sync can still wait for relays. The push triggers are
    // cancelled wherever the stop is found, so none fires until it ends.
    if shutdown_triggered {
        push_trigger_runs.cancel();
        yield_signal.trigger_immediate();
    }
    let mut worker_stopped = None;
    let mut local_submission_woke = false;
    let activate_transport = !active.activated;
    let first_wait = active.first_wait;

    let local_submission_wait = {
        let app = context.app.clone();
        let account_label = context.publish.account_label.to_owned();
        let admission_gate = context
            .shared
            .local_submission_gate(context.publish.account_id_hex);
        let wakeups = context.shared.local_submission_wakeups.subscribe();
        let mut stopping = context.lifecycle.subscribe_shutdown();
        let backoff_until = context
            .local_submission_due
            .then_some(context.local_submission_retry_at);
        async move {
            if let Some(until) = backoff_until {
                tokio::select! {
                    biased;
                    _ = wait_for_runtime_shutdown(&mut stopping) => return,
                    _ = tokio::time::sleep_until(until) => {}
                }
            }
            wait_for_local_submission_or_shutdown(
                app,
                account_label,
                admission_gate,
                wakeups,
                stopping,
            )
            .await;
        }
    };
    let mut local_submission_wait = std::pin::pin!(local_submission_wait);

    let sync_result = {
        let mut sync = std::pin::pin!(async {
            #[cfg(any(test, feature = "test-policy-overrides"))]
            if activate_transport
                && let Some(barrier) = context
                    .shared
                    .take_next_catch_up_barrier(context.publish.account_id_hex)
            {
                // Acknowledge entry, then hold until the test releases it.
                barrier.wait().await;
                barrier.wait().await;
            }
            client
                .sync_drain_slice(
                    Some(telemetry),
                    activate_transport,
                    first_wait,
                    Some(&yield_signal),
                )
                .await
        });
        loop {
            let command = if let Some(command) = pending.pop_front() {
                Some(command)
            } else {
                let admit_group = deferred.len() < DEFERRED_COMMAND_LIMIT;
                let admit_account = admit_group
                    && (!context.sign_in_held
                        || count_waiting_behind_sign_in(&deferred) < sign_in_reads::PARKED_LIMIT);
                tokio::select! {
                    biased;
                    result = &mut sync => break result,
                    _ = wait_for_runtime_shutdown(&mut lifecycle_shutdown), if !shutdown_triggered => {
                        shutdown_triggered = true;
                        push_trigger_runs.cancel();
                        yield_signal.trigger_immediate();
                        None
                    }
                    stop = async {
                        match shutdown.as_deref_mut() {
                            Some(rx) => rx.await,
                            None => std::future::pending().await,
                        }
                    }, if shutdown.is_some() && worker_stopped.is_none() => {
                        worker_stopped = Some(stop);
                        push_trigger_runs.cancel();
                        yield_signal.trigger_immediate();
                        None
                    }
                    () = &mut local_submission_wait, if !context.local_submission_service_owed && !local_submission_woke && !shutdown_triggered => {
                        if !*lifecycle_shutdown.borrow() {
                            local_submission_woke = true;
                        }
                        yield_signal.trigger();
                        None
                    }
                    command = commands.recv_admitting(admit_group, admit_account), if commands_open => {
                        if command.is_none() {
                            commands_open = false;
                            yield_signal.trigger_immediate();
                        }
                        command
                    }
                }
            };
            let Some(command) = command else {
                continue;
            };
            let Some(command) = command.serve_or_keep(|command| {
                let command = defer_during_sync(command, published.as_ref())?;
                match command {
                    AccountWorkerCommand::CatchUp { respond } if deferred.is_empty() => {
                        active.coalesce(respond, telemetry);
                        None
                    }
                    command => defer_or_rearm_subscriptions(command),
                }
            }) else {
                continue;
            };
            let should_yield_for_command = !(active.startup
                && waits_for_startup_drain(command.command()))
                && command_is_ready(command.command(), context.media_http, context.sign_in_held);
            deferred.push_back(command);
            if should_yield_for_command {
                yield_signal.trigger();
            }
        }
    };
    let result = match sync_result {
        Ok(slice) => {
            context
                .publish
                .catch_up(client, context.shared, method, &slice.summary)
                .await;
            if slice.completion == DrainCompletion::Yielded {
                context.publish.account_changes(client);
                active.activated = true;
                active.first_wait = active.first_wait && !slice.had_activity;
                pending.append(&mut deferred);
                return CatchUpSliceOutcome {
                    active: Some(active),
                    startup_finished: None,
                    local_submission_woke,
                    worker_stopped,
                };
            }
            Ok(())
        }
        Err(failure) => {
            let operation = if active.startup {
                "runtime startup receive failed"
            } else {
                "runtime catch-up failed"
            };
            Err(context
                .publish
                .catch_up_failure(client, context.shared, method, operation, &failure)
                .await)
        }
    };
    telemetry.record_classified_result(
        AppPerformanceOperation::AccountSync,
        active.started_at.elapsed(),
        result
            .as_ref()
            .err()
            .map(AccountCatchUpFailure::classification),
    );
    let stopped = *lifecycle_shutdown.borrow() || worker_stopped.is_some();
    if active.startup && !stopped && !client.device_unlinked() {
        client.follow_device_group_removal().await;
        if !client.device_unlinked() {
            if result.is_ok() {
                context
                    .app
                    .finish_client_open_network_maintenance(client)
                    .await;
            } else {
                project_startup_open_events(client, context.publish).await;
            }
        }
    }
    let retry_after_response = result.is_ok();
    if let Some(observation) = active.observation.take() {
        observation.finish(if result.is_ok() {
            TelemetryOutcome::Success
        } else {
            TelemetryOutcome::Failure
        });
    }
    // A job that parked or reopened recovery debt announces it before the
    // caller, who may re-read the notices at once, gets its answer.
    context.publish.account_changes(client);
    let outcome = AccountCatchUpOutcome {
        start_seq: active.start_seq,
        result,
    };
    if !active.startup || !client.device_unlinked() {
        for respond in active.responders {
            let _ = reply(respond, outcome.clone(), client);
        }
    }
    if active.startup {
        // Keep waiters behind earlier commands that could not run during the
        // drain, but use the completed drain rather than starting another.
        pending.extend(deferred.into_iter().filter_map(|queued| {
            queued.serve_or_keep(|command| {
                Some(match command {
                    AccountWorkerCommand::CatchUp { respond } => {
                        AccountWorkerCommand::StartupCatchUpResult {
                            outcome: outcome.clone(),
                            respond,
                        }
                    }
                    other => other,
                })
            })
        }));
    } else {
        pending.append(&mut deferred);
    }
    CatchUpSliceOutcome {
        active: None,
        startup_finished: active.startup.then_some(retry_after_response),
        local_submission_woke,
        worker_stopped,
    }
}

/// Groups fully hydrated per background-pipeline batch (mdk#1161). Small so
/// a command queued mid-pipeline waits at most one batch of MLS loads plus
/// its own group's hydration.
const STARTUP_HYDRATION_BATCH_SIZE: usize = 4;

/// Immediate read-state publishes at the start of startup hydration so the
/// first chat-list batches become readable as soon as they hydrate (mdk#4851).
const STARTUP_HYDRATION_EAGER_PUBLISH_BATCHES: usize = 2;

/// Minimum spacing between background read-state rebuilds once the eager
/// startup hydration batches have published (mdk#4851). Commands, emitted
/// events, and pipeline completion still publish immediately.
const STARTUP_HYDRATION_PUBLISH_INTERVAL: Duration = Duration::from_millis(250);

/// Decides when the startup hydration loop publishes `ReadState` after
/// background hydration batches so large accounts do not pay an O(N) rebuild
/// after every four-group batch (mdk#4851).
struct StartupHydrationPublishCadence {
    batches_completed: usize,
    next_publish_at: TokioInstant,
    batch_only_dirty: bool,
}

impl StartupHydrationPublishCadence {
    fn new(now: TokioInstant) -> Self {
        Self {
            batches_completed: 0,
            next_publish_at: now + STARTUP_HYDRATION_PUBLISH_INTERVAL,
            batch_only_dirty: false,
        }
    }

    fn note_batch_completed(&mut self, published: bool, now: TokioInstant) {
        self.batches_completed = self.batches_completed.saturating_add(1);
        if published {
            self.note_published(now);
        } else {
            self.batch_only_dirty = true;
        }
    }

    fn note_published(&mut self, now: TokioInstant) {
        self.batch_only_dirty = false;
        self.next_publish_at = now + STARTUP_HYDRATION_PUBLISH_INTERVAL;
    }

    fn force_immediate(&mut self) {
        self.batch_only_dirty = false;
    }

    fn should_publish_now(&self, now: TokioInstant) -> bool {
        !self.batch_only_dirty
            || self.batches_completed <= STARTUP_HYDRATION_EAGER_PUBLISH_BATCHES
            || now >= self.next_publish_at
    }

    /// Flush deferred hydration-batch publishes before long async work that
    /// holds `&mut AppClient` while host reads answer from `ReadState`.
    fn flush_before_work(&mut self, client: &AppClient) {
        if self.batch_only_dirty {
            client.publish_pending_read_state();
            self.note_published(TokioInstant::now());
        }
    }
}

/// Legacy rows promoted per steady-state maintenance tick. Keep this much
/// smaller than the storage API's hard maximum so a message-heavy account
/// remains responsive and shutdown never waits on a history-sized batch.
const LEGACY_MESSAGE_PROMOTION_BATCH_SIZE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LegacyMessagePromotionStatus {
    Pending,
    Complete,
    Halted,
}

struct LegacyMessagePromotionSchedule {
    status: LegacyMessagePromotionStatus,
    promoted_total: usize,
}

impl LegacyMessagePromotionSchedule {
    fn new() -> Self {
        Self {
            status: LegacyMessagePromotionStatus::Pending,
            promoted_total: 0,
        }
    }
}

#[cfg(test)]
pub(crate) const STARTUP_HYDRATION_BATCH_SIZE_FOR_TEST: usize = STARTUP_HYDRATION_BATCH_SIZE;

/// Run a due batch after this many foreground turns, even under sustained
/// command traffic.
const STARTUP_HYDRATION_TURN_BUDGET: usize = 8;

enum StartupHydrationOutcome {
    Completed,
    DeviceUnlinked,
    Shutdown { explicit: bool },
}

/// Run one storage-only promotion transaction after account readiness.
///
/// Transient lock failures retry on the next 15-second maintenance tick.
/// Durable decode failures halt this optional sweep until the next process
/// start so a malformed legacy row cannot create a hot retry loop. Reads keep
/// their legacy fallback either way, so this never gates account use.
/// Returns the batch's outcome for its maintenance span.
fn run_legacy_message_promotion_batch(
    client: &AppClient,
    schedule: &mut LegacyMessagePromotionSchedule,
) -> TelemetryOutcome {
    run_legacy_message_promotion_batch_with(schedule, |limit| {
        client
            .engine_storage
            .promote_legacy_message_rows(limit)
            .map_err(marmot_session::SessionError::from)
    })
}

/// One promotion batch through `promote`: a failed batch is a failure,
/// whether it retries 15 s later or halts the sweep, and a sweep that is
/// complete or halted has nothing to do.
fn run_legacy_message_promotion_batch_with(
    schedule: &mut LegacyMessagePromotionSchedule,
    promote: impl FnOnce(
        usize,
    ) -> marmot_session::SessionResult<
        storage_sqlite::MessageFormatPromotionProgress,
    >,
) -> TelemetryOutcome {
    if schedule.status != LegacyMessagePromotionStatus::Pending {
        return TelemetryOutcome::Success;
    }
    let started = Instant::now();
    match promote(LEGACY_MESSAGE_PROMOTION_BATCH_SIZE) {
        Ok(progress) => {
            schedule.promoted_total = schedule.promoted_total.saturating_add(progress.promoted);
            if progress.has_more {
                tracing::info!(
                    target: "marmot_app::storage_maintenance",
                    method = "promote_legacy_message_rows",
                    promoted = progress.promoted,
                    promoted_total = schedule.promoted_total,
                    duration_ms = started.elapsed().as_millis() as u64,
                    "promoted one bounded legacy-message batch"
                );
            } else {
                schedule.status = LegacyMessagePromotionStatus::Complete;
                if schedule.promoted_total == 0 {
                    tracing::debug!(
                        target: "marmot_app::storage_maintenance",
                        method = "promote_legacy_message_rows",
                        "legacy-message promotion is already complete"
                    );
                } else {
                    tracing::info!(
                        target: "marmot_app::storage_maintenance",
                        method = "promote_legacy_message_rows",
                        promoted = progress.promoted,
                        promoted_total = schedule.promoted_total,
                        duration_ms = started.elapsed().as_millis() as u64,
                        "completed legacy-message promotion"
                    );
                }
            }
        }
        Err(error) => {
            let transient = error.is_transient();
            let error_kind = AppError::from(error).privacy_safe_kind();
            if !transient {
                schedule.status = LegacyMessagePromotionStatus::Halted;
            }
            tracing::warn!(
                target: "marmot_app::storage_maintenance",
                method = "promote_legacy_message_rows",
                error_kind,
                retry_scheduled = transient,
                promoted_total = schedule.promoted_total,
                "legacy-message promotion batch failed"
            );
            return TelemetryOutcome::Failure;
        }
    }
    TelemetryOutcome::Success
}

async fn stop_startup_fanout_tails(
    client: &mut AppClient,
    tails: &mut fanout_tails::FanoutTailRuns,
    deadline: Option<TokioInstant>,
) {
    tails.adopt(client);
    if tails.is_running() {
        client.open_read_state_unit();
        if let Some(deadline) = deadline {
            tails.settle_until(client, deadline).await;
        }
        tails.cancel_and_join(Some(client)).await;
    }
}

async fn activate_startup_transport(
    client: &mut AppClient,
    shared: &RuntimeSharedServices,
) -> Result<u64, ClassifiedSyncFailure> {
    client.refresh_sync_routes().map_err(|error| {
        ClassifiedSyncFailure::at_stage(
            SyncSummary::default(),
            error,
            SyncFailureStage::StatePersist,
        )
    })?;
    client
        .activate_live_transport(Some(shared.observer.performance()))
        .await?;
    Ok(client.routing.version())
}

/// Hydrate chats in recency order. Sends hydrate their own chat on demand
/// once transport is live. Sends and explicit transfers keep their order
/// behind earlier mutations, but do not wait for the initial relay drain.
#[expect(
    clippy::too_many_arguments,
    reason = "the worker loop state the hydration pipeline borrows while it runs"
)]
async fn run_startup_hydration_pipeline(
    client: &mut AppClient,
    context: AccountWorkerCommandContext<'_>,
    deferred: &mut Vec<DeferredStartupCommand>,
    media_http_rx: &mut mpsc::UnboundedReceiver<MediaHttpDone>,
    attachment_admission: &mut attachments::Admission,
    fanout_tail_runs: &mut fanout_tails::FanoutTailRuns,
    activation: &mut Option<Result<u64, ClassifiedSyncFailure>>,
    setup_key_package_result: &mut Option<Result<usize, AppError>>,
    shutdown: &mut oneshot::Receiver<()>,
    lifecycle: &RuntimeLifecycle,
) -> StartupHydrationOutcome {
    let AccountWorkerCommandContext {
        app,
        publish,
        shared,
        media_http,
        unit,
        ..
    } = context;
    let WorkerEvents {
        account_id_hex,
        account_label,
        ..
    } = publish;
    if app.cursor_persistence() == crate::CursorPersistence::Frozen {
        if client.runtime.has_pending_deferred_reinit_welcomes() {
            match client.runtime.reevaluate_pending_reinit_welcomes() {
                Ok(_) => {
                    if let Ok(summary) = client.drain_hydrated_session_events().await {
                        publish.summary(client, &summary);
                    }
                }
                Err(_) => {
                    tracing::debug!(
                        target: "marmot_app::runtime",
                        method = "run_startup_hydration_pipeline",
                        error_kind = "reevaluate_pending_reinit_welcomes_failed",
                        "deferred ReInit Welcome retry on frozen open failed cleanly; retained for retry"
                    );
                }
            }
        }
        // Wake-collection runtimes (iOS NSE, notification actions) stay lazily
        // hydrated: 0 chat groups hydrate at open (the single hidden device
        // group was already prepared during open), and each user chat promotes
        // on demand only when an inbound push, send, or query targets it.
        client.publish_read_state();
        return StartupHydrationOutcome::Completed;
    }
    if client.runtime.unhydrated_group_ids().is_empty()
        && !client.runtime.has_pending_deferred_reinit_welcomes()
    {
        finish_deferred_hydration_reconciliation(client);
        return StartupHydrationOutcome::Completed;
    }
    let hydration_observation = shared
        .observer
        .performance()
        .observe(RuntimeOp::WorkerHydration);
    let pipeline_started = Instant::now();
    // Chat-list recency order from the durable projection: the groups the
    // user sees first hydrate first. The session appends any stored group
    // the projection does not know about.
    let hydration_order: Vec<GroupId> = app
        .chat_list(account_label, true)
        .map(|rows| {
            rows.iter()
                .filter_map(|row| hex::decode(&row.group_id_hex).ok().map(GroupId::new))
                .collect()
        })
        .unwrap_or_default();
    let batch_delay = startup_hydration_batch_test_delay(app);
    let mut lifecycle_shutdown = lifecycle.subscribe_shutdown();
    let mut pipeline_ok = true;
    let started_now = TokioInstant::now();
    let mut publish_cadence = StartupHydrationPublishCadence::new(started_now);
    let mut next_batch = started_now + batch_delay;
    let mut turns = 0usize;
    let mut wakeups = shared.local_submission_wakeups.subscribe();
    let mut next_submission = Some(started_now);
    let gate = shared.local_submission_gate(account_id_hex);
    let mut attachment_controls = shared.attachment_cancellations.subscribe();
    let mut next_attachment = started_now;
    loop {
        if client.device_unlinked() {
            return StartupHydrationOutcome::DeviceUnlinked;
        }
        let now = TokioInstant::now();
        if publish_cadence.should_publish_now(now) {
            let had_batch_dirty = publish_cadence.batch_only_dirty;
            let unit_open = client.read_state_unit_is_open();
            client.publish_pending_read_state();
            if had_batch_dirty || unit_open {
                publish_cadence.note_published(TokioInstant::now());
            }
        }
        fanout_tail_runs.adopt(client);
        let now = TokioInstant::now();
        let force_batch = turns >= STARTUP_HYDRATION_TURN_BUDGET && now >= next_batch;
        let can_activate = activation.as_ref().is_none_or(Result::is_ok);
        // Commands parked until the initial drain do not delay foreground work.
        let next_ordered = deferred
            .iter()
            .enumerate()
            .find_map(|(index, held)| match held {
                DeferredStartupCommand::Command(queued)
                    if !waits_for_startup_drain(queued.command()) =>
                {
                    Some((index, queued.command()))
                }
                _ => None,
            });
        let can_submit = can_activate && next_ordered.is_none();
        if can_submit && wakeups.has_changed().unwrap_or(false) {
            wakeups.borrow_and_update();
            next_submission.get_or_insert(now);
        }
        let predecessors_only = can_submit && next_submission.is_some_and(|at| at <= now);
        if predecessors_only {
            context.commands.owe_submission_turn(context.pending);
        } else {
            // A deferred transfer can make a previously owed turn ineligible.
            // A later wake owes the new queue prefix, not that stale cutoff.
            context.commands.took_submission_turn();
        }
        let next_foreground = next_ordered.and_then(|(index, command)| {
            let needs_transport = match command {
                AccountWorkerCommand::UploadMedia { .. }
                | AccountWorkerCommand::SendMessage { .. }
                | AccountWorkerCommand::SendMessageDraft { .. }
                | AccountWorkerCommand::SendAppEvent { .. } => true,
                AccountWorkerCommand::DownloadMedia { .. } => false,
                _ => return None,
            };
            ((!needs_transport || can_activate) && command_is_ready(command, media_http, false))
                .then_some((index, needs_transport && activation.is_none()))
        });
        let admit_host = deferred.len() < DEFERRED_COMMAND_LIMIT;
        let buffered_predecessor = context
            .commands
            .has_buffered_predecessor(admit_host, admit_host);
        if next_ordered.is_some() {
            // Do not reserve another account's transfer credit behind an
            // earlier command that has not run.
            attachment_admission.release_transfer_wait();
            next_attachment = TokioInstant::now();
        }
        turns = turns.saturating_add(1);
        let activate = tokio::select! {
            biased;
            _ = wait_for_runtime_shutdown(&mut lifecycle_shutdown) => {
                return StartupHydrationOutcome::Shutdown {
                    explicit: runtime_shutdown_requested(&lifecycle_shutdown),
                };
            }
            stop = &mut *shutdown => {
                return StartupHydrationOutcome::Shutdown { explicit: stop.is_ok() };
            }
            Some(ended) = fanout_tail_runs.next(), if !force_batch && fanout_tail_runs.is_running() => {
                publish_cadence.force_immediate();
                client.open_read_state_unit();
                fanout_tail_runs.settle(client, ended);
                continue;
            }
            Some(done) = media_http_rx.recv(), if !force_batch => {
                publish_cadence.force_immediate();
                settle_startup_media(client, done, shared, media_http, publish).await;
                next_attachment = TokioInstant::now();
                continue;
            }
            _ = std::future::ready(()), if !force_batch && next_foreground.is_some() => {
                let (index, activate) = next_foreground.expect("ready foreground command");
                if !activate {
                    publish_cadence.force_immediate();
                    client.open_read_state_unit();
                    let DeferredStartupCommand::Command(command) = deferred.remove(index) else {
                        unreachable!("foreground command index");
                    };
                    handle_account_worker_command(client, *command, AccountWorkerCommandContext {
                        commands: context.commands,
                        pending: context.pending,
                        scheduled_convergence: context.scheduled_convergence,
                        recovery_runner: None,
                        ..context
                    }).await;
                    continue;
                }
                true
            }
            command = async {
                if predecessors_only {
                    context.commands.try_recv_predecessor(admit_host, admit_host)
                } else {
                    context.commands.recv_admitting(admit_host, admit_host).await
                }
            }, if !force_batch && (!predecessors_only || buffered_predecessor) => {
                let Some(command) = command else {
                    return StartupHydrationOutcome::Shutdown { explicit: false };
                };
                publish_cadence.force_immediate();
                client.open_read_state_unit();
                handle_startup_hydration_command(
                    client, command, deferred, publish, shared,
                    setup_key_package_result,
                ).await;
                continue;
            }
            _ = sleep_until_scheduled(next_submission), if !force_batch && can_submit && !buffered_predecessor => {
                if activation.is_none() {
                    // Do not install transport on behalf of an idle account
                    // just because another account woke the shared watch.
                    match local_submission_pending(app, account_label, &gate) {
                        Ok(true) => {}
                        Ok(false) => {
                            context.commands.took_submission_turn();
                            next_submission = None;
                            continue;
                        }
                        Err(delay) => {
                            context.commands.took_submission_turn();
                            next_submission = Some(TokioInstant::now() + delay);
                            continue;
                        }
                    }
                    true
                } else {
                    publish_cadence.flush_before_work(client);
                    client.open_read_state_unit();
                    context.commands.took_submission_turn();
                    let retry = crate::client::boxed(|| {
                        publish_next_local_submission(client, app, shared, unit, publish)
                    }).await;
                    next_submission = retry.map(|delay| TokioInstant::now() + delay);
                    continue;
                }
            }
            _ = wakeups.changed(), if !force_batch && can_submit => {
                next_submission.get_or_insert_with(TokioInstant::now);
                continue;
            }
            _ = tokio::time::sleep_until(next_attachment),
                if !force_batch && next_ordered.is_none() => {
                let result = attachments::run_transfer_pass(
                    attachments::TransferPass::Startup(client),
                    shared, media_http, attachment_admission,
                );
                match result {
                    Ok(more) => {
                        next_attachment = TokioInstant::now()
                            + if more { Duration::ZERO } else { schedule::RETRY_WHILE_OWED };
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(target: "marmot_app::runtime", method = "attachment_acquisition",
                            error_kind = error.privacy_safe_kind(), "explicit attachment admission failed");
                        next_attachment = TokioInstant::now() + schedule::RETRY_WHILE_OWED;
                        continue;
                    }
                }
            }
            _ = attachment_admission.ready(), if !force_batch && attachment_admission.is_waiting() => {
                next_attachment = TokioInstant::now();
                continue;
            }
            _ = attachment_controls.changed(), if !force_batch && next_ordered.is_none() => {
                next_attachment = TokioInstant::now();
                continue;
            }
            _ = tokio::time::sleep_until(next_batch) => false,
        };
        if activate {
            publish_cadence.flush_before_work(client);
            client.open_read_state_unit();
            tokio::select! {
                biased;
                _ = wait_for_runtime_shutdown(&mut lifecycle_shutdown) => {
                    return StartupHydrationOutcome::Shutdown {
                        explicit: runtime_shutdown_requested(&lifecycle_shutdown),
                    };
                }
                stop = &mut *shutdown => {
                    return StartupHydrationOutcome::Shutdown { explicit: stop.is_ok() };
                }
                result = crate::client::boxed(|| activate_startup_transport(client, shared)) => {
                    if result.is_ok() {
                        client.runtime.set_detached_outbound_fanout_tails(true);
                    }
                    *activation = Some(result);
                }
            }
            continue;
        }
        client.open_read_state_unit();
        let progress = match client
            .runtime
            .hydrate_next_groups(&hydration_order, STARTUP_HYDRATION_BATCH_SIZE)
        {
            Ok(progress) => progress,
            Err(err) => {
                let message =
                    account_error_message("startup group hydration failed", &AppError::from(err));
                publish.account_error(Emit::Quiescent(client), message);
                // Remaining groups stay gated retryable; the stage sample
                // below must not report this aborted pipeline as a success.
                pipeline_ok = false;
                break;
            }
        };
        // Project recovery and quarantine events without retrying unrelated
        // retained fanouts, even if a foreground send activated transport.
        let summary = client.drain_hydrated_session_events().await;
        // Close the unit while leaving `dirty.all` set: if `publish.summary`
        // emits an event, `emit(Emit::Quiescent)` publishes all hydrated groups
        // first and clears the dirty mark; otherwise the mark waits for the
        // cadence gate before triggering a full background rebuild (mdk#4851).
        client.close_read_state_unit();
        let published_before = client.published_read_state().map(|state| state.version);
        if let Ok(summary) = summary {
            publish.summary(client, &summary);
        }
        let published_after = client.published_read_state().map(|state| state.version);
        publish_cadence
            .note_batch_completed(published_after != published_before, TokioInstant::now());
        if progress.remaining == 0 {
            break;
        }
        tokio::task::yield_now().await;
        next_batch = TokioInstant::now() + batch_delay;
        turns = 0;
    }
    context.commands.took_submission_turn();
    hydration_observation.finish(if pipeline_ok {
        TelemetryOutcome::Success
    } else {
        TelemetryOutcome::Failure
    });
    shared.observer.performance().record(
        AppPerformanceOperation::AccountGroupHydration,
        pipeline_started.elapsed(),
        pipeline_ok,
    );
    // Live group state is readable now; finish the projection repairs that
    // the deferred open deliberately skipped.
    finish_deferred_hydration_reconciliation(client);
    client.mark_read_state_dirty();
    client.close_read_state_unit();
    client.publish_read_state();
    StartupHydrationOutcome::Completed
}

async fn project_startup_open_events(client: &mut AppClient, publish: WorkerEvents<'_>) {
    match client.drain_worker_open_events().await {
        Ok(summary) => {
            publish.summary(client, &summary);
            publish.publish_client_pending_projection_updates(client);
            publish
                .start_post_join_history_after_visibility(client, &summary)
                .await;
        }
        Err(error) => publish.failure(client, "runtime startup queued-work wake failed", &error),
    }
}

async fn settle_startup_media(
    client: &mut AppClient,
    done: MediaHttpDone,
    shared: &RuntimeSharedServices,
    media_http: &MediaHttpContext,
    publish: WorkerEvents<'_>,
) {
    let WorkerEvents {
        events,
        account_id_hex,
        account_label,
    } = publish;
    client.open_read_state_unit();
    crate::client::boxed(|| complete_media_http(client, done, shared, media_http)).await;
    publish.pending(client);
    publish_device_group_changes(client, events, account_id_hex, account_label);
}

fn finish_deferred_hydration_reconciliation(client: &mut AppClient) {
    client.record_v5_baselines(marmot_forensics::v5::BaselineReason::Opened);
    if let Err(err) = client.reconcile_hydrated_account_state() {
        tracing::warn!(
            target: "marmot_app::runtime",
            method = "run_startup_hydration_pipeline",
            error_kind = err.privacy_safe_kind(),
            "post-hydration account reconciliation failed; retrying next open"
        );
    }
}

/// Eagerly drain a deferred open's hydration without serving commands, for
/// paths (reconnect) whose callers previously relied on the fully-eager open.
pub(crate) async fn drain_deferred_hydration(client: &mut AppClient) -> Result<(), AppError> {
    loop {
        let progress = client
            .runtime
            .hydrate_next_groups(&[], STARTUP_HYDRATION_BATCH_SIZE)?;
        if progress.remaining == 0 {
            client.record_v5_baselines(marmot_forensics::v5::BaselineReason::Opened);
            return client.reconcile_hydrated_account_state();
        }
        tokio::task::yield_now().await;
    }
}

/// Serve one command that arrived while the startup hydration pipeline was
/// running. Group-local reads answer live — hydrating exactly the group
/// they name first, so a read "waits for that group only". The quarantine
/// list answers the incrementally-growing set; later additions reach
/// subscribers through their `GroupHydrationQuarantined` events. Invite
/// acceptance and a local forget also run live; everything else joins the
/// startup deferral in arrival order.
async fn handle_startup_hydration_command(
    client: &mut AppClient,
    queued: QueuedCommand,
    deferred: &mut Vec<DeferredStartupCommand>,
    publish: WorkerEvents<'_>,
    shared: &RuntimeSharedServices,
    setup_key_package_result: &mut Option<Result<usize, AppError>>,
) {
    let WorkerEvents {
        events,
        account_id_hex,
        account_label,
    } = publish;
    // A mutation served here ends its wait as it starts; one deferred keeps
    // it for the replay. Reads carry no mutation wait.
    let (command, wait) = queued.into_parts();
    match command {
        AccountWorkerCommand::GroupRecoveryStatus {
            group_id,
            mut respond,
        } => {
            respond.dispatched();
            let status = group_recovery_after_hydration(client, &group_id);
            let _ = reply(respond, status, client);
        }
        AccountWorkerCommand::ConfirmGroupRejoin {
            welcome_id,
            token,
            respond,
        } => {
            let result = match client
                .prepare_confirm_group_rejoin_step(&welcome_id, &token)
                .await
            {
                Ok(crate::client::ConfirmRejoinStep::Immediate(result)) => result,
                Ok(crate::client::ConfirmRejoinStep::NeedsFetch(fetch)) => {
                    // External-tree Blossom fetches must run off the worker; defer
                    // until startup hydration finishes and steady-state `spawn_media_http`
                    // runs with media permits.
                    client.cancel_prepared_confirm_rejoin_fetch(fetch);
                    deferred.push(DeferredStartupCommand::Command(Box::new(
                        QueuedCommand::from_parts(
                            AccountWorkerCommand::ConfirmGroupRejoin {
                                welcome_id,
                                token,
                                respond,
                            },
                            wait,
                        ),
                    )));
                    return;
                }
                Err(err) => Err(err),
            };
            wait.take_up();
            publish.pending(client);
            let _ = reply(respond, result, client);
        }
        AccountWorkerCommand::DeclineGroupRejoin {
            welcome_id,
            respond,
        } => {
            wait.take_up();
            let result = client.decline_group_rejoin(&welcome_id);
            publish.publish_client_pending_projection_updates(client);
            let _ = reply(respond, result, client);
        }
        AccountWorkerCommand::PendingExternalTreeInvites { respond } => {
            let result = client.pending_external_tree_invites();
            publish_device_group_changes(client, events, account_id_hex, account_label);
            let _ = reply(respond, result, client);
        }
        AccountWorkerCommand::AcceptExternalTreeInvite {
            delivery_id_hex,
            respond,
        } => {
            let result = match client
                .prepare_accept_external_tree_invite_step(&delivery_id_hex)
                .await
            {
                Ok(crate::client::AcceptExternalTreeInviteStep::Immediate(result)) => result,
                Ok(crate::client::AcceptExternalTreeInviteStep::NeedsFetch(fetch)) => {
                    client.cancel_prepared_accept_external_tree_invite_fetch(fetch);
                    deferred.push(DeferredStartupCommand::Command(Box::new(
                        QueuedCommand::from_parts(
                            AccountWorkerCommand::AcceptExternalTreeInvite {
                                delivery_id_hex,
                                respond,
                            },
                            wait,
                        ),
                    )));
                    return;
                }
                Err(err) => Err(err),
            };
            wait.take_up();
            publish.pending(client);
            publish_device_group_changes(client, events, account_id_hex, account_label);
            let _ = reply(respond, result, client);
        }
        AccountWorkerCommand::DeclineExternalTreeInvite {
            delivery_id_hex,
            respond,
        } => {
            wait.take_up();
            let result = client.decline_external_tree_invite(&delivery_id_hex).await;
            publish_device_group_changes(client, events, account_id_hex, account_label);
            let _ = reply(respond, result, client);
        }
        AccountWorkerCommand::Members {
            group_id,
            mut respond,
        } => {
            respond.dispatched();
            let resolved = hydrate_for_read(client, group_id);
            let _ = reply(respond, client.members(&resolved), client);
        }
        AccountWorkerCommand::GroupCoMembers { mut respond } => {
            respond.dispatched();
            let _ = reply(respond, co_members_after_hydration(client), client);
        }
        AccountWorkerCommand::MemberIdsPage {
            group_ids,
            mut respond,
        } => {
            respond.dispatched();
            let _ = reply(
                respond,
                member_ids_page_after_hydration(client, &group_ids),
                client,
            );
        }
        AccountWorkerCommand::CaptureConversation {
            queued,
            group_id,
            query,
            store_epoch,
            observer,
            mut respond,
        } => {
            respond.dispatched();
            serve_conversation_capture(
                client,
                queued,
                &group_id,
                *query,
                &store_epoch,
                observer,
                respond,
            );
        }
        AccountWorkerCommand::GroupMlsState {
            group_id,
            mut respond,
        } => {
            respond.dispatched();
            let resolved = hydrate_for_read(client, group_id);
            let _ = reply(respond, client.group_mls_state(&resolved), client);
        }
        AccountWorkerCommand::GroupRoster {
            group_id,
            mut respond,
        } => {
            respond.dispatched();
            let _ = reply(
                respond,
                group_roster_after_hydration(client, &group_id),
                client,
            );
        }
        AccountWorkerCommand::HydrateGroups {
            group_ids,
            mut respond,
        } => {
            // A group read's hydration request runs at its position, as the
            // group reads did before they answered from A, ahead of the
            // commands the pipeline defers and behind a forget accepted
            // before it.
            respond.dispatched();
            acknowledge_hydration(client, &group_ids, respond);
        }
        // A forget runs at its position, as it does once startup ends, so no
        // command accepted after it, a read's hydration request included,
        // runs first, and one served before its group's batch drops the
        // group before hydration recovers anything of it for the host
        // (mdk#3273 PR 4). Like every command here it waits for the window
        // between batches and its budget, so one still queued when a batch
        // starts runs after that batch, which reports the group first.
        // The engine commits the forget before it touches memory, so a
        // failed one leaves its group whole and still awaiting its batch.
        // Its subscription refresh is best-effort and, before startup sync
        // activates the account, stays owed to that activation. Convergence
        // is scheduled only after startup sync, so no pass waits to be noted
        // done; the forget drops the group's buffered convergence request
        // with the rest of its state.
        AccountWorkerCommand::ForgetGroupLocal { group_id, respond } => {
            wait.take_up();
            let storage_permit = shared.observer.product().permit();
            let resolved = crate::runtime::run_blocking_in_place(|| {
                client.resolve_group_id(&group_id).unwrap_or(group_id)
            });
            let result = client.forget_group_local(&resolved).await;
            if matches!(result, Ok(true)) {
                publish.group(client, &resolved);
            }
            let _ = respond_diagnosed(shared, storage_permit.as_ref(), respond, result, client);
        }
        AccountWorkerCommand::GroupPushDebugInfo {
            group_id,
            mut respond,
        } => {
            respond.dispatched();
            let resolved = hydrate_for_read(client, group_id);
            let _ = reply(respond, client.group_push_debug_info(&resolved), client);
        }
        AccountWorkerCommand::AccountDevicesActivation {
            group_id,
            mut respond,
        } => {
            respond.dispatched();
            let resolved = hydrate_for_read(client, group_id);
            let _ = reply(
                respond,
                client.account_devices_activation(&resolved),
                client,
            );
        }
        AccountWorkerCommand::QuarantinedGroups { mut respond } => {
            respond.dispatched();
            let _ = reply(respond, Ok(client.quarantined_groups()), client);
        }
        AccountWorkerCommand::AcceptGroupInvite { group_id, respond } => {
            // Invite confirmation is a projection-only mutation and does not
            // need the remaining MLS groups to finish hydrating. Apply and
            // publish it immediately so a locally visible invite cannot be
            // held behind unrelated startup work.
            wait.take_up();
            let result = client.accept_group_invite(&group_id);
            if result.is_ok() {
                publish.group(client, &group_id);
            }
            let retry_after_response = result.is_ok();
            let _ = reply(respond, result, client);
            if retry_after_response {
                client
                    .retry_pending_push_registration_shares_best_effort()
                    .await;
            }
        }
        #[cfg(test)]
        AccountWorkerCommand::UnhydratedGroupCount { respond } => {
            let count = client.runtime.session().unhydrated_group_ids().len();
            let _ = reply(respond, count, client);
        }
        #[cfg(test)]
        AccountWorkerCommand::UnlinkDeviceForTest { respond } => {
            let _ = reply(respond, client.mark_device_unlinked(), client);
        }
        #[cfg(test)]
        AccountWorkerCommand::OverdueComponentRecheckForTest { respond } => {
            let result = overdue_component_recheck_for_test(client).await;
            let _ = reply(respond, result, client);
        }
        #[cfg(test)]
        AccountWorkerCommand::SubscribeReadStateForTest { respond } => {
            let _ = reply(respond, client.subscribe_read_state(), client);
        }
        AccountWorkerCommand::CatchUp { respond } => {
            deferred.push(DeferredStartupCommand::CatchUp(respond));
        }
        AccountWorkerCommand::PublishSetupKeyPackage { respond } => {
            match setup_key_package_result.take() {
                Some(result) => {
                    wait.take_up();
                    let _ = reply(respond, result, client);
                }
                None => deferred.push(DeferredStartupCommand::Command(Box::new(
                    QueuedCommand::from_parts(
                        AccountWorkerCommand::PublishSetupKeyPackage { respond },
                        wait,
                    ),
                ))),
            }
        }
        other => deferred.push(DeferredStartupCommand::Command(Box::new(
            QueuedCommand::from_parts(other, wait),
        ))),
    }
}

/// Media HTTP work in flight per account: every attachment download the
/// runtime admits ([`super::ATTACHMENT_TRANSFER_LIMIT`]) plus the one slot
/// background admission keeps free for foreground work.
pub(crate) const MEDIA_HTTP_IN_FLIGHT_LIMIT: usize = super::ATTACHMENT_TRANSFER_LIMIT + 1;

#[cfg(test)]
pub(crate) async fn startup_hydration_confirm_rejoin_defers_for_test(
    client: &mut AppClient,
    welcome_id: &cgka_traits::MessageId,
    token: &[u8],
) -> bool {
    let (events, _) = RuntimeEventSender::channel(16);
    let mut deferred = Vec::new();
    let mut setup = None;
    let (respond, _rx) = oneshot::channel();
    handle_startup_hydration_command(
        client,
        QueuedCommand::unobserved(AccountWorkerCommand::ConfirmGroupRejoin {
            welcome_id: welcome_id.clone(),
            token: token.to_vec(),
            respond,
        }),
        &mut deferred,
        WorkerEvents::new(&events, "", &client.state.label.clone()),
        &RuntimeSharedServices::default(),
        &mut setup,
    )
    .await;
    !deferred.is_empty()
}

/// Maximum host commands buffered in memory while a long unit (startup
/// hydration, startup sync, catch-up, or `defer_commands_until`) holds the
/// worker. Once reached, host channel admissions pause so callers experience
/// bounded backpressure while worker-owned retries continue (mdk#3801).
const DEFERRED_COMMAND_LIMIT: usize = 256;

/// Tracks detached async and blocking tasks owned by one account worker so
/// teardown cancels and drains every task before worker exit and cache
/// eviction (mdk#3801).
#[derive(Clone, Default)]
pub(crate) struct WorkerTaskScope {
    tasks: tokio_util::task::TaskTracker,
    cancel: tokio_util::sync::CancellationToken,
}

impl WorkerTaskScope {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn token(&self) -> tokio_util::sync::CancellationToken {
        self.cancel.clone()
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    #[cfg(test)]
    pub(crate) fn in_flight_count(&self) -> usize {
        self.tasks.len()
    }

    pub(super) fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.tasks.spawn(future)
    }

    pub(crate) fn spawn_blocking<F, R>(&self, func: F) -> JoinHandle<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.tasks.spawn_blocking(func)
    }

    pub(crate) async fn end(&self) {
        self.cancel.cancel();
        self.tasks.close();
        self.tasks.wait().await;
    }
}

struct PendingConfirmRejoinTask {
    fetch: crate::client::PreparedConfirmRejoinFetch,
    respond: oneshot::Sender<Result<crate::GroupRecoveryStatus, AppError>>,
}

struct PendingAcceptExternalTreeInviteTask {
    fetch: crate::client::PreparedAcceptExternalTreeInviteFetch,
    respond: oneshot::Sender<Result<crate::ExternalTreeInviteAcceptOutcome, AppError>>,
}

struct MediaHttpContext {
    product: marmot_observability::ProductRecorder,
    tx: mpsc::UnboundedSender<MediaHttpDone>,
    permits: Arc<Semaphore>,
    /// Prevent concurrent host retries from uploading the same durable blob
    /// more than once. This state is deliberately ephemeral: after a worker
    /// restart, the durable staged/failed record remains retryable.
    prepared_group_image_uploads: Arc<Mutex<HashSet<String>>>,
    /// The history upload and fetch running, at most one of each.
    history_blobs: HistoryBlobFlights,
    /// Foreground external-tree rejoin fetches waiting for a free media permit.
    pending_confirm_rejoins: Mutex<VecDeque<PendingConfirmRejoinTask>>,
    /// Foreground consent-approved external-tree invite fetches waiting for a
    /// free media permit.
    pending_accept_external_tree_invites: Mutex<VecDeque<PendingAcceptExternalTreeInviteTask>>,
    /// Shared latest platform facts; the worker owns no independent copy.
    backup_background_conditions: watch::Sender<super::BackupBackgroundConditions>,
    /// Tracks every detached async/blocking task for this worker and cancels
    /// them on drop (abort/panic) or graceful `end().await` (mdk#3801).
    tasks: WorkerTaskScope,
}

impl Drop for MediaHttpContext {
    fn drop(&mut self) {
        self.tasks.cancel.cancel();
    }
}

/// Whether a history upload and a history fetch (mdk#2628 4.2c) are running.
/// Ephemeral, like the uploads above: the history stays owed, or the
/// delivery parked, until one completes.
#[derive(Default)]
struct HistoryBlobFlights {
    upload: std::sync::atomic::AtomicBool,
    fetch: std::sync::atomic::AtomicBool,
    /// Sole completion sender stays on the worker, never in detached HTTP
    /// jobs. Dropping this context closes pending waits on every worker exit.
    backup: Mutex<Option<watch::Sender<bool>>>,
    restore: std::sync::atomic::AtomicBool,
}

/// Starts the next due history upload, history fetch and backup pass on the
/// media executor, unless one of that kind is running, keeping a slot free
/// for commands as avatar acquisition does. Each runs off the worker; its
/// completion sends, imports or publishes here, and a history's then starts
/// the next.
fn dispatch_history_blobs(client: &mut AppClient, media_http: &MediaHttpContext) {
    use std::sync::atomic::Ordering;
    let permit = || {
        (media_http.permits.available_permits() > 1)
            .then(|| media_http.permits.clone().try_acquire_owned().ok())
            .flatten()
    };
    if !media_http.history_blobs.upload.load(Ordering::Relaxed)
        && let Some(permit) = permit()
    {
        match client.prepare_history_upload() {
            Ok(Some(upload)) => {
                client.maintenance_due_dirty_from_client = true;
                media_http
                    .history_blobs
                    .upload
                    .store(true, Ordering::Relaxed);
                spawn_media_http(
                    media_http,
                    permit,
                    upload.run(),
                    MediaHttpCompletion::HistoryUpload,
                );
            }
            Ok(None) => {}
            Err(_) => {
                tracing::warn!(target: "marmot_app::runtime", method = "dispatch_history_blobs",
                "history upload deferred")
            }
        }
    }
    if !media_http.history_blobs.fetch.load(Ordering::Relaxed)
        && let Some(permit) = permit()
    {
        match client.prepare_history_fetch() {
            Ok(Some(fetch)) => {
                client.maintenance_due_dirty_from_client = true;
                media_http
                    .history_blobs
                    .fetch
                    .store(true, Ordering::Relaxed);
                spawn_media_http(
                    media_http,
                    permit,
                    fetch.run(),
                    MediaHttpCompletion::HistoryFetch,
                );
            }
            Ok(None) => {}
            Err(_) => {
                tracing::warn!(target: "marmot_app::runtime", method = "dispatch_history_blobs",
                "history fetch deferred")
            }
        }
    }
    dispatch_backup_pass(client, media_http);
    dispatch_backup_restore(client, media_http);
}

fn dispatch_pending_confirm_rejoins(media_http: &MediaHttpContext) {
    while !media_http.permits.is_closed() && media_http.permits.available_permits() > 0 {
        let Some(task) = media_http
            .pending_confirm_rejoins
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
        else {
            break;
        };
        let Ok(permit) = media_http.permits.clone().try_acquire_owned() else {
            media_http
                .pending_confirm_rejoins
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push_front(task);
            break;
        };
        let PendingConfirmRejoinTask { fetch, respond } = task;
        spawn_media_http(media_http, permit, fetch.run(), move |(state, result)| {
            MediaHttpCompletion::ConfirmRejoinFetch {
                state,
                result,
                respond,
            }
        });
    }
}

fn dispatch_pending_accept_external_tree_invites(
    client: &mut AppClient,
    media_http: &MediaHttpContext,
) {
    while !media_http.permits.is_closed() && media_http.permits.available_permits() > 0 {
        let Some(task) = media_http
            .pending_accept_external_tree_invites
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
        else {
            break;
        };
        match client.can_dispatch_queued_accept_external_tree_invite(&task.fetch) {
            Ok(None) => {}
            Ok(Some(outcome)) => {
                client.cancel_queued_accept_external_tree_invite(task.fetch);
                let _ = reply(task.respond, Ok(outcome), client);
                continue;
            }
            Err(err) => {
                client.cancel_queued_accept_external_tree_invite(task.fetch);
                let _ = reply(task.respond, Err(err), client);
                continue;
            }
        }
        let Ok(permit) = media_http.permits.clone().try_acquire_owned() else {
            media_http
                .pending_accept_external_tree_invites
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push_front(task);
            break;
        };
        let PendingAcceptExternalTreeInviteTask { fetch, respond } = task;
        spawn_media_http(media_http, permit, fetch.run(), move |(state, result)| {
            MediaHttpCompletion::AcceptExternalTreeInviteFetch {
                state,
                result,
                respond,
            }
        });
    }
}

/// Start up to available background media permits of held external
/// ratchet-tree fetches off the account worker, reserving one slot for
/// foreground commands.
fn dispatch_ratchet_tree_fetches(client: &mut AppClient, media_http: &MediaHttpContext) {
    for _ in 0..MEDIA_HTTP_IN_FLIGHT_LIMIT {
        if media_http.permits.available_permits() <= 1 {
            break;
        }
        let Ok(permit) = media_http.permits.clone().try_acquire_owned() else {
            break;
        };
        match client.prepare_ratchet_tree_fetch() {
            Ok(Some(fetch)) => {
                spawn_media_http(
                    media_http,
                    permit,
                    fetch.run(),
                    MediaHttpCompletion::RatchetTreeFetch,
                );
            }
            Ok(None) => break,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::runtime",
                    method = "dispatch_ratchet_tree_fetches",
                    error_kind = error.privacy_safe_kind(),
                    "ratchet-tree fetch preparation deferred"
                );
                break;
            }
        }
    }
}

/// Start up to available background media permits of outbound ratchet-tree
/// custody maintenance (`HEAD` repair or `DELETE` sweep) off the worker.
fn dispatch_ratchet_tree_custody(client: &mut AppClient, media_http: &MediaHttpContext) {
    for _ in 0..MEDIA_HTTP_IN_FLIGHT_LIMIT {
        if media_http.permits.available_permits() <= 1 {
            break;
        }
        let Ok(permit) = media_http.permits.clone().try_acquire_owned() else {
            break;
        };
        match client.prepare_ratchet_tree_custody_work() {
            Ok(Some(work)) => {
                spawn_media_http(
                    media_http,
                    permit,
                    work.run(),
                    MediaHttpCompletion::RatchetTreeCustody,
                );
            }
            Ok(None) => break,
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::runtime",
                    method = "dispatch_ratchet_tree_custody",
                    error_kind = error.privacy_safe_kind(),
                    "ratchet-tree custody preparation deferred"
                );
                break;
            }
        }
    }
}

/// Admit new background backup work only under currently reported host
/// facts. Once admitted, the whole pass and its settlement finish unchanged.
fn dispatch_backup_pass(client: &mut AppClient, media_http: &MediaHttpContext) {
    if !client.app.device_groups_enabled() {
        return;
    }
    if !media_http.backup_background_conditions.borrow().allowed() {
        // No pass now, but dispatch's deadline still needs to know whether
        // backups are configured at all (mdk#2923).
        client.refresh_backups_configured();
        return;
    }
    let permit = || {
        (media_http.permits.available_permits() > 1)
            .then(|| media_http.permits.clone().try_acquire_owned().ok())
            .flatten()
    };
    let backup_running = media_http.history_blobs.backup.lock().unwrap().is_some();
    if !backup_running && let Some(permit) = permit() {
        match client.prepare_backup_pass() {
            Ok(Some(pass)) => {
                client.maintenance_due_dirty_from_client = true;
                *media_http.history_blobs.backup.lock().unwrap() = Some(watch::channel(false).0);
                spawn_media_http(
                    media_http,
                    permit,
                    pass.run(),
                    MediaHttpCompletion::BackupPass,
                );
            }
            Ok(None) => {}
            Err(_) => {
                tracing::warn!(target: "marmot_app::runtime", method = "dispatch_history_blobs",
                "backup pass deferred")
            }
        }
    }
}

/// Manual restoration never drives a writer pass, deletes or publication.
/// Share the existing media credits and retain one for foreground commands.
fn dispatch_backup_restore(client: &mut AppClient, media_http: &MediaHttpContext) {
    use std::sync::atomic::Ordering;
    if media_http.history_blobs.restore.load(Ordering::Relaxed)
        || media_http.permits.available_permits() <= 1
    {
        return;
    }
    let Ok(permit) = media_http.permits.clone().try_acquire_owned() else {
        return;
    };
    match client.prepare_backup_restore() {
        Ok(Some(work)) => {
            client.maintenance_due_dirty_from_client = true;
            media_http
                .history_blobs
                .restore
                .store(true, Ordering::Relaxed);
            spawn_media_http(
                media_http,
                permit,
                work.run(),
                MediaHttpCompletion::BackupRestore,
            );
        }
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(
                target: "marmot_app::runtime",
                method = "dispatch_backup_restore",
                error_kind = error.privacy_safe_kind(),
                "backup restore preparation failed"
            )
        }
    }
}

struct MediaHttpDone {
    /// Capacity remains reserved while a whole-blob result waits for and runs
    /// account-worker completion, so the unbounded channel is effectively
    /// bounded by `MEDIA_HTTP_IN_FLIGHT_LIMIT`.
    permit: OwnedSemaphorePermit,
    completion: MediaHttpCompletion,
    cancellation: Option<marmot_observability::ProductOperation>,
}

/// Stores a fetched avatar image as a cache file and settles its attempt.
/// A disk too full for it, or any failure, retries the fetch later; the
/// previous image stays. Blocking: runs on the blocking pool using handles
/// already opened on the worker.
fn store_acquired_avatar(
    account: &storage_sqlite::SqliteAccountStorage,
    media: &crate::AccountMediaStore,
    fallback_policy: &storage_sqlite::AttachmentDownloadPolicy,
    directory: &std::path::Path,
    job: &storage_sqlite::AvatarAcquisition,
    image: &storage_sqlite::AvatarImage,
) {
    let now = crate::unix_now_seconds();
    let refresh = matches!(
        job.descriptor,
        storage_sqlite::SelectedAvatar::RemoteImage { .. }
    )
    .then(|| now.saturating_add(24 * 60 * 60));
    let storage = account.app_storage();
    let stored = (|| {
        let reserve = storage
            .attachment_download_policy(fallback_policy)?
            .disk_reserve;
        let free = || crate::media::attachment_resume::available_space(directory);
        crate::media::avatar_files::store_acquired(
            &storage, media, reserve, &free, job, image, refresh,
        )
    })();
    match stored {
        Ok(crate::media::avatar_files::StoredAvatar::Stored)
        | Ok(crate::media::avatar_files::StoredAvatar::Superseded) => {}
        Ok(crate::media::avatar_files::StoredAvatar::NoRoom) => {
            let _ = storage.fail_avatar_acquisition(job, now, true);
        }
        Err(_) => {
            // Publication failure leaves the old image untouched. Avoid
            // stranding a fetching row until process reconstruction.
            let _ = storage.fail_avatar_acquisition(job, now, true);
            tracing::warn!(target: "marmot_app::runtime", method = "avatar_acquisition",
                "avatar completion could not be committed");
        }
    }
}

enum MediaHttpCompletion {
    AttachmentRetained {
        result: Result<(), AppError>,
        background_permit: OwnedSemaphorePermit,
    },
    Attachment {
        job: storage_sqlite::AttachmentAcquisition,
        result: Result<crate::client::AcquiredMediaBody, crate::media::AttachmentDownloadFailure>,
        background_permit: OwnedSemaphorePermit,
    },
    Avatar {
        job: storage_sqlite::AvatarAcquisition,
        result: Result<storage_sqlite::AvatarImage, AppError>,
    },
    /// A fetched image finished storing on the blocking pool.
    AvatarStored,
    Upload {
        finish: EncryptedMediaUploadFinish,
        result: Result<
            (
                MediaUploadResult,
                Box<crate::media::outgoing::OutgoingUploads>,
            ),
            AppError,
        >,
        respond: oneshot::Sender<Result<MediaUploadResult, AppError>>,
        started_at: Instant,
    },
    Download {
        result: Result<MediaDownloadResult, AppError>,
        respond: oneshot::Sender<Result<MediaDownloadResult, AppError>>,
        started_at: Instant,
    },
    GroupImage {
        result: Result<Vec<u8>, AppError>,
        respond: oneshot::Sender<Result<Vec<u8>, AppError>>,
    },
    PreparedGroupImageUpload {
        upload_id: String,
        result: Result<(), AppError>,
        respond: oneshot::Sender<Result<AppPreparedGroupImageUpload, AppError>>,
        started_at: Instant,
    },
    HistoryUpload(crate::client::HistoryUploadOutcome),
    HistoryFetch(crate::client::HistoryFetchOutcome),
    BackupPass(crate::client::BackupPassOutcome),
    BackupRestore(crate::client::backup_restore::BackupRestoreOutcome),
    RatchetTreeFetch(crate::client::RatchetTreeFetchOutcome),
    RatchetTreeCustody(crate::client::RatchetTreeCustodyOutcome),
    ConfirmRejoinFetch {
        state: Box<crate::client::PreparedConfirmRejoinFinish>,
        result: crate::media::RatchetTreeBlobFetchResult,
        respond: oneshot::Sender<Result<crate::GroupRecoveryStatus, AppError>>,
    },
    AcceptExternalTreeInviteFetch {
        state: Box<crate::client::PreparedAcceptExternalTreeInviteFinish>,
        result: crate::media::RatchetTreeBlobFetchResult,
        respond: oneshot::Sender<Result<crate::ExternalTreeInviteAcceptOutcome, AppError>>,
    },
}

fn schedule_avatar_acquisition(
    client: &AppClient,
    shared: &RuntimeSharedServices,
    media_http: &MediaHttpContext,
    resumed: &mut bool,
) -> Result<bool, AppError> {
    let storage = client.app.account_storage(&client.state.label)?;
    let app_storage = storage.app_storage();
    let store_identity = app_storage.attachment_store_identity()?;
    let policy_epoch = shared
        .attachment_permissions
        .revocation_epoch(&store_identity);
    let fetch_policy = app_storage.automatic_fetch_policy()?;
    let own_account_id_hex = client
        .app
        .account_home()
        .account(&client.state.label)?
        .account_id_hex;
    let filter = shared.attachment_permissions.avatar_work_filter(
        &store_identity,
        &own_account_id_hex,
        &client.app.inner.config,
        fetch_policy,
    );
    app_storage.sync_avatar_policy_holds(client.wall_now_seconds(), &filter)?;
    let transport = client.blossom_http_transport.clone();
    // Unset, encrypted group images can't load; profile pictures still do.
    let group_image_server = client.app.deployment().group_image_endpoint.clone();
    let permissions = shared.attachment_permissions.clone();
    let cancellations = shared.attachment_cancellations.clone();
    let mode = client.app.inner.config.attachment_acquisition_mode;
    let trusted_origins = filter.trusted_origins.clone();
    let host_policy = filter.host_policy;
    let mut dispatched = false;
    let result = dispatch_avatar_acquisition_filtered(
        &app_storage,
        media_http,
        &filter,
        resumed,
        &mut dispatched,
        move |descriptor| {
            let transport = transport.clone();
            let group_image_server = group_image_server.clone();
            let permissions = permissions.clone();
            let store_identity = store_identity.clone();
            let trusted_origins = trusted_origins.clone();
            let mut cancel_rx = cancellations.subscribe();
            async move {
                if let storage_sqlite::SelectedAvatar::RemoteImage { ref url, .. } = descriptor {
                    let Some(lease) = permissions.avatar_lease_if_unchanged(
                        &store_identity,
                        mode,
                        fetch_policy,
                        policy_epoch,
                    ) else {
                        return Err(AppError::BlobStore(
                            "avatar fetch paused by automatic fetch policy".into(),
                        ));
                    };
                    if !lease.allowed() {
                        return Err(AppError::BlobStore(
                            "avatar fetch paused by automatic fetch policy".into(),
                        ));
                    }
                    // When TrustedServersOnly admitted this avatar because its
                    // initial URL was on a deployment-trusted origin, enforce
                    // that every redirect hop stays within those origins too.
                    let redirect_origins = (host_policy
                        == storage_sqlite::AutoFetchHostPolicy::TrustedServersOnly
                        && storage_sqlite::url_matches_trusted_origins(url, &trusted_origins))
                    .then_some(trusted_origins);
                    let fetch_fut = crate::media::avatar::fetch_with_origins(
                        &descriptor,
                        group_image_server.as_deref(),
                        &transport,
                        redirect_origins,
                    );
                    let revoked = async move {
                        loop {
                            if !lease.allowed() {
                                return;
                            }
                            if cancel_rx.changed().await.is_err() {
                                std::future::pending::<()>().await;
                            }
                        }
                    };
                    tokio::select! {
                        biased;
                        () = revoked => Err(AppError::BlobStore(
                            "avatar fetch paused by automatic fetch policy".into(),
                        )),
                        result = fetch_fut => result,
                    }
                } else {
                    crate::media::avatar::fetch_with_origins(
                        &descriptor,
                        group_image_server.as_deref(),
                        &transport,
                        None,
                    )
                    .await
                }
            }
        },
    );
    if dispatched {
        let _ = client
            .app
            .inner
            .presentation_signals
            .avatars
            .send(client.state.label.clone());
    }
    result
}

#[cfg(test)]
fn dispatch_avatar_acquisition<F, Fut>(
    storage: &storage_sqlite::SqliteAppStorage,
    media_http: &MediaHttpContext,
    include_public: bool,
    resumed: &mut bool,
    dispatched: &mut bool,
    fetch: F,
) -> Result<bool, AppError>
where
    F: Fn(storage_sqlite::SelectedAvatar) -> Fut,
    Fut: std::future::Future<Output = Result<storage_sqlite::AvatarImage, AppError>>
        + Send
        + 'static,
{
    let filter = if include_public {
        storage_sqlite::AvatarWorkFilter::allow_all_public()
    } else {
        storage_sqlite::AvatarWorkFilter::encrypted_only()
    };
    dispatch_avatar_acquisition_filtered(storage, media_http, &filter, resumed, dispatched, fetch)
}

fn dispatch_avatar_acquisition_filtered<F, Fut>(
    storage: &storage_sqlite::SqliteAppStorage,
    media_http: &MediaHttpContext,
    filter: &storage_sqlite::AvatarWorkFilter,
    resumed: &mut bool,
    dispatched: &mut bool,
    fetch: F,
) -> Result<bool, AppError>
where
    F: Fn(storage_sqlite::SelectedAvatar) -> Fut,
    Fut: std::future::Future<Output = Result<storage_sqlite::AvatarImage, AppError>>
        + Send
        + 'static,
{
    if !*resumed {
        storage.resume_avatar_acquisition()?;
        *resumed = true;
    }
    let more_bootstrap = storage.bootstrap_avatar_acquisition()?;
    // Command demand gets first admission; this shares the existing four permits
    // and completion channel rather than starting a second HTTP pool.
    for _ in 0..MEDIA_HTTP_IN_FLIGHT_LIMIT {
        // Keep a foreground slot free even across repeated dispatch passes.
        if media_http.permits.available_permits() <= 1 {
            break;
        }
        let Ok(permit) = media_http.permits.clone().try_acquire_owned() else {
            break;
        };
        let Some(job) =
            storage.claim_avatar_acquisition_filtered(crate::unix_now_seconds(), filter)?
        else {
            break;
        };
        *dispatched = true;
        let descriptor = job.descriptor.clone();
        spawn_media_http(media_http, permit, fetch(descriptor), move |result| {
            MediaHttpCompletion::Avatar { job, result }
        });
    }
    Ok(more_bootstrap)
}

fn spawn_media_http<T>(
    media_http: &MediaHttpContext,
    permit: OwnedSemaphorePermit,
    work: impl std::future::Future<Output = T> + Send + 'static,
    into_done: impl FnOnce(T) -> MediaHttpCompletion + Send + 'static,
) {
    let cancellation = media_http.product.operation(
        crate::ProductFamily::Media,
        "cancel",
        crate::ProductUnit::Attempt,
    );
    let tx = media_http.tx.clone();
    let cancel = media_http.tasks.token();
    media_http.tasks.spawn(async move {
        let output = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            output = work => output,
        };
        let _ = tx.send(MediaHttpDone {
            permit,
            completion: into_done(output),
            cancellation,
        });
    });
}

/// The first pending command that may run: media wait for capacity, and
/// while a host sign-in check waits (`sign_in_held`), commands that name no
/// group wait behind it.
fn command_is_ready(
    command: &AccountWorkerCommand,
    media_http: &MediaHttpContext,
    sign_in_held: bool,
) -> bool {
    let has_capacity =
        !media_http.permits.is_closed() && media_http.permits.available_permits() != 0;
    (has_capacity || !command.needs_media_slot())
        && !(sign_in_held && command.waits_behind_sign_in_check())
}

// These commands cannot run until the initial drain settles. They do not
// take precedence over foreground work during hydration or between slices.
fn waits_for_startup_drain(command: &AccountWorkerCommand) -> bool {
    match command {
        AccountWorkerCommand::CatchUp { .. }
        | AccountWorkerCommand::NetworkStartupSettled { .. }
        | AccountWorkerCommand::PendingWelcomeDeliveries { .. }
        | AccountWorkerCommand::RepairFullHistory { .. }
        | AccountWorkerCommand::RetryPushRegistration { .. }
        | AccountWorkerCommand::RunDueMaintenance { .. }
        | AccountWorkerCommand::RunDueBackupPass { .. } => true,
        #[cfg(test)]
        AccountWorkerCommand::RecoveryRunnerPassForTest { .. } => true,
        _ => false,
    }
}

fn ready_command_index(
    pending: &VecDeque<QueuedCommand>,
    media_http: &MediaHttpContext,
    sign_in_held: bool,
    predecessors_only: bool,
    startup_draining: bool,
) -> Option<usize> {
    pending.iter().position(|queued| {
        (!predecessors_only || queued.precedes_submission())
            && !(startup_draining && waits_for_startup_drain(queued.command()))
            && command_is_ready(queued.command(), media_http, sign_in_held)
    })
}

fn reserve_media_http(media_http: &MediaHttpContext) -> OwnedSemaphorePermit {
    // The queue and command handler gate capacity; only this worker acquires
    // permits, without yielding between admission and reservation.
    debug_assert!(media_http.permits.available_permits() != 0);
    media_http
        .permits
        .clone()
        .try_acquire_owned()
        .expect("media commands dispatch only with capacity")
}

fn reserve_prepared_group_image_upload(
    media_http: &MediaHttpContext,
    upload_id: &str,
) -> Result<(), AppError> {
    let mut uploads = media_http
        .prepared_group_image_uploads
        .lock()
        .map_err(|_| AppError::AccountWorkerBusy)?;
    if !uploads.insert(upload_id.to_owned()) {
        return Err(AppError::AccountWorkerBusy);
    }
    Ok(())
}

fn release_prepared_group_image_upload(media_http: &MediaHttpContext, upload_id: &str) {
    if let Ok(mut uploads) = media_http.prepared_group_image_uploads.lock() {
        uploads.remove(upload_id);
    }
}

fn prepared_group_image_upload_is_in_flight(
    media_http: &MediaHttpContext,
    upload_id: &str,
) -> bool {
    media_http
        .prepared_group_image_uploads
        .lock()
        .map(|uploads| uploads.contains(upload_id))
        .unwrap_or(false)
}

type ConfirmRejoinReply = (
    oneshot::Sender<Result<crate::GroupRecoveryStatus, AppError>>,
    Result<crate::GroupRecoveryStatus, AppError>,
);

type AcceptExternalTreeInviteReply = (
    oneshot::Sender<Result<crate::ExternalTreeInviteAcceptOutcome, AppError>>,
    Result<crate::ExternalTreeInviteAcceptOutcome, AppError>,
);

#[derive(Default)]
struct MediaHttpSettled {
    history_unsettled: bool,
    ratchet_tree_joined: bool,
    confirm_rejoin_reply: Option<ConfirmRejoinReply>,
    accept_external_tree_invite_reply: Option<AcceptExternalTreeInviteReply>,
}

/// Settle one media completion on the worker. Returns settlement flags and any
/// deferred `ConfirmGroupRejoin` reply to send after projection publishing.
async fn complete_media_http(
    client: &mut AppClient,
    done: MediaHttpDone,
    shared: &RuntimeSharedServices,
    media_http: &MediaHttpContext,
) -> MediaHttpSettled {
    let MediaHttpDone {
        permit,
        completion,
        cancellation,
    } = done;
    if let Some(cancellation) = cancellation {
        cancellation.discard();
    }
    match completion {
        MediaHttpCompletion::HistoryUpload(outcome) => {
            let settled = client.finish_history_upload(outcome).await;
            drop(permit);
            media_http
                .history_blobs
                .upload
                .store(false, std::sync::atomic::Ordering::Relaxed);
            return MediaHttpSettled {
                history_unsettled: !settled,
                ..Default::default()
            };
        }
        MediaHttpCompletion::HistoryFetch(outcome) => {
            let settled = client.finish_history_fetch(outcome);
            drop(permit);
            media_http
                .history_blobs
                .fetch
                .store(false, std::sync::atomic::Ordering::Relaxed);
            return MediaHttpSettled {
                history_unsettled: !settled,
                ..Default::default()
            };
        }
        MediaHttpCompletion::BackupRestore(outcome) => {
            client.finish_backup_restore(outcome);
            drop(permit);
            media_http
                .history_blobs
                .restore
                .store(false, std::sync::atomic::Ordering::Relaxed);
            dispatch_backup_restore(client, media_http);
            return MediaHttpSettled::default();
        }
        MediaHttpCompletion::BackupPass(outcome) => {
            client.finish_backup_pass(outcome).await;
            drop(permit);
            let completion = media_http.history_blobs.backup.lock().unwrap().take();
            if let Some(completion) = completion {
                completion.send_replace(true);
            }
            return MediaHttpSettled::default();
        }
        MediaHttpCompletion::RatchetTreeFetch(outcome) => {
            let joined = client.finish_ratchet_tree_fetch(outcome).await;
            drop(permit);
            return MediaHttpSettled {
                ratchet_tree_joined: joined,
                ..Default::default()
            };
        }
        MediaHttpCompletion::RatchetTreeCustody(outcome) => {
            if let Err(error) = client.finish_ratchet_tree_custody_work(outcome) {
                tracing::warn!(
                    target: "marmot_app::runtime",
                    method = "complete_media_http",
                    error_kind = error.privacy_safe_kind(),
                    "ratchet-tree custody settlement failed; will retry"
                );
            }
            drop(permit);
            return MediaHttpSettled::default();
        }
        MediaHttpCompletion::ConfirmRejoinFetch {
            state,
            result,
            respond,
        } => {
            let result = client
                .finish_confirm_group_rejoin_step(*state, result)
                .await;
            drop(permit);
            let joined = result.is_ok();
            return MediaHttpSettled {
                ratchet_tree_joined: joined,
                confirm_rejoin_reply: Some((respond, result)),
                ..Default::default()
            };
        }
        MediaHttpCompletion::AcceptExternalTreeInviteFetch {
            state,
            result,
            respond,
        } => {
            let result = client
                .finish_accept_external_tree_invite_step(*state, result)
                .await;
            drop(permit);
            let joined = matches!(
                result,
                Ok(crate::ExternalTreeInviteAcceptOutcome::Joined { .. })
            );
            return MediaHttpSettled {
                ratchet_tree_joined: joined,
                accept_external_tree_invite_reply: Some((respond, result)),
                ..Default::default()
            };
        }
        MediaHttpCompletion::Attachment {
            job,
            result,
            background_permit,
        } => {
            // A body is published into the media store on the blocking pool
            // (file I/O, hashing, AEAD); a failure is a database update.
            if result.is_ok() {
                let label = &client.state.label;
                let handles = client.app.account_storage(label).and_then(|storage| {
                    let media = client.app.account_media_store(label, &storage)?;
                    Ok((storage, media))
                });
                let fallback = super::attachment_controls::default_policy(&client.app.inner.config);
                let directory = client.app.account_dir(&client.state.label);
                let tx = media_http.tx.clone();
                let cancel = media_http.tasks.token();
                let lifecycle = shared.lifecycle();
                // Keep both permits until storage completion, but return to the
                // worker immediately. Shutdown is checked between stream chunks.
                media_http.tasks.spawn_blocking(move || {
                    let result = handles.and_then(|(storage, media)| {
                        attachments::complete_acquired_stored(
                            &storage,
                            &media,
                            &fallback,
                            &directory,
                            &job,
                            result,
                            &|| lifecycle.is_stopping() || cancel.is_cancelled(),
                        )
                    });
                    let _ = tx.send(MediaHttpDone {
                        permit,
                        completion: MediaHttpCompletion::AttachmentRetained {
                            result,
                            background_permit,
                        },
                        cancellation: None,
                    });
                });
                return MediaHttpSettled::default();
            }
            if attachments::complete_acquired(client, &job, result).is_err() {
                tracing::warn!(target: "marmot_app::runtime", method = "attachment_acquisition",
                    "attachment completion failed; durable lease permits recovery");
            }
            // The attempt ended without a body: failed, retrying, cancelled or parked.
            shared.attachment_updates.state_changed();
            drop(background_permit);
        }
        MediaHttpCompletion::AttachmentRetained {
            result,
            background_permit,
        } => {
            if result.is_err() {
                tracing::warn!(target: "marmot_app::runtime", method = "attachment_acquisition",
                    "attachment completion failed; durable lease permits recovery");
            }
            // The body was published (Ready) or the attempt ended without it.
            shared.attachment_updates.state_changed();
            drop(background_permit);
        }
        MediaHttpCompletion::Avatar { job, result } => {
            match result {
                // The image becomes a cache file on the blocking pool (file
                // I/O, hashing, AEAD); the permit is held until it is stored.
                Ok(image) => {
                    let label = &client.state.label;
                    let handles = client.app.account_storage(label).and_then(|storage| {
                        let media = client.app.account_media_store(label, &storage)?;
                        Ok((storage, media))
                    });
                    let fallback =
                        super::attachment_controls::default_policy(&client.app.inner.config);
                    let directory = client.app.account_dir(label);
                    let tx = media_http.tx.clone();
                    let cancel = media_http.tasks.token();
                    media_http.tasks.spawn_blocking(move || {
                        if !cancel.is_cancelled()
                            && let Ok((account, media)) = handles
                        {
                            store_acquired_avatar(
                                &account, &media, &fallback, &directory, &job, &image,
                            );
                        }
                        let _ = tx.send(MediaHttpDone {
                            permit,
                            completion: MediaHttpCompletion::AvatarStored,
                            cancellation: None,
                        });
                    });
                    return MediaHttpSettled::default();
                }
                Err(error) => {
                    if let Ok(storage) = client.app.account_storage(&client.state.label) {
                        let now = client.wall_now_seconds();
                        let retryable = crate::media::avatar::retryable(&error);
                        if storage
                            .app_storage()
                            .fail_avatar_acquisition(&job, now, retryable)
                            .is_err()
                        {
                            tracing::warn!(target: "marmot_app::runtime", method = "avatar_acquisition",
                                "avatar completion could not be committed");
                        }
                    }
                }
            }
            let _ = client
                .app
                .inner
                .presentation_signals
                .avatars
                .send(client.state.label.clone());
        }
        MediaHttpCompletion::AvatarStored => {
            let _ = client
                .app
                .inner
                .presentation_signals
                .avatars
                .send(client.state.label.clone());
        }
        MediaHttpCompletion::Upload {
            mut finish,
            result,
            respond,
            started_at,
        } => {
            // A commit that landed while the bodies were on the network leaves
            // references the group would refuse: encrypt the staged bodies
            // again at the current epoch off the worker, under the same media
            // permit, and come back here (mdk#2158).
            let caller_waiting = !respond.is_closed();
            let result = match result {
                Ok((uploaded, uploads)) => match client.prepare_reupload_after_epoch_change(
                    &mut finish,
                    &uploaded,
                    caller_waiting,
                ) {
                    Ok(Some(reupload)) => {
                        let tasks = media_http.tasks.clone();
                        spawn_media_http(
                            media_http,
                            permit,
                            reupload.run(uploaded, *uploads, tasks),
                            move |result| MediaHttpCompletion::Upload {
                                finish,
                                result: result.map(|(result, uploads)| (result, Box::new(uploads))),
                                respond,
                                started_at,
                            },
                        );
                        return MediaHttpSettled::default();
                    }
                    Ok(None) => Ok((uploaded, uploads)),
                    Err(error) => {
                        (*uploads).release().await;
                        Err(error)
                    }
                },
                Err(error) => Err(error),
            };
            let (result, handoff) = match result {
                Ok((result, uploads)) => match client
                    .finish_encrypted_media_upload(finish, result, *uploads)
                    .await
                {
                    Ok((result, handoff)) => (Ok(result), handoff),
                    Err(err) => (Err(err), None),
                },
                Err(err) => (Err(err), None),
            };
            // Mixed uploads are one batch attempt, classified as other.
            let media_type = result
                .as_ref()
                .ok()
                .and_then(|v| {
                    v.attachments
                        .first()
                        .filter(|first| {
                            v.attachments
                                .iter()
                                .all(|item| item.reference.media_type == first.reference.media_type)
                        })
                        .map(|item| item.reference.media_type.as_str())
                })
                .unwrap_or("");
            shared.observer.performance().record_media(
                AppPerformanceOperation::MediaUpload,
                started_at.elapsed(),
                result.is_ok(),
                media_type,
            );
            // An upload-only result's uploads stay armed until the caller has
            // its descriptors; if it is gone, dropping them releases them.
            if reply(respond, result, client).is_ok()
                && let Some(handoff) = handoff
            {
                handoff.into_tokens();
            }
        }
        MediaHttpCompletion::Download {
            result,
            respond,
            started_at,
        } => {
            shared.observer.performance().record_media(
                AppPerformanceOperation::MediaDownload,
                started_at.elapsed(),
                result.is_ok(),
                result.as_ref().map(|v| v.media_type.as_str()).unwrap_or(""),
            );
            let _ = reply(respond, result, client);
        }
        MediaHttpCompletion::GroupImage { result, respond } => {
            let _ = reply(respond, result, client);
        }
        MediaHttpCompletion::PreparedGroupImageUpload {
            upload_id,
            result,
            respond,
            started_at,
        } => {
            release_prepared_group_image_upload(media_http, &upload_id);
            let succeeded = result.is_ok();
            let status = client.finish_initial_group_image_upload(&upload_id, &result);
            let response = match result {
                Ok(()) => status,
                Err(upload_error) => match status {
                    Ok(_) => Err(upload_error),
                    Err(persistence_error) => Err(persistence_error),
                },
            };
            shared.observer.performance().record_media(
                AppPerformanceOperation::GroupCreateImageUpload,
                started_at.elapsed(),
                succeeded,
                "image/",
            );
            let _ = reply(respond, response, client);
        }
    }
    drop(permit);
    MediaHttpSettled::default()
}

/// Run `emit`, which only broadcasts what the turn already wrote, behind one
/// publish of A (mdk#3805): the unit closes so that publish takes the turn's
/// marks, each event inside then finds nothing marked and reads nothing, and
/// the unit opens again for whatever the turn does next. Without it every
/// event of a large summary rebuilt the account answers. With nothing to
/// broadcast (`announces` false) it only runs `emit`, which then publishes
/// per event as any emit does.
fn emit_window<T>(
    client: &mut AppClient,
    announces: bool,
    emit: impl FnOnce(&mut AppClient) -> T,
) -> T {
    if !announces {
        return emit(client);
    }
    let reopen = client.read_state_unit_is_open();
    client.close_read_state_unit();
    client.publish_read_state();
    let emitted = emit(client);
    if reopen {
        client.open_read_state_unit();
    }
    emitted
}

/// Publish A before a long unit takes the client, and a receiver of what
/// it publishes: group reads answer from it while the unit runs, and the
/// unit acknowledges a hydration request that needs no hydration from its
/// latest version (mdk#3273 PR 4).
fn publish_before_unit(
    client: &AppClient,
) -> Option<watch::Receiver<Arc<crate::client::read_state::ReadState>>> {
    client.publish_read_state();
    client.subscribe_read_state()
}

fn count_waiting_behind_sign_in(queue: &VecDeque<QueuedCommand>) -> usize {
    queue
        .iter()
        .filter(|queued| queued.command().waits_behind_sign_in_check())
        .count()
}

/// Hold the worker's commands while `work` exclusively borrows the live
/// client. Group reads answer from A meanwhile; mutations and the reads
/// still on the worker stay queued FIFO behind `work`. Worker-owned catch-up
/// runs afterward because create/invite spawn it immediately after the
/// caller-visible reply. Keep later deferred commands behind that catch-up
/// in their arrival order. When `sign_in_held` is true, preserve
/// `sign_in_reads::PARKED_LIMIT` for account-wide commands so group-scoped
/// units (such as invite Welcome fanout) never reopen account admission past
/// the parking bound (mdk#3801).
async fn defer_commands_until<Fut>(
    published: Option<watch::Receiver<Arc<crate::client::read_state::ReadState>>>,
    work: Fut,
    commands: &mut WorkerInbox,
    pending: &mut VecDeque<QueuedCommand>,
    mut send_waiting: Option<oneshot::Sender<()>>,
    sign_in_held: bool,
) -> Fut::Output
where
    Fut: Future,
{
    let mut deferred: VecDeque<QueuedCommand> = VecDeque::new();
    let mut commands_open = true;
    let mut work = std::pin::pin!(work);
    let output = loop {
        let command = if let Some(command) = pending.pop_front() {
            Some(command)
        } else {
            let admit_group = deferred.len() < DEFERRED_COMMAND_LIMIT;
            let admit_account = admit_group
                && (!sign_in_held
                    || count_waiting_behind_sign_in(&deferred) < sign_in_reads::PARKED_LIMIT);
            tokio::select! {
                biased;
                result = &mut work => break result,
                command = commands.recv_admitting(admit_group, admit_account), if commands_open => {
                    if command.is_none() {
                        commands_open = false;
                    }
                    command
                }
            }
        };
        let Some(command) = command else {
            continue;
        };
        // Keep mutation FIFO, but let optional relay retries finish early at
        // their safe boundary. Never drop the client-owning work future.
        if matches!(
            command.command(),
            AccountWorkerCommand::SendMessage { .. }
                | AccountWorkerCommand::SendMessageDraft { .. }
                | AccountWorkerCommand::SendAppEvent { .. }
        ) && let Some(waiting) = send_waiting.take()
        {
            let _ = waiting.send(());
        }
        if let Some(command) = command.serve_or_keep(|command| {
            let command = answer_while_held(command, published.as_ref())?;
            defer_or_rearm_subscriptions(command)
        }) {
            // The first CatchUp stays at its FIFO position. Every later
            // mutation waits behind it, including those still in the channel.
            deferred.push_back(command);
        }
    };
    pending.append(&mut deferred);
    output
}

// A worker-owned retry must stay armed without putting a command ahead of
// a caller's CatchUp. Startup sync queues the retry instead.
fn defer_or_rearm_subscriptions(command: AccountWorkerCommand) -> Option<AccountWorkerCommand> {
    if let AccountWorkerCommand::RetryRuntimeGroupSubscriptions { respond } = command {
        let _ = answer_off_quiescent(respond, true);
        None
    } else {
        Some(command)
    }
}

fn answer_while_held(
    command: AccountWorkerCommand,
    published: Option<&watch::Receiver<Arc<crate::client::read_state::ReadState>>>,
) -> Option<AccountWorkerCommand> {
    match command {
        AccountWorkerCommand::CaptureConversation {
            respond, queued, ..
        } => {
            capture_not_ready(queued, respond);
            None
        }
        other => acknowledge_from_published(other, published),
    }
}

fn capture_not_ready(
    queued: Option<Box<Observation>>,
    respond: ReadReply<Result<CapturedConversation, ConversationWindowError>>,
) {
    if let Some(queued) = queued {
        (*queued).finish(TelemetryOutcome::NotReady);
    }
    let _ = respond.send_not_ready(Err(ConversationWindowError::NotReady));
}

/// Acknowledge a hydration request from the latest published A while a unit
/// holds the client, when no group it names awaits hydration there: the
/// read it serves can answer from that version as it is. Any other command,
/// and a request that still needs hydration, goes back to the caller.
fn acknowledge_from_published(
    command: AccountWorkerCommand,
    published: Option<&watch::Receiver<Arc<crate::client::read_state::ReadState>>>,
) -> Option<AccountWorkerCommand> {
    let AccountWorkerCommand::HydrateGroups { group_ids, respond } = command else {
        return Some(command);
    };
    match published.map(|published| Arc::clone(&published.borrow())) {
        Some(state) if state.version > 0 && state.awaiting_hydration(&group_ids).is_empty() => {
            let _ = respond.send_from_published(|| {
                Ok(crate::client::read_state::HydrationAck {
                    state,
                    failure: None,
                })
            });
            None
        }
        _ => Some(AccountWorkerCommand::HydrateGroups { group_ids, respond }),
    }
}

pub(super) fn serve_conversation_capture(
    client: &mut AppClient,
    queued: Option<Box<Observation>>,
    group_id: &GroupId,
    query: storage_sqlite::ConversationWindowQuery,
    store_epoch: &[u8],
    observer: Option<std::sync::Weak<super::SendCapture>>,
    respond: ReadReply<Result<CapturedConversation, ConversationWindowError>>,
) {
    if let Some(queued) = queued {
        (*queued).finish(if respond.is_closed() {
            TelemetryOutcome::Cancelled
        } else {
            TelemetryOutcome::Success
        });
    }
    let window = observer.as_ref().and_then(std::sync::Weak::upgrade);
    if respond.is_closed()
        && !window
            .as_ref()
            .is_some_and(|window| window.needs_late_answer(&query))
    {
        return;
    }
    client.register_conversation_capture(observer);
    let capture = client
        .runtime_telemetry
        .as_ref()
        .map(|t| t.observe(RuntimeOp::ConversationCapture));
    let result = capture_conversation(client, group_id, query.clone(), store_epoch);
    if let Some(capture) = capture {
        capture.finish(super::conversation_window::telemetry_outcome(&result));
    }
    if let Err(Ok(late)) = reply(respond, result, client)
        && let Some(window) = window
    {
        window.offer_late_answer(&query, late);
    }
}

fn resolve_and_hydrate_group(
    client: &mut AppClient,
    group_id: &GroupId,
) -> Result<GroupId, AppError> {
    let resolved = client.resolve_group_id(group_id)?;
    client.runtime.ensure_group_hydrated(&resolved)?;
    Ok(resolved)
}

/// Hydrate in request order, stopping at the first error. Publish A, then
/// reply with that version and the error, if any (mdk#3273 PR 4).
fn acknowledge_hydration(
    client: &mut AppClient,
    group_ids: &[GroupId],
    respond: ReadReply<Result<crate::client::read_state::HydrationAck, AppError>>,
) {
    let failure = group_ids
        .iter()
        .find_map(|group_id| resolve_and_hydrate_group(client, group_id).err());
    client.publish_read_state();
    let ack = client
        .published_read_state()
        .map(|state| crate::client::read_state::HydrationAck { state, failure })
        .ok_or(AppError::TransportClosed);
    let _ = respond.send_from_published(|| ack);
}

#[derive(Clone, Copy)]
struct WorkerEvents<'a> {
    events: &'a RuntimeEventSender,
    account_id_hex: &'a str,
    account_label: &'a str,
}

impl<'a> WorkerEvents<'a> {
    fn new(
        events: &'a RuntimeEventSender,
        account_id_hex: &'a str,
        account_label: &'a str,
    ) -> Self {
        Self {
            events,
            account_id_hex,
            account_label,
        }
    }

    fn group(self, client: &AppClient, group_id: &GroupId) {
        publish_app_runtime_group_state_updated(
            Emit::Quiescent(client),
            self.events,
            self.account_id_hex,
            self.account_label,
            group_id,
        );
    }

    fn group_with_projections(self, client: &mut AppClient, group_id: &GroupId) {
        self.publish_client_pending_projection_updates(client);
        self.group(client, group_id);
    }

    fn pending(self, client: &mut AppClient) {
        self.publish_client_pending_projection_updates(client);
        self.applied_summary(client);
    }

    fn failure(self, client: &AppClient, prefix: &str, error: &AppError) {
        self.account_error(
            Emit::Quiescent(client),
            account_error_message(prefix, error),
        );
    }

    fn local_echo(
        self,
        enqueued_at: PerformanceTimer,
        shared: &'a RuntimeSharedServices,
    ) -> impl FnMut(AppProjectionUpdate) + 'a {
        let mut first_projection = true;
        move |update| {
            if first_projection {
                shared.observer.performance().record(
                    AppPerformanceOperation::OutboundMessageLocalProjection,
                    enqueued_at.elapsed(),
                    true,
                );
                first_projection = false;
            }
            publish_app_runtime_projection_update(
                Emit::Unpublished(Unpublished::LocalEcho),
                self.events,
                self.account_id_hex,
                self.account_label,
                update,
            );
        }
    }

    fn summary(self, client: &mut AppClient, summary: &SyncSummary) {
        let Self {
            events,
            account_id_hex,
            account_label,
        } = self;
        if !summary.joined_groups.is_empty() {
            // Immediate command joins, maintenance-driven sibling Welcomes,
            // automatic rejoins, explicit repairs (`summary_with_audit`), and
            // retained projection retries publish `GroupJoined` here; wake
            // `PostJoin` so history collection starts on the next turn unless
            // the caller advances inline (mdk#3265).
            client.post_join_wake_owed = true;
        }
        publish_app_runtime_summary_with_v5_at(
            None,
            client,
            events,
            account_id_hex,
            account_label,
            summary,
        );
    }

    fn publish_client_pending_projection_updates(self, client: &mut AppClient) {
        let Self {
            events,
            account_id_hex,
            account_label,
        } = self;
        let mut publication = RuntimeSummaryPublication::default();
        for update in client.take_pending_projection_updates() {
            publication.record(publish_app_runtime_projection_update(
                Emit::Quiescent(client),
                events,
                account_id_hex,
                account_label,
                update,
            ));
        }
        record_runtime_publication(
            client,
            marmot_forensics::v5::RuntimePublicationCategory::ProjectionUpdate,
            None,
            publication,
        );
        self.account_changes(client);
        for group_id in client.history_recovery.take_recovery_status_updates() {
            self.group(client, &group_id);
        }
        // Welcomes a publish could not deliver ride the same drain, whichever
        // path published them (mdk#2628 3.5a).
        self.welcome_deliveries(client);
        // Superseded own commits ride the same drain: every worker seam that can
        // observe convergence effects already flushes projection updates here.
        for report in client.take_pending_superseded_change_events() {
            let _ = emit(
                Emit::Quiescent(client),
                events,
                MarmotAppEvent::GroupChangeSuperseded {
                    account_id_hex: account_id_hex.to_owned(),
                    account_label: account_label.to_owned(),
                    group_id: report.group_id,
                    commit_id_hex: hex::encode(report.commit_id.as_slice()),
                    kind: report.kind,
                    outcome: report.outcome,
                    reason: report.reason,
                },
            );
        }
    }

    /// Broadcast group events a send applied as a side effect (retained inbound
    /// convergence commits folded before publishing). Called from every worker seam
    /// that can run a send — the command chokepoint, the receive arm's post-join
    /// push retry, the maintenance tick, and startup — so the applied events reach
    /// chat-list/group-state subscribers instead of buffering indefinitely. A no-op
    /// when the buffered summary is empty.
    fn applied_summary(self, client: &mut AppClient) {
        let Self {
            events,
            account_id_hex,
            account_label,
        } = self;
        let summary = client.take_pending_applied_sync_summary();
        self.summary(client, &summary);
        // Startup and reconnect reconcile device-group trust before reaching
        // here, and no account-level seam follows them until the next command.
        publish_device_group_changes(client, events, account_id_hex, account_label);
        publish_sign_in_changes(client, events, account_id_hex, account_label);
    }

    /// Announce account-level changes. A change in the parked recovery set
    /// ("history may be incomplete") is one `HistoryNoticesChanged`, plus
    /// `GroupStateUpdated` for each group whose own notices appeared or
    /// disappeared, so hosts re-read that group's `GroupRecoveryStatus`. Parking,
    /// un-parking by new evidence and dismissal all surface at the next seam that
    /// calls this; each call is one indexed read of the parked set. A change in
    /// what the recovery runner catches up, or in the notices, is one
    /// `RecoveryStatusChanged`, sent first. It also
    /// announces device-group and sign-in changes
    /// ([`publish_device_group_changes`], [`publish_sign_in_changes`]).
    fn account_changes(self, client: &mut AppClient) {
        let Self {
            events,
            account_id_hex,
            account_label,
        } = self;
        // Record queued subscription refusals off relay paths.
        client.record_subscription_refusals();
        publish_device_group_changes(client, events, account_id_hex, account_label);
        publish_sign_in_changes(client, events, account_id_hex, account_label);
        let notice_changes = client.take_history_notice_changes();
        if client.take_recovery_status_changed(notice_changes.is_some()) {
            let _ = emit(
                Emit::Quiescent(client),
                events,
                MarmotAppEvent::RecoveryStatusChanged {
                    account_id_hex: account_id_hex.to_owned(),
                    account_label: account_label.to_owned(),
                },
            );
        }
        let Some(groups) = notice_changes else {
            return;
        };
        let _ = emit(
            Emit::Quiescent(client),
            events,
            MarmotAppEvent::HistoryNoticesChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
        for group_id in groups {
            self.group(client, &group_id);
        }
    }

    /// Broadcast a `WelcomeDeliveryPending` event for each Welcome a publish
    /// queued for re-delivery (mdk#352), so subscribers learn delivery remains
    /// pending without polling the durable queue. This is not non-delivery evidence.
    fn welcome_deliveries(self, client: &mut AppClient) {
        let Self {
            events,
            account_id_hex,
            account_label,
        } = self;
        for pending in client.take_pending_welcome_delivery_events() {
            let Ok(group_id_bytes) = hex::decode(&pending.group_id_hex) else {
                continue;
            };
            let _ = emit(
                Emit::Quiescent(client),
                events,
                MarmotAppEvent::WelcomeDeliveryPending {
                    account_id_hex: account_id_hex.to_owned(),
                    account_label: account_label.to_owned(),
                    group_id: GroupId::new(group_id_bytes),
                    message_id_hex: pending.message_id_hex,
                    recipient_hex: pending.recipient_hex,
                    size_class: pending.size_class,
                },
            );
        }
        // Invite delivery changes ride the same drains (mdk#1706).
        for delivery in client.take_invite_delivery_changes() {
            let _ = emit(
                Emit::Quiescent(client),
                events,
                MarmotAppEvent::InviteDeliveryChanged {
                    account_id_hex: account_id_hex.to_owned(),
                    account_label: account_label.to_owned(),
                    delivery,
                },
            );
        }
    }

    fn account_error(self, at: Emit<'_>, message: String) {
        let Self {
            events,
            account_id_hex,
            account_label,
        } = self;
        let _ = emit(
            at,
            events,
            MarmotAppEvent::AccountError(RuntimeAccountError {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
                message,
            }),
        );
    }

    /// Start the temporary post-join history subscription only after the caller has
    /// published the summary containing `GroupJoined`. This ordering makes the
    /// durable group visible even when relay subscription installation is slow or
    /// fails; the existing maintenance tick retries any obligation still in its
    /// `CatchUp` phase without changing the engine's grace/quiet/jitter policy.
    async fn start_post_join_history_after_visibility(
        self,
        client: &mut AppClient,
        summary: &SyncSummary,
    ) {
        let (live_error, history_error) = client.advance_visible_join(summary).await;
        self.join_errors(Emit::Quiescent(client), live_error, history_error);
    }

    fn join_errors(
        self,
        at: Emit<'_>,
        live_error: Option<AppError>,
        history_error: Option<AppError>,
    ) {
        if let Some(error) = live_error {
            self.account_error(
                at,
                account_error_message("post-join live subscription refresh failed", &error),
            );
        }
        if let Some(error) = history_error {
            self.account_error(
                at,
                account_error_message("post-join maintenance subscription failed", &error),
            );
        }
    }

    async fn catch_up(
        self,
        client: &mut AppClient,
        shared: &RuntimeSharedServices,
        method: &'static str,
        summary: &SyncSummary,
    ) {
        self.summary(client, summary);
        self.publish_client_pending_projection_updates(client);
        self.start_post_join_history_after_visibility(client, summary)
            .await;
        if sync_summary_triggers_audit_tracker_update(summary) {
            shared.schedule_audit_log_tracker_update(method);
        }
    }

    async fn catch_up_failure(
        self,
        client: &mut AppClient,
        shared: &RuntimeSharedServices,
        method: &'static str,
        operation: &str,
        failure: &ClassifiedSyncFailure,
    ) -> AccountCatchUpFailure {
        self.summary_with_audit(client, &failure.partial_summary, shared, method);
        self.start_post_join_history_after_visibility(client, &failure.partial_summary)
            .await;
        let message = account_error_message(operation, &failure.source);
        self.account_error(Emit::Quiescent(client), message.clone());
        AccountCatchUpFailure::new(message, failure.classification())
    }

    fn summary_with_audit(
        self,
        client: &mut AppClient,
        summary: &SyncSummary,
        shared: &RuntimeSharedServices,
        audit_trigger: &'static str,
    ) {
        self.summary(client, summary);
        self.publish_client_pending_projection_updates(client);
        if sync_summary_triggers_audit_tracker_update(summary) {
            shared.schedule_audit_log_tracker_update(audit_trigger);
        }
    }
}

struct AccountWorkerCommandContext<'a> {
    commands: &'a mut WorkerInbox,
    pending: &'a mut VecDeque<QueuedCommand>,
    app: &'a MarmotApp,
    publish: WorkerEvents<'a>,
    shared: &'a RuntimeSharedServices,
    media_http: &'a MediaHttpContext,
    scheduled_convergence: &'a mut ScheduledConvergence,
    /// The account's recovery runner: explicit repair serves its turns while
    /// it waits on it.
    recovery_runner: Option<&'a mut SpawnedRunner>,
    unit: &'a WorkerUnitGauge,
    /// Whether a host sign-in check currently holds its place in the worker,
    /// so `defer_commands_until` preserves the `PARKED_LIMIT` (64) cap on
    /// account-wide commands instead of admitting up to `DEFERRED_COMMAND_LIMIT`.
    sign_in_held: bool,
}

/// Publish what a sign-in check changed, and answer the host check it
/// settled, as the `CheckSignIns` command answered when it ran inline.
fn finish_sign_in_check(
    client: &mut AppClient,
    settled: sign_in_reads::Settled,
    shared: &RuntimeSharedServices,
    publish: WorkerEvents<'_>,
) {
    publish.pending(client);
    publish.account_changes(client);
    if let sign_in_reads::Settled::Answer(respond, result) = settled {
        let permit = shared.observer.product().permit();
        let _ = respond_diagnosed(shared, permit.as_ref(), respond, result, client);
    }
}

// Keep response ownership and error classification outside the large async dispatch
// frame. Inlining the result moves at every arm grows debug poll stacks substantially.
#[inline(never)]
fn respond_diagnosed<T>(
    shared: &RuntimeSharedServices,
    permit: Option<&crate::DiagnosticsPermit>,
    respond: impl WorkerReply<Result<T, AppError>>,
    result: Result<T, AppError>,
    client: &AppClient,
) -> Result<(), Result<T, AppError>> {
    if let Err(error) = &result {
        shared.observer.product().storage_failure(permit, error);
    }
    reply(respond, result, client)
}

/// Reply at a quiescent point: publish A, acquire an L3 shutdown hold for any
/// prepared detached fanout tails, then answer, so a host that awaited the
/// reply reads at least the state it describes (mdk#3273) and an immediate
/// shutdown keeps the relay plane open for secondary relay completion.
fn reply<T>(respond: impl WorkerReply<T>, value: T, client: &AppClient) -> Result<(), T> {
    client.publish_read_state();
    client.hold_prepared_outbound_fanout_tails();
    respond.send_reply(value)
}

/// Reply away from a quiescent point, without publishing A first: a busy
/// refusal, a worker-owned acknowledgement or a cached result while a long
/// unit holds the client, or a test-only answer from a spawned task. The
/// reply describes no write of the unit in progress (mdk#3273 decision 2).
fn answer_off_quiescent<T>(respond: oneshot::Sender<T>, value: T) -> Result<(), T> {
    respond.send(value)
}

/// Commands that arrived while a previous handler held `&mut client` stay in
/// `pending` until that handler returns. The reads that answer from A reach
/// the worker only as a fallback or a hydration request (mdk#3273); here
/// they read the live session.
async fn handle_account_worker_command(
    client: &mut AppClient,
    queued: QueuedCommand,
    context: AccountWorkerCommandContext<'_>,
) {
    if (context.media_http.permits.is_closed()
        || context.media_http.permits.available_permits() == 0)
        && queued.command().needs_media_slot()
    {
        // Only newly received commands reach this gate; parked media keep their order.
        context.pending.push_back(queued);
        return;
    }
    let publish = context.publish;
    let command = queued.take_up();
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    let command = {
        let mut command = command;
        command.read_dispatched();
        command
    };
    if account_worker_command_future(client, command, context).await {
        // One publication seam covers all successful dispatch completions. Early
        // admission failures and cancelled commands retain their previous behavior.
        publish.pending(client);
        publish.account_changes(client);
    }
}

struct CommandDiagnostics<'a> {
    shared: &'a RuntimeSharedServices,
    permit: Option<crate::DiagnosticsPermit>,
}

impl<'a> CommandDiagnostics<'a> {
    fn respond<T>(
        &self,
        respond: impl WorkerReply<Result<T, AppError>>,
        result: Result<T, AppError>,
        client: &AppClient,
    ) {
        let _ = respond_diagnosed(self.shared, self.permit.as_ref(), respond, result, client);
    }

    fn run<T>(
        self,
        client: &'a mut AppClient,
        respond: impl WorkerReply<Result<T, AppError>> + Send + 'a,
        operation: impl FnOnce(&mut AppClient) -> Result<T, AppError> + Send + 'a,
    ) -> Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        crate::client::boxed(move || async move {
            let result = operation(client);
            self.respond(respond, result, client);
            true
        })
    }
}

// Construct only the selected command's async state. The synchronous factory's
// construction frame is gone before polling begins, keeping dispatch overhead
// out of nested engine/publication stacks on 2 MiB runtime threads.
#[inline(never)]
fn account_worker_command_future<'a>(
    client: &'a mut AppClient,
    command: AccountWorkerCommand,
    context: AccountWorkerCommandContext<'a>,
) -> Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
    let AccountWorkerCommandContext {
        commands,
        pending,
        app,
        publish,
        shared,
        media_http,
        scheduled_convergence,
        recovery_runner,
        unit,
        sign_in_held,
    } = context;
    let WorkerEvents {
        events,
        account_id_hex,
        account_label,
    } = publish;
    let diagnostics = CommandDiagnostics {
        shared,
        permit: shared.observer.product().permit(),
    };
    match command {
        // The worker takes a host inbox check before it dispatches a command
        // (`relay_checks`), so no worker path reaches this arm; one that
        // would checks nothing and says so.
        AccountWorkerCommand::CheckRelays { respond } => crate::client::boxed(move || async move {
            let _ = reply(respond, Err(AppError::RelayCheckRunning), client);
            true
        }),
        AccountWorkerCommand::RefreshRelayHealth { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, false, client);
                true
            })
        }
        AccountWorkerCommand::ConnectivityRestored { respond } => {
            crate::client::boxed(move || async move {
                let result = client.note_connectivity_restored().map(|_| ());
                client.wake_disconnected_relays().await;
                scheduled_convergence.wake_after_connectivity_restored();
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::NetworkStartupSettled { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, (), client);
                true
            })
        }
        AccountWorkerCommand::StartupCatchUpResult { outcome, respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, outcome, client);
                true
            })
        }
        AccountWorkerCommand::Drain { respond } => crate::client::boxed(move || async move {
            let _ = reply(respond, (), client);
            true
        }),
        AccountWorkerCommand::RetryRuntimeGroupSubscriptions { respond } => {
            crate::client::boxed(move || async move {
                let pending = match client
                    .retry_pending_runtime_group_subscription_refresh()
                    .await
                {
                    Ok(pending) => pending,
                    Err(error) => {
                        publish.failure(
                            client,
                            "runtime group subscription refresh failed",
                            &error,
                        );
                        true
                    }
                };
                let _ = reply(respond, pending, client);
                true
            })
        }
        #[cfg(test)]
        AccountWorkerCommand::HoldMediaHttp {
            admission,
            started,
            release,
            respond,
        } => crate::client::boxed(move || async move {
            let permit = reserve_media_http(media_http);
            drop(admission);
            spawn_media_http(
                media_http,
                permit,
                async move {
                    let _ = started.send(());
                    release.await.expect("test releases transfer");
                    Ok(Vec::new())
                },
                move |result| MediaHttpCompletion::GroupImage { result, respond },
            );
            false
        }),
        #[cfg(test)]
        AccountWorkerCommand::UnhydratedGroupCount { respond } => {
            crate::client::boxed(move || async move {
                let count = client.runtime.session().unhydrated_group_ids().len();
                let _ = reply(respond, count, client);
                true
            })
        }
        #[cfg(test)]
        AccountWorkerCommand::UnlinkDeviceForTest { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, client.mark_device_unlinked(), client);
                true
            })
        }
        #[cfg(test)]
        AccountWorkerCommand::ReInitForTest { old, new, respond } => {
            crate::client::boxed(move || async move {
                let result = client
                    .app
                    .account_storage(&client.state.label)
                    .and_then(|storage| {
                        client.mark_read_state_groups_dirty([&old, &new]);
                        crate::tests::reinit_continuity::record_reinit(
                            &storage, &old, &new, 0x0020,
                        );
                        client.stitch_reinit_continuity_and_sync().map(drop)
                    });
                let _ = reply(respond, result, client);
                true
            })
        }
        #[cfg(test)]
        AccountWorkerCommand::OverdueComponentRecheckForTest { respond } => {
            crate::client::boxed(move || async move {
                let result = overdue_component_recheck_for_test(client).await;
                let _ = reply(respond, result, client);
                true
            })
        }
        #[cfg(test)]
        AccountWorkerCommand::SubscribeReadStateForTest { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, client.subscribe_read_state(), client);
                true
            })
        }
        // The worker loop answers it from its runner before dispatch.
        #[cfg(test)]
        AccountWorkerCommand::RecoveryRunnerPassForTest { respond, .. } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, None, client);
                true
            })
        }
        AccountWorkerCommand::CatchUp { respond } => crate::client::boxed(move || async move {
            let start_seq = shared.catch_up_sequence.begin_pass();
            let sync_started_at = Instant::now();
            let result = match client.sync_automatically_with_partial_progress().await {
                Ok(summary) => {
                    publish.summary(client, &summary);
                    publish.publish_client_pending_projection_updates(client);
                    if sync_summary_triggers_audit_tracker_update(&summary) {
                        shared.schedule_audit_log_tracker_update("catch_up");
                    }
                    Ok(())
                }
                Err(failure) => {
                    publish.summary_with_audit(
                        client,
                        &failure.partial_summary,
                        shared,
                        "catch_up",
                    );
                    let message = account_error_message("runtime catch-up failed", &failure.source);
                    publish.account_error(Emit::Quiescent(client), message.clone());
                    Err(AccountCatchUpFailure::new(
                        message,
                        failure.classification(),
                    ))
                }
            };
            shared.observer.performance().record_classified_result(
                AppPerformanceOperation::AccountSync,
                sync_started_at.elapsed(),
                result
                    .as_ref()
                    .err()
                    .map(AccountCatchUpFailure::classification),
            );
            let retry_after_response = result.is_ok();
            let _ = reply(respond, AccountCatchUpOutcome { start_seq, result }, client);
            if retry_after_response {
                client
                    .retry_pending_push_registration_shares_best_effort()
                    .await;
            }
            true
        }),
        AccountWorkerCommand::RepairFullHistory { respond } => {
            crate::client::boxed(move || async move {
                let _unit = unit.enter(WorkerUnit::Repair);
                let sync_started_at = Instant::now();
                let published = publish_before_unit(client);
                // Observe cancellation at checkpoint boundaries, never by dropping
                // an in-flight durable ingest or a live engine transaction.
                let cancelled = || respond.is_closed() || shared.lifecycle().is_stopping();
                let repaired = crate::client::boxed(|| {
                    defer_commands_until(
                        published,
                        client.repair_full_history_cancellable(&cancelled, recovery_runner),
                        commands,
                        pending,
                        None,
                        sign_in_held,
                    )
                })
                .await;
                let result = match repaired {
                    Ok(summary) => {
                        publish.summary_with_audit(client, &summary, shared, "repair_full_history");
                        Ok(())
                    }
                    Err(failure) => {
                        publish.summary_with_audit(
                            client,
                            &failure.partial_summary,
                            shared,
                            "repair_full_history",
                        );
                        let message =
                            account_error_message("full-history repair failed", &failure.source);
                        publish.account_error(Emit::Quiescent(client), message.clone());
                        Err(AccountCatchUpFailure::from_sync_failure(message, &failure))
                    }
                };
                shared.observer.performance().record_classified_result(
                    AppPerformanceOperation::AccountSync,
                    sync_started_at.elapsed(),
                    result
                        .as_ref()
                        .err()
                        .map(AccountCatchUpFailure::classification),
                );
                // Repair can rearm a group even when history remains incomplete.
                // Publish those changes before the caller re-reads its status.
                publish.publish_client_pending_projection_updates(client);
                let _ = reply(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::CreateGroup {
            queued_at,
            request,
            mut options,
            respond,
        } => crate::client::boxed(move || async move {
            let create_unit = unit.enter(WorkerUnit::InviteOrCreate);
            let telemetry = shared.observer.performance().clone();
            telemetry.record(
                AppPerformanceOperation::GroupCreateQueueWait,
                queued_at.elapsed(),
                true,
            );
            let (name, members, prepared_image_upload_id) = match *request {
                GroupCreationRequest::Group {
                    name,
                    members,
                    prepared_image_upload_id,
                } => (name, members, prepared_image_upload_id),
                GroupCreationRequest::Direct {
                    peer_account_id_hex,
                } => {
                    match client.reusable_direct_group(&peer_account_id_hex) {
                        Ok(Some(created)) => {
                            if created.chat_list_row.is_some() {
                                publish_created_group(
                                    Emit::Quiescent(client),
                                    events,
                                    account_id_hex,
                                    account_label,
                                    &created,
                                );
                            }
                            publish.publish_client_pending_projection_updates(client);
                            diagnostics.respond(
                                respond,
                                Ok(crate::GroupMemberResult {
                                    operation: Some(created),
                                    member_outcomes: Vec::new(),
                                }),
                                client,
                            );
                            return true;
                        }
                        Err(error) => {
                            publish.publish_client_pending_projection_updates(client);
                            diagnostics.respond(respond, Err(error), client);
                            return true;
                        }
                        Ok(None) => {}
                    }
                    options.initial_admins = vec![peer_account_id_hex.clone()];
                    options.member_resolution = nostr_directory::MemberResolutionPolicy::Atomic;
                    (String::new(), vec![peer_account_id_hex], None)
                }
            };
            let member_refs = members.iter().map(String::as_str).collect::<Vec<_>>();
            let result = match prepared_image_upload_id {
                None => {
                    client
                        .create_group_with_options_and_telemetry(
                            &name,
                            &member_refs,
                            *options,
                            &telemetry,
                        )
                        .await
                }
                Some(upload_id) => {
                    client
                        .create_group_with_prepared_initial_image_and_telemetry(
                            &name,
                            &member_refs,
                            *options,
                            &upload_id,
                            &telemetry,
                        )
                        .await
                }
            };
            let response_handoff_started_at = PerformanceTimer::start();
            let created = result
                .as_ref()
                .is_ok_and(|result| result.operation.is_some());
            // The wave counts before the host hears of the create, by event
            // or reply, so a shutdown begun from either waits for it
            // (mdk#3466 L3).
            let wave_counted = created.then(|| client.count_welcome_wave());
            if let Ok(crate::GroupMemberResult {
                operation: Some(created_group),
                ..
            }) = &result
            {
                publish_created_group(
                    Emit::Quiescent(client),
                    events,
                    account_id_hex,
                    account_label,
                    created_group,
                );
            }
            let response_sent =
                respond_diagnosed(shared, diagnostics.permit.as_ref(), respond, result, client)
                    .is_ok();
            telemetry.record(
                AppPerformanceOperation::GroupCreateResponseHandoff,
                response_handoff_started_at.elapsed(),
                response_sent,
            );
            drop(create_unit);
            if created {
                let _unit = unit.enter(WorkerUnit::WelcomeFanout);
                let published = publish_before_unit(client);
                crate::client::boxed(|| {
                    defer_commands_until(
                        published,
                        async {
                            // The route sync and warm pass run here; the
                            // publishes run beside the writer, and the worker
                            // settles them, the push-share retry after (mdk#3466).
                            // An undelivered Welcome stays owed; the events
                            // report it.
                            let running = client
                                .start_unpublished_welcome_delivery(Some(&telemetry))
                                .await;
                            drop(wave_counted);
                            publish.welcome_deliveries(client);
                            if !running {
                                client
                                    .retry_pending_push_registration_shares_best_effort()
                                    .await;
                            }
                        },
                        commands,
                        pending,
                        None,
                        sign_in_held,
                    )
                })
                .await;
            }
            true
        }),
        AccountWorkerCommand::StagePreparedGroupImage {
            plaintext,
            media_type,
            respond,
        } => crate::client::boxed(move || async move {
            let started_at = PerformanceTimer::start();
            let result = client.stage_prepared_initial_group_image(&plaintext, &media_type);
            shared.observer.performance().record(
                AppPerformanceOperation::GroupCreateImagePreprocess,
                started_at.elapsed(),
                result.is_ok(),
            );
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::UploadPreparedGroupImage {
            admission,
            upload_id,
            server,
            respond,
        } => crate::client::boxed(move || async move {
            match client.prepare_initial_group_image_upload(
                &upload_id,
                server,
                app.allow_loopback_blob_endpoints(),
            ) {
                Ok(PreparedGroupImageUploadStart::Complete(status)) => {
                    let _ = reply(respond, Ok(status), client);
                }
                Ok(PreparedGroupImageUploadStart::Http(http)) => {
                    if let Err(err) = reserve_prepared_group_image_upload(media_http, &upload_id) {
                        diagnostics.respond(respond, Err(err), client);
                        return false;
                    }
                    let permit = reserve_media_http(media_http);
                    let started_at = Instant::now();
                    spawn_media_http(media_http, permit, http.run(), move |result| {
                        MediaHttpCompletion::PreparedGroupImageUpload {
                            upload_id,
                            result,
                            respond,
                            started_at,
                        }
                    });
                }
                Err(err) => {
                    diagnostics.respond(respond, Err(err), client);
                }
            }
            drop(admission);
            true
        }),
        AccountWorkerCommand::PreparedGroupImageStatus { upload_id, respond } => {
            crate::client::boxed(move || async move {
                let result =
                    client
                        .prepared_initial_group_image_status(&upload_id)
                        .map(|mut status| {
                            if prepared_group_image_upload_is_in_flight(media_http, &upload_id) {
                                status.state = crate::AppPreparedGroupImageUploadState::Uploading;
                            }
                            status
                        });
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::PreparedGroupImages { respond } => {
            crate::client::boxed(move || async move {
                let result = client.prepared_initial_group_images().map(|mut statuses| {
                    for status in &mut statuses {
                        if prepared_group_image_upload_is_in_flight(media_http, &status.upload_id) {
                            status.state = crate::AppPreparedGroupImageUploadState::Uploading;
                        }
                    }
                    statuses
                });
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::Members { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                // On-demand promotion (mdk#1161): normally a no-op (the startup
                // pipeline hydrated everything), but if the pipeline aborted on a
                // storage error the leftover groups must still promote on first
                // read instead of surfacing GroupHydrationPending forever.
                let resolved = hydrate_for_read(client, group_id);
                client.members(&resolved)
            })
        }
        AccountWorkerCommand::GroupCoMembers { respond } => {
            diagnostics.run(client, respond, co_members_after_hydration)
        }
        AccountWorkerCommand::MemberIdsPage { group_ids, respond } => {
            crate::client::boxed(move || async move {
                // The page is one worker command, but each requested group keeps
                // the same on-demand promotion and quarantine gate as `Members`.
                diagnostics.respond(
                    respond,
                    member_ids_page_after_hydration(client, &group_ids),
                    client,
                );
                true
            })
        }
        AccountWorkerCommand::CaptureConversation {
            queued,
            group_id,
            query,
            store_epoch,
            observer,
            respond,
        } => crate::client::boxed(move || async move {
            serve_conversation_capture(
                client,
                queued,
                &group_id,
                *query,
                &store_epoch,
                observer,
                respond,
            );
            true
        }),
        AccountWorkerCommand::GroupMlsState { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                // See the Members arm: on-demand promotion for pipeline-abort
                // leftovers.
                let resolved = hydrate_for_read(client, group_id);
                client.group_mls_state(&resolved)
            })
        }
        AccountWorkerCommand::GroupRoster { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                group_roster_after_hydration(client, &group_id)
            })
        }
        AccountWorkerCommand::HydrateGroups { group_ids, respond } => {
            crate::client::boxed(move || async move {
                acknowledge_hydration(client, &group_ids, respond);
                true
            })
        }
        AccountWorkerCommand::EnableGroupDisbanding { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.enable_group_disbanding(&group_id).await;
                if result.is_ok() {
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::AccountDevicesActivation { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                let resolved = hydrate_for_read(client, group_id);
                client.account_devices_activation(&resolved)
            })
        }
        AccountWorkerCommand::EnableAccountDevices { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.enable_account_devices(&group_id).await;
                if result.is_ok() {
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::DisbandGroup { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.disband_group(&group_id).await;
                publish.group(client, &group_id);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::AcknowledgeDisbandFailure { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.acknowledge_disband_failure(&group_id);
                if matches!(result, Ok(true)) {
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::QuarantinedGroups { respond } => {
            diagnostics.run(client, respond, move |client| {
                Ok(client.quarantined_groups())
            })
        }
        AccountWorkerCommand::RetryHydrateQuarantinedGroup { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.retry_hydrate_quarantined_group(&group_id);
                if matches!(result, Ok(true)) {
                    // The group is live again; the engine queued a
                    // `GroupHydrationRecovered` event. Drain it now so
                    // subscribers see the typed recovery event
                    // deterministically at retry time rather than only
                    // when unrelated relay traffic later triggers a
                    // drain (mdk#426). Publish those events plus a
                    // `GroupStateUpdated` so chat-list / projection
                    // consumers refresh and the group leaves the recovery
                    // surface and reappears as a normal chat.
                    match client.drain_pending_session_events().await {
                        Ok(summary) => {
                            publish.summary(client, &summary);
                            publish.publish_client_pending_projection_updates(client);
                        }
                        Err(err) => publish.failure(client, "retry recovery drain failed", &err),
                    }
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::GroupAppComponent {
            group_id,
            component_id,
            respond,
        } => crate::client::boxed(move || async move {
            let result = resolve_and_hydrate_group(client, &group_id)
                .and_then(|resolved| client.group_app_component(&resolved, component_id));
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::UpdateAppComponent {
            group_id,
            component_id,
            data,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_app_component(&group_id, component_id, data)
                .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::UpdateMessageRetention {
            group_id,
            disappearing_message_secs,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_message_retention(&group_id, disappearing_message_secs)
                .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::ReplaceEncryptedMediaBlobEndpoints {
            group_id,
            endpoints,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .replace_encrypted_media_blob_endpoints(&group_id, endpoints)
                .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::UpdateGroupAvatarUrl {
            group_id,
            url,
            dim,
            thumbhash,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_group_avatar_url(&group_id, url, dim, thumbhash)
                .await;
            if result.is_ok() {
                // Drain the kind-1210 row this commit queued, like the
                // sibling UpdateGroupProfile / UpdateGroupImage handlers —
                // otherwise the avatar-changed caption reaches live
                // timeline subscribers only on the next snapshot reload.
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::SafeExportSecret {
            group_id,
            component_id,
            respond,
        } => diagnostics.run(client, respond, move |client| {
            client.safe_export_secret(&group_id, component_id)
        }),
        AccountWorkerCommand::ExporterSecret {
            group_id,
            label,
            length,
            respond,
        } => diagnostics.run(client, respond, move |client| {
            client.exporter_secret(&group_id, &label, length)
        }),
        AccountWorkerCommand::InviteMembers {
            group_id,
            members,
            initial_admins,
            member_resolution,
            respond,
        } => invite_members_worker_future(
            client,
            group_id,
            members,
            initial_admins,
            member_resolution,
            InviteMembersWorkerArgs {
                unit,
                shared,
                publish,
                storage_permit: diagnostics.permit,
                commands,
                pending,
                sign_in_held,
                allow_durable_plan: false,
            },
            move |client, shared, storage_permit, outcome| {
                let _ = respond_diagnosed(
                    shared,
                    storage_permit,
                    respond,
                    outcome.map(|o| o.result),
                    client,
                );
            },
        ),
        AccountWorkerCommand::InviteMembersWithPlan {
            group_id,
            members,
            initial_admins,
            member_resolution,
            respond,
        } => invite_members_worker_future(
            client,
            group_id,
            members,
            initial_admins,
            member_resolution,
            InviteMembersWorkerArgs {
                unit,
                shared,
                publish,
                storage_permit: diagnostics.permit,
                commands,
                pending,
                sign_in_held,
                allow_durable_plan: true,
            },
            move |client, shared, storage_permit, outcome| {
                let _ = respond_diagnosed(shared, storage_permit, respond, outcome, client);
            },
        ),
        AccountWorkerCommand::RemoveMembers {
            group_id,
            members,
            respond,
        } => crate::client::boxed(move || async move {
            let result = async {
                let member_refs = members.iter().map(String::as_str).collect::<Vec<_>>();
                client.remove_members(&group_id, &member_refs).await
            }
            .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::LeaveGroup { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.leave_group(&group_id).await;
                // Drain the kind-1210 "member left" row this commit queued. Sibling
                // mutators (invite/remove/profile) already flush
                // `pending_projection_updates`; without this the live timeline stays
                // stale until some later unrelated command emits the row mis-timed.
                publish.publish_client_pending_projection_updates(client);
                // Published regardless of outcome. The engine records the durable
                // leave request before it publishes, so a leave that failed at the
                // relay still changed what subscribers should render: the group is
                // now pending-leave even though `self_membership` is still `Member`.
                // Without this, a failed leave leaves the flag invisible until some
                // unrelated refresh. A no-op re-read is cheap — `subscribe_chat_list`
                // fingerprint-dedupes it away when nothing actually changed.
                publish.group(client, &group_id);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::CancelLeave { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.cancel_leave(&group_id);
                if result.is_ok() {
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::DismissReInitSuccessorNotice { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.dismiss_reinit_successor_notice(&group_id);
                if result.is_ok() {
                    publish.group(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::LeaveGroupForSignOut { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.leave_group_for_sign_out(&group_id).await;
                // As `LeaveGroup`: drain the queued "member left" row and
                // re-render the chat whatever the outcome.
                publish.group_with_projections(client, &group_id);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::ForgetGroupLocal { group_id, respond } => {
            crate::client::boxed(move || async move {
                #[cfg(test)]
                let taken = Instant::now();
                let resolved = crate::runtime::run_blocking_in_place(|| {
                    client.resolve_group_id(&group_id).unwrap_or(group_id)
                });
                #[cfg(test)]
                let result = isolation_tests::forget(shared, client, &resolved, taken).await;
                #[cfg(not(test))]
                let result = client.forget_group_local(&resolved).await;
                if result.is_ok() {
                    scheduled_convergence.note_success(&resolved);
                }
                if matches!(result, Ok(true)) {
                    publish.group(client, &resolved);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::DeleteGroupLocal { group_id, respond } => {
            crate::client::boxed(move || async move {
                let resolved = client.resolve_group_id(&group_id).unwrap_or(group_id);
                let result = client.delete_group_local(&resolved).await;
                if matches!(result, Ok(true)) {
                    publish.group(client, &resolved);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::GroupRecoveryStatus { group_id, respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(
                    respond,
                    group_recovery_after_hydration(client, &group_id),
                    client,
                );
                true
            })
        }
        AccountWorkerCommand::HistoryNotices { respond } => {
            diagnostics.run(client, respond, move |client| client.history_notices())
        }
        AccountWorkerCommand::AccountRecoveryStatus { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.account_recovery_status()
            })
        }
        AccountWorkerCommand::LinkedDevices { respond } => {
            diagnostics.run(client, respond, AppClient::linked_devices)
        }
        AccountWorkerCommand::ChatHistoryImports { respond } => {
            diagnostics.run(client, respond, move |client| client.chat_history_imports())
        }
        AccountWorkerCommand::KeyPackageRefreshOverdue { respond } => {
            diagnostics.run(client, respond, AppClient::key_package_refresh_overdue)
        }
        AccountWorkerCommand::UnrecognizedSignIns { respond } => {
            diagnostics.run(client, respond, AppClient::unrecognized_sign_ins)
        }
        AccountWorkerCommand::AnswerSignIn {
            slot_id_hex,
            response,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.answer_sign_in(&slot_id_hex, response).await;
            // Announce the answer before the caller re-reads the list.
            publish.account_changes(client);
            diagnostics.respond(respond, result, client);
            true
        }),
        // The worker answers a host check through its sign-in reads before it
        // dispatches a command (`sign_in_reads`), so no worker path reaches
        // this arm; it keeps today's inline check for any that would.
        AccountWorkerCommand::CheckSignIns { respond } => {
            crate::client::boxed(move || async move {
                let result = client.check_sign_ins_now().await;
                publish.account_changes(client);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::StartFresh { respond } => crate::client::boxed(move || async move {
            let result = client.start_fresh();
            publish.account_changes(client);
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::StartedFresh { respond } => {
            diagnostics.run(client, respond, move |client| client.started_fresh())
        }
        AccountWorkerCommand::CompromiseWarning { respond } => {
            crate::client::boxed(move || async move {
                let result = client.compromise_warning();
                // A read that gathered announces what it found.
                publish.account_changes(client);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::DismissCompromiseWarning { respond } => {
            crate::client::boxed(move || async move {
                let result = client.dismiss_compromise_warning();
                publish.account_changes(client);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::PeerPqKeyAlerts { respond } => {
            diagnostics.run(client, respond, move |client| client.peer_pq_key_alerts())
        }
        AccountWorkerCommand::ConfirmPeerPqKey {
            account_id_hex: peer,
            observed_pq_key_hash_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.confirm_peer_pq_key(&peer, observed_pq_key_hash_hex.as_deref());
            publish.account_changes(client);
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::DismissPeerPqKeyAlert {
            account_id_hex: peer,
            observed_pq_key_hash_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let result =
                client.dismiss_peer_pq_key_alert(&peer, observed_pq_key_hash_hex.as_deref());
            publish.account_changes(client);
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::RenameLinkedDevice {
            slot_id_hex,
            label,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.rename_linked_device(&slot_id_hex, &label).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::UpdateLinkedDeviceSettings {
            slot_id_hex,
            add_to_all_chats,
            bring_history,
            keep_while_inactive,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_linked_device_settings(
                    &slot_id_hex,
                    add_to_all_chats,
                    bring_history,
                    keep_while_inactive,
                )
                .await;
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::RemoveLinkedDevice {
            slot_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.remove_linked_device(&slot_id_hex).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::SignOutThroughSiblingsStep { respond } => {
            crate::client::boxed(move || async move {
                let result = client.sign_out_through_siblings_step().await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::SignOutAdminLeave { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.sign_out_admin_leave(&group_id)
            })
        }
        AccountWorkerCommand::RemovedDeviceLeftoverChats { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.removed_device_leftover_chats()
            })
        }
        AccountWorkerCommand::ChatsClosedToLinkedDevices { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.chats_closed_to_linked_devices()
            })
        }
        AccountWorkerCommand::DeviceSecurityStatus { respond } => {
            diagnostics.run(client, respond, AppClient::device_security_status)
        }
        AccountWorkerCommand::BeginRecoveryWords { respond } => {
            diagnostics.run(client, respond, AppClient::begin_recovery_words)
        }
        AccountWorkerCommand::ConfirmRecoveryWords { answers, respond } => {
            crate::client::boxed(move || async move {
                let result = client.confirm_recovery_words(&answers).await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::CancelRecoveryWords { respond } => {
            crate::client::boxed(move || async move {
                client.cancel_recovery_words();
                diagnostics.respond(respond, Ok(()), client);
                true
            })
        }
        AccountWorkerCommand::TurnOffBackups { respond } => {
            crate::client::boxed(move || async move {
                let result = client.turn_off_backups().await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::RunDueBackupPass { respond } => {
            crate::client::boxed(move || async move {
                if !respond.is_closed() {
                    dispatch_backup_pass(client, media_http);
                    let completion = media_http
                        .history_blobs
                        .backup
                        .lock()
                        .unwrap()
                        .as_ref()
                        .map(watch::Sender::subscribe);
                    let _ = reply(respond, Ok(completion), client);
                }
                true
            })
        }
        AccountWorkerCommand::BeginBackupRestore { words, respond } => {
            crate::client::boxed(move || async move {
                if !respond.is_closed() {
                    let result = client.begin_backup_restore(words);
                    let operation = result.as_ref().ok().and_then(|status| status.operation);
                    let delivered = respond_diagnosed(
                        shared,
                        diagnostics.permit.as_ref(),
                        respond,
                        result,
                        client,
                    );
                    if delivered.is_ok() && operation.is_some() {
                        dispatch_backup_restore(client, media_http);
                    } else if let Some(operation) = operation {
                        client.cancel_backup_restore(operation);
                    }
                }
                true
            })
        }
        AccountWorkerCommand::CancelBackupRestore { operation, respond } => {
            crate::client::boxed(move || async move {
                let result = client.cancel_backup_restore(operation);
                diagnostics.respond(respond, Ok(result), client);
                true
            })
        }
        AccountWorkerCommand::BackupRestoreStatus { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, Ok(client.backup_restore_status()), client);
                true
            })
        }
        AccountWorkerCommand::WatchBackupRestore { respond } => {
            crate::client::boxed(move || async move {
                let _ = reply(respond, Ok(client.watch_backup_restore()), client);
                true
            })
        }
        AccountWorkerCommand::HistoryImportProvenance {
            group_id,
            event_id,
            respond,
        } => diagnostics.run(client, respond, move |client| {
            client.history_import_provenance(&group_id, &event_id)
        }),
        AccountWorkerCommand::BackupHistoryAvailability { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.backup_history_availability(&group_id)
            })
        }
        AccountWorkerCommand::BackupSettings { respond } => {
            diagnostics.run(client, respond, move |client| client.backup_settings())
        }
        AccountWorkerCommand::AcknowledgeGroupCatchingUp { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.acknowledge_group_catching_up(&group_id)
            })
        }
        AccountWorkerCommand::AcknowledgeGroupCommitUndelivered { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.acknowledge_group_commit_undelivered(&group_id)
            })
        }
        AccountWorkerCommand::GroupCommitDelivery { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.group_commit_delivery(&group_id)
            })
        }
        AccountWorkerCommand::GroupChangesNotDelivered { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                // The records answer only for a live group. See the Members
                // arm: on-demand promotion for pipeline-abort leftovers.
                let resolved = hydrate_for_read(client, group_id);
                client.group_changes_not_delivered(&resolved)
            })
        }
        AccountWorkerCommand::GroupPendingCommit { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                // See the Members arm: on-demand promotion for pipeline-abort
                // leftovers.
                let resolved = hydrate_for_read(client, group_id);
                client.group_pending_commit(&resolved)
            })
        }
        AccountWorkerCommand::AcknowledgeChangeNotDelivered {
            group_id,
            commit_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let resolved = hydrate_for_read(client, group_id);
            diagnostics.respond(
                respond,
                client.acknowledge_change_not_delivered(&resolved, &commit_id_hex),
                client,
            );
            true
        }),
        AccountWorkerCommand::DismissHistoryNotice { notice_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.dismiss_history_notice(&notice_id);
                // Announce the removal before the caller re-reads anything.
                publish.account_changes(client);
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::ConfirmGroupRejoin {
            welcome_id,
            token,
            respond,
        } => crate::client::boxed(move || async move {
            let result = match client
                .prepare_confirm_group_rejoin_step(&welcome_id, &token)
                .await
            {
                Ok(crate::client::ConfirmRejoinStep::Immediate(result)) => result,
                Ok(crate::client::ConfirmRejoinStep::NeedsFetch(fetch)) => {
                    if let Ok(permit) = media_http.permits.clone().try_acquire_owned() {
                        spawn_media_http(
                            media_http,
                            permit,
                            fetch.run(),
                            move |(state, result)| MediaHttpCompletion::ConfirmRejoinFetch {
                                state,
                                result,
                                respond,
                            },
                        );
                    } else {
                        media_http
                            .pending_confirm_rejoins
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push_back(PendingConfirmRejoinTask { fetch, respond });
                    }
                    return true;
                }
                Err(err) => Err(err),
            };
            publish.pending(client);
            let _ = reply(respond, result, client);
            true
        }),
        AccountWorkerCommand::DeclineGroupRejoin {
            welcome_id,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.decline_group_rejoin(&welcome_id);
            publish.publish_client_pending_projection_updates(client);
            let _ = reply(respond, result, client);
            true
        }),
        AccountWorkerCommand::PendingExternalTreeInvites { respond } => {
            crate::client::boxed(move || async move {
                let result = client.pending_external_tree_invites();
                publish_device_group_changes(client, events, account_id_hex, account_label);
                let _ = reply(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::AcceptExternalTreeInvite {
            delivery_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let result = match client
                .prepare_accept_external_tree_invite_step(&delivery_id_hex)
                .await
            {
                Ok(crate::client::AcceptExternalTreeInviteStep::Immediate(result)) => result,
                Ok(crate::client::AcceptExternalTreeInviteStep::NeedsFetch(fetch)) => {
                    if let Ok(permit) = media_http.permits.clone().try_acquire_owned() {
                        spawn_media_http(
                            media_http,
                            permit,
                            fetch.run(),
                            move |(state, result)| {
                                MediaHttpCompletion::AcceptExternalTreeInviteFetch {
                                    state,
                                    result,
                                    respond,
                                }
                            },
                        );
                    } else {
                        media_http
                            .pending_accept_external_tree_invites
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push_back(PendingAcceptExternalTreeInviteTask { fetch, respond });
                    }
                    return true;
                }
                Err(err) => Err(err),
            };
            publish.pending(client);
            publish_device_group_changes(client, events, account_id_hex, account_label);
            let _ = reply(respond, result, client);
            true
        }),
        AccountWorkerCommand::DeclineExternalTreeInvite {
            delivery_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let mut cancelled = Vec::new();
            {
                let mut queue = media_http
                    .pending_accept_external_tree_invites
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let mut i = 0;
                while i < queue.len() {
                    if queue[i].fetch.delivery_id_hex() == delivery_id_hex {
                        if let Some(task) = queue.remove(i) {
                            cancelled.push(task);
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            for task in cancelled {
                client.cancel_queued_accept_external_tree_invite(task.fetch);
                let _ = reply(
                    task.respond,
                    Ok(crate::ExternalTreeInviteAcceptOutcome::AlreadyProcessed),
                    client,
                );
            }
            let result = client.decline_external_tree_invite(&delivery_id_hex).await;
            publish_device_group_changes(client, events, account_id_hex, account_label);
            let _ = reply(respond, result, client);
            true
        }),
        AccountWorkerCommand::AcceptGroupInvite { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.accept_group_invite(&group_id);
                if result.is_ok() {
                    publish.group(client, &group_id);
                }
                let retry_after_response = result.is_ok();
                diagnostics.respond(respond, result, client);
                if retry_after_response {
                    client
                        .retry_pending_push_registration_shares_best_effort()
                        .await;
                }
                true
            })
        }
        AccountWorkerCommand::DeclineGroupInvite { group_id, respond } => {
            crate::client::boxed(move || async move {
                // Declining leaves the group, which cannot be undone. A requester
                // that stopped waiting (for example after the worker response
                // deadline) reports the outcome as unknown and may have decided to
                // accept since; running its queued decline now would leave a group
                // the account meant to keep.
                if respond.is_closed() {
                    return true;
                }
                let result = client.decline_group_invite(&group_id).await;
                if result.is_ok() {
                    publish.group_with_projections(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::SetGroupArchived {
            group_id,
            archived,
            respond,
        } => crate::client::boxed(move || async move {
            // The archive projection events (ArchiveChanged chat-list
            // update + GroupStateUpdated) are published by the single
            // caller `MarmotAppRuntime::set_group_archived` after this
            // command returns. Emitting `GroupStateUpdated` here too
            // would race ahead of the ArchiveChanged trigger and get
            // fingerprint-deduped by `subscribe_chat_list`, so
            // subscribers would see a generic state change instead of
            // the archive-specific trigger. Keep this worker handler
            // limited to mutating the authoritative in-memory state.
            let result = client.set_group_archived(&group_id, archived);
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::PromoteAdmin {
            group_id,
            member_ref,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.promote_admin(&group_id, &member_ref).await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::DemoteAdmin {
            group_id,
            member_ref,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.demote_admin(&group_id, &member_ref).await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::SelfDemoteAdmin { group_id, respond } => {
            crate::client::boxed(move || async move {
                let result = client.self_demote_admin(&group_id).await;
                if result.is_ok() {
                    publish.group_with_projections(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::UpdateGroupProfile {
            group_id,
            name,
            description,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_group_profile(&group_id, name.as_deref(), description.as_deref())
                .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::UpdateGroupImage {
            group_id,
            plaintext,
            media_type,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .update_group_image(&group_id, plaintext, &media_type)
                .await;
            if result.is_ok() {
                publish.group_with_projections(client, &group_id);
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::DownloadGroupImage {
            admission,
            group_id,
            respond,
        } => crate::client::boxed(move || async move {
            let permit = reserve_media_http(media_http);
            drop(admission);
            match client.prepare_group_image_download(&group_id).await {
                Ok(http) => spawn_media_http(media_http, permit, http.run(), move |result| {
                    MediaHttpCompletion::GroupImage { result, respond }
                }),
                Err(err) => {
                    diagnostics.respond(respond, Err(err), client);
                }
            }
            true
        }),
        AccountWorkerCommand::SendMessageDraft {
            enqueued_at,
            queued,
            group_id,
            revision,
            attachments,
            respond,
        } => crate::client::boxed(move || async move {
            let _unit = unit.enter(WorkerUnit::Send);
            if let Some(queued) = queued {
                (*queued).finish(TelemetryOutcome::Success);
            }
            let telemetry = shared.observer.performance().clone();
            let execution = telemetry.observe(RuntimeOp::SendExecution);
            let send_started_at = PerformanceTimer::start();
            telemetry.record(
                AppPerformanceOperation::OutboundMessageQueueWait,
                enqueued_at.elapsed(),
                true,
            );
            client.send_telemetry = Some(telemetry.clone());
            let result = client
                .send_message_draft_with_local_projection(
                    &group_id,
                    *revision,
                    attachments,
                    publish.local_echo(enqueued_at, shared),
                )
                .await;
            client.send_telemetry = None;
            execution.finish_app(&result);
            telemetry.record(
                AppPerformanceOperation::OutboundMessageSend,
                send_started_at.elapsed(),
                result.is_ok(),
            );
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::SendMessage {
            enqueued_at,
            queued,
            group_id,
            payload,
            respond,
        } => crate::client::boxed(move || async move {
            let _unit = unit.enter(WorkerUnit::Send);
            send_message_on_worker(
                client,
                enqueued_at,
                queued,
                group_id,
                payload,
                respond,
                publish,
                shared,
                diagnostics.permit,
            )
            .await;
            true
        }),
        AccountWorkerCommand::SendAppEvent {
            enqueued_at,
            group_id,
            intent,
            respond,
        } => crate::client::boxed(move || async move {
            let _unit = unit.enter(WorkerUnit::Send);
            let send_started_at = PerformanceTimer::start();
            shared.observer.performance().record(
                AppPerformanceOperation::OutboundMessageQueueWait,
                enqueued_at.elapsed(),
                true,
            );
            client.send_telemetry = Some(shared.observer.performance().clone());
            let result = match *intent {
                AppMessageIntent::Reaction {
                    target_message_id,
                    emoji,
                    tags,
                    attachments,
                } => {
                    client
                        .react_to_message_with_local_projection(
                            &group_id,
                            &target_message_id,
                            &emoji,
                            tags,
                            attachments,
                            publish.local_echo(enqueued_at, shared),
                        )
                        .await
                }
                intent => client
                    .send_app_event_with_local_projection(
                        &group_id,
                        intent,
                        publish.local_echo(enqueued_at, shared),
                    )
                    .await
                    .map(|(_event, summary)| summary),
            };
            client.send_telemetry = None;
            shared.observer.performance().record(
                AppPerformanceOperation::OutboundMessageSend,
                send_started_at.elapsed(),
                result.is_ok(),
            );
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::BuildMediaImetaTag {
            group_id,
            reference,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.build_media_imeta_tag(&group_id, &reference).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::UploadMedia {
            admission,
            group_id,
            request,
            respond,
        } => crate::client::boxed(move || async move {
            let started_at = Instant::now();
            let permit = reserve_media_http(media_http);
            drop(admission);
            match client
                .prepare_encrypted_media_upload_payload(&group_id, *request)
                .await
            {
                Ok((http, finish)) => spawn_media_http(
                    media_http,
                    permit,
                    http.with_tasks(media_http.tasks.clone()).run(),
                    move |result| MediaHttpCompletion::Upload {
                        finish,
                        result: result.map(|(result, uploads)| (result, Box::new(uploads))),
                        respond,
                        started_at,
                    },
                ),
                Err(err) => {
                    shared.observer.performance().record(
                        AppPerformanceOperation::MediaUpload,
                        started_at.elapsed(),
                        false,
                    );
                    diagnostics.respond(respond, Err(err), client);
                }
            }
            true
        }),
        AccountWorkerCommand::DownloadMedia {
            admission,
            group_id,
            message_id_hex,
            reference,
            enqueued_at,
            respond,
        } => crate::client::boxed(move || async move {
            let telemetry = shared.observer.performance().clone();
            telemetry.record(
                AppPerformanceOperation::MediaDownloadQueueWait,
                enqueued_at.elapsed(),
                true,
            );
            let permit = reserve_media_http(media_http);
            drop(admission);
            let preparation_started = PerformanceTimer::start();
            // The block list is read after preparation's awaits, right
            // before the transfer starts (mdk#4230).
            let prepared = match client
                .prepare_encrypted_media_download(&group_id, (*reference).clone())
                .await
            {
                Ok(http) => client
                    .ensure_media_author_not_blocked(
                        &group_id,
                        message_id_hex.as_deref(),
                        &reference,
                    )
                    .map(|()| http),
                Err(err) => Err(err),
            };
            match prepared {
                Ok(http) => {
                    telemetry.record(
                        AppPerformanceOperation::MediaDownloadPreparation,
                        preparation_started.elapsed(),
                        true,
                    );
                    spawn_media_http(
                        media_http,
                        permit,
                        http.run(Some(telemetry)),
                        move |result| MediaHttpCompletion::Download {
                            result,
                            respond,
                            started_at: enqueued_at,
                        },
                    )
                }
                Err(err) => {
                    telemetry.record(
                        AppPerformanceOperation::MediaDownloadPreparation,
                        preparation_started.elapsed(),
                        false,
                    );
                    telemetry.record(
                        AppPerformanceOperation::MediaDownload,
                        enqueued_at.elapsed(),
                        false,
                    );
                    diagnostics.respond(respond, Err(err), client);
                }
            }
            true
        }),
        AccountWorkerCommand::SecureDeleteExpiredPlaintext { group_id, respond } => diagnostics
            .run(client, respond, move |client| {
                client.secure_delete_expired_plaintext_for_group(&group_id)
            }),
        AccountWorkerCommand::DiscardFailedSend {
            group_id,
            message_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            // The discard holds the client while it reports its update, so
            // the update waits for the call to return and goes out at that
            // quiescent point, before the reply.
            let mut updates = Vec::new();
            let result = client.discard_failed_send_with_local_projection(
                &group_id,
                &message_id_hex,
                |update| updates.push(update),
            );
            for update in updates {
                publish_app_runtime_projection_update(
                    Emit::Quiescent(client),
                    events,
                    account_id_hex,
                    account_label,
                    update,
                );
            }
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::SweepExpiredRetention { now_ms, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.sweep_expired_retention(now_ms)
            })
        }
        AccountWorkerCommand::NextRetentionSweepDue { now_ms, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.next_retention_sweep_due(now_ms)
            })
        }
        AccountWorkerCommand::RetryGroupConvergence { group_id, respond } => {
            crate::client::boxed(move || async move {
                let _unit = unit.enter(WorkerUnit::Convergence);
                let result = client.retry_group_convergence(&group_id).await;
                if result.is_ok() {
                    publish.group_with_projections(client, &group_id);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::PendingWelcomeDeliveries { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.pending_welcome_deliveries()
            })
        }
        AccountWorkerCommand::InviteDeliveries { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.invite_deliveries(group_id.as_ref())
            })
        }
        AccountWorkerCommand::InvitePlans { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.invite_plans(group_id.as_ref())
            })
        }
        AccountWorkerCommand::InvitePlan { plan_id, respond } => {
            diagnostics.run(client, respond, move |client| client.invite_plan(&plan_id))
        }
        AccountWorkerCommand::ExpiredInvitations { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.expired_invitations(group_id.as_ref())
            })
        }
        AccountWorkerCommand::DismissExpiredInvitation {
            custody_id,
            respond,
        } => diagnostics.run(client, respond, move |client| {
            client.dismiss_expired_invitation(&custody_id)
        }),
        AccountWorkerCommand::RedeliverWelcome {
            message_id_hex,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.redeliver_welcome(&message_id_hex).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::DeviceLink { op, respond } => {
            crate::client::boxed(move || async move {
                let result = client
                    .device_link_live(
                        op,
                        Some(&mut |client| {
                            publish_device_link_activity_change(
                                client,
                                events,
                                account_id_hex,
                                account_label,
                            );
                        }),
                    )
                    .await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::PublishKeyPackage { respond } => {
            crate::client::boxed(move || async move {
                let result = async {
                    let key_package = client.publish_key_package().await?;
                    Ok(key_package.bytes().len())
                }
                .await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::PublishSetupKeyPackage { respond } => {
            crate::client::boxed(move || async move {
                let started_at = PerformanceTimer::start();
                let result = crate::client::boxed(|| async {
                    let key_package = client.publish_setup_key_package().await?;
                    Ok::<_, AppError>(key_package.bytes().len())
                })
                .await;
                shared.observer.performance().record(
                    AppPerformanceOperation::AccountInitialKeyPackagePublish,
                    started_at.elapsed(),
                    result.is_ok(),
                );
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::RotateKeyPackage { respond } => {
            crate::client::boxed(move || async move {
                let result = async {
                    let key_package = client.rotate_key_package().await?;
                    Ok(key_package.bytes().len())
                }
                .await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::WithdrawKeyPackageSlot { respond } => {
            crate::client::boxed(move || async move {
                let result = client.withdraw_key_package_slot().await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::KeyPackageMaintenanceStatus { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.key_package_maintenance_status()
            })
        }
        AccountWorkerCommand::DurablyOwnedKeyPackages { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.durably_owned_key_packages()
            })
        }
        AccountWorkerCommand::MaintenanceStatus { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.maintenance_status(&group_id)
            })
        }
        AccountWorkerCommand::ScheduleManualSelfUpdate { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.schedule_manual_self_update(&group_id)
            })
        }
        AccountWorkerCommand::ReconnectRelay {
            canonical_url,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.reconnect_relay(canonical_url).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::PeriodicMaintenancePolicy { respond } => {
            diagnostics.run(client, respond, move |client| {
                client.periodic_maintenance_policy()
            })
        }
        AccountWorkerCommand::SetPeriodicMaintenancePolicy { policy, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.set_periodic_maintenance_policy(policy)
            })
        }
        AccountWorkerCommand::PauseMaintenance { respond } => {
            crate::client::boxed(move || async move {
                client.pause_maintenance();
                let _ = reply(respond, Ok(()), client);
                true
            })
        }
        AccountWorkerCommand::ResumeMaintenance { respond } => {
            crate::client::boxed(move || async move {
                client.resume_maintenance();
                let _ = reply(respond, Ok(()), client);
                true
            })
        }
        AccountWorkerCommand::RunDueMaintenance { respond } => {
            crate::client::boxed(move || async move {
                let result = client.run_due_maintenance().await;
                publish_settled_invitations(client, events, account_id_hex, account_label);
                if result.is_ok() {
                    publish.publish_client_pending_projection_updates(client);
                    // A host that drives maintenance itself starts the history
                    // blobs it made due, as the periodic pass does.
                    dispatch_history_blobs(client, media_http);
                }
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::SharePushRegistration { respond } => {
            crate::client::boxed(move || async move {
                let result = client.share_push_registration().await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::SetPushServerKemPublicKey {
            server_pubkey_hex,
            server_kem_pk,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .set_push_server_kem_public_key(&server_pubkey_hex, &server_kem_pk)
                .await;
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::UpsertPushRegistrationV2 {
            platform,
            raw_token,
            server_pubkey_hex,
            server_kem_pk,
            relay_hint,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client
                .upsert_and_share_push_registration_v2(
                    platform,
                    &raw_token,
                    &server_pubkey_hex,
                    server_kem_pk.as_deref(),
                    relay_hint,
                )
                .await;
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::ClearPushRegistration { respond } => {
            crate::client::boxed(move || async move {
                let result = client.clear_and_share_push_registration().await;
                diagnostics.respond(respond, result, client);
                true
            })
        }
        AccountWorkerCommand::SetNativePushEnabled { enabled, respond } => {
            crate::client::boxed(move || async move {
                let result = client
                    .app
                    .set_native_push_enabled(&client.state.label, enabled);
                let should_retry = result.is_ok();
                diagnostics.respond(respond, result, client);
                if should_retry {
                    client
                        .retry_pending_push_registration_shares_best_effort()
                        .await;
                }
                true
            })
        }
        AccountWorkerCommand::RemovePushRegistration {
            registration,
            respond,
        } => crate::client::boxed(move || async move {
            let result = client.remove_push_registration(*registration).await;
            diagnostics.respond(respond, result, client);
            true
        }),
        AccountWorkerCommand::GroupPushDebugInfo { group_id, respond } => {
            diagnostics.run(client, respond, move |client| {
                // See the Members arm: on-demand promotion for pipeline-abort
                // leftovers.
                let resolved = hydrate_for_read(client, group_id);
                client.group_push_debug_info(&resolved)
            })
        }
        AccountWorkerCommand::RetryPushRegistration { respond } => {
            crate::client::boxed(move || async move {
                let pending = client
                    .retry_pending_push_registration_shares_best_effort()
                    .await;
                let _ = reply(respond, pending, client);
                true
            })
        }
        AccountWorkerCommand::DeleteAuditLog { path, respond } => {
            diagnostics.run(client, respond, move |client| {
                client.rotate_audit_log_if_active(&path)
            })
        }
        AccountWorkerCommand::ApplyAuditLogSetting { respond } => {
            crate::client::boxed(move || async move {
                let result = client.app.audit_log_settings().map(|settings| {
                    if marmot_forensics::ForensicRecorder::is_enabled(&client.audit)
                        != settings.enabled
                    {
                        client.set_audit_recording(settings.enabled);
                    }
                });
                let _ = reply(respond, result, client);
                true
            })
        }
    }
}

fn hydrate_for_read(client: &mut AppClient, group_id: GroupId) -> GroupId {
    let resolved = client.resolve_group_id(&group_id).unwrap_or(group_id);
    let _ = client.runtime.ensure_group_hydrated(&resolved);
    resolved
}

fn group_recovery_after_hydration(
    client: &mut AppClient,
    group_id: &GroupId,
) -> Result<crate::GroupRecoveryStatus, AppError> {
    let resolved = resolve_and_hydrate_group(client, group_id)?;
    client.group_recovery_status(&resolved)
}

fn wake_owed_submission(
    commands: &mut WorkerInbox,
    pending: &mut VecDeque<QueuedCommand>,
    due: &mut bool,
    retry_at: &mut TokioInstant,
) {
    commands.owe_submission_turn(pending);
    // A yielding pass must not shorten the ordinary drain's backoff.
    if !*due {
        *due = true;
        *retry_at = TokioInstant::now();
    }
}

fn local_submission_pending(
    app: &MarmotApp,
    account_label: &str,
    gate: &tokio::sync::Mutex<()>,
) -> Result<bool, Duration> {
    let _admission = gate.try_lock().map_err(|_| Duration::from_millis(100))?;
    let submission = app
        .account_storage(account_label)
        .and_then(|storage| {
            storage
                .app_storage()
                .next_local_submission()
                .map_err(Into::into)
        })
        .map_err(|_| schedule::RETRY_WHILE_OWED)?;
    Ok(submission.is_some())
}

/// Observe committed same-account work before waiting on its coalesced signal.
/// The receiver is created before this future's first queue check, so an admission
/// racing the check cannot be lost. Other accounts' wakes do not preempt this owner.
async fn wait_for_local_submission_or_shutdown(
    app: MarmotApp,
    account_label: String,
    admission_gate: Arc<tokio::sync::Mutex<()>>,
    mut wakeups: watch::Receiver<()>,
    mut stopping: watch::Receiver<bool>,
) {
    loop {
        if *stopping.borrow() {
            return;
        }
        // Storage failure also yields optional network work. The normal owner
        // retains error handling; this observer must never reopen after shutdown.
        if local_submission_pending(&app, &account_label, &admission_gate).unwrap_or(true) {
            return;
        }
        tokio::select! {
            biased;
            _ = wait_for_runtime_shutdown(&mut stopping) => return,
            result = wakeups.changed() => if result.is_err() { return; },
        }
    }
}

/// Publishes one durable submission under the account owner and returns its next drain delay.
/// Startup and steady state use the same completion, retry and projection boundary.
async fn publish_next_local_submission(
    client: &mut AppClient,
    app: &MarmotApp,
    shared: &RuntimeSharedServices,
    unit: &WorkerUnitGauge,
    publish: WorkerEvents<'_>,
) -> Option<Duration> {
    let WorkerEvents {
        events,
        account_id_hex,
        account_label,
    } = publish;
    #[cfg(test)]
    tests::secondary_retry_scheduler_tests::record_drain(account_id_hex);
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    let queued;
    let submission = {
        // Account-local admission may be waiting on storage. Do not park this
        // executor thread or the worker's shutdown/read serving behind it.
        let gate = shared.local_submission_gate(account_id_hex);
        let Ok(_admission) = gate.try_lock() else {
            return Some(Duration::from_millis(100));
        };
        // A failed read retries in 15 s, as the maintenance tick retried it,
        // rather than leaving the queue to the next wake (mdk#2923).
        let read_failed = Some(schedule::RETRY_WHILE_OWED);
        let Ok(storage) = app.account_storage(account_label) else {
            return read_failed;
        };
        match storage.app_storage().next_local_submission() {
            Ok(Some(submission)) => {
                #[cfg(any(test, feature = "app-performance-telemetry"))]
                {
                    queued = shared
                        .local_submission_queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .take(
                            account_id_hex,
                            &submission.group_id_hex,
                            &submission.message_id_hex,
                        );
                }
                submission
            }
            Ok(None) => return None,
            Err(_) => return read_failed,
        }
    };
    #[cfg(any(test, feature = "app-performance-telemetry"))]
    if let Some(queued) = queued {
        queued.finish(shared.observer.performance());
    }
    let _unit = unit.enter(WorkerUnit::Send);
    let execution = shared
        .observer
        .performance()
        .observe(RuntimeOp::SendExecution);
    let started = PerformanceTimer::start();
    client.send_telemetry = Some(shared.observer.performance().clone());
    let result = client
        .publish_local_submission(&submission, |update| {
            publish_app_runtime_projection_update(
                Emit::Unpublished(Unpublished::LocalEcho),
                events,
                account_id_hex,
                account_label,
                update,
            );
        })
        .await;
    client.send_telemetry = None;
    // Only mark session maintenance dirty when this worker actually attempted
    // a submission row (leaving a relay fanout retry or hydrating a seeded
    // group), avoiding redundant scans on idle accounts and trailing empty
    // drains (mdk#3265).
    client.maintenance_due_dirty_from_client = true;
    execution.finish_app(&result);
    shared.observer.performance().record(
        AppPerformanceOperation::OutboundMessageSend,
        started.elapsed(),
        result.is_ok(),
    );
    // A failed completion write must not strand later app-owned rows until
    // maintenance; bound retries when this row remains at the queue's head.
    let finished = app.finish_local_message(account_label, &submission, &result);
    let retry = if finished.is_err() {
        Duration::from_millis(100)
    } else {
        Duration::ZERO
    };
    if let Ok(Some(update)) = finished {
        publish_app_runtime_projection_update(
            Emit::Quiescent(client),
            events,
            account_id_hex,
            account_label,
            update,
        );
    }
    publish.pending(client);
    Some(retry)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the send request plus the worker timing and observation it carries"
)]
async fn send_message_on_worker(
    client: &mut AppClient,
    enqueued_at: PerformanceTimer,
    queued: Option<Box<Observation>>,
    group_id: GroupId,
    payload: Vec<u8>,
    respond: oneshot::Sender<Result<SendSummary, AppError>>,
    publish: WorkerEvents<'_>,
    shared: &RuntimeSharedServices,
    storage_permit: Option<crate::DiagnosticsPermit>,
) {
    if let Some(queued) = queued {
        (*queued).finish(TelemetryOutcome::Success);
    }
    let execution = shared
        .observer
        .performance()
        .observe(RuntimeOp::SendExecution);
    let send_started_at = PerformanceTimer::start();
    shared.observer.performance().record(
        AppPerformanceOperation::OutboundMessageQueueWait,
        enqueued_at.elapsed(),
        true,
    );
    client.send_telemetry = Some(shared.observer.performance().clone());
    let result = client
        .send_with_local_projection(&group_id, &payload, publish.local_echo(enqueued_at, shared))
        .await;
    client.send_telemetry = None;
    execution.finish_app(&result);
    shared.observer.performance().record(
        AppPerformanceOperation::OutboundMessageSend,
        send_started_at.elapsed(),
        result.is_ok(),
    );
    let _ = respond_diagnosed(shared, storage_permit.as_ref(), respond, result, client);
}

pub(super) fn group_roster_after_hydration(
    client: &mut AppClient,
    group_id: &GroupId,
) -> Result<crate::groups::AppGroupRosterSession, AppError> {
    let resolved = resolve_and_hydrate_group(client, group_id)?;
    client.group_roster_session(&resolved)
}

/// `GroupCoMembers` on the worker, as `group_co_members` read it before it
/// answered from A: each contributing group promotes on demand first, as its
/// member read did, and the read answers whatever promotion left.
fn co_members_after_hydration(client: &mut AppClient) -> Result<Vec<String>, AppError> {
    let groups = client.co_member_groups()?;
    for group_id in &groups {
        let _ = client.runtime.ensure_group_hydrated(group_id);
    }
    client.co_members(&groups)
}

fn member_ids_page_after_hydration(
    client: &mut AppClient,
    group_ids: &[GroupId],
) -> Result<Vec<crate::AppGroupMemberIds>, AppError> {
    // Match every existing worker-routed group read: a seeded group promotes
    // on demand, while a failed promotion enters quarantine and is exposed as
    // UnknownGroup. Build the response only after all requested rosters pass
    // that gate so callers never receive a partial page.
    let mut resolved_ids = Vec::with_capacity(group_ids.len());
    for group_id in group_ids {
        resolved_ids.push(resolve_and_hydrate_group(client, group_id)?);
    }
    client.member_ids_page(&resolved_ids)
}

#[derive(Debug, Clone)]
pub(crate) struct AccountWorkerReconnectBackoff {
    base: Duration,
    max: Duration,
    next: Duration,
}

impl Default for AccountWorkerReconnectBackoff {
    fn default() -> Self {
        Self::new(
            ACCOUNT_WORKER_RECONNECT_BASE_DELAY,
            ACCOUNT_WORKER_RECONNECT_MAX_DELAY,
        )
    }
}

impl AccountWorkerReconnectBackoff {
    pub(crate) fn new(base: Duration, max: Duration) -> Self {
        let base = std::cmp::min(base, max);
        Self {
            base,
            max,
            next: base,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.next = self.base;
    }

    fn next_delay(&mut self) -> Duration {
        self.next_delay_with_jitter(account_worker_reconnect_jitter())
    }

    pub(crate) fn next_delay_with_jitter(&mut self, jitter: Duration) -> Duration {
        let delay = std::cmp::min(self.next.saturating_add(jitter), self.max);
        self.next = std::cmp::min(self.next.saturating_mul(2), self.max);
        delay
    }
}

fn account_worker_reconnect_jitter() -> Duration {
    let jitter_ms = OsRng.next_u64() % (ACCOUNT_WORKER_RECONNECT_JITTER_MAX_MS + 1);
    Duration::from_millis(jitter_ms)
}

#[derive(Clone, Copy)]
enum RetryWork {
    PushRegistration,
    GroupSubscriptions,
}

impl RetryWork {
    fn base_delay(self) -> Duration {
        if cfg!(test) {
            return Duration::from_millis(25);
        }
        match self {
            Self::PushRegistration => Duration::from_secs(5),
            Self::GroupSubscriptions => Duration::from_secs(1),
        }
    }

    fn max_delay(self) -> Duration {
        if cfg!(test) {
            return Duration::from_millis(1_600);
        }
        self.base_delay() * 60
    }

    fn delay(self, attempt: u32) -> Duration {
        let shift = attempt.saturating_sub(1).min(6);
        self.base_delay()
            .saturating_mul(1 << shift)
            .min(self.max_delay())
    }

    fn command(self, respond: oneshot::Sender<bool>) -> AccountWorkerCommand {
        match self {
            Self::PushRegistration => AccountWorkerCommand::RetryPushRegistration { respond },
            Self::GroupSubscriptions => {
                AccountWorkerCommand::RetryRuntimeGroupSubscriptions { respond }
            }
        }
    }
}

/// On a failed or incomplete `KeyPackageCatchUp` plan read, keep any earlier
/// still-future monotonic deadline instead of pushing it out to the 15 s retry
/// fallback (mdk#3265).
fn key_package_catch_up_error_retry(
    prev_deadline: Option<TokioInstant>,
    retry_at: Option<TokioInstant>,
    arm_now: TokioInstant,
) -> Option<TokioInstant> {
    retry_at.map(|retry| {
        prev_deadline
            .filter(|&prev| prev > arm_now)
            .map_or(retry, |prev| prev.min(retry))
    })
}

/// On an incomplete `KeyPackageCatchUp` plan (where at least one secondary
/// suite's device-group leaf could not be read), keep the earlier of any
/// still-future previously armed wall deadline and any still-future readable
/// `next_wall` deadline so an early wake during a transient leaf error never
/// pushes out an earlier dwell deadline and an already-elapsed deadline on
/// either side never collapses `arm_timed` to the 15 s retry over a nearer
/// future deadline (mdk#3265).
fn key_package_catch_up_merge_wall(
    pre_next_at: Option<u64>,
    next_wall: Option<u64>,
    arm_wall: u64,
) -> Option<u64> {
    match (
        pre_next_at.filter(|&at| at > arm_wall),
        next_wall.filter(|&at| at > arm_wall),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn adopt_schedule_signals(
    schedule: &mut schedule::Schedule,
    client: &mut AppClient,
    maintenance_due_dirty: &mut bool,
    now: TokioInstant,
) {
    if std::mem::take(&mut client.maintenance_due_dirty_from_client) {
        *maintenance_due_dirty = true;
    }
    if let Some(owed) = client.recovery_seam_owed.take() {
        schedule.ran(schedule::Job::Recovery, owed, now);
    }
    if std::mem::take(&mut client.post_join_advanced) {
        schedule.ran(schedule::Job::PostJoin, client.post_join_owed(), now);
    }
    if std::mem::take(&mut client.post_join_wake_owed) {
        schedule.wake(schedule::Job::PostJoin);
    }
    // Wake the jobs whose work arrives without time passing. Coalesced
    // device-group roster changes compare `key_package_catch_up_state()` once
    // per turn against `last_key_package_catch_up_state` so event bursts
    // neither reload OpenMLS state per event nor bypass 15 s retry pacing.
    let lifecycle_changed = std::mem::take(&mut client.key_package_lifecycle_changed);
    let roster_changed = std::mem::take(&mut client.device_roster_changed_for_key_package);
    if lifecycle_changed
        || (roster_changed
            && client
                .key_package_catch_up_state()
                .is_none_or(|state| Some(state) != client.last_key_package_catch_up_state))
    {
        schedule.wake(schedule::Job::KeyPackageCatchUp);
    }
    if client
        .history_dispatch_changed
        .swap(false, std::sync::atomic::Ordering::AcqRel)
        || (!schedule.pending(schedule::Job::HistoryDispatch)
            && client.backup_eligibility_changed())
    {
        schedule.wake(schedule::Job::HistoryDispatch);
    }
    if client
        .ratchet_tree_fetch_changed
        .swap(false, std::sync::atomic::Ordering::AcqRel)
    {
        schedule.wake(schedule::Job::RatchetTreeFetch);
    }
    if client
        .ratchet_tree_custody_changed
        .swap(false, std::sync::atomic::Ordering::AcqRel)
    {
        schedule.wake(schedule::Job::RatchetTreeCustody);
    }
    if !schedule.pending(schedule::Job::DevicePairing) && client.device_pairing_owed() {
        schedule.wake(schedule::Job::DevicePairing);
    }
}

/// Keep `Job::Push` woken or armed at the earliest needed push deadline:
/// - wake immediately when owed timing has no active monotonic deadline or a
///   newly arrived group has not yet been sampled into `push_fetch_clock`;
/// - otherwise pull an existing deadline earlier when a shorter settle/jitter
///   deadline exists, and keep any future announce retry wall deadline armed.
fn refresh_push_job_schedule(
    schedule: &mut schedule::Schedule,
    client: &AppClient,
    push_turn_wake: bool,
) {
    if !push_turn_wake {
        return;
    }
    if client.push_timing_owed()
        && (!schedule.has_active_deadline(schedule::Job::Push)
            || client.push_fetch_clock_has_unsampled_group())
    {
        schedule.wake(schedule::Job::Push);
        return;
    }
    let now = TokioInstant::now();
    if let Some(deadline) = client.next_push_job_deadline(now, None) {
        schedule.arm_earlier(schedule::Job::Push, deadline);
    }
    if let Some(wall) = client.next_push_wall_deadline_secs() {
        schedule.arm_wall_earlier(schedule::Job::Push, wall, client.wall_now_seconds(), now);
    }
}

/// Arm the push retry for the work a worker turn left: a member add on any
/// ingest or send path that queued a share or owed a snapshot, a sent message
/// that owes the periodic announce, a received announce or request to decide
/// a repair reply for, or an owed snapshot, announce or repair reply that its
/// group's state no longer holds back. What holds one back (hydration, a
/// queued invite, a disband, a block) changes only through account work, so
/// checking after every turn notices it without polling. A join window
/// ending, and a repair reply's slots passing, are noticed by the maintenance
/// tick.
fn schedule_push_work_after_turn(
    client: &mut AppClient,
    scheduled: &mut ScheduledRetry,
    commands: &WorkerCommands,
) {
    client.retry_pending_member_add_push_shares();
    if client.push_gossip_held() {
        return; // The queued wake stays for the first turn after the hold.
    }
    if client.take_queued_push_registration_share()
        || client.has_due_push_snapshot()
        || client.has_due_push_announce()
        || client.has_due_push_repair()
    {
        scheduled.observe_pending(true, commands);
    }
}

/// Bounded backoff while durable push outbox rows remain or a group subscription
/// needs a refresh. Retries go through the worker queue so they never race the
/// engine-owning [`AppClient`]. A successful drain disarms the timer.
struct ScheduledRetry {
    work: RetryWork,
    timer_task: Option<JoinHandle<()>>,
}

impl ScheduledRetry {
    fn new(work: RetryWork) -> Self {
        Self {
            work,
            timer_task: None,
        }
    }

    fn is_armed(&self) -> bool {
        self.timer_task
            .as_ref()
            .is_some_and(|task| !task.is_finished())
    }

    fn observe_pending(&mut self, pending: bool, commands: &WorkerCommands) {
        if !pending {
            self.disarm();
        } else if !self.is_armed() {
            self.arm_with_initial_delay(commands.clone(), false);
        }
    }

    /// Dispatch attempt 1 immediately once push timing/jitter has already
    /// elapsed, keeping exponential backoff for subsequent failure retries.
    fn observe_pending_immediate(&mut self, pending: bool, commands: &WorkerCommands) {
        if !pending {
            self.disarm();
        } else if !self.is_armed() {
            self.arm_with_initial_delay(commands.clone(), true);
        }
    }

    fn arm_with_initial_delay(&mut self, commands: WorkerCommands, immediate_first: bool) {
        self.disarm();
        let work = self.work;
        self.timer_task = Some(tokio::spawn(async move {
            let mut attempt: u32 = 1;
            loop {
                if !immediate_first || attempt > 1 {
                    let delay_attempt = if immediate_first {
                        attempt.saturating_sub(1)
                    } else {
                        attempt
                    };
                    sleep(work.delay(delay_attempt)).await;
                }
                let (respond, response) = oneshot::channel();
                if commands.send(work.command(respond)).await.is_err() {
                    return;
                }
                match response.await {
                    Ok(true) => {
                        attempt = attempt.saturating_add(1);
                    }
                    Ok(false) | Err(_) => return,
                }
            }
        }));
    }

    fn disarm(&mut self) {
        if let Some(task) = self.timer_task.take() {
            task.abort();
        }
    }

    async fn end(&mut self) {
        if let Some(task) = self.timer_task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for ScheduledRetry {
    fn drop(&mut self) {
        self.disarm();
    }
}

/// Extra delay beyond the engine quiescence window before the first scheduled
/// convergence tick fires. Avoids off-by-one-ms races where the timer fires
/// while `ConvergenceStatus` is still `Syncing` (mdk#494).
const CONVERGENCE_SETTLEMENT_SCHEDULE_MARGIN_MS: u64 = 100;
const IDLE_CONVERGENCE_TIMER_DELAY: Duration = Duration::from_secs(365 * 24 * 60 * 60);
const MIN_CONVERGENCE_SETTLEMENT_DELAY: Duration = Duration::from_millis(10);
const CONVERGENCE_RETRY_BASE_DELAY: Duration = Duration::from_secs(1);
const CONVERGENCE_RETRY_MAX_DELAY: Duration = Duration::from_secs(60);
/// After this many unsettled re-arms, fall back to error-style backoff so a
/// never-settling input cannot keep the worker waking every ~1.1s indefinitely.
const CONVERGENCE_UNSETTLED_MAX_REARMS: u32 = 10;
/// After this many consecutive zero-progress `Ready` passes, fall back to
/// error-style backoff so a scheduling/engine predicate mismatch cannot spin
/// the worker every 10ms indefinitely (mdk#4079).
const CONVERGENCE_READY_NOOP_MAX_REARMS: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConvergencePassProgress {
    Progressed,
    NoOp,
}

/// Why each housekeeping run started, per account, for the idle test's
/// failure message: the trigger, and the held and real times since the
/// worker opened.
#[cfg(test)]
pub(crate) static HOUSEKEEPING_RUNS: std::sync::LazyLock<
    Mutex<std::collections::HashMap<String, Vec<String>>>,
> = std::sync::LazyLock::new(Default::default);

#[cfg(test)]
fn record_housekeeping_run(account_id_hex: &str, run: String) {
    HOUSEKEEPING_RUNS
        .lock()
        .unwrap()
        .entry(account_id_hex.to_owned())
        .or_default()
        .push(run);
}

#[cfg(test)]
static KEY_PACKAGE_CATCH_UP_ARMED_WALL: std::sync::LazyLock<Mutex<HashMap<String, Option<u64>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
fn record_key_package_catch_up_arm(account_id_hex: &str, wall: Option<u64>) {
    KEY_PACKAGE_CATCH_UP_ARMED_WALL
        .lock()
        .unwrap()
        .insert(account_id_hex.to_owned(), wall);
}

#[cfg(test)]
pub(crate) fn key_package_catch_up_armed_wall(account_id_hex: &str) -> Option<Option<u64>> {
    KEY_PACKAGE_CATCH_UP_ARMED_WALL
        .lock()
        .unwrap()
        .get(account_id_hex)
        .copied()
}

#[cfg(test)]
static SESSION_MAINTENANCE_PLANNED_WALL: std::sync::LazyLock<Mutex<HashMap<String, Option<u64>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
fn record_session_maintenance_planned_wall(account_id_hex: &str, wall: Option<u64>) {
    SESSION_MAINTENANCE_PLANNED_WALL
        .lock()
        .unwrap()
        .insert(account_id_hex.to_owned(), wall);
}

#[cfg(test)]
pub(crate) fn session_maintenance_planned_wall(account_id_hex: &str) -> Option<Option<u64>> {
    SESSION_MAINTENANCE_PLANNED_WALL
        .lock()
        .unwrap()
        .get(account_id_hex)
        .copied()
}

#[cfg(test)]
pub(crate) static HELD_SCHEDULED_CONVERGENCE_ACCOUNTS: std::sync::LazyLock<Mutex<HashSet<String>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashSet::new()));

#[cfg(test)]
fn scheduled_convergence_held_for_test(account_id_hex: &str) -> bool {
    HELD_SCHEDULED_CONVERGENCE_ACCOUNTS
        .lock()
        .unwrap()
        .contains(account_id_hex)
}

#[cfg(not(test))]
fn scheduled_convergence_held_for_test(_account_id_hex: &str) -> bool {
    false
}

struct ScheduledConvergence {
    delay: Duration,
    test_delay: Duration,
    deadlines: HashMap<GroupId, TokioInstant>,
    retry_attempts: HashMap<GroupId, u32>,
    unsettled_rearm_attempts: HashMap<GroupId, u32>,
    ready_noop_attempts: HashMap<GroupId, u32>,
    timer: Pin<Box<Sleep>>,
}

impl ScheduledConvergence {
    #[cfg(test)]
    fn new(delay: Duration) -> Self {
        Self::with_test_delay(delay, Duration::ZERO)
    }

    fn with_test_delay(delay: Duration, test_delay: Duration) -> Self {
        Self {
            delay,
            test_delay,
            deadlines: HashMap::new(),
            retry_attempts: HashMap::new(),
            unsettled_rearm_attempts: HashMap::new(),
            ready_noop_attempts: HashMap::new(),
            timer: Box::pin(sleep(IDLE_CONVERGENCE_TIMER_DELAY)),
        }
    }

    /// Arm the timer for a group from the engine's structured scheduling
    /// state. An in-window wake (`Collecting`) is on time, not a failure: it
    /// arms at the pass's actual remaining cutoff and never touches the
    /// unsettled re-arm counter. Only `PendingUnopenable` — pending inputs
    /// with no pass able to open — counts toward the re-arm cap and its
    /// eventual error-style backoff.
    fn schedule_after_pass(&mut self, group_id: &GroupId, state: ConvergenceScheduleState) {
        self.schedule_after_pass_outcome(group_id, state, ConvergencePassProgress::Progressed);
    }

    fn schedule_after_pass_outcome(
        &mut self,
        group_id: &GroupId,
        state: ConvergenceScheduleState,
        progress: ConvergencePassProgress,
    ) {
        match state {
            ConvergenceScheduleState::Idle => self.note_success(group_id),
            ConvergenceScheduleState::Collecting { remaining_ms } => {
                self.retry_attempts.remove(group_id);
                self.unsettled_rearm_attempts.remove(group_id);
                self.ready_noop_attempts.remove(group_id);
                let delay = Duration::from_millis(
                    remaining_ms.saturating_add(CONVERGENCE_SETTLEMENT_SCHEDULE_MARGIN_MS),
                )
                .saturating_add(self.test_delay);
                self.arm_no_later(group_id.clone(), TokioInstant::now() + delay);
                self.reset_timer_to_earliest();
            }
            ConvergenceScheduleState::Ready => {
                self.unsettled_rearm_attempts.remove(group_id);
                match progress {
                    ConvergencePassProgress::Progressed => {
                        self.retry_attempts.remove(group_id);
                        self.ready_noop_attempts.remove(group_id);
                        self.arm_no_later(
                            group_id.clone(),
                            TokioInstant::now()
                                + MIN_CONVERGENCE_SETTLEMENT_DELAY.saturating_add(self.test_delay),
                        );
                    }
                    ConvergencePassProgress::NoOp => {
                        let attempts = self
                            .ready_noop_attempts
                            .entry(group_id.clone())
                            .or_insert(0);
                        *attempts = attempts.saturating_add(1);
                        if *attempts > CONVERGENCE_READY_NOOP_MAX_REARMS {
                            let retry_attempts =
                                self.retry_attempts.entry(group_id.clone()).or_insert(0);
                            *retry_attempts = retry_attempts.saturating_add(1);
                            let group_delay = retry_delay_for_attempt(*retry_attempts);
                            tracing::warn!(
                                target: "marmot_app::runtime::account_worker",
                                method = "schedule_after_pass_outcome",
                                noop_attempts = *attempts,
                                retry_attempts = *retry_attempts,
                                backoff_ms = group_delay.as_millis() as u64,
                                "scheduled convergence remained Ready after consecutive no-op passes; backing off"
                            );
                            self.arm_no_later(group_id.clone(), TokioInstant::now() + group_delay);
                        } else {
                            self.retry_attempts.remove(group_id);
                            self.arm_no_later(
                                group_id.clone(),
                                TokioInstant::now()
                                    + MIN_CONVERGENCE_SETTLEMENT_DELAY
                                        .saturating_add(self.test_delay),
                            );
                        }
                    }
                }
                self.reset_timer_to_earliest();
            }
            ConvergenceScheduleState::PendingUnopenable => {
                self.ready_noop_attempts.remove(group_id);
                self.schedule_unsettled_groups([group_id.clone()]);
            }
            ConvergenceScheduleState::PendingOutbound { retry_after_ms } => {
                // A waiting outbound queue keeps the wakeup armed on the
                // durable fanout's exact cutoff (or the normal delay for
                // queued/local-only work) but is not unsettled convergence:
                // it never feeds the re-arm cap. It also clears the counter:
                // this state means pending inputs are gone, so any prior
                // unopenable streak genuinely ended.
                self.retry_attempts.remove(group_id);
                self.unsettled_rearm_attempts.remove(group_id);
                self.ready_noop_attempts.remove(group_id);
                let delay = retry_after_ms.map_or_else(
                    || self.normal_delay(),
                    |remaining_ms| {
                        Duration::from_millis(remaining_ms)
                            .max(MIN_CONVERGENCE_SETTLEMENT_DELAY)
                            .saturating_add(self.test_delay)
                    },
                );
                self.arm_no_later(group_id.clone(), TokioInstant::now() + delay);
                self.reset_timer_to_earliest();
            }
        }
    }

    #[cfg(test)]
    fn schedule_groups(&mut self, groups: impl IntoIterator<Item = GroupId>) {
        let delay = self.normal_delay();
        self.schedule_groups_with_delays(groups.into_iter().map(|group_id| (group_id, delay)));
    }

    #[cfg(test)]
    fn schedule_groups_with_delays(
        &mut self,
        groups: impl IntoIterator<Item = (GroupId, Duration)>,
    ) {
        let now = TokioInstant::now();
        for (group_id, delay) in groups {
            self.retry_attempts.remove(&group_id);
            self.unsettled_rearm_attempts.remove(&group_id);
            self.ready_noop_attempts.remove(&group_id);
            self.arm_no_later(group_id, now + delay.max(MIN_CONVERGENCE_SETTLEMENT_DELAY));
        }
        self.reset_timer_to_earliest();
    }

    fn schedule_retry_groups(&mut self, groups: impl IntoIterator<Item = GroupId>) {
        let now = TokioInstant::now();
        for group_id in groups {
            let attempts = self.retry_attempts.entry(group_id.clone()).or_insert(0);
            *attempts = attempts.saturating_add(1);
            let group_delay = retry_delay_for_attempt(*attempts);
            self.arm_no_later(group_id, now + group_delay);
        }
        self.reset_timer_to_earliest();
    }

    /// A host-provided usable-connectivity edge invalidates transport-failure
    /// backoff. Wake every already-scheduled group now; an in-window
    /// convergence pass will simply re-arm its true cutoff, while pending
    /// outbound work gets an immediate chance to drain. Reset only error
    /// retries so a relay that is still reconnecting starts again from the
    /// short backoff instead of returning directly to the 60-second cap.
    fn wake_after_connectivity_restored(&mut self) {
        if self.deadlines.is_empty() {
            return;
        }
        let now = TokioInstant::now();
        self.deadlines
            .values_mut()
            .for_each(|deadline| *deadline = now);
        self.retry_attempts.clear();
        self.ready_noop_attempts.clear();
        self.reset_timer_to_earliest();
    }

    /// Re-arm the timer for groups whose scheduled pass did not settle stored
    /// convergence inputs (for example, the tick fired inside the quiescence
    /// window). Unlike [`Self::schedule_retry_groups`], this is not an error
    /// backoff — it waits one full settlement delay before retrying.
    fn schedule_unsettled_groups(&mut self, groups: impl IntoIterator<Item = GroupId>) {
        let now = TokioInstant::now();
        let normal_delay = self.normal_delay();
        for group_id in groups {
            let attempts = self
                .unsettled_rearm_attempts
                .entry(group_id.clone())
                .or_insert(0);
            *attempts = attempts.saturating_add(1);
            if *attempts > CONVERGENCE_UNSETTLED_MAX_REARMS {
                let retry_attempts = self.retry_attempts.entry(group_id.clone()).or_insert(0);
                *retry_attempts = retry_attempts.saturating_add(1);
                let group_delay = retry_delay_for_attempt(*retry_attempts);
                self.arm_no_later(group_id.clone(), now + group_delay);
            } else {
                self.arm_no_later(group_id.clone(), now + normal_delay);
            }
        }
        self.reset_timer_to_earliest();
    }

    fn has_ready(&self) -> bool {
        !self.deadlines.is_empty() && self.timer.deadline() <= TokioInstant::now()
    }

    fn take_ready(&mut self) -> Option<GroupId> {
        // One group per worker turn: a pass can await relay recovery, so taking
        // every overdue group would multiply that wait by the account's size.
        // Earliest-first keeps an unsettled group from jumping ahead when it
        // re-arms; undispatched groups retain their original deadlines.
        let next = self
            .deadlines
            .iter()
            .min_by(
                |(left_group, left_deadline), (right_group, right_deadline)| {
                    left_deadline
                        .cmp(right_deadline)
                        .then_with(|| left_group.as_slice().cmp(right_group.as_slice()))
                },
            )
            .map(|(group_id, _)| group_id.clone());
        let Some(group_id) = next else {
            self.reset_timer_to_earliest();
            return None;
        };
        self.deadlines.remove(&group_id);
        self.reset_timer_to_earliest();
        Some(group_id)
    }

    fn note_success(&mut self, group_id: &GroupId) {
        self.retry_attempts.remove(group_id);
        self.unsettled_rearm_attempts.remove(group_id);
        self.ready_noop_attempts.remove(group_id);
        self.deadlines.remove(group_id);
        self.reset_timer_to_earliest();
    }

    fn normal_delay(&self) -> Duration {
        self.delay.max(MIN_CONVERGENCE_SETTLEMENT_DELAY)
    }

    fn arm_no_later(&mut self, group_id: GroupId, deadline: TokioInstant) {
        self.deadlines
            .entry(group_id)
            .and_modify(|current| *current = (*current).min(deadline))
            .or_insert(deadline);
    }

    fn reset_timer_to_earliest(&mut self) {
        let deadline = self
            .deadlines
            .values()
            .copied()
            .min()
            .unwrap_or_else(|| TokioInstant::now() + IDLE_CONVERGENCE_TIMER_DELAY);
        self.timer.as_mut().reset(deadline);
    }
}

/// Wake unsent retained sends when a transport starts or reopens, which no host
/// connectivity edge reports.
///
/// Their retry clocks may have backed off towards an hour during an outage that has
/// since ended without an edge, as on a cold start that is already online or a
/// reopen after the old transport died while the network stayed up. Starting the
/// transport does not prove a relay is reachable, as activation succeeds with every
/// relay unreachable, so each start or reopen costs one retry of each woken send. A
/// failed retry keeps its attempt count and resumes its backoff from it. Sends that
/// met quorum keep their secondary replication schedule. If startup failed, all
/// sends keep their stored deadlines.
fn wake_retained_sends_after_transport_start(
    client: &mut AppClient,
    scheduled: &mut ScheduledConvergence,
    scope: RetainedSendWake,
    method: &'static str,
) {
    // A Frozen wake-collection runtime (NSE) must neither wake main-app
    // outbound fanouts nor hydrate unrelated groups to inspect them.
    if client.app.cursor_persistence() == crate::CursorPersistence::Frozen {
        schedule_pending_convergence_groups(scheduled, client);
        return;
    }
    let mut cleanup = HashSet::new();
    let result = client.wake_retained_sends(scope, &mut cleanup);
    schedule_pending_convergence_groups(scheduled, client);
    for group_id in cleanup {
        // Terminal records need local settlement even if resetting another
        // group's retry clock failed.
        scheduled.schedule_after_pass(
            &group_id,
            ConvergenceScheduleState::PendingOutbound {
                retry_after_ms: None,
            },
        );
    }
    if let Err(error) = result {
        tracing::warn!(
            target: "marmot_app::account_worker",
            method = method,
            error_kind = error.privacy_safe_kind(),
            "retained sends could not be woken after a transport start",
        );
    }
}

fn schedule_pending_convergence_groups(
    scheduled: &mut ScheduledConvergence,
    client: &mut AppClient,
) {
    let groups = client.take_pending_convergence_groups();
    if !groups.is_empty() {
        // Reading a schedule can rebase a persisted deadline and queue a
        // park notice (mdk#3805).
        client.open_read_state_unit();
    }
    for group_id in groups {
        match client.convergence_schedule_state(&group_id) {
            Ok(state) => scheduled.schedule_after_pass(&group_id, state),
            Err(_) => {
                // A schedule-state failure must keep a future wakeup armed:
                // swallowing it as "no work" would cancel the group's timer
                // and strand pending inputs (liveness). Privacy-safe signal
                // only — no group id.
                tracing::warn!(
                    target: "marmot_app::runtime::account_worker",
                    method = "schedule_pending_convergence_groups",
                    "convergence schedule-state read failed; arming retry backoff"
                );
                scheduled.schedule_retry_groups([group_id]);
            }
        }
    }
}

fn convergence_settlement_delay(app: &MarmotApp) -> Duration {
    // Normal builds always schedule against the pinned v1 quiescence window
    // (mdk#970); the override exists only in explicit test-policy builds.
    Duration::from_millis(
        app.settlement_quiescence_ms()
            .saturating_add(CONVERGENCE_SETTLEMENT_SCHEDULE_MARGIN_MS),
    )
}

fn startup_hydration_batch_test_delay(app: &MarmotApp) -> Duration {
    if cfg!(feature = "test-policy-overrides") {
        Duration::from_millis(
            app.inner
                .config
                .dev_startup_hydration_batch_delay_ms
                .unwrap_or_default(),
        )
    } else {
        Duration::ZERO
    }
}

fn scheduled_convergence_test_delay(app: &MarmotApp) -> Duration {
    if cfg!(feature = "test-policy-overrides") {
        Duration::from_millis(
            app.inner
                .config
                .dev_scheduled_convergence_delay_ms
                .unwrap_or_default(),
        )
    } else {
        Duration::ZERO
    }
}

fn retry_delay_for_attempt(attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(6);
    let multiplier = 1u32 << shift;
    CONVERGENCE_RETRY_BASE_DELAY
        .saturating_mul(multiplier)
        .min(CONVERGENCE_RETRY_MAX_DELAY)
}

/// Only automatic admission is paced. Explicit sync/next_event callers still
/// attempt retained input and observe the original storage/backend error.
/// This timer never reconnects or acquires recovery credit.
#[derive(Default)]
struct ReplayAdmissionRetry {
    attempts: u32,
    deadline: Option<TokioInstant>,
}

impl ReplayAdmissionRetry {
    async fn admit_native_turn(
        &mut self,
        client: &mut AppClient,
        unit: &WorkerUnitGauge,
    ) -> Result<bool, AppError> {
        if !self.ready() {
            return Ok(false);
        }
        match client.admit_native_turn(Some(unit)).await {
            Ok(progress) => {
                if progress {
                    self.reset();
                }
                Ok(progress)
            }
            Err(error) => {
                self.failed();
                client.yield_failed_native_turn();
                Err(error)
            }
        }
    }

    fn ready(&self) -> bool {
        self.deadline
            .is_none_or(|deadline| deadline <= TokioInstant::now())
    }

    fn failed(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
        self.deadline = Some(TokioInstant::now() + retry_delay_for_attempt(self.attempts));
    }

    fn reset(&mut self) {
        self.attempts = 0;
        self.deadline = None;
    }

    async fn wait(&mut self) {
        match self.deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
        self.deadline = None;
    }
}

/// Finish the original Receive arm after its recovery outcome is reported.
/// The same tail runs immediately for inline/deferred work or when the owned
/// comparison joins; automatic push work schedules from the current durable
/// intent instead of awaiting an unrelated gossip batch on the receive path.
struct ReceiveTailContext<'a> {
    publish: WorkerEvents<'a>,
    shared: &'a RuntimeSharedServices,
    scheduled_push_retry: &'a mut ScheduledRetry,
    command_tx: &'a WorkerCommands,
}

struct InviteMembersWorkerArgs<'a> {
    unit: &'a WorkerUnitGauge,
    shared: &'a RuntimeSharedServices,
    publish: WorkerEvents<'a>,
    storage_permit: Option<crate::DiagnosticsPermit>,
    commands: &'a mut WorkerInbox,
    pending: &'a mut VecDeque<QueuedCommand>,
    sign_in_held: bool,
    allow_durable_plan: bool,
}

fn invite_members_worker_future<'a, F>(
    client: &'a mut AppClient,
    group_id: GroupId,
    members: Vec<String>,
    initial_admins: Vec<String>,
    member_resolution: crate::MemberResolutionPolicy,
    args: InviteMembersWorkerArgs<'a>,
    send_reply: F,
) -> Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>>
where
    F: FnOnce(
            &mut AppClient,
            &RuntimeSharedServices,
            Option<&crate::DiagnosticsPermit>,
            Result<crate::AppInviteMembersOutcome, AppError>,
        ) + Send
        + 'a,
{
    let InviteMembersWorkerArgs {
        unit,
        shared,
        publish,
        storage_permit,
        commands,
        pending,
        sign_in_held,
        allow_durable_plan,
    } = args;
    crate::client::boxed(move || async move {
        let invite_unit = unit.enter(WorkerUnit::InviteOrCreate);
        let telemetry = shared.observer.performance().clone();
        let outcome = async {
            let member_refs = members.iter().map(String::as_str).collect::<Vec<_>>();
            let admin_refs = initial_admins
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            if allow_durable_plan {
                client
                    .invite_members_with_plan_with_telemetry(
                        &group_id,
                        &member_refs,
                        &admin_refs,
                        member_resolution,
                        &telemetry,
                    )
                    .await
            } else {
                client
                    .invite_members_atomic_with_telemetry(
                        &group_id,
                        &member_refs,
                        &admin_refs,
                        member_resolution,
                        &telemetry,
                    )
                    .await
            }
        }
        .await;
        let canonical = outcome.as_ref().is_ok_and(|outcome| {
            outcome.result.operation.as_ref().is_some_and(|summary| {
                summary.accept_disposition == cgka_traits::SendAcceptDisposition::Published
                    || summary.published > 0
            })
        });
        // The wave counts before the host hears of the invite, by event
        // or reply, so a shutdown begun from either waits for it
        // (mdk#3466 L3).
        let wave_counted = canonical.then(|| client.count_welcome_wave());
        if canonical {
            publish.group_with_projections(client, &group_id);
        }
        send_reply(client, shared, storage_permit.as_ref(), outcome);
        drop(invite_unit);
        if canonical {
            let _unit = unit.enter(WorkerUnit::WelcomeFanout);
            // Reply first so the inviter is not blocked on Welcome publish.
            // The publishes run beside the writer, and the worker settles
            // them (mdk#3466). Group reads answer from A, published after
            // the commit, while this unit owns the live client.
            let published = publish_before_unit(client);
            crate::client::boxed(|| {
                defer_commands_until(
                    published,
                    async {
                        // An undelivered Welcome stays owed; the events
                        // report it.
                        let _ = client
                            .start_unpublished_welcome_delivery(Some(&telemetry))
                            .await;
                        drop(wave_counted);
                        publish.welcome_deliveries(client);
                    },
                    commands,
                    pending,
                    None,
                    sign_in_held,
                )
            })
            .await;
        }
        true
    })
}

/// Forget the device-group copy and ask the runtime to deactivate the
/// account, which then tells hosts the device group unlinked this device;
/// the caller ends the worker. Once the account is marked unlinked, a crash
/// from here on still leaves it signed out; a mark that failed keeps the
/// copy, so the next start finds the removal and marks it (mdk#2628 D67).
async fn stop_unlinked_worker(client: &mut AppClient, unlinked: oneshot::Sender<()>) {
    client.follow_device_group_removal().await;
    client.finish_audit_recording();
    let _ = unlinked.send(());
}

async fn finish_receive_after_recovery(
    client: &mut AppClient,
    context: ReceiveTailContext<'_>,
    audit_tracker_update: bool,
    retry_push_registration: bool,
) {
    if audit_tracker_update {
        context.shared.schedule_audit_log_tracker_update("receive");
    }
    if retry_push_registration {
        context.scheduled_push_retry.observe_pending(
            client.has_pending_push_registration_work(),
            context.command_tx,
        );
        context.publish.applied_summary(client);
    }
}

fn sync_summary_triggers_audit_tracker_update(summary: &SyncSummary) -> bool {
    !summary.joined_groups.is_empty()
        || !summary.messages.is_empty()
        || !summary.events.is_empty()
        // An escalation is the highest-value evidence this crate produces and it
        // can ride a summary that carries no other visible activity (the arming
        // pass often ingests only undecryptable traffic), so it must trip the
        // gate on its own.
        || !summary.epoch_stall_escalations.is_empty()
}

fn sync_summary_has_activity(summary: &SyncSummary) -> bool {
    sync_summary_triggers_audit_tracker_update(summary) || !summary.projection_updates.is_empty()
}

/// Run any pending epoch-gap backfill and push its arm evidence to the audit
/// tracker. The arm state is captured *before* the replay drains it, and the
/// tracker is scheduled unconditionally on the replay outcome: the
/// `epoch_stall_backfill_armed` row is already durable, a failing replay is the
/// highest-value upload, and the arming pass returns an empty summary that
/// never trips the visible-activity gate. Shared by every incremental sync and
/// ingest seam so the capture-before-run ordering cannot drift. A job failure
/// is both published and returned: explicit catch-up fails its response while
/// background seams retain their existing event-only reporting behavior. A
/// deferred result is deliberately accepted only after the caller's ordinary
/// sync has completed; the distinct outcome keeps that policy choice visible
/// instead of conflating deferral with no pending work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyPackageMaintenanceCatchUpOutcome {
    Completed,
    Failed,
    TimedOut,
}
impl KeyPackageMaintenanceCatchUpOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "success",
            Self::Failed => "failure",
            Self::TimedOut => "timeout",
        }
    }
}

#[derive(Clone, Copy)]
struct EpochBackfillReportContext<'a> {
    publish: WorkerEvents<'a>,
    shared: &'a RuntimeSharedServices,
}

/// Report a recovery seam's outcome: product analytics, an account error for a
/// failure, and the audit tracker when epoch-gap debt was armed.
fn report_pending_epoch_backfill_result(
    client: &AppClient,
    backfill_result: Result<EpochBackfillRunOutcome, AppError>,
    backfill_armed: bool,
    observation: Option<marmot_observability::product_analytics::ProductObservation>,
    context: EpochBackfillReportContext<'_>,
) -> Result<(), AccountCatchUpFailure> {
    let EpochBackfillReportContext { publish, shared } = context;
    if let Some(observation) = observation {
        observation.finish(match &backfill_result {
            Ok(EpochBackfillRunOutcome::Deferred) => "deferred",
            Ok(EpochBackfillRunOutcome::NotPending) => "no_work_due",
            Err(_) => "failure",
        });
    }
    let result = match backfill_result {
        Ok(EpochBackfillRunOutcome::Deferred | EpochBackfillRunOutcome::NotPending) => Ok(()),
        Err(error) => {
            let message = account_error_message("epoch-gap backfill failed", &error);
            publish.account_error(Emit::Quiescent(client), message.clone());
            // refresh_pending_recovery returns only AppError, after several
            // distinct storage and relay boundaries. Preserve its typed broad
            // cause but do not derive a stage from that cause.
            Err(AccountCatchUpFailure::new(
                message,
                SyncFailureClassification::new(SyncFailureStage::Unknown, error.sync_error_class()),
            ))
        }
    };
    if backfill_armed {
        shared.schedule_audit_log_tracker_update("epoch_backfill_armed");
    }

    result
}

#[derive(Default)]
struct RuntimeSummaryPublication {
    attempted: u64,
    accepted: u64,
    no_subscribers: u64,
}

impl RuntimeSummaryPublication {
    fn record(&mut self, accepted: bool) {
        self.attempted += 1;
        if accepted {
            self.accepted += 1;
        } else {
            self.no_subscribers += 1;
        }
    }
}

/// Broadcast committed projection progress without retaining snapshots. Only
/// bounded aggregate counts remain for the existing v5 publication outcome.
struct ProjectionPublicationProgress {
    events: RuntimeEventSender,
    account_id_hex: String,
    account_label: String,
    publication: std::sync::Mutex<RuntimeSummaryPublication>,
}

impl ProjectionPublicationProgress {
    fn new(events: RuntimeEventSender, account_id_hex: &str, account_label: &str) -> Self {
        Self {
            events,
            account_id_hex: account_id_hex.to_owned(),
            account_label: account_label.to_owned(),
            publication: Default::default(),
        }
    }

    fn publish(&self, update: AppProjectionUpdate) {
        let accepted = publish_app_runtime_projection_update(
            Emit::Unpublished(Unpublished::ConvergenceProgress),
            &self.events,
            &self.account_id_hex,
            &self.account_label,
            update,
        );
        self.publication.lock().unwrap().record(accepted);
    }

    fn take_publication(&self) -> RuntimeSummaryPublication {
        std::mem::take(&mut *self.publication.lock().unwrap())
    }
}

fn publish_app_runtime_summary(
    at: Emit<'_>,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
    summary: &SyncSummary,
) -> RuntimeSummaryPublication {
    let mut publication = RuntimeSummaryPublication::default();
    let mut send = |event| {
        let event_at = match at {
            Emit::Quiescent(_) if publication.attempted != 0 => {
                Emit::Unpublished(Unpublished::PublishedForSummary)
            }
            _ => at,
        };
        publication.record(emit(event_at, events, event));
    };
    for group_id in &summary.joined_groups {
        send(MarmotAppEvent::GroupJoined {
            account_id_hex: account_id_hex.to_owned(),
            account_label: account_label.to_owned(),
            group_id: group_id.clone(),
        });
    }
    for message in &summary.messages {
        // The retired agent stream start reaches no subscriber, as it has no
        // timeline row.
        if message.kind == MARMOT_APP_EVENT_KIND_AGENT_STREAM_START {
            continue;
        }
        send(MarmotAppEvent::MessageReceived(RuntimeMessageReceived {
            account_id_hex: account_id_hex.to_owned(),
            account_label: account_label.to_owned(),
            message: message.clone(),
        }));
    }
    for update in &summary.projection_updates {
        send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
            account_id_hex: account_id_hex.to_owned(),
            account_label: account_label.to_owned(),
            update: update.clone(),
        }));
    }
    for event in &summary.events {
        send(MarmotAppEvent::GroupEvent(RuntimeGroupEvent {
            account_id_hex: account_id_hex.to_owned(),
            account_label: account_label.to_owned(),
            event: event.clone(),
        }));
    }
    for escalation in &summary.epoch_stall_escalations {
        send(MarmotAppEvent::EpochStallEscalated {
            account_id_hex: account_id_hex.to_owned(),
            account_label: account_label.to_owned(),
            group_id: escalation.group_id.clone(),
            stalled_epoch: escalation.stalled_epoch,
            arms: escalation.arms,
        });
    }
    publication
}

fn runtime_summary_message_ref(
    summary: &SyncSummary,
) -> Option<marmot_forensics::v5::EngineMessageRef> {
    if summary.messages.len() == 1
        && summary.joined_groups.is_empty()
        && summary.epoch_stall_escalations.is_empty()
    {
        match summary.events.as_slice() {
            [cgka_traits::engine::GroupEvent::MessageReceived { message_id, .. }]
                if hex::encode(message_id.as_slice())
                    == summary.messages[0].source_message_id_hex =>
            {
                marmot_forensics::v5::EngineMessageRef::from_message_id(message_id.as_slice()).ok()
            }
            _ => None,
        }
    } else {
        None
    }
}

fn record_runtime_publication(
    client: &AppClient,
    category: marmot_forensics::v5::RuntimePublicationCategory,
    message_ref: Option<marmot_forensics::v5::EngineMessageRef>,
    publication: RuntimeSummaryPublication,
) {
    if publication.attempted == 0 || !client.audit_v5_enabled() {
        return;
    }
    marmot_forensics::ForensicRecorder::record_v5_event(
        &client.audit,
        None,
        marmot_forensics::v5::Event::RuntimePublicationOutcome(
            marmot_forensics::v5::RuntimePublicationOutcome {
                operation_ref: None,
                message_ref,
                category,
                attempted: publication.attempted.into(),
                accepted_by_broadcast: publication.accepted.into(),
                no_subscribers: publication.no_subscribers.into(),
            },
        ),
    );
}

/// Every summary the worker broadcasts passes here, so this is where output
/// about a chat whose record a save has not committed is kept back
/// (mdk#3359). `unpublished` names why the events go out without publishing
/// A first; `None` publishes it.
fn publish_app_runtime_summary_with_v5_at(
    unpublished: Option<Unpublished>,
    client: &mut AppClient,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
    summary: &SyncSummary,
) {
    for summary in client.announceable_summaries(summary) {
        let at = unpublished.map_or(Emit::Quiescent(client), Emit::Unpublished);
        let publication =
            publish_app_runtime_summary(at, events, account_id_hex, account_label, &summary);
        record_runtime_publication(
            client,
            marmot_forensics::v5::RuntimePublicationCategory::SyncSummary,
            runtime_summary_message_ref(&summary),
            publication,
        );
    }
}

pub(super) fn publish_app_runtime_projection_update(
    at: Emit<'_>,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
    update: AppProjectionUpdate,
) -> bool {
    emit(
        at,
        events,
        MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
            account_id_hex: account_id_hex.to_owned(),
            account_label: account_label.to_owned(),
            update,
        }),
    )
}

fn publish_created_group(
    at: Emit<'_>,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
    created: &CanonicalCreatedGroup,
) {
    publish_app_runtime_group_state_updated(
        at,
        events,
        account_id_hex,
        account_label,
        &created.group_id,
    );
    if let Some(row) = &created.chat_list_row {
        let _ = emit(
            at,
            events,
            MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
                update: AppProjectionUpdate {
                    group_id_hex: row.group_id_hex.clone(),
                    timeline_messages: Vec::new(),
                    timeline_changes: Vec::new(),
                    chat_list_row: Some(row.clone()),
                    chat_list_trigger: ChatListUpdateTrigger::NewGroup,
                },
            }),
        );
    }
}

/// Announce each chat whose invitation a decision settled outside a host
/// command, as a host accept is announced: hosts drop the invitation once
/// its chat reports its new state (mdk#3566).
fn publish_settled_invitations(
    client: &mut AppClient,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
) {
    for group_id in std::mem::take(&mut client.invitations_settled) {
        publish_app_runtime_group_state_updated(
            Emit::Quiescent(client),
            events,
            account_id_hex,
            account_label,
            &group_id,
        );
    }
}

/// Serve one recovery runner turn and apply the narrowest `ReadState` dirty
/// mark that covers what the turn can write (mdk#3941):
/// - `Bookkeeping` / `Begin`: touch only runner ledger tables, never `ReadState`.
/// - `Debt`: may touch `account_recovery_epoch_gaps` or `account_recovery_copies`,
///   so mark recovery inputs and announce any settled rejoin copies.
/// - `Admit`: ingests deliveries through `note_effects_for_read_state` (opening
///   a full unit on non-plain/structural effects or errors), with a group
///   recheck covering the rest, matching native admission.
async fn serve_runner_turn(
    turn: RunnerTurn,
    client: &mut AppClient,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
    maintenance_due_dirty: &mut bool,
) {
    // A recovery turn can change what session maintenance owes.
    *maintenance_due_dirty = true;
    let kind = turn.kind();
    turn.serve(client).await;
    match kind {
        RunnerTurnKind::Bookkeeping | RunnerTurnKind::Begin => {}
        RunnerTurnKind::Debt => {
            client.mark_read_state_recovery();
            publish_settled_recovery_copies(
                client,
                WorkerEvents::new(events, account_id_hex, account_label),
            );
        }
        RunnerTurnKind::Admit => {
            client.mark_read_state_recheck();
        }
    }
}

/// After a runner turn: a turn that settled a changed copy may have raised or
/// cleared a rejoin notice the runner's survey does not show (mdk#2660 row
/// 11), so it publishes account-level changes even when what is catching up
/// stayed the same. A notice change announces `HistoryNoticesChanged` and
/// `RecoveryStatusChanged`; an unchanged one announces nothing.
fn publish_settled_recovery_copies(client: &mut AppClient, publish: WorkerEvents<'_>) {
    if client.history_recovery.take_recovery_copy_settled() {
        publish.account_changes(client);
    }
}

/// One `LinkedDevicesChanged` for a hidden device-group event or a change of
/// device-group trust since the last call, or a completed deferred device-name
/// refresh, after giving storage the roster's device names again; one
/// `KeyPackageRefreshOverdueChanged` for a
/// maintenance pass that changed the overdue-refresh answer; one
/// `DeviceLinkChanged` for a change in linking a new device; one
/// `DeviceLinkActivityChanged` for a change in incoming link activity not
/// already announced; one `ChatHistoryImportsChanged` for a change in chat
/// history from another device; and one `PendingExternalTreeInvitesChanged`
/// when the consent-pending external ratchet-tree invite list changed. Both the
/// account-level seam and the applied-summary seam drain them, so startup,
/// reconnect, maintenance and every command and delivery announce them.
pub(crate) fn publish_device_group_changes(
    client: &mut AppClient,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
) {
    client.publish_backup_restore_availability();
    client.refresh_device_labels(client.linked_devices_changed);
    if client.take_linked_devices_changed() {
        let _ = emit(
            Emit::Quiescent(client),
            events,
            MarmotAppEvent::LinkedDevicesChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
    }
    if client.take_key_package_refresh_overdue_changed() {
        let _ = emit(
            Emit::Quiescent(client),
            events,
            MarmotAppEvent::KeyPackageRefreshOverdueChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
    }
    if client.take_device_link_changed() {
        let _ = emit(
            Emit::Quiescent(client),
            events,
            MarmotAppEvent::DeviceLinkChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
    }
    publish_device_link_activity_change(client, events, account_id_hex, account_label);
    if client.take_chat_history_imports_changed() {
        let _ = emit(
            Emit::Quiescent(client),
            events,
            MarmotAppEvent::ChatHistoryImportsChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
    }
    if client.take_pending_external_tree_invites_changed() {
        let _ = emit(
            Emit::Quiescent(client),
            events,
            MarmotAppEvent::PendingExternalTreeInvitesChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
    }
}

fn drive_pairing_with_notifications<'a>(
    client: &'a mut AppClient,
    events: &'a RuntimeEventSender,
    account_id_hex: &'a str,
    account_label: &'a str,
) -> impl Future<Output = ()> + 'a {
    crate::client::boxed(move || async move {
        client
            .drive_device_pairing_with_notifications(Some(&mut |client| {
                publish_device_link_activity_change(client, events, account_id_hex, account_label);
            }))
            .await;
        publish_device_link_activity_change(client, events, account_id_hex, account_label);
    })
}

/// Take A off a client the worker is about to drop, as a reconnect does
/// while A lives on for its successor. The incoming link activity lists the
/// dropped client's pairing sessions, which go with it: A is published
/// without it, every other answer kept, and hosts are told. A reopened
/// client publishes its own once it resumes A.
fn take_read_state_of_dropped_client(
    client: &mut AppClient,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
) -> Option<Box<crate::client::read_state::ReadStateSlot>> {
    let read_state = client.take_read_state();
    let withdrawn = read_state.as_ref().is_some_and(|slot| {
        slot.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .withdraw_device_link_activity()
    });
    if withdrawn {
        let _ = emit(
            Emit::Unpublished(Unpublished::LinkActivityWithdrawn),
            events,
            MarmotAppEvent::DeviceLinkActivityChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
    }
    read_state
}

/// Announce `DeviceLinkActivityChanged` when the incoming activity changed.
/// Pairing drives call it before they wait on their outbox, and the
/// device-group seams after.
fn publish_device_link_activity_change(
    client: &mut AppClient,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
) {
    if client.take_device_link_activity_changed() {
        let _ = emit(
            Emit::Quiescent(client),
            events,
            MarmotAppEvent::DeviceLinkActivityChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
    }
}

/// One `RelayHealthChanged` when the account's relay health differs from the
/// answer hosts last heard of, or on the first answer. The relay lists, the
/// relay policy and the states inbox checks established decide that answer,
/// so a relay connecting or disconnecting, or a check confirming a state,
/// never announces one. Runs wherever the worker reconciles its relay
/// configuration (at start, on each change to the account's directory entry
/// and on each activation) and when an inbox check establishes a result.
/// False when the answer could not be read, so the caller retries the
/// reconciliation rather than lose the announcement.
fn publish_relay_health_change(
    client: &mut AppClient,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
    relay_check_state: &watch::Sender<crate::relay_health::CheckSnapshot>,
    relay_checks: &mut relay_checks::RelayChecks,
    announced: &mut Option<crate::AccountRelayHealth>,
) -> bool {
    let checks = relay_check_state.borrow().clone();
    // One moment for the answer and its next wakeup.
    let now_unix = client.wall_now_seconds();
    let (raw_health, inbox_known, nip65_known) = match client
        .app
        .account_relay_health_with_list_presence(account_label, &checks, now_unix)
    {
        Ok(result) => result,
        Err(error) => {
            tracing::debug!(
                target: "marmot_app::relay_health",
                method = "publish_relay_health_change",
                error_kind = error.privacy_safe_kind(),
                "relay health read failed; keeping the last announced answer"
            );
            return false;
        }
    };
    if !client.inbox_relay_checks.is_empty() && (inbox_known || nip65_known) {
        let active_keys: std::collections::BTreeSet<(&str, crate::relay_health::ProbeKind)> =
            raw_health
                .rows
                .iter()
                .map(|row| {
                    let probe_kind = if row.roles.contains(&crate::RelayRole::Inbox) {
                        crate::relay_health::ProbeKind::Inbox
                    } else {
                        crate::relay_health::ProbeKind::Nip65
                    };
                    (row.url.as_str(), probe_kind)
                })
                .collect();
        let before_len = client.inbox_relay_checks.len();
        client.inbox_relay_checks.retain(|(url, probe_kind), _| {
            let list_known = match probe_kind {
                crate::relay_health::ProbeKind::Inbox => inbox_known,
                crate::relay_health::ProbeKind::Nip65 => nip65_known,
            };
            !list_known || active_keys.contains(&(url.as_str(), *probe_kind))
        });
        if client.inbox_relay_checks.len() != before_len {
            publish_relay_check_state(relay_check_state, client, relay_checks);
        }
    }
    relay_checks.sync_local_wakeup(raw_health.next_local_wakeup_unix(now_unix), now_unix);
    let health = raw_health.announced();
    if announced.as_ref() == Some(&health) {
        return true;
    }
    tracing::debug!(
        target: "marmot_app::relay_health",
        method = "publish_relay_health_change",
        rows = health.rows.len(),
        warnings = health.warnings.len(),
        "relay health changed"
    );
    *announced = Some(health);
    let _ = emit(
        Emit::Quiescent(client),
        events,
        MarmotAppEvent::RelayHealthChanged {
            account_id_hex: account_id_hex.to_owned(),
            account_label: account_label.to_owned(),
        },
    );
    true
}

/// A host asks for an inbox check: answer now when it is refused or has
/// nothing to dial, else publish that a check runs; it answers when it ends.
/// Also kicks bounded non-blocking NIP-11 warming whenever the check request
/// is accepted (not refused with `RelayCheckRunning`).
fn take_relay_check_request(
    relay_checks: &mut relay_checks::RelayChecks,
    client: &AppClient,
    account_label: &str,
    respond: oneshot::Sender<Result<(), AppError>>,
    state: &watch::Sender<crate::relay_health::CheckSnapshot>,
) {
    match relay_checks.request(client, account_label, respond) {
        Some((respond, result)) => {
            if !matches!(result, Err(AppError::RelayCheckRunning)) {
                relay_checks.start_warm(client, account_label);
            }
            let _ = reply(respond, result, client);
        }
        None => {
            relay_checks.start_warm(client, account_label);
            publish_relay_check_state(state, client, relay_checks);
        }
    }
}

/// Publish what the client's inbox checks established and which relays the
/// running one dials, for `account_relay_health`.
fn publish_relay_check_state(
    state: &watch::Sender<crate::relay_health::CheckSnapshot>,
    client: &AppClient,
    relay_checks: &relay_checks::RelayChecks,
) {
    state.send_replace(crate::relay_health::CheckSnapshot {
        results: client.inbox_relay_checks.clone(),
        checking: relay_checks.checking(),
    });
}

/// One `UnrecognizedSignInsChanged` for a check or answer that changed the
/// unrecognized sign-ins, or a roster change, since the last call, and one
/// `CompromiseWarningChanged` when the compromise warning changed, and one
/// `PeerPqKeyAlertsChanged` when the peer key alerts did. Drained at the same
/// seams as [`publish_device_group_changes`].
fn publish_sign_in_changes(
    client: &mut AppClient,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
) {
    if client.take_unrecognized_sign_ins_changed() {
        let _ = emit(
            Emit::Quiescent(client),
            events,
            MarmotAppEvent::UnrecognizedSignInsChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
    }
    if client.take_compromise_warning_changed() {
        let _ = emit(
            Emit::Quiescent(client),
            events,
            MarmotAppEvent::CompromiseWarningChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
    }
    if client.take_peer_pq_key_alerts_changed() {
        let _ = emit(
            Emit::Quiescent(client),
            events,
            MarmotAppEvent::PeerPqKeyAlertsChanged {
                account_id_hex: account_id_hex.to_owned(),
                account_label: account_label.to_owned(),
            },
        );
    }
}

pub(crate) fn publish_app_runtime_group_state_updated(
    at: Emit<'_>,
    events: &RuntimeEventSender,
    account_id_hex: &str,
    account_label: &str,
    group_id: &GroupId,
) {
    let resolved = match at {
        Emit::Quiescent(client) => client
            .resolve_group_id(group_id)
            .unwrap_or_else(|_| group_id.clone()),
        Emit::Unpublished(_) => group_id.clone(),
    };
    let _ = emit(
        at,
        events,
        MarmotAppEvent::GroupStateUpdated {
            account_id_hex: account_id_hex.to_owned(),
            account_label: account_label.to_owned(),
            group_id: resolved,
        },
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetupKeyPackagePriority {
    ExternalRequest,
    PublishExactDurableInitial,
    Skip,
}

fn setup_key_package_priority(
    state: Result<Option<AccountSetupState>, AccountHomeError>,
) -> Result<SetupKeyPackagePriority, AppError> {
    let state = state?;
    if state.as_ref().is_some_and(|s| {
        s.kind == AccountSetupKind::ExternalSigner
            && s.phase == AccountSetupPhase::KeyPackagePublicationStarted
    }) {
        return Ok(SetupKeyPackagePriority::ExternalRequest);
    }
    let publish = state.is_some_and(|state| {
        state.kind == AccountSetupKind::GeneratedIdentity
            && matches!(
                state.phase,
                AccountSetupPhase::LocalReady
                    | AccountSetupPhase::BootstrapPublicationStarted
                    | AccountSetupPhase::BootstrapPublicationConfirmed
                    | AccountSetupPhase::KeyPackagePublicationStarted
            )
    });
    Ok(if publish {
        SetupKeyPackagePriority::PublishExactDurableInitial
    } else {
        SetupKeyPackagePriority::Skip
    })
}

/// Build a [`RuntimeAccountError`] message from a static prefix and the
/// error's privacy-safe kind. These messages leave the runtime: the CLI daemon
/// persists them into `wn daemon status --json`, and host apps may
/// log them. Never interpolate the raw error — `AppError::Transport` Display
/// can embed relay URLs, which the privacy invariant forbids surfacing.
fn account_error_message(prefix: &str, err: &AppError) -> String {
    format!("{prefix}: {}", err.privacy_safe_kind())
}

async fn release_startup_client_if_opened(
    open_client: Pin<&mut impl std::future::Future<Output = Result<AppClient, AppError>>>,
) {
    // Let an in-flight local open finish so its AppClient (and session guard)
    // destructors run before a replacement worker can contend on the same label.
    if let Ok(client) = open_client.await {
        drop(client);
    }
}

/// Where the account worker stands when it emits a host event (mdk#3273).
#[derive(Clone, Copy)]
pub(crate) enum Emit<'a> {
    /// At a quiescent point: no engine call runs and every multi-step change
    /// has finished or rests where it is designed to. A is published first,
    /// so a host that sees the event reads at least the state it describes.
    Quiescent(&'a AppClient),
    /// Without publishing A first, for the named reason.
    Unpublished(
        #[expect(
            dead_code,
            reason = "names the cause at each emit site; nothing reads it back"
        )]
        Unpublished,
    ),
}

/// Why an event goes out without publishing A first.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Unpublished {
    /// A drain turn's committed progress during startup's catch-up. The
    /// drain publishes A at most once per time bound, so reads see the state
    /// after a recent delivery rather than this one (mdk#3273 decision 2).
    DrainProgress,
    /// A convergence pass's progress. Reads see the state from before the
    /// pass until it ends (mdk#3273 decision 2).
    ConvergenceProgress,
    /// A send's local echo, emitted while the send awaits its relays: reads
    /// see the state from before the send until it ends (mdk#3273 decision 2).
    LocalEcho,
    /// A host call emitting after the worker's reply, which the worker
    /// published before it replied.
    AfterReply,
    /// A summary broadcast whose read state was already published before its
    /// events went out (mdk#3805).
    PublishedForSummary,
    /// No A exists: the account runs no worker, or its worker's client did
    /// not open.
    NoClient,
    /// A host call that wrote off the worker, such as a local send's
    /// admission: what it changed is not an input of A.
    OffWorker,
    /// A reconnect whose reopened client did not drain its hydration: A
    /// keeps the previous client's last version, and the reopened client
    /// never publishes.
    ReopenNotDrained,
    /// A reconnect dropping its client: A was just published without that
    /// client's incoming link activity, and with no other change.
    LinkActivityWithdrawn,
}

/// Send one host event from the account worker, publishing A first at a
/// quiescent point; whether any subscriber received it.
fn emit(at: Emit<'_>, events: &RuntimeEventSender, event: MarmotAppEvent) -> bool {
    if let Emit::Quiescent(client) = at {
        client.publish_read_state();
    }
    events.send(event).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[cfg(feature = "test-policy-overrides")]
    mod automatic_group_recovery_tests;
    mod frozen_lazy_hydration_tests;
    #[cfg(feature = "test-policy-overrides")]
    mod hydration_request_tests;
    #[cfg(feature = "test-policy-overrides")]
    mod local_submission_queue_tests;
    mod publication_progress_tests;
    mod read_queue_tests;
    mod read_state_tests;
    mod receive_isolation_tests;
    mod recovery_runner_host_tests;
    mod refused_subscription_send_tests;
    mod resource_bounds_tests;
    pub(super) mod secondary_retry_scheduler_tests;
    mod selective_history_tests;
    #[cfg(feature = "test-policy-overrides")]
    mod sign_in_read_tests;
    mod welcome_route_lookup_tests;
    pub(super) mod welcome_wave_tests;
    mod worker_recovery_resume_tests;
    mod writer_hold_tests;

    static BOUNDED_WORKER_FIXTURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// While a unit that holds the client is held (startup sync, a
    /// catch-up, a convergence pass, Welcome fanout or a repair), wait until
    /// the worker has taken every command queued before this call: the unit
    /// acknowledges a hydration request that needs no hydration at once,
    /// from A (mdk#3273 PR 4). The main loop answers it too, so it says
    /// nothing about whether a unit is held.
    async fn held_unit_took_queued_commands(commands: &WorkerCommands) {
        let (respond, ack) = ReadReply::unobserved();
        commands
            .send(AccountWorkerCommand::HydrateGroups {
                group_ids: Vec::new(),
                respond,
            })
            .await
            .unwrap();
        timeout(Duration::from_secs(10), ack)
            .await
            .expect("the worker acknowledges the hydration request")
            .unwrap()
            .unwrap();
    }

    #[test]
    fn startup_hydration_publish_cadence_publishes_eager_batches_then_throttles() {
        let start = TokioInstant::now();
        let mut cadence = StartupHydrationPublishCadence::new(start);

        // Before any batch, non-batch turns are never throttled.
        assert!(cadence.should_publish_now(start));

        // Eager prefix batches publish immediately without waiting for the interval.
        for batch in 1..=STARTUP_HYDRATION_EAGER_PUBLISH_BATCHES {
            let now = start + Duration::from_millis(batch as u64);
            cadence.note_batch_completed(false, now);
            assert!(
                cadence.should_publish_now(now),
                "eager batch {batch} must publish immediately"
            );
            cadence.note_published(now);
        }

        // Later batches inside the publish interval defer full rebuilds until the
        // interval elapses.
        let mid = start + Duration::from_millis(50);
        cadence.note_batch_completed(false, mid);
        assert!(
            !cadence.should_publish_now(mid),
            "post-eager batch within publish interval must defer"
        );
        let due = start
            + Duration::from_millis(STARTUP_HYDRATION_EAGER_PUBLISH_BATCHES as u64)
            + STARTUP_HYDRATION_PUBLISH_INTERVAL;
        assert!(
            cadence.should_publish_now(due),
            "batch must publish once the interval elapses"
        );
        cadence.note_published(due);

        // An event-triggered publish during a batch clears pending deferral and
        // starts a fresh interval; a command forces an immediate publish.
        let event_at = due + Duration::from_millis(10);
        cadence.note_batch_completed(true, event_at);
        assert!(!cadence.batch_only_dirty);
        let after_event = event_at + Duration::from_millis(10);
        cadence.note_batch_completed(false, after_event);
        assert!(
            !cadence.should_publish_now(after_event),
            "event-triggered publish must reset the throttle interval"
        );
        cadence.force_immediate();
        assert!(
            cadence.should_publish_now(after_event),
            "commands must force an immediate publish"
        );
    }

    // Paused time pins the production retry deadlines without wall-clock sleeps.
    #[tokio::test(start_paused = true)]
    async fn native_admission_backoff() {
        let mut retry = ReplayAdmissionRetry::default();
        for expected in [1, 2, 4, 8, 16, 32, 60, 60] {
            assert!(retry.ready());
            retry.failed();
            assert!(!retry.ready());
            let deadline = retry.deadline.unwrap();
            assert_eq!(
                deadline - TokioInstant::now(),
                Duration::from_secs(expected)
            );
            tokio::time::advance(Duration::from_secs(expected) - Duration::from_millis(1)).await;
            assert!(
                !retry.ready(),
                "unrelated worker wakes cannot shorten failure backoff"
            );
            retry.wait().await;
            assert!(retry.ready());
            assert!(
                retry.deadline.is_none(),
                "a consumed retry deadline cannot hot-loop"
            );
        }
        retry.reset();
        assert_eq!(retry.attempts, 0);
        retry.failed();
        assert_eq!(
            retry.deadline.unwrap() - TokioInstant::now(),
            Duration::from_secs(1)
        );
    }

    use marmot_account::AccountHome;

    use crate::MarmotApp;
    use crate::tests::{ScriptedPushRelayClient, client_on_app_relay_plane};

    fn alice_app(dir: &tempfile::TempDir) -> (MarmotApp, marmot_account::AccountSummary) {
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
        (app, account)
    }

    fn setup_state(kind: AccountSetupKind, phase: AccountSetupPhase) -> AccountSetupState {
        AccountSetupState {
            account_id_hex: "00".repeat(32),
            reused_account_id_credential: false,
            kind,
            phase,
        }
    }

    /// mdk#2628 3.5a: the drain every worker seam runs broadcasts the Welcome
    /// failures its client noted, so one a maintenance or convergence pass
    /// published reaches the host without waiting for the next create or
    /// invite.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn projection_drain_broadcasts_noted_welcome_failures() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _) = alice_app(&dir);
        let mut client = app.client("alice").await.unwrap();
        let group_id = GroupId::new(vec![1; 16]);
        client
            .pending_welcome_delivery_events
            .push(crate::PendingWelcomeDelivery {
                size_class: Some(crate::EventSizeClass::From512KibTo1Mib),
                group_id_hex: hex::encode(group_id.as_slice()),
                message_id_hex: "ab".repeat(32),
                recipient_hex: "cd".repeat(32),
                recorded_at: 1,
            });
        let (events, mut received) = RuntimeEventSender::channel(16);
        WorkerEvents::new(&events, "alice-id", "alice")
            .publish_client_pending_projection_updates(&mut client);
        let mut announced = Vec::new();
        while let Ok(event) = received.try_recv() {
            if let MarmotAppEvent::WelcomeDeliveryPending {
                group_id,
                message_id_hex,
                size_class,
                ..
            } = event
            {
                announced.push((group_id, message_id_hex, size_class));
            }
        }
        assert_eq!(
            announced,
            [(
                group_id,
                "ab".repeat(32),
                Some(crate::EventSizeClass::From512KibTo1Mib)
            )]
        );
        assert!(client.take_pending_welcome_delivery_events().is_empty());
    }

    /// A client that publishes A, as the worker's does.
    async fn publishing_client(app: &MarmotApp) -> AppClient {
        let mut client = app.client("alice").await.unwrap();
        client.start_read_state(
            crate::client::read_state::read_state_channel().0,
            Default::default(),
        );
        client
    }

    #[tokio::test(start_paused = true)]
    async fn conversation_capture_retries_while_a_unit_owns_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _) = alice_app(&dir);
        let client = publishing_client(&app).await;
        for published in [publish_before_unit(&client), None] {
            let (commands, receiver) = test_worker_queue(8);
            let mut receiver = WorkerInbox::from(receiver);
            let (respond, response) = ReadReply::unobserved();
            commands
                .try_send(AccountWorkerCommand::CaptureConversation {
                    queued: None,
                    group_id: GroupId::new(vec![1; 16]),
                    query: Box::default(),
                    store_epoch: vec![],
                    observer: None,
                    respond,
                })
                .unwrap();
            let (release, work) = oneshot::channel::<()>();
            let mut pending = VecDeque::new();
            let serve =
                defer_commands_until(published, work, &mut receiver, &mut pending, None, false);
            let check = async {
                assert!(matches!(
                    timeout(Duration::from_secs(1), response)
                        .await
                        .unwrap()
                        .unwrap(),
                    Err(ConversationWindowError::NotReady)
                ));
                release.send(()).unwrap();
            };
            let (result, ()) = tokio::join!(serve, check);
            result.unwrap();
            assert!(
                pending.is_empty(),
                "captures must not queue behind stalled work"
            );
        }
    }

    /// While a unit holds the client, a hydration request for groups the
    /// latest published version shows hydrated is acknowledged at once from
    /// that version; the mutation before it stays deferred (mdk#3273 PR 4).
    #[tokio::test(start_paused = true)]
    async fn a_hydration_request_needing_none_is_acknowledged_while_work_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _) = alice_app(&dir);
        let mut client = publishing_client(&app).await;
        let group = client
            .create_group("live", &[])
            .await
            .unwrap()
            .operation
            .unwrap();
        let published = publish_before_unit(&client);
        let version = published.as_ref().unwrap().borrow().version;
        let (commands, receiver) = test_worker_queue(8);
        let mut receiver = WorkerInbox::from(receiver);
        let (respond, mut mutation) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::ConnectivityRestored { respond })
            .unwrap();
        let (respond, ack) = ReadReply::unobserved();
        commands
            .try_send(AccountWorkerCommand::HydrateGroups {
                group_ids: vec![group.clone()],
                respond,
            })
            .unwrap();
        let (release, work) = oneshot::channel::<()>();
        let mut pending = VecDeque::new();
        let serve = defer_commands_until(published, work, &mut receiver, &mut pending, None, false);
        let check = async {
            let ack = timeout(Duration::from_secs(1), ack)
                .await
                .expect("the request must be acknowledged while work is held")
                .unwrap()
                .unwrap();
            assert!(ack.failure.is_none());
            assert_eq!(ack.state.version, version);
            assert!(ack.state.groups.contains_key(&group));
            assert!(matches!(
                mutation.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            release.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(serve, check);
        result.unwrap();
        assert_eq!(pending.len(), 1);
        assert!(matches!(
            pending.pop_front().map(QueuedCommand::take_up),
            Some(AccountWorkerCommand::ConnectivityRestored { .. })
        ));
    }

    /// While a unit holds the client, a hydration request for a group the
    /// latest published version shows awaiting hydration takes its queue
    /// position behind a forget accepted before it. Run in that order, the
    /// forget leaves nothing to hydrate, and the request acknowledges a
    /// version where the group is gone (mdk#3273 PR 4).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hydration_request_stays_behind_a_forget_accepted_before_it() {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        let group = {
            let mut client = app.client("alice").await.unwrap();
            client
                .create_group("forgotten", &[])
                .await
                .unwrap()
                .operation
                .unwrap()
        };
        let plane = MarmotRelayPlane::new(None, relay);
        let mut client = app
            .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
            .await
            .unwrap();
        client.start_read_state(
            crate::client::read_state::read_state_channel().0,
            Default::default(),
        );
        let published = publish_before_unit(&client);
        assert_eq!(
            published
                .as_ref()
                .unwrap()
                .borrow()
                .awaiting_hydration(std::slice::from_ref(&group)),
            std::slice::from_ref(&group)
        );
        let (commands, receiver) = test_worker_queue(8);
        let mut receiver = WorkerInbox::from(receiver);
        let (respond, forgotten) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::ForgetGroupLocal {
                group_id: group.clone(),
                respond,
            })
            .unwrap();
        let (respond, mut ack) = ReadReply::unobserved();
        commands
            .try_send(AccountWorkerCommand::HydrateGroups {
                group_ids: vec![group.clone()],
                respond,
            })
            .unwrap();
        let (release, work) = oneshot::channel::<()>();
        let mut pending = VecDeque::new();
        let serve = defer_commands_until(published, work, &mut receiver, &mut pending, None, false);
        let check = async {
            timeout(Duration::from_secs(10), async {
                while commands.capacity() < commands.max_capacity() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the held unit takes both commands");
            assert!(matches!(
                ack.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            release.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(serve, check);
        result.unwrap();
        let Some(AccountWorkerCommand::ForgetGroupLocal { respond, .. }) =
            pending.pop_front().map(QueuedCommand::take_up)
        else {
            panic!("the forget runs first");
        };
        let Some(AccountWorkerCommand::HydrateGroups {
            group_ids,
            respond: ack_reply,
        }) = pending.pop_front().map(QueuedCommand::take_up)
        else {
            panic!("the hydration request runs second");
        };
        assert!(pending.is_empty());

        // The worker's arms, in that order.
        let _ = respond.send(client.forget_group_local(&group).await);
        assert!(forgotten.await.unwrap().unwrap());
        acknowledge_hydration(&mut client, &group_ids, ack_reply);
        let ack = ack.await.unwrap().unwrap();
        assert!(ack.failure.is_none());
        assert!(!ack.state.groups.contains_key(&group));
        assert!(ack.state.awaiting_hydration(&group_ids).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn held_work_preserves_catch_up_barrier_across_pending_and_channel() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _) = alice_app(&dir);
        let client = publishing_client(&app).await;
        let published = publish_before_unit(&client);
        let (commands, receiver) = test_worker_queue(8);
        let mut receiver = WorkerInbox::from(receiver);
        let mut pending = VecDeque::new();
        let (respond, mut before) = oneshot::channel();
        pending.push_back(QueuedCommand::unobserved(
            AccountWorkerCommand::ConnectivityRestored { respond },
        ));
        let (respond, mut catch_up) = oneshot::channel();
        pending.push_back(QueuedCommand::unobserved(AccountWorkerCommand::CatchUp {
            respond,
        }));
        let (respond, mut after) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::ConnectivityRestored { respond })
            .unwrap();
        let (respond, mut drain) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::Drain { respond })
            .unwrap();
        let (respond, read) = ReadReply::unobserved();
        commands
            .try_send(AccountWorkerCommand::HydrateGroups {
                group_ids: Vec::new(),
                respond,
            })
            .unwrap();
        let (release, work) = oneshot::channel::<()>();
        let serve = defer_commands_until(published, work, &mut receiver, &mut pending, None, false);
        let check = async {
            assert!(
                timeout(Duration::from_secs(1), read)
                    .await
                    .expect("a group read's request remains answered while work is held")
                    .unwrap()
                    .unwrap()
                    .failure
                    .is_none()
            );
            assert!(matches!(
                before.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(matches!(
                catch_up.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(matches!(
                after.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(matches!(
                drain.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            release.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(serve, check);
        result.unwrap();
        assert!(matches!(
            pending.pop_front().map(QueuedCommand::take_up),
            Some(AccountWorkerCommand::ConnectivityRestored { .. })
        ));
        assert!(matches!(
            pending.pop_front().map(QueuedCommand::take_up),
            Some(AccountWorkerCommand::CatchUp { .. })
        ));
        assert!(matches!(
            pending.pop_front().map(QueuedCommand::take_up),
            Some(AccountWorkerCommand::ConnectivityRestored { .. })
        ));
        assert!(matches!(
            pending.pop_front().map(QueuedCommand::take_up),
            Some(AccountWorkerCommand::Drain { .. })
        ));
        assert!(pending.is_empty());
    }

    /// While a held unit defers host commands, the in-memory queue must stop
    /// growing past `DEFERRED_COMMAND_LIMIT` and
    /// apply channel backpressure instead of draining unbounded host commands
    /// (mdk#3801).
    #[tokio::test(flavor = "current_thread")]
    async fn defer_commands_until_bounds_deferred_queue_with_backpressure() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _) = alice_app(&dir);
        let client = publishing_client(&app).await;
        let published = publish_before_unit(&client);
        let (commands, receiver) = test_worker_queue(8);
        let mut receiver = WorkerInbox::from(receiver);
        let mut pending = VecDeque::new();
        let (release, work) = oneshot::channel::<()>();
        let serve = defer_commands_until(published, work, &mut receiver, &mut pending, None, false);
        let probe = async {
            // Enqueue past DEFERRED_COMMAND_LIMIT + channel buffer (8).
            let mut responses = Vec::new();
            let mut backpressured = false;
            for _ in 0..DEFERRED_COMMAND_LIMIT + 32 {
                let (respond, response) = oneshot::channel();
                let mut cmd = Some(AccountWorkerCommand::ConnectivityRestored { respond });
                for _ in 0..16 {
                    match commands.try_send(cmd.take().unwrap()) {
                        Ok(()) => {
                            responses.push(response);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Full(returned)) => {
                            cmd = Some(returned);
                            tokio::task::yield_now().await;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            panic!("channel closed unexpectedly");
                        }
                    }
                }
                if cmd.is_some() {
                    backpressured = true;
                    break;
                }
            }
            release.send(()).unwrap();
            (backpressured, responses.len())
        };
        let (result, (backpressured, sent)) = tokio::join!(serve, probe);
        result.unwrap();
        assert!(
            backpressured,
            "defer_commands_until drained all {sent} commands without backpressure"
        );
        assert_eq!(
            sent,
            DEFERRED_COMMAND_LIMIT + commands.max_capacity(),
            "backpressure must trigger only after DEFERRED_COMMAND_LIMIT + channel capacity"
        );
        assert_eq!(
            pending.len(),
            DEFERRED_COMMAND_LIMIT,
            "deferred queue must stop at DEFERRED_COMMAND_LIMIT"
        );
    }

    /// While a host sign-in check holds `PARKED_LIMIT` (64) account-wide
    /// commands in `pending`, `defer_commands_until` (such as during invite
    /// Welcome fanout) must keep account-wide admission paused at 64 instead of
    /// draining extra account commands up to `DEFERRED_COMMAND_LIMIT` (256),
    /// while still admitting group-scoped commands (mdk#3801).
    #[tokio::test(flavor = "current_thread")]
    async fn defer_commands_until_preserves_sign_in_parked_limit_for_account_commands() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _) = alice_app(&dir);
        let client = publishing_client(&app).await;
        let published = publish_before_unit(&client);
        let (commands, host_rx) = WorkerCommands::host_channel(8, WorkerUnitGauge::default());
        let (mut inbox, _own) = WorkerInbox::new_host(host_rx);
        let mut pending = VecDeque::new();
        let mut parked_receivers = Vec::new();
        for _ in 0..sign_in_reads::PARKED_LIMIT {
            let (respond, rx) = ReadReply::unobserved();
            parked_receivers.push(rx);
            commands
                .try_send(AccountWorkerCommand::PendingWelcomeDeliveries { respond })
                .unwrap();
            pending.push_back(inbox.try_recv().unwrap());
        }

        let (release, work) = oneshot::channel::<()>();
        let serve = defer_commands_until(published, work, &mut inbox, &mut pending, None, true);
        let probe = async {
            let mut extra_account_rx = Vec::new();
            let mut account_sent = 0usize;
            for _ in 0..32 {
                let (respond, rx) = ReadReply::unobserved();
                let mut cmd = Some(AccountWorkerCommand::PendingWelcomeDeliveries { respond });
                for _ in 0..16 {
                    match commands.try_send(cmd.take().unwrap()) {
                        Ok(()) => {
                            extra_account_rx.push(rx);
                            account_sent += 1;
                            break;
                        }
                        Err(mpsc::error::TrySendError::Full(returned)) => {
                            cmd = Some(returned);
                            tokio::task::yield_now().await;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            panic!("channel closed unexpectedly");
                        }
                    }
                }
                if cmd.is_some() {
                    break;
                }
            }
            // Group-scoped command must still be admitted while account lane is paused at 64.
            let (group_respond, _group_rx) = oneshot::channel();
            commands
                .try_send(AccountWorkerCommand::SendMessage {
                    enqueued_at: PerformanceTimer::start(),
                    queued: None,
                    group_id: GroupId::new(vec![0x22; 16]),
                    payload: Vec::new(),
                    respond: group_respond,
                })
                .expect("group-scoped command must still be admitted");
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            release.send(()).unwrap();
            (account_sent, extra_account_rx)
        };
        let (result, (account_sent, _extra_account_rx)) = tokio::join!(serve, probe);
        result.unwrap();
        assert_eq!(
            account_sent, 8,
            "account channel must stay paused at PARKED_LIMIT (only 8 buffered, 0 drained)"
        );
        let parked_account = pending
            .iter()
            .filter(|q| q.command().waits_behind_sign_in_check())
            .count();
        assert_eq!(
            parked_account,
            sign_in_reads::PARKED_LIMIT,
            "defer_commands_until must not admit account commands beyond PARKED_LIMIT"
        );
    }

    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    #[cfg(feature = "test-policy-overrides")]
    async fn due_convergence_interleaves_with_a_backlog_of_worker_commands() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let alice = home.create_account("alice").unwrap();
        let bob = home.create_account("bob").unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            crate::MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(100)
                .with_dev_scheduled_convergence_delay_ms(60_000),
        )
        .with_test_relay_client(relay.clone());
        crate::tests::remember_test_member_inbox(&app, &bob.account_id_hex, "wss://relay.example");
        let runtime = super::super::MarmotAppRuntime::new(app.clone());
        runtime.reconcile_accounts().await.unwrap();
        runtime.publish_key_package("bob").await.unwrap();
        let first = runtime
            .create_group(
                "alice",
                "first",
                std::slice::from_ref(&bob.account_id_hex),
                None,
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let second = runtime
            .create_group(
                "alice",
                "second",
                std::slice::from_ref(&bob.account_id_hex),
                None,
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        // The creates' Welcome waves run beside the worker (mdk#3466): Bob
        // must hold each group before its commit reaches him.
        timeout(Duration::from_secs(10), runtime.drain_in_flight_work())
            .await
            .expect("the creates' Welcome waves settle")
            .unwrap();
        runtime.catch_up_accounts().await.unwrap();
        let commands = runtime.accounts().worker_commands("bob").await.unwrap();
        runtime
            .update_group_profile("alice", &first, Some("first changed".into()), None)
            .await
            .unwrap();
        runtime
            .update_group_profile("alice", &second, Some("second changed".into()), None)
            .await
            .unwrap();
        // Wait for durable evidence that both inbound commits have armed a pass,
        // rather than assuming the second delivery beats the first timer.
        use cgka_traits::storage::ConvergencePassStorage;
        let storage = app.account_storage("bob").unwrap();
        let app = storage.app_storage();
        timeout(Duration::from_secs(30), async {
            loop {
                if storage.convergence_pass(&first).unwrap().is_some()
                    && storage.convergence_pass(&second).unwrap().is_some()
                {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both inbound commits arm durable convergence passes");
        // Only Bob participates in the barrier and queue assertion. Alice's
        // real publications above already supplied all the recovery work.
        runtime
            .accounts()
            .workers
            .lock()
            .await
            .remove(&alice.account_id_hex)
            .unwrap()
            .shutdown()
            .await;
        // Lost history remains independent of the runnable local passes.
        app.record_account_recovery_loss(
            "bob",
            storage_sqlite::RecoveryLossCause::Queue,
            771,
            1,
            crate::unix_now_seconds(),
        )
        .unwrap();
        let first_pass = Arc::new(tokio::sync::Barrier::new(2));
        runtime
            .shared_services()
            .set_next_scheduled_convergence_barrier(first_pass.clone());
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(120)).await;
        tokio::time::resume();
        timeout(Duration::from_secs(30), first_pass.wait())
            .await
            .expect("first recovery pass starts with both group deadlines due");
        let next_pass = Arc::new(tokio::sync::Barrier::new(2));
        runtime
            .shared_services()
            .set_next_scheduled_convergence_barrier(next_pass.clone());
        let mut responses = Vec::new();
        for _ in 0..8 {
            let (respond, response) = ReadReply::unobserved();
            commands
                .try_send(AccountWorkerCommand::GroupRecoveryStatus {
                    group_id: first.clone(),
                    respond,
                })
                .expect("the held worker's command queue has capacity");
            responses.push(response);
        }
        first_pass.wait().await;
        timeout(Duration::from_secs(30), next_pass.wait())
            .await
            .expect("recovery progresses despite queued commands");
        let queued_count = responses.len();
        let mut remaining = Vec::new();
        for mut response in responses {
            match response.try_recv() {
                Ok(result) => {
                    result.expect("a completed queued command must succeed");
                }
                Err(oneshot::error::TryRecvError::Empty) => remaining.push(response),
                Err(oneshot::error::TryRecvError::Closed) => {
                    panic!("the worker dropped a queued command without replying");
                }
            }
        }
        let completed = queued_count - remaining.len();
        assert!(
            completed <= 1,
            "a due group must run after at most one queued command, observed {completed}"
        );
        next_pass.wait().await;
        timeout(Duration::from_secs(5), async {
            for response in remaining {
                response
                    .await
                    .expect("the worker must reply to every queued command")
                    .expect("every queued command must succeed");
            }
        })
        .await
        .expect("recovery must not starve the queued commands");
        runtime.drain_in_flight_work().await.unwrap();
        runtime.shutdown_and_close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recovery_warning_notifications_survive_projection_checkpoints() {
        let dir = tempfile::tempdir().unwrap();
        let (app, account) = alice_app(&dir);
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("recovery notifications", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let epoch = client.runtime.group_record(&group_id).unwrap().epoch;
        let (events, mut received) = RuntimeEventSender::channel(16);
        let worker_events = WorkerEvents::new(&events, &account.account_id_hex, "alice");
        worker_events.publish_client_pending_projection_updates(&mut client);
        while received.try_recv().is_ok() {}
        use cgka_traits::storage::GroupStorage;
        // Pause automatic rejoin maintenance so the synthetic parked record
        // below stays in place while we exercise projection checkpointing.
        client.runtime.pause_maintenance();
        let storage = app.account_storage("alice").unwrap();
        let mut unrecoverable = storage.get_group(&group_id).unwrap();
        unrecoverable.unrecoverable = true;
        storage.put_group(&unrecoverable).unwrap();
        let request_id = [0x42; 32];
        let future = crate::unix_now_seconds() + 3_600;
        storage
            .put_group_recovery(&storage_sqlite::GroupRecoveryRecord {
                group_id: group_id.clone(),
                request_id,
                role: storage_sqlite::GroupRecoveryRole::Recipient,
                peer: cgka_traits::MemberId::new(vec![1; 32]),
                leaf_index: 0,
                local_state_token: Some([2; 32]),
                expires_at: future,
                retry_at: future,
                attempts: 32,
                total_attempts: 32,
                candidate_set_hash: None,
                native_epoch: Some(epoch),
                observed_epoch: None,
                remote_rearmed: false,
                commit_started_at: None,
                phase: storage_sqlite::GroupRecoveryPhase::Parked,
                message: cgka_traits::group_recovery::GroupRecoveryMessage {
                    group_id: group_id.clone(),
                    request_id,
                    expires_at: future,
                    body: cgka_traits::group_recovery::GroupRecoveryBody::Request {
                        device_key_hash: [3; 32],
                    },
                },
                outbound: None,
                commit_id: None,
            })
            .unwrap();
        client.mark_recovery_status_changed(&group_id);
        client
            .finish_scheduled_convergence_effects(
                &group_id,
                &marmot_session::AccountDeviceEffects::default(),
            )
            .await
            .unwrap();
        assert!(
            client.pending_group_projection_updates.is_empty(),
            "the checkpoint consumed the storage delta"
        );
        worker_events.publish_client_pending_projection_updates(&mut client);
        assert!(
            matches!(received.try_recv().unwrap(), MarmotAppEvent::GroupStateUpdated { group_id: updated, .. } if updated == group_id)
        );
        assert!(
            client
                .group_recovery_status(&group_id)
                .unwrap()
                .automatic_recovery_failed
        );
        worker_events.publish_client_pending_projection_updates(&mut client);
        assert!(
            received.try_recv().is_err(),
            "a status transition is broadcast once"
        );
        storage
            .delete_group_recovery(
                &group_id,
                storage_sqlite::GroupRecoveryRole::Recipient,
                &request_id,
            )
            .unwrap();
        client.mark_recovery_status_changed(&group_id);
        worker_events.publish_client_pending_projection_updates(&mut client);
        assert!(
            matches!(received.try_recv().unwrap(), MarmotAppEvent::GroupStateUpdated { group_id: updated, .. } if updated == group_id)
        );
        assert!(
            !client
                .group_recovery_status(&group_id)
                .unwrap()
                .automatic_recovery_failed
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn history_notice_changes_publish_once_per_transition() {
        use crate::client::history_recovery::history_notices::park_recovery_for_test;
        let dir = tempfile::tempdir().unwrap();
        let (app, account) = alice_app(&dir);
        let mut client = app.client("alice").await.unwrap();
        let group_id = client
            .create_group("history notices", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let epoch = client.runtime.group_record(&group_id).unwrap().epoch.0;
        let storage = app.account_storage("alice").unwrap();
        let arm = |epoch| {
            storage
                .app_storage()
                .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
                    group_id_hex: hex::encode(group_id.as_slice()),
                    stalled_epoch: epoch,
                }])
                .unwrap()
        };
        arm(epoch);
        let (events, mut received) = RuntimeEventSender::channel(16);
        let publish = |client: &mut AppClient| {
            WorkerEvents::new(&events, &account.account_id_hex, "alice")
                .publish_client_pending_projection_updates(client);
        };
        publish(&mut client);
        while received.try_recv().is_ok() {}
        let gap = storage
            .app_storage()
            .pending_recovery_demands()
            .unwrap()
            .into_iter()
            .find(|demand| demand.cause == storage_sqlite::RecoveryCause::EpochGap)
            .unwrap()
            .ticket
            .id;
        let expect_change = |received: &mut broadcast::Receiver<MarmotAppEvent>| {
            assert!(matches!(
                received.try_recv().unwrap(),
                MarmotAppEvent::RecoveryStatusChanged { account_id_hex, account_label }
                    if account_id_hex == account.account_id_hex && account_label == "alice"
            ));
            assert!(matches!(
                received.try_recv().unwrap(),
                MarmotAppEvent::HistoryNoticesChanged { account_id_hex, account_label }
                    if account_id_hex == account.account_id_hex && account_label == "alice"
            ));
            assert!(matches!(
                received.try_recv().unwrap(),
                MarmotAppEvent::GroupStateUpdated { group_id: updated, .. } if updated == group_id
            ));
            assert!(received.try_recv().is_err());
        };

        // Parking appears once.
        park_recovery_for_test(&storage, gap);
        publish(&mut client);
        expect_change(&mut received);
        publish(&mut client);
        assert!(received.try_recv().is_err(), "an unchanged set is quiet");

        // Dismissal disappears once, from the command's own publication.
        let notice = client.history_notices().unwrap().remove(0);
        assert!(client.dismiss_history_notice(&notice.notice_id).unwrap());
        WorkerEvents::new(&events, &account.account_id_hex, "alice").account_changes(&mut client);
        expect_change(&mut received);

        // New evidence reopens the retired gap as pending debt, which is not
        // a notice; parking it again is a new occurrence, and un-parking it by
        // yet newer evidence removes that notice.
        arm(epoch + 1);
        publish(&mut client);
        assert!(received.try_recv().is_err());
        park_recovery_for_test(&storage, gap);
        publish(&mut client);
        expect_change(&mut received);
        assert_ne!(
            client.history_notices().unwrap()[0].notice_id,
            notice.notice_id
        );
        arm(epoch + 2);
        publish(&mut client);
        expect_change(&mut received);
        assert!(client.history_notices().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejoin_decisions_answer_during_startup_hydration() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _) = alice_app(&dir);
        let mut client = app.client("alice").await.unwrap();
        let (events, _) = RuntimeEventSender::channel(16);
        let mut deferred = Vec::new();
        let mut setup = None;
        let id = cgka_traits::MessageId::new(vec![0x75; 32]);
        let (respond, mut confirm) = oneshot::channel();
        handle_startup_hydration_command(
            &mut client,
            QueuedCommand::unobserved(AccountWorkerCommand::ConfirmGroupRejoin {
                welcome_id: id.clone(),
                token: vec![0; 32],
                respond,
            }),
            &mut deferred,
            WorkerEvents::new(&events, "", "alice"),
            &RuntimeSharedServices::default(),
            &mut setup,
        )
        .await;
        assert!(
            confirm
                .try_recv()
                .expect("confirm must answer without deferral")
                .is_err()
        );
        let (respond, mut decline) = oneshot::channel();
        handle_startup_hydration_command(
            &mut client,
            QueuedCommand::unobserved(AccountWorkerCommand::DeclineGroupRejoin {
                welcome_id: id,
                respond,
            }),
            &mut deferred,
            WorkerEvents::new(&events, "", "alice"),
            &RuntimeSharedServices::default(),
            &mut setup,
        )
        .await;
        assert!(
            decline
                .try_recv()
                .expect("decline must answer without deferral")
                .is_err()
        );
        assert!(
            deferred.is_empty(),
            "unrelated hydration must not retain rejoin decisions"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inline_confirm_group_rejoin_answers_even_while_media_permits_are_held() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let _alice_acc = home.create_account("alice").unwrap();
        let bob_acc = home.create_account("bob").unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        crate::tests::remember_test_member_inbox(
            &app,
            &bob_acc.account_id_hex,
            "wss://relay.example",
        );

        let mut alice = app.client("alice").await.unwrap();
        let mut bob = app.client("bob").await.unwrap();
        bob.publish_key_package().await.unwrap();
        let group_id = alice
            .create_group("inline-rejoin-permits", &[])
            .await
            .unwrap()
            .operation
            .unwrap();

        async fn deliver_pending_welcomes(
            bob_client: &mut AppClient,
            relay: &ScriptedPushRelayClient,
            from_idx: usize,
        ) {
            let events = relay.published_events.lock().unwrap()[from_idx..].to_vec();
            for ev in events {
                if ev.kind == 1059 {
                    bob_client
                        .ingest_received_delivery(cgka_traits::TransportDelivery {
                            account_id: bob_client.runtime.self_id().clone(),
                            group_id_hint: None,
                            message: ev.to_transport_message().unwrap(),
                            received_at: cgka_traits::transport::Timestamp(
                                crate::unix_now_seconds(),
                            ),
                            source: cgka_traits::TransportDeliverySource {
                                transport: cgka_traits::transport::TransportSource("nostr".into()),
                                plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                                endpoint: None,
                                subscription_id: None,
                                wire: None,
                            },
                        })
                        .await
                        .unwrap();
                }
            }
        }

        let c1 = relay.published_events.lock().unwrap().len();
        alice
            .invite_members(&group_id, &[bob_acc.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("alice invites bob");
        deliver_pending_welcomes(&mut bob, &relay, c1).await;
        assert!(bob.state_group_record(&group_id).is_some());

        // Remove Bob behind his back (never deliver the removal commit) and re-invite inline.
        alice
            .remove_members(&group_id, &[bob_acc.account_id_hex.as_str()])
            .await
            .unwrap();
        bob.publish_key_package().await.unwrap();
        let c2 = relay.published_events.lock().unwrap().len();
        alice
            .invite_members(&group_id, &[bob_acc.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("alice re-invites bob inline");
        deliver_pending_welcomes(&mut bob, &relay, c2).await;

        let offer = bob
            .group_recovery_status(&group_id)
            .unwrap()
            .rejoin_invitations
            .pop()
            .expect("inline rejoin offer stored");
        let welcome_id = cgka_traits::MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
        let token = hex::decode(&offer.local_state_token).unwrap();

        let (events, _) = RuntimeEventSender::channel(16);
        let shared = RuntimeSharedServices::default();
        let mut scheduled_convergence = ScheduledConvergence::new(Duration::ZERO);
        let unit = WorkerUnitGauge::default();
        let (commands_tx, host_rx) = WorkerCommands::host_channel(8, unit.clone());
        let (mut inbox, _own) = WorkerInbox::new_host(host_rx);
        let mut pending = VecDeque::new();
        let (media_http, _media_rx) = media_http_context(MEDIA_HTTP_IN_FLIGHT_LIMIT);
        let mut held_permits = Vec::new();
        for _ in 0..MEDIA_HTTP_IN_FLIGHT_LIMIT {
            held_permits.push(media_http.permits.clone().try_acquire_owned().unwrap());
        }
        assert_eq!(media_http.permits.available_permits(), 0);

        let (respond, confirm) = oneshot::channel();
        commands_tx
            .try_send(AccountWorkerCommand::ConfirmGroupRejoin {
                welcome_id,
                token,
                respond,
            })
            .unwrap();
        let queued = inbox.try_recv().unwrap();

        handle_account_worker_command(
            &mut bob,
            queued,
            AccountWorkerCommandContext {
                commands: &mut inbox,
                pending: &mut pending,
                app: &app,
                publish: WorkerEvents::new(&events, &bob_acc.account_id_hex, "bob"),
                shared: &shared,
                media_http: &media_http,
                scheduled_convergence: &mut scheduled_convergence,
                recovery_runner: None,
                unit: &unit,
                sign_in_held: false,
            },
        )
        .await;

        assert!(
            pending.is_empty(),
            "ConfirmGroupRejoin must not block behind held media permits"
        );
        assert!(
            media_http
                .pending_confirm_rejoins
                .lock()
                .unwrap()
                .is_empty(),
            "inline rejoin confirmation must complete immediately without queueing for a media permit"
        );
        let status = confirm
            .await
            .unwrap()
            .expect("real inline rejoin offer must confirm while all media permits are held");
        assert!(status.rejoin_invitations.is_empty());
        assert!(bob.send(&group_id, b"after-inline-rejoin").await.is_ok());
        drop(held_permits);
    }

    #[test]
    fn generated_setup_priority_selects_the_exact_durable_initial_key_package() {
        for phase in [
            AccountSetupPhase::LocalReady,
            AccountSetupPhase::BootstrapPublicationStarted,
            AccountSetupPhase::BootstrapPublicationConfirmed,
            AccountSetupPhase::KeyPackagePublicationStarted,
        ] {
            assert_eq!(
                setup_key_package_priority(Ok(Some(setup_state(
                    AccountSetupKind::GeneratedIdentity,
                    phase,
                ))))
                .unwrap(),
                SetupKeyPackagePriority::PublishExactDurableInitial,
                "phase {phase:?} must select the lifecycle-owned initial KeyPackage"
            );
        }
    }

    #[test]
    fn external_setup_priority_requires_key_package_intent() {
        for phase in [
            AccountSetupPhase::LocalStateCreated,
            AccountSetupPhase::LocalReady,
            AccountSetupPhase::BootstrapPublicationStarted,
            AccountSetupPhase::BootstrapPublicationConfirmed,
            AccountSetupPhase::KeyPackagePublicationStarted,
            AccountSetupPhase::KeyPackagePublicationConfirmed,
        ] {
            let priority = setup_key_package_priority(Ok(Some(setup_state(
                AccountSetupKind::ExternalSigner,
                phase,
            ))))
            .unwrap();
            assert_eq!(
                priority == SetupKeyPackagePriority::ExternalRequest,
                phase == AccountSetupPhase::KeyPackagePublicationStarted,
                "phase {phase:?}"
            );
        }
    }

    #[test]
    fn setup_priority_rejects_imported_absent_and_terminal_states() {
        for phase in [
            AccountSetupPhase::LocalReady,
            AccountSetupPhase::BootstrapPublicationStarted,
            AccountSetupPhase::BootstrapPublicationConfirmed,
            AccountSetupPhase::KeyPackagePublicationStarted,
        ] {
            assert_eq!(
                setup_key_package_priority(Ok(Some(setup_state(
                    AccountSetupKind::ImportedIdentity,
                    phase,
                ))))
                .unwrap(),
                SetupKeyPackagePriority::Skip
            );
        }
        for phase in [
            AccountSetupPhase::LocalStateCreated,
            AccountSetupPhase::KeyPackagePublicationConfirmed,
        ] {
            assert_eq!(
                setup_key_package_priority(Ok(Some(setup_state(
                    AccountSetupKind::GeneratedIdentity,
                    phase,
                ))))
                .unwrap(),
                SetupKeyPackagePriority::Skip
            );
        }
        assert_eq!(
            setup_key_package_priority(Ok(None)).unwrap(),
            SetupKeyPackagePriority::Skip
        );
    }

    #[test]
    fn setup_state_lookup_failure_never_enters_the_publication_lane() {
        let error = setup_key_package_priority(Err(AccountHomeError::AccountSetupStateMissing))
            .expect_err("lookup failure must be surfaced");

        assert!(matches!(error, AppError::AccountHome(_)));
    }

    fn test_group_id(byte: u8) -> GroupId {
        GroupId::new(vec![byte])
    }

    pub(super) fn media_http_context(
        limit: usize,
    ) -> (MediaHttpContext, mpsc::UnboundedReceiver<MediaHttpDone>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            MediaHttpContext {
                product: Default::default(),
                tx,
                permits: Arc::new(Semaphore::new(limit)),
                prepared_group_image_uploads: Arc::new(Mutex::new(HashSet::new())),
                history_blobs: HistoryBlobFlights::default(),
                pending_confirm_rejoins: Mutex::new(VecDeque::new()),
                pending_accept_external_tree_invites: Mutex::new(VecDeque::new()),
                backup_background_conditions: watch::channel(
                    crate::runtime::BackupBackgroundConditions::default(),
                )
                .0,
                tasks: WorkerTaskScope::new(),
            },
            rx,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn avatar_dispatch_shares_media_capacity_and_holds_it_through_publication() {
        let store = storage_sqlite::SqliteAccountStorage::in_memory_for_test()
            .unwrap()
            .app_storage();
        for n in 0..5 {
            store
                .request_avatar_acquisition(
                    &format!("owner-{n}"),
                    &storage_sqlite::SelectedAvatar::RemoteImage {
                        url: "https://example.com/avatar".into(),
                        cache_key: format!("source-{n}"),
                    },
                    false,
                )
                .unwrap();
        }
        let (media_http, mut completions) = media_http_context(4);
        let foreground = reserve_media_http(&media_http);
        let mut resumed = false;
        dispatch_avatar_acquisition(
            &store,
            &media_http,
            true,
            &mut resumed,
            &mut false,
            |_| async {
                Ok(storage_sqlite::AvatarImage::new(
                    vec![1; 8],
                    storage_sqlite::AvatarImageFormat::Png,
                    1,
                    1,
                )
                .unwrap())
            },
        )
        .unwrap();
        dispatch_avatar_acquisition(
            &store,
            &media_http,
            true,
            &mut resumed,
            &mut false,
            |_| async { panic!("another background pass must preserve the foreground slot") },
        )
        .unwrap();
        assert_eq!(media_http.permits.available_permits(), 1);
        let mut reserved = Vec::new();
        for _ in 0..2 {
            let done = timeout(Duration::from_secs(2), completions.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(media_http.permits.available_permits(), 1);
            let MediaHttpCompletion::Avatar { job, result } = &done.completion else {
                panic!("avatar completion");
            };
            store
                .complete_avatar_acquisition(job, result.as_ref().unwrap(), None)
                .unwrap();
            drop(done);
            // Reserve the freed slot to keep the assertion identical each pass.
            reserved.push(reserve_media_http(&media_http));
        }
        drop(foreground);
        assert_eq!(store.avatar_cache_usage().unwrap().byte_count, 16);
        assert!(
            store
                .claim_avatar_acquisition(crate::unix_now_seconds())
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn avatar_dispatch_skips_public_jobs_when_disabled() {
        use storage_sqlite::{ChatListAvatar, SelectedAvatar};

        let store = storage_sqlite::SqliteAccountStorage::in_memory_for_test()
            .unwrap()
            .app_storage();
        let public = store
            .request_avatar_acquisition(
                "public",
                &SelectedAvatar::RemoteImage {
                    url: "https://example.com/avatar".into(),
                    cache_key: "public-image".into(),
                },
                true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            store.avatar_work_schedule_for(false).unwrap(),
            (None, false)
        );

        let group = store
            .request_avatar_acquisition(
                "group",
                &SelectedAvatar::EncryptedGroupImage {
                    image: ChatListAvatar {
                        image_hash_hex: "01".repeat(32),
                        image_key_hex: "02".repeat(32),
                        image_nonce_hex: "03".repeat(12),
                        image_upload_key_hex: "04".repeat(32),
                        media_type: Some("image/png".into()),
                    },
                    cache_key: "group-image".into(),
                },
                false,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            store.avatar_work_schedule_for(false).unwrap(),
            (Some(0), false)
        );

        let (media_http, mut completions) = media_http_context(4);
        dispatch_avatar_acquisition(
            &store,
            &media_http,
            false,
            &mut false,
            &mut false,
            |source| {
                assert!(matches!(source, SelectedAvatar::EncryptedGroupImage { .. }));
                async {
                    Ok(storage_sqlite::AvatarImage::new(
                        vec![1; 8],
                        storage_sqlite::AvatarImageFormat::Png,
                        1,
                        1,
                    )
                    .unwrap())
                }
            },
        )
        .unwrap();
        let done = timeout(Duration::from_secs(2), completions.recv())
            .await
            .unwrap()
            .unwrap();
        let MediaHttpCompletion::Avatar { job, result } = &done.completion else {
            panic!("avatar completion");
        };
        assert_eq!(job.reference, group);
        store
            .complete_avatar_acquisition(job, result.as_ref().unwrap(), None)
            .unwrap();
        assert_eq!(
            store.avatar_work_schedule_for(false).unwrap(),
            (None, false)
        );
        assert_eq!(
            store
                .claim_avatar_acquisition(0)
                .unwrap()
                .unwrap()
                .reference,
            public
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn avatar_shutdown_cancels_io_and_leaves_resumable_intent() {
        let store = storage_sqlite::SqliteAccountStorage::in_memory_for_test()
            .unwrap()
            .app_storage();
        let reference = store
            .request_avatar_acquisition(
                "owner",
                &storage_sqlite::SelectedAvatar::RemoteImage {
                    url: "https://example.com/avatar".into(),
                    cache_key: "source".into(),
                },
                false,
            )
            .unwrap()
            .unwrap();
        let (media_http, mut completions) = media_http_context(2);
        let permits = media_http.permits.clone();
        let (started_tx, mut started_rx) = mpsc::unbounded_channel();
        let (dropped_tx, mut dropped_rx) = mpsc::unbounded_channel();
        struct CancelProbe(mpsc::UnboundedSender<()>);
        impl Drop for CancelProbe {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }
        dispatch_avatar_acquisition(&store, &media_http, true, &mut false, &mut false, |_| {
            let started = started_tx.clone();
            let dropped = dropped_tx.clone();
            async move {
                let _guard = CancelProbe(dropped);
                started.send(()).unwrap();
                std::future::pending().await
            }
        })
        .unwrap();
        timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .unwrap()
            .unwrap();
        drop(media_http);
        timeout(Duration::from_secs(2), dropped_rx.recv())
            .await
            .unwrap()
            .unwrap();
        // The aborted task may still be dropping its permit on another thread.
        drop(
            timeout(Duration::from_secs(2), permits.acquire_many(2))
                .await
                .expect("cancelled avatar I/O releases its permit")
                .unwrap(),
        );
        assert_eq!(permits.available_permits(), 2);
        assert!(completions.recv().await.is_none());
        assert_eq!(
            store.avatar_status(&reference, 0).unwrap().availability,
            storage_sqlite::AvatarAvailability::Missing
        );
        store.resume_avatar_acquisition().unwrap();
        assert_eq!(
            store
                .claim_avatar_acquisition(0)
                .unwrap()
                .unwrap()
                .reference,
            reference
        );
    }

    #[test]
    fn prepared_group_image_upload_reservation_rejects_duplicate_until_release() {
        let (media_http, _completions) = media_http_context(1);
        reserve_prepared_group_image_upload(&media_http, "upload-1").unwrap();
        assert!(prepared_group_image_upload_is_in_flight(
            &media_http,
            "upload-1"
        ));
        assert!(matches!(
            reserve_prepared_group_image_upload(&media_http, "upload-1"),
            Err(AppError::AccountWorkerBusy)
        ));

        release_prepared_group_image_upload(&media_http, "upload-1");
        assert!(!prepared_group_image_upload_is_in_flight(
            &media_http,
            "upload-1"
        ));
        reserve_prepared_group_image_upload(&media_http, "upload-1").unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn media_http_capacity_stays_reserved_until_completion_is_consumed() {
        let (media_http, mut completions) = media_http_context(1);
        let permit = reserve_media_http(&media_http);
        let (respond, _response) = oneshot::channel();
        spawn_media_http(
            &media_http,
            permit,
            async { Ok(Vec::new()) },
            move |result| MediaHttpCompletion::GroupImage { result, respond },
        );

        let completion = timeout(Duration::from_secs(1), completions.recv())
            .await
            .expect("HTTP work completes")
            .expect("worker completion channel remains open");
        assert!(
            media_http.permits.clone().try_acquire_owned().is_err(),
            "a queued whole-blob result must continue to consume capacity"
        );

        drop(completion);
        let _permit = reserve_media_http(&media_http);
    }

    /// Hold 7 of step 3 of the runtime-concurrency pass, flipped by its PR 3
    /// (the other holds are in `writer_hold_tests`): with every media transfer
    /// permit taken, a media command parks in the writer's own queue, while
    /// commands behind it are still served.
    // Pauses the clock, which needs the current-thread runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn full_media_capacity_queues() {
        let admission = Arc::new(Semaphore::new(super::super::MEDIA_COMMAND_QUEUE_LIMIT));
        let dir = tempfile::tempdir().unwrap();
        let (app, account) = alice_app(&dir);
        let client = app.client("alice").await.unwrap();
        let png = include_bytes!("../../tests/fixtures/images/1x1.png");
        let staged = client
            .stage_prepared_initial_group_image(png, "image/png")
            .unwrap();
        client
            .finish_initial_group_image_upload(&staged.upload_id, &Ok(()))
            .unwrap();
        let (respond, _response) = oneshot::channel();
        assert!(
            AccountWorkerCommand::UploadPreparedGroupImage {
                admission: admission.clone().try_acquire_owned().unwrap(),
                upload_id: "missing".into(),
                server: None,
                respond,
            }
            .needs_media_slot()
        );
        drop(client);

        // Fill the startup channel before spawning the real worker.
        let (commands, receiver) = WorkerCommands::host_channel(8, WorkerUnitGauge::default());
        let mut transfers = Vec::new();
        for _ in 0..MEDIA_HTTP_IN_FLIGHT_LIMIT {
            let (started, start) = oneshot::channel();
            let (release, wait) = oneshot::channel();
            let (respond, response) = oneshot::channel();
            commands
                .try_send(AccountWorkerCommand::HoldMediaHttp {
                    admission: admission.clone().try_acquire_owned().unwrap(),
                    started,
                    release: wait,
                    respond,
                })
                .unwrap();
            transfers.push((start, release, response));
        }
        let (respond, mut queued) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::DownloadGroupImage {
                admission: admission.clone().try_acquire_owned().unwrap(),
                group_id: GroupId::new(vec![1; 16]),
                respond,
            })
            .unwrap();
        let (respond, drained) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::Drain { respond })
            .unwrap();
        let shared = RuntimeSharedServices::default();
        let startup = Arc::new(tokio::sync::Barrier::new(2));
        shared.set_next_startup_sync_barrier(startup.clone());
        let (events, _) = RuntimeEventSender::channel(8);
        let (ready, readiness) = oneshot::channel();
        let (shutdown, shutdown_rx) = oneshot::channel();
        let (read_state_tx, read_state) = crate::client::read_state::read_state_channel();
        let tasks = WorkerTaskScope::new();
        let worker = spawn_app_runtime_account_worker(
            AccountWorkerRuntime {
                app: app.clone(),
                account_label: "alice".into(),
                account_id_hex: account.account_id_hex.clone(),
                relay_plane: app.inner.relay_plane.clone(),
                events,
                lifecycle: shared.lifecycle(),
                shared: shared.clone(),
                unlinked: oneshot::channel().0,
                unit: WorkerUnitGauge::default(),
                read_state: read_state_tx,
                relay_checks: tokio::sync::watch::channel(Default::default()).0,
                tasks: tasks.clone(),
            },
            receiver,
            ready,
            AccountStartupProgress::new(shared.observer.performance(), Arc::default()),
            shutdown_rx,
        );
        let runtime = super::super::MarmotAppRuntime::new(app.clone());
        let manager = runtime.accounts();
        manager.workers.lock().await.insert(
            account.account_id_hex.clone(),
            ManagedAccountWorker {
                ready: true,
                handle: worker,
                commands: commands.clone(),
                shutdown,
                media_admission: admission.clone(),
                unit: Default::default(),
                read_state,
                relay_checks: tokio::sync::watch::channel(Default::default()).1,
                tasks,
            },
        );
        timeout(Duration::from_secs(5), readiness)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), startup.wait())
            .await
            .unwrap();
        // Every preceding command entered startup replay.
        held_unit_took_queued_commands(&commands).await;
        timeout(Duration::from_secs(5), startup.wait())
            .await
            .unwrap();
        let mut active = Vec::new();
        for (start, release, response) in transfers {
            timeout(Duration::from_secs(5), start)
                .await
                .unwrap()
                .unwrap();
            active.push((release, response));
        }
        timeout(Duration::from_secs(5), drained)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            queued.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        // The steady-state receiver must also stay live behind parked media.
        let (started, mut next_start) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let (respond, response) = oneshot::channel();
        commands
            .send(AccountWorkerCommand::HoldMediaHttp {
                admission: admission.clone().try_acquire_owned().unwrap(),
                started,
                release: wait,
                respond,
            })
            .await
            .unwrap();
        let (respond, drained) = oneshot::channel();
        commands
            .send(AccountWorkerCommand::Drain { respond })
            .await
            .unwrap();
        timeout(Duration::from_secs(5), drained)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            next_start.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        // Fill the remaining admission budget through the real caller API.
        let mut callers = Vec::new();
        for _ in 0..super::super::MEDIA_COMMAND_QUEUE_LIMIT - 2 {
            let manager = manager.clone();
            callers.push(tokio::spawn(async move {
                manager
                    .download_group_blossom_image("alice", &GroupId::new(vec![1; 16]))
                    .await
            }));
        }
        timeout(Duration::from_secs(5), async {
            while admission.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let mut waiting = Box::pin(manager.media_worker_commands("alice"));
        std::future::poll_fn(|cx| {
            assert!(
                waiting.as_mut().poll(cx).is_pending(),
                "ninth media command waits before enqueue"
            );
            std::task::Poll::Ready(())
        })
        .await;

        // Caller cancellation cannot release the permit retained by its queued command.
        let cancelled = callers.remove(0);
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        assert_eq!(admission.available_permits(), 0);
        let status = timeout(
            Duration::from_secs(5),
            manager.upload_prepared_group_image("alice", staged.upload_id.clone()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            status.state,
            crate::AppPreparedGroupImageUploadState::Uploaded
        );
        let (respond, drained) = oneshot::channel();
        commands
            .send(AccountWorkerCommand::Drain { respond })
            .await
            .unwrap();
        timeout(Duration::from_secs(5), drained)
            .await
            .unwrap()
            .unwrap();

        // Consuming one completion admits the parked download; its preparation
        // error frees that slot for the next transfer, without a busy response.
        let (first_release, first_response) = active.remove(0);
        first_release.send(()).unwrap();
        timeout(Duration::from_secs(5), first_response)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let result = timeout(Duration::from_secs(5), queued)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
        assert!(!matches!(result, Err(AppError::AccountWorkerBusy)));
        timeout(Duration::from_secs(5), next_start)
            .await
            .unwrap()
            .unwrap();
        let (_, admitted) = timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
        drop(admitted);
        active.push((release, response));
        for (release, response) in active {
            release.send(()).unwrap();
            timeout(Duration::from_secs(5), response)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
        for caller in callers {
            let result = timeout(Duration::from_secs(5), caller)
                .await
                .unwrap()
                .unwrap();
            assert!(result.is_err());
            assert!(!matches!(result, Err(AppError::AccountWorkerBusy)));
        }
        let _held = admission
            .clone()
            .acquire_many_owned(super::super::MEDIA_COMMAND_QUEUE_LIMIT as u32)
            .await
            .unwrap();
        let mut waiting = Box::pin(manager.media_worker_commands("alice"));
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::pause();
        tokio::time::advance(super::super::APP_RUNTIME_LONG_WORKER_RESPONSE_WAIT).await;
        assert!(matches!(
            waiting.await,
            Err(AppError::AccountWorkerResponseTimedOut)
        ));
        tokio::time::resume();
        let mut waiting = Box::pin(manager.media_worker_commands("alice"));
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        runtime.shutdown().await;
        assert!(matches!(
            timeout(Duration::from_secs(5), waiting).await.unwrap(),
            Err(AppError::TransportClosed)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prepared_group_image_upload_failure_is_durable_and_returned_as_error() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _) = alice_app(&dir);
        let mut client = app.client("alice").await.unwrap();
        let png = include_bytes!("../../tests/fixtures/images/1x1.png");
        let staged = client
            .stage_prepared_initial_group_image(png, "image/png")
            .unwrap();

        let (media_http, _completions) = media_http_context(1);
        reserve_prepared_group_image_upload(&media_http, &staged.upload_id).unwrap();
        let permit = reserve_media_http(&media_http);
        let (respond, response) = oneshot::channel();
        let done = MediaHttpDone {
            cancellation: None,
            permit,
            completion: MediaHttpCompletion::PreparedGroupImageUpload {
                upload_id: staged.upload_id.clone(),
                result: Err(AppError::BlobStore("injected upload failure".into())),
                respond,
                started_at: Instant::now(),
            },
        };

        complete_media_http(
            &mut client,
            done,
            &RuntimeSharedServices::default(),
            &media_http,
        )
        .await;

        let error = response
            .await
            .unwrap()
            .expect_err("a durable failed status must not turn upload failure into success");
        assert_eq!(error.privacy_safe_kind(), "blob_store");
        let status = client
            .prepared_initial_group_image_status(&staged.upload_id)
            .unwrap();
        assert_eq!(
            status.state,
            crate::AppPreparedGroupImageUploadState::Failed
        );
        assert_eq!(status.attempt_count, 1);
        assert_eq!(status.last_error_kind.as_deref(), Some("blob_store"));
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_media_http_context_cancels_active_work_and_releases_capacity() {
        struct CancellationWitness(Option<oneshot::Sender<()>>);

        impl Drop for CancellationWitness {
            fn drop(&mut self) {
                if let Some(cancelled) = self.0.take() {
                    let _ = cancelled.send(());
                }
            }
        }

        let (media_http, _completions) = media_http_context(1);
        let permits = media_http.permits.clone();
        let permit = reserve_media_http(&media_http);
        let (started_tx, started_rx) = oneshot::channel();
        let (cancelled_tx, cancelled_rx) = oneshot::channel();
        let (respond, _response) = oneshot::channel();
        spawn_media_http(
            &media_http,
            permit,
            async move {
                let _witness = CancellationWitness(Some(cancelled_tx));
                let _ = started_tx.send(());
                std::future::pending::<Result<Vec<u8>, AppError>>().await
            },
            move |result| MediaHttpCompletion::GroupImage { result, respond },
        );
        started_rx.await.expect("HTTP future starts");

        drop(media_http);
        timeout(Duration::from_secs(1), cancelled_rx)
            .await
            .expect("worker exit cancels HTTP future")
            .expect("cancellation witness is delivered");
        // The aborted task may still be dropping its permit on another thread.
        drop(
            timeout(Duration::from_secs(1), permits.acquire())
                .await
                .expect("cancelled HTTP work releases its permit")
                .unwrap(),
        );
        assert_eq!(permits.available_permits(), 1);
    }

    #[test]
    fn legacy_message_promotion_completes_and_stops_scheduling() {
        let mut schedule = LegacyMessagePromotionSchedule::new();
        let mut calls = 0;

        let outcome = run_legacy_message_promotion_batch_with(&mut schedule, |limit| {
            calls += 1;
            assert_eq!(limit, LEGACY_MESSAGE_PROMOTION_BATCH_SIZE);
            Ok(storage_sqlite::MessageFormatPromotionProgress {
                promoted: 7,
                has_more: false,
            })
        });
        assert_eq!(outcome, TelemetryOutcome::Success);
        let outcome = run_legacy_message_promotion_batch_with(&mut schedule, |_| {
            calls += 1;
            unreachable!("completed promotion must not call storage again")
        });
        assert_eq!(outcome, TelemetryOutcome::Success, "nothing left to do");

        assert_eq!(calls, 1);
        assert_eq!(schedule.promoted_total, 7);
        assert_eq!(schedule.status, LegacyMessagePromotionStatus::Complete);
    }

    #[test]
    fn legacy_message_promotion_retries_transient_failures() {
        let mut schedule = LegacyMessagePromotionSchedule::new();

        let outcome = run_legacy_message_promotion_batch_with(&mut schedule, |_| {
            Err(marmot_session::SessionError::from(
                cgka_traits::storage::StorageError::Busy("test contention".into()),
            ))
        });
        assert_eq!(
            outcome,
            TelemetryOutcome::Failure,
            "a retried batch still failed"
        );

        assert_eq!(schedule.status, LegacyMessagePromotionStatus::Pending);
        assert_eq!(schedule.promoted_total, 0);
    }

    #[test]
    fn legacy_message_promotion_halts_after_durable_failure() {
        let mut schedule = LegacyMessagePromotionSchedule::new();
        let mut calls = 0;

        let outcome = run_legacy_message_promotion_batch_with(&mut schedule, |_| {
            calls += 1;
            Err(marmot_session::SessionError::from(
                cgka_traits::storage::StorageError::Serialization("malformed legacy row".into()),
            ))
        });
        assert_eq!(outcome, TelemetryOutcome::Failure);
        let outcome = run_legacy_message_promotion_batch_with(&mut schedule, |_| {
            calls += 1;
            unreachable!("durable failure must halt this process's sweep")
        });
        assert_eq!(
            outcome,
            TelemetryOutcome::Success,
            "a halted sweep does nothing"
        );

        assert_eq!(calls, 1);
        assert_eq!(schedule.status, LegacyMessagePromotionStatus::Halted);
        assert_eq!(schedule.promoted_total, 0);
    }

    #[test]
    fn account_error_message_never_carries_transport_error_detail() {
        // Transport errors commonly embed relay URLs (nostr-sdk error strings,
        // per-endpoint failure reasons). RuntimeAccountError messages are
        // persisted into `wn daemon status --json` and host surfaces, so only
        // the stable privacy-safe kind may appear.
        let err = AppError::Transport(cgka_traits::TransportAdapterError::Publish(
            "connect relay: wss://private-relay.example".to_owned(),
        ));
        let message = account_error_message("runtime receive failed", &err);
        assert_eq!(message, "runtime receive failed: transport");
        assert!(!message.contains("private-relay.example"), "{message}");
    }

    #[test]
    fn a_summary_escalation_reaches_subscribers_as_one_typed_event() {
        // The escalation rides the sync summary that observed it, so every worker
        // seam that publishes a summary publishes it. Without this fan-out the
        // signal would stop inside the client — the silent failure the
        // escalation exists to end.
        let (events, mut subscriber) = RuntimeEventSender::channel(4);
        let summary = SyncSummary {
            epoch_stall_escalations: vec![crate::EpochStallEscalation {
                group_id: test_group_id(3),
                stalled_epoch: 12,
                arms: 3,
            }],
            ..SyncSummary::default()
        };

        let publication = publish_app_runtime_summary(
            Emit::Unpublished(Unpublished::NoClient),
            &events,
            "account-id",
            "label",
            &summary,
        );
        assert_eq!(publication.attempted, 1);
        assert_eq!(publication.accepted, 1);
        assert_eq!(publication.no_subscribers, 0);

        assert_eq!(
            subscriber.try_recv().unwrap(),
            MarmotAppEvent::EpochStallEscalated {
                account_id_hex: "account-id".to_owned(),
                account_label: "label".to_owned(),
                group_id: test_group_id(3),
                stalled_epoch: 12,
                arms: 3,
            }
        );
        assert!(
            subscriber.try_recv().is_err(),
            "one escalation must publish exactly one event"
        );
    }

    #[test]
    fn summary_publication_reports_no_subscriber_without_relabeling_app_commit() {
        let (events, receiver) = RuntimeEventSender::channel(4);
        drop(receiver);
        let summary = SyncSummary {
            epoch_stall_escalations: vec![crate::EpochStallEscalation {
                group_id: test_group_id(3),
                stalled_epoch: 12,
                arms: 3,
            }],
            ..SyncSummary::default()
        };
        let publication = publish_app_runtime_summary(
            Emit::Unpublished(Unpublished::NoClient),
            &events,
            "account-id",
            "label",
            &summary,
        );
        assert_eq!(publication.attempted, 1);
        assert_eq!(publication.accepted, 0);
        assert_eq!(publication.no_subscribers, 1);
    }

    #[test]
    fn runtime_summary_message_ref_requires_a_matching_typed_engine_event() {
        let group_id = test_group_id(3);
        let message_id = cgka_traits::MessageId::new(vec![0xabu8; 32]);
        let mut summary = SyncSummary {
            messages: vec![crate::ReceivedMessage {
                authority: None,
                message_id_hex: "cc".repeat(32),
                source_message_id_hex: hex::encode(message_id.as_slice()),
                sender: "sender".into(),
                sender_display_name: None,
                group_id: group_id.clone(),
                source_epoch: 1,
                retention: None,
                plaintext: "test".into(),
                kind: 1,
                tags: Vec::new(),
                recorded_at: 1,
                received_at: 2,
            }],
            ..SyncSummary::default()
        };
        assert!(runtime_summary_message_ref(&summary).is_none());
        summary
            .events
            .push(cgka_traits::engine::GroupEvent::MessageReceived {
                group_id,
                message_id: message_id.clone(),
                sender: cgka_traits::MemberId::new(vec![0x11; 32]),
                sender_leaf_index: None,
                epoch: cgka_traits::EpochId(1),
                payload: Vec::new(),
                retention: None,
                authority: None,
                encrypted_media_secret: None,
            });
        assert_eq!(
            runtime_summary_message_ref(&summary),
            marmot_forensics::v5::EngineMessageRef::from_message_id(message_id.as_slice()).ok()
        );
        summary.messages[0].source_message_id_hex = "dd".repeat(32);
        assert!(runtime_summary_message_ref(&summary).is_none());
    }

    #[test]
    fn retry_delay_for_attempt_backs_off_and_caps() {
        assert_eq!(retry_delay_for_attempt(0), Duration::from_secs(1));
        assert_eq!(retry_delay_for_attempt(1), Duration::from_secs(1));
        assert_eq!(retry_delay_for_attempt(2), Duration::from_secs(2));
        assert_eq!(retry_delay_for_attempt(3), Duration::from_secs(4));
        assert_eq!(
            retry_delay_for_attempt(u32::MAX),
            CONVERGENCE_RETRY_MAX_DELAY
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn push_registration_retry_is_bounded_and_disarms_when_drained() {
        assert_eq!(
            RetryWork::PushRegistration.delay(1),
            RetryWork::PushRegistration.base_delay()
        );
        assert_eq!(
            RetryWork::PushRegistration.delay(u32::MAX),
            RetryWork::PushRegistration.max_delay()
        );

        let (commands, mut received_commands) = test_worker_channel(2);
        let mut scheduled = ScheduledRetry::new(RetryWork::PushRegistration);
        scheduled.observe_pending(true, &commands);
        assert!(scheduled.is_armed());
        let first = received_commands.recv().await.unwrap();
        let AccountWorkerCommand::RetryPushRegistration { respond } = first else {
            panic!("timer must enqueue an internal push retry")
        };
        respond.send(true).unwrap();

        let second = received_commands.recv().await.unwrap();
        let AccountWorkerCommand::RetryPushRegistration { respond } = second else {
            panic!("pending work must enqueue a backed-off retry")
        };
        respond.send(false).unwrap();
        tokio::task::yield_now().await;

        scheduled.observe_pending(false, &commands);
        assert!(!scheduled.is_armed());
    }

    /// An owed push snapshot held back by its group's state arms no retry, and
    /// the first turn after the hold clears arms one, with no command or
    /// member add of its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn held_push_snapshot_is_scheduled_once_its_group_lets_it_send() {
        let dir = tempfile::tempdir().unwrap();
        let (app, account) = alice_app(&dir);
        let mut client = app.client(&account.label).await.unwrap();
        let group = client
            .create_group("held snapshot", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_hex = hex::encode(group.as_slice());
        let epoch = client.runtime.epoch_state(&group).unwrap().epoch().0;
        // Owed once the group's epoch passes the current one.
        assert!(
            app.record_group_push_snapshot_owed(&account.label, &group_hex, epoch)
                .unwrap()
        );
        let (commands, mut received) = test_worker_channel(2);
        let mut scheduled = ScheduledRetry::new(RetryWork::PushRegistration);
        schedule_push_work_after_turn(&mut client, &mut scheduled, &commands);
        assert!(!scheduled.is_armed());

        let now_ms = crate::notifications::unix_now_ms();
        client.test_push_now_ms = Some(now_ms);
        client
            .update_group_profile(&group, Some("held snapshot, renamed"), None)
            .await
            .unwrap();
        let _ = client.take_queued_push_registration_share();
        // While the snapshot's randomized jitter window is still pending,
        // push_timing_owed keeps Job::Push armed without spinning retry immediately.
        schedule_push_work_after_turn(&mut client, &mut scheduled, &commands);
        assert!(!scheduled.is_armed());
        assert!(client.push_timing_owed());

        client.test_push_now_ms = Some(now_ms + 20_000);
        schedule_push_work_after_turn(&mut client, &mut scheduled, &commands);
        assert!(scheduled.is_armed());
        let AccountWorkerCommand::RetryPushRegistration { respond } =
            received.recv().await.unwrap()
        else {
            panic!("a due snapshot must enqueue a push retry")
        };
        let pending = client
            .retry_pending_push_registration_shares_best_effort()
            .await;
        assert!(!pending);
        let _ = respond.send(pending);
        assert_eq!(
            app.group_push_snapshot_owed(&account.label, &group_hex)
                .unwrap(),
            None
        );
        schedule_push_work_after_turn(&mut client, &mut scheduled, &commands);
        tokio::task::yield_now().await;
        assert!(!client.has_due_push_snapshot());
    }

    /// A group message sent where this device has never announced owes the
    /// periodic announce once the device can fetch, and the turn that sent it
    /// arms the push retry that sends it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sent_message_owing_the_periodic_announce_arms_the_push_retry() {
        let dir = tempfile::tempdir().unwrap();
        let (app, account) = alice_app(&dir);
        let mut client = app.client(&account.label).await.unwrap();
        let group = client
            .create_group("periodic announce", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_hex = hex::encode(group.as_slice());
        // The device can fetch and has settled, so it announces as soon as
        // it owes one.
        client.test_push_device_can_fetch = Some(true);
        client.push_announce_timing.catch_up_settle = Duration::ZERO;
        client.advance_push_join_windows().await;
        let (commands, mut received) = test_worker_channel(2);
        let mut scheduled = ScheduledRetry::new(RetryWork::PushRegistration);
        schedule_push_work_after_turn(&mut client, &mut scheduled, &commands);
        assert!(!scheduled.is_armed(), "nothing is owed before a send");

        client.send(&group, b"first message").await.unwrap();
        schedule_push_work_after_turn(&mut client, &mut scheduled, &commands);
        assert!(scheduled.is_armed());
        let AccountWorkerCommand::RetryPushRegistration { respond } =
            received.recv().await.unwrap()
        else {
            panic!("an owed announce must enqueue a push retry")
        };
        let pending = client
            .retry_pending_push_registration_shares_best_effort()
            .await;
        assert!(!pending);
        let _ = respond.send(pending);
        assert!(
            app.group_push_gossip_state(&account.label, &group_hex)
                .unwrap()
                .and_then(|state| state.last_announced_at_ms)
                .is_some()
        );
        assert!(!client.has_due_push_announce());
    }

    /// A sign-out sends no push gossip, so what is owed arms nothing until a
    /// sign-out that ends without a wipe lets it send. An armed retry would
    /// send nothing and be armed again after every turn, ahead of the wipe's
    /// own commands in the queue (mdk#4857).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn owed_push_gossip_schedules_nothing_during_a_sign_out() {
        let dir = tempfile::tempdir().unwrap();
        let (app, account) = alice_app(&dir);
        let mut client = app.client(&account.label).await.unwrap();
        let group = client
            .create_group("signing out", &[])
            .await
            .unwrap()
            .operation
            .expect("no members to resolve");
        client.test_push_device_can_fetch = Some(true);
        client.push_announce_timing.catch_up_settle = Duration::ZERO;
        client.advance_push_join_windows().await;
        // Owes the periodic announce and queues the wake that sends it.
        client.send(&group, b"first message").await.unwrap();
        assert!(client.push_timing_owed());
        assert!(client.has_pending_push_registration_work());
        let (commands, _received) = test_worker_channel(2);
        let mut scheduled = ScheduledRetry::new(RetryWork::PushRegistration);

        let signing_out = app.begin_signing_out(&account.account_id_hex);
        schedule_push_work_after_turn(&mut client, &mut scheduled, &commands);
        assert!(!scheduled.is_armed());
        assert!(!client.push_timing_owed());
        assert!(!client.has_due_push_announce());
        assert!(!client.has_pending_push_registration_work());
        assert!(
            client.take_queued_push_registration_share(),
            "the queued wake is kept for a sign-out that ends without a wipe"
        );
        // A host push command reaches this without going through the retry.
        client.send_due_push_announces().await;
        let gossip = app
            .group_push_gossip_state(&account.label, &hex::encode(group.as_slice()))
            .unwrap()
            .expect("the owed announce is recorded");
        assert_eq!(gossip.last_announced_at_ms, None);

        drop(signing_out);
        schedule_push_work_after_turn(&mut client, &mut scheduled, &commands);
        assert!(scheduled.is_armed());
        assert!(client.push_timing_owed());
    }

    /// The watchdog reads push timing as owed while an announce is owed,
    /// which the tick needs for timing that appears without a worker turn
    /// (mdk#2923 step B).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_watchdog_reads_owed_push_timing() {
        let dir = tempfile::tempdir().unwrap();
        let (app, account) = alice_app(&dir);
        let mut client = app.client(&account.label).await.unwrap();
        let group = client
            .create_group("push watchdog", &[])
            .await
            .unwrap()
            .operation
            .expect("no members to resolve");
        let admission = attachments::Admission::default();
        let permissions = crate::runtime::attachment_permission::Permissions::default();
        let flags = WatchdogFlags {
            avatar_due: false,
            presentation_due: false,
            local_submission_due: false,
            legacy_promotion_pending: false,
            relay_config_retry: false,
            admission: &admission,
            permissions: &permissions,
        };
        assert!(!job_owed_now(schedule::Job::Push, &client, &flags));
        app.record_group_push_announce_owed(
            &account.label,
            &hex::encode(group.as_slice()),
            crate::notifications::unix_now_ms(),
        )
        .unwrap();
        assert!(job_owed_now(schedule::Job::Push, &client, &flags));
    }

    /// With the 15-second fallback already armed on `Job::Push`, deciding a
    /// repair reply on an idle worker pulls `Job::Push` forward to each draw's
    /// distinct deadline instead of keeping the later fallback, while an
    /// overdue repair reply waiting on retry backoff does not spin `Job::Push`
    /// (`mdk#4462`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_worker_push_repair_pulls_fallback_to_each_draw_and_keeps_overdue_retries_on_backoff()
     {
        let dir = tempfile::tempdir().unwrap();
        let (app, account) = alice_app(&dir);
        let mut client = app.client(&account.label).await.unwrap();
        let group = client
            .create_group("push repair pullback", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_hex = hex::encode(group.as_slice());

        let base_ms = crate::notifications::unix_now_ms();
        client.test_push_now_ms = Some(base_ms);
        client.test_push_device_can_fetch = Some(true);
        client.push_announce_timing.catch_up_settle = Duration::ZERO;
        client.advance_push_join_windows().await;

        let storage = app.account_storage(&account.label).unwrap();
        let wall = crate::unix_now_seconds();
        let fallback_wait = Duration::from_secs(15);

        let mut wake_offsets = Vec::new();
        for draw_secs in [2_i64, 6_i64] {
            let ask = storage_sqlite::StoredPushRepairAsk {
                group_id_hex: group_hex.clone(),
                announcer_leaf_index: 1,
                gossip_version: 1,
                rank: 0,
                source_epoch: 1,
                have_prefixes: Vec::new(),
                covered_json: "[]".to_owned(),
                decided_due_at_ms: Some(base_ms + draw_secs * 1_000),
                decided_lacking_json: Some("[]".to_owned()),
                created_at_ms: base_ms,
                claimed_at_ms: None,
            };
            storage.app_storage().upsert_push_repair_ask(&ask).unwrap();
            *client.push_repairs = crate::client::push::PushRepairs::load(&storage.app_storage());

            let mut sched = schedule::Schedule::opened();
            let before = TokioInstant::now();
            let fallback = before + fallback_wait;
            sched.arm(schedule::Job::Push, Some(fallback));
            refresh_push_job_schedule(&mut sched, &client, true);
            let armed = sched
                .next_for_job_at(schedule::Job::Push, before, wall)
                .expect("Job::Push remains armed");
            assert!(
                armed < fallback,
                "draw +{draw_secs}s must pull Job::Push earlier than the 15s fallback"
            );
            wake_offsets.push(armed.saturating_duration_since(before));
        }
        assert!(
            wake_offsets[0] < wake_offsets[1],
            "two distinct draws must wake Job::Push at their respective deadlines: {wake_offsets:?}"
        );
        assert!(
            wake_offsets[0] >= Duration::from_secs(2) && wake_offsets[0] < Duration::from_secs(4),
            "2s draw should wake near +2s, got {:?}",
            wake_offsets[0]
        );
        assert!(
            wake_offsets[1] >= Duration::from_secs(6) && wake_offsets[1] < Duration::from_secs(8),
            "6s draw should wake near +6s, got {:?}",
            wake_offsets[1]
        );

        // Once overdue (waiting on the push retry timer's backoff),
        // `refresh_push_job_schedule` must keep the fallback rather than
        // spinning `Job::Push` at `now`.
        client.test_push_now_ms = Some(base_ms + 10_000);
        assert!(client.has_due_push_repair());
        let mut sched = schedule::Schedule::opened();
        let now = TokioInstant::now();
        let fallback = now + fallback_wait;
        sched.arm(schedule::Job::Push, Some(fallback));
        refresh_push_job_schedule(&mut sched, &client, true);
        assert_eq!(
            sched.next_for_job_at(schedule::Job::Push, now, wall),
            Some(fallback),
            "overdue repair reply must stay on retry backoff instead of pulling Job::Push to now"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn receive_tail_schedules_pending_push_gossip_without_awaiting_publish() {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        // Classical pin: push v1 gossip; a `0x0020` group is push-v2-only
        // (#4236).
        let app = crate::tests::push_v1_app(dir.path()).with_test_relay_client(relay.clone());
        let mut client = app.client(&account.label).await.unwrap();
        client
            .create_group("push retry", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        app.set_native_push_enabled(&account.label, true).unwrap();
        app.upsert_push_registration(
            &account.label,
            crate::PushPlatform::Fcm,
            "synthetic-token",
            &nostr::prelude::Keys::generate().public_key().to_hex(),
            None,
        )
        .unwrap();
        assert!(client.has_pending_push_registration_work());
        let shared = RuntimeSharedServices::default();
        let (events, _) = RuntimeEventSender::channel(8);
        let (commands, mut received) = test_worker_channel(2);
        let mut scheduled = ScheduledRetry::new(RetryWork::PushRegistration);
        relay.block_next_publish();
        let responsive = {
            let mut tail = std::pin::pin!(finish_receive_after_recovery(
                &mut client,
                ReceiveTailContext {
                    publish: WorkerEvents::new(&events, &account.account_id_hex, &account.label),
                    shared: &shared,
                    scheduled_push_retry: &mut scheduled,
                    command_tx: &commands,
                },
                false,
                true,
            ));
            let responsive = timeout(Duration::from_secs(1), tail.as_mut()).await.is_ok();
            if !responsive {
                // A regression must release the held engine step before dropping it.
                relay.release_publish();
                tail.as_mut().await;
            }
            responsive
        };
        assert!(
            responsive,
            "automatic receive gossip cannot occupy the account owner"
        );
        assert!(scheduled.is_armed());
        assert!(client.has_pending_push_registration_work());
        let AccountWorkerCommand::RetryPushRegistration { respond } =
            received.recv().await.unwrap()
        else {
            panic!("durable pending work must enqueue its bounded retry")
        };
        let retry = tokio::spawn(async move {
            let pending = client
                .retry_pending_push_registration_shares_best_effort()
                .await;
            let _ = respond.send(pending);
            pending
        });
        timeout(Duration::from_secs(2), relay.wait_for_blocked_publish())
            .await
            .expect("network publication starts only on the scheduled retry");
        relay.release_publish();
        assert!(
            !timeout(Duration::from_secs(2), retry)
                .await
                .unwrap()
                .unwrap()
        );
        assert!(
            !app.has_pending_push_registration_work(&account.label)
                .unwrap()
        );
        scheduled.disarm();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn runtime_group_subscription_retry_is_bounded_and_disarms_when_refreshed() {
        assert_eq!(
            RetryWork::GroupSubscriptions.delay(1),
            RetryWork::GroupSubscriptions.base_delay()
        );
        assert_eq!(
            RetryWork::GroupSubscriptions.delay(u32::MAX),
            RetryWork::GroupSubscriptions.max_delay()
        );

        let (commands, mut received_commands) = test_worker_channel(2);
        let mut scheduled = ScheduledRetry::new(RetryWork::GroupSubscriptions);
        scheduled.observe_pending(true, &commands);
        assert!(scheduled.is_armed());

        let first = received_commands.recv().await.unwrap();
        let AccountWorkerCommand::RetryRuntimeGroupSubscriptions { respond } = first else {
            panic!("timer must enqueue an internal group-subscription retry")
        };
        respond.send(true).unwrap();

        let second = received_commands.recv().await.unwrap();
        let AccountWorkerCommand::RetryRuntimeGroupSubscriptions { respond } = second else {
            panic!("pending refresh must enqueue a backed-off retry")
        };
        respond.send(false).unwrap();
        scheduled.observe_pending(false, &commands);
        assert!(!scheduled.is_armed());
    }

    #[test]
    fn push_registration_retry_observation_is_scoped_to_relevant_commands() {
        let (share_respond, _share_response) = oneshot::channel();
        assert!(
            AccountWorkerCommand::SharePushRegistration {
                respond: share_respond
            }
            .may_change_push_registration_work()
        );

        let (convergence_respond, _convergence_response) = oneshot::channel();
        assert!(
            !AccountWorkerCommand::RetryGroupConvergence {
                group_id: test_group_id(1),
                respond: convergence_respond,
            }
            .may_change_push_registration_work(),
            "unrelated convergence commands must not arm push maintenance"
        );
    }

    /// A frozen batch that failed reports its retry delay as a collecting wait
    /// (mdk#2684). Other groups take the worker's turns meanwhile, and a parked
    /// batch leaves no deadline at all.
    #[tokio::test(start_paused = true)]
    async fn a_failed_convergence_pass_waits_out_its_retry_behind_other_groups() {
        let failing = test_group_id(43);
        let other = test_group_id(44);
        let retry_after = Duration::from_secs(16);
        let mut scheduled = ScheduledConvergence::new(Duration::ZERO);

        // The failed attempt arms the worker's error backoff; the wake it
        // gives finds the batch still waiting and re-arms at its retry time.
        scheduled.schedule_retry_groups([failing.clone()]);
        tokio::time::advance(retry_delay_for_attempt(1)).await;
        assert_eq!(scheduled.take_ready(), Some(failing.clone()));
        scheduled.schedule_after_pass(
            &failing,
            ConvergenceScheduleState::Collecting {
                remaining_ms: retry_after.as_millis() as u64,
            },
        );
        for _ in 0..3 {
            scheduled.schedule_after_pass(&other, ConvergenceScheduleState::Ready);
            tokio::time::advance(MIN_CONVERGENCE_SETTLEMENT_DELAY).await;
            assert!(scheduled.has_ready());
            assert_eq!(scheduled.take_ready(), Some(other.clone()));
        }
        assert!(!scheduled.has_ready());
        assert!(!scheduled.retry_attempts.contains_key(&failing));

        tokio::time::advance(
            retry_after + Duration::from_millis(CONVERGENCE_SETTLEMENT_SCHEDULE_MARGIN_MS),
        )
        .await;
        assert_eq!(scheduled.take_ready(), Some(failing.clone()));
        // Out of budget: the parked batch reports no work and keeps no timer.
        scheduled.schedule_after_pass(&failing, ConvergenceScheduleState::Idle);
        assert!(scheduled.deadlines.is_empty());
        assert_eq!(scheduled.take_ready(), None);
    }

    /// A runnable retained replay wakes once; failures use bounded error
    /// backoff rather than repeatedly rearming the short Ready deadline.
    #[tokio::test(start_paused = true)]
    async fn ready_replay_timer_backs_off_and_disarms_after_success() {
        let group = test_group_id(42);
        let mut scheduled = ScheduledConvergence::new(Duration::ZERO);
        scheduled.schedule_after_pass(&group, ConvergenceScheduleState::Ready);
        for delay in [
            MIN_CONVERGENCE_SETTLEMENT_DELAY,
            Duration::from_secs(1),
            Duration::from_secs(2),
        ] {
            assert_eq!(scheduled.timer.deadline() - TokioInstant::now(), delay);
            tokio::time::advance(delay - Duration::from_millis(1)).await;
            assert!(!scheduled.timer.is_elapsed());
            tokio::time::advance(Duration::from_millis(1)).await;
            scheduled.timer.as_mut().await;
            assert_eq!(scheduled.take_ready(), Some(group.clone()));
            scheduled.schedule_retry_groups([group.clone()]);
        }
        scheduled.schedule_after_pass(&group, ConvergenceScheduleState::Idle);
        assert!(scheduled.deadlines.is_empty());
        assert!(scheduled.retry_attempts.is_empty());
        assert_eq!(scheduled.take_ready(), None);
    }

    async fn assert_convergence_wake(
        scheduled: &mut ScheduledConvergence,
        group: &GroupId,
        delay_ms: u64,
    ) {
        let delay = Duration::from_millis(delay_ms);
        assert_eq!(scheduled.timer.deadline(), TokioInstant::now() + delay);
        tokio::time::advance(delay - Duration::from_millis(1)).await;
        assert!(!scheduled.has_ready());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(scheduled.has_ready());
        assert_eq!(scheduled.take_ready().as_ref(), Some(group));
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_convergence_clamps_zero_delay_and_clears_retry_state() {
        let group_id = test_group_id(7);
        let mut scheduled = ScheduledConvergence::new(Duration::ZERO);

        assert_eq!(scheduled.normal_delay(), Duration::from_millis(10));

        scheduled.schedule_retry_groups([group_id.clone()]);
        assert_eq!(scheduled.retry_attempts.get(&group_id), Some(&1));

        scheduled.schedule_after_pass(
            &group_id,
            ConvergenceScheduleState::PendingOutbound {
                retry_after_ms: None,
            },
        );
        assert!(!scheduled.retry_attempts.contains_key(&group_id));
        assert_convergence_wake(&mut scheduled, &group_id, 10).await;
    }

    #[tokio::test(start_paused = true)]
    async fn schedule_unsettled_groups_rearms_settlement_delay() {
        let group_id = test_group_id(9);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));

        scheduled.schedule_unsettled_groups([group_id.clone()]);
        assert_convergence_wake(&mut scheduled, &group_id, 1_100).await;
        assert!(!scheduled.retry_attempts.contains_key(&group_id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn schedule_after_pass_rearms_when_inputs_remain_pending() {
        let group_id = test_group_id(10);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));

        scheduled.schedule_after_pass(&group_id, ConvergenceScheduleState::PendingUnopenable);

        let ready = scheduled.take_ready();
        assert_eq!(ready, Some(group_id.clone()));
        assert!(!scheduled.retry_attempts.contains_key(&group_id));
        assert_eq!(scheduled.unsettled_rearm_attempts.get(&group_id), Some(&1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn schedule_after_pass_notes_success_when_inputs_are_settled() {
        let group_id = test_group_id(11);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));
        scheduled.schedule_unsettled_groups([group_id.clone()]);
        assert_eq!(scheduled.unsettled_rearm_attempts.get(&group_id), Some(&1));
        scheduled.take_ready();

        scheduled.schedule_after_pass(&group_id, ConvergenceScheduleState::Idle);

        assert!(!scheduled.retry_attempts.contains_key(&group_id));
        assert!(!scheduled.unsettled_rearm_attempts.contains_key(&group_id));
        assert!(scheduled.deadlines.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn pending_outbound_rearms_without_counting_toward_backoff() {
        let group_id = test_group_id(15);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));

        for _ in 0..=CONVERGENCE_UNSETTLED_MAX_REARMS {
            scheduled.schedule_after_pass(
                &group_id,
                ConvergenceScheduleState::PendingOutbound {
                    retry_after_ms: None,
                },
            );
            assert_convergence_wake(&mut scheduled, &group_id, 1_100).await;
        }

        // A healthy waiting queue re-arms on the normal delay indefinitely
        // without ever being demoted to error backoff.
        assert!(!scheduled.unsettled_rearm_attempts.contains_key(&group_id));
        assert!(!scheduled.retry_attempts.contains_key(&group_id));

        // Alternating unopenable/outbound states must not accrue the cap
        // either: an outbound tick means pending inputs cleared, ending any
        // unopenable streak.
        for _ in 0..=CONVERGENCE_UNSETTLED_MAX_REARMS {
            scheduled.schedule_after_pass(&group_id, ConvergenceScheduleState::PendingUnopenable);
            assert_convergence_wake(&mut scheduled, &group_id, 1_100).await;
            scheduled.schedule_after_pass(
                &group_id,
                ConvergenceScheduleState::PendingOutbound {
                    retry_after_ms: None,
                },
            );
            assert_convergence_wake(&mut scheduled, &group_id, 1_100).await;
        }
        assert!(!scheduled.unsettled_rearm_attempts.contains_key(&group_id));
        assert!(!scheduled.retry_attempts.contains_key(&group_id));
    }

    #[tokio::test(start_paused = true)]
    async fn pending_outbound_arms_at_the_durable_retry_cutoff() {
        let group_id = test_group_id(16);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));
        let before = TokioInstant::now();

        scheduled.schedule_after_pass(
            &group_id,
            ConvergenceScheduleState::PendingOutbound {
                retry_after_ms: Some(30_000),
            },
        );

        assert_eq!(
            scheduled.deadlines[&group_id],
            before + Duration::from_secs(30),
            "a frozen fanout must sleep until its durable cutoff instead of polling every settlement interval"
        );
        tokio::time::advance(Duration::from_millis(1_100)).await;
        assert!(
            scheduled.deadlines[&group_id] > TokioInstant::now(),
            "the ordinary convergence delay must not wake a backpressured fanout"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn connectivity_restore_wakes_pending_outbound_before_durable_cutoff() {
        let group_id = test_group_id(17);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));
        let before = TokioInstant::now();

        scheduled.schedule_after_pass(
            &group_id,
            ConvergenceScheduleState::PendingOutbound {
                retry_after_ms: Some(5_000),
            },
        );
        assert_eq!(
            scheduled.deadlines[&group_id],
            before + Duration::from_secs(5)
        );

        scheduled.wake_after_connectivity_restored();

        assert_eq!(
            scheduled.deadlines[&group_id],
            TokioInstant::now(),
            "connectivity recovery must make a backpressured fanout immediately eligible"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn collecting_tick_does_not_increment_rearm_counter() {
        let group_id = test_group_id(13);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));
        // Simulate a prior demotion pressure, then an in-window wake: the
        // engine reports Collecting, which is on time — the counter resets
        // and the group is never pushed toward error backoff.
        scheduled.schedule_unsettled_groups([group_id.clone()]);
        assert_eq!(scheduled.unsettled_rearm_attempts.get(&group_id), Some(&1));

        scheduled.schedule_after_pass(
            &group_id,
            ConvergenceScheduleState::Collecting { remaining_ms: 400 },
        );

        assert!(!scheduled.unsettled_rearm_attempts.contains_key(&group_id));
        assert!(!scheduled.retry_attempts.contains_key(&group_id));
        assert!(scheduled.deadlines.contains_key(&group_id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn post_cutoff_retained_input_arms_from_remaining_cutoff() {
        let group_id = test_group_id(14);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));
        let before = TokioInstant::now();

        scheduled.schedule_after_pass(
            &group_id,
            ConvergenceScheduleState::Collecting { remaining_ms: 200 },
        );

        let deadline = scheduled.deadlines[&group_id];
        let margin = Duration::from_millis(200 + CONVERGENCE_SETTLEMENT_SCHEDULE_MARGIN_MS);
        // Armed at the engine-reported remaining cutoff plus margin — not the
        // full settlement delay the old scheduler always used.
        assert!(deadline >= before + margin);
        assert!(deadline < before + margin + Duration::from_millis(500));

        scheduled.schedule_after_pass(&group_id, ConvergenceScheduleState::Ready);
        assert!(
            scheduled.deadlines[&group_id] <= before + margin,
            "Ready must never postpone an armed deadline"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scheduling_one_group_never_postpones_an_earlier_group_cutoff() {
        let first = test_group_id(21);
        let noisy = test_group_id(22);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));

        scheduled.schedule_groups_with_delays([
            (first.clone(), Duration::from_millis(50)),
            (noisy.clone(), Duration::from_millis(100)),
        ]);
        let first_deadline = scheduled.deadlines[&first];
        scheduled.schedule_groups_with_delays([(noisy.clone(), Duration::from_millis(500))]);

        assert_eq!(scheduled.deadlines[&first], first_deadline);
        assert_eq!(scheduled.take_ready(), Some(first));
        assert!(scheduled.deadlines.contains_key(&noisy));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rescheduling_same_group_never_postpones_its_frozen_cutoff() {
        let group_id = test_group_id(23);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));
        scheduled.schedule_groups_with_delays([(group_id.clone(), Duration::from_millis(50))]);
        let frozen_cutoff = scheduled.deadlines[&group_id];

        scheduled.schedule_unsettled_groups([group_id.clone()]);
        scheduled.schedule_retry_groups([group_id.clone()]);

        assert_eq!(scheduled.deadlines[&group_id], frozen_cutoff);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn take_ready_preserves_other_overdue_groups_for_later_worker_turns() {
        let first = test_group_id(24);
        let second = test_group_id(25);
        let future = test_group_id(26);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));
        let now = TokioInstant::now();
        scheduled.deadlines.insert(first.clone(), now);
        scheduled
            .deadlines
            .insert(second.clone(), now - Duration::from_millis(1));
        scheduled
            .deadlines
            .insert(future.clone(), now + Duration::from_secs(10));

        let ready = scheduled.take_ready();

        assert_eq!(ready, Some(second));
        assert_eq!(scheduled.deadlines[&first], now);
        assert_eq!(scheduled.take_ready(), Some(first));
        assert_eq!(
            scheduled.deadlines.keys().collect::<Vec<_>>(),
            vec![&future]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fifty_overdue_groups_progress_despite_one_group_rearming() {
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));
        let groups: Vec<_> = (1..=50).map(test_group_id).collect();
        scheduled.schedule_groups(groups.clone());
        tokio::time::advance(Duration::from_secs(2)).await;
        let deadlines = scheduled.deadlines.clone();

        for group in &groups {
            assert_eq!(scheduled.take_ready(), Some(group.clone()));
            scheduled.schedule_unsettled_groups([group.clone()]);
            for later in groups
                .iter()
                .filter(|later| later.as_slice() > group.as_slice())
            {
                assert_eq!(scheduled.deadlines[later], deadlines[later]);
            }
        }
        assert_eq!(scheduled.deadlines.len(), 50);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn schedule_unsettled_groups_falls_back_to_retry_backoff_after_cap() {
        let group_id = test_group_id(12);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));

        for _ in 0..=CONVERGENCE_UNSETTLED_MAX_REARMS {
            scheduled.schedule_unsettled_groups([group_id.clone()]);
            scheduled.take_ready();
        }

        assert_eq!(
            scheduled.unsettled_rearm_attempts.get(&group_id),
            Some(&(CONVERGENCE_UNSETTLED_MAX_REARMS + 1))
        );
        assert_eq!(scheduled.retry_attempts.get(&group_id), Some(&1));
    }

    /// Regression test for mdk#4079: repeated zero-progress `Ready` outcomes
    /// must back off instead of hot-looping every 10ms, while real progress or
    /// connectivity restoration resets the guard back to immediate scheduling.
    #[tokio::test(start_paused = true)]
    async fn consecutive_noop_ready_passes_back_off_instead_of_spinning() {
        let group_id = test_group_id(45);
        let mut scheduled = ScheduledConvergence::new(Duration::from_millis(1_100));

        for attempt in 1..=CONVERGENCE_READY_NOOP_MAX_REARMS {
            let now = TokioInstant::now();
            scheduled.schedule_after_pass_outcome(
                &group_id,
                ConvergenceScheduleState::Ready,
                ConvergencePassProgress::NoOp,
            );
            assert_eq!(
                scheduled.deadlines[&group_id],
                now + MIN_CONVERGENCE_SETTLEMENT_DELAY,
                "attempt {attempt} within cap keeps short Ready delay"
            );
            assert_eq!(scheduled.ready_noop_attempts.get(&group_id), Some(&attempt));
            assert!(!scheduled.retry_attempts.contains_key(&group_id));
            tokio::time::advance(MIN_CONVERGENCE_SETTLEMENT_DELAY).await;
            assert_eq!(scheduled.take_ready(), Some(group_id.clone()));
        }

        for expected_retry in 1..=2 {
            let now = TokioInstant::now();
            scheduled.schedule_after_pass_outcome(
                &group_id,
                ConvergenceScheduleState::Ready,
                ConvergencePassProgress::NoOp,
            );
            let expected_delay = retry_delay_for_attempt(expected_retry);
            assert_eq!(
                scheduled.deadlines[&group_id],
                now + expected_delay,
                "consecutive no-op Ready past cap must escalate to exponential backoff"
            );
            assert_eq!(
                scheduled.retry_attempts.get(&group_id),
                Some(&expected_retry)
            );
            tokio::time::advance(expected_delay).await;
            assert_eq!(scheduled.take_ready(), Some(group_id.clone()));
        }

        // Real progress resets both counters and restores immediate Ready scheduling.
        let now = TokioInstant::now();
        scheduled.schedule_after_pass_outcome(
            &group_id,
            ConvergenceScheduleState::Ready,
            ConvergencePassProgress::Progressed,
        );
        assert_eq!(
            scheduled.deadlines[&group_id],
            now + MIN_CONVERGENCE_SETTLEMENT_DELAY
        );
        assert!(!scheduled.ready_noop_attempts.contains_key(&group_id));
        assert!(!scheduled.retry_attempts.contains_key(&group_id));

        // Connectivity restoration also clears the no-op spin guard and wakes the group.
        scheduled.take_ready();
        for _ in 0..=CONVERGENCE_READY_NOOP_MAX_REARMS {
            scheduled.schedule_after_pass_outcome(
                &group_id,
                ConvergenceScheduleState::Ready,
                ConvergencePassProgress::NoOp,
            );
            scheduled.take_ready();
        }
        scheduled.schedule_after_pass_outcome(
            &group_id,
            ConvergenceScheduleState::Ready,
            ConvergencePassProgress::NoOp,
        );
        assert!(scheduled.ready_noop_attempts.contains_key(&group_id));
        assert!(scheduled.retry_attempts.contains_key(&group_id));
        scheduled.wake_after_connectivity_restored();
        assert!(!scheduled.ready_noop_attempts.contains_key(&group_id));
        assert!(!scheduled.retry_attempts.contains_key(&group_id));
        assert_eq!(scheduled.deadlines[&group_id], TokioInstant::now());
    }

    // Single-thread runtime is sufficient: exercises command dispatch and the session-owned pause watch directly.
    #[tokio::test]
    async fn pause_maintenance_command_publishes_to_recovery_runner_before_replying_stopping_ready_quiet_lane()
     {
        let dir = tempfile::tempdir().unwrap();
        let alice_acc = marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            crate::MarmotAppConfig::white_noise().with_device_groups(false),
        );
        let mut alice = app.client("alice").await.unwrap();
        let (runner, mut runner_turns) = alice.build_recovery_runner_for_test().await;
        assert!(!runner.is_paused_for_test(), "runner starts unpaused");

        let (events, _) = RuntimeEventSender::channel(16);
        let shared = RuntimeSharedServices::default();
        let mut scheduled_convergence = ScheduledConvergence::new(Duration::ZERO);
        let unit = WorkerUnitGauge::default();
        let (commands_tx, host_rx) = WorkerCommands::host_channel(8, unit.clone());
        let (mut inbox, _own) = WorkerInbox::new_host(host_rx);
        let mut pending = VecDeque::new();
        let (media_http, _media_rx) = media_http_context(MEDIA_HTTP_IN_FLIGHT_LIMIT);

        struct PauseReplyWaker {
            pause_watch: tokio::sync::watch::Receiver<bool>,
            paused_at_send: std::sync::atomic::AtomicBool,
            woken: std::sync::atomic::AtomicBool,
        }
        impl std::task::Wake for PauseReplyWaker {
            fn wake(self: Arc<Self>) {
                self.paused_at_send.store(
                    *self.pause_watch.borrow(),
                    std::sync::atomic::Ordering::SeqCst,
                );
                self.woken.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let (pause_tx, pause_rx) = oneshot::channel();
        let waker_state = Arc::new(PauseReplyWaker {
            pause_watch: runner.paused_watch_for_test(),
            paused_at_send: std::sync::atomic::AtomicBool::new(false),
            woken: std::sync::atomic::AtomicBool::new(false),
        });
        let waker = std::task::Waker::from(Arc::clone(&waker_state));
        let mut cx = std::task::Context::from_waker(&waker);
        let mut pause_rx = Box::pin(pause_rx);
        // Register our custom waker on `pause_rx` so `oneshot::Sender::send`
        // invokes `Wake::wake` synchronously at the exact point the reply is
        // sent, proving the pause watch is published BEFORE replying.
        assert!(pause_rx.as_mut().poll(&mut cx).is_pending());
        commands_tx
            .try_send(AccountWorkerCommand::PauseMaintenance { respond: pause_tx })
            .unwrap();
        let queued = inbox.try_recv().unwrap();

        // Dispatch the host command without running any subsequent worker loop
        // iteration: the runner's session-owned pause watch must already be
        // `true` at the exact instant `PauseMaintenance` sends its reply.
        handle_account_worker_command(
            &mut alice,
            queued,
            AccountWorkerCommandContext {
                commands: &mut inbox,
                pending: &mut pending,
                app: &app,
                publish: WorkerEvents::new(&events, &alice_acc.account_id_hex, "alice"),
                shared: &shared,
                media_http: &media_http,
                scheduled_convergence: &mut scheduled_convergence,
                recovery_runner: None,
                unit: &unit,
                sign_in_held: false,
            },
        )
        .await;

        assert!(
            waker_state.woken.load(std::sync::atomic::Ordering::SeqCst),
            "PauseMaintenance command must wake the reply receiver synchronously"
        );
        assert!(
            waker_state
                .paused_at_send
                .load(std::sync::atomic::Ordering::SeqCst),
            "recovery runner pause watch must already be true at the exact instant PauseMaintenance replies"
        );
        let reply = match pause_rx.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Ok(reply)) => reply,
            other => panic!("expected Ready(Ok(_)) reply from PauseMaintenance, got {other:?}"),
        };
        assert!(
            matches!(reply, Ok(())),
            "PauseMaintenance command must reply Ok(())"
        );
        assert!(
            runner
                .execute_ready_quiet_lane_for_test(
                    storage_sqlite::TransportReconciliationRoute::Group([0x55; 32]),
                    "wss://relay.example",
                    crate::unix_now_seconds(),
                )
                .await,
            "ready quiet lane must exit immediately as Idle without starting relay_caps or turns"
        );
        assert!(
            runner_turns.try_recv().is_err(),
            "ready quiet lane must not queue a begin_turn after PauseMaintenance replies"
        );

        let (resume_tx, mut resume_rx) = oneshot::channel();
        commands_tx
            .try_send(AccountWorkerCommand::ResumeMaintenance { respond: resume_tx })
            .unwrap();
        let queued = inbox.try_recv().unwrap();
        handle_account_worker_command(
            &mut alice,
            queued,
            AccountWorkerCommandContext {
                commands: &mut inbox,
                pending: &mut pending,
                app: &app,
                publish: WorkerEvents::new(&events, &alice_acc.account_id_hex, "alice"),
                shared: &shared,
                media_http: &media_http,
                scheduled_convergence: &mut scheduled_convergence,
                recovery_runner: None,
                unit: &unit,
                sign_in_held: false,
            },
        )
        .await;

        assert!(
            matches!(resume_rx.try_recv(), Ok(Ok(()))),
            "ResumeMaintenance command must reply Ok(())"
        );
        assert!(
            !runner.is_paused_for_test(),
            "recovery runner must observe resume before ResumeMaintenance replies"
        );
    }
}

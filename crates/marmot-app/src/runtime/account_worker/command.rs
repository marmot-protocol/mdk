//! Per-account worker command surface, grouped into boxed domain sub-enums so
//! `AccountWorkerCommand` stays pointer-sized on async frames and domain edits
//! remain isolated (mdk#3811).

#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

use cgka_traits::engine::KeyPackage;
use cgka_traits::{GroupId, SecretBytes};
use marmot_observability::Observation;
use tokio::sync::{OwnedSemaphorePermit, oneshot, watch};
use zeroize::Zeroizing;

use super::read_queue::ReadReply;
use crate::messages::AppMessageIntent;
use crate::performance_timer::PerformanceTimer;
use crate::runtime::SendCapture;
use crate::runtime::conversation_window::{CapturedConversation, ConversationWindowError};
use crate::{
    AccountCatchUpFailure, AppBlobEndpoint, AppCreateGroupOptions, AppDisbandRequest, AppError,
    AppGroupMemberRecord, AppGroupMlsState, AppGroupRecord, AppPreparedGroupImageUpload,
    AppQuarantinedGroup, CanonicalCreatedGroup, GroupInviteDeclineResult, MaintenanceRunSummary,
    MediaAttachmentReference, MediaDownloadResult, MediaUploadResult, NotificationSettings,
    PendingWelcomeDelivery, PushPlatform, PushRegistration, PushRegistrationShareOutcome,
    PushRegistrationSyncResult, PushServerKemConfig, RetentionSweepReport,
    SecureDeleteExpiredResult, SendSummary, SyncFailure, SyncSummary,
};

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

/// Command sent to a per-account worker. Every domain sub-enum is heap-boxed so
/// the outer enum stays 16 bytes on worker queues and async poll frames.
pub(crate) enum AccountWorkerCommand {
    Lifecycle(Box<LifecycleCommand>),
    Group(Box<GroupCommand>),
    Messaging(Box<MessagingCommand>),
    Media(Box<MediaCommand>),
    Backup(Box<BackupCommand>),
    DeviceSync(Box<DeviceSyncCommand>),
    Maintenance(Box<MaintenanceCommand>),
    Push(Box<PushCommand>),
}

/// Worker lifecycle, catch-up, connectivity, relay health, audit-log, and
/// test-probe commands.
pub(crate) enum LifecycleCommand {
    CatchUp {
        respond: oneshot::Sender<AccountCatchUpOutcome>,
        /// It follows a committed change and no host asked for it, so an invite
        /// decision waits for its turn instead of an `AccountWorkerBusy`.
        background: bool,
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
    /// Answers with what the repair applied; a failure carries it too.
    RepairFullHistory {
        respond: oneshot::Sender<Result<SyncSummary, SyncFailure>>,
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

/// Group creation, membership, roster, hydration, invites/rejoins, leave,
/// disband, quarantine, profile/metadata, admin, components, secrets, archive,
/// and convergence/commit-delivery commands.
pub(crate) enum GroupCommand {
    CreateGroup {
        queued_at: PerformanceTimer,
        request: Box<GroupCreationRequest>,
        options: Box<AppCreateGroupOptions>,
        respond: oneshot::Sender<Result<crate::GroupMemberResult<CanonicalCreatedGroup>, AppError>>,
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
    AccountRecoveryStatus {
        respond: ReadReply<Result<crate::AccountRecoveryStatus, AppError>>,
    },
    AcknowledgeGroupCatchingUp {
        group_id: GroupId,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
    CatchUpGroup {
        group_id: GroupId,
        deadline: tokio::time::Instant,
        respond: oneshot::Sender<Result<crate::GroupCatchUpOutcome, AppError>>,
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
    RequestSiblingChatResync {
        group_id: GroupId,
        respond: oneshot::Sender<Result<crate::GroupRecoveryStatus, AppError>>,
    },
    ConfirmSiblingChatResync {
        group_id: GroupId,
        respond: oneshot::Sender<Result<crate::GroupRecoveryStatus, AppError>>,
    },
    CancelSiblingChatResync {
        group_id: GroupId,
        respond: oneshot::Sender<Result<crate::GroupRecoveryStatus, AppError>>,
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
    UpdateGroupAvatarUrl {
        group_id: GroupId,
        url: Option<String>,
        dim: Option<String>,
        thumbhash: Option<String>,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
    RetryGroupConvergence {
        group_id: GroupId,
        respond: oneshot::Sender<Result<SendSummary, AppError>>,
    },
}

/// Outbound messaging, conversation capture, failed-send discard, retention
/// sweeps, and history-notice commands.
pub(crate) enum MessagingCommand {
    CaptureConversation {
        queued: Option<Box<Observation>>,
        group_id: GroupId,
        query: Box<storage_sqlite::ConversationWindowQuery>,
        store_epoch: Vec<u8>,
        observer: Option<std::sync::Weak<SendCapture>>,
        respond: ReadReply<Result<CapturedConversation, ConversationWindowError>>,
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
    HistoryNotices {
        respond: ReadReply<Result<Vec<crate::HistoryNotice>, AppError>>,
    },
    DismissHistoryNotice {
        notice_id: String,
        respond: oneshot::Sender<Result<bool, AppError>>,
    },
}

/// Encrypted media uploads/downloads, prepared group images, group image
/// downloads, imeta tags, and blob endpoint updates.
pub(crate) enum MediaCommand {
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
    DownloadGroupImage {
        admission: OwnedSemaphorePermit,
        group_id: GroupId,
        respond: oneshot::Sender<Result<Vec<u8>, AppError>>,
    },
    ReplaceEncryptedMediaBlobEndpoints {
        group_id: GroupId,
        endpoints: Vec<AppBlobEndpoint>,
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
        respond: oneshot::Sender<
            Result<
                (
                    MediaUploadResult,
                    Option<crate::media::mirror::BackgroundMirror>,
                ),
                AppError,
            >,
        >,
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
    #[cfg(test)]
    HoldMediaHttp {
        admission: OwnedSemaphorePermit,
        started: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
        respond: oneshot::Sender<Result<Vec<u8>, AppError>>,
    },
}

/// Recovery words, encrypted backups, manual backup restore, and history
/// import provenance/availability commands.
pub(crate) enum BackupCommand {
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
}

/// Linked devices, device pairing, sign-in verification, compromise warnings,
/// peer PQ key pinning, and sibling sign-out commands.
pub(crate) enum DeviceSyncCommand {
    LinkedDevices {
        respond: ReadReply<Result<Vec<crate::LinkedDevice>, AppError>>,
    },
    ChatHistoryImports {
        respond: ReadReply<Result<Vec<crate::ChatHistoryImport>, AppError>>,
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
    /// Linking a new device of this account (mdk#2628 item 3.3b).
    DeviceLink {
        op: crate::DeviceLinkOp,
        respond: oneshot::Sender<Result<crate::DeviceLinkSnapshot, AppError>>,
    },
}

/// KeyPackage lifecycle, Welcome/invite delivery tracking, and periodic
/// session maintenance commands.
pub(crate) enum MaintenanceCommand {
    KeyPackageRefreshOverdue {
        respond: ReadReply<Result<bool, AppError>>,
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
}

/// Push-registration management, KEM configuration, debug info, and retries.
pub(crate) enum PushCommand {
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
}

impl From<LifecycleCommand> for AccountWorkerCommand {
    fn from(command: LifecycleCommand) -> Self {
        Self::Lifecycle(Box::new(command))
    }
}

impl From<GroupCommand> for AccountWorkerCommand {
    fn from(command: GroupCommand) -> Self {
        Self::Group(Box::new(command))
    }
}

impl From<MessagingCommand> for AccountWorkerCommand {
    fn from(command: MessagingCommand) -> Self {
        Self::Messaging(Box::new(command))
    }
}

impl From<MediaCommand> for AccountWorkerCommand {
    fn from(command: MediaCommand) -> Self {
        Self::Media(Box::new(command))
    }
}

impl From<BackupCommand> for AccountWorkerCommand {
    fn from(command: BackupCommand) -> Self {
        Self::Backup(Box::new(command))
    }
}

impl From<DeviceSyncCommand> for AccountWorkerCommand {
    fn from(command: DeviceSyncCommand) -> Self {
        Self::DeviceSync(Box::new(command))
    }
}

impl From<MaintenanceCommand> for AccountWorkerCommand {
    fn from(command: MaintenanceCommand) -> Self {
        Self::Maintenance(Box::new(command))
    }
}

impl From<PushCommand> for AccountWorkerCommand {
    fn from(command: PushCommand) -> Self {
        Self::Push(Box::new(command))
    }
}

const _: () = assert!(std::mem::size_of::<AccountWorkerCommand>() <= 16);
const _: () = assert!(std::mem::size_of::<LifecycleCommand>() <= 128);
const _: () = assert!(std::mem::size_of::<GroupCommand>() <= 128);
const _: () = assert!(std::mem::size_of::<MessagingCommand>() <= 128);
const _: () = assert!(std::mem::size_of::<MediaCommand>() <= 128);
const _: () = assert!(std::mem::size_of::<BackupCommand>() <= 128);
const _: () = assert!(std::mem::size_of::<DeviceSyncCommand>() <= 128);
const _: () = assert!(std::mem::size_of::<MaintenanceCommand>() <= 128);
const _: () = assert!(std::mem::size_of::<PushCommand>() <= 128);

impl AccountWorkerCommand {
    /// Extract a `CatchUp` without re-boxing non-matching commands: its
    /// responder and whether it is a background one.
    pub(super) fn try_into_catch_up(
        self,
    ) -> Result<(oneshot::Sender<AccountCatchUpOutcome>, bool), Self> {
        match self {
            Self::Lifecycle(cmd) if matches!(cmd.as_ref(), LifecycleCommand::CatchUp { .. }) => {
                let LifecycleCommand::CatchUp {
                    respond,
                    background,
                } = *cmd
                else {
                    unreachable!("checked above");
                };
                Ok((respond, background))
            }
            other => Err(other),
        }
    }

    pub(super) fn policy(&self) -> CommandPolicy {
        match self {
            Self::Lifecycle(command) => command.policy(),
            Self::Group(command) => command.policy(),
            Self::Messaging(command) => command.policy(),
            Self::Media(command) => command.policy(),
            Self::Backup(command) => command.policy(),
            Self::DeviceSync(command) => command.policy(),
            Self::Maintenance(command) => command.policy(),
            Self::Push(command) => command.policy(),
        }
    }
}

/// What the worker asks about a command before and after it runs it. Each
/// domain answers for its commands in one `match` without a wildcard, so a
/// new command does not compile before somebody has answered for it.
#[derive(Clone, Copy)]
pub(super) struct CommandPolicy {
    /// Serving it can change what session maintenance owes, so the worker
    /// reads its due time again after it (mdk#3265).
    pub(super) may_change_maintenance: bool,
    /// Once it ran after a `CursorPersistence::Frozen` startup drain, the
    /// first `CatchUp` after startup cannot reuse that drain (mdk#4669). A
    /// command that has an arm of its own in the worker's loop decides that
    /// there.
    pub(super) invalidates_frozen_startup_drain: bool,
    /// It keeps its order behind a waiting host sign-in check: every host
    /// command that names no existing group. One that names a group goes
    /// ahead, and so do the worker's own sends.
    pub(super) waits_behind_sign_in_check: bool,
    /// It cannot run until the initial drain settles. That gives it no
    /// precedence over foreground work during hydration or between slices.
    pub(super) waits_for_startup_drain: bool,
    /// It runs only while one of the worker's media HTTP permits is free.
    pub(super) needs_media_slot: bool,
    /// It can change the push registration work the worker retries.
    pub(super) may_change_push_registration_work: bool,
}

const ACCOUNT_READ: CommandPolicy = CommandPolicy {
    may_change_maintenance: false,
    invalidates_frozen_startup_drain: false,
    waits_behind_sign_in_check: true,
    waits_for_startup_drain: false,
    needs_media_slot: false,
    may_change_push_registration_work: false,
};
const GROUP_READ: CommandPolicy = CommandPolicy {
    waits_behind_sign_in_check: false,
    ..ACCOUNT_READ
};
/// A read that hydrates its group first, which brings that group's own
/// deadlines.
const HYDRATING_READ: CommandPolicy = CommandPolicy {
    may_change_maintenance: true,
    ..GROUP_READ
};
const ACCOUNT_CHANGE: CommandPolicy = CommandPolicy {
    may_change_maintenance: true,
    invalidates_frozen_startup_drain: true,
    ..ACCOUNT_READ
};
const GROUP_CHANGE: CommandPolicy = CommandPolicy {
    waits_behind_sign_in_check: false,
    ..ACCOUNT_CHANGE
};
/// The worker's own sends go ahead of a waiting sign-in check too.
const WORKER_OWN: CommandPolicy = GROUP_CHANGE;

impl LifecycleCommand {
    fn policy(&self) -> CommandPolicy {
        match self {
            Self::ConnectivityRestored { .. }
            | Self::Drain { .. }
            | Self::CheckRelays { .. }
            | Self::RefreshRelayHealth { .. }
            | Self::ReconnectRelay { .. }
            | Self::DeleteAuditLog { .. }
            | Self::ApplyAuditLogSetting { .. } => ACCOUNT_CHANGE,
            Self::CatchUp { .. } | Self::RepairFullHistory { .. } => CommandPolicy {
                waits_for_startup_drain: true,
                ..ACCOUNT_CHANGE
            },
            // It only tells that the initial drain is over.
            Self::NetworkStartupSettled { .. } => CommandPolicy {
                may_change_maintenance: true,
                waits_for_startup_drain: true,
                ..ACCOUNT_READ
            },
            // It runs about once a second while relays are out of reach.
            Self::RetryRuntimeGroupSubscriptions { .. } => CommandPolicy {
                may_change_maintenance: false,
                ..WORKER_OWN
            },
            Self::StartupCatchUpResult { .. } => CommandPolicy {
                invalidates_frozen_startup_drain: false,
                ..WORKER_OWN
            },
            #[cfg(test)]
            Self::UnhydratedGroupCount { .. } | Self::SubscribeReadStateForTest { .. } => {
                HYDRATING_READ
            }
            #[cfg(test)]
            Self::UnlinkDeviceForTest { .. }
            | Self::ReInitForTest { .. }
            | Self::OverdueComponentRecheckForTest { .. } => GROUP_CHANGE,
            #[cfg(test)]
            Self::RecoveryRunnerPassForTest { .. } => CommandPolicy {
                waits_for_startup_drain: true,
                ..GROUP_CHANGE
            },
        }
    }
}

impl GroupCommand {
    fn policy(&self) -> CommandPolicy {
        match self {
            Self::QuarantinedGroups { .. } | Self::AccountRecoveryStatus { .. } => ACCOUNT_READ,
            // `GroupCoMembers` hydrates every group. After the other, reading
            // the due time again is only an extra read.
            Self::GroupCoMembers { .. } | Self::PendingExternalTreeInvites { .. } => {
                CommandPolicy {
                    may_change_maintenance: true,
                    ..ACCOUNT_READ
                }
            }
            Self::ExporterSecret { .. } | Self::GroupCommitDelivery { .. } => GROUP_READ,
            Self::Members { .. }
            | Self::MemberIdsPage { .. }
            | Self::GroupMlsState { .. }
            | Self::GroupRoster { .. }
            | Self::HydrateGroups { .. }
            | Self::AccountDevicesActivation { .. }
            | Self::SafeExportSecret { .. }
            | Self::GroupRecoveryStatus { .. }
            | Self::GroupChangesNotDelivered { .. }
            | Self::GroupPendingCommit { .. }
            | Self::GroupAppComponent { .. } => HYDRATING_READ,
            // A new group, and Welcomes and rejoins, name no existing group.
            Self::CreateGroup { .. }
            | Self::ConfirmGroupRejoin { .. }
            | Self::DeclineGroupRejoin { .. }
            | Self::AcceptExternalTreeInvite { .. }
            | Self::DeclineExternalTreeInvite { .. } => ACCOUNT_CHANGE,
            Self::EnableGroupDisbanding { .. }
            | Self::EnableAccountDevices { .. }
            | Self::DisbandGroup { .. }
            | Self::AcknowledgeDisbandFailure { .. }
            | Self::RetryHydrateQuarantinedGroup { .. }
            | Self::InviteMembers { .. }
            | Self::InviteMembersWithPlan { .. }
            | Self::RemoveMembers { .. }
            | Self::LeaveGroup { .. }
            | Self::CancelLeave { .. }
            | Self::DismissReInitSuccessorNotice { .. }
            | Self::LeaveGroupForSignOut { .. }
            | Self::SignOutAdminLeave { .. }
            | Self::DeleteGroupLocal { .. }
            | Self::AcknowledgeGroupCatchingUp { .. }
            | Self::AcknowledgeGroupCommitUndelivered { .. }
            | Self::AcknowledgeChangeNotDelivered { .. }
            | Self::AcceptGroupInvite { .. }
            | Self::DeclineGroupInvite { .. }
            | Self::SetGroupArchived { .. }
            | Self::PromoteAdmin { .. }
            | Self::DemoteAdmin { .. }
            | Self::SelfDemoteAdmin { .. }
            | Self::UpdateGroupProfile { .. }
            | Self::UpdateGroupImage { .. }
            | Self::UpdateAppComponent { .. }
            | Self::UpdateMessageRetention { .. }
            | Self::UpdateGroupAvatarUrl { .. }
            | Self::RetryGroupConvergence { .. }
            | Self::RequestSiblingChatResync { .. }
            | Self::ConfirmSiblingChatResync { .. }
            | Self::CancelSiblingChatResync { .. } => GROUP_CHANGE,
            Self::CatchUpGroup { .. } => CommandPolicy {
                waits_for_startup_drain: true,
                ..GROUP_CHANGE
            },
            Self::ForgetGroupLocal { .. } => CommandPolicy {
                may_change_push_registration_work: true,
                ..GROUP_CHANGE
            },
        }
    }
}

impl MessagingCommand {
    fn policy(&self) -> CommandPolicy {
        match self {
            Self::NextRetentionSweepDue { .. } | Self::HistoryNotices { .. } => ACCOUNT_READ,
            Self::CaptureConversation { .. } => HYDRATING_READ,
            Self::SweepExpiredRetention { .. } | Self::DismissHistoryNotice { .. } => {
                ACCOUNT_CHANGE
            }
            Self::SendMessageDraft { .. }
            | Self::SendMessage { .. }
            | Self::SendAppEvent { .. }
            | Self::SecureDeleteExpiredPlaintext { .. }
            | Self::DiscardFailedSend { .. } => GROUP_CHANGE,
        }
    }
}

impl MediaCommand {
    fn policy(&self) -> CommandPolicy {
        match self {
            Self::PreparedGroupImageStatus { .. } | Self::PreparedGroupImages { .. } => {
                ACCOUNT_READ
            }
            Self::BuildMediaImetaTag { .. } => HYDRATING_READ,
            Self::StagePreparedGroupImage { .. } => ACCOUNT_CHANGE,
            Self::UploadPreparedGroupImage { .. } => CommandPolicy {
                needs_media_slot: true,
                ..ACCOUNT_CHANGE
            },
            Self::ReplaceEncryptedMediaBlobEndpoints { .. } => GROUP_CHANGE,
            Self::DownloadGroupImage { .. }
            | Self::UploadMedia { .. }
            | Self::DownloadMedia { .. } => CommandPolicy {
                needs_media_slot: true,
                ..GROUP_CHANGE
            },
            #[cfg(test)]
            Self::HoldMediaHttp { .. } => CommandPolicy {
                needs_media_slot: true,
                ..GROUP_CHANGE
            },
        }
    }
}

impl BackupCommand {
    fn policy(&self) -> CommandPolicy {
        match self {
            Self::BackupRestoreStatus { .. }
            | Self::WatchBackupRestore { .. }
            | Self::BackupSettings { .. } => ACCOUNT_READ,
            Self::HistoryImportProvenance { .. } | Self::BackupHistoryAvailability { .. } => {
                GROUP_READ
            }
            Self::BeginRecoveryWords { .. }
            | Self::ConfirmRecoveryWords { .. }
            | Self::CancelRecoveryWords { .. }
            | Self::TurnOffBackups { .. }
            | Self::BeginBackupRestore { .. }
            | Self::CancelBackupRestore { .. } => ACCOUNT_CHANGE,
            Self::RunDueBackupPass { .. } => CommandPolicy {
                waits_for_startup_drain: true,
                ..ACCOUNT_CHANGE
            },
        }
    }
}

impl DeviceSyncCommand {
    fn policy(&self) -> CommandPolicy {
        match self {
            Self::LinkedDevices { .. }
            | Self::ChatHistoryImports { .. }
            | Self::UnrecognizedSignIns { .. }
            | Self::CompromiseWarning { .. }
            | Self::PeerPqKeyAlerts { .. }
            | Self::RemovedDeviceLeftoverChats { .. }
            | Self::ChatsClosedToLinkedDevices { .. }
            | Self::DeviceSecurityStatus { .. } => ACCOUNT_READ,
            // Reading the due time again after it is only an extra read.
            Self::StartedFresh { .. } => CommandPolicy {
                may_change_maintenance: true,
                ..ACCOUNT_READ
            },
            Self::AnswerSignIn { .. }
            | Self::CheckSignIns { .. }
            | Self::StartFresh { .. }
            | Self::DismissCompromiseWarning { .. }
            | Self::ConfirmPeerPqKey { .. }
            | Self::DismissPeerPqKeyAlert { .. }
            | Self::RenameLinkedDevice { .. }
            | Self::UpdateLinkedDeviceSettings { .. }
            | Self::RemoveLinkedDevice { .. }
            | Self::SignOutThroughSiblingsStep { .. }
            | Self::DeviceLink { .. } => ACCOUNT_CHANGE,
        }
    }
}

impl MaintenanceCommand {
    fn policy(&self) -> CommandPolicy {
        match self {
            Self::KeyPackageRefreshOverdue { .. }
            | Self::KeyPackageMaintenanceStatus { .. }
            | Self::DurablyOwnedKeyPackages { .. }
            | Self::PeriodicMaintenancePolicy { .. } => ACCOUNT_READ,
            // It answers once the Welcome waves started before it have settled.
            Self::PendingWelcomeDeliveries { .. } => CommandPolicy {
                waits_for_startup_drain: true,
                ..ACCOUNT_READ
            },
            Self::InvitePlan { .. } | Self::MaintenanceStatus { .. } => GROUP_READ,
            // Of one group, or of the whole account.
            Self::InviteDeliveries { group_id, .. }
            | Self::InvitePlans { group_id, .. }
            | Self::ExpiredInvitations { group_id, .. } => {
                if group_id.is_some() {
                    GROUP_READ
                } else {
                    ACCOUNT_READ
                }
            }
            Self::DismissExpiredInvitation { .. }
            | Self::RedeliverWelcome { .. }
            | Self::PublishKeyPackage { .. }
            | Self::PublishSetupKeyPackage { .. }
            | Self::RotateKeyPackage { .. }
            | Self::WithdrawKeyPackageSlot { .. }
            | Self::SetPeriodicMaintenancePolicy { .. }
            | Self::PauseMaintenance { .. }
            | Self::ResumeMaintenance { .. } => ACCOUNT_CHANGE,
            Self::RunDueMaintenance { .. } => CommandPolicy {
                waits_for_startup_drain: true,
                ..ACCOUNT_CHANGE
            },
            Self::ScheduleManualSelfUpdate { .. } => GROUP_CHANGE,
        }
    }
}

impl PushCommand {
    fn policy(&self) -> CommandPolicy {
        match self {
            Self::GroupPushDebugInfo { .. } => HYDRATING_READ,
            Self::SharePushRegistration { .. }
            | Self::SetPushServerKemPublicKey { .. }
            | Self::UpsertPushRegistrationV2 { .. }
            | Self::ClearPushRegistration { .. }
            | Self::SetNativePushEnabled { .. }
            | Self::RemovePushRegistration { .. } => CommandPolicy {
                may_change_push_registration_work: true,
                ..ACCOUNT_CHANGE
            },
            Self::RetryPushRegistration { .. } => CommandPolicy {
                waits_for_startup_drain: true,
                ..WORKER_OWN
            },
        }
    }
}

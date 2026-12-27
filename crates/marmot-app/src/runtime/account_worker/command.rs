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
    SecureDeleteExpiredResult, SendSummary,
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
    /// Extract a `CatchUp` responder without re-boxing non-matching commands.
    pub(super) fn try_into_catch_up(self) -> Result<oneshot::Sender<AccountCatchUpOutcome>, Self> {
        match self {
            Self::Lifecycle(cmd) if matches!(cmd.as_ref(), LifecycleCommand::CatchUp { .. }) => {
                let LifecycleCommand::CatchUp { respond } = *cmd else {
                    unreachable!("checked above");
                };
                Ok(respond)
            }
            other => Err(other),
        }
    }

    /// Whether serving this command can change what session maintenance
    /// owes, so the worker re-reads its due time after it (mdk#3265). Reads
    /// cannot, nor can the transport's subscription retry, which runs about
    /// once a second while relays are out of reach; anything not listed here
    /// counts as a change. A read that hydrates a group is not listed — the
    /// group it makes live brings its own deadlines.
    pub(super) fn may_change_maintenance(&self) -> bool {
        match self {
            Self::Lifecycle(cmd) => !matches!(
                cmd.as_ref(),
                LifecycleCommand::RetryRuntimeGroupSubscriptions { .. }
            ),
            Self::Group(cmd) => !matches!(
                cmd.as_ref(),
                GroupCommand::QuarantinedGroups { .. }
                    | GroupCommand::ExporterSecret { .. }
                    | GroupCommand::AccountRecoveryStatus { .. }
                    | GroupCommand::GroupCommitDelivery { .. }
            ),
            Self::Messaging(cmd) => !matches!(
                cmd.as_ref(),
                MessagingCommand::HistoryNotices { .. }
                    | MessagingCommand::NextRetentionSweepDue { .. }
            ),
            Self::Media(cmd) => !matches!(
                cmd.as_ref(),
                MediaCommand::PreparedGroupImageStatus { .. }
                    | MediaCommand::PreparedGroupImages { .. }
            ),
            Self::Backup(cmd) => !matches!(
                cmd.as_ref(),
                BackupCommand::BackupRestoreStatus { .. }
                    | BackupCommand::WatchBackupRestore { .. }
                    | BackupCommand::HistoryImportProvenance { .. }
                    | BackupCommand::BackupHistoryAvailability { .. }
                    | BackupCommand::BackupSettings { .. }
            ),
            Self::DeviceSync(cmd) => !matches!(
                cmd.as_ref(),
                DeviceSyncCommand::LinkedDevices { .. }
                    | DeviceSyncCommand::ChatHistoryImports { .. }
                    | DeviceSyncCommand::UnrecognizedSignIns { .. }
                    | DeviceSyncCommand::CompromiseWarning { .. }
                    | DeviceSyncCommand::PeerPqKeyAlerts { .. }
                    | DeviceSyncCommand::RemovedDeviceLeftoverChats { .. }
                    | DeviceSyncCommand::ChatsClosedToLinkedDevices { .. }
                    | DeviceSyncCommand::DeviceSecurityStatus { .. }
            ),
            Self::Maintenance(cmd) => !matches!(
                cmd.as_ref(),
                MaintenanceCommand::KeyPackageRefreshOverdue { .. }
                    | MaintenanceCommand::PendingWelcomeDeliveries { .. }
                    | MaintenanceCommand::InviteDeliveries { .. }
                    | MaintenanceCommand::InvitePlans { .. }
                    | MaintenanceCommand::InvitePlan { .. }
                    | MaintenanceCommand::ExpiredInvitations { .. }
                    | MaintenanceCommand::KeyPackageMaintenanceStatus { .. }
                    | MaintenanceCommand::DurablyOwnedKeyPackages { .. }
                    | MaintenanceCommand::MaintenanceStatus { .. }
                    | MaintenanceCommand::PeriodicMaintenancePolicy { .. }
            ),
            Self::Push(_) => true,
        }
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
    pub(super) fn invalidates_frozen_startup_drain(&self) -> bool {
        if !self.may_change_maintenance() {
            return matches!(
                self,
                Self::Lifecycle(cmd)
                    if matches!(cmd.as_ref(), LifecycleCommand::RetryRuntimeGroupSubscriptions { .. })
            );
        }
        match self {
            Self::Lifecycle(cmd) => match cmd.as_ref() {
                LifecycleCommand::StartupCatchUpResult { .. }
                | LifecycleCommand::NetworkStartupSettled { .. } => false,
                #[cfg(test)]
                LifecycleCommand::UnhydratedGroupCount { .. }
                | LifecycleCommand::SubscribeReadStateForTest { .. } => false,
                _ => true,
            },
            Self::Group(cmd) => !matches!(
                cmd.as_ref(),
                GroupCommand::Members { .. }
                    | GroupCommand::GroupCoMembers { .. }
                    | GroupCommand::MemberIdsPage { .. }
                    | GroupCommand::GroupMlsState { .. }
                    | GroupCommand::GroupRoster { .. }
                    | GroupCommand::HydrateGroups { .. }
                    | GroupCommand::AccountDevicesActivation { .. }
                    | GroupCommand::SafeExportSecret { .. }
                    | GroupCommand::GroupRecoveryStatus { .. }
                    | GroupCommand::GroupChangesNotDelivered { .. }
                    | GroupCommand::GroupPendingCommit { .. }
                    | GroupCommand::PendingExternalTreeInvites { .. }
                    | GroupCommand::GroupAppComponent { .. }
            ),
            Self::Messaging(cmd) => {
                !matches!(cmd.as_ref(), MessagingCommand::CaptureConversation { .. })
            }
            Self::Media(cmd) => !matches!(cmd.as_ref(), MediaCommand::BuildMediaImetaTag { .. }),
            Self::DeviceSync(cmd) => {
                !matches!(cmd.as_ref(), DeviceSyncCommand::StartedFresh { .. })
            }
            Self::Push(cmd) => !matches!(cmd.as_ref(), PushCommand::GroupPushDebugInfo { .. }),
            Self::Backup(_) | Self::Maintenance(_) => true,
        }
    }

    pub(super) fn needs_media_slot(&self) -> bool {
        let Self::Media(cmd) = self else {
            return false;
        };
        match cmd.as_ref() {
            MediaCommand::UploadPreparedGroupImage { .. }
            | MediaCommand::DownloadGroupImage { .. }
            | MediaCommand::UploadMedia { .. }
            | MediaCommand::DownloadMedia { .. } => true,
            #[cfg(test)]
            MediaCommand::HoldMediaHttp { .. } => true,
            _ => false,
        }
    }

    pub(super) fn may_change_push_registration_work(&self) -> bool {
        match self {
            Self::Push(cmd) => matches!(
                cmd.as_ref(),
                PushCommand::SharePushRegistration { .. }
                    | PushCommand::SetPushServerKemPublicKey { .. }
                    | PushCommand::UpsertPushRegistrationV2 { .. }
                    | PushCommand::ClearPushRegistration { .. }
                    | PushCommand::SetNativePushEnabled { .. }
                    | PushCommand::RemovePushRegistration { .. }
            ),
            Self::Group(cmd) => matches!(cmd.as_ref(), GroupCommand::ForgetGroupLocal { .. }),
            _ => false,
        }
    }

    /// These commands cannot run until the initial drain settles. They do not
    /// take precedence over foreground work during hydration or between slices.
    pub(super) fn waits_for_startup_drain(&self) -> bool {
        match self {
            Self::Lifecycle(cmd) => match cmd.as_ref() {
                LifecycleCommand::CatchUp { .. }
                | LifecycleCommand::NetworkStartupSettled { .. }
                | LifecycleCommand::RepairFullHistory { .. } => true,
                #[cfg(test)]
                LifecycleCommand::RecoveryRunnerPassForTest { .. } => true,
                _ => false,
            },
            Self::Maintenance(cmd) => matches!(
                cmd.as_ref(),
                MaintenanceCommand::PendingWelcomeDeliveries { .. }
                    | MaintenanceCommand::RunDueMaintenance { .. }
            ),
            Self::Backup(cmd) => matches!(cmd.as_ref(), BackupCommand::RunDueBackupPass { .. }),
            Self::Push(cmd) => matches!(cmd.as_ref(), PushCommand::RetryPushRegistration { .. }),
            _ => false,
        }
    }
}

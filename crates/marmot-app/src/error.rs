use cgka_traits::{TransportAdapterError, storage::StorageError};
use marmot_account::AccountHomeError;
use marmot_session::AccountError;

use crate::MissingRelayListKind;
use marmot_observability::{SyncErrorClass, SyncFailureClassification};
pub use nostr_directory::error::MissingKeyPackageReason;
use nostr_directory::error::{
    DirectoryError, ResourceError, sqlite_error_kind, storage_error_kind,
};

/// Worker-safe account catch-up failure. The human-facing message remains for
/// compatibility, while telemetry propagation uses only the closed
/// classification value.
#[derive(Clone, Debug)]
pub struct AccountCatchUpFailure {
    message: String,
    classification: SyncFailureClassification,
    repair_incomplete: Option<(FullHistoryRepairIncompleteReason, bool)>,
}

impl AccountCatchUpFailure {
    pub fn new(message: String, classification: SyncFailureClassification) -> Self {
        Self {
            message,
            classification,
            repair_incomplete: None,
        }
    }

    pub(crate) fn from_sync_failure(
        message: String,
        failure: &crate::ClassifiedSyncFailure,
    ) -> Self {
        Self {
            message,
            classification: failure.classification(),
            repair_incomplete: failure.source.full_history_repair_incomplete(),
        }
    }

    pub const fn classification(&self) -> SyncFailureClassification {
        self.classification
    }
}

impl std::fmt::Display for AccountCatchUpFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.message.fmt(formatter)
    }
}

/// Why an explicit repair stopped without qualified history completion.
/// These bounded codes contain no relay, account or event identities. The
/// comparison job reports `CoverageUnproven`, `BelowRetentionWindow`,
/// `Cancelled` and `Deadline`; the drain-era codes remain so existing matches
/// keep compiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FullHistoryRepairIncompleteReason {
    #[error("full_history_coverage_unproven")]
    CoverageUnproven,
    /// Every route's retained-inventory window certified, but the repair's
    /// goal reaches below that window, which no comparison searched.
    #[error("full_history_below_retention_window")]
    BelowRetentionWindow,
    #[error("full_history_repair_cancelled")]
    Cancelled,
    #[error("full_history_repair_deadline")]
    Deadline,
    #[error("account_delivery_queue_overflow")]
    DeliveryLoss,
    #[error("backfill_drain_eose_timeout")]
    EoseTimeout,
    #[error("backfill_drain_no_relay_eose")]
    NoRelayEose,
    #[error("backfill_drain_novel_progress_quantum_yield")]
    NovelProgressYield,
    #[error("backfill_drain_no_progress_quantum_yield")]
    NoProgressYield,
    #[error("full_history_repair_unconfirmed")]
    Unconfirmed,
}

impl FullHistoryRepairIncompleteReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CoverageUnproven => "full_history_coverage_unproven",
            Self::BelowRetentionWindow => "full_history_below_retention_window",
            Self::Cancelled => "full_history_repair_cancelled",
            Self::Deadline => "full_history_repair_deadline",
            Self::DeliveryLoss => "account_delivery_queue_overflow",
            Self::EoseTimeout => "backfill_drain_eose_timeout",
            Self::NoRelayEose => "backfill_drain_no_relay_eose",
            Self::NovelProgressYield => "backfill_drain_novel_progress_quantum_yield",
            Self::NoProgressYield => "backfill_drain_no_progress_quantum_yield",
            Self::Unconfirmed => "full_history_repair_unconfirmed",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error(transparent)]
    ProductAnalytics(#[from] crate::ProductAnalyticsError),
    #[error(transparent)]
    Account(marmot_session::AccountError),
    #[error(transparent)]
    AccountHome(#[from] AccountHomeError),
    #[error(transparent)]
    Session(marmot_session::SessionError),
    #[error(transparent)]
    Storage(#[from] cgka_traits::storage::StorageError),
    #[error(transparent)]
    Transport(TransportAdapterError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Hex(#[from] hex::FromHexError),
    #[error("{reason}")]
    MissingKeyPackage {
        account: String,
        reason: MissingKeyPackageReason,
    },
    /// The recipient's available KeyPackages do not meet the group's requirements.
    #[error(transparent)]
    IncompatibleKeyPackage(Box<cgka_traits::error::EngineError>),
    /// The canonical invite target has no Marmot inbox endpoint that survives
    /// this device's relay-safety policy. Kept per-recipient for typed host
    /// presentation, while Display remains identity-free for safe diagnostics.
    #[error("member has no valid Marmot inbox relay")]
    MissingMemberInboxRoute(String),
    /// Relay-list or KeyPackage lookup for this account ran out of time or
    /// relay coverage, so neither absence nor a verdict was established.
    /// Retryable; Display remains identity-free.
    #[error("account directory lookup did not complete")]
    DirectoryLookupIncomplete(String),
    /// The creator is already an MLS member and cannot be added again.
    #[error("group members must not include the creator")]
    GroupCreateIncludesCreator,
    #[error("initial admins must be founding members")]
    GroupCreateAdminNotMember,
    /// An invite named the inviter's own account. A device never adds its own
    /// account's other devices from published KeyPackages (mdk#2628 D14).
    #[error("invited members must not include the inviter")]
    GroupInviteIncludesInviter,
    /// A device-group action was refused (mdk#2628 item 3.1): this device
    /// does not advertise the roster, the confirmed KeyPackage is not this
    /// account's published one, the account already has a device group, or
    /// the trusted device group's roster cannot be read
    /// (`roster_unavailable`). The reason is a fixed, identity-free code.
    #[error("device group refused: {0}")]
    DeviceGroupRefused(&'static str),
    /// The account holds or is joining a device group and this app has
    /// device groups off, so its session did not open (mdk#3012). Only an
    /// app with device groups on (the default) opens it.
    #[error("account holds or is joining a device group: open it with device groups on")]
    ExperimentalDeviceGroupsRequired,
    #[error("unknown local group")]
    UnknownGroup(String),
    /// Invite acceptance requires a current, non-terminal membership projection
    /// that is still waiting for host confirmation. This stable variant lets
    /// bindings reject stale invite actions without string parsing.
    #[error("group invite is not pending")]
    GroupInviteNotPending,
    /// A peer account in the invited group, or a KeyPackage selected to
    /// invite one, shows a post-quantum key outside those this device pinned
    /// for it, or none while pinned (mdk#4157). The user confirms the
    /// key from the peer key alerts before trying again; an invite stays
    /// pending.
    #[error("a peer's quantum-safe key changed and is not yet confirmed")]
    PeerPqKeyUnconfirmed,
    /// Canonical MLS creation completed, but the host-facing derived row could
    /// not be committed. The group id lets detailed callers refresh instead of
    /// retrying creation and producing a duplicate group.
    #[error("group was created but its local chat projection is unavailable")]
    CreatedGroupProjectionUnavailable(String),
    #[error("group was created but its original member report is unavailable")]
    CreatedGroupMemberReportUnavailable(String),
    #[error("invalid group membership page: {0}")]
    InvalidGroupMembershipPage(String),
    /// The once-per-open peer-index backfill has not finished. Retry after
    /// account hydration/reconciliation completes; do not treat this as a miss.
    #[error("direct conversation index is not ready; retry after account hydration")]
    DirectConversationIndexNotReady,
    #[error("chat presentation preparation is incomplete; retry after local maintenance")]
    ChatPresentationNotReady,
    /// A chat-list query broke a size bound or its node list was not one tree.
    /// Nothing was read.
    #[error("invalid chat-list query: {0}")]
    InvalidChatListQuery(storage_sqlite::ChatListQueryError),
    #[error("invalid cached identity page: {0}")]
    InvalidCachedIdentityPage(String),
    #[error("invalid public event reference batch: {0}")]
    InvalidPublicEventReferences(String),
    #[error("invalid chat pin: {0}")]
    InvalidChatPin(String),
    #[error("group is disbanding or disbanded; outbound work is blocked")]
    GroupDisbanding(String),
    /// This device is out of a group that goes on without it: an admin's
    /// removal (or a realized self-eviction) has been adopted locally, so no
    /// further outbound work can ever be published for it.
    ///
    /// Deliberately distinct from [`AppError::GroupDisbanding`]: the group
    /// still exists for its remaining members, and a host that reports
    /// "disbanding" for it tells the user something false.
    #[error("this device was removed from the group; outbound work is blocked")]
    GroupRemoved(String),
    /// The group may have moved past this device's local epoch and automatic
    /// epoch-gap recovery is still actively trying to catch it up. A commit
    /// authored now could fork the group (mdk#2258). Retryable once recovery
    /// clears the gap, gives up (parks or is dismissed), reaches its 24-hour
    /// cap, or the local epoch moves past it. Or, after the user accepts that
    /// risk during the active catch-up window, call
    /// `acknowledge_group_catching_up` and retry.
    #[error("group is still catching up on missed changes; try again once it has synced")]
    GroupCatchingUp(String),
    /// The group's last change has been owed to a group relay for over two
    /// minutes, so members who read only that relay cannot follow it
    /// (mdk#2255). MDK keeps retrying the owed relays. Retryable once they accept the change.
    /// Or, after the user accepts that some members may miss changes,
    /// `acknowledge_group_commit_undelivered` and retry.
    #[error("the group's last change has not reached every relay yet; try again shortly")]
    GroupCommitUndelivered(String),
    /// The group's own last commit has not confirmed yet (mdk#2332), so the
    /// group cannot take another change: `group_pending_commit` shows it.
    /// Retryable once it confirms or is given up. No acknowledgement
    /// releases it, so it wins over `GroupCommitUndelivered` and
    /// `GroupCatchingUp`.
    #[error("the group's last change is still being sent; try again once it is applied")]
    GroupCommitPending(String),
    /// Host-supplied draft attachment metadata failed validation before storage.
    #[error("invalid message draft: {0}")]
    InvalidMessageDraft(String),
    /// The composer changed after the caller selected it; reload before retrying.
    #[error("message draft revision no longer matches")]
    MessageDraftRevisionConflict,
    #[error("publish failed: {0}")]
    Publish(String),
    /// Every target refused this artifact for size on the observed attempt.
    /// A legacy Welcome may have earlier exposure hidden by a crash or expired
    /// bookkeeping. This proves neither non-delivery nor a terminal outcome;
    /// keep native retry work and confirmed state. No relay limit is inferred.
    #[error("event too large: {artifact} ({size_class})")]
    EventTooLarge {
        artifact: crate::OversizedArtifact,
        size_class: crate::EventSizeClass,
    },
    /// The group has no relay this device may send to: the transport refuses
    /// every relay the send targets before sending anything, as the host-safety
    /// rule refuses a private-network address (mdk#3276). Nothing was sent, a
    /// commit rolled back, and a retry is refused the same way (mdk#3305).
    #[error("no usable relay")]
    NoUsableRelay,
    #[error("default relays are required to publish account relay lists")]
    MissingDefaultRelays,
    #[error("missing account relay lists: {0:?}")]
    MissingRelayLists(Vec<MissingRelayListKind>),
    /// The selected relay set returned no current kind-3 contact-list event:
    /// none at all, or an older one than this device has seen.
    ///
    /// Follow updates replace the entire list, so treating an absent event as
    /// an empty list could silently erase follows published elsewhere.
    #[error("current account follow list is unavailable")]
    FollowListUnavailable,
    /// The current kind-3 contact list has at least `MAX_FOLLOW_LIST_ENTRIES`
    /// follows, more than MDK reads from one list. Publishing an edit of the
    /// list it read could drop follows, so nothing was published.
    #[error("current account follow list is too large to update")]
    FollowListTooLarge,
    #[error("user is blocked")]
    UserBlocked,
    #[error("block list synchronization unavailable")]
    BlockListUnavailable,
    #[error("block list publication outcome is uncertain; retry to reconcile")]
    BlockPublicationUncertain,
    /// No valid moderation-report destination is installed; nothing was published.
    #[error("moderation reporting is not configured")]
    ModerationReportingNotConfigured,
    /// The host's moderation-report destination was rejected as a whole.
    #[error("invalid moderation report configuration: {0}")]
    InvalidModerationReportConfig(String),
    #[error("reported user public key is invalid")]
    InvalidReportedPublicKey,
    #[error("an account cannot report itself")]
    CannotReportSelf,
    /// The local per-account cap; it guards against runaway clients only.
    #[error("too many moderation reports; try again later")]
    ModerationReportRateLimited,
    /// An edit must target an available chat or NIP-22 comment this account sent;
    /// nothing was published.
    #[error("edit target must be an available self-authored chat or NIP-22 comment")]
    InvalidEditTarget,
    #[error("relay directory fetch failed: {0}")]
    RelayDirectory(String),
    /// An account worker's transport catch-up failed (sync error or timeout).
    /// Deliberately distinct from [`AppError::RelayDirectory`]: catch-up
    /// failures were once wrapped as relay-directory errors, which sent an
    /// earlier investigation chasing the wrong subsystem.
    #[error("account catch-up failed: {0}")]
    AccountCatchUp(AccountCatchUpFailure),
    #[error("invalid Nostr public key")]
    InvalidPublicKey,
    #[error("this operation does not accept a private key")]
    UnexpectedPrivateKey,
    #[error("public identity does not match the imported private key")]
    IdentityKeyMismatch,
    #[error("external signer unavailable for account")]
    ExternalSignerUnavailable(String),
    /// The account's registered signer did not answer a Blossom upload or
    /// delete authorization in time: its NIP-46 request timed out, a host
    /// signer took longer than the Blossom signing limit or reported its own
    /// timeout, or the host still owes callbacks MDK stopped waiting for. Only
    /// Blossom authorization returns it. The signer is still registered, so a
    /// host asks the user to check it and retries later instead of registering
    /// it again (mdk#4141).
    #[error("external signer did not answer for account")]
    ExternalSignerUnanswered(String),
    #[error("external signer public key does not match account")]
    ExternalSignerMismatch,
    #[error("external signer request was rejected or cancelled by the user")]
    ExternalSignerRejected,
    #[error(transparent)]
    Nip46(#[from] crate::Nip46Error),
    #[error("invalid Marmot KeyPackage event: {0}")]
    InvalidKeyPackageEvent(String),
    #[error("no directory entry for account")]
    MissingDirectoryEntry(String),
    #[error("invalid user directory search: {0}")]
    InvalidDirectorySearch(String),
    #[error("invalid group profile: {0}")]
    InvalidGroupProfile(String),
    #[error("invalid app component: {0}")]
    InvalidAppComponent(String),
    #[error("invalid Nostr routing component: {0}")]
    InvalidNostrRouting(String),
    #[error("invalid group avatar URL: {0}")]
    InvalidGroupAvatarUrl(String),
    #[error("invalid encrypted media: {0}")]
    InvalidEncryptedMedia(String),
    /// A media reference was encrypted under `source_epoch`, but the message
    /// that would carry it is sent at `current_epoch`, or at the same number
    /// on another branch of the group's history. The `imeta` tag has no
    /// epoch field, so recipients would derive the wrong media secret; the
    /// attachment has to be uploaded again.
    #[error(
        "media reference was encrypted at epoch {source_epoch} but the group has moved off it (now at epoch {current_epoch}); upload it again"
    )]
    MediaReferenceStaleEpoch {
        source_epoch: u64,
        current_epoch: u64,
    },
    /// The group's epoch is unsettled — a commit this device staged still
    /// awaits its publish outcome, or retained peer commits are not yet
    /// applied — so a media reference encrypted at `source_epoch` cannot be
    /// sent right now. Ordinary messages are retained and encrypted when the
    /// group settles; a media reference cannot be, because the delivering
    /// message's epoch is the recipient's media key. Nothing was published.
    /// Sync and send again, or upload again if the epoch moved.
    #[error(
        "media reference was encrypted at epoch {source_epoch} but the group epoch is unsettled; sync and retry, or upload it again if the epoch advanced"
    )]
    MediaReferenceEpochUnsettled { source_epoch: u64 },
    /// An inbound or host-supplied encrypted-media `imeta` reference failed the
    /// shared strict parser. Carries the stable rejection category plus
    /// privacy-safe presentation text so bindings can surface a typed reason
    /// instead of a Rust error string (mdk#1787). Attachment-local: the
    /// carrying message and its valid sibling attachments are unaffected.
    #[error("invalid encrypted media reference: {0}")]
    MediaAttachmentRejected(crate::MediaAttachmentRejection),
    /// MDK refuses to fetch a structurally valid reference: its chat is a
    /// pending invitation, no stored message carries it, or it has no locator
    /// this client may fetch under the group's `allowed_locator_kinds` or its
    /// own host-safety policy.
    /// Distinct from [`AppError::MediaAttachmentRejected`] (the reference is
    /// fine) and from [`AppError::MediaDownloadFailed`] (nothing was dialed).
    #[error("encrypted media is unfetchable: {0}")]
    MediaUnfetchable(String),
    /// Fetching, verifying, or decrypting an encrypted-media blob failed after
    /// the reference validated and a locator was selected: transport errors,
    /// timeouts, ciphertext/plaintext hash mismatches, and AEAD failures.
    #[error("encrypted media download failed: {0}")]
    MediaDownloadFailed(String),
    /// MDK refused a fetch made for an account this account blocked
    /// (mdk#4230): media a blocked sender sent, or a blocked account's
    /// profile picture. Fetching it would show a server that account chose
    /// that this device is online. Nothing was dialed; unblocking the account
    /// allows the fetch again.
    #[error("fetch held for a blocked account")]
    HeldForBlockedAccount,
    #[error("blob store request failed: {0}")]
    BlobStore(String),
    /// Uploading a ratchet tree blob failed across all candidate Blossom endpoints
    /// before welcome publication could proceed.
    #[error("ratchet tree blob upload failed")]
    RatchetTreeBlobUploadFailed,
    /// A Blossom upload exhausted its bounded transfer/response budget before
    /// the caller had a valid media descriptor. No message publication can
    /// begin until this operation succeeds, so callers may retry.
    #[error("media upload timed out")]
    MediaUploadTimedOut,
    /// Pre-dial rejection for untrusted profile/media fetch URLs (SSRF boundary).
    #[error("unsafe media fetch: {0}")]
    UnsafeMediaFetch(String),
    #[error("invalid sticker data: {0}")]
    InvalidSticker(String),
    #[error("sticker pack or asset is unavailable")]
    StickerNotFound,
    #[error("sticker relay operation failed: {0}")]
    StickerRelay(String),
    #[error("sticker import failed: {0}")]
    StickerImport(String),
    #[error("Signal sticker import is unavailable for external-signing accounts")]
    StickerExternalSignerImportUnsupported,
    /// A NIP-51 emoji set, its address or one of its entries is malformed,
    /// or none of its emoji could be installed.
    #[error("invalid emoji set: {0}")]
    InvalidEmojiSet(String),
    #[error("emoji set or emoji is unavailable")]
    EmojiSetNotFound,
    /// Relays or an image host could not be reached or answered with an error.
    #[error("emoji set network operation failed: {0}")]
    EmojiSetNetwork(String),
    /// An emoji image is over the byte, dimension or animation-frame limit.
    #[error("emoji image is too large: {0}")]
    EmojiImageTooLarge(String),
    /// An emoji image is not PNG/APNG, GIF, WebP or JPEG, is malformed, or its
    /// stated MIME type does not match its bytes.
    #[error("emoji image is unsupported: {0}")]
    EmojiImageUnsupported(String),
    /// An account-wide emoji cap (installed sets or stored bytes) was reached.
    #[error("emoji set limit reached: {0}")]
    EmojiSetLimit(String),
    /// The stored version of the set is not the one the user was shown.
    /// Nothing was downloaded; show the current version (`emoji_set`) and
    /// ask again with its event id.
    #[error("emoji set changed; current version {current_event_id_hex}")]
    EmojiSetChanged { current_event_id_hex: String },
    /// The install was cancelled through its control, or the runtime is
    /// shutting down or closing. Nothing was stored.
    #[error("emoji set install was cancelled")]
    EmojiSetInstallCancelled,
    #[error("invalid app message payload: {0}")]
    InvalidAppMessagePayload(String),
    #[error("invalid push token")]
    InvalidPushToken(String),
    #[error("invalid push notification server")]
    InvalidPushServer(String),
    #[error("invalid push token gossip")]
    InvalidPushGossip(String),
    #[error("invalid relay telemetry settings: {0}")]
    InvalidRelayTelemetrySettings(String),
    #[error("invalid audit log file: {0}")]
    InvalidAuditLogFile(String),
    #[error("audit log upload failed: {0}")]
    AuditLogUpload(String),
    #[error("local notifications are disabled")]
    NotificationsDisabled,
    #[error("SQLCipher key derivation failed: {0}")]
    SqlcipherKeyDerivation(String),
    #[error("blocking app task failed: {0}")]
    BlockingTask(String),
    #[error(
        "full-history repair incomplete: {reason}; pending delivery loss: {delivery_loss_pending}"
    )]
    FullHistoryRepairIncomplete {
        reason: FullHistoryRepairIncompleteReason,
        delivery_loss_pending: bool,
    },
    /// Another process or independently constructed production runtime owns
    /// the same Marmot root. Acquisition is intentionally nonblocking so an
    /// iOS notification extension can take its bounded fallback path.
    #[error("marmot runtime root is already in use")]
    RuntimeBusy,
    /// A runtime worker or another open from this [`crate::MarmotApp`]
    /// currently owns the account's in-memory engine session.
    #[error("marmot account session is already in use")]
    AccountSessionBusy,
    /// The managed account worker is in an exclusive catch-up phase and did
    /// not start this command. Retrying after the catch-up completes is safe.
    #[error("marmot account worker is busy catching up; operation was not started")]
    AccountWorkerBusy,
    /// The worker accepted the command, but its response did not arrive within
    /// the operation-class deadline. Completion is unknown; callers must
    /// refresh authoritative state before deciding whether to retry.
    #[error("marmot account worker response timed out; operation completion is unknown")]
    AccountWorkerResponseTimedOut,
    /// An account database predates the durable setup journal and has no
    /// recoverable stable KeyPackage slot. Local evidence cannot prove that a
    /// previously signed package was never exposed, so automatic rotation is
    /// forbidden. The host may offer the explicit incomplete-setup reset API.
    #[error(
        "incomplete account setup requires explicit recovery because prior KeyPackage exposure cannot be ruled out"
    )]
    AccountSetupRecoveryRequired,
    #[error("durable account setup can be resumed by retrying the original operation")]
    AccountSetupRetryRequired,
    #[error("onboarding action is unavailable or stale")]
    OnboardingActionUnavailable,
    #[error("account must complete interactive onboarding")]
    OnboardingRequired,
    #[error("account is not in the legacy incomplete-setup reset state")]
    AccountSetupResetNotApplicable,
    #[error("recoverable KeyPackage setup state exists; retry instead of resetting")]
    AccountSetupKeyPackageRecoveryAvailable,
    /// Automatic permission APIs require the opt-in host-managed configuration.
    #[error("host-managed attachment mode required")]
    AttachmentModeRequired,
    /// Signed-out accounts cannot grant automatic network permission.
    #[error("automatic attachment approval requires a signed-in account")]
    AttachmentAccountSignedOut,
    #[error("marmot runtime is shutting down")]
    RuntimeStopping,
    /// An inbox relay check of the account is running; nothing more was
    /// checked. Read `account_relay_health` (its rows say which relays are
    /// being checked) and ask again once that check ends.
    #[error("a relay check of this account is already running")]
    RelayCheckRunning,
    /// Critical relay warnings cannot be dismissed or snoozed; resolve the
    /// underlying broken inbox configuration instead.
    #[error("critical relay warnings cannot be dismissed")]
    RelayWarningNotDismissible,
    /// The relay repair proposal no longer matches the account's current
    /// cached relay lists, dial policy, or relay health. Nothing was signed
    /// or published; request a fresh proposal and confirm again.
    #[error("relay repair proposal is stale; refresh and confirm again")]
    StaleRelayRepairProposal,
    #[error("no matching reaction by this account to retract")]
    ReactionNotFound,
    #[error("transport event stream closed")]
    TransportClosed,
    /// A network policy failed validation. Nothing was saved or installed.
    #[error("invalid network policy: {details}")]
    InvalidNetworkPolicy { details: String },
    /// The saved network policy, or the keyring holding its credentials, could
    /// not be read or written. Client construction fails rather than connect
    /// under some other policy.
    #[error("network policy is unavailable: {details}")]
    NetworkPolicyUnavailable { details: String },
}

/// Directory errors retain their display and privacy-safe labels. Incompatible
/// KeyPackage failures keep their engine cause and expose a specific app error.
impl From<DirectoryError> for AppError {
    fn from(error: DirectoryError) -> Self {
        match error {
            DirectoryError::InvalidKeyPackageEvent(value) => Self::InvalidKeyPackageEvent(value),
            DirectoryError::RelayDirectory(value) => Self::RelayDirectory(value),
            DirectoryError::InvalidDirectorySearch(value) => Self::InvalidDirectorySearch(value),
            DirectoryError::DirectoryLookupIncomplete(value) => {
                Self::DirectoryLookupIncomplete(value)
            }
            DirectoryError::MissingRelayLists(value) => Self::MissingRelayLists(value),
            DirectoryError::MissingMemberInboxRoute(value) => Self::MissingMemberInboxRoute(value),
            DirectoryError::InvalidPublicEventReferences(value) => {
                Self::InvalidPublicEventReferences(value)
            }
            DirectoryError::MissingDirectoryEntry(value) => Self::MissingDirectoryEntry(value),
            DirectoryError::InvalidNostrRouting(value) => Self::InvalidNostrRouting(value),
            DirectoryError::InvalidCachedIdentityPage(value) => {
                Self::InvalidCachedIdentityPage(value)
            }
            DirectoryError::BlockingTask(value) => Self::BlockingTask(value),
            DirectoryError::Storage(value) => Self::Storage(value),
            DirectoryError::Io(value) => Self::Io(value),
            DirectoryError::Json(value) => Self::Json(value),
            DirectoryError::Sqlite(value) => Self::Sqlite(value),
            DirectoryError::Hex(value) => Self::Hex(value),
            DirectoryError::InvalidPublicKey => Self::InvalidPublicKey,
            DirectoryError::TransportClosed => Self::TransportClosed,
            DirectoryError::MissingKeyPackage { account, reason } => {
                Self::MissingKeyPackage { account, reason }
            }
            DirectoryError::KeyPackageRequirements(error)
                if nostr_directory::key_package_requirements_are_incompatible(&error) =>
            {
                Self::IncompatibleKeyPackage(Box::new(error))
            }
            DirectoryError::KeyPackageRequirements(error) => {
                Self::from(marmot_session::SessionError::from(error))
            }
            DirectoryError::Resource(error) => *error
                .into_inner()
                .downcast::<AppError>()
                .expect("only marmot-app builds a ResourceError, always from an AppError"),
        }
    }
}

/// An app failure inside directory code travels as
/// [`DirectoryError::Resource`] and converts back unchanged.
impl From<AppError> for DirectoryError {
    fn from(error: AppError) -> Self {
        let kind = error.privacy_safe_kind();
        Self::Resource(ResourceError::from_app(error, kind))
    }
}

fn engine_event_too_large(
    error: &cgka_traits::error::EngineError,
) -> Option<crate::OversizedEvent> {
    match error {
        cgka_traits::error::EngineError::EventTooLarge {
            artifact,
            size_class,
        } => Some(crate::OversizedEvent {
            artifact: *artifact,
            size_class: *size_class,
        }),
        _ => None,
    }
}

/// The size a failed account publish proves (mdk#2334): every relay refused
/// the event for size, by its own refusal or over its known limit. The
/// transport sets that proof only with no acceptance and no unresolved relay
/// (mdk#2993), so anything else proves nothing. A direct account publish has
/// no MLS role, so its artifact is `Other`.
pub(crate) fn publish_size_refusal(error: &TransportAdapterError) -> Option<crate::OversizedEvent> {
    match error {
        TransportAdapterError::PublishEndpoints(failure) => {
            failure
                .event_size_class
                .map(|size_class| crate::OversizedEvent {
                    artifact: crate::OversizedArtifact::Other,
                    size_class,
                })
        }
        _ => None,
    }
}

/// An external signer reports a rejection as text, which every layer passes
/// through unchanged. So each lower-stack conversion recognises it by that
/// text, wherever the rejection happened and however it was wrapped.
fn is_external_signer_rejection(error: &impl std::fmt::Display) -> bool {
    error.to_string().contains(crate::EXTERNAL_SIGNER_REJECTED)
}

impl From<TransportAdapterError> for AppError {
    fn from(error: TransportAdapterError) -> Self {
        if is_external_signer_rejection(&error) {
            Self::ExternalSignerRejected
        } else {
            let wrapped = Self::Transport(error);
            match wrapped.as_oversized_event() {
                Some(cause) => Self::EventTooLarge {
                    artifact: cause.artifact,
                    size_class: cause.size_class,
                },
                None => wrapped,
            }
        }
    }
}

impl From<AccountError> for AppError {
    fn from(error: AccountError) -> Self {
        if matches!(error, AccountError::RatchetTreeBlobUploadFailed) {
            Self::RatchetTreeBlobUploadFailed
        } else if is_external_signer_rejection(&error) {
            Self::ExternalSignerRejected
        } else {
            let wrapped = Self::Account(error);
            match wrapped.as_oversized_event() {
                Some(cause) => Self::EventTooLarge {
                    artifact: cause.artifact,
                    size_class: cause.size_class,
                },
                None => wrapped,
            }
        }
    }
}

/// An engine failure met through a view the runtime lends, such as its
/// ratchet-tree custody, is the runtime's failure of the same kind.
impl From<cgka_traits::EngineError> for AppError {
    fn from(error: cgka_traits::EngineError) -> Self {
        Self::from(AccountError::Engine(error))
    }
}

impl From<marmot_session::SessionError> for AppError {
    fn from(error: marmot_session::SessionError) -> Self {
        if is_external_signer_rejection(&error) {
            Self::ExternalSignerRejected
        } else {
            Self::Session(error)
        }
    }
}

impl AppError {
    /// `EventTooLarge` for a size refusal of an account publish, which only
    /// [`publish_size_refusal`] proves, and `otherwise` for any other failure.
    pub(crate) fn account_publish_failure(
        error: &TransportAdapterError,
        otherwise: impl FnOnce() -> Self,
    ) -> Self {
        match publish_size_refusal(error) {
            Some(cause) => Self::EventTooLarge {
                artifact: cause.artifact,
                size_class: cause.size_class,
            },
            None => otherwise(),
        }
    }

    /// Typed incomplete-repair evidence, including across the worker boundary.
    /// The boolean indicates outstanding delivery loss; neither case is success.
    pub fn full_history_repair_incomplete(
        &self,
    ) -> Option<(FullHistoryRepairIncompleteReason, bool)> {
        match self {
            Self::FullHistoryRepairIncomplete {
                reason,
                delivery_loss_pending,
            } => Some((*reason, *delivery_loss_pending)),
            Self::AccountCatchUp(failure) => failure.repair_incomplete,
            _ => None,
        }
    }

    /// The best end an explicit repair has: it covered its whole window. That
    /// is an error only because older history stays unsearched, so nobody
    /// hears of a failure.
    pub(crate) fn repair_covered_its_window(&self) -> bool {
        self.full_history_repair_incomplete()
            == Some((
                FullHistoryRepairIncompleteReason::BelowRetentionWindow,
                false,
            ))
    }

    pub(crate) fn is_account_not_active(&self) -> bool {
        matches!(
            self,
            Self::Transport(TransportAdapterError::AccountNotActive(_))
                | Self::Account(AccountError::Transport(
                    TransportAdapterError::AccountNotActive(_)
                ))
        )
    }

    /// Whether a Blossom attempt failed because the account's signer refused
    /// or never answered: the next server would ask the same signer again, so
    /// an ordered server fallback stops here.
    pub(crate) fn stops_server_fallback(&self) -> bool {
        matches!(
            self,
            Self::ExternalSignerRejected
                | Self::ExternalSignerUnavailable(_)
                | Self::ExternalSignerUnanswered(_)
        )
    }

    /// Whether a live-receive ingest or receipt-check failure is transient and
    /// safe to isolate via durable delivery spill / deferred projection retry
    /// rather than tearing down `AppClient` (mdk#4018).
    ///
    /// Transport-fatal (`TransportClosed`, `AccountNotActive`), lifecycle
    /// (`RuntimeStopping`), closed/corrupt/full storage, and unrecoverable
    /// backend/session failures return `false` so the worker falls back to
    /// teardown and reconnect recovery.
    pub(crate) fn is_transient_live_receive_error(&self) -> bool {
        if self.is_account_not_active() {
            return false;
        }
        match self {
            Self::Storage(error) => error.is_transient(),
            Self::Sqlite(error) => matches!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
            ),
            Self::Io(error) => matches!(
                error.kind(),
                std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
            ),
            Self::Session(_) | Self::Account(_) | Self::IncompatibleKeyPackage(_) => self
                .as_engine_error()
                .is_some_and(cgka_traits::error::EngineError::is_transient),
            _ => false,
        }
    }

    /// The same observed size cause through the lower stack's actual wrappers.
    /// For legacy Welcomes it does not rule out earlier exposure.
    /// Direct transport publications have no MLS semantic attribution.
    pub fn as_oversized_event(&self) -> Option<crate::OversizedEvent> {
        match self {
            Self::EventTooLarge {
                artifact,
                size_class,
            } => Some(crate::OversizedEvent {
                artifact: *artifact,
                size_class: *size_class,
            }),
            Self::Transport(error) | Self::Account(AccountError::Transport(error)) => {
                publish_size_refusal(error)
            }
            // A KeyPackage publish every relay refused for size (mdk#2334).
            Self::Account(AccountError::KeyPackage(error)) => {
                error
                    .event_size_class
                    .map(|size_class| crate::OversizedEvent {
                        artifact: crate::OversizedArtifact::Other,
                        size_class,
                    })
            }
            // A founding create refused before it wrote anything (mdk#2334).
            Self::Session(error) | Self::Account(AccountError::Session(error)) => {
                engine_event_too_large(error.as_engine_error())
            }
            Self::Account(AccountError::Engine(error)) => engine_event_too_large(error),
            _ => None,
        }
    }

    /// A stable name for this error, without ids or text, for logs and audit
    /// records. `wn` reports it for an error it has no code of its own for.
    pub fn privacy_safe_kind(&self) -> &'static str {
        if self.as_oversized_event().is_some() {
            return "event_too_large";
        }
        match self {
            Self::ProductAnalytics(_) => "usage_diagnostics",
            Self::Account(error) => account_error_kind(error),
            Self::AccountHome(error) => account_home_error_kind(error),
            Self::Session(error) => engine_error_kind(error.as_engine_error()),
            Self::Storage(error) => storage_error_kind(error),
            Self::Transport(_) => "transport",
            Self::Io(_) => "io",
            Self::Json(_) => "json",
            Self::Sqlite(error) => sqlite_error_kind(error),
            Self::Hex(_) => "hex",
            Self::MissingKeyPackage { .. } => "missing_key_package",
            Self::IncompatibleKeyPackage(error) => engine_error_kind(error),
            Self::MissingMemberInboxRoute(_) => "missing_member_inbox_route",
            Self::DirectoryLookupIncomplete(_) => "directory_lookup_incomplete",
            Self::GroupCreateIncludesCreator => "group_create_includes_creator",
            Self::GroupCreateAdminNotMember => "group_create_admin_not_member",
            Self::GroupInviteIncludesInviter => "group_invite_includes_inviter",
            Self::DeviceGroupRefused(_) => "device_group_refused",
            Self::ExperimentalDeviceGroupsRequired => "experimental_device_groups_required",
            Self::UnknownGroup(_) => "unknown_group",
            Self::GroupInviteNotPending => "group_invite_not_pending",
            Self::PeerPqKeyUnconfirmed => "peer_pq_key_unconfirmed",
            Self::CreatedGroupProjectionUnavailable(_) => "created_group_projection_unavailable",
            Self::CreatedGroupMemberReportUnavailable(_) => {
                "created_group_member_report_unavailable"
            }
            Self::InvalidGroupMembershipPage(_) => "invalid_group_membership_page",
            Self::ChatPresentationNotReady => "chat_presentation_not_ready",
            Self::InvalidChatListQuery(_) => "invalid_chat_list_query",
            Self::DirectConversationIndexNotReady => "direct_conversation_index_not_ready",
            Self::InvalidCachedIdentityPage(_) => "invalid_cached_identity_page",
            Self::InvalidPublicEventReferences(_) => "invalid_public_event_references",
            Self::InvalidChatPin(_) => "invalid_chat_pin",
            Self::GroupDisbanding(_) => "group_disbanding",
            Self::GroupRemoved(_) => "group_removed",
            Self::GroupCatchingUp(_) => "group_catching_up",
            Self::GroupCommitUndelivered(_) => "group_commit_undelivered",
            Self::GroupCommitPending(_) => "group_commit_pending",
            Self::InvalidMessageDraft(_) => "invalid_message_draft",
            Self::MessageDraftRevisionConflict => "message_draft_revision_conflict",
            Self::Publish(_) => "publish",
            Self::EventTooLarge { .. } => "event_too_large",
            Self::NoUsableRelay => "no_usable_relay",
            Self::MissingDefaultRelays => "missing_default_relays",
            Self::MissingRelayLists(_) => "missing_relay_lists",
            Self::UserBlocked => "user_blocked",
            Self::BlockListUnavailable => "block_list_unavailable",
            Self::BlockPublicationUncertain => "block_publication_uncertain",
            Self::ModerationReportingNotConfigured => "moderation_reporting_not_configured",
            Self::InvalidModerationReportConfig(_) => "invalid_moderation_report_config",
            Self::InvalidReportedPublicKey => "invalid_reported_public_key",
            Self::CannotReportSelf => "cannot_report_self",
            Self::ModerationReportRateLimited => "moderation_report_rate_limited",
            Self::InvalidEditTarget => "invalid_edit_target",
            Self::FollowListUnavailable => "follow_list_unavailable",
            Self::FollowListTooLarge => "follow_list_too_large",
            Self::RelayDirectory(_) => "relay_directory",
            Self::AccountCatchUp(_) => "account_catch_up",
            Self::InvalidPublicKey => "invalid_public_key",
            Self::UnexpectedPrivateKey => "unexpected_private_key",
            Self::IdentityKeyMismatch => "identity_key_mismatch",
            Self::ExternalSignerUnavailable(_) => "external_signer_unavailable",
            Self::ExternalSignerUnanswered(_) => "external_signer_unanswered",
            Self::ExternalSignerMismatch => "external_signer_mismatch",
            Self::ExternalSignerRejected => "external_signer_rejected",
            Self::Nip46(_) => "nip46",
            Self::InvalidKeyPackageEvent(_) => "invalid_key_package_event",
            Self::MissingDirectoryEntry(_) => "missing_directory_entry",
            Self::InvalidDirectorySearch(_) => "invalid_directory_search",
            Self::InvalidGroupProfile(_) => "invalid_group_profile",
            Self::InvalidAppComponent(_) => "invalid_app_component",
            Self::InvalidNostrRouting(_) => "invalid_nostr_routing",
            Self::InvalidGroupAvatarUrl(_) => "invalid_group_avatar_url",
            Self::InvalidEncryptedMedia(_) => "invalid_encrypted_media",
            Self::MediaReferenceStaleEpoch { .. } => "media_reference_stale_epoch",
            Self::MediaReferenceEpochUnsettled { .. } => "media_reference_epoch_unsettled",
            Self::MediaAttachmentRejected(_) => "media_attachment_rejected",
            Self::MediaUnfetchable(_) => "media_unfetchable",
            Self::MediaDownloadFailed(_) => "media_download_failed",
            Self::HeldForBlockedAccount => "held_for_blocked_account",
            Self::BlobStore(_) => "blob_store",
            Self::RatchetTreeBlobUploadFailed => "ratchet_tree_blob_upload_failed",
            Self::MediaUploadTimedOut => "media_upload_timed_out",
            Self::UnsafeMediaFetch(_) => "unsafe_media_fetch",
            Self::InvalidSticker(_) => "invalid_sticker",
            Self::StickerNotFound => "sticker_not_found",
            Self::StickerRelay(_) => "sticker_relay",
            Self::StickerImport(_) => "sticker_import",
            Self::StickerExternalSignerImportUnsupported => {
                "sticker_external_signer_import_unsupported"
            }
            Self::InvalidEmojiSet(_) => "invalid_emoji_set",
            Self::EmojiSetNotFound => "emoji_set_not_found",
            Self::EmojiSetNetwork(_) => "emoji_set_network",
            Self::EmojiImageTooLarge(_) => "emoji_image_too_large",
            Self::EmojiImageUnsupported(_) => "emoji_image_unsupported",
            Self::EmojiSetLimit(_) => "emoji_set_limit",
            Self::EmojiSetChanged { .. } => "emoji_set_changed",
            Self::EmojiSetInstallCancelled => "emoji_set_install_cancelled",
            Self::InvalidAppMessagePayload(_) => "invalid_app_message_payload",
            Self::InvalidPushToken(_) => "invalid_push_token",
            Self::InvalidPushServer(_) => "invalid_push_server",
            Self::InvalidPushGossip(_) => "invalid_push_gossip",
            Self::InvalidRelayTelemetrySettings(_) => "invalid_relay_telemetry_settings",
            Self::InvalidAuditLogFile(_) => "invalid_audit_log_file",
            Self::AuditLogUpload(_) => "audit_log_upload",
            Self::NotificationsDisabled => "notifications_disabled",
            Self::SqlcipherKeyDerivation(_) => "sqlcipher_key_derivation",
            Self::BlockingTask(_) => "blocking_task",
            Self::FullHistoryRepairIncomplete {
                reason,
                delivery_loss_pending,
            } => {
                if *delivery_loss_pending && *reason != FullHistoryRepairIncompleteReason::Cancelled
                {
                    "account_delivery_queue_overflow"
                } else {
                    reason.as_str()
                }
            }
            Self::RuntimeBusy => "runtime_busy",
            Self::AccountSessionBusy => "account_session_busy",
            Self::AccountWorkerBusy => "account_worker_busy",
            Self::AccountWorkerResponseTimedOut => "account_worker_response_timed_out",
            Self::AccountSetupRecoveryRequired => "account_setup_recovery_required",
            Self::OnboardingActionUnavailable => "onboarding_action_unavailable",
            Self::OnboardingRequired => "onboarding_required",
            Self::AccountSetupRetryRequired => "account_setup_retry_required",
            Self::AccountSetupResetNotApplicable => "account_setup_reset_not_applicable",
            Self::AccountSetupKeyPackageRecoveryAvailable => {
                "account_setup_key_package_recovery_available"
            }
            Self::AttachmentModeRequired => "attachment_mode_required",
            Self::AttachmentAccountSignedOut => "attachment_account_signed_out",
            Self::RuntimeStopping => "runtime_stopping",
            Self::RelayCheckRunning => "relay_check_running",
            Self::RelayWarningNotDismissible => "relay_warning_not_dismissible",
            Self::StaleRelayRepairProposal => "stale_relay_repair_proposal",
            Self::InvalidNetworkPolicy { .. } => "invalid_network_policy",
            Self::NetworkPolicyUnavailable { .. } => "network_policy_unavailable",
            Self::ReactionNotFound => "reaction_not_found",
            Self::TransportClosed => "transport_closed",
        }
    }

    /// Broad, bounded cause derived only from typed variants.
    pub(crate) fn sync_error_class(&self) -> SyncErrorClass {
        if self.as_oversized_event().is_some() {
            return SyncErrorClass::Protocol;
        }
        match self {
            Self::Storage(error) => storage_error_class(error),
            Self::Sqlite(error) => match error.sqlite_error_code() {
                Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                    SyncErrorClass::StorageBusy
                }
                Some(rusqlite::ErrorCode::DatabaseCorrupt) => SyncErrorClass::StorageCorruption,
                Some(rusqlite::ErrorCode::DiskFull) => SyncErrorClass::StorageCapacity,
                _ => SyncErrorClass::Storage,
            },
            Self::Io(_) => SyncErrorClass::Storage,
            Self::Session(error) => engine_error_class(error.as_engine_error()),
            Self::IncompatibleKeyPackage(error) => engine_error_class(error),
            Self::Account(error) => account_sync_error_class(error),
            Self::Transport(error) => transport_error_class(error),
            Self::RelayDirectory(_) | Self::DirectoryLookupIncomplete(_) => {
                SyncErrorClass::RelayDirectory
            }
            Self::AccountCatchUp(error) => error.classification().error_class,
            Self::FullHistoryRepairIncomplete { reason, .. } => match reason {
                FullHistoryRepairIncompleteReason::Cancelled => SyncErrorClass::Cancelled,
                FullHistoryRepairIncompleteReason::Deadline
                | FullHistoryRepairIncompleteReason::EoseTimeout
                | FullHistoryRepairIncompleteReason::NoRelayEose => SyncErrorClass::Timeout,
                _ => SyncErrorClass::Unknown,
            },
            Self::AccountWorkerResponseTimedOut | Self::ExternalSignerUnanswered(_) => {
                SyncErrorClass::Timeout
            }
            Self::TransportClosed => SyncErrorClass::TransportClosed,
            Self::RuntimeStopping | Self::ExternalSignerRejected => SyncErrorClass::Cancelled,
            Self::Json(_)
            | Self::Hex(_)
            | Self::InvalidAppMessagePayload(_)
            | Self::InvalidAppComponent(_)
            | Self::InvalidNostrRouting(_)
            | Self::InvalidKeyPackageEvent(_) => SyncErrorClass::Protocol,
            _ => SyncErrorClass::Unknown,
        }
    }

    /// The engine error inside a session or account error, however the lower
    /// stack wrapped it. Code above the engine asks this rather than matching
    /// wrapper paths, so moving a call between layers cannot change the answer.
    pub fn as_engine_error(&self) -> Option<&cgka_traits::error::EngineError> {
        match self {
            Self::Account(error) => error.as_engine_error(),
            Self::Session(error) => Some(error.as_engine_error()),
            Self::IncompatibleKeyPackage(error) => Some(error),
            _ => None,
        }
    }
}

fn transport_error_class(error: &TransportAdapterError) -> SyncErrorClass {
    match error {
        TransportAdapterError::Closed => SyncErrorClass::TransportClosed,
        TransportAdapterError::InvalidInboundEncoding
        | TransportAdapterError::InvalidInboundSignature
        | TransportAdapterError::PublishTargetMismatch { .. } => SyncErrorClass::Protocol,
        _ => SyncErrorClass::Unknown,
    }
}

fn account_sync_error_class(error: &AccountError) -> SyncErrorClass {
    if let Some(error) = error.as_engine_error() {
        return engine_error_class(error);
    }
    match error {
        AccountError::Transport(error) => transport_error_class(error),
        AccountError::TransportRouting(_)
        | AccountError::WrongAccountDelivery
        | AccountError::InvalidDeviceRosterEdit => SyncErrorClass::Protocol,
        _ => SyncErrorClass::Unknown,
    }
}

fn engine_error_class(error: &cgka_traits::error::EngineError) -> SyncErrorClass {
    use cgka_traits::error::{EngineError, PeelerError};

    match error {
        EngineError::Storage(error) | EngineError::Peeler(PeelerError::Storage(error)) => {
            storage_error_class(error)
        }
        EngineError::MissingWelcomeKeyPackage
        | EngineError::Peeler(
            PeelerError::DecryptFailed
            | PeelerError::MissingContext { .. }
            | PeelerError::InvalidSignature,
        ) => SyncErrorClass::Crypto,
        EngineError::Peeler(_)
        | EngineError::InvalidCredentialIdentity(_)
        | EngineError::InvalidAppMessagePayload(_)
        | EngineError::InvalidAccountIdentityProof(_)
        | EngineError::InvalidKeyPackageLifetime { .. }
        | EngineError::InvalidKeyPackageCapabilities { .. }
        | EngineError::InvalidWelcome
        | EngineError::Serialize(_)
        | EngineError::ForkedEpoch { .. }
        | EngineError::InvalidTransition(_) => SyncErrorClass::Protocol,
        _ => SyncErrorClass::Unknown,
    }
}

fn account_error_kind(error: &AccountError) -> &'static str {
    // The wrapping depth is not the diagnosis: an engine failure has the
    // engine's kind whichever layer carried it, so an operator greps one name.
    if let Some(error) = error.as_engine_error() {
        return engine_error_kind(error);
    }
    match error {
        AccountError::Transport(_) => "account_transport",
        AccountError::TransportRouting(_) => "account_transport_routing",
        AccountError::KeyPackage(_) => "account_key_package",
        AccountError::ClockSkewBlocked => "account_clock_skew_blocked",
        AccountError::KeyPackageRotationInProgress => "account_key_package_rotation_in_progress",
        AccountError::KeyPackageAnnouncementPending => "account_key_package_announcement_pending",
        AccountError::InvalidDeviceRosterEdit => "account_invalid_device_roster_edit",
        AccountError::WrongAccountDelivery => "account_wrong_delivery",
        _ => "account_unknown",
    }
}

fn account_home_error_kind(error: &AccountHomeError) -> &'static str {
    match error {
        AccountHomeError::Io(_) => "account_home_io",
        AccountHomeError::Json(_) => "account_home_json",
        AccountHomeError::Hex(_) => "account_home_hex",
        AccountHomeError::AccountExists(_) => "account_home_account_exists",
        AccountHomeError::AccountIdInUse(_) => "account_home_account_id_in_use",
        AccountHomeError::UnknownAccount(_) => "account_home_unknown_account",
        AccountHomeError::AccountUnlinked(_) => "account_home_account_unlinked",
        AccountHomeError::InvalidSecretKey => "account_home_invalid_secret_key",
        AccountHomeError::InvalidPublicKey => "account_home_invalid_public_key",
        AccountHomeError::InvalidAccountLabel(_) => "account_home_invalid_account_label",
        AccountHomeError::AccountIdMismatch => "account_home_account_id_mismatch",
        AccountHomeError::AccountSetupStateMissing => "account_home_setup_state_missing",
        AccountHomeError::UnsupportedSecretBackend(_) => "account_home_unsupported_secret_backend",
        AccountHomeError::SecretStoreNotInitialized(_) => {
            "account_home_secret_store_not_initialized"
        }
        AccountHomeError::SecretStoreUnavailable(_) => "account_home_secret_store_unavailable",
        AccountHomeError::SecretStore(_) => "account_home_secret_store",
        AccountHomeError::SecretNotFound(_) => "account_home_secret_not_found",
        AccountHomeError::EmptyPassphrase => "account_home_empty_passphrase",
        AccountHomeError::EncryptedSecretExport(_) => "account_home_encrypted_secret_export",
        AccountHomeError::EmptySecretStoreService => "account_home_empty_secret_store_service",
    }
}

/// Privacy-safe kind for an engine failure, however the session and account
/// layers wrapped it.
///
/// Collapsing session failures to a single `"session"` kind is what made the
/// D5 field investigations blind, so the name always comes from the engine.
fn engine_error_kind(error: &cgka_traits::error::EngineError) -> &'static str {
    match error {
        // Reuse the storage kinds. Other transient engine failures, such as
        // unsettled recovery, retain their own privacy-safe kind.
        cgka_traits::error::EngineError::Storage(error)
        | cgka_traits::error::EngineError::Peeler(cgka_traits::error::PeelerError::Storage(
            error,
        )) => storage_error_kind(error),
        // Engine names come from the engine so an app tracing field and an
        // engine forensic audit row say the same word for the same failure.
        error => error.privacy_safe_kind(),
    }
}

fn storage_error_class(error: &StorageError) -> SyncErrorClass {
    match error {
        StorageError::Busy(_) => SyncErrorClass::StorageBusy,
        StorageError::Corruption(_) => SyncErrorClass::StorageCorruption,
        StorageError::Capacity(_) => SyncErrorClass::StorageCapacity,
        _ => SyncErrorClass::Storage,
    }
}

#[cfg(test)]
mod tests {
    use super::{AccountCatchUpFailure, AccountError, AppError};
    use crate::SyncFailureClassification;
    use cgka_traits::error::EngineError;
    use cgka_traits::types::{EpochId, GroupId};

    #[test]
    fn missing_welcome_key_package() {
        let error = AppError::Account(AccountError::Engine(EngineError::MissingWelcomeKeyPackage));
        assert_eq!(error.privacy_safe_kind(), "missing_welcome_key_package");
        assert_eq!(error.sync_error_class(), crate::SyncErrorClass::Crypto);
        assert_eq!(
            EngineError::MissingWelcomeKeyPackage.to_string(),
            "missing local key package for invitation; publish a new key package and ask the sender to invite you again"
        );
        assert!(!EngineError::MissingWelcomeKeyPackage.is_transient());
    }

    #[test]
    fn welcome_ratchet_tree_unavailable_preserves_kind_and_non_transient_classification() {
        let session_wrapped = AppError::Session(marmot_session::SessionError::Engine(
            EngineError::WelcomeRatchetTreeUnavailable,
        ));
        let account_wrapped = AppError::Account(AccountError::Engine(
            EngineError::WelcomeRatchetTreeUnavailable,
        ));
        for error in [&session_wrapped, &account_wrapped] {
            assert_eq!(
                error.privacy_safe_kind(),
                "welcome_ratchet_tree_unavailable"
            );
            assert_eq!(error.sync_error_class(), crate::SyncErrorClass::Unknown);
            assert!(matches!(
                error.as_engine_error(),
                Some(EngineError::WelcomeRatchetTreeUnavailable)
            ));
        }
        assert!(!EngineError::WelcomeRatchetTreeUnavailable.is_transient());
    }

    #[test]
    fn invalid_key_package_capabilities_preserve_member_and_protocol_classification() {
        let member = cgka_traits::MemberId::new(vec![0xBB; 32]);
        let error = AppError::Session(marmot_session::SessionError::Engine(
            EngineError::InvalidKeyPackageCapabilities {
                member: member.clone(),
            },
        ));
        assert_eq!(
            error.privacy_safe_kind(),
            "invalid_key_package_capabilities"
        );
        assert_eq!(error.sync_error_class(), crate::SyncErrorClass::Protocol);
        assert!(matches!(error.as_engine_error(),
            Some(EngineError::InvalidKeyPackageCapabilities { member: rejected }) if rejected == &member));
        assert!(!error.to_string().contains(&hex::encode(member.as_slice())));
    }

    #[test]
    fn repair_stop_reason_and_loss_are_independent_bounded_classifications() {
        use super::FullHistoryRepairIncompleteReason as Reason;
        use crate::SyncErrorClass;
        for (reason, class) in [
            (Reason::Cancelled, SyncErrorClass::Cancelled),
            (Reason::Deadline, SyncErrorClass::Timeout),
            (Reason::NoRelayEose, SyncErrorClass::Timeout),
            (Reason::EoseTimeout, SyncErrorClass::Timeout),
            (Reason::CoverageUnproven, SyncErrorClass::Unknown),
            (Reason::BelowRetentionWindow, SyncErrorClass::Unknown),
        ] {
            for delivery_loss_pending in [false, true] {
                let error = AppError::FullHistoryRepairIncomplete {
                    reason,
                    delivery_loss_pending,
                };
                assert_eq!(error.sync_error_class(), class);
                assert!(error.to_string().contains(reason.as_str()));
                assert_eq!(
                    error.privacy_safe_kind(),
                    if delivery_loss_pending && reason != Reason::Cancelled {
                        "account_delivery_queue_overflow"
                    } else {
                        reason.as_str()
                    }
                );
            }
        }
    }

    #[test]
    fn worker_failure_preserves_typed_repair_outcome_without_parsing_messages() {
        use super::FullHistoryRepairIncompleteReason as Reason;
        for reason in [
            Reason::CoverageUnproven,
            Reason::BelowRetentionWindow,
            Reason::Cancelled,
            Reason::Deadline,
            Reason::DeliveryLoss,
            Reason::EoseTimeout,
            Reason::NoRelayEose,
            Reason::NovelProgressYield,
            Reason::NoProgressYield,
            Reason::Unconfirmed,
        ] {
            for loss in [false, true] {
                let failure = crate::ClassifiedSyncFailure::at_stage(
                    crate::SyncSummary::default(),
                    AppError::FullHistoryRepairIncomplete {
                        reason,
                        delivery_loss_pending: loss,
                    },
                    marmot_observability::SyncFailureStage::Unknown,
                );
                let wrapped = AppError::AccountCatchUp(AccountCatchUpFailure::from_sync_failure(
                    "display only".into(),
                    &failure,
                ));
                assert_eq!(
                    wrapped.full_history_repair_incomplete(),
                    Some((reason, loss))
                );
                assert_eq!(
                    wrapped.repair_covered_its_window(),
                    reason == Reason::BelowRetentionWindow && !loss
                );
                assert_eq!(wrapped.privacy_safe_kind(), "account_catch_up");
            }
        }
        let text_only = AppError::AccountCatchUp(AccountCatchUpFailure::new(
            "full_history_coverage_unproven".into(),
            marmot_observability::SyncFailureClassification::UNKNOWN,
        ));
        assert_eq!(text_only.full_history_repair_incomplete(), None);
    }

    // Kind strings leave the runtime: `account_error_message` interpolates
    // them into messages the CLI daemon persists and host apps log. Pin the
    // catch-up kind so the wire-visible string cannot drift silently — it is
    // the label operators will grep for after the RelayDirectory mislabel.
    #[test]
    fn account_catch_up_kind_is_stable() {
        let err = AppError::AccountCatchUp(AccountCatchUpFailure::new(
            "runtime catch-up failed: account_session".into(),
            SyncFailureClassification::UNKNOWN,
        ));
        assert_eq!(err.privacy_safe_kind(), "account_catch_up");
        assert_eq!(
            err.to_string(),
            "account catch-up failed: runtime catch-up failed: account_session"
        );
    }

    // A fork is the single most consequential engine failure a session can
    // wrap, and `forked_epoch` is the name the engine's own audit rows already
    // use for it. Reusing that vocabulary is what lets an operator join an app
    // tracing field to an engine audit row.
    #[test]
    fn session_engine_failure_reports_the_engine_kind() {
        let err = AppError::Session(marmot_session::SessionError::Engine(
            EngineError::ForkedEpoch {
                group_id: GroupId::new(vec![1u8; 16]),
                last_stable: EpochId(7),
                conflicting_epoch: EpochId(8),
            },
        ));
        assert_eq!(err.privacy_safe_kind(), "forked_epoch");
    }
}

#[cfg(test)]
mod directory_error_tests {
    //! `DirectoryError` converts back to the `AppError` the directory used
    //! before it had its own type.

    use cgka_traits::error::EngineError;
    use cgka_traits::storage::StorageError;
    use marmot_account::AccountHomeError;

    use super::AppError;
    use crate::MissingRelayListKind;
    use nostr_directory::error::{DirectoryError, MissingKeyPackageReason};

    /// Each case's `AppError` is built the way the directory built it before.
    fn cases() -> Vec<(DirectoryError, AppError)> {
        let sqlite_busy = || {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                None,
            )
        };
        let json = || serde_json::from_str::<u8>("x").unwrap_err();
        let hex = || hex::decode("zz").unwrap_err();
        let io = || std::io::Error::other("disk");
        fn carry(make: impl Fn() -> AppError) -> (DirectoryError, AppError) {
            let directory_error = DirectoryError::from(make());
            assert!(matches!(directory_error, DirectoryError::Resource(_)));
            (directory_error, make())
        }
        vec![
            (
                DirectoryError::InvalidKeyPackageEvent("tag".into()),
                AppError::InvalidKeyPackageEvent("tag".into()),
            ),
            (DirectoryError::InvalidPublicKey, AppError::InvalidPublicKey),
            (
                DirectoryError::RelayDirectory("timeout".into()),
                AppError::RelayDirectory("timeout".into()),
            ),
            (
                DirectoryError::MissingKeyPackage {
                    account: "a".into(),
                    reason: MissingKeyPackageReason::ObsoleteOnly,
                },
                AppError::MissingKeyPackage {
                    account: "a".into(),
                    reason: MissingKeyPackageReason::ObsoleteOnly,
                },
            ),
            (
                DirectoryError::InvalidDirectorySearch("radius".into()),
                AppError::InvalidDirectorySearch("radius".into()),
            ),
            (
                DirectoryError::DirectoryLookupIncomplete("a".into()),
                AppError::DirectoryLookupIncomplete("a".into()),
            ),
            (
                DirectoryError::MissingRelayLists(vec![MissingRelayListKind::Inbox]),
                AppError::MissingRelayLists(vec![MissingRelayListKind::Inbox]),
            ),
            (DirectoryError::TransportClosed, AppError::TransportClosed),
            (
                DirectoryError::MissingMemberInboxRoute("a".into()),
                AppError::MissingMemberInboxRoute("a".into()),
            ),
            (
                DirectoryError::InvalidPublicEventReferences("17".into()),
                AppError::InvalidPublicEventReferences("17".into()),
            ),
            (
                DirectoryError::MissingDirectoryEntry("a".into()),
                AppError::MissingDirectoryEntry("a".into()),
            ),
            (
                DirectoryError::InvalidNostrRouting("relay".into()),
                AppError::InvalidNostrRouting("relay".into()),
            ),
            (
                DirectoryError::InvalidCachedIdentityPage("101".into()),
                AppError::InvalidCachedIdentityPage("101".into()),
            ),
            (
                DirectoryError::BlockingTask("panicked".into()),
                AppError::BlockingTask("panicked".into()),
            ),
            (
                DirectoryError::Storage(StorageError::Closed("cache".into())),
                AppError::Storage(StorageError::Closed("cache".into())),
            ),
            (
                DirectoryError::Storage(StorageError::Busy("cache".into())),
                AppError::Storage(StorageError::Busy("cache".into())),
            ),
            (DirectoryError::Io(io()), AppError::Io(io())),
            (DirectoryError::Json(json()), AppError::Json(json())),
            (
                DirectoryError::Sqlite(sqlite_busy()),
                AppError::Sqlite(sqlite_busy()),
            ),
            (DirectoryError::Hex(hex()), AppError::Hex(hex())),
            // A KeyPackage requirements failure: the app's session-error step.
            (
                DirectoryError::KeyPackageRequirements(EngineError::UnknownPending),
                AppError::from(marmot_session::SessionError::from(
                    EngineError::UnknownPending,
                )),
            ),
            (
                DirectoryError::KeyPackageRequirements(EngineError::Storage(StorageError::Busy(
                    "engine".into(),
                ))),
                AppError::from(marmot_session::SessionError::from(EngineError::Storage(
                    StorageError::Busy("engine".into()),
                ))),
            ),
            // App failures that reach directory code through a resource call:
            // account lookup,
            carry(|| AccountHomeError::UnknownAccount("alice".into()).into()),
            // the cache key's signing or external secret,
            carry(|| AccountHomeError::SecretNotFound("alice".into()).into()),
            carry(|| AccountHomeError::SecretStoreUnavailable("keychain".into()).into()),
            // closed app storage,
            carry(|| AppError::Storage(StorageError::Closed("app storage".into()))),
            // a cache or shared-storage open, and its salt file,
            carry(|| AppError::Sqlite(sqlite_busy())),
            carry(|| AppError::Io(io())),
            // and the block list.
            carry(|| AppError::BlockListUnavailable),
        ]
    }

    /// Fails to compile when a variant is added without a case above.
    fn covered(error: &DirectoryError) {
        match error {
            DirectoryError::InvalidKeyPackageEvent(_)
            | DirectoryError::InvalidPublicKey
            | DirectoryError::RelayDirectory(_)
            | DirectoryError::MissingKeyPackage { .. }
            | DirectoryError::InvalidDirectorySearch(_)
            | DirectoryError::DirectoryLookupIncomplete(_)
            | DirectoryError::MissingRelayLists(_)
            | DirectoryError::TransportClosed
            | DirectoryError::MissingMemberInboxRoute(_)
            | DirectoryError::InvalidPublicEventReferences(_)
            | DirectoryError::MissingDirectoryEntry(_)
            | DirectoryError::InvalidNostrRouting(_)
            | DirectoryError::InvalidCachedIdentityPage(_)
            | DirectoryError::BlockingTask(_)
            | DirectoryError::Storage(_)
            | DirectoryError::Io(_)
            | DirectoryError::Json(_)
            | DirectoryError::Sqlite(_)
            | DirectoryError::Hex(_)
            | DirectoryError::KeyPackageRequirements(_)
            | DirectoryError::Resource(_) => {}
        }
    }

    #[test]
    fn every_directory_error_converts_to_the_app_error_it_replaced() {
        for (directory_error, expected) in cases() {
            covered(&directory_error);
            let message = directory_error.to_string();
            let kind = directory_error.privacy_safe_kind();
            let converted = AppError::from(directory_error);
            assert_eq!(
                std::mem::discriminant(&converted),
                std::mem::discriminant(&expected),
                "{converted:?} is not the variant of {expected:?}"
            );
            assert_eq!(converted.to_string(), expected.to_string());
            assert_eq!(
                message,
                expected.to_string(),
                "directory message for {expected:?}"
            );
            assert_eq!(converted.privacy_safe_kind(), expected.privacy_safe_kind());
            assert_eq!(
                kind,
                expected.privacy_safe_kind(),
                "directory kind for {expected:?}"
            );
            assert_eq!(format!("{converted:?}"), format!("{expected:?}"));
        }
    }

    #[test]
    fn live_receive_error_classification_isolates_only_transient_faults() {
        use cgka_traits::error::EngineError;
        use cgka_traits::storage::StorageError;
        use cgka_traits::transport_adapter::TransportAdapterError;
        use marmot_session::AccountError;

        let sqlite = |code: std::ffi::c_int| {
            AppError::Sqlite(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(code),
                None,
            ))
        };
        let io = |kind, message: &'static str| AppError::Io(std::io::Error::new(kind, message));
        let session_storage = |error| {
            AppError::Session(marmot_session::SessionError::from(EngineError::Storage(
                error,
            )))
        };

        let transient = [
            AppError::Storage(StorageError::Busy("locked".into())),
            sqlite(rusqlite::ffi::SQLITE_BUSY),
            sqlite(rusqlite::ffi::SQLITE_LOCKED),
            io(std::io::ErrorKind::Interrupted, "interrupted"),
            io(std::io::ErrorKind::WouldBlock, "would block"),
            io(std::io::ErrorKind::TimedOut, "timed out"),
            session_storage(StorageError::Busy("engine busy".into())),
            AppError::Account(AccountError::Engine(EngineError::Storage(
                StorageError::Busy("account engine busy".into()),
            ))),
            AppError::Session(marmot_session::SessionError::from(
                EngineError::GroupRecoveryUnsettled {
                    group_id: cgka_traits::GroupId::new(vec![1; 16]),
                },
            )),
        ];
        for error in transient {
            assert!(
                error.is_transient_live_receive_error(),
                "expected transient live-receive error: {error:?}"
            );
        }

        let fatal = [
            AppError::TransportClosed,
            AppError::Transport(TransportAdapterError::Closed),
            AppError::Transport(TransportAdapterError::AccountNotActive(
                cgka_traits::MemberId::new(vec![0xAA; 32]),
            )),
            AppError::Account(AccountError::Transport(
                TransportAdapterError::AccountNotActive(cgka_traits::MemberId::new(vec![0xAA; 32])),
            )),
            AppError::RuntimeStopping,
            AppError::AccountSessionBusy,
            AppError::ExternalSignerRejected,
            AppError::Storage(StorageError::Closed("closed".into())),
            AppError::Storage(StorageError::Corruption("corrupt".into())),
            AppError::Storage(StorageError::Capacity("disk full".into())),
            AppError::Storage(StorageError::Backend("unusable".into())),
            AppError::Storage(StorageError::UnsupportedSchemaVersion {
                found: 999,
                latest_supported: 200,
            }),
            sqlite(rusqlite::ffi::SQLITE_CORRUPT),
            sqlite(rusqlite::ffi::SQLITE_FULL),
            io(std::io::ErrorKind::PermissionDenied, "denied"),
            session_storage(StorageError::Closed("closed".into())),
            session_storage(StorageError::Corruption("corrupt".into())),
            session_storage(StorageError::Backend("backend".into())),
        ];
        for error in fatal {
            assert!(
                !error.is_transient_live_receive_error(),
                "expected fatal/non-transient live-receive error: {error:?}"
            );
        }
    }
}

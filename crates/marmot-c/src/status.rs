//! C ABI status codes and the thread-local last-error detail channel.
//!
//! Every fallible `extern "C"` function returns a [`MarmotStatus`]. The
//! numeric values are part of the stable C ABI — append new codes, never
//! renumber existing ones.

use std::cell::RefCell;

use marmot_uniffi::MarmotKitError;

/// Status code returned by every fallible `marmot_*` function.
///
/// `MARMOT_STATUS_OK` (0) means success. Codes 1-9 are binding-level
/// failures raised by `marmot-c` itself; codes 10+ mirror the runtime's
/// typed error variants one-to-one. Retrieve the human-readable detail for
/// the most recent failure on the current thread with
/// `marmot_last_error_message()`.
// `i32`-backed so the discriminant width is fixed across platforms/compilers
// (a bare C enum's width is implementation-defined). `#[repr(i32)]` — not
// `#[repr(C, i32)]`, which is only valid on enums with fields — gives a plain
// fixed-width fieldless enum; cbindgen emits it as `int32_t`-backed. The
// numeric values are stable ABI: append new codes, never renumber.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarmotStatus {
    Ok = 0,

    // Binding-level codes (raised by marmot-c, not the runtime).
    /// A required pointer argument was NULL.
    NullPointer = 1,
    /// A string argument was not valid UTF-8.
    InvalidUtf8 = 2,
    /// A Rust panic was caught at the FFI boundary. State may be
    /// inconsistent; treat as fatal.
    PanicCaught = 3,
    /// A blocking subscription read timed out; no item was produced.
    Timeout = 4,
    /// The subscription is closed (runtime shutdown or sender dropped);
    /// no further items will be produced.
    Closed = 5,
    /// A caller-supplied enum value was outside the declared range.
    InvalidArgument = 6,

    // Runtime error variants (mirror marmot_uniffi::MarmotKitError).
    DuplicateIdentity = 10,
    UnknownAccount = 11,
    UnknownGroup = 12,
    InvalidHex = 13,
    InvalidIdentity = 14,
    MissingKeyPackage = 15,
    Publish = 16,
    TransportClosed = 17,
    RuntimeStopping = 18,
    NotGroupAdmin = 19,
    AdminCannotSelfRemove = 20,
    WouldRemoveLastAdmin = 21,
    MemberNotInGroup = 22,
    AlreadyAdmin = 23,
    NotAdmin = 24,
    StorageBusy = 25,
    SecretNotFound = 26,
    KeystoreUnavailable = 27,
    EmptyPassphrase = 28,
    EncryptionFailed = 29,
    Io = 30,
    Runtime = 31,
    ExternalSignerUnavailable = 32,
    ExternalSignerMismatch = 33,
    ExternalSignerRejected = 34,
    InvalidGroupMembershipPage = 35,
    GroupHydrationPending = 36,
    InvalidChatPin = 37,
    InvalidMessageDraft = 38,
    InvalidMediaReference = 39,
    InvalidKeyPackageEvent = 40,
    FollowListUnavailable = 41,
    RuntimeBusy = 42,
    AccountSessionBusy = 43,
    AccountSetupRecoveryRequired = 44,
    AccountSetupRetryRequired = 45,
    AccountSetupResetNotApplicable = 46,
    AccountSetupKeyPackageRecoveryAvailable = 47,
    AccountCatchUp = 48,
    LeaveAlreadyRequested = 49,
    DisbandingUnsupportedMembers = 50,
    DisbandingNotEnabled = 51,
    GroupDisbanding = 52,
    StorageClosed = 53,
    GroupSendQueueFull = 54,
    CreatedGroupProjectionUnavailable = 55,
    InvalidCachedIdentityPage = 56,
    DirectConversationIndexNotReady = 57,
    GroupUnrecoverableRepairRequired = 58,
    AccountWorkerBusy = 59,
    AccountWorkerResponseTimedOut = 60,
    GroupInviteNotPending = 61,
    MissingMemberInboxRoute = 62,
    GroupRemoved = 63,
    OnboardingActionUnavailable = 64,
    OnboardingRequired = 65,
    ConsentRequired = 66,
    InvalidProductAnalyticsConfiguration = 67,
    InvalidProductObservation = 68,
    ChatPresentationNotReady = 69,
    /// An `imeta` reference failed the shared strict parser (mdk#1787).
    /// The detail string carries the stable rejection kind label and the
    /// presentation text.
    MediaAttachmentRejected = 70,
    /// The reference is valid but no locator may be fetched under the
    /// current policy; nothing was dialed.
    MediaUnfetchable = 71,
    /// Fetch, integrity, or decryption failed after a locator was selected.
    MediaDownloadFailed = 72,
    ChatWindowInvalidLimit = 73,
    ChatWindowStale = 74,
    ChatWindowAnchorOutside = 75,
    ChatWindowClosed = 76,
    ChatWindowQuery = 77,
    UserBlocked = 78,
    BlockListUnavailable = 79,
    BlockPublicationUncertain = 80,
    ConversationWindowInvalidLimit = 81,
    ConversationWindowStale = 82,
    ConversationWindowWrongGeneration = 83,
    ConversationWindowAnchorOutside = 84,
    ConversationWindowClosed = 85,
    ConversationWindowNotReady = 86,
    ConversationWindowTimedOut = 87,
    ConversationWindowInvalidTarget = 88,
    ConversationWindowQuery = 89,
    ConversationWindowPresentation = 90,
    MessageDraftRevisionConflict = 91,
    ConversationWindowMessageNotRetained = 92,
    /// The automatic acquisition API requires HostManaged configuration.
    AttachmentModeRequired = 93,
    /// A signed-out account cannot grant automatic network permission.
    AttachmentAccountSignedOut = 94,
    InvalidAppComponent = 95,
    /// No valid moderation-report destination is installed; nothing was published.
    ModerationReportingNotConfigured = 96,
    /// The moderation-report destination was rejected as a whole.
    InvalidModerationReportConfig = 97,
    InvalidReportedPublicKey = 98,
    CannotReportSelf = 99,
    /// Local per-account moderation-report cap; retry later.
    ModerationReportRateLimited = 100,
    /// The group moved past this device and recovery has not caught it up;
    /// group changes would fork it. Retry once it has synced (mdk#2258).
    GroupCatchingUp = 101,
    /// The group's last change has not reached every group relay yet; group
    /// changes wait while MDK retries them (mdk#2255).
    GroupCommitUndelivered = 102,
    /// A cached public event preview read named more than 16 references.
    InvalidPublicEventReferences = 103,
    /// Relay-list or KeyPackage lookup for an account did not complete;
    /// nothing is known to be missing. Retry.
    DirectoryLookupIncomplete = 104,
    /// The edit target is missing, not a chat message, sent by another
    /// account, deleted, or withdrawn by convergence; nothing was published.
    InvalidEditTarget = 105,
    /// No room on the device: free space would fall below the disk reserve,
    /// or the volume or database is full. A send refuses an attachment it
    /// cannot stage before uploading anything; retry once space is free.
    StorageFull = 106,
    /// The current kind-3 contact list has at least 2,048 follows, more than
    /// MDK reads from one list; a follow or unfollow published nothing.
    FollowListTooLarge = 107,
    /// An attachment was encrypted at an epoch the group has left, so it cannot
    /// be sent; upload the file again (mdk#2158).
    MediaReferenceStaleEpoch = 108,
    /// The group's epoch is unsettled, so an attachment cannot be sent yet;
    /// sync and send again (mdk#2158).
    MediaReferenceEpochUnsettled = 109,
    /// The group cannot turn on account-devices now; the detail names the
    /// aggregate reason `marmot_account_devices_activation` reports. It never
    /// names which members or devices hold the group back.
    AccountDevicesActivationRefused = 110,
    /// Sticker data failed validation: pack metadata, a reference, a link,
    /// or downloaded bytes that do not match the exact hash, MIME type, or
    /// dimensions. Retrying the same input cannot succeed.
    InvalidSticker = 111,
    /// The sticker pack, or the exact `(pack, shortcode, plaintext hash)`
    /// asset, is not known locally and could not be resolved.
    StickerNotFound = 112,
    /// A sticker relay or Blossom operation did not complete. Local intent is
    /// kept; retry when connectivity returns.
    StickerNetwork = 113,
    /// Signal sticker import was refused or failed. Import is refused before
    /// any network call while its fetch cannot be pinned.
    StickerImport = 114,
    /// Signal sticker import is not available for external-signing accounts.
    StickerImportUnsupported = 115,
    /// This device was unlinked from the account by its other devices. The
    /// account stays signed out here: wipe it, then link the device again.
    AccountUnlinked = 116,
    /// Recovery waits for the source group to settle.
    GroupRecoveryUnsettled = 117,
    /// Restart the authenticated recovery challenge; do not retry the grant.
    GroupRecoverySourceMismatch = 118,
    /// Every current publish target refused the event for size on the observed
    /// attempt. For legacy Welcomes, earlier exposure can be unknown: this is
    /// not proof of non-delivery or a terminal outcome. Keep native retry work.
    /// Detail contains only the artifact kind and coarse locally measured size.
    EventTooLarge = 119,
    /// A chat-list query broke a size bound or its node list was not one tree.
    /// Detail names the `MarmotChatListQueryError`; nothing was read.
    InvalidChatListQuery = 120,
    /// An emoji set, its address or an entry is malformed, or no emoji in it
    /// could be installed. Retrying the same input cannot succeed.
    InvalidEmojiSet = 121,
    /// The emoji set, or the emoji in it, is not known locally.
    EmojiSetNotFound = 122,
    /// Relays or an image host could not be reached; retry later.
    EmojiSetNetwork = 123,
    /// An emoji image is over 4 MiB, 4096 px per side, or 200 frames.
    EmojiImageTooLarge = 124,
    /// An emoji image is not PNG/APNG, GIF, WebP or JPEG, is malformed, or
    /// its stated MIME type does not match its bytes.
    EmojiImageUnsupported = 125,
    /// The installed-set or stored-byte cap is reached.
    EmojiSetLimit = 126,
    /// The stored emoji set version is not the one the user was shown;
    /// nothing was downloaded. Detail names the current event id: read the
    /// set again, show it, and retry with that id.
    EmojiSetChanged = 127,
    /// The emoji set install was cancelled through its control, or the
    /// runtime is shutting down or closing. Nothing was stored.
    EmojiSetInstallCancelled = 128,
    /// `marmot_cancel_leave` found no blocked leave: no leave, an unsettled
    /// epoch, or a leave that can still finish. Show the leave's progress.
    LeaveNotBlocked = 129,
    /// A legacy prepared-image create already committed, but its original
    /// member report is unavailable. Use the existing group; do not recreate it.
    CreatedGroupMemberReportUnavailable = 130,
    /// The group's last commit has not confirmed yet, so the group cannot
    /// take another change; MDK keeps sending it. Retry once it confirms;
    /// `marmot_group_pending_commit` shows where it stands (mdk#2332).
    GroupCommitPending = 131,
    /// No active reaction matches locally. Refresh authoritative state before
    /// treating absence as convergence; other devices may not have caught up.
    ReactionNotFound = 132,
    /// The group has no relay this device may send to: MDK refuses every one
    /// of its relays before sending, as it refuses a private-network address.
    /// Nothing was sent; a commit rolled back. Retrying fails the same way
    /// while the group's relays stay the same (mdk#3305).
    NoUsableRelay = 133,
    /// None of a recipient's available KeyPackages is compatible. No MLS group change was committed.
    /// Ask the recipient to update their client and publish a compatible KeyPackage.
    IncompatibleKeyPackage = 134,
    /// A relay check of the account is running; nothing more was checked.
    /// Ask again once its rows stop saying `checking`.
    RelayCheckRunning = 135,
    /// Uploading the external ratchet tree blob to configured Blossom media
    /// endpoints failed before publishing, and an inline Welcome did not fit
    /// relay limits. Nothing was sent or claimed; retry once endpoints recover.
    RatchetTreeBlobUploadFailed = 136,
    /// The account's registered signer did not answer a Blossom upload or
    /// delete authorization in time: its NIP-46 request timed out, or the
    /// signer took longer than MDK's three-minute Blossom signing limit. Other
    /// signing paths report a signer that does not answer as before. The signer
    /// is still registered: check it and retry later instead of registering it
    /// again.
    ExternalSignerUnanswered = 137,
    /// A peer in the group, or a KeyPackage chosen to invite one, shows a
    /// post-quantum key outside those this device pinned for it, or none
    /// while pinned. Confirm it from `marmot_peer_pq_key_alerts` before
    /// trying again; an invite stays pending.
    PeerPqKeyUnconfirmed = 138,
    /// MDK refused a fetch for an account this account blocked (mdk#4230):
    /// media from a blocked sender's message, or a blocked account's profile
    /// picture. Nothing was dialed. Show a placeholder, not a failure; the
    /// fetch works again once the account is unblocked.
    HeldForBlockedAccount = 139,
    /// A decoded reference is valid, but its target contains a U+0000 byte,
    /// which a NUL-terminated C string cannot carry unaltered; nothing was
    /// returned. The hints cannot carry one: relay hints are
    /// WHATWG-serialized relay URLs (C0 controls percent-encode in the
    /// path, NUL hosts are refused at parse) and the author hint is
    /// lowercase hex. The uniffi surface is unaffected (mdk#2362).
    ReferenceUnrepresentable = 140,
    /// The saved network policy or its keyring credential could not be read or
    /// written. Client construction fails rather than connect under another policy.
    NetworkPolicyUnavailable = 141,
    /// A network policy failed validation. Nothing was saved or installed.
    InvalidNetworkPolicy = 142,
}

thread_local! {
    static LAST_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Record the detail string for the current thread's most recent failure.
pub(crate) fn set_last_error(message: impl Into<String>) {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(message.into()));
}

/// Take (and clear) the current thread's most recent failure detail.
pub(crate) fn take_last_error() -> Option<String> {
    LAST_ERROR.with(|slot| slot.borrow_mut().take())
}

/// Map a runtime error to its status code and record its detail string.
pub(crate) fn status_from_error(err: &MarmotKitError) -> MarmotStatus {
    set_last_error(err.to_string());
    match err {
        MarmotKitError::ConversationWindowMessageNotRetained => {
            MarmotStatus::ConversationWindowMessageNotRetained
        }
        MarmotKitError::MessageDraftRevisionConflict => MarmotStatus::MessageDraftRevisionConflict,
        MarmotKitError::ConversationWindowInvalidLimit => {
            MarmotStatus::ConversationWindowInvalidLimit
        }
        MarmotKitError::ConversationWindowStale => MarmotStatus::ConversationWindowStale,
        MarmotKitError::ConversationWindowWrongGeneration => {
            MarmotStatus::ConversationWindowWrongGeneration
        }
        MarmotKitError::ConversationWindowAnchorOutside => {
            MarmotStatus::ConversationWindowAnchorOutside
        }
        MarmotKitError::ConversationWindowClosed => MarmotStatus::ConversationWindowClosed,
        MarmotKitError::ConversationWindowNotReady => MarmotStatus::ConversationWindowNotReady,
        MarmotKitError::ConversationWindowTimedOut => MarmotStatus::ConversationWindowTimedOut,
        MarmotKitError::ConversationWindowInvalidTarget => {
            MarmotStatus::ConversationWindowInvalidTarget
        }
        MarmotKitError::ConversationWindowQuery { .. } => MarmotStatus::ConversationWindowQuery,
        MarmotKitError::ConversationWindowPresentation { .. } => {
            MarmotStatus::ConversationWindowPresentation
        }
        MarmotKitError::UserBlocked => MarmotStatus::UserBlocked,
        MarmotKitError::BlockListUnavailable => MarmotStatus::BlockListUnavailable,
        MarmotKitError::BlockPublicationUncertain => MarmotStatus::BlockPublicationUncertain,
        MarmotKitError::ModerationReportingNotConfigured => {
            MarmotStatus::ModerationReportingNotConfigured
        }
        MarmotKitError::InvalidModerationReportConfig { .. } => {
            MarmotStatus::InvalidModerationReportConfig
        }
        MarmotKitError::InvalidReportedPublicKey => MarmotStatus::InvalidReportedPublicKey,
        MarmotKitError::CannotReportSelf => MarmotStatus::CannotReportSelf,
        MarmotKitError::ModerationReportRateLimited => MarmotStatus::ModerationReportRateLimited,
        MarmotKitError::InvalidEditTarget => MarmotStatus::InvalidEditTarget,
        MarmotKitError::ChatWindowInvalidLimit => MarmotStatus::ChatWindowInvalidLimit,
        MarmotKitError::ChatWindowStale => MarmotStatus::ChatWindowStale,
        MarmotKitError::ChatWindowAnchorOutside => MarmotStatus::ChatWindowAnchorOutside,
        MarmotKitError::ChatWindowClosed => MarmotStatus::ChatWindowClosed,
        MarmotKitError::ChatWindowQuery { .. } => MarmotStatus::ChatWindowQuery,
        MarmotKitError::ConsentRequired => MarmotStatus::ConsentRequired,
        MarmotKitError::InvalidProductAnalyticsConfiguration => {
            MarmotStatus::InvalidProductAnalyticsConfiguration
        }
        MarmotKitError::InvalidProductObservation => MarmotStatus::InvalidProductObservation,
        MarmotKitError::DuplicateIdentity { .. } => MarmotStatus::DuplicateIdentity,
        MarmotKitError::UnknownAccount { .. } => MarmotStatus::UnknownAccount,
        MarmotKitError::UnknownGroup { .. } => MarmotStatus::UnknownGroup,
        MarmotKitError::GroupInviteNotPending => MarmotStatus::GroupInviteNotPending,
        MarmotKitError::PeerPqKeyUnconfirmed => MarmotStatus::PeerPqKeyUnconfirmed,
        MarmotKitError::InvalidHex { .. } => MarmotStatus::InvalidHex,
        MarmotKitError::InvalidIdentity { .. } => MarmotStatus::InvalidIdentity,
        MarmotKitError::MissingKeyPackage { .. } => MarmotStatus::MissingKeyPackage,
        MarmotKitError::MissingMemberInboxRoute { .. } => MarmotStatus::MissingMemberInboxRoute,
        MarmotKitError::DirectoryLookupIncomplete { .. } => MarmotStatus::DirectoryLookupIncomplete,
        MarmotKitError::Publish { .. } => MarmotStatus::Publish,
        MarmotKitError::TransportClosed => MarmotStatus::TransportClosed,
        MarmotKitError::RuntimeStopping => MarmotStatus::RuntimeStopping,
        MarmotKitError::AttachmentModeRequired => MarmotStatus::AttachmentModeRequired,
        MarmotKitError::AttachmentAccountSignedOut => MarmotStatus::AttachmentAccountSignedOut,
        MarmotKitError::NotGroupAdmin { .. } => MarmotStatus::NotGroupAdmin,
        MarmotKitError::AdminCannotSelfRemove { .. } => MarmotStatus::AdminCannotSelfRemove,
        MarmotKitError::WouldRemoveLastAdmin { .. } => MarmotStatus::WouldRemoveLastAdmin,
        MarmotKitError::MemberNotInGroup { .. } => MarmotStatus::MemberNotInGroup,
        MarmotKitError::AlreadyAdmin { .. } => MarmotStatus::AlreadyAdmin,
        MarmotKitError::NotAdmin { .. } => MarmotStatus::NotAdmin,
        MarmotKitError::StorageBusy { .. } => MarmotStatus::StorageBusy,
        MarmotKitError::SecretNotFound { .. } => MarmotStatus::SecretNotFound,
        MarmotKitError::KeystoreUnavailable { .. } => MarmotStatus::KeystoreUnavailable,
        MarmotKitError::EmptyPassphrase => MarmotStatus::EmptyPassphrase,
        MarmotKitError::EncryptionFailed { .. } => MarmotStatus::EncryptionFailed,
        MarmotKitError::Io { .. } => MarmotStatus::Io,
        MarmotKitError::InvalidSticker { .. } => MarmotStatus::InvalidSticker,
        MarmotKitError::StickerNotFound => MarmotStatus::StickerNotFound,
        MarmotKitError::StickerNetwork { .. } => MarmotStatus::StickerNetwork,
        MarmotKitError::StickerImport { .. } => MarmotStatus::StickerImport,
        MarmotKitError::StickerImportUnsupported => MarmotStatus::StickerImportUnsupported,
        MarmotKitError::InvalidEmojiSet { .. } => MarmotStatus::InvalidEmojiSet,
        MarmotKitError::EmojiSetNotFound => MarmotStatus::EmojiSetNotFound,
        MarmotKitError::EmojiSetNetwork { .. } => MarmotStatus::EmojiSetNetwork,
        MarmotKitError::EmojiImageTooLarge { .. } => MarmotStatus::EmojiImageTooLarge,
        MarmotKitError::EmojiImageUnsupported { .. } => MarmotStatus::EmojiImageUnsupported,
        MarmotKitError::EmojiSetLimit { .. } => MarmotStatus::EmojiSetLimit,
        MarmotKitError::EmojiSetChanged { .. } => MarmotStatus::EmojiSetChanged,
        MarmotKitError::EmojiSetInstallCancelled => MarmotStatus::EmojiSetInstallCancelled,
        MarmotKitError::AccountUnlinked { .. } => MarmotStatus::AccountUnlinked,
        MarmotKitError::Runtime { .. } => MarmotStatus::Runtime,
        MarmotKitError::ExternalSignerUnavailable { .. } => MarmotStatus::ExternalSignerUnavailable,
        MarmotKitError::ExternalSignerUnanswered { .. } => MarmotStatus::ExternalSignerUnanswered,
        MarmotKitError::ExternalSignerMismatch => MarmotStatus::ExternalSignerMismatch,
        MarmotKitError::Nip46 { reason } => crate::nip46::status_from_nip46_error(reason),
        MarmotKitError::ExternalSignerRejected => MarmotStatus::ExternalSignerRejected,
        MarmotKitError::InvalidGroupMembershipPage { .. } => {
            MarmotStatus::InvalidGroupMembershipPage
        }
        MarmotKitError::GroupHydrationPending { .. } => MarmotStatus::GroupHydrationPending,
        MarmotKitError::InvalidChatPin { .. } => MarmotStatus::InvalidChatPin,
        MarmotKitError::InvalidMessageDraft { .. } => MarmotStatus::InvalidMessageDraft,
        MarmotKitError::InvalidAppComponent { .. } => MarmotStatus::InvalidAppComponent,
        MarmotKitError::InvalidMediaReference { .. } => MarmotStatus::InvalidMediaReference,
        MarmotKitError::MediaReferenceStaleEpoch { .. } => MarmotStatus::MediaReferenceStaleEpoch,
        MarmotKitError::MediaReferenceEpochUnsettled { .. } => {
            MarmotStatus::MediaReferenceEpochUnsettled
        }
        MarmotKitError::MediaAttachmentRejected { .. } => MarmotStatus::MediaAttachmentRejected,
        MarmotKitError::MediaUnfetchable { .. } => MarmotStatus::MediaUnfetchable,
        MarmotKitError::MediaDownloadFailed { .. } => MarmotStatus::MediaDownloadFailed,
        MarmotKitError::HeldForBlockedAccount => MarmotStatus::HeldForBlockedAccount,
        MarmotKitError::InvalidKeyPackageEvent { .. } => MarmotStatus::InvalidKeyPackageEvent,
        MarmotKitError::FollowListUnavailable => MarmotStatus::FollowListUnavailable,
        MarmotKitError::FollowListTooLarge => MarmotStatus::FollowListTooLarge,
        MarmotKitError::EventTooLarge { .. } => MarmotStatus::EventTooLarge,
        MarmotKitError::NoUsableRelay => MarmotStatus::NoUsableRelay,
        MarmotKitError::RatchetTreeBlobUploadFailed => MarmotStatus::RatchetTreeBlobUploadFailed,
        MarmotKitError::InvalidChatListQuery { .. } => MarmotStatus::InvalidChatListQuery,
        MarmotKitError::RuntimeBusy => MarmotStatus::RuntimeBusy,
        MarmotKitError::AccountSessionBusy => MarmotStatus::AccountSessionBusy,
        MarmotKitError::AccountSetupRecoveryRequired => MarmotStatus::AccountSetupRecoveryRequired,
        MarmotKitError::OnboardingActionUnavailable => MarmotStatus::OnboardingActionUnavailable,
        MarmotKitError::OnboardingRequired => MarmotStatus::OnboardingRequired,
        MarmotKitError::AccountSetupRetryRequired => MarmotStatus::AccountSetupRetryRequired,
        MarmotKitError::AccountSetupResetNotApplicable => {
            MarmotStatus::AccountSetupResetNotApplicable
        }
        MarmotKitError::AccountSetupKeyPackageRecoveryAvailable => {
            MarmotStatus::AccountSetupKeyPackageRecoveryAvailable
        }
        MarmotKitError::AccountCatchUp { .. } => MarmotStatus::AccountCatchUp,
        MarmotKitError::LeaveAlreadyRequested { .. } => MarmotStatus::LeaveAlreadyRequested,
        MarmotKitError::LeaveNotBlocked { .. } => MarmotStatus::LeaveNotBlocked,
        MarmotKitError::DisbandingUnsupportedMembers { .. } => {
            MarmotStatus::DisbandingUnsupportedMembers
        }
        MarmotKitError::DisbandingNotEnabled { .. } => MarmotStatus::DisbandingNotEnabled,
        MarmotKitError::AccountDevicesActivationRefused { .. } => {
            MarmotStatus::AccountDevicesActivationRefused
        }
        MarmotKitError::GroupDisbanding { .. } => MarmotStatus::GroupDisbanding,
        MarmotKitError::GroupRemoved { .. } => MarmotStatus::GroupRemoved,
        MarmotKitError::GroupCatchingUp { .. } => MarmotStatus::GroupCatchingUp,
        MarmotKitError::GroupCommitUndelivered { .. } => MarmotStatus::GroupCommitUndelivered,
        MarmotKitError::GroupCommitPending { .. } => MarmotStatus::GroupCommitPending,
        MarmotKitError::StorageClosed { .. } => MarmotStatus::StorageClosed,
        MarmotKitError::StorageFull { .. } => MarmotStatus::StorageFull,
        MarmotKitError::GroupSendQueueFull { .. } => MarmotStatus::GroupSendQueueFull,
        MarmotKitError::CreatedGroupProjectionUnavailable { .. } => {
            MarmotStatus::CreatedGroupProjectionUnavailable
        }
        MarmotKitError::CreatedGroupMemberReportUnavailable { .. } => {
            MarmotStatus::CreatedGroupMemberReportUnavailable
        }
        MarmotKitError::InvalidCachedIdentityPage { .. } => MarmotStatus::InvalidCachedIdentityPage,
        MarmotKitError::InvalidPublicEventReferences { .. } => {
            MarmotStatus::InvalidPublicEventReferences
        }
        MarmotKitError::ChatPresentationNotReady => MarmotStatus::ChatPresentationNotReady,
        MarmotKitError::DirectConversationIndexNotReady => {
            MarmotStatus::DirectConversationIndexNotReady
        }
        MarmotKitError::GroupUnrecoverableRepairRequired { .. } => {
            MarmotStatus::GroupUnrecoverableRepairRequired
        }
        MarmotKitError::AccountWorkerBusy => MarmotStatus::AccountWorkerBusy,
        MarmotKitError::GroupRecoveryUnsettled { .. } => MarmotStatus::GroupRecoveryUnsettled,
        MarmotKitError::GroupRecoverySourceMismatch { .. } => {
            MarmotStatus::GroupRecoverySourceMismatch
        }
        MarmotKitError::AccountWorkerResponseTimedOut => {
            MarmotStatus::AccountWorkerResponseTimedOut
        }
        MarmotKitError::ReactionNotFound => MarmotStatus::ReactionNotFound,
        MarmotKitError::IncompatibleKeyPackage => MarmotStatus::IncompatibleKeyPackage,
        MarmotKitError::RelayCheckRunning => MarmotStatus::RelayCheckRunning,
        MarmotKitError::NetworkPolicyUnavailable { .. } => MarmotStatus::NetworkPolicyUnavailable,
        MarmotKitError::InvalidNetworkPolicy { .. } => MarmotStatus::InvalidNetworkPolicy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachment_configuration_errors_have_distinct_status_codes() {
        assert_eq!(
            status_from_error(&MarmotKitError::AttachmentModeRequired),
            MarmotStatus::AttachmentModeRequired
        );
        assert_eq!(
            status_from_error(&MarmotKitError::AttachmentAccountSignedOut),
            MarmotStatus::AttachmentAccountSignedOut
        );
    }

    #[test]
    fn onboarding_status_codes_preserve_the_master_group_removed_value() {
        assert_eq!(MarmotStatus::GroupRemoved as i32, 63);
        assert_eq!(MarmotStatus::OnboardingActionUnavailable as i32, 64);
        assert_eq!(MarmotStatus::OnboardingRequired as i32, 65);
    }

    #[test]
    fn reference_unrepresentable_status_value_is_pinned_for_the_c_abi() {
        assert_eq!(MarmotStatus::ReferenceUnrepresentable as i32, 140);
    }

    #[test]
    fn every_runtime_error_variant_maps_to_a_distinct_status() {
        let _guard = crate::memory::audit::test_lock();
        // Every `MarmotKitError` variant, in declaration order. `status_from_error`'s
        // exhaustive match forces a new arm for a new variant; add the variant
        // here too so a duplicated or renumbered stable status cannot pass.
        let variants: Vec<MarmotKitError> = vec![
            MarmotKitError::EventTooLarge {
                artifact: marmot_uniffi::OversizedArtifactFfi::Other,
                size_class: marmot_uniffi::EventSizeClassFfi::Under64Kib,
            },
            MarmotKitError::AttachmentModeRequired,
            MarmotKitError::AttachmentAccountSignedOut,
            MarmotKitError::ConversationWindowMessageNotRetained,
            MarmotKitError::ConversationWindowInvalidLimit,
            MarmotKitError::ConversationWindowStale,
            MarmotKitError::ConversationWindowWrongGeneration,
            MarmotKitError::ConversationWindowAnchorOutside,
            MarmotKitError::ConversationWindowClosed,
            MarmotKitError::ConversationWindowNotReady,
            MarmotKitError::ConversationWindowTimedOut,
            MarmotKitError::InvalidAppComponent {
                details: "reserved id".into(),
            },
            MarmotKitError::ConversationWindowInvalidTarget,
            MarmotKitError::ConversationWindowQuery {
                details: "test".into(),
            },
            MarmotKitError::ConversationWindowPresentation {
                details: "test".into(),
            },
            MarmotKitError::MessageDraftRevisionConflict,
            MarmotKitError::UserBlocked,
            MarmotKitError::BlockListUnavailable,
            MarmotKitError::BlockPublicationUncertain,
            MarmotKitError::ModerationReportingNotConfigured,
            MarmotKitError::InvalidModerationReportConfig {
                details: "relay 0 is unsafe".into(),
            },
            MarmotKitError::InvalidReportedPublicKey,
            MarmotKitError::CannotReportSelf,
            MarmotKitError::ModerationReportRateLimited,
            MarmotKitError::InvalidEditTarget,
            MarmotKitError::ChatWindowInvalidLimit,
            MarmotKitError::ChatWindowStale,
            MarmotKitError::ChatWindowAnchorOutside,
            MarmotKitError::ChatWindowClosed,
            MarmotKitError::ChatWindowQuery {
                details: "query".into(),
            },
            MarmotKitError::InvalidChatListQuery {
                reason: marmot_uniffi::conversions::ChatListQueryErrorFfi::SharedChild,
            },
            MarmotKitError::ConsentRequired,
            MarmotKitError::InvalidProductAnalyticsConfiguration,
            MarmotKitError::InvalidProductObservation,
            MarmotKitError::DuplicateIdentity {
                account: "a".into(),
            },
            MarmotKitError::UnknownAccount {
                account_ref: "a".into(),
            },
            MarmotKitError::UnknownGroup {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::GroupInviteNotPending,
            MarmotKitError::PeerPqKeyUnconfirmed,
            MarmotKitError::CreatedGroupProjectionUnavailable {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::CreatedGroupMemberReportUnavailable {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::InvalidGroupMembershipPage { max_groups: 1 },
            MarmotKitError::InvalidCachedIdentityPage { max_accounts: 1 },
            MarmotKitError::InvalidPublicEventReferences { max_references: 1 },
            MarmotKitError::GroupHydrationPending {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::DirectConversationIndexNotReady,
            MarmotKitError::ChatPresentationNotReady,
            MarmotKitError::InvalidChatPin {
                details: "d".into(),
            },
            MarmotKitError::InvalidMessageDraft {
                details: "d".into(),
            },
            MarmotKitError::InvalidMediaReference {
                details: "d".into(),
            },
            MarmotKitError::MediaReferenceStaleEpoch {
                source_epoch: 2,
                current_epoch: 3,
            },
            MarmotKitError::MediaReferenceEpochUnsettled { source_epoch: 2 },
            MarmotKitError::MediaAttachmentRejected {
                kind: marmot_uniffi::conversions::MediaAttachmentRejectionKindFfi::MissingField,
                details: "d".into(),
            },
            MarmotKitError::MediaUnfetchable {
                details: "d".into(),
            },
            MarmotKitError::MediaDownloadFailed {
                details: "d".into(),
            },
            MarmotKitError::HeldForBlockedAccount,
            MarmotKitError::InvalidHex {
                details: "d".into(),
            },
            MarmotKitError::InvalidIdentity {
                details: "d".into(),
            },
            MarmotKitError::InvalidKeyPackageEvent {
                details: "d".into(),
            },
            MarmotKitError::MissingKeyPackage {
                account: "a".into(),
                reason: marmot_uniffi::MissingKeyPackageReasonFfi::NotFound,
            },
            MarmotKitError::MissingMemberInboxRoute {
                account: "a".into(),
            },
            MarmotKitError::DirectoryLookupIncomplete {
                account: "a".into(),
            },
            MarmotKitError::Publish {
                details: "d".into(),
            },
            MarmotKitError::FollowListUnavailable,
            MarmotKitError::FollowListTooLarge,
            MarmotKitError::TransportClosed,
            MarmotKitError::RuntimeBusy,
            MarmotKitError::AccountSessionBusy,
            MarmotKitError::AccountSetupRecoveryRequired,
            MarmotKitError::AccountSetupRetryRequired,
            MarmotKitError::OnboardingActionUnavailable,
            MarmotKitError::OnboardingRequired,
            MarmotKitError::AccountSetupResetNotApplicable,
            MarmotKitError::AccountSetupKeyPackageRecoveryAvailable,
            MarmotKitError::RuntimeStopping,
            MarmotKitError::AccountCatchUp {
                details: "d".into(),
            },
            MarmotKitError::NotGroupAdmin {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::AdminCannotSelfRemove {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::LeaveAlreadyRequested {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::LeaveNotBlocked {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::WouldRemoveLastAdmin {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::DisbandingUnsupportedMembers {
                group_id_hex: "aa".into(),
                member_ids_hex: vec!["bb".into()],
            },
            MarmotKitError::DisbandingNotEnabled {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::AccountDevicesActivationRefused {
                group_id_hex: "aa".into(),
                reason: marmot_uniffi::AccountDevicesActivationFfi::MembersNeedUpdate,
            },
            MarmotKitError::GroupDisbanding {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::GroupRemoved {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::GroupCatchingUp {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::GroupCommitUndelivered {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::GroupCommitPending {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::ReactionNotFound,
            MarmotKitError::NoUsableRelay,
            MarmotKitError::IncompatibleKeyPackage,
            MarmotKitError::RelayCheckRunning,
            MarmotKitError::RatchetTreeBlobUploadFailed,
            MarmotKitError::NetworkPolicyUnavailable {
                details: "d".into(),
            },
            MarmotKitError::InvalidNetworkPolicy {
                details: "d".into(),
            },
            MarmotKitError::MemberNotInGroup {
                group_id_hex: "aa".into(),
                member_id_hex: "bb".into(),
            },
            MarmotKitError::AlreadyAdmin {
                group_id_hex: "aa".into(),
                member_id_hex: "bb".into(),
            },
            MarmotKitError::NotAdmin {
                group_id_hex: "aa".into(),
                member_id_hex: "bb".into(),
            },
            MarmotKitError::StorageBusy {
                details: "d".into(),
            },
            MarmotKitError::StorageClosed {
                details: "d".into(),
            },
            MarmotKitError::StorageFull {
                details: "d".into(),
            },
            MarmotKitError::SecretNotFound {
                details: "d".into(),
            },
            MarmotKitError::KeystoreUnavailable {
                details: "d".into(),
            },
            MarmotKitError::EmptyPassphrase,
            MarmotKitError::EncryptionFailed {
                details: "d".into(),
            },
            MarmotKitError::Io {
                details: "d".into(),
            },
            MarmotKitError::ExternalSignerUnavailable {
                account: "a".into(),
            },
            MarmotKitError::ExternalSignerUnanswered {
                account: "a".into(),
            },
            MarmotKitError::ExternalSignerMismatch,
            MarmotKitError::ExternalSignerRejected,
            MarmotKitError::GroupSendQueueFull {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::GroupUnrecoverableRepairRequired {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::InvalidSticker {
                details: "d".into(),
            },
            MarmotKitError::StickerNotFound,
            MarmotKitError::StickerNetwork {
                details: "d".into(),
            },
            MarmotKitError::StickerImport {
                details: "d".into(),
            },
            MarmotKitError::StickerImportUnsupported,
            MarmotKitError::InvalidEmojiSet {
                details: "d".into(),
            },
            MarmotKitError::EmojiSetNotFound,
            MarmotKitError::EmojiSetNetwork {
                details: "d".into(),
            },
            MarmotKitError::EmojiImageTooLarge {
                details: "d".into(),
            },
            MarmotKitError::EmojiImageUnsupported {
                details: "d".into(),
            },
            MarmotKitError::EmojiSetLimit {
                details: "d".into(),
            },
            MarmotKitError::EmojiSetChanged {
                current_event_id_hex: "d".into(),
            },
            MarmotKitError::EmojiSetInstallCancelled,
            MarmotKitError::AccountUnlinked {
                account_ref: "a".into(),
            },
            MarmotKitError::GroupRecoveryUnsettled {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::GroupRecoverySourceMismatch {
                group_id_hex: "aa".into(),
            },
            MarmotKitError::Runtime {
                details: "d".into(),
            },
            MarmotKitError::AccountWorkerBusy,
            MarmotKitError::AccountWorkerResponseTimedOut,
        ];
        assert_eq!(MarmotStatus::GroupInviteNotPending as i32, 61);
        assert_eq!(MarmotStatus::MissingMemberInboxRoute as i32, 62);
        assert_eq!(
            status_from_error(&MarmotKitError::GroupInviteNotPending),
            MarmotStatus::GroupInviteNotPending
        );
        assert_eq!(
            status_from_error(&MarmotKitError::MissingMemberInboxRoute {
                account: "a".into()
            }),
            MarmotStatus::MissingMemberInboxRoute
        );
        assert_eq!(status_from_error(&MarmotKitError::UserBlocked) as i32, 78);
        assert_eq!(
            status_from_error(&MarmotKitError::ModerationReportingNotConfigured) as i32,
            96
        );
        assert_eq!(
            status_from_error(&MarmotKitError::ModerationReportRateLimited) as i32,
            100
        );
        let account = "33".repeat(32);
        assert_eq!(
            status_from_error(&MarmotKitError::DirectoryLookupIncomplete {
                account: account.clone()
            }) as i32,
            104
        );
        assert!(!take_last_error().unwrap().contains(&account));
        assert_eq!(
            status_from_error(&MarmotKitError::InvalidEditTarget) as i32,
            105
        );
        assert_eq!(
            status_from_error(&MarmotKitError::StorageFull {
                details: "d".into()
            }) as i32,
            106
        );
        assert_eq!(
            status_from_error(&MarmotKitError::FollowListTooLarge) as i32,
            107
        );
        assert_eq!(
            status_from_error(&MarmotKitError::MediaReferenceStaleEpoch {
                source_epoch: 2,
                current_epoch: 3,
            }) as i32,
            108
        );
        assert_eq!(
            status_from_error(&MarmotKitError::MediaReferenceEpochUnsettled { source_epoch: 2 })
                as i32,
            109
        );
        assert_eq!(
            status_from_error(&MarmotKitError::AccountDevicesActivationRefused {
                group_id_hex: "aa".into(),
                reason: marmot_uniffi::AccountDevicesActivationFfi::NotAdmin,
            }) as i32,
            110
        );
        assert_eq!(
            status_from_error(&MarmotKitError::GroupRecoveryUnsettled {
                group_id_hex: "aa".into(),
            }) as i32,
            117
        );
        assert_eq!(
            status_from_error(&MarmotKitError::LeaveNotBlocked {
                group_id_hex: "aa".into(),
            }) as i32,
            129
        );
        assert_eq!(
            status_from_error(&MarmotKitError::CreatedGroupMemberReportUnavailable {
                group_id_hex: "aa".into(),
            }) as i32,
            130
        );
        assert_eq!(
            status_from_error(&MarmotKitError::GroupCommitPending {
                group_id_hex: "aa".into(),
            }) as i32,
            131
        );
        assert_eq!(
            status_from_error(&MarmotKitError::ReactionNotFound) as i32,
            132
        );
        assert_eq!(
            take_last_error().as_deref(),
            Some("no matching reaction to remove")
        );
        assert_eq!(
            status_from_error(&MarmotKitError::NoUsableRelay) as i32,
            133
        );
        assert_eq!(take_last_error().as_deref(), Some("no usable relay"));
        assert_eq!(
            status_from_error(&MarmotKitError::IncompatibleKeyPackage) as i32,
            134
        );
        assert_eq!(
            status_from_error(&MarmotKitError::RelayCheckRunning) as i32,
            135
        );
        assert_eq!(
            take_last_error().as_deref(),
            Some("a relay check of this account is already running")
        );
        assert_eq!(
            status_from_error(&MarmotKitError::RatchetTreeBlobUploadFailed) as i32,
            136
        );
        assert_eq!(
            take_last_error().as_deref(),
            Some("ratchet tree blob upload failed")
        );
        assert_eq!(
            status_from_error(&MarmotKitError::ExternalSignerUnanswered {
                account: "aa".repeat(32),
            }) as i32,
            137
        );
        assert_eq!(
            status_from_error(&MarmotKitError::PeerPqKeyUnconfirmed) as i32,
            138
        );
        assert_eq!(
            take_last_error().as_deref(),
            Some("a peer's quantum-safe key changed and is not yet confirmed")
        );
        assert_eq!(
            status_from_error(&MarmotKitError::HeldForBlockedAccount) as i32,
            139
        );
        assert_eq!(
            status_from_error(&MarmotKitError::NetworkPolicyUnavailable {
                details: "keyring locked".into()
            }) as i32,
            141
        );
        assert_eq!(
            take_last_error().as_deref(),
            Some("network policy is unavailable: keyring locked")
        );
        assert_eq!(
            status_from_error(&MarmotKitError::InvalidNetworkPolicy {
                details: "zero port".into()
            }) as i32,
            142
        );
        assert_eq!(
            status_from_error(&MarmotKitError::GroupRecoverySourceMismatch {
                group_id_hex: "aa".into(),
            }) as i32,
            118
        );
        assert_eq!(
            status_from_error(&MarmotKitError::BlockListUnavailable) as i32,
            79
        );
        assert_eq!(
            status_from_error(&MarmotKitError::StickerImportUnsupported) as i32,
            115
        );
        assert_eq!(
            status_from_error(&MarmotKitError::AccountUnlinked {
                account_ref: "a".into()
            }) as i32,
            116
        );
        assert_eq!(
            status_from_error(&MarmotKitError::BlockPublicationUncertain) as i32,
            80
        );
        assert_eq!(
            status_from_error(&MarmotKitError::EventTooLarge {
                artifact: marmot_uniffi::OversizedArtifactFfi::Other,
                size_class: marmot_uniffi::EventSizeClassFfi::Under64Kib,
            }) as i32,
            119
        );
        assert_eq!(
            status_from_error(&MarmotKitError::InvalidEmojiSet {
                details: "d".into()
            }) as i32,
            121
        );
        assert_eq!(
            status_from_error(&MarmotKitError::EmojiSetLimit {
                details: "d".into()
            }) as i32,
            126
        );
        assert_eq!(
            status_from_error(&MarmotKitError::EmojiSetInstallCancelled) as i32,
            128
        );
        let mut seen = std::collections::BTreeSet::new();
        for err in &variants {
            let status = status_from_error(err);
            let error = format!("{err:?}");
            let variant = error.split([' ', '{', '(']).next().unwrap();
            assert_eq!(format!("{status:?}"), variant, "wrong status for {err:?}");
            assert!(
                seen.insert(status as i32),
                "duplicate status code for {err:?}"
            );
        }
        // Detail string was recorded for the last variant.
        assert!(take_last_error().is_some());
        assert!(take_last_error().is_none());
    }

    /// The C status column of `marmot-app`'s lower-stack error table: the
    /// status follows what the error is, however the lower stack wrapped it.
    #[test]
    fn lower_stack_errors_get_a_status_by_kind_not_by_wrapping() {
        let mismatches: Vec<String> = marmot_app::error_kind_table::lower_stack_rows()
            .into_iter()
            .filter_map(|row| {
                let status = format!("{:?}", status_from_error(&MarmotKitError::from(&row.error)));
                (status != row.expected.c_status)
                    .then(|| format!("{}: {status}, expected {}", row.name, row.expected.c_status))
            })
            .collect();
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    }

    #[test]
    fn last_error_details_are_consumed_only_on_the_calling_thread() {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        set_last_error("host-thread-detail");
        let threads: Vec<_> = ["worker-one-detail", "worker-two-detail"]
            .into_iter()
            .map(|detail| {
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    set_last_error(detail);
                    barrier.wait();
                    let own = take_last_error();
                    let consumed = take_last_error();
                    (detail, own, consumed)
                })
            })
            .collect();
        barrier.wait();
        let host = take_last_error();
        let host_consumed = take_last_error();
        for thread in threads {
            let (expected, own, consumed) = thread.join().unwrap();
            assert_eq!(own.as_deref(), Some(expected));
            assert!(consumed.is_none());
        }
        assert_eq!(host.as_deref(), Some("host-thread-detail"));
        assert!(host_consumed.is_none());
    }
}

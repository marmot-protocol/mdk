use std::collections::BTreeMap;
use std::fmt::Write;

use anyhow::{Context, Result, ensure};
use uniffi_bindgen::ComponentInterface;

// C assigns codes in release order, independently of UniFFI's variant order.
// Keep each published number and its C header text together.
macro_rules! statuses {
    ($($(#[doc = $line:literal])* $name:ident = $code:literal,)+) => {
        &[$((stringify!($name), $code, concat!($("    ///", $line, "\n",)*)),)+]
    };
}

type Assignment = (&'static str, i32, &'static str);

const ASSIGNMENTS: &[Assignment] = statuses! {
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
    /// The reference is valid but MDK refuses to fetch it; nothing was
    /// dialed. While the chat is a pending invitation,
    /// `marmot_download_media` returns this for every reference; retry once
    /// the user accepts. Otherwise no stored message carries the reference,
    /// or it has no locator this client may fetch, and a retry fails until
    /// that changes.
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
    /// Reserved: no call returns this while Signal sticker import is disabled.
    /// A refused import returns `MARMOT_STATUS_STICKER_IMPORT` (114).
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
    /// The decoded target contains U+0000, which a NUL-terminated C string
    /// cannot carry unaltered. No result was returned. Relay URLs encode
    /// control characters in paths and reject NUL in hosts. Author hints
    /// are lowercase hex. This limit applies only to C (mdk#2362).
    ReferenceUnrepresentable = 140,
    /// Critical relay warnings cannot be dismissed; they clear only once the
    /// underlying relay issue is repaired.
    RelayWarningNotDismissible = 141,
    /// Cached relay lists, dial policy, or relay health changed since the
    /// proposal was computed. Nothing was signed or published; request a fresh
    /// proposal via `marmot_propose_relay_repair` and confirm again.
    StaleRelayRepairProposal = 142,
    /// Resume the existing pairing or explicitly replace it.
    Nip46AccountBound = 143,
    /// Create a fresh session with a different communication key.
    Nip46ClientKeyInUse = 144,
    /// MDK refused this. `marmot_last_error_message()` is exactly the refusal's
    /// code, such as `device_group_busy`. The API guide names the codes to act
    /// on; handle any other as a plain failure.
    Refused = 145,
    /// The saved network policy or its keyring credential could not be read or
    /// written. Client construction fails rather than connect under another policy.
    NetworkPolicyUnavailable = 146,
    /// A network policy failed validation. Nothing was saved or installed.
    InvalidNetworkPolicy = 147,
};

const HEADER: &str = r#"// Generated by marmot-c-bindgen. Run `just c-generate`.
use marmot_uniffi::MarmotKitError;
pub(crate) use marmot_ffi_runtime::{set_last_error, take_last_error};

/// Status code returned by every fallible `marmot_*` function.
///
/// `MARMOT_STATUS_OK` (0) means success. Codes 1-9 and 140 are C binding
/// failures. Runtime errors can reuse these codes: `MarmotKitError::Nip46`
/// maps `Timeout` to code 4 and `Mismatch` to `ExternalSignerMismatch` (33).
/// Retrieve the most recent failure on the current thread with
/// `marmot_last_error_message()`.
// A bare C enum has implementation-defined width. Status codes use int32_t.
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
    /// A blocking subscription read or NIP-46 operation timed out.
    Timeout = 4,
    /// The subscription is closed (runtime shutdown or sender dropped);
    /// no further items will be produced.
    Closed = 5,
    /// A caller-supplied enum value was outside the declared range.
    InvalidArgument = 6,
"#;

pub fn generate(ci: &ComponentInterface) -> Result<String> {
    render(ci, ASSIGNMENTS)
}

fn render(ci: &ComponentInterface, assignments: &[Assignment]) -> Result<String> {
    let errors = ci
        .get_enum_definition("MarmotKitError")
        .context("missing MarmotKitError metadata")?;
    let mut variants = BTreeMap::new();
    for variant in errors.variants() {
        let name: &str = variant.name();
        ensure!(
            variants.insert(name, variant).is_none(),
            "duplicate MarmotKitError::{name}"
        );
    }
    // NIP-46 shares a many-to-one mapping with the direct session calls.
    let nip46 = variants
        .remove("Nip46")
        .context("missing MarmotKitError::Nip46 for the NIP-46 status adapter")?;
    ensure!(
        nip46.fields().len() == 1 && nip46.fields()[0].name() == "reason",
        "MarmotKitError::Nip46 must carry a reason"
    );

    let mut out = String::from(HEADER);
    let mut arms = String::new();
    let mut previous = 9;
    for &(name, code, docs) in assignments {
        ensure!(
            code > previous,
            "MarmotStatus::{name} = {code} must follow {previous} in increasing ABI order"
        );
        previous = code;
        writeln!(out, "{docs}    {name} = {code},")?;
        if matches!(
            name,
            "ReferenceUnrepresentable" | "Nip46AccountBound" | "Nip46ClientKeyInUse"
        ) {
            continue;
        }
        let variant = variants
            .remove(name)
            .with_context(|| format!("duplicate or obsolete MarmotStatus assignment for {name}"))?;
        let pattern = if variant.fields().is_empty() {
            ""
        } else {
            " { .. }"
        };
        writeln!(
            arms,
            "        MarmotKitError::{name}{pattern} => MarmotStatus::{name},"
        )?;
    }
    if let Some((name, _)) = variants.first_key_value() {
        anyhow::bail!("MarmotKitError::{name} needs a MarmotStatus ABI assignment");
    }
    out.push_str(
        r#"}

/// Map a runtime error to its status code and record its detail string.
pub(crate) fn status_from_error(err: &MarmotKitError) -> MarmotStatus {
    set_last_error(err.to_string());
    match err {
        MarmotKitError::Nip46 { reason } => crate::nip46::status_from_nip46_error(reason),
"#,
    );
    out.push_str(&arms);
    out.push_str(
        r#"    }
}

impl marmot_ffi_runtime::Status for MarmotStatus {
    type Error = MarmotKitError;
    const OK: Self = Self::Ok;
    const TIMEOUT: Self = Self::Timeout;
    const CLOSED: Self = Self::Closed;
    const CALLBACK_BUSY: Self = Self::Runtime;
    const PANIC_CAUGHT: Self = Self::PanicCaught;

    fn from_error(error: &Self::Error) -> Self {
        status_from_error(error)
    }
}

impl marmot_ffi_runtime::InputStatus for MarmotStatus {
    const NULL_POINTER: Self = Self::NullPointer;
    const INVALID_UTF8: Self = Self::InvalidUtf8;
}
"#,
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_codes_ignore_metadata_order_and_reject_ambiguous_assignments() {
        let ci = ComponentInterface::from_webidl(
            r#"namespace bindings {};
            [Error] interface MarmotKitError {
                UnknownAccount(string account_ref);
                Nip46(string reason);
                DuplicateIdentity(string account);
            };"#,
            "marmot_uniffi",
        )
        .unwrap();
        let mut assignments = [("DuplicateIdentity", 10, ""), ("UnknownAccount", 11, "")];
        let output = render(&ci, &assignments).unwrap();
        assert!(output.contains("DuplicateIdentity = 10,"));
        assert!(output.contains("UnknownAccount = 11,"));
        assert!(output.contains(
            "MarmotKitError::DuplicateIdentity { .. } => MarmotStatus::DuplicateIdentity,"
        ));
        assert!(
            output
                .contains("MarmotKitError::UnknownAccount { .. } => MarmotStatus::UnknownAccount,")
        );

        let missing = render(&ci, &assignments[..1]).unwrap_err();
        assert_eq!(
            missing.to_string(),
            "MarmotKitError::UnknownAccount needs a MarmotStatus ABI assignment"
        );
        assignments[1].1 = 10;
        let duplicate = render(&ci, &assignments).unwrap_err();
        assert_eq!(
            duplicate.to_string(),
            "MarmotStatus::UnknownAccount = 10 must follow 10 in increasing ABI order"
        );
        assignments[1] = ("DuplicateIdentity", 11, "");
        let repeated = render(&ci, &assignments).unwrap_err();
        assert_eq!(
            repeated.to_string(),
            "duplicate or obsolete MarmotStatus assignment for DuplicateIdentity"
        );
    }
}

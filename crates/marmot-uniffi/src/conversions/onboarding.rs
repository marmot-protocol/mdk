//! Typed onboarding contract for Swift and Kotlin.
use super::UserProfileMetadataFfi;

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingStepFfi {
    Profile,
    Follows,
    Relays,
    InboxRelays,
    SingleDevice,
    KeyPackage,
}
impl From<marmot_app::OnboardingStep> for OnboardingStepFfi {
    fn from(value: marmot_app::OnboardingStep) -> Self {
        match value {
            marmot_app::OnboardingStep::Profile => Self::Profile,
            marmot_app::OnboardingStep::Follows => Self::Follows,
            marmot_app::OnboardingStep::Relays => Self::Relays,
            marmot_app::OnboardingStep::InboxRelays => Self::InboxRelays,
            marmot_app::OnboardingStep::KeyPackage => Self::KeyPackage,
            marmot_app::OnboardingStep::SingleDevice => Self::SingleDevice,
        }
    }
}
impl From<OnboardingStepFfi> for marmot_app::OnboardingStep {
    fn from(value: OnboardingStepFfi) -> Self {
        match value {
            OnboardingStepFfi::Profile => Self::Profile,
            OnboardingStepFfi::Follows => Self::Follows,
            OnboardingStepFfi::Relays => Self::Relays,
            OnboardingStepFfi::InboxRelays => Self::InboxRelays,
            OnboardingStepFfi::KeyPackage => Self::KeyPackage,
            OnboardingStepFfi::SingleDevice => Self::SingleDevice,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingStatusFfi {
    Pending,
    Checking,
    Passed,
    NeedsInput,
    RetryableFailure,
    WaitingForSigner,
    Skipped,
}
impl From<marmot_app::OnboardingStatus> for OnboardingStatusFfi {
    fn from(value: marmot_app::OnboardingStatus) -> Self {
        match value {
            marmot_app::OnboardingStatus::Pending => Self::Pending,
            marmot_app::OnboardingStatus::Checking => Self::Checking,
            marmot_app::OnboardingStatus::Passed => Self::Passed,
            marmot_app::OnboardingStatus::NeedsInput => Self::NeedsInput,
            marmot_app::OnboardingStatus::RetryableFailure => Self::RetryableFailure,
            marmot_app::OnboardingStatus::WaitingForSigner => Self::WaitingForSigner,
            marmot_app::OnboardingStatus::Skipped => Self::Skipped,
        }
    }
}
impl From<OnboardingStatusFfi> for marmot_app::OnboardingStatus {
    fn from(value: OnboardingStatusFfi) -> Self {
        match value {
            OnboardingStatusFfi::Pending => Self::Pending,
            OnboardingStatusFfi::Checking => Self::Checking,
            OnboardingStatusFfi::Passed => Self::Passed,
            OnboardingStatusFfi::NeedsInput => Self::NeedsInput,
            OnboardingStatusFfi::RetryableFailure => Self::RetryableFailure,
            OnboardingStatusFfi::WaitingForSigner => Self::WaitingForSigner,
            OnboardingStatusFfi::Skipped => Self::Skipped,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingIssueFfi {
    Missing,
    Malformed,
    FutureDated,
    InvalidRelay,
    RetiredRelay,
    UnsafeRelay,
    Unreachable,
    TimedOut,
    AuthenticationRequired,
    PaymentRequired,
    AccessRestricted,
    NoUsableRoute,
    PublicationFailed,
    SignerUnavailable,
    SignerRejected,
    RecordChanged,
    Interrupted,
    TooManyRelays,
    MultiDeviceUnsupported,
    OtherInstallationPossible,
    DiscoveryIncomplete,
    InspectionCompleted,
    RateLimited,
}
impl From<marmot_app::OnboardingIssue> for OnboardingIssueFfi {
    fn from(value: marmot_app::OnboardingIssue) -> Self {
        match value {
            marmot_app::OnboardingIssue::Missing => Self::Missing,
            marmot_app::OnboardingIssue::Malformed => Self::Malformed,
            marmot_app::OnboardingIssue::FutureDated => Self::FutureDated,
            marmot_app::OnboardingIssue::InvalidRelay => Self::InvalidRelay,
            marmot_app::OnboardingIssue::RetiredRelay => Self::RetiredRelay,
            marmot_app::OnboardingIssue::UnsafeRelay => Self::UnsafeRelay,
            marmot_app::OnboardingIssue::Unreachable => Self::Unreachable,
            marmot_app::OnboardingIssue::TimedOut => Self::TimedOut,
            marmot_app::OnboardingIssue::AuthenticationRequired => Self::AuthenticationRequired,
            marmot_app::OnboardingIssue::PaymentRequired => Self::PaymentRequired,
            marmot_app::OnboardingIssue::AccessRestricted => Self::AccessRestricted,
            marmot_app::OnboardingIssue::NoUsableRoute => Self::NoUsableRoute,
            marmot_app::OnboardingIssue::PublicationFailed => Self::PublicationFailed,
            marmot_app::OnboardingIssue::SignerUnavailable => Self::SignerUnavailable,
            marmot_app::OnboardingIssue::SignerRejected => Self::SignerRejected,
            marmot_app::OnboardingIssue::RecordChanged => Self::RecordChanged,
            marmot_app::OnboardingIssue::Interrupted => Self::Interrupted,
            marmot_app::OnboardingIssue::TooManyRelays => Self::TooManyRelays,
            marmot_app::OnboardingIssue::MultiDeviceUnsupported => Self::MultiDeviceUnsupported,
            marmot_app::OnboardingIssue::OtherInstallationPossible => {
                Self::OtherInstallationPossible
            }
            marmot_app::OnboardingIssue::DiscoveryIncomplete => Self::DiscoveryIncomplete,
            marmot_app::OnboardingIssue::InspectionCompleted => Self::InspectionCompleted,
            marmot_app::OnboardingIssue::RateLimited => Self::RateLimited,
        }
    }
}
impl From<OnboardingIssueFfi> for marmot_app::OnboardingIssue {
    fn from(value: OnboardingIssueFfi) -> Self {
        match value {
            OnboardingIssueFfi::Missing => Self::Missing,
            OnboardingIssueFfi::Malformed => Self::Malformed,
            OnboardingIssueFfi::FutureDated => Self::FutureDated,
            OnboardingIssueFfi::InvalidRelay => Self::InvalidRelay,
            OnboardingIssueFfi::RetiredRelay => Self::RetiredRelay,
            OnboardingIssueFfi::UnsafeRelay => Self::UnsafeRelay,
            OnboardingIssueFfi::Unreachable => Self::Unreachable,
            OnboardingIssueFfi::TimedOut => Self::TimedOut,
            OnboardingIssueFfi::AuthenticationRequired => Self::AuthenticationRequired,
            OnboardingIssueFfi::PaymentRequired => Self::PaymentRequired,
            OnboardingIssueFfi::AccessRestricted => Self::AccessRestricted,
            OnboardingIssueFfi::NoUsableRoute => Self::NoUsableRoute,
            OnboardingIssueFfi::PublicationFailed => Self::PublicationFailed,
            OnboardingIssueFfi::SignerUnavailable => Self::SignerUnavailable,
            OnboardingIssueFfi::SignerRejected => Self::SignerRejected,
            OnboardingIssueFfi::RecordChanged => Self::RecordChanged,
            OnboardingIssueFfi::Interrupted => Self::Interrupted,
            OnboardingIssueFfi::TooManyRelays => Self::TooManyRelays,
            OnboardingIssueFfi::MultiDeviceUnsupported => Self::MultiDeviceUnsupported,
            OnboardingIssueFfi::OtherInstallationPossible => Self::OtherInstallationPossible,
            OnboardingIssueFfi::DiscoveryIncomplete => Self::DiscoveryIncomplete,
            OnboardingIssueFfi::InspectionCompleted => Self::InspectionCompleted,
            OnboardingIssueFfi::RateLimited => Self::RateLimited,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingActionFfi {
    Retry,
    ContinueWithout,
    UseRecommendedRelays,
    EditRelays,
    EditProfile,
    EditFollows,
    ApproveRepair,
    CancelRepair,
    ReconnectSigner,
    EditDiscoveryRelays,
    ContinueAnyway,
    CancelOnboarding,
    /// Preview removing declared relays the check showed cannot serve their
    /// role with `propose_onboarding_relay_repair`. Advice only: readiness
    /// never depends on it, and declining it costs nothing.
    RemoveUnusableRelays,
}
impl From<marmot_app::OnboardingAction> for OnboardingActionFfi {
    fn from(value: marmot_app::OnboardingAction) -> Self {
        match value {
            marmot_app::OnboardingAction::Retry => Self::Retry,
            marmot_app::OnboardingAction::ContinueWithout => Self::ContinueWithout,
            marmot_app::OnboardingAction::UseRecommendedRelays => Self::UseRecommendedRelays,
            marmot_app::OnboardingAction::EditRelays => Self::EditRelays,
            marmot_app::OnboardingAction::EditProfile => Self::EditProfile,
            marmot_app::OnboardingAction::EditFollows => Self::EditFollows,
            marmot_app::OnboardingAction::ApproveRepair => Self::ApproveRepair,
            marmot_app::OnboardingAction::CancelRepair => Self::CancelRepair,
            marmot_app::OnboardingAction::EditDiscoveryRelays => Self::EditDiscoveryRelays,
            marmot_app::OnboardingAction::ReconnectSigner => Self::ReconnectSigner,
            marmot_app::OnboardingAction::ContinueAnyway => Self::ContinueAnyway,
            marmot_app::OnboardingAction::CancelOnboarding => Self::CancelOnboarding,
            marmot_app::OnboardingAction::RemoveUnusableRelays => Self::RemoveUnusableRelays,
        }
    }
}
impl From<OnboardingActionFfi> for marmot_app::OnboardingAction {
    fn from(value: OnboardingActionFfi) -> Self {
        match value {
            OnboardingActionFfi::Retry => Self::Retry,
            OnboardingActionFfi::ContinueWithout => Self::ContinueWithout,
            OnboardingActionFfi::UseRecommendedRelays => Self::UseRecommendedRelays,
            OnboardingActionFfi::EditRelays => Self::EditRelays,
            OnboardingActionFfi::EditProfile => Self::EditProfile,
            OnboardingActionFfi::EditFollows => Self::EditFollows,
            OnboardingActionFfi::ApproveRepair => Self::ApproveRepair,
            OnboardingActionFfi::CancelRepair => Self::CancelRepair,
            OnboardingActionFfi::EditDiscoveryRelays => Self::EditDiscoveryRelays,
            OnboardingActionFfi::ReconnectSigner => Self::ReconnectSigner,
            OnboardingActionFfi::ContinueAnyway => Self::ContinueAnyway,
            OnboardingActionFfi::CancelOnboarding => Self::CancelOnboarding,
            OnboardingActionFfi::RemoveUnusableRelays => Self::RemoveUnusableRelays,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingFindingContextFfi {
    Unknown,
    RecordDiscovery,
    PublishedDeclaration,
    DeclaredRoute,
    RepairApproval,
    RepairPublication,
}
impl From<marmot_app::OnboardingFindingContext> for OnboardingFindingContextFfi {
    fn from(value: marmot_app::OnboardingFindingContext) -> Self {
        match value {
            marmot_app::OnboardingFindingContext::Unknown => Self::Unknown,
            marmot_app::OnboardingFindingContext::RecordDiscovery => Self::RecordDiscovery,
            marmot_app::OnboardingFindingContext::PublishedDeclaration => {
                Self::PublishedDeclaration
            }
            marmot_app::OnboardingFindingContext::DeclaredRoute => Self::DeclaredRoute,
            marmot_app::OnboardingFindingContext::RepairApproval => Self::RepairApproval,
            marmot_app::OnboardingFindingContext::RepairPublication => Self::RepairPublication,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingCheckPurposeFfi {
    Unknown,
    RecordLookup,
    DeclarationValidation,
    DirectoryQuery,
    SourceFreshness,
    EventPublication,
}
impl From<marmot_app::OnboardingCheckPurpose> for OnboardingCheckPurposeFfi {
    fn from(value: marmot_app::OnboardingCheckPurpose) -> Self {
        match value {
            marmot_app::OnboardingCheckPurpose::Unknown => Self::Unknown,
            marmot_app::OnboardingCheckPurpose::RecordLookup => Self::RecordLookup,
            marmot_app::OnboardingCheckPurpose::DeclarationValidation => {
                Self::DeclarationValidation
            }
            marmot_app::OnboardingCheckPurpose::DirectoryQuery => Self::DirectoryQuery,
            marmot_app::OnboardingCheckPurpose::SourceFreshness => Self::SourceFreshness,
            marmot_app::OnboardingCheckPurpose::EventPublication => Self::EventPublication,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingCheckOutcomeFfi {
    Unknown,
    Success,
    Failure,
}
impl From<marmot_app::OnboardingCheckOutcome> for OnboardingCheckOutcomeFfi {
    fn from(value: marmot_app::OnboardingCheckOutcome) -> Self {
        match value {
            marmot_app::OnboardingCheckOutcome::Unknown => Self::Unknown,
            marmot_app::OnboardingCheckOutcome::Success => Self::Success,
            marmot_app::OnboardingCheckOutcome::Failure => Self::Failure,
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct OnboardingFindingFfi {
    pub issue: OnboardingIssueFfi,
    pub endpoint: Option<String>,
    pub context: OnboardingFindingContextFfi,
    pub purpose: OnboardingCheckPurposeFfi,
    pub outcome: OnboardingCheckOutcomeFfi,
    pub declared_capability: OnboardingRelayCapabilityFfi,
    pub actions: Vec<OnboardingActionFfi>,
    pub observed_revision: Option<u64>,
}
impl From<marmot_app::OnboardingFinding> for OnboardingFindingFfi {
    fn from(value: marmot_app::OnboardingFinding) -> Self {
        Self {
            issue: value.issue.into(),
            endpoint: value.endpoint,
            context: value.context.into(),
            purpose: value.purpose.into(),
            outcome: value.outcome.into(),
            declared_capability: value.declared_capability.into(),
            actions: super::convert_vec(value.actions),
            observed_revision: value.observed_revision,
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct OnboardingStepStateFfi {
    pub step: OnboardingStepFfi,
    pub status: OnboardingStatusFfi,
    pub findings: Vec<OnboardingFindingFfi>,
    pub actions: Vec<OnboardingActionFfi>,
    pub checked_at: Option<u64>,
}
impl From<marmot_app::OnboardingStepState> for OnboardingStepStateFfi {
    fn from(value: marmot_app::OnboardingStepState) -> Self {
        Self {
            step: value.step.into(),
            status: value.status.into(),
            findings: super::convert_vec(value.findings),
            actions: super::convert_vec(value.actions),
            checked_at: value.checked_at,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingRelayTagRoleFfi {
    Other,
    Unmarked,
    Read,
    Write,
    Inbox,
}
impl From<marmot_app::OnboardingRelayTagRole> for OnboardingRelayTagRoleFfi {
    fn from(value: marmot_app::OnboardingRelayTagRole) -> Self {
        match value {
            marmot_app::OnboardingRelayTagRole::Other => Self::Other,
            marmot_app::OnboardingRelayTagRole::Unmarked => Self::Unmarked,
            marmot_app::OnboardingRelayTagRole::Read => Self::Read,
            marmot_app::OnboardingRelayTagRole::Write => Self::Write,
            marmot_app::OnboardingRelayTagRole::Inbox => Self::Inbox,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingRelayTagDispositionFfi {
    Retained,
    Removed,
    Added,
}
impl From<marmot_app::OnboardingRelayTagDisposition> for OnboardingRelayTagDispositionFfi {
    fn from(value: marmot_app::OnboardingRelayTagDisposition) -> Self {
        match value {
            marmot_app::OnboardingRelayTagDisposition::Retained => Self::Retained,
            marmot_app::OnboardingRelayTagDisposition::Removed => Self::Removed,
            marmot_app::OnboardingRelayTagDisposition::Added => Self::Added,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingRelayCapabilityFfi {
    None,
    Read,
    Write,
    ReadAndWrite,
    Inbox,
}
impl From<marmot_app::OnboardingRelayCapability> for OnboardingRelayCapabilityFfi {
    fn from(value: marmot_app::OnboardingRelayCapability) -> Self {
        match value {
            marmot_app::OnboardingRelayCapability::None => Self::None,
            marmot_app::OnboardingRelayCapability::Read => Self::Read,
            marmot_app::OnboardingRelayCapability::Write => Self::Write,
            marmot_app::OnboardingRelayCapability::ReadAndWrite => Self::ReadAndWrite,
            marmot_app::OnboardingRelayCapability::Inbox => Self::Inbox,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingRelayRepairModeFfi {
    ManualReview,
    RemovalOnly,
    Additive,
    RemovalAndAdditive,
}
impl From<marmot_app::OnboardingRelayRepairMode> for OnboardingRelayRepairModeFfi {
    fn from(value: marmot_app::OnboardingRelayRepairMode) -> Self {
        match value {
            marmot_app::OnboardingRelayRepairMode::ManualReview => Self::ManualReview,
            marmot_app::OnboardingRelayRepairMode::RemovalOnly => Self::RemovalOnly,
            marmot_app::OnboardingRelayRepairMode::Additive => Self::Additive,
            marmot_app::OnboardingRelayRepairMode::RemovalAndAdditive => Self::RemovalAndAdditive,
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct OnboardingRelayTagFfi {
    pub fields: Vec<String>,
    pub endpoint: Option<String>,
    pub role: OnboardingRelayTagRoleFfi,
}
impl From<marmot_app::OnboardingRelayTag> for OnboardingRelayTagFfi {
    fn from(value: marmot_app::OnboardingRelayTag) -> Self {
        Self {
            fields: value.fields,
            endpoint: value.endpoint,
            role: value.role.into(),
        }
    }
}
/// Why a relay repair removes a declared entry, by observed class. `None` on
/// retained and added entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingRelayRemovalReasonFfi {
    None,
    /// The host is on MDK's retired-relay denylist.
    Retired,
    /// The relay refused the declared-route check with `auth-required`
    /// although the client could authenticate as the account.
    AuthenticationRequired,
    /// The relay refused the declared-route check with `payment-required`.
    PaymentRequired,
}
impl From<marmot_app::OnboardingRelayRemovalReason> for OnboardingRelayRemovalReasonFfi {
    fn from(value: marmot_app::OnboardingRelayRemovalReason) -> Self {
        match value {
            marmot_app::OnboardingRelayRemovalReason::None => Self::None,
            marmot_app::OnboardingRelayRemovalReason::Retired => Self::Retired,
            marmot_app::OnboardingRelayRemovalReason::AuthenticationRequired => {
                Self::AuthenticationRequired
            }
            marmot_app::OnboardingRelayRemovalReason::PaymentRequired => Self::PaymentRequired,
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct OnboardingRelayTagChangeFfi {
    pub disposition: OnboardingRelayTagDispositionFfi,
    pub before_index: Option<u64>,
    pub after_index: Option<u64>,
    pub fields: Vec<String>,
    pub endpoint: Option<String>,
    pub role: OnboardingRelayTagRoleFfi,
    pub restores: OnboardingRelayCapabilityFfi,
    /// Set on every `Removed` change.
    pub removal_reason: OnboardingRelayRemovalReasonFfi,
}
impl From<marmot_app::OnboardingRelayTagChange> for OnboardingRelayTagChangeFfi {
    fn from(value: marmot_app::OnboardingRelayTagChange) -> Self {
        Self {
            disposition: value.disposition.into(),
            before_index: value.before_index,
            after_index: value.after_index,
            fields: value.fields,
            endpoint: value.endpoint,
            role: value.role.into(),
            restores: value.restores.into(),
            removal_reason: value.removal_reason.into(),
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct OnboardingRelayRepairFfi {
    pub mode: OnboardingRelayRepairModeFfi,
    pub original_event_id: Option<String>,
    pub original_content: String,
    pub proposed_content: String,
    pub before_tags: Vec<OnboardingRelayTagFfi>,
    pub after_tags: Vec<OnboardingRelayTagFfi>,
    pub changes: Vec<OnboardingRelayTagChangeFfi>,
}
impl From<marmot_app::OnboardingRelayRepair> for OnboardingRelayRepairFfi {
    fn from(value: marmot_app::OnboardingRelayRepair) -> Self {
        Self {
            mode: value.mode.into(),
            original_event_id: value.original_event_id,
            original_content: value.original_content,
            proposed_content: value.proposed_content,
            before_tags: super::convert_vec(value.before_tags),
            after_tags: super::convert_vec(value.after_tags),
            changes: super::convert_vec(value.changes),
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct OnboardingRepairProposalFfi {
    pub step: OnboardingStepFfi,
    pub revision: u64,
    pub previous_event_id: Option<String>,
    pub read_relays: Vec<String>,
    pub write_relays: Vec<String>,
    pub profile: Option<UserProfileMetadataFfi>,
    pub follows: Option<Vec<String>>,
    pub relay_repair: Option<OnboardingRelayRepairFfi>,
    /// The check this proposal was built on was inconclusive: a lookup source
    /// failed, or no declared route answered. Confirm explicitly, at the
    /// user's own risk, before approving.
    #[uniffi(default = false)]
    pub inconclusive: bool,
}
impl From<marmot_app::OnboardingRepairProposal> for OnboardingRepairProposalFfi {
    fn from(value: marmot_app::OnboardingRepairProposal) -> Self {
        Self {
            step: value.step.into(),
            revision: value.revision,
            previous_event_id: value.previous_event_id,
            read_relays: value.read_relays,
            write_relays: value.write_relays,
            profile: value.profile.map(Into::into),
            follows: value.follows,
            relay_repair: value.relay_repair.map(Into::into),
            inconclusive: value.inconclusive,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct OnboardingCreatedInboxListFfi {
    pub relays: Vec<String>,
    pub event_id: String,
    pub published_at: u64,
}
impl From<marmot_app::OnboardingCreatedInboxList> for OnboardingCreatedInboxListFfi {
    fn from(value: marmot_app::OnboardingCreatedInboxList) -> Self {
        Self {
            relays: value.relays,
            event_id: value.event_id,
            published_at: value.published_at,
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct OnboardingSnapshotFfi {
    pub account_id_hex: String,
    pub recovery_epoch: Option<String>,
    pub revision: u64,
    pub ready: bool,
    pub steps: Vec<OnboardingStepStateFfi>,
    pub proposal: Option<OnboardingRepairProposalFfi>,
    pub single_device_notice: Option<OnboardingSingleDeviceNoticeFfi>,
    pub cancellation_pending: bool,
    #[uniffi(default = None)]
    pub created_inbox_list: Option<OnboardingCreatedInboxListFfi>,
}
impl From<marmot_app::OnboardingSnapshot> for OnboardingSnapshotFfi {
    fn from(value: marmot_app::OnboardingSnapshot) -> Self {
        Self {
            account_id_hex: value.account_id_hex,
            recovery_epoch: value.recovery_epoch,
            revision: value.revision,
            ready: value.ready,
            steps: super::convert_vec(value.steps),
            single_device_notice: value.single_device_notice.map(Into::into),
            created_inbox_list: value.created_inbox_list.map(Into::into),
            cancellation_pending: value.cancellation_pending,
            proposal: value.proposal.map(Into::into),
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct OnboardingOptionsFfi {
    pub default_relays: Vec<String>,
    pub discovery_relays: Vec<String>,
    /// Recommended kind-10050 inbox relays. Empty uses `default_relays`.
    #[uniffi(default = [])]
    pub inbox_relays: Vec<String>,
    /// Automatically publish a kind-10050 inbox list using the recommended
    /// default relay when complete discovery confirms none exists.
    #[uniffi(default = false)]
    pub create_missing_inbox_list: bool,
    /// Pass `SingleDevice` automatically when complete discovery finds
    /// `NoneFound`, while keeping `single_device_notice` in the snapshot.
    #[uniffi(default = false)]
    pub pass_device_notice_when_none_found: bool,
    /// Omit the deployment's public indexers from saved `discovery_relays`
    /// for lookups and repairs, using `default_relays` if none remain.
    /// Relays the account declares or the host explicitly chooses with
    /// `set_onboarding_discovery_relays` stay in use. Inbox creation requires
    /// approval. Only `set_account_selected_relays_only` lifts this restriction.
    #[uniffi(default = false)]
    pub selected_relays_only: bool,
}
impl From<marmot_app::OnboardingOptions> for OnboardingOptionsFfi {
    fn from(value: marmot_app::OnboardingOptions) -> Self {
        Self {
            default_relays: value.default_relays,
            discovery_relays: value.discovery_relays,
            inbox_relays: value.inbox_relays,
            create_missing_inbox_list: value.create_missing_inbox_list,
            pass_device_notice_when_none_found: value.pass_device_notice_when_none_found,
            selected_relays_only: value.selected_relays_only,
        }
    }
}
impl From<OnboardingOptionsFfi> for marmot_app::OnboardingOptions {
    fn from(value: OnboardingOptionsFfi) -> Self {
        Self {
            default_relays: value.default_relays,
            discovery_relays: value.discovery_relays,
            inbox_relays: value.inbox_relays,
            create_missing_inbox_list: value.create_missing_inbox_list,
            pass_device_notice_when_none_found: value.pass_device_notice_when_none_found,
            selected_relays_only: value.selected_relays_only,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum OnboardingDeviceDiscoveryFfi {
    NoneFound,
    OtherInstallationPossible,
    Unknown,
}
impl From<marmot_app::OnboardingDeviceDiscovery> for OnboardingDeviceDiscoveryFfi {
    fn from(value: marmot_app::OnboardingDeviceDiscovery) -> Self {
        match value {
            marmot_app::OnboardingDeviceDiscovery::NoneFound => Self::NoneFound,
            marmot_app::OnboardingDeviceDiscovery::OtherInstallationPossible => {
                Self::OtherInstallationPossible
            }
            marmot_app::OnboardingDeviceDiscovery::Unknown => Self::Unknown,
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct OnboardingDevicePackageFfi {
    pub slot_id: String,
    pub key_package_ref_hex: Option<String>,
    pub event_id_hex: String,
    pub published_at: u64,
    pub expires_at: Option<u64>,
    pub usable: bool,
    /// The app name the record's publisher put in its first `client` tag,
    /// such as "messaging keys from <client>". Peer-controlled: render it as
    /// untrusted plain text, and never use it for trust, identity or security
    /// decisions. Already sanitized (no control, bidi or invisible formatting
    /// characters, collapsed whitespace, at most 64 whole grapheme clusters and
    /// 1024 bytes, never the handler address). `None` when absent or empty. Keep it out of logs and analytics.
    pub client: Option<String>,
}
impl From<marmot_app::OnboardingDevicePackage> for OnboardingDevicePackageFfi {
    fn from(value: marmot_app::OnboardingDevicePackage) -> Self {
        Self {
            slot_id: value.slot_id,
            key_package_ref_hex: value.key_package_ref_hex,
            event_id_hex: value.event_id_hex,
            published_at: value.published_at,
            expires_at: value.expires_at,
            usable: value.usable,
            client: value.client,
        }
    }
}
#[derive(Clone, Debug, uniffi::Record)]
pub struct OnboardingSingleDeviceNoticeFfi {
    pub discovery: OnboardingDeviceDiscoveryFfi,
    pub other_packages: Vec<OnboardingDevicePackageFfi>,
    pub discovery_complete: bool,
    pub acknowledged_at: Option<u64>,
}
impl From<marmot_app::OnboardingSingleDeviceNotice> for OnboardingSingleDeviceNoticeFfi {
    fn from(value: marmot_app::OnboardingSingleDeviceNotice) -> Self {
        Self {
            discovery: value.discovery.into(),
            other_packages: super::convert_vec(value.other_packages),
            discovery_complete: value.discovery_complete,
            acknowledged_at: value.acknowledged_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onboarding_choices_and_step_outcomes_keep_their_host_meaning() {
        for (native, foreign) in [
            (
                marmot_app::OnboardingStep::Profile,
                OnboardingStepFfi::Profile,
            ),
            (
                marmot_app::OnboardingStep::Follows,
                OnboardingStepFfi::Follows,
            ),
            (
                marmot_app::OnboardingStep::Relays,
                OnboardingStepFfi::Relays,
            ),
            (
                marmot_app::OnboardingStep::InboxRelays,
                OnboardingStepFfi::InboxRelays,
            ),
            (
                marmot_app::OnboardingStep::SingleDevice,
                OnboardingStepFfi::SingleDevice,
            ),
            (
                marmot_app::OnboardingStep::KeyPackage,
                OnboardingStepFfi::KeyPackage,
            ),
        ] {
            assert_eq!(OnboardingStepFfi::from(native), foreign);
            assert_eq!(marmot_app::OnboardingStep::from(foreign), native);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingStatus::Pending,
                OnboardingStatusFfi::Pending,
            ),
            (
                marmot_app::OnboardingStatus::Checking,
                OnboardingStatusFfi::Checking,
            ),
            (
                marmot_app::OnboardingStatus::Passed,
                OnboardingStatusFfi::Passed,
            ),
            (
                marmot_app::OnboardingStatus::NeedsInput,
                OnboardingStatusFfi::NeedsInput,
            ),
            (
                marmot_app::OnboardingStatus::RetryableFailure,
                OnboardingStatusFfi::RetryableFailure,
            ),
            (
                marmot_app::OnboardingStatus::WaitingForSigner,
                OnboardingStatusFfi::WaitingForSigner,
            ),
            (
                marmot_app::OnboardingStatus::Skipped,
                OnboardingStatusFfi::Skipped,
            ),
        ] {
            assert_eq!(OnboardingStatusFfi::from(native), foreign);
            assert_eq!(marmot_app::OnboardingStatus::from(foreign), native);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingAction::Retry,
                OnboardingActionFfi::Retry,
            ),
            (
                marmot_app::OnboardingAction::ContinueWithout,
                OnboardingActionFfi::ContinueWithout,
            ),
            (
                marmot_app::OnboardingAction::UseRecommendedRelays,
                OnboardingActionFfi::UseRecommendedRelays,
            ),
            (
                marmot_app::OnboardingAction::EditRelays,
                OnboardingActionFfi::EditRelays,
            ),
            (
                marmot_app::OnboardingAction::EditProfile,
                OnboardingActionFfi::EditProfile,
            ),
            (
                marmot_app::OnboardingAction::EditFollows,
                OnboardingActionFfi::EditFollows,
            ),
            (
                marmot_app::OnboardingAction::ApproveRepair,
                OnboardingActionFfi::ApproveRepair,
            ),
            (
                marmot_app::OnboardingAction::CancelRepair,
                OnboardingActionFfi::CancelRepair,
            ),
            (
                marmot_app::OnboardingAction::ReconnectSigner,
                OnboardingActionFfi::ReconnectSigner,
            ),
            (
                marmot_app::OnboardingAction::EditDiscoveryRelays,
                OnboardingActionFfi::EditDiscoveryRelays,
            ),
            (
                marmot_app::OnboardingAction::ContinueAnyway,
                OnboardingActionFfi::ContinueAnyway,
            ),
            (
                marmot_app::OnboardingAction::CancelOnboarding,
                OnboardingActionFfi::CancelOnboarding,
            ),
            (
                marmot_app::OnboardingAction::RemoveUnusableRelays,
                OnboardingActionFfi::RemoveUnusableRelays,
            ),
        ] {
            assert_eq!(OnboardingActionFfi::from(native), foreign);
            assert_eq!(marmot_app::OnboardingAction::from(foreign), native);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingIssue::Missing,
                OnboardingIssueFfi::Missing,
            ),
            (
                marmot_app::OnboardingIssue::Malformed,
                OnboardingIssueFfi::Malformed,
            ),
            (
                marmot_app::OnboardingIssue::FutureDated,
                OnboardingIssueFfi::FutureDated,
            ),
            (
                marmot_app::OnboardingIssue::InvalidRelay,
                OnboardingIssueFfi::InvalidRelay,
            ),
            (
                marmot_app::OnboardingIssue::RetiredRelay,
                OnboardingIssueFfi::RetiredRelay,
            ),
            (
                marmot_app::OnboardingIssue::UnsafeRelay,
                OnboardingIssueFfi::UnsafeRelay,
            ),
            (
                marmot_app::OnboardingIssue::Unreachable,
                OnboardingIssueFfi::Unreachable,
            ),
            (
                marmot_app::OnboardingIssue::TimedOut,
                OnboardingIssueFfi::TimedOut,
            ),
            (
                marmot_app::OnboardingIssue::AuthenticationRequired,
                OnboardingIssueFfi::AuthenticationRequired,
            ),
            (
                marmot_app::OnboardingIssue::PaymentRequired,
                OnboardingIssueFfi::PaymentRequired,
            ),
            (
                marmot_app::OnboardingIssue::AccessRestricted,
                OnboardingIssueFfi::AccessRestricted,
            ),
            (
                marmot_app::OnboardingIssue::NoUsableRoute,
                OnboardingIssueFfi::NoUsableRoute,
            ),
            (
                marmot_app::OnboardingIssue::PublicationFailed,
                OnboardingIssueFfi::PublicationFailed,
            ),
            (
                marmot_app::OnboardingIssue::SignerUnavailable,
                OnboardingIssueFfi::SignerUnavailable,
            ),
            (
                marmot_app::OnboardingIssue::SignerRejected,
                OnboardingIssueFfi::SignerRejected,
            ),
            (
                marmot_app::OnboardingIssue::RecordChanged,
                OnboardingIssueFfi::RecordChanged,
            ),
            (
                marmot_app::OnboardingIssue::Interrupted,
                OnboardingIssueFfi::Interrupted,
            ),
            (
                marmot_app::OnboardingIssue::TooManyRelays,
                OnboardingIssueFfi::TooManyRelays,
            ),
            (
                marmot_app::OnboardingIssue::MultiDeviceUnsupported,
                OnboardingIssueFfi::MultiDeviceUnsupported,
            ),
            (
                marmot_app::OnboardingIssue::OtherInstallationPossible,
                OnboardingIssueFfi::OtherInstallationPossible,
            ),
            (
                marmot_app::OnboardingIssue::DiscoveryIncomplete,
                OnboardingIssueFfi::DiscoveryIncomplete,
            ),
            (
                marmot_app::OnboardingIssue::InspectionCompleted,
                OnboardingIssueFfi::InspectionCompleted,
            ),
            (
                marmot_app::OnboardingIssue::RateLimited,
                OnboardingIssueFfi::RateLimited,
            ),
        ] {
            assert_eq!(OnboardingIssueFfi::from(native), foreign);
            assert_eq!(marmot_app::OnboardingIssue::from(foreign), native);
        }
    }

    #[test]
    fn onboarding_findings_keep_context_and_relay_remediation_distinct() {
        for (native, foreign) in [
            (
                marmot_app::OnboardingFindingContext::Unknown,
                OnboardingFindingContextFfi::Unknown,
            ),
            (
                marmot_app::OnboardingFindingContext::RecordDiscovery,
                OnboardingFindingContextFfi::RecordDiscovery,
            ),
            (
                marmot_app::OnboardingFindingContext::PublishedDeclaration,
                OnboardingFindingContextFfi::PublishedDeclaration,
            ),
            (
                marmot_app::OnboardingFindingContext::DeclaredRoute,
                OnboardingFindingContextFfi::DeclaredRoute,
            ),
            (
                marmot_app::OnboardingFindingContext::RepairApproval,
                OnboardingFindingContextFfi::RepairApproval,
            ),
            (
                marmot_app::OnboardingFindingContext::RepairPublication,
                OnboardingFindingContextFfi::RepairPublication,
            ),
        ] {
            assert_eq!(OnboardingFindingContextFfi::from(native), foreign);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingCheckPurpose::Unknown,
                OnboardingCheckPurposeFfi::Unknown,
            ),
            (
                marmot_app::OnboardingCheckPurpose::RecordLookup,
                OnboardingCheckPurposeFfi::RecordLookup,
            ),
            (
                marmot_app::OnboardingCheckPurpose::DeclarationValidation,
                OnboardingCheckPurposeFfi::DeclarationValidation,
            ),
            (
                marmot_app::OnboardingCheckPurpose::DirectoryQuery,
                OnboardingCheckPurposeFfi::DirectoryQuery,
            ),
            (
                marmot_app::OnboardingCheckPurpose::SourceFreshness,
                OnboardingCheckPurposeFfi::SourceFreshness,
            ),
            (
                marmot_app::OnboardingCheckPurpose::EventPublication,
                OnboardingCheckPurposeFfi::EventPublication,
            ),
        ] {
            assert_eq!(OnboardingCheckPurposeFfi::from(native), foreign);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingCheckOutcome::Unknown,
                OnboardingCheckOutcomeFfi::Unknown,
            ),
            (
                marmot_app::OnboardingCheckOutcome::Success,
                OnboardingCheckOutcomeFfi::Success,
            ),
            (
                marmot_app::OnboardingCheckOutcome::Failure,
                OnboardingCheckOutcomeFfi::Failure,
            ),
        ] {
            assert_eq!(OnboardingCheckOutcomeFfi::from(native), foreign);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingRelayTagRole::Other,
                OnboardingRelayTagRoleFfi::Other,
            ),
            (
                marmot_app::OnboardingRelayTagRole::Unmarked,
                OnboardingRelayTagRoleFfi::Unmarked,
            ),
            (
                marmot_app::OnboardingRelayTagRole::Read,
                OnboardingRelayTagRoleFfi::Read,
            ),
            (
                marmot_app::OnboardingRelayTagRole::Write,
                OnboardingRelayTagRoleFfi::Write,
            ),
            (
                marmot_app::OnboardingRelayTagRole::Inbox,
                OnboardingRelayTagRoleFfi::Inbox,
            ),
        ] {
            assert_eq!(OnboardingRelayTagRoleFfi::from(native), foreign);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingRelayTagDisposition::Retained,
                OnboardingRelayTagDispositionFfi::Retained,
            ),
            (
                marmot_app::OnboardingRelayTagDisposition::Removed,
                OnboardingRelayTagDispositionFfi::Removed,
            ),
            (
                marmot_app::OnboardingRelayTagDisposition::Added,
                OnboardingRelayTagDispositionFfi::Added,
            ),
        ] {
            assert_eq!(OnboardingRelayTagDispositionFfi::from(native), foreign);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingRelayCapability::None,
                OnboardingRelayCapabilityFfi::None,
            ),
            (
                marmot_app::OnboardingRelayCapability::Read,
                OnboardingRelayCapabilityFfi::Read,
            ),
            (
                marmot_app::OnboardingRelayCapability::Write,
                OnboardingRelayCapabilityFfi::Write,
            ),
            (
                marmot_app::OnboardingRelayCapability::ReadAndWrite,
                OnboardingRelayCapabilityFfi::ReadAndWrite,
            ),
            (
                marmot_app::OnboardingRelayCapability::Inbox,
                OnboardingRelayCapabilityFfi::Inbox,
            ),
        ] {
            assert_eq!(OnboardingRelayCapabilityFfi::from(native), foreign);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingRelayRemovalReason::None,
                OnboardingRelayRemovalReasonFfi::None,
            ),
            (
                marmot_app::OnboardingRelayRemovalReason::Retired,
                OnboardingRelayRemovalReasonFfi::Retired,
            ),
            (
                marmot_app::OnboardingRelayRemovalReason::AuthenticationRequired,
                OnboardingRelayRemovalReasonFfi::AuthenticationRequired,
            ),
            (
                marmot_app::OnboardingRelayRemovalReason::PaymentRequired,
                OnboardingRelayRemovalReasonFfi::PaymentRequired,
            ),
        ] {
            assert_eq!(OnboardingRelayRemovalReasonFfi::from(native), foreign);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingRelayRepairMode::ManualReview,
                OnboardingRelayRepairModeFfi::ManualReview,
            ),
            (
                marmot_app::OnboardingRelayRepairMode::RemovalOnly,
                OnboardingRelayRepairModeFfi::RemovalOnly,
            ),
            (
                marmot_app::OnboardingRelayRepairMode::Additive,
                OnboardingRelayRepairModeFfi::Additive,
            ),
            (
                marmot_app::OnboardingRelayRepairMode::RemovalAndAdditive,
                OnboardingRelayRepairModeFfi::RemovalAndAdditive,
            ),
        ] {
            assert_eq!(OnboardingRelayRepairModeFfi::from(native), foreign);
        }
        for (native, foreign) in [
            (
                marmot_app::OnboardingDeviceDiscovery::NoneFound,
                OnboardingDeviceDiscoveryFfi::NoneFound,
            ),
            (
                marmot_app::OnboardingDeviceDiscovery::OtherInstallationPossible,
                OnboardingDeviceDiscoveryFfi::OtherInstallationPossible,
            ),
            (
                marmot_app::OnboardingDeviceDiscovery::Unknown,
                OnboardingDeviceDiscoveryFfi::Unknown,
            ),
        ] {
            assert_eq!(OnboardingDeviceDiscoveryFfi::from(native), foreign);
        }
        let native_opts = marmot_app::OnboardingOptions {
            default_relays: vec!["wss://default.example".into()],
            discovery_relays: vec!["wss://index.example".into()],
            inbox_relays: vec!["wss://inbox.example".into()],
            create_missing_inbox_list: true,
            pass_device_notice_when_none_found: true,
            selected_relays_only: true,
        };
        let ffi_opts = OnboardingOptionsFfi::from(native_opts.clone());
        assert!(ffi_opts.create_missing_inbox_list);
        assert!(ffi_opts.pass_device_notice_when_none_found);
        assert_eq!(marmot_app::OnboardingOptions::from(ffi_opts), native_opts);

        let created = OnboardingCreatedInboxListFfi::from(marmot_app::OnboardingCreatedInboxList {
            relays: vec!["wss://inbox.example".into()],
            event_id: "event-10050".into(),
            published_at: 1234,
        });
        assert_eq!(created.relays, vec!["wss://inbox.example"]);
        assert_eq!(created.event_id, "event-10050");
        assert_eq!(created.published_at, 1234);
    }
}

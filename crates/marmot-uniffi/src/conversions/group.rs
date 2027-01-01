//! Group record, member, management-state, and group-mutation FFI conversions.

use std::collections::{HashMap, HashSet};

use marmot_app::{
    AppAccountDevicesActivation, AppBlobEndpoint, AppDisbandFailureReason, AppDisbandRequest,
    AppGroupAdminPolicyComponent, AppGroupConversationSnapshot, AppGroupEncryptedMediaComponent,
    AppGroupEncryptionStatus, AppGroupHydrationQuarantineReason, AppGroupLifecycleState,
    AppGroupMemberIds, AppGroupMemberRecord, AppGroupMlsState, AppGroupNostrRoutingComponent,
    AppGroupProfileComponent, AppGroupRecord, AppGroupRoster, AppProtocolProfile,
    AppQuarantinedGroup, AppReInitSuccessorStatus, CreatedGroup, ExternalTreeInviteAcceptOutcome,
    ExternalTreeInviteHost, GroupInviteDeclineResult, PendingExternalTreeInvite,
    account_id_hex_from_ref, npub_for_account_id,
};

use super::account::SendSummaryFfi;
use super::chat_list::ChatListRowFfi;
use super::common::SelfMembershipFfi;
use super::media::EncryptedMediaVersionFfi;
use crate::errors::MarmotKitError;

/// A retained repair handle for a canonical create or confirmed Add. A missing size
/// class means Unknown, including old rows or a later coarse legacy retry.
/// A present class explains the observed refusal, not non-delivery: legacy
/// bookkeeping may miss earlier exposure after a crash or record expiry.
/// No annotation changes membership or ends the delivery obligation.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PendingWelcomeDeliveryFfi {
    pub group_id_hex: String,
    pub message_id_hex: String,
    pub recipient_hex: String,
    pub recorded_at: u64,
    pub size_class: Option<crate::EventSizeClassFfi>,
}

impl From<marmot_app::PendingWelcomeDelivery> for PendingWelcomeDeliveryFfi {
    fn from(value: marmot_app::PendingWelcomeDelivery) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            message_id_hex: value.message_id_hex,
            recipient_hex: value.recipient_hex,
            recorded_at: value.recorded_at,
            size_class: value.size_class.map(Into::into),
        }
    }
}

/// Whether an invite reached the invited account's inbox relays (mdk#1706):
/// one answer per group and invited account, as its newest invite left it.
/// Each invited device gets its own Welcome; `state` is `RelayAccepted` once
/// a relay stored any device's Welcome, else the first still-sending device's
/// `Sending`, else `Waiting` while one waits for its commit, else the first
/// device's settled state. Show it with the device counts ("1 of 2 devices").
/// An account invited and then refused before its commit reached anyone shows
/// as `Cancelled { Withdrawn }`; check the roster for who is a member.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct InviteDeliveryFfi {
    pub group_id_hex: String,
    /// The invited account.
    pub recipient_hex: String,
    /// The commit that added the account, hex; `None` for a group's founding
    /// members.
    pub invite_id_hex: Option<String>,
    pub state: InviteDeliveryStateFfi,
    pub device_count: u32,
    /// Devices whose Welcome a relay stored.
    pub accepted_device_count: u32,
    pub devices: Vec<InviteDeviceDeliveryFfi>,
}

/// One invited device's Welcome. Times are Unix seconds.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct InviteDeviceDeliveryFfi {
    /// The Welcome's id.
    pub delivery_id_hex: String,
    pub state: InviteDeliveryStateFfi,
    pub created_at: u64,
    /// When MDK stops sending it; `None` when it has no deadline.
    pub deliver_until: Option<u64>,
    /// Publish attempts, including those that found no inbox relay.
    pub attempt_count: u32,
    pub last_attempt_at: Option<u64>,
    /// When a relay first stored it.
    pub accepted_at: Option<u64>,
    pub relays: InviteRelayCountsFfi,
}

/// How the Welcome's inbox relays answered, as counts, never names: `total`
/// relays it is sent to and `accepted` that stored it; of the rest, by the
/// latest attempt, `refused` answered and said no for any reason (including
/// rate-limited and auth-required), `unreachable` gave no answer, `untried`
/// were not tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct InviteRelayCountsFfi {
    pub total: u32,
    pub accepted: u32,
    pub refused: u32,
    pub unreachable: u32,
    pub untried: u32,
}

/// Where an invite's delivery stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum InviteDeliveryStateFfi {
    /// Its commit is not confirmed yet, so nothing sends it.
    Waiting,
    /// Being sent; `last_problem` is why the latest attempt did not reach a
    /// relay, `None` before any attempt finished. It can briefly show an
    /// accepted relay: a relay's acceptance is saved before MDK marks the
    /// Welcome delivered, and until that mark (the same pass, or the next
    /// maintenance pass if it failed) MDK may still send it.
    Sending {
        last_problem: Option<InviteDeliveryProblemFfi>,
    },
    /// A relay stored the Welcome: it met its configured acknowledgement
    /// count (one relay today) and MDK recorded it delivered. This is not
    /// proof that the recipient received it or joined.
    RelayAccepted,
    /// It will not be sent again: no relay acknowledged it by its delivery
    /// deadline, 7 days after it was staged with the invite or its
    /// KeyPackage's expiry if sooner. `cause` is what the latest attempt found
    /// (`RelaysUnreachable` when none finished); `RefusedByRelays` here means
    /// every relay that attempt tried said no, possibly only for now.
    Undeliverable { cause: InviteDeliveryProblemFfi },
    /// No longer owed.
    Cancelled { reason: InviteCancelReasonFfi },
}

/// Why an invite has not reached a relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum InviteDeliveryProblemFfi {
    /// No usable inbox relay is known for the recipient.
    NoInboxRelays,
    /// Every relay tried answered and said no, for any reason. As a
    /// `Sending` problem it may be temporary (rate-limited, auth-required).
    RefusedByRelays,
    /// No relay tried gave an answer: unreachable, timed out or unknown.
    RelaysUnreachable,
    /// Some relays refused it and the others could not be reached.
    Mixed,
    /// It fits none of the recipient's inbox relays. Not yet produced.
    TooLarge,
    /// The recipient no longer holds the KeyPackage it answers. Not yet
    /// produced.
    KeyPackageRetired,
    /// No usable inbox relay is known for the recipient, and MDK's latest
    /// lookup of their inbox relay list failed (no relay answered in full or
    /// in time). MDK looks it up again at its next retry.
    InboxLookupFailed,
    /// Every relay tried refused the Welcome because it did not meet the
    /// relay's NIP-13 proof-of-work requirement (even after MDK's bounded PoW
    /// retry).
    ProofOfWorkRequired,
}

/// Why an invite is no longer owed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum InviteCancelReasonFfi {
    /// The group change that added the recipient lost to another change.
    SupersededByGroupChange,
    /// Withdrawn, or retired with a group change that was rolled back before
    /// it reached anyone.
    Withdrawn,
}

impl From<marmot_app::InviteDelivery> for InviteDeliveryFfi {
    fn from(value: marmot_app::InviteDelivery) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            recipient_hex: value.recipient_hex,
            invite_id_hex: value.invite_id_hex,
            state: value.state.into(),
            device_count: value.device_count,
            accepted_device_count: value.accepted_device_count,
            devices: super::convert_vec(value.devices),
        }
    }
}

impl From<marmot_app::InviteDeviceDelivery> for InviteDeviceDeliveryFfi {
    fn from(value: marmot_app::InviteDeviceDelivery) -> Self {
        let relays = value.relays;
        Self {
            delivery_id_hex: value.delivery_id_hex,
            state: value.state.into(),
            created_at: value.created_at,
            deliver_until: value.deliver_until,
            attempt_count: value.attempt_count,
            last_attempt_at: value.last_attempt_at,
            accepted_at: value.accepted_at,
            relays: InviteRelayCountsFfi {
                total: relays.total,
                accepted: relays.accepted,
                refused: relays.refused,
                unreachable: relays.unreachable,
                untried: relays.untried,
            },
        }
    }
}

impl From<marmot_app::WelcomeDeliveryState> for InviteDeliveryStateFfi {
    fn from(value: marmot_app::WelcomeDeliveryState) -> Self {
        use marmot_app::WelcomeDeliveryState as State;
        match value {
            State::Waiting => Self::Waiting,
            State::Sending { last_problem } => Self::Sending {
                last_problem: last_problem.map(Into::into),
            },
            State::RelayAccepted => Self::RelayAccepted,
            State::Undeliverable { cause } => Self::Undeliverable {
                cause: cause.into(),
            },
            State::Cancelled { reason } => Self::Cancelled {
                reason: reason.into(),
            },
        }
    }
}

impl From<marmot_app::WelcomeDeliveryProblem> for InviteDeliveryProblemFfi {
    fn from(value: marmot_app::WelcomeDeliveryProblem) -> Self {
        use marmot_app::WelcomeDeliveryProblem as Problem;
        match value {
            Problem::NoInboxRelays => Self::NoInboxRelays,
            Problem::RefusedByRelays => Self::RefusedByRelays,
            Problem::RelaysUnreachable => Self::RelaysUnreachable,
            Problem::Mixed => Self::Mixed,
            Problem::TooLarge => Self::TooLarge,
            Problem::KeyPackageRetired => Self::KeyPackageRetired,
            Problem::InboxLookupFailed => Self::InboxLookupFailed,
            Problem::ProofOfWorkRequired => Self::ProofOfWorkRequired,
        }
    }
}

impl From<marmot_app::WelcomeCancelReason> for InviteCancelReasonFfi {
    fn from(value: marmot_app::WelcomeCancelReason) -> Self {
        match value {
            marmot_app::WelcomeCancelReason::SupersededByGroupChange => {
                Self::SupersededByGroupChange
            }
            marmot_app::WelcomeCancelReason::Withdrawn => Self::Withdrawn,
        }
    }
}

/// Outcome of a bounded single-group catch-up (`Marmot::catch_up_group`, mdk#2283).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum GroupCatchUpOutcomeFfi {
    /// The group was not held by an unresolved epoch gap when catch-up started.
    NotBehind,
    /// The group's local epoch advanced or its epoch-gap hold cleared within the budget.
    CaughtUp,
    /// Targeted catch-up ran out of actionable progress without clearing the hold.
    StillBehind,
    /// The wait budget expired before the group caught up.
    TimedOut,
    /// The wait was cancelled or the runtime began shutting down.
    Cancelled,
}

impl From<marmot_app::GroupCatchUpOutcome> for GroupCatchUpOutcomeFfi {
    fn from(value: marmot_app::GroupCatchUpOutcome) -> Self {
        match value {
            marmot_app::GroupCatchUpOutcome::NotBehind => Self::NotBehind,
            marmot_app::GroupCatchUpOutcome::CaughtUp => Self::CaughtUp,
            marmot_app::GroupCatchUpOutcome::StillBehind => Self::StillBehind,
            marmot_app::GroupCatchUpOutcome::TimedOut => Self::TimedOut,
            marmot_app::GroupCatchUpOutcome::Cancelled => Self::Cancelled,
        }
    }
}

/// A group change of yours that was not applied (mdk#2332): its call
/// answered `CompletionUnknown`, or `AcceptedPending` for a queued change, and
/// MDK then gave its commit up. Nothing reached members and nothing sends it
/// again. It names the change only by `commit_id_hex` (and, for a queued
/// change, the `queued_intent_id_hex` that `QueuedIntentRefused` carried):
/// tell the user which kind of change failed, in which group, and when.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct GroupChangeNotDeliveredFfi {
    pub group_id_hex: String,
    /// What `acknowledge_change_not_delivered` takes.
    pub commit_id_hex: String,
    /// Present for a change that was queued; absent for a direct one.
    pub queued_intent_id_hex: Option<String>,
    /// Stable name of the change, such as `update_group_data`.
    pub intent_kind: String,
    /// `not_delivered` (no relay received it), `event_too_large` (it fits none
    /// of the group's relays) or `refused` (every relay refused it).
    pub reason: String,
    /// When MDK gave it up, in Unix seconds.
    pub at: u64,
}

impl From<marmot_app::GroupChangeNotDelivered> for GroupChangeNotDeliveredFfi {
    fn from(value: marmot_app::GroupChangeNotDelivered) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            commit_id_hex: value.commit_id_hex,
            queued_intent_id_hex: match value.origin {
                marmot_app::GroupChangeOrigin::Direct => None,
                marmot_app::GroupChangeOrigin::QueuedIntent { intent_id_hex } => {
                    Some(intent_id_hex)
                }
            },
            intent_kind: value.intent_kind,
            reason: value.reason,
            at: value.at,
        }
    }
}

/// The group's own commit that has not confirmed yet (mdk#2332). While it is
/// pending, group changes fail with `GroupCommitPending`: the group cannot take
/// a second commit until this one confirms or is given up. MDK keeps sending
/// it. It ends by confirming, which no event announces, or by being given up,
/// which a `GroupChangeNotDeliveredFfi` record reports for a change of yours.
/// Poll while showing it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct GroupPendingCommitFfi {
    pub group_id_hex: String,
    /// The commit, which a not-delivered record names if it is given up.
    pub commit_id_hex: String,
    /// Present for a change of yours that was queued.
    pub queued_intent_id_hex: Option<String>,
    /// Stable name of the change, such as `update_group_data`. Present for a
    /// change of yours; absent for a commit MDK made on its own, such as a
    /// scheduled self-update.
    pub intent_kind: Option<String>,
    /// When the first send attempt started, in Unix seconds; absent before
    /// any has.
    pub first_attempt_at: Option<u64>,
    pub state: GroupPendingCommitStateFfi,
    /// Relays that may hold the commit without having acknowledged it. While
    /// any does, MDK never gives the commit up: members may have seen it.
    pub unconfirmed_relay_urls: Vec<String>,
    /// Relays still owed the commit that it never reached.
    pub owed_relay_urls: Vec<String>,
    /// Each relay whose latest answer was final, and why. Such a relay can
    /// also be unconfirmed, from an earlier attempt.
    pub refused_relays: Vec<GroupCommitRefusedRelayFfi>,
    /// Relays the commit was published to.
    pub relay_count: u32,
}

/// Where a pending commit stands (mdk#2332).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum GroupPendingCommitStateFfi {
    /// MDK is still sending it: for its first ten minutes, and for as long
    /// as no relay may hold it while MDK waits to reach one.
    Sending,
    /// Ten minutes past its first attempt, some relay may hold it and none
    /// has acknowledged it. MDK keeps resending it, backing off to about
    /// hourly and reading it back from each such relay first, and never gives
    /// it up, since members may have seen it.
    Stuck,
}

impl GroupPendingCommitFfi {
    pub(crate) fn new(group_id_hex: String, commit: marmot_app::GroupPendingCommit) -> Self {
        Self {
            group_id_hex,
            commit_id_hex: commit.commit_id_hex,
            queued_intent_id_hex: match commit.origin {
                Some(marmot_app::GroupChangeOrigin::QueuedIntent { intent_id_hex }) => {
                    Some(intent_id_hex)
                }
                Some(marmot_app::GroupChangeOrigin::Direct) | None => None,
            },
            intent_kind: commit.intent_kind,
            first_attempt_at: commit.first_attempt_at,
            state: match commit.state {
                marmot_app::GroupPendingCommitState::Sending => GroupPendingCommitStateFfi::Sending,
                marmot_app::GroupPendingCommitState::Stuck => GroupPendingCommitStateFfi::Stuck,
            },
            unconfirmed_relay_urls: commit.unconfirmed_relay_urls,
            owed_relay_urls: commit.owed_relay_urls,
            refused_relays: super::convert_vec(commit.refused_relays),
            relay_count: commit.relay_count,
        }
    }
}

/// Opaque application-owned state. Empty data is present state.
#[derive(Clone, uniffi::Record)]
pub struct GroupAppComponentFfi {
    pub component_id: u16,
    pub data: Vec<u8>,
}

/// A change of yours that some group relays have not accepted yet (mdk#2255),
/// or that a group relay refused (mdk#2333). Members who read only those relays
/// may not have it, so they may not follow the group. MDK keeps retrying owed
/// relays with the exact event; a refusal is final. The change named is the
/// oldest one a relay refused, until the refusal is acknowledged, or else the
/// oldest one still owed. A newer change can be owed to other relays as well.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct GroupCommitDeliveryFfi {
    pub group_id_hex: String,
    /// Relays that have not accepted the change yet.
    pub owed_relay_urls: Vec<String>,
    /// Relays the change was published to.
    pub relay_count: u32,
    /// When the first relay accepted the change, in Unix seconds.
    pub since: u64,
    /// Relays that refused the change for good, until acknowledged. MDK will
    /// not deliver it there; members who read only those relays may not have
    /// it. A refusal never says the relay lacks the change.
    #[uniffi(default = [])]
    pub refused_relays: Vec<GroupCommitRefusedRelayFfi>,
}

/// A group relay that refused a change of yours for good (mdk#2333).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct GroupCommitRefusedRelayFfi {
    pub relay_url: String,
    pub cause: GroupCommitRefusalCauseFfi,
    /// The change's coarse size, for `TooLarge` only, and only when known:
    /// absent after an earlier attempt that may have reached the relay.
    pub size_class: Option<crate::EventSizeClassFfi>,
}

/// Why a group relay refused a change for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum GroupCommitRefusalCauseFfi {
    /// Too large for the relay: its own size answer, its known limit, or the
    /// 64 KiB commit floor at a relay whose limit is unknown.
    TooLarge,
    /// Any other final answer from the relay.
    Rejected,
}

impl From<marmot_app::GroupCommitRefusedRelay> for GroupCommitRefusedRelayFfi {
    fn from(refused: marmot_app::GroupCommitRefusedRelay) -> Self {
        let (cause, size_class) = match refused.cause {
            marmot_app::GroupCommitRefusalCause::TooLarge { size_class } => (
                GroupCommitRefusalCauseFfi::TooLarge,
                size_class.map(Into::into),
            ),
            marmot_app::GroupCommitRefusalCause::Rejected => {
                (GroupCommitRefusalCauseFfi::Rejected, None)
            }
        };
        Self {
            relay_url: refused.relay_url,
            cause,
            size_class,
        }
    }
}

/// Eligibility of one requested account, not a Welcome delivery receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MemberResolutionStatusFfi {
    Selected,
    MissingKeyPackage,
    ObsoleteKeyPackage,
    InvalidKeyPackage,
    IncompatibleKeyPackage,
    MissingInboxRoute,
    Incomplete,
}

impl From<marmot_app::MemberResolutionStatus> for MemberResolutionStatusFfi {
    fn from(value: marmot_app::MemberResolutionStatus) -> Self {
        use marmot_app::MemberResolutionStatus as Status;
        match value {
            Status::Selected => Self::Selected,
            Status::MissingKeyPackage => Self::MissingKeyPackage,
            Status::ObsoleteKeyPackage => Self::ObsoleteKeyPackage,
            Status::InvalidKeyPackage => Self::InvalidKeyPackage,
            Status::IncompatibleKeyPackage => Self::IncompatibleKeyPackage,
            Status::MissingInboxRoute => Self::MissingInboxRoute,
            Status::Incomplete => Self::Incomplete,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MemberResolutionOutcomeFfi {
    pub account_id_hex: String,
    pub status: MemberResolutionStatusFfi,
    pub selected_device_count: u32,
}

impl From<marmot_app::MemberResolutionOutcome> for MemberResolutionOutcomeFfi {
    fn from(value: marmot_app::MemberResolutionOutcome) -> Self {
        Self {
            account_id_hex: value.account_id_hex,
            status: value.status.into(),
            selected_device_count: value.selected_device_count,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupCreationResultFfi {
    pub group_id_hex: Option<String>,
    pub member_outcomes: Vec<MemberResolutionOutcomeFfi>,
}

impl From<marmot_app::GroupMemberResult<cgka_traits::GroupId>> for GroupCreationResultFfi {
    fn from(value: marmot_app::GroupMemberResult<cgka_traits::GroupId>) -> Self {
        Self {
            group_id_hex: value.operation.map(|id| hex::encode(id.as_slice())),
            member_outcomes: super::convert_vec(value.member_outcomes),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct DetailedGroupCreationResultFfi {
    pub created: Option<CreatedGroupFfi>,
    pub member_outcomes: Vec<MemberResolutionOutcomeFfi>,
}

impl From<marmot_app::GroupMemberResult<CreatedGroup>> for DetailedGroupCreationResultFfi {
    fn from(value: marmot_app::GroupMemberResult<CreatedGroup>) -> Self {
        Self {
            created: value.operation.map(Into::into),
            member_outcomes: super::convert_vec(value.member_outcomes),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct InviteMembersResultFfi {
    pub summary: Option<SendSummaryFfi>,
    pub member_outcomes: Vec<MemberResolutionOutcomeFfi>,
}

impl From<marmot_app::GroupMemberResult<marmot_app::SendSummary>> for InviteMembersResultFfi {
    fn from(value: marmot_app::GroupMemberResult<marmot_app::SendSummary>) -> Self {
        Self {
            summary: value.operation.map(Into::into),
            member_outcomes: super::convert_vec(value.member_outcomes),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupInviteResultFfi {
    pub invite: InviteMembersResultFfi,
    pub details: GroupDetailsFfi,
    pub management_state: GroupManagementStateFfi,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AppInvitePlanSourceFfi {
    Invite,
    FoundingCreate,
}

impl From<marmot_app::AppInvitePlanSource> for AppInvitePlanSourceFfi {
    fn from(value: marmot_app::AppInvitePlanSource) -> Self {
        match value {
            marmot_app::AppInvitePlanSource::Invite => Self::Invite,
            marmot_app::AppInvitePlanSource::FoundingCreate => Self::FoundingCreate,
            _ => Self::Invite,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AppInviteTreeModeFfi {
    Inline,
    Reference,
}

impl From<marmot_app::AppInviteTreeMode> for AppInviteTreeModeFfi {
    fn from(value: marmot_app::AppInviteTreeMode) -> Self {
        match value {
            marmot_app::AppInviteTreeMode::Inline => Self::Inline,
            marmot_app::AppInviteTreeMode::Reference => Self::Reference,
            _ => Self::Inline,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AppInvitePlanStatusFfi {
    Active,
    Completed,
    CompletedWithFailures,
    Failed,
}

impl From<marmot_app::AppInvitePlanStatus> for AppInvitePlanStatusFfi {
    fn from(value: marmot_app::AppInvitePlanStatus) -> Self {
        match value {
            marmot_app::AppInvitePlanStatus::Active => Self::Active,
            marmot_app::AppInvitePlanStatus::Completed => Self::Completed,
            marmot_app::AppInvitePlanStatus::CompletedWithFailures => Self::CompletedWithFailures,
            marmot_app::AppInvitePlanStatus::Failed => Self::Failed,
            _ => Self::Failed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AppInvitePlanHoldReasonFfi {
    GroupCommitUndelivered,
    GroupCatchingUp,
}

impl From<marmot_app::AppInvitePlanHoldReason> for AppInvitePlanHoldReasonFfi {
    fn from(value: marmot_app::AppInvitePlanHoldReason) -> Self {
        match value {
            marmot_app::AppInvitePlanHoldReason::GroupCommitUndelivered => {
                Self::GroupCommitUndelivered
            }
            marmot_app::AppInvitePlanHoldReason::GroupCatchingUp => Self::GroupCatchingUp,
            _ => Self::GroupCommitUndelivered,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AppInvitePlanInFlightStateFfi {
    Staging,
    Publishing,
}

impl From<marmot_app::AppInvitePlanInFlightState> for AppInvitePlanInFlightStateFfi {
    fn from(value: marmot_app::AppInvitePlanInFlightState) -> Self {
        match value {
            marmot_app::AppInvitePlanInFlightState::Staging => Self::Staging,
            marmot_app::AppInvitePlanInFlightState::Publishing => Self::Publishing,
            _ => Self::Staging,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AppInvitePlanBatchFfi {
    pub members: Vec<String>,
    pub tree_mode: AppInviteTreeModeFfi,
}

impl From<marmot_app::AppInvitePlanBatch> for AppInvitePlanBatchFfi {
    fn from(value: marmot_app::AppInvitePlanBatch) -> Self {
        Self {
            members: value.members,
            tree_mode: value.tree_mode.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AppInvitePlanInFlightFfi {
    pub batch_seq: u64,
    pub state: AppInvitePlanInFlightStateFfi,
    pub tree_mode: AppInviteTreeModeFfi,
    pub commit_id_hex: Option<String>,
    pub members: Vec<String>,
    pub initial_admins: Vec<String>,
}

impl From<marmot_app::AppInvitePlanInFlight> for AppInvitePlanInFlightFfi {
    fn from(value: marmot_app::AppInvitePlanInFlight) -> Self {
        Self {
            batch_seq: value.batch_seq,
            state: value.state.into(),
            tree_mode: value.tree_mode.into(),
            commit_id_hex: value.commit_id_hex,
            members: value.members,
            initial_admins: value.initial_admins,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AppInvitePlanMemberFailureFfi {
    MissingKeyPackage,
    ObsoleteKeyPackage,
    InvalidKeyPackage,
    IncompatibleKeyPackage,
    MissingInboxRoute,
    DirectoryLookupIncomplete,
    EventTooLarge {
        artifact: crate::OversizedArtifactFfi,
        size_class: crate::EventSizeClassFfi,
    },
    NotGroupAdmin,
    GroupTerminal,
    GroupUnavailable,
    NoUsableRelay,
    MissingRequiredCapabilities,
    BlobUploadFailed,
    StageFailed,
}

impl From<marmot_app::AppInvitePlanMemberFailure> for AppInvitePlanMemberFailureFfi {
    fn from(value: marmot_app::AppInvitePlanMemberFailure) -> Self {
        use marmot_app::AppInvitePlanMemberFailure as Failure;
        match value {
            Failure::MissingKeyPackage => Self::MissingKeyPackage,
            Failure::ObsoleteKeyPackage => Self::ObsoleteKeyPackage,
            Failure::InvalidKeyPackage => Self::InvalidKeyPackage,
            Failure::IncompatibleKeyPackage => Self::IncompatibleKeyPackage,
            Failure::MissingInboxRoute => Self::MissingInboxRoute,
            Failure::DirectoryLookupIncomplete => Self::DirectoryLookupIncomplete,
            Failure::EventTooLarge {
                artifact,
                size_class,
            } => Self::EventTooLarge {
                artifact: artifact.into(),
                size_class: size_class.into(),
            },
            Failure::NotGroupAdmin => Self::NotGroupAdmin,
            Failure::GroupTerminal => Self::GroupTerminal,
            Failure::GroupUnavailable => Self::GroupUnavailable,
            Failure::NoUsableRelay => Self::NoUsableRelay,
            Failure::MissingRequiredCapabilities => Self::MissingRequiredCapabilities,
            Failure::BlobUploadFailed => Self::BlobUploadFailed,
            Failure::StageFailed => Self::StageFailed,
            _ => Self::StageFailed,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AppInvitePlanMemberStatusFfi {
    Pending,
    InFlight,
    Confirmed {
        commit_id_hex: String,
    },
    AlreadyMember,
    Failed {
        failure: AppInvitePlanMemberFailureFfi,
    },
}

impl From<marmot_app::AppInvitePlanMemberStatus> for AppInvitePlanMemberStatusFfi {
    fn from(value: marmot_app::AppInvitePlanMemberStatus) -> Self {
        use marmot_app::AppInvitePlanMemberStatus as Status;
        match value {
            Status::Pending => Self::Pending,
            Status::InFlight => Self::InFlight,
            Status::Confirmed { commit_id_hex } => Self::Confirmed { commit_id_hex },
            Status::AlreadyMember => Self::AlreadyMember,
            Status::Failed(failure) => Self::Failed {
                failure: failure.into(),
            },
            _ => Self::Failed {
                failure: AppInvitePlanMemberFailureFfi::StageFailed,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AppInvitePlanMemberFfi {
    pub position: u32,
    pub account_id_hex: String,
    pub initial_admin: bool,
    pub tree_mode: AppInviteTreeModeFfi,
    pub status: AppInvitePlanMemberStatusFfi,
    pub updated_at_ms: u64,
}

impl From<marmot_app::AppInvitePlanMember> for AppInvitePlanMemberFfi {
    fn from(value: marmot_app::AppInvitePlanMember) -> Self {
        Self {
            position: value.position,
            account_id_hex: value.account_id_hex,
            initial_admin: value.initial_admin,
            tree_mode: value.tree_mode.into(),
            status: value.status.into(),
            updated_at_ms: value.updated_at_ms,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AppInvitePlanFfi {
    pub plan_id: String,
    pub group_id_hex: String,
    pub source: AppInvitePlanSourceFfi,
    pub status: AppInvitePlanStatusFfi,
    pub held_reason: Option<AppInvitePlanHoldReasonFfi>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub next_attempt_at_ms: u64,
    pub retry_attempts: u32,
    pub directory_incomplete_attempts: u32,
    pub next_batch_seq: u64,
    pub in_flight: Option<AppInvitePlanInFlightFfi>,
    pub pending_batches: Vec<AppInvitePlanBatchFfi>,
    pub terminal_failure_kind: Option<String>,
    pub members: Vec<AppInvitePlanMemberFfi>,
}

impl From<marmot_app::AppInvitePlan> for AppInvitePlanFfi {
    fn from(value: marmot_app::AppInvitePlan) -> Self {
        Self {
            plan_id: value.plan_id,
            group_id_hex: value.group_id_hex,
            source: value.source.into(),
            status: value.status.into(),
            held_reason: value.held_reason.map(Into::into),
            created_at_ms: value.created_at_ms,
            updated_at_ms: value.updated_at_ms,
            next_attempt_at_ms: value.next_attempt_at_ms,
            retry_attempts: value.retry_attempts,
            directory_incomplete_attempts: value.directory_incomplete_attempts,
            next_batch_seq: value.next_batch_seq,
            in_flight: value.in_flight.map(Into::into),
            pending_batches: super::convert_vec(value.pending_batches),
            terminal_failure_kind: value.terminal_failure_kind,
            members: super::convert_vec(value.members),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct InviteMembersWithPlanResultFfi {
    pub invite: InviteMembersResultFfi,
    pub plan: Option<AppInvitePlanFfi>,
}

impl From<marmot_app::AppInviteMembersOutcome> for InviteMembersWithPlanResultFfi {
    fn from(value: marmot_app::AppInviteMembersOutcome) -> Self {
        Self {
            invite: value.result.into(),
            plan: value.plan.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AppExpiredInvitationFfi {
    pub custody_id: String,
    pub group_id_hex: String,
    pub invitee_account_id_hex: String,
    pub key_package_event_id_hex: String,
    pub commit_id_hex: Option<String>,
    pub target_epoch: u64,
    pub leaf_index: u32,
    pub is_own_device: bool,
    pub released_at: u64,
    pub available_until: u64,
    pub observed_at: u64,
}

impl From<marmot_app::AppExpiredInvitation> for AppExpiredInvitationFfi {
    fn from(value: marmot_app::AppExpiredInvitation) -> Self {
        Self {
            custody_id: value.custody_id,
            group_id_hex: value.group_id_hex,
            invitee_account_id_hex: value.invitee_account_id_hex,
            key_package_event_id_hex: value.key_package_event_id_hex,
            commit_id_hex: value.commit_id_hex,
            target_epoch: value.target_epoch,
            leaf_index: value.leaf_index,
            is_own_device: value.is_own_device,
            released_at: value.released_at,
            available_until: value.available_until,
            observed_at: value.observed_at,
        }
    }
}

/// Canonical create result carrying the exact durable chat-list projection.
#[derive(Clone, Debug, uniffi::Record)]
pub struct CreatedGroupFfi {
    pub group_id_hex: String,
    pub chat_list_row: ChatListRowFfi,
}

impl From<CreatedGroup> for CreatedGroupFfi {
    fn from(value: CreatedGroup) -> Self {
        Self {
            group_id_hex: hex::encode(value.group_id.as_slice()),
            chat_list_row: value.chat_list_row.into(),
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AppGroupRecordFfi {
    pub group_id_hex: String,
    pub protocol_profile: AppProtocolProfileFfi,
    pub endpoint: String,
    /// Whether `marmot.group.profile.v1` is present. A present profile may still
    /// carry empty `name` and `description` fields.
    pub profile_present: bool,
    pub name: String,
    pub description: String,
    pub admins: Vec<String>,
    pub relays: Vec<String>,
    pub nostr_group_id_hex: String,
    /// URL-based group avatar (`marmot.group.avatar-url.v1`), `None` when absent.
    /// Used when no valid encrypted Blossom image is available. See the shared
    /// [presentation contract](https://github.com/marmot-protocol/mdk/blob/master/docs/marmot-architecture/further-context/conversation-presentation.md#sources-and-ownership).
    pub avatar_url: Option<String>,
    pub avatar_dim: Option<String>,
    pub avatar_thumbhash: Option<String>,
    /// Content hash of the encrypted Blossom avatar
    /// (`marmot.group.blossom.image.v1`), `None` when absent. Doubles as a
    /// cache key; fetch + decrypt via `Marmot::download_group_blossom_image`.
    pub image_hash_hex: Option<String>,
    pub encrypted_media: AppGroupEncryptedMediaComponentFfi,
    /// Per-group disappearing-message retention in seconds
    /// (`marmot.group.message-retention.v1`). `0` means messages never expire.
    pub disappearing_message_secs: u64,
    pub archived: bool,
    pub pending_confirmation: bool,
    /// Whether this local group copy is frozen pending verified repair.
    pub unrecoverable: bool,
    /// Whether the local account is still a member of this group, and if not,
    /// whether it left voluntarily or was removed.
    pub self_membership: SelfMembershipFfi,
    /// The local account asked to leave this group and the request has not
    /// resolved yet. Orthogonal to `self_membership`, which records the locally
    /// classified departure rather than whether the request resolved — see
    /// `ChatListRowFfi::leave_request_pending` for the full state table.
    ///
    /// Always equal to `leave_requested_at_ms != null`.
    pub leave_request_pending: bool,
    /// When the local account asked to leave, in milliseconds since the Unix
    /// epoch; `null` when no leave is pending.
    pub leave_requested_at_ms: Option<u64>,
    /// The pending leave is blocked: this account is the group's last active
    /// admin, so the leave cannot finish. Keep rendering it as leaving, and
    /// offer `Marmot::cancel_leave`. Only true while `leave_request_pending`.
    pub leave_blocked: bool,
    /// Hide/disable the message composer while this is true. It includes both
    /// this account's durable request and another admin's authenticated
    /// terminal candidate awaiting convergence.
    pub disbanding: bool,
    /// This account's durable request outcome, if any. Another admin's pending
    /// candidate can make `disbanding` true while this remains `null`.
    pub disband_request: Option<DisbandRequestFfi>,
    /// Hide the composer permanently for this group id when terminal.
    pub disbanded: bool,
    /// Hide the composer permanently when this group has been upgraded via ReInit.
    pub reinitialized: bool,
    /// For a reinitialized group whose successor has not joined on this
    /// device: the successor's group id, which this chat moves to when it
    /// joins. `None` otherwise. Once it joins, this id leaves group lists and
    /// every command given it, `group` included, answers for the successor,
    /// so a record read by this id then carries the successor's
    /// `group_id_hex`: move host-local state keyed by this id to that one.
    pub successor_group_id_hex: Option<String>,
    /// Where that successor stands, whenever `successor_group_id_hex` is set.
    /// Show the "successor group not received" notice while it is
    /// `NotReceived`, with `dismiss_reinit_successor_notice`.
    pub successor_status: Option<ReInitSuccessorStatusFfi>,
    pub welcomer_account_id_hex: Option<String>,
    pub via_welcome_message_id_hex: Option<String>,
}

/// Where a reinitialized group's successor stands on this device, while it
/// has not joined (`features/group-reinit.md`). MDK computes it when the
/// record is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ReInitSuccessorStatusFfi {
    /// The successor may still arrive. The chat stays read-only meanwhile.
    Awaiting,
    /// The successor did not arrive: a day passed since the group was
    /// reinitialized, or it can no longer arrive. Show the "successor group
    /// not received" notice and offer `dismiss_reinit_successor_notice`.
    /// A record read earlier can turn into this without an update, so read
    /// it again when the chat opens.
    NotReceived,
    /// The user dismissed the notice. The chat stays read-only history; the
    /// successor can no longer be joined, and an ordinary invitation can
    /// bring the account back. `delete_group_local` removes the chat.
    Dismissed,
}

impl From<AppReInitSuccessorStatus> for ReInitSuccessorStatusFfi {
    fn from(value: AppReInitSuccessorStatus) -> Self {
        match value {
            AppReInitSuccessorStatus::Awaiting => Self::Awaiting,
            AppReInitSuccessorStatus::NotReceived => Self::NotReceived,
            AppReInitSuccessorStatus::Dismissed => Self::Dismissed,
        }
    }
}

fn profile_ffi_fields(profile: AppGroupProfileComponent) -> (bool, String, String) {
    (profile.present, profile.name, profile.description)
}

impl From<AppGroupRecord> for AppGroupRecordFfi {
    fn from(value: AppGroupRecord) -> Self {
        let (profile_present, name, description) = profile_ffi_fields(value.profile);
        let AppGroupAdminPolicyComponent { admins, .. } = value.admin_policy;
        let AppGroupNostrRoutingComponent {
            nostr_group_id_hex,
            relays,
            ..
        } = value.nostr_routing;
        let avatar = value.avatar_url;
        let disappearing_message_secs = value.message_retention.disappearing_message_secs;
        Self {
            group_id_hex: value.group_id_hex,
            protocol_profile: value.protocol_profile.into(),
            endpoint: value.endpoint,
            profile_present,
            name,
            description,
            admins,
            relays,
            nostr_group_id_hex,
            avatar_url: avatar.present.then_some(avatar.url),
            avatar_dim: avatar.dim,
            avatar_thumbhash: avatar.thumbhash,
            image_hash_hex: (value.image.present && !value.image.image_hash_hex.is_empty())
                .then(|| value.image.image_hash_hex.clone()),
            encrypted_media: value.encrypted_media.into(),
            disappearing_message_secs,
            archived: value.archived,
            pending_confirmation: value.pending_confirmation,
            unrecoverable: value.unrecoverable,
            self_membership: value.self_membership.into(),
            leave_request_pending: value.leave_requested_at_ms.is_some(),
            leave_requested_at_ms: value.leave_requested_at_ms,
            leave_blocked: value.leave_blocked,
            disbanding: value.disbanding,
            disband_request: value.disband_request.map(Into::into),
            disbanded: value.disbanded,
            reinitialized: value.reinitialized,
            successor_group_id_hex: value.successor_group_id_hex,
            successor_status: value.successor_status.map(Into::into),
            welcomer_account_id_hex: value.welcomer_account_id_hex,
            via_welcome_message_id_hex: value.via_welcome_message_id_hex,
        }
    }
}

/// Whether this account can turn on account-devices in a group now, so its own
/// devices can later add and remove each other there without an admin. A host
/// asks before offering the action, or to show any member what the group
/// waits on. Every answer is about the whole group: it never says which
/// members or devices hold it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AccountDevicesActivationFfi {
    /// The account is an admin and every device in the group is ready.
    Eligible,
    /// Every device in the group is ready, and only an admin can turn it on.
    /// A group that something else holds back gives that reason instead,
    /// whoever asks.
    NotAdmin,
    /// The group already has it, for good.
    AlreadyEnabled,
    /// The group is on the legacy protocol profile and never gets it.
    LegacyGroup,
    /// At least one device in the group runs a client without support yet.
    MembersNeedUpdate,
    /// At least one device's leaf carries data under the component's id that
    /// another client wrote; that device has to replace its leaf or rejoin.
    DevicesNeedReplacement,
    /// At least one account has more devices in the group than the limit.
    DeviceLimitExceeded,
}

impl From<AppAccountDevicesActivation> for AccountDevicesActivationFfi {
    fn from(value: AppAccountDevicesActivation) -> Self {
        match value {
            AppAccountDevicesActivation::Eligible => Self::Eligible,
            AppAccountDevicesActivation::NotAdmin => Self::NotAdmin,
            AppAccountDevicesActivation::AlreadyEnabled => Self::AlreadyEnabled,
            AppAccountDevicesActivation::LegacyGroup => Self::LegacyGroup,
            AppAccountDevicesActivation::MembersNeedUpdate => Self::MembersNeedUpdate,
            AppAccountDevicesActivation::DevicesNeedReplacement => Self::DevicesNeedReplacement,
            AppAccountDevicesActivation::DeviceLimitExceeded => Self::DeviceLimitExceeded,
        }
    }
}

/// What turning on account-devices in a group waits on, as this account may
/// be told: the group's reason for every member, this account's own reason
/// when its devices hold it back, and every blocking account only for an
/// active admin. Never which of an account's devices, or how many.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AccountDevicesReadinessFfi {
    /// The group's reason, the same whoever asks.
    pub activation: AccountDevicesActivationFfi,
    /// Why this account's own devices hold activation back, when they do.
    pub own_account: Option<AccountDevicesBlockFfi>,
    /// Each account that holds activation back, with one reason, so an admin
    /// knows whom to ask. Empty unless this account is an active admin.
    pub blocking_accounts: Vec<AccountDevicesBlockerFfi>,
}

/// One account that holds account-devices activation back.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AccountDevicesBlockerFfi {
    pub account_id_hex: String,
    pub block: AccountDevicesBlockFfi,
}

/// Why one account's devices hold account-devices activation back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AccountDevicesBlockFfi {
    /// A device of the account runs a client without support yet.
    NeedsUpdate,
    /// A device's leaf carries data under the component's id; that device has
    /// to replace its leaf or rejoin.
    NeedsReplacement,
    /// The account has more devices in the group than the limit.
    DeviceLimitExceeded,
}

impl From<marmot_app::AppAccountDevicesBlock> for AccountDevicesBlockFfi {
    fn from(value: marmot_app::AppAccountDevicesBlock) -> Self {
        use marmot_app::AppAccountDevicesBlock as Block;
        match value {
            Block::NeedsUpdate => Self::NeedsUpdate,
            Block::NeedsReplacement => Self::NeedsReplacement,
            Block::DeviceLimitExceeded => Self::DeviceLimitExceeded,
        }
    }
}

impl From<marmot_app::AppAccountDevicesReadiness> for AccountDevicesReadinessFfi {
    fn from(value: marmot_app::AppAccountDevicesReadiness) -> Self {
        Self {
            activation: value.activation.into(),
            own_account: value.own_account.map(Into::into),
            blocking_accounts: value
                .blocking_accounts
                .into_iter()
                .map(|blocker| AccountDevicesBlockerFfi {
                    account_id_hex: blocker.account_id_hex,
                    block: blocker.block.into(),
                })
                .collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum AppProtocolProfileFfi {
    Legacy,
    Current,
}

impl From<AppProtocolProfile> for AppProtocolProfileFfi {
    fn from(value: AppProtocolProfile) -> Self {
        match value {
            AppProtocolProfile::Legacy => Self::Legacy,
            AppProtocolProfile::Current => Self::Current,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AppBlobEndpointFfi {
    pub locator_kind: String,
    pub base_url: String,
}

impl From<AppBlobEndpoint> for AppBlobEndpointFfi {
    fn from(value: AppBlobEndpoint) -> Self {
        Self {
            locator_kind: value.locator_kind,
            base_url: value.base_url,
        }
    }
}

impl From<AppBlobEndpointFfi> for AppBlobEndpoint {
    fn from(value: AppBlobEndpointFfi) -> Self {
        Self {
            locator_kind: value.locator_kind,
            base_url: value.base_url,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AppGroupEncryptedMediaComponentFfi {
    pub component_id: u32,
    pub component: String,
    pub required: bool,
    pub version: Option<EncryptedMediaVersionFfi>,
    pub media_format: String,
    pub allowed_locator_kinds: Vec<String>,
    pub default_blob_endpoints: Vec<AppBlobEndpointFfi>,
}

impl From<AppGroupEncryptedMediaComponent> for AppGroupEncryptedMediaComponentFfi {
    fn from(value: AppGroupEncryptedMediaComponent) -> Self {
        let version = if !value.required {
            None
        } else {
            match value.component_id {
                cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID => {
                    Some(EncryptedMediaVersionFfi::V1)
                }
                cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID => {
                    Some(EncryptedMediaVersionFfi::V2)
                }
                _ => None,
            }
        };
        Self {
            component_id: u32::from(value.component_id),
            component: value.component,
            required: value.required,
            version,
            media_format: value.media_format,
            allowed_locator_kinds: value.allowed_locator_kinds,
            default_blob_endpoints: super::convert_vec(value.default_blob_endpoints),
        }
    }
}

/// One member account. An account with several devices in the group is one
/// record.
#[derive(Clone, Debug, uniffi::Record)]
pub struct AppGroupMemberRecordFfi {
    pub member_id_hex: String,
    pub account: Option<String>,
    pub local: bool,
    /// How many of this account's devices are in the group.
    #[uniffi(default = 1)]
    pub device_count: u32,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AppGroupMemberIdsFfi {
    pub group_id_hex: String,
    pub member_ids_hex: Vec<String>,
    pub admin_ids_hex: Vec<String>,
}

impl From<AppGroupMemberIds> for AppGroupMemberIdsFfi {
    fn from(value: AppGroupMemberIds) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            member_ids_hex: value.member_ids_hex,
            admin_ids_hex: value.admin_ids_hex,
        }
    }
}

impl From<AppGroupMemberRecord> for AppGroupMemberRecordFfi {
    fn from(value: AppGroupMemberRecord) -> Self {
        Self {
            member_id_hex: value.member_id_hex,
            account: value.account,
            local: value.local,
            device_count: value.device_count,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MemberRefFfi {
    pub member_ref: String,
    pub account_id_hex: String,
    pub npub: String,
}

/// One member account. An account with several devices in the group is one
/// entry.
#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupMemberDetailsFfi {
    pub member_id_hex: String,
    pub account: Option<String>,
    pub local: bool,
    pub is_admin: bool,
    pub is_self: bool,
    pub npub: String,
    pub display_name: Option<String>,
    /// How many of this account's devices are in the group.
    #[uniffi(default = 1)]
    pub device_count: u32,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupDetailsFfi {
    pub group: AppGroupRecordFfi,
    pub members: Vec<GroupMemberDetailsFfi>,
    pub mls_state: AppGroupMlsStateFfi,
}

/// Conversation-loading projections derived from one worker snapshot.
///
/// `details.group`, `details.members`, and `details.mls_state` describe the
/// same group state/epoch and local projection frontier. `management_state` is
/// derived synchronously from those exact returned details, with no await or
/// queue re-entry between the two projections.
#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupConversationSnapshotFfi {
    pub details: GroupDetailsFfi,
    pub management_state: GroupManagementStateFfi,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupMemberActionStateFfi {
    pub member_id_hex: String,
    pub is_self: bool,
    pub is_admin: bool,
    pub can_remove: bool,
    pub can_promote: bool,
    pub can_demote: bool,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupManagementStateFfi {
    pub my_account_id_hex: String,
    pub is_self_admin: bool,
    pub is_last_admin: bool,
    pub can_invite: bool,
    /// Whether to offer Leave in the selected state. False for an admin
    /// (demote first, see `requires_self_demote_before_leave`), a pending
    /// Leave or invitation, inactive membership, or a
    /// disbanding/disbanded/unrecoverable group. With device groups on (the
    /// default), core demotes an eligible nonlast admin account itself, so
    /// such an admin may leave directly. The command rechecks current policy
    /// and membership before acting.
    pub can_leave: bool,
    /// Whether an admin must demote itself (`self_demote_admin`) before
    /// Leave or declining a pending invitation, which otherwise return
    /// `AdminCannotSelfRemove`. A last admin first makes another member an
    /// admin. False while device groups are on (the default; core demotes),
    /// and when disbanding or a terminal lifecycle hides ordinary actions.
    pub requires_self_demote_before_leave: bool,
    /// A leave is already in flight for this group; `Marmot::leave_group` would
    /// return `MarmotKitError::LeaveAlreadyRequested`. Render progress rather
    /// than a Leave affordance.
    pub leave_request_pending: bool,
    /// When the local account asked to leave, in milliseconds since the Unix
    /// epoch; `null` when no leave is pending.
    pub leave_requested_at_ms: Option<u64>,
    /// The pending leave is blocked: this account is the group's last active
    /// admin, so the leave cannot finish. Show "Can't leave: you're the only
    /// admin" with a Cancel action while `can_cancel_leave` holds.
    pub leave_blocked: bool,
    /// Whether to offer Cancel on the blocked leave (`Marmot::cancel_leave`),
    /// which makes the chat joined again. The command rechecks the state.
    pub can_cancel_leave: bool,
    pub lifecycle_state: GroupLifecycleStateFfi,
    pub disbanding_enabled: bool,
    /// Whether terminal convergence currently blocks all ordinary outbound
    /// group work. Hosts should hide the message composer while true.
    pub disbanding: bool,
    pub can_enable_disbanding: bool,
    pub can_disband: bool,
    /// Some account's devices do not support disbanding yet. Every member
    /// sees this.
    #[uniffi(default = false)]
    pub has_disbanding_blockers: bool,
    /// This account's own devices are among them.
    #[uniffi(default = false)]
    pub own_account_blocks_disbanding: bool,
    /// The accounts whose devices do not support disbanding yet. Empty unless
    /// this account is an active admin.
    pub disbanding_blockers: Vec<String>,
    pub disband_request: Option<DisbandRequestFfi>,
    pub member_actions: Vec<GroupMemberActionStateFfi>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupMutationResultFfi {
    pub summary: SendSummaryFfi,
    pub details: GroupDetailsFfi,
    pub management_state: GroupManagementStateFfi,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupInviteDeclineResultFfi {
    pub group: AppGroupRecordFfi,
    pub summary: SendSummaryFfi,
}

impl From<GroupInviteDeclineResult> for GroupInviteDeclineResultFfi {
    fn from(value: GroupInviteDeclineResult) -> Self {
        Self {
            group: value.group.into(),
            summary: value.summary.into(),
        }
    }
}

/// Display-safe host an external ratchet-tree invite would contact if accepted.
/// Show `unicode` beside `ascii` when they differ.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ExternalTreeInviteHostFfi {
    pub ascii: String,
    pub unicode: String,
}

impl From<ExternalTreeInviteHost> for ExternalTreeInviteHostFfi {
    fn from(value: ExternalTreeInviteHost) -> Self {
        Self {
            ascii: value.ascii,
            unicode: value.unicode,
        }
    }
}

/// Incoming invite whose external ratchet tree is hosted only outside the
/// deployment's media servers and awaits explicit user consent before any
/// external host is contacted.
///
/// The `unverified_*` fields cannot be MLS-authenticated until the ratchet tree
/// is fetched and verified.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PendingExternalTreeInviteFfi {
    pub delivery_id_hex: String,
    pub transport_sender_hex: Option<String>,
    pub unverified_group_id_hex: Option<String>,
    pub unverified_group_name: Option<String>,
    pub unverified_group_description: Option<String>,
    pub external_hosts: Vec<ExternalTreeInviteHostFfi>,
    pub blob_size: u32,
    pub received_at: u64,
    pub available_until: u64,
}

impl From<PendingExternalTreeInvite> for PendingExternalTreeInviteFfi {
    fn from(value: PendingExternalTreeInvite) -> Self {
        Self {
            delivery_id_hex: value.delivery_id_hex,
            transport_sender_hex: value.transport_sender_hex,
            unverified_group_id_hex: value.unverified_group_id_hex,
            unverified_group_name: value.unverified_group_name,
            unverified_group_description: value.unverified_group_description,
            external_hosts: super::convert_vec(value.external_hosts),
            blob_size: value.blob_size,
            received_at: value.received_at,
            available_until: value.available_until,
        }
    }
}

/// Outcome of consenting to fetch an external ratchet-tree invite and
/// completing the MLS Welcome ingest.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ExternalTreeInviteAcceptOutcomeFfi {
    Joined { group_id_hex: String },
    RejoinOfferCreated { group_id_hex: String },
    AlreadyProcessed,
}

impl From<ExternalTreeInviteAcceptOutcome> for ExternalTreeInviteAcceptOutcomeFfi {
    fn from(value: ExternalTreeInviteAcceptOutcome) -> Self {
        match value {
            ExternalTreeInviteAcceptOutcome::Joined { group_id_hex } => {
                Self::Joined { group_id_hex }
            }
            ExternalTreeInviteAcceptOutcome::RejoinOfferCreated { group_id_hex } => {
                Self::RejoinOfferCreated { group_id_hex }
            }
            ExternalTreeInviteAcceptOutcome::AlreadyProcessed => Self::AlreadyProcessed,
        }
    }
}

fn member_npub(account_id_hex: &str) -> Result<String, MarmotKitError> {
    npub_for_account_id(account_id_hex).map_err(|err| MarmotKitError::InvalidIdentity {
        details: err.to_string(),
    })
}

pub(crate) fn normalize_member_ref_ffi(member_ref: &str) -> Result<MemberRefFfi, MarmotKitError> {
    let canonical = canonical_member_ref_input(member_ref);
    let account_id_hex =
        account_id_hex_from_ref(canonical).map_err(|err| MarmotKitError::InvalidIdentity {
            details: err.to_string(),
        })?;
    let npub = member_npub(&account_id_hex)?;
    Ok(MemberRefFfi {
        member_ref: account_id_hex.clone(),
        account_id_hex,
        npub,
    })
}

fn canonical_member_ref_input(member_ref: &str) -> &str {
    let trimmed = member_ref.trim();
    let without_nostr = trimmed.strip_prefix("nostr:").unwrap_or(trimmed);
    let without_profile = without_nostr
        .strip_prefix("marmot://profile/")
        .unwrap_or(without_nostr);
    without_profile
        .split(['?', '#'])
        .next()
        .unwrap_or(without_profile)
        .trim_matches('/')
        .trim()
}

pub(crate) fn group_details_ffi(
    group: AppGroupRecordFfi,
    members: Vec<AppGroupMemberRecordFfi>,
    mls_state: AppGroupMlsStateFfi,
    my_account_id_hex: &str,
    display_names: HashMap<String, String>,
) -> Result<GroupDetailsFfi, MarmotKitError> {
    let admin_ids = group.admins.iter().collect::<HashSet<_>>();
    let members = members
        .into_iter()
        .map(|member| {
            let npub = member_npub(&member.member_id_hex)?;
            Ok(GroupMemberDetailsFfi {
                is_admin: admin_ids.contains(&member.member_id_hex),
                is_self: member.member_id_hex == my_account_id_hex,
                display_name: display_names.get(&member.member_id_hex).cloned(),
                npub,
                member_id_hex: member.member_id_hex,
                account: member.account,
                local: member.local,
                device_count: member.device_count,
            })
        })
        .collect::<Result<Vec<_>, MarmotKitError>>()?;
    Ok(GroupDetailsFfi {
        group,
        members,
        mls_state,
    })
}

pub(crate) fn group_details_from_conversation_snapshot_ffi(
    snapshot: AppGroupConversationSnapshot,
) -> Result<GroupDetailsFfi, MarmotKitError> {
    group_details_ffi(
        snapshot.group.into(),
        super::convert_vec(snapshot.members),
        snapshot.mls_state.into(),
        &snapshot.my_account_id_hex,
        snapshot.display_names,
    )
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct GroupRosterFfi {
    pub group_id_hex: String,
    pub members: Vec<GroupMemberDetailsFfi>,
    pub epoch: u64,
    /// Monotonic change token for MLS roster state plus caller membership.
    /// Non-roster MLS commits may bump this revision; directory-only
    /// display-name changes do not.
    pub roster_revision: u64,
    pub self_membership: SelfMembershipFfi,
    pub member_count: u32,
    pub lifecycle_state: GroupLifecycleStateFfi,
}

pub(crate) fn group_roster_ffi(roster: AppGroupRoster) -> Result<GroupRosterFfi, MarmotKitError> {
    let members = roster
        .members
        .into_iter()
        .map(|member| {
            let npub = member_npub(&member.member_id_hex)?;
            Ok(GroupMemberDetailsFfi {
                member_id_hex: member.member_id_hex,
                account: member.account,
                local: member.local,
                is_admin: member.is_admin,
                is_self: member.is_self,
                npub,
                display_name: member.display_name,
                device_count: member.device_count,
            })
        })
        .collect::<Result<Vec<_>, MarmotKitError>>()?;
    Ok(GroupRosterFfi {
        group_id_hex: roster.group_id_hex,
        members,
        epoch: roster.epoch,
        roster_revision: roster.roster_revision,
        self_membership: roster.self_membership.into(),
        member_count: super::saturating_u32(roster.member_count),
        lifecycle_state: roster.lifecycle_state.into(),
    })
}

pub(crate) fn group_management_state_ffi(
    my_account_id_hex: &str,
    details: &GroupDetailsFfi,
    admin_leave_steps_down: bool,
) -> GroupManagementStateFfi {
    let admin_count = details
        .members
        .iter()
        .filter(|member| member.is_admin)
        .count();
    let self_member = details
        .members
        .iter()
        .find(|member| member.member_id_hex == my_account_id_hex);
    let authority = marmot_app::conversation_presentation::ConversationAuthority {
        is_member: self_member.is_some(),
        self_membership: match details.group.self_membership {
            SelfMembershipFfi::Member => marmot_app::SelfMembership::Member,
            SelfMembershipFfi::Left => marmot_app::SelfMembership::Left,
            SelfMembershipFfi::Removed => marmot_app::SelfMembership::Removed,
            SelfMembershipFfi::DeviceRemoved => marmot_app::SelfMembership::DeviceRemoved,
        },
        is_admin: self_member.is_some_and(|member| member.is_admin),
        admin_count,
        pending_confirmation: details.group.pending_confirmation,
        leave_request_pending: details.group.leave_request_pending,
        leave_blocked: details.group.leave_blocked,
        lifecycle: match details.mls_state.lifecycle_state {
            GroupLifecycleStateFfi::Stable => AppGroupLifecycleState::Stable,
            GroupLifecycleStateFfi::PendingPublish => AppGroupLifecycleState::PendingPublish,
            GroupLifecycleStateFfi::Merging => AppGroupLifecycleState::Merging,
            GroupLifecycleStateFfi::Recovering => AppGroupLifecycleState::Recovering,
            GroupLifecycleStateFfi::Unrecoverable => AppGroupLifecycleState::Unrecoverable,
            GroupLifecycleStateFfi::Disbanded => AppGroupLifecycleState::Disbanded,
            GroupLifecycleStateFfi::Reinitialized => AppGroupLifecycleState::Reinitialized,
        },
        unrecoverable: details.group.unrecoverable || details.mls_state.unrecoverable,
        disbanding: details.mls_state.disbanding,
        disbanding_enabled: details.mls_state.disbanding_enabled,
        has_disbanding_blockers: details.mls_state.has_disbanding_blockers,
        admin_leave_steps_down,
    };
    let capabilities = authority.capabilities();
    let member_actions = details
        .members
        .iter()
        .map(|member| {
            let actions = authority.member_actions(member.is_self, member.is_admin);
            GroupMemberActionStateFfi {
                member_id_hex: member.member_id_hex.clone(),
                is_self: member.is_self,
                is_admin: member.is_admin,
                can_remove: actions.can_remove,
                can_promote: actions.can_promote,
                can_demote: actions.can_demote,
            }
        })
        .collect();
    GroupManagementStateFfi {
        my_account_id_hex: my_account_id_hex.to_string(),
        is_self_admin: capabilities.is_self_admin,
        is_last_admin: capabilities.is_last_admin,
        can_invite: capabilities.can_invite,
        can_leave: capabilities.can_leave,
        requires_self_demote_before_leave: capabilities.requires_self_demote_before_leave,
        leave_request_pending: authority.leave_request_pending,
        leave_requested_at_ms: details.group.leave_requested_at_ms,
        leave_blocked: authority.leave_blocked,
        can_cancel_leave: capabilities.can_cancel_leave,
        lifecycle_state: details.mls_state.lifecycle_state,
        disbanding_enabled: details.mls_state.disbanding_enabled,
        disbanding: details.mls_state.disbanding,
        can_enable_disbanding: capabilities.can_enable_disbanding,
        can_disband: capabilities.can_disband,
        has_disbanding_blockers: details.mls_state.has_disbanding_blockers,
        own_account_blocks_disbanding: details.mls_state.own_account_blocks_disbanding,
        disbanding_blockers: details.mls_state.disbanding_blockers.clone(),
        disband_request: details.mls_state.disband_request.clone(),
        member_actions,
    }
}

pub(crate) fn group_conversation_snapshot_ffi(
    my_account_id_hex: &str,
    details: GroupDetailsFfi,
    admin_leave_steps_down: bool,
) -> GroupConversationSnapshotFfi {
    let management_state =
        group_management_state_ffi(my_account_id_hex, &details, admin_leave_steps_down);
    GroupConversationSnapshotFfi {
        details,
        management_state,
    }
}

/// Derived encryption classification for a group's active MLS ciphersuite.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Enum)]
pub enum GroupEncryptionStatusFfi {
    /// Terminal record (removed, disbanded, or reinitialized) or no live,
    /// recognized MLS ciphersuite is present.
    #[default]
    Unavailable,
    /// Active group operating on a classical MLS ciphersuite.
    Classical,
    /// Active group operating on a post-quantum MLS ciphersuite.
    PostQuantum,
}

impl From<AppGroupEncryptionStatus> for GroupEncryptionStatusFfi {
    fn from(value: AppGroupEncryptionStatus) -> Self {
        match value {
            AppGroupEncryptionStatus::Unavailable => Self::Unavailable,
            AppGroupEncryptionStatus::Classical => Self::Classical,
            AppGroupEncryptionStatus::PostQuantum => Self::PostQuantum,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum GroupLifecycleStateFfi {
    Stable,
    PendingPublish,
    Merging,
    Recovering,
    Unrecoverable,
    Disbanded,
    Reinitialized,
}

impl From<AppGroupLifecycleState> for GroupLifecycleStateFfi {
    fn from(value: AppGroupLifecycleState) -> Self {
        match value {
            AppGroupLifecycleState::Stable => Self::Stable,
            AppGroupLifecycleState::PendingPublish => Self::PendingPublish,
            AppGroupLifecycleState::Merging => Self::Merging,
            AppGroupLifecycleState::Recovering => Self::Recovering,
            AppGroupLifecycleState::Unrecoverable => Self::Unrecoverable,
            AppGroupLifecycleState::Disbanded => Self::Disbanded,
            AppGroupLifecycleState::Reinitialized => Self::Reinitialized,
        }
    }
}

impl From<cgka_traits::GroupLifecycleState> for GroupLifecycleStateFfi {
    fn from(value: cgka_traits::GroupLifecycleState) -> Self {
        AppGroupLifecycleState::from(value).into()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DisbandFailureReasonFfi {
    NoLongerAdmin,
    NoLongerMember,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DisbandRequestFfi {
    Pending {
        requested_at_ms: u64,
    },
    Failed {
        requested_at_ms: u64,
        reason: DisbandFailureReasonFfi,
    },
}

impl From<AppDisbandRequest> for DisbandRequestFfi {
    fn from(value: AppDisbandRequest) -> Self {
        match value {
            AppDisbandRequest::Pending { requested_at_ms } => Self::Pending { requested_at_ms },
            AppDisbandRequest::Failed {
                requested_at_ms,
                reason,
            } => Self::Failed {
                requested_at_ms,
                reason: match reason {
                    AppDisbandFailureReason::NoLongerAdmin => {
                        DisbandFailureReasonFfi::NoLongerAdmin
                    }
                    AppDisbandFailureReason::NoLongerMember => {
                        DisbandFailureReasonFfi::NoLongerMember
                    }
                },
            },
        }
    }
}

/// MLS-level group state for the conversation's developer/debug view: the
/// current epoch, live member count, and the app components the group requires.
#[derive(Clone, Debug, uniffi::Record)]
pub struct AppGroupMlsStateFfi {
    pub group_id_hex: String,
    pub protocol_profile: AppProtocolProfileFfi,
    pub lifecycle_state: GroupLifecycleStateFfi,
    pub epoch: u64,
    pub member_count: u32,
    pub unrecoverable: bool,
    pub required_app_components: Vec<u16>,
    pub disbanding_enabled: bool,
    /// True while application messages and all other ordinary outbound group
    /// work are gated pending terminal convergence.
    pub disbanding: bool,
    /// Some account's devices do not support disbanding yet, so it cannot be
    /// turned on. Every member sees this.
    #[uniffi(default = false)]
    pub has_disbanding_blockers: bool,
    /// This account's own devices are among them, so updating them helps.
    #[uniffi(default = false)]
    pub own_account_blocks_disbanding: bool,
    /// The accounts whose devices do not support disbanding yet, so an admin
    /// knows whom to ask. Empty unless this account is an active admin.
    pub disbanding_blockers: Vec<String>,
    pub disband_request: Option<DisbandRequestFfi>,
    /// Convergence stopped retrying a batch that kept failing. New input from
    /// another member or `retry_group_convergence` resumes it; sends stay
    /// queued meanwhile.
    #[uniffi(default = false)]
    pub convergence_parked: bool,
    /// Derived encryption classification for the group's active MLS
    /// ciphersuite. `Unavailable` for terminal records (removed, disbanded, or
    /// reinitialized) or when no live, recognized MLS ciphersuite is present.
    pub encryption_status: GroupEncryptionStatusFfi,
}

impl From<AppGroupMlsState> for AppGroupMlsStateFfi {
    fn from(value: AppGroupMlsState) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            protocol_profile: value.protocol_profile.into(),
            lifecycle_state: value.lifecycle_state.into(),
            epoch: value.epoch,
            member_count: super::saturating_u32(value.member_count),
            unrecoverable: value.unrecoverable,
            required_app_components: value.required_app_components,
            disbanding_enabled: value.disbanding_enabled,
            disbanding: value.disbanding,
            has_disbanding_blockers: value.has_disbanding_blockers,
            own_account_blocks_disbanding: value.own_account_blocks_disbanding,
            disbanding_blockers: value.disbanding_blockers,
            disband_request: value.disband_request.map(Into::into),
            convergence_parked: value.convergence_parked,
            encryption_status: value.encryption_status.into(),
        }
    }
}

/// Coarse, privacy-safe reason a stored group failed session-open hydration and
/// was quarantined (mdk#151 / #417). Carries no group/member ids,
/// payloads, or key material — only a category the client can map to per-reason
/// recovery guidance.
#[derive(Clone, Copy, Debug, uniffi::Enum)]
pub enum AppGroupHydrationQuarantineReasonFfi {
    /// OpenMLS returned an error while loading the stored group state.
    OpenMlsLoadFailed,
    /// Marmot metadata referenced a group whose OpenMLS state was missing.
    OpenMlsGroupMissing,
    /// Member credentials, account-identity proofs, or ratchet-tree export
    /// validation failed for the loaded MLS group.
    MemberValidationFailed,
    /// The Marmot group record could not be loaded or refreshed.
    GroupRecordLoadFailed,
    /// Hydrate found a stranded pending commit, but recovery itself failed.
    PendingCommitRecoveryFailed,
    /// An older version was interrupted while it read past group state, the
    /// stored group may sit on that state, and opening the account could not
    /// restore it. A retry or re-join cannot clear it; the next account open
    /// tries again.
    RewindRestoreFailed,
    /// Stored group uses an MLS ciphersuite not enabled in this runtime's
    /// supported ciphersuites; reopening with that suite configured and
    /// re-hydrating recovers the group.
    UnsupportedCiphersuite,
}

impl From<AppGroupHydrationQuarantineReason> for AppGroupHydrationQuarantineReasonFfi {
    fn from(value: AppGroupHydrationQuarantineReason) -> Self {
        match value {
            AppGroupHydrationQuarantineReason::OpenMlsLoadFailed => Self::OpenMlsLoadFailed,
            AppGroupHydrationQuarantineReason::OpenMlsGroupMissing => Self::OpenMlsGroupMissing,
            AppGroupHydrationQuarantineReason::MemberValidationFailed => {
                Self::MemberValidationFailed
            }
            AppGroupHydrationQuarantineReason::GroupRecordLoadFailed => Self::GroupRecordLoadFailed,
            AppGroupHydrationQuarantineReason::PendingCommitRecoveryFailed => {
                Self::PendingCommitRecoveryFailed
            }
            AppGroupHydrationQuarantineReason::RewindRestoreFailed => Self::RewindRestoreFailed,
            AppGroupHydrationQuarantineReason::UnsupportedCiphersuite => {
                Self::UnsupportedCiphersuite
            }
        }
    }
}

/// A stored group that failed session-open hydration and was skipped so the
/// rest of the account could open (mdk#151 / #417). Surfaced so the app
/// can present a per-group recovery flow (mdk#426) distinct from healthy
/// and archived groups, and offer a non-destructive re-hydration retry.
#[derive(Clone, Debug, uniffi::Record)]
pub struct AppQuarantinedGroupFfi {
    pub group_id_hex: String,
    pub reason: AppGroupHydrationQuarantineReasonFfi,
}

impl From<AppQuarantinedGroup> for AppQuarantinedGroupFfi {
    fn from(value: AppQuarantinedGroup) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            reason: value.reason.into(),
        }
    }
}

#[cfg(test)]
mod group_roster_tests {
    use super::*;
    use marmot_app::{
        AppGroupLifecycleState, AppGroupRoster, AppGroupRosterMember, SelfMembership,
    };

    #[test]
    fn group_roster_ffi_preserves_self_membership_and_revision() {
        let self_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let roster = AppGroupRoster {
            group_id_hex: "01".repeat(16),
            members: vec![AppGroupRosterMember {
                member_id_hex: self_id.to_owned(),
                account: Some("alice".to_owned()),
                local: true,
                is_admin: true,
                is_self: true,
                display_name: Some("Alice".to_owned()),
                device_count: 2,
            }],
            epoch: 12,
            roster_revision: 37,
            self_membership: SelfMembership::Removed,
            member_count: 1,
            lifecycle_state: AppGroupLifecycleState::Stable,
        };
        let ffi = group_roster_ffi(roster).expect("ffi roster");
        assert_eq!(ffi.epoch, 12);
        assert_eq!(ffi.roster_revision, 37);
        assert!(matches!(ffi.self_membership, SelfMembershipFfi::Removed));
        assert_eq!(ffi.members.len(), 1);
        assert_eq!(ffi.members[0].display_name.as_deref(), Some("Alice"));
        assert_eq!(ffi.members[0].device_count, 2);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct GroupRejoinInvitationFfi {
    pub welcome_id_hex: String,
    pub welcomer_account_id_hex: String,
    pub epoch: u64,
    pub local_state_token: String,
}

/// What initiated a trusted device-group sibling chat recovery episode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SiblingChatRecoveryTriggerFfi {
    Manual,
    Unrecoverable,
    Automatic,
}

impl From<marmot_app::SiblingChatRecoveryTrigger> for SiblingChatRecoveryTriggerFfi {
    fn from(value: marmot_app::SiblingChatRecoveryTrigger) -> Self {
        match value {
            marmot_app::SiblingChatRecoveryTrigger::Manual => Self::Manual,
            marmot_app::SiblingChatRecoveryTrigger::Unrecoverable => Self::Unrecoverable,
            marmot_app::SiblingChatRecoveryTrigger::Automatic => Self::Automatic,
        }
    }
}

/// Current phase of a trusted device-group sibling chat recovery episode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SiblingChatRecoveryStateFfi {
    Probing,
    Granted,
    /// A `recovery_welcome` arrived after `grant` issuance and requires fresh
    /// explicit user confirmation via `confirm_group_rejoin` or dismissal via
    /// `decline_group_rejoin`.
    AwaitingConfirmation,
    Healed,
    AlreadyConverged,
    RequiresAdminResync,
    NoHealthySibling,
    FallbackNip59,
    Failed,
    /// A sibling offer requires explicit user confirmation before signing or
    /// sending a `grant` (confirm via `confirm_sibling_chat_resync` or cancel
    /// via `cancel_sibling_chat_resync`).
    AwaitingGrantConfirmation,
    /// The requester explicitly cancelled the recovery episode (pre-grant, or
    /// post-grant while retaining private KeyPackages/signers so any late
    /// `recovery_welcome` still requires fresh confirmation).
    Cancelled,
}

impl From<marmot_app::SiblingChatRecoveryState> for SiblingChatRecoveryStateFfi {
    fn from(value: marmot_app::SiblingChatRecoveryState) -> Self {
        match value {
            marmot_app::SiblingChatRecoveryState::Probing => Self::Probing,
            marmot_app::SiblingChatRecoveryState::AwaitingGrantConfirmation => {
                Self::AwaitingGrantConfirmation
            }
            marmot_app::SiblingChatRecoveryState::Granted => Self::Granted,
            marmot_app::SiblingChatRecoveryState::AwaitingConfirmation => {
                Self::AwaitingConfirmation
            }
            marmot_app::SiblingChatRecoveryState::Healed => Self::Healed,
            marmot_app::SiblingChatRecoveryState::AlreadyConverged => Self::AlreadyConverged,
            marmot_app::SiblingChatRecoveryState::RequiresAdminResync => Self::RequiresAdminResync,
            marmot_app::SiblingChatRecoveryState::NoHealthySibling => Self::NoHealthySibling,
            marmot_app::SiblingChatRecoveryState::FallbackNip59 => Self::FallbackNip59,
            marmot_app::SiblingChatRecoveryState::Cancelled => Self::Cancelled,
            marmot_app::SiblingChatRecoveryState::Failed => Self::Failed,
        }
    }
}

/// Live host-facing status of trusted device-group sibling chat healing for a
/// group.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SiblingChatRecoveryStatusFfi {
    pub state: SiblingChatRecoveryStateFfi,
    pub trigger: SiblingChatRecoveryTriggerFfi,
    pub started_at: u64,
    pub updated_at: u64,
    /// Reserved for host upgrade compatibility (empty under `marmot#574`,
    /// where the superseded wire-level 64-ID message diff was removed;
    /// pre-existing local undelivered markers on disk remain preserved).
    pub confirmed_missing_own_message_ids: Vec<String>,
    /// Presentation-only flag indicating this usable local copy has own sent
    /// messages on the probed epoch (sent before or after probing) whose
    /// delivery on the canonical branch is unverified, requiring user
    /// confirmation before replacing local state; never marks individual
    /// messages undelivered.
    pub delivery_unverified: bool,
    /// True when no sibling has authority to heal this chat, directing the host
    /// to admin re-sync.
    pub requires_admin_resync: bool,
}

impl From<marmot_app::SiblingChatRecoveryStatus> for SiblingChatRecoveryStatusFfi {
    fn from(value: marmot_app::SiblingChatRecoveryStatus) -> Self {
        Self {
            state: value.state.into(),
            trigger: value.trigger.into(),
            started_at: value.started_at,
            updated_at: value.updated_at,
            confirmed_missing_own_message_ids: value.confirmed_missing_own_message_ids,
            delivery_unverified: value.delivery_unverified,
            requires_admin_resync: value.requires_admin_resync,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct GroupRecoveryStatusFfi {
    pub group_id_hex: String,
    /// Repeated completed replays failed to restore synchronization; not membership evidence.
    pub automatic_recovery_failed: bool,
    /// Lost invitations awaiting fresh material on this inviter device.
    pub pending_reinvites: u32,
    /// Exhausted recovery attempts requiring a new user-initiated invitation.
    pub failed_reinvites: u32,
    pub rejoin_invitations: Vec<GroupRejoinInvitationFfi>,
    /// Automatic recovery parked on this group's own history: show "history
    /// may be incomplete". Account-wide occurrences are only in `history_notices`.
    #[uniffi(default = false)]
    pub history_may_be_incomplete: bool,
    /// Ids of those occurrences, oldest first, for `dismiss_history_notice`.
    #[uniffi(default = [])]
    pub history_notice_ids: Vec<String>,
    /// Live status of the latest trusted device-group sibling chat healing
    /// episode, when one exists for this group.
    #[uniffi(default = None)]
    pub sibling_recovery: Option<SiblingChatRecoveryStatusFfi>,
}

impl From<marmot_app::GroupRecoveryStatus> for GroupRecoveryStatusFfi {
    fn from(value: marmot_app::GroupRecoveryStatus) -> Self {
        Self {
            group_id_hex: value.group_id_hex,
            automatic_recovery_failed: value.automatic_recovery_failed,
            pending_reinvites: value.pending_reinvites,
            failed_reinvites: value.failed_reinvites,
            rejoin_invitations: value
                .rejoin_invitations
                .into_iter()
                .map(|offer| GroupRejoinInvitationFfi {
                    welcome_id_hex: offer.welcome_id_hex,
                    welcomer_account_id_hex: offer.welcomer_account_id_hex,
                    epoch: offer.epoch,
                    local_state_token: offer.local_state_token,
                })
                .collect(),
            history_may_be_incomplete: value.history_may_be_incomplete,
            history_notice_ids: value.history_notice_ids,
            sibling_recovery: value.sibling_recovery.map(Into::into),
        }
    }
}

#[cfg(test)]
mod group_state_tests {
    use super::*;

    #[test]
    fn group_recovery_status_ffi_preserves_sibling_recovery_variants_and_fields() {
        for (native, expected) in [
            (
                marmot_app::SiblingChatRecoveryTrigger::Manual,
                SiblingChatRecoveryTriggerFfi::Manual,
            ),
            (
                marmot_app::SiblingChatRecoveryTrigger::Unrecoverable,
                SiblingChatRecoveryTriggerFfi::Unrecoverable,
            ),
            (
                marmot_app::SiblingChatRecoveryTrigger::Automatic,
                SiblingChatRecoveryTriggerFfi::Automatic,
            ),
        ] {
            assert_eq!(SiblingChatRecoveryTriggerFfi::from(native), expected);
        }

        for (native, expected) in [
            (
                marmot_app::SiblingChatRecoveryState::Probing,
                SiblingChatRecoveryStateFfi::Probing,
            ),
            (
                marmot_app::SiblingChatRecoveryState::AwaitingGrantConfirmation,
                SiblingChatRecoveryStateFfi::AwaitingGrantConfirmation,
            ),
            (
                marmot_app::SiblingChatRecoveryState::Granted,
                SiblingChatRecoveryStateFfi::Granted,
            ),
            (
                marmot_app::SiblingChatRecoveryState::AwaitingConfirmation,
                SiblingChatRecoveryStateFfi::AwaitingConfirmation,
            ),
            (
                marmot_app::SiblingChatRecoveryState::Cancelled,
                SiblingChatRecoveryStateFfi::Cancelled,
            ),
            (
                marmot_app::SiblingChatRecoveryState::Healed,
                SiblingChatRecoveryStateFfi::Healed,
            ),
            (
                marmot_app::SiblingChatRecoveryState::AlreadyConverged,
                SiblingChatRecoveryStateFfi::AlreadyConverged,
            ),
            (
                marmot_app::SiblingChatRecoveryState::RequiresAdminResync,
                SiblingChatRecoveryStateFfi::RequiresAdminResync,
            ),
            (
                marmot_app::SiblingChatRecoveryState::NoHealthySibling,
                SiblingChatRecoveryStateFfi::NoHealthySibling,
            ),
            (
                marmot_app::SiblingChatRecoveryState::FallbackNip59,
                SiblingChatRecoveryStateFfi::FallbackNip59,
            ),
            (
                marmot_app::SiblingChatRecoveryState::Failed,
                SiblingChatRecoveryStateFfi::Failed,
            ),
        ] {
            assert_eq!(SiblingChatRecoveryStateFfi::from(native), expected);
        }

        let absent = GroupRecoveryStatusFfi::from(marmot_app::GroupRecoveryStatus {
            group_id_hex: "01".repeat(16),
            automatic_recovery_failed: false,
            pending_reinvites: 0,
            failed_reinvites: 0,
            rejoin_invitations: Vec::new(),
            history_may_be_incomplete: false,
            history_notice_ids: Vec::new(),
            sibling_recovery: None,
        });
        assert_eq!(absent.sibling_recovery, None);

        let present = GroupRecoveryStatusFfi::from(marmot_app::GroupRecoveryStatus {
            group_id_hex: "02".repeat(16),
            automatic_recovery_failed: true,
            pending_reinvites: 1,
            failed_reinvites: 2,
            rejoin_invitations: Vec::new(),
            history_may_be_incomplete: true,
            history_notice_ids: vec!["notice-1".to_owned()],
            sibling_recovery: Some(marmot_app::SiblingChatRecoveryStatus {
                state: marmot_app::SiblingChatRecoveryState::AwaitingGrantConfirmation,
                trigger: marmot_app::SiblingChatRecoveryTrigger::Manual,
                started_at: 1_700_000_000,
                updated_at: 1_700_000_045,
                confirmed_missing_own_message_ids: Vec::new(),
                delivery_unverified: true,
                requires_admin_resync: false,
            }),
        });
        assert_eq!(
            present.sibling_recovery,
            Some(SiblingChatRecoveryStatusFfi {
                state: SiblingChatRecoveryStateFfi::AwaitingGrantConfirmation,
                trigger: SiblingChatRecoveryTriggerFfi::Manual,
                started_at: 1_700_000_000,
                updated_at: 1_700_000_045,
                confirmed_missing_own_message_ids: Vec::new(),
                delivery_unverified: true,
                requires_admin_resync: false,
            })
        );

        // Upgrade compatibility: legacy non-empty confirmed_missing_own_message_ids
        // and post-grant AwaitingConfirmation continue to convert losslessly.
        let legacy_compat = GroupRecoveryStatusFfi::from(marmot_app::GroupRecoveryStatus {
            group_id_hex: "03".repeat(16),
            automatic_recovery_failed: false,
            pending_reinvites: 0,
            failed_reinvites: 0,
            rejoin_invitations: Vec::new(),
            history_may_be_incomplete: false,
            history_notice_ids: Vec::new(),
            sibling_recovery: Some(marmot_app::SiblingChatRecoveryStatus {
                state: marmot_app::SiblingChatRecoveryState::AwaitingConfirmation,
                trigger: marmot_app::SiblingChatRecoveryTrigger::Automatic,
                started_at: 1_700_000_100,
                updated_at: 1_700_000_145,
                confirmed_missing_own_message_ids: vec!["aa".repeat(32), "bb".repeat(32)],
                delivery_unverified: true,
                requires_admin_resync: true,
            }),
        });
        assert_eq!(
            legacy_compat.sibling_recovery,
            Some(SiblingChatRecoveryStatusFfi {
                state: SiblingChatRecoveryStateFfi::AwaitingConfirmation,
                trigger: SiblingChatRecoveryTriggerFfi::Automatic,
                started_at: 1_700_000_100,
                updated_at: 1_700_000_145,
                confirmed_missing_own_message_ids: vec!["aa".repeat(32), "bb".repeat(32)],
                delivery_unverified: true,
                requires_admin_resync: true,
            })
        );
    }

    #[test]
    fn account_devices_activation_ffi_preserves_eligible_answer() {
        // The error owner already reaches this same converter for every refusal.
        assert_eq!(
            AccountDevicesActivationFfi::from(AppAccountDevicesActivation::Eligible),
            AccountDevicesActivationFfi::Eligible,
        );
    }

    #[test]
    fn group_ffi_preserves_resident_lifecycle_and_protocol_profile() {
        // EpochManager never retains Merging or Recovering in its state map;
        // those transient native steps are not positive query fixtures here.
        for (native, expected) in [
            (
                AppGroupLifecycleState::Stable,
                GroupLifecycleStateFfi::Stable,
            ),
            (
                AppGroupLifecycleState::PendingPublish,
                GroupLifecycleStateFfi::PendingPublish,
            ),
            (
                AppGroupLifecycleState::Unrecoverable,
                GroupLifecycleStateFfi::Unrecoverable,
            ),
            (
                AppGroupLifecycleState::Disbanded,
                GroupLifecycleStateFfi::Disbanded,
            ),
            (
                AppGroupLifecycleState::Reinitialized,
                GroupLifecycleStateFfi::Reinitialized,
            ),
        ] {
            assert_eq!(GroupLifecycleStateFfi::from(native), expected);
        }
        assert!(matches!(
            AppProtocolProfileFfi::from(AppProtocolProfile::Current),
            AppProtocolProfileFfi::Current
        ));
        assert!(matches!(
            AppProtocolProfileFfi::from(AppProtocolProfile::Legacy),
            AppProtocolProfileFfi::Legacy
        ));
        for (native, expected) in [
            (
                AppGroupEncryptionStatus::Unavailable,
                GroupEncryptionStatusFfi::Unavailable,
            ),
            (
                AppGroupEncryptionStatus::Classical,
                GroupEncryptionStatusFfi::Classical,
            ),
            (
                AppGroupEncryptionStatus::PostQuantum,
                GroupEncryptionStatusFfi::PostQuantum,
            ),
        ] {
            assert_eq!(GroupEncryptionStatusFfi::from(native), expected);
        }
    }

    #[test]
    fn group_details_ffi_enriches_canonical_admin_self_and_cached_names() {
        std::thread::Builder::new()
            .name("ffi-group-conversion-producer".into())
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(group_details_from_public_snapshot());
            })
            .unwrap()
            .join()
            .unwrap();
    }

    async fn group_details_from_public_snapshot() {
        use cgka_traits::TransportEndpoint;
        use marmot_app::{AccountSetupRequest, AppCreateGroupOptions, MarmotApp, MarmotAppConfig};

        let relay = nostr_sdk::local_relay::MockRelay::run().await.unwrap();
        let endpoint = TransportEndpoint(relay.url().await.to_string());
        let root = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay_and_config(
            root.path(),
            endpoint.0.clone(),
            MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );
        let runtime = app.runtime();
        let mut accounts = Vec::new();
        for _ in 0..3 {
            accounts.push(
                runtime
                    .create_identity(AccountSetupRequest {
                        default_relays: vec![endpoint.clone()],
                        bootstrap_relays: vec![endpoint.clone()],
                        publish_missing_relay_lists: true,
                        publish_initial_key_package: true,
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .account
                    .account_id_hex,
            );
        }
        let self_id = &accounts[0];
        let other_id = &accounts[1];
        let ordinary_id = &accounts[2];
        let group = runtime
            .create_group_with_options(
                self_id,
                "conversion producer",
                &[other_id.clone(), ordinary_id.clone()],
                AppCreateGroupOptions {
                    initial_admins: vec![other_id.clone()],
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("selected members create a group");
        runtime
            .enable_group_disbanding(self_id, &group)
            .await
            .unwrap();
        // These ordinary app accounts advertise account-devices in every build.
        // Founding creation negotiates it from their actual leaves; a second
        // enable command would correctly refuse AlreadyRequired.
        assert_eq!(
            runtime
                .account_devices_activation(self_id, &group)
                .await
                .unwrap()
                .activation,
            AppAccountDevicesActivation::AlreadyEnabled,
        );
        let mut snapshot = runtime
            .group_conversation_snapshot(self_id, &group)
            .await
            .unwrap();
        assert!(
            snapshot
                .mls_state
                .required_app_components
                .contains(&cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID,)
        );
        // Optional directory data is independent of canonical roster roles.
        // This contrast supplies only that cache result, not group/MLS fields.
        snapshot.display_names = HashMap::from([
            (self_id.clone(), "Alice".into()),
            (other_id.clone(), "Bob".into()),
        ]);
        let mut details = group_details_from_conversation_snapshot_ffi(snapshot).unwrap();
        let own = details
            .members
            .iter()
            .find(|m| m.member_id_hex == *self_id)
            .unwrap();
        let other = details
            .members
            .iter()
            .find(|m| m.member_id_hex == *other_id)
            .unwrap();
        let ordinary = details
            .members
            .iter()
            .find(|m| m.member_id_hex == *ordinary_id)
            .unwrap();
        assert!(own.is_admin);
        assert!(own.is_self);
        assert_eq!(own.display_name.as_deref(), Some("Alice"));
        assert!(other.is_admin);
        assert!(!other.is_self);
        assert_eq!(other.display_name.as_deref(), Some("Bob"));
        assert!(!ordinary.is_admin);
        assert!(!ordinary.is_self);
        assert_eq!(ordinary.display_name, None);
        assert_eq!(
            details.mls_state.lifecycle_state,
            GroupLifecycleStateFfi::Stable
        );
        assert_eq!(
            details.mls_state.encryption_status,
            GroupEncryptionStatusFfi::PostQuantum
        );
        assert!(group_management_state_ffi(self_id, &details, false).can_disband);

        // Only lifecycle is overlaid: staging can leave this same active
        // roster/requirements at PendingPublish. This tests the reverse FFI
        // choice, not an emitted pending-publication transition.
        details.mls_state.lifecycle_state = GroupLifecycleStateFfi::PendingPublish;
        let pending = group_management_state_ffi(self_id, &details, false);
        assert_eq!(
            pending.lifecycle_state,
            GroupLifecycleStateFfi::PendingPublish
        );
        assert_eq!(
            (
                pending.can_invite,
                pending.is_self_admin,
                pending.can_disband
            ),
            (true, true, false)
        );
        details.mls_state.lifecycle_state = GroupLifecycleStateFfi::Stable;

        {
            // Native removal owns the transition. This binding contrast changes
            // only the always-compiled membership reader on the emitted chat
            // snapshot. A remaining device keeps this account row/admin role;
            // this does not perform the native roster-based removal journey.
            let active = group_management_state_ffi(self_id, &details, false);
            assert_eq!(
                (active.can_invite, active.is_self_admin, active.can_disband),
                (true, true, true)
            );
            details.group.self_membership = marmot_app::SelfMembership::DeviceRemoved.into();
            assert!(matches!(
                details.group.self_membership,
                SelfMembershipFfi::DeviceRemoved
            ));
            let removed = group_management_state_ffi(self_id, &details, false);
            assert_eq!(
                (
                    removed.can_invite,
                    removed.is_self_admin,
                    removed.can_disband
                ),
                (false, false, false)
            );
        }
        runtime.shutdown_and_close().await.unwrap();
    }

    #[test]
    fn hydration_ffi_preserves_each_produced_quarantine_category() {
        use AppGroupHydrationQuarantineReason as Native;
        use AppGroupHydrationQuarantineReasonFfi as Ffi;
        for (native, expected) in [
            (Native::OpenMlsLoadFailed, Ffi::OpenMlsLoadFailed),
            (Native::OpenMlsGroupMissing, Ffi::OpenMlsGroupMissing),
            (Native::MemberValidationFailed, Ffi::MemberValidationFailed),
            (Native::GroupRecordLoadFailed, Ffi::GroupRecordLoadFailed),
            (
                Native::PendingCommitRecoveryFailed,
                Ffi::PendingCommitRecoveryFailed,
            ),
            (Native::RewindRestoreFailed, Ffi::RewindRestoreFailed),
            (Native::UnsupportedCiphersuite, Ffi::UnsupportedCiphersuite),
        ] {
            let ffi = Ffi::from(native);
            assert_eq!(
                std::mem::discriminant(&ffi),
                std::mem::discriminant(&expected)
            );
        }
    }

    #[test]
    fn encrypted_media_ffi_exposes_only_required_supported_versions() {
        use cgka_traits::app_components::{
            EncryptedMediaPolicyV1, EncryptedMediaPolicyV2, GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, encode_encrypted_media_policy_v1,
            encode_encrypted_media_policy_v2,
        };
        let v1 = EncryptedMediaPolicyV1::blossom_default(["https://media.example".into()], false)
            .expect("valid V1 policy");
        let v2 = EncryptedMediaPolicyV2::blossom_default(["https://media.example".into()])
            .expect("valid V2 policy");
        // App's from_policy_v1/v2 and disabled_for_profile emit these cases.
        // The unknown-id fallback has no current producer.
        for (component_id, component, media_format, data, expected) in [
            (
                GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
                "marmot.group.encrypted-media.v1",
                v1.media_format.clone(),
                encode_encrypted_media_policy_v1(&v1).expect("encode V1"),
                EncryptedMediaVersionFfi::V1,
            ),
            (
                GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
                "marmot.group.encrypted-media.v2",
                v2.media_format.clone(),
                encode_encrypted_media_policy_v2(&v2).expect("encode V2"),
                EncryptedMediaVersionFfi::V2,
            ),
        ] {
            let mut native = AppGroupEncryptedMediaComponent {
                component_id,
                component: component.into(),
                required: true,
                media_format,
                allowed_locator_kinds: vec!["blossom-v1".into()],
                default_blob_endpoints: vec![AppBlobEndpoint {
                    locator_kind: "blossom-v1".into(),
                    base_url: "https://media.example/".into(),
                }],
                data_hex: hex::encode(data),
            };
            let ffi = AppGroupEncryptedMediaComponentFfi::from(native.clone());
            assert_eq!(ffi.version, Some(expected));
            native.required = false;
            native.media_format.clear();
            native.allowed_locator_kinds.clear();
            native.default_blob_endpoints.clear();
            native.data_hex.clear();
            assert_eq!(
                AppGroupEncryptedMediaComponentFfi::from(native).version,
                None
            );
        }
    }

    #[test]
    fn failed_disband_ffi_preserves_loss_of_admin_or_membership() {
        // Pending already has a native-to-FFI chat-list owner.
        for (native, expected) in [
            (
                AppDisbandFailureReason::NoLongerAdmin,
                DisbandFailureReasonFfi::NoLongerAdmin,
            ),
            (
                AppDisbandFailureReason::NoLongerMember,
                DisbandFailureReasonFfi::NoLongerMember,
            ),
        ] {
            let ffi = DisbandRequestFfi::from(AppDisbandRequest::Failed {
                requested_at_ms: 1_700_000_000_456,
                reason: native,
            });
            assert_eq!(
                ffi,
                DisbandRequestFfi::Failed {
                    requested_at_ms: 1_700_000_000_456,
                    reason: expected
                }
            );
        }
    }

    #[test]
    fn refused_relay_ffi_flattens_each_cause_and_keeps_a_known_size() {
        use marmot_app::{GroupCommitRefusalCause, GroupCommitRefusedRelay};
        for (cause, expected_cause, expected_size) in [
            (
                GroupCommitRefusalCause::TooLarge {
                    size_class: Some(cgka_traits::EventSizeClass::From64To128Kib),
                },
                GroupCommitRefusalCauseFfi::TooLarge,
                Some(crate::EventSizeClassFfi::From64To128Kib),
            ),
            (
                GroupCommitRefusalCause::TooLarge { size_class: None },
                GroupCommitRefusalCauseFfi::TooLarge,
                None,
            ),
            (
                GroupCommitRefusalCause::Rejected,
                GroupCommitRefusalCauseFfi::Rejected,
                None,
            ),
        ] {
            assert_eq!(
                GroupCommitRefusedRelayFfi::from(GroupCommitRefusedRelay {
                    relay_url: "wss://relay.example".into(),
                    cause,
                }),
                GroupCommitRefusedRelayFfi {
                    relay_url: "wss://relay.example".into(),
                    cause: expected_cause,
                    size_class: expected_size,
                }
            );
        }
    }

    #[test]
    fn pending_commit_ffi_names_a_queued_change_and_keeps_every_relay_list() {
        use marmot_app::{
            GroupChangeOrigin, GroupCommitRefusalCause, GroupCommitRefusedRelay,
            GroupPendingCommit, GroupPendingCommitState,
        };
        let commit = |origin, intent_kind: Option<&str>| GroupPendingCommit {
            commit_id_hex: "cc".into(),
            origin,
            intent_kind: intent_kind.map(str::to_owned),
            first_attempt_at: Some(1_000),
            state: GroupPendingCommitState::Stuck,
            unconfirmed_relay_urls: vec!["wss://a.example".into()],
            owed_relay_urls: vec!["wss://b.example".into()],
            refused_relays: vec![GroupCommitRefusedRelay {
                relay_url: "wss://a.example".into(),
                cause: GroupCommitRefusalCause::Rejected,
            }],
            relay_count: 3,
        };
        let queued = GroupPendingCommitFfi::new(
            "ab".into(),
            commit(
                Some(GroupChangeOrigin::QueuedIntent {
                    intent_id_hex: "dd".into(),
                }),
                Some("update_group_data"),
            ),
        );
        assert_eq!(
            queued,
            GroupPendingCommitFfi {
                group_id_hex: "ab".into(),
                commit_id_hex: "cc".into(),
                queued_intent_id_hex: Some("dd".into()),
                intent_kind: Some("update_group_data".into()),
                first_attempt_at: Some(1_000),
                state: GroupPendingCommitStateFfi::Stuck,
                unconfirmed_relay_urls: vec!["wss://a.example".into()],
                owed_relay_urls: vec!["wss://b.example".into()],
                refused_relays: vec![GroupCommitRefusedRelayFfi {
                    relay_url: "wss://a.example".into(),
                    cause: GroupCommitRefusalCauseFfi::Rejected,
                    size_class: None,
                }],
                relay_count: 3,
            }
        );
        for (origin, kind) in [
            (Some(GroupChangeOrigin::Direct), Some("update_group_data")),
            (None, None),
        ] {
            let ffi = GroupPendingCommitFfi::new("ab".into(), commit(origin, kind));
            assert_eq!(ffi.queued_intent_id_hex, None);
            assert_eq!(ffi.intent_kind.as_deref(), kind);
        }
    }
}

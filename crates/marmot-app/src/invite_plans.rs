//! Public durable batched invite-plan view types (mdk#3516 PR 4).
//!
//! Large or relay-size-constrained invites persist their full multi-batch
//! plan in SQLite before staging batch 1 and advance strictly one confirmed
//! batch at a time. These types expose the durable plan, batch state, and
//! typed per-invitee outcomes without revealing relay URLs or raw payloads.

use cgka_traits::{EventSizeClass, OversizedArtifact, RatchetTreeInviteCustodyRecord};
use storage_sqlite::{
    StoredInvitePlan, StoredInvitePlanBatch, StoredInvitePlanHoldReason, StoredInvitePlanInFlight,
    StoredInvitePlanInFlightState, StoredInvitePlanMember, StoredInvitePlanMemberFailure,
    StoredInvitePlanMemberStatus, StoredInvitePlanSource, StoredInvitePlanStatus,
    StoredInviteTreeMode,
};

/// Where a durable invite plan originated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppInvitePlanSource {
    Invite,
    FoundingCreate,
}

impl From<StoredInvitePlanSource> for AppInvitePlanSource {
    fn from(value: StoredInvitePlanSource) -> Self {
        match value {
            StoredInvitePlanSource::Invite => Self::Invite,
            StoredInvitePlanSource::FoundingCreate => Self::FoundingCreate,
        }
    }
}

/// How an invite batch or member delivers its ratchet tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppInviteTreeMode {
    Inline,
    Reference,
}

impl From<StoredInviteTreeMode> for AppInviteTreeMode {
    fn from(value: StoredInviteTreeMode) -> Self {
        match value {
            StoredInviteTreeMode::Inline => Self::Inline,
            StoredInviteTreeMode::Reference => Self::Reference,
        }
    }
}

/// Lifecycle state of one durable invite plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppInvitePlanStatus {
    Active,
    Completed,
    CompletedWithFailures,
    Failed,
}

impl From<StoredInvitePlanStatus> for AppInvitePlanStatus {
    fn from(value: StoredInvitePlanStatus) -> Self {
        match value {
            StoredInvitePlanStatus::Active => Self::Active,
            StoredInvitePlanStatus::Completed => Self::Completed,
            StoredInvitePlanStatus::CompletedWithFailures => Self::CompletedWithFailures,
            StoredInvitePlanStatus::Failed => Self::Failed,
        }
    }
}

/// Admission-gate reason pausing an active invite plan while waiting for acknowledgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppInvitePlanHoldReason {
    GroupCommitUndelivered,
    GroupCatchingUp,
}

impl From<StoredInvitePlanHoldReason> for AppInvitePlanHoldReason {
    fn from(value: StoredInvitePlanHoldReason) -> Self {
        match value {
            StoredInvitePlanHoldReason::GroupCommitUndelivered => Self::GroupCommitUndelivered,
            StoredInvitePlanHoldReason::GroupCatchingUp => Self::GroupCatchingUp,
        }
    }
}

/// Phase of a currently staged or publishing batch within a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppInvitePlanInFlightState {
    Staging,
    Publishing,
}

impl From<StoredInvitePlanInFlightState> for AppInvitePlanInFlightState {
    fn from(value: StoredInvitePlanInFlightState) -> Self {
        match value {
            StoredInvitePlanInFlightState::Staging => Self::Staging,
            StoredInvitePlanInFlightState::Publishing => Self::Publishing,
        }
    }
}

/// One queued batch of invitees in a durable invite plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInvitePlanBatch {
    pub members: Vec<String>,
    pub tree_mode: AppInviteTreeMode,
}

impl From<StoredInvitePlanBatch> for AppInvitePlanBatch {
    fn from(value: StoredInvitePlanBatch) -> Self {
        Self {
            members: value.members,
            tree_mode: value.tree_mode.into(),
        }
    }
}

/// An in-flight batch between staging and confirmation/rollback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInvitePlanInFlight {
    pub batch_seq: u64,
    pub state: AppInvitePlanInFlightState,
    pub tree_mode: AppInviteTreeMode,
    pub commit_id_hex: Option<String>,
    pub members: Vec<String>,
    pub initial_admins: Vec<String>,
}

impl From<StoredInvitePlanInFlight> for AppInvitePlanInFlight {
    fn from(value: StoredInvitePlanInFlight) -> Self {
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

/// Typed per-invitee failure recorded on an invite plan member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppInvitePlanMemberFailure {
    MissingKeyPackage,
    ObsoleteKeyPackage,
    InvalidKeyPackage,
    IncompatibleKeyPackage,
    MissingInboxRoute,
    DirectoryLookupIncomplete,
    EventTooLarge {
        artifact: OversizedArtifact,
        size_class: EventSizeClass,
    },
    NotGroupAdmin,
    GroupTerminal,
    GroupUnavailable,
    NoUsableRelay,
    StageFailed,
    MissingRequiredCapabilities,
    BlobUploadFailed,
}

impl From<StoredInvitePlanMemberFailure> for AppInvitePlanMemberFailure {
    fn from(value: StoredInvitePlanMemberFailure) -> Self {
        match value {
            StoredInvitePlanMemberFailure::MissingKeyPackage => Self::MissingKeyPackage,
            StoredInvitePlanMemberFailure::ObsoleteKeyPackage => Self::ObsoleteKeyPackage,
            StoredInvitePlanMemberFailure::InvalidKeyPackage => Self::InvalidKeyPackage,
            StoredInvitePlanMemberFailure::IncompatibleKeyPackage => Self::IncompatibleKeyPackage,
            StoredInvitePlanMemberFailure::MissingInboxRoute => Self::MissingInboxRoute,
            StoredInvitePlanMemberFailure::DirectoryLookupIncomplete => {
                Self::DirectoryLookupIncomplete
            }
            StoredInvitePlanMemberFailure::EventTooLarge {
                artifact,
                size_class,
            } => Self::EventTooLarge {
                artifact,
                size_class,
            },
            StoredInvitePlanMemberFailure::NotGroupAdmin => Self::NotGroupAdmin,
            StoredInvitePlanMemberFailure::GroupTerminal => Self::GroupTerminal,
            StoredInvitePlanMemberFailure::GroupUnavailable => Self::GroupUnavailable,
            StoredInvitePlanMemberFailure::NoUsableRelay => Self::NoUsableRelay,
            StoredInvitePlanMemberFailure::StageFailed => Self::StageFailed,
            StoredInvitePlanMemberFailure::MissingRequiredCapabilities => {
                Self::MissingRequiredCapabilities
            }
            StoredInvitePlanMemberFailure::BlobUploadFailed => Self::BlobUploadFailed,
        }
    }
}

/// Durable outcome/status of one requested invitee within a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppInvitePlanMemberStatus {
    Pending,
    InFlight,
    Confirmed { commit_id_hex: String },
    AlreadyMember,
    Failed(AppInvitePlanMemberFailure),
}

impl From<StoredInvitePlanMemberStatus> for AppInvitePlanMemberStatus {
    fn from(value: StoredInvitePlanMemberStatus) -> Self {
        match value {
            StoredInvitePlanMemberStatus::Pending => Self::Pending,
            StoredInvitePlanMemberStatus::InFlight => Self::InFlight,
            StoredInvitePlanMemberStatus::Confirmed { commit_id_hex } => {
                Self::Confirmed { commit_id_hex }
            }
            StoredInvitePlanMemberStatus::AlreadyMember => Self::AlreadyMember,
            StoredInvitePlanMemberStatus::Failed(failure) => Self::Failed(failure.into()),
        }
    }
}

/// One invitee's entry within [`AppInvitePlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInvitePlanMember {
    pub position: u32,
    pub account_id_hex: String,
    pub initial_admin: bool,
    pub tree_mode: AppInviteTreeMode,
    pub status: AppInvitePlanMemberStatus,
    pub updated_at_ms: u64,
}

impl From<StoredInvitePlanMember> for AppInvitePlanMember {
    fn from(value: StoredInvitePlanMember) -> Self {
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

/// Durable multi-batch invite plan read from SQLite.
///
/// Hosts inspect [`Self::plan_id`] and [`Self::members`] to track per-invitee
/// results and correlate confirmed commit ids in `SendSummary::message_ids`
/// with [`AppInvitePlanMemberStatus::Confirmed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInvitePlan {
    pub plan_id: String,
    pub group_id_hex: String,
    pub source: AppInvitePlanSource,
    pub status: AppInvitePlanStatus,
    pub held_reason: Option<AppInvitePlanHoldReason>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub next_attempt_at_ms: u64,
    pub retry_attempts: u32,
    pub directory_incomplete_attempts: u32,
    pub next_batch_seq: u64,
    pub in_flight: Option<AppInvitePlanInFlight>,
    pub pending_batches: Vec<AppInvitePlanBatch>,
    pub terminal_failure_kind: Option<String>,
    pub members: Vec<AppInvitePlanMember>,
}

impl From<StoredInvitePlan> for AppInvitePlan {
    fn from(value: StoredInvitePlan) -> Self {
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
            pending_batches: value.pending_batches.into_iter().map(Into::into).collect(),
            terminal_failure_kind: value.terminal_failure_kind,
            members: value.members.into_iter().map(Into::into).collect(),
        }
    }
}

/// Additive outcome returned by `invite_members_with_plan` combining the
/// ordinary `GroupMemberResult<SendSummary>` with any durable multi-batch or
/// queued [`AppInvitePlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInviteMembersOutcome {
    pub result: crate::GroupMemberResult<crate::SendSummary>,
    /// Present whenever the invite created a durable multi-batch or queued
    /// invite plan; `None` on the zero-overhead single-Commit fast path.
    pub plan: Option<AppInvitePlan>,
}

/// Durable per-invitee sender-side expiration observation (`R12`, `#3516` PR 5):
/// recorded once an external ratchet-tree delivery's `available_until` deadline
/// passes without MLS-authenticated Commit or application completion evidence
/// from that invited leaf on the canonical branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppExpiredInvitation {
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

impl From<RatchetTreeInviteCustodyRecord> for AppExpiredInvitation {
    fn from(value: RatchetTreeInviteCustodyRecord) -> Self {
        Self {
            custody_id: value.custody_id,
            group_id_hex: hex::encode(value.group_id.as_slice()),
            invitee_account_id_hex: hex::encode(&value.invitee_identity),
            key_package_event_id_hex: hex::encode(value.key_package_event_id.as_slice()),
            commit_id_hex: value.commit_id.map(|id| hex::encode(id.as_slice())),
            target_epoch: value.target_epoch.0,
            leaf_index: value.leaf_index,
            is_own_device: value.is_own_device,
            released_at: value.released_at,
            available_until: value.available_until,
            observed_at: value.observed_at,
        }
    }
}

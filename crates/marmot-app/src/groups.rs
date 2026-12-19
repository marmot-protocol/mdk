use std::collections::HashMap;

use cgka_traits::app_components::{
    AGENT_TEXT_STREAM_QUIC_COMPONENT, AGENT_TEXT_STREAM_QUIC_COMPONENT_ID, AppComponentData,
    BlobStoreEndpointV1, BlobStoreEndpointV2, EncryptedMediaPolicyV1, EncryptedMediaPolicyV2,
    GROUP_ADMIN_POLICY_COMPONENT, GROUP_ADMIN_POLICY_COMPONENT_ID, GROUP_AVATAR_URL_COMPONENT,
    GROUP_AVATAR_URL_COMPONENT_ID, GROUP_BLOSSOM_IMAGE_COMPONENT, GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V1_COMPONENT, GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V2_COMPONENT, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    GROUP_MESSAGE_RETENTION_COMPONENT, GROUP_MESSAGE_RETENTION_COMPONENT_ID,
    GROUP_PROFILE_COMPONENT, GROUP_PROFILE_COMPONENT_ID, GroupAvatarUrlV1, GroupProfileV1,
    NOSTR_ROUTING_COMPONENT, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1,
    decode_encrypted_media_policy_v1, decode_encrypted_media_policy_v2, decode_group_avatar_url_v1,
    decode_group_profile_v1, decode_nostr_routing_v1, decode_quic_varint, encode_component_vectors,
    encode_encrypted_media_policy_v1, encode_encrypted_media_policy_v2, encode_group_avatar_url_v1,
    encode_nostr_routing_v1, encode_quic_varint,
};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent as MarmotInnerEvent};
use cgka_traits::engine::{GroupEvent, GroupHydrationQuarantineReason};
use cgka_traits::group::{Group, ProtocolProfile};
use cgka_traits::{GroupId, MemberId, TransportEndpoint, TransportGroupSubscription};
use marmot_session::CanonicalizationPolicy;
use serde::{Deserialize, Serialize};

use crate::media::{EncryptedMediaVersion, media_imeta_tags_preserve_message};
use crate::{AccountState, AppError, ReceivedMessage, SelfMembership, SendSummary, SyncSummary};

/// Operational backstop for malformed or permanently unsettled routing
/// histories. Normal stable pruning is much tighter because it follows the
/// protocol's retained-epoch windows.
const MAX_PRIOR_NOSTR_ROUTES: usize = 32;

/// Maximum number of group rosters returned by one local membership read.
///
/// Host chat-list consumers should page larger accounts rather than issuing
/// one worker command per group. Keeping the page bounded also prevents an
/// untrusted host input from monopolizing the per-account worker.
pub const MAX_GROUP_MEMBER_IDS_PAGE_SIZE: usize = 100;

/// Initial group-image input for encrypted-Blossom-first creation.
///
/// The host owns discovery and download. MDK receives the decoded image bytes,
/// prefers encrypting and uploading them to Blossom, and uses `source_url`
/// only as a negotiated fallback when a founding member does not advertise the
/// encrypted Blossom image component.
#[derive(Clone, PartialEq, Eq)]
pub struct AppInitialGroupImage {
    pub plaintext: Vec<u8>,
    pub media_type: String,
    pub source_url: Option<String>,
    pub dim: Option<String>,
    pub thumbhash: Option<String>,
}

/// Host-visible lifecycle for an opaque, SQLCipher-backed founding-image
/// artifact. Upload retries reuse the same encrypted bytes and content hash.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppPreparedGroupImageUploadState {
    Staged,
    /// An ephemeral worker state. A restart exposes the durable staged or
    /// failed state again so the exact same upload can be retried.
    Uploading,
    Uploaded,
    Failed,
    Consumed,
}

/// Sanitized status for a prepared founding-image artifact. The component,
/// ciphertext, image keys, upload key, and content hash never cross this API.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppPreparedGroupImageUpload {
    pub upload_id: String,
    pub state: AppPreparedGroupImageUploadState,
    pub attempt_count: u32,
    pub last_error_kind: Option<String>,
    pub group_id_hex: Option<String>,
}

impl std::fmt::Debug for AppPreparedGroupImageUpload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppPreparedGroupImageUpload")
            .field("upload_id", &self.upload_id)
            .field("state", &self.state)
            .field("attempt_count", &self.attempt_count)
            .field("last_error_kind", &self.last_error_kind)
            .field("has_group_id", &self.group_id_hex.is_some())
            .finish()
    }
}

impl std::fmt::Debug for AppInitialGroupImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppInitialGroupImage")
            .field("plaintext_len", &self.plaintext.len())
            .field("media_type", &self.media_type)
            .field("has_source_url", &self.source_url.is_some())
            .field("dim", &self.dim)
            .field("thumbhash", &self.thumbhash)
            .finish()
    }
}

/// Forward-compatible options for creating a group.
///
/// A zero retention value preserves the historical disabled-retention
/// behavior and does not make message retention a founding capability
/// requirement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppCreateGroupOptions {
    pub member_resolution: nostr_directory::MemberResolutionPolicy,
    /// Initial group routing relays. Omitted uses the app configuration.
    pub relays: Option<Vec<String>>,
    pub description: String,
    /// Invited account references granted admin in the founding group state.
    /// Accepts local aliases and public-key references. The creator remains an
    /// admin and may be listed redundantly; an empty list keeps creator-only rights.
    pub initial_admins: Vec<String>,
    pub initial_image: Option<AppInitialGroupImage>,
    pub disappearing_message_secs: u64,
}

/// Founding options for a new canonical direct conversation.
///
/// They apply only when a start creates the group. Reuse and retry return the
/// existing canonical group with its founding duration and roles, even when
/// the retry proposes a different duration. Zero keeps disappearing messages
/// disabled and adds no founding capability requirement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectConversationOptions {
    /// Disappearing-message retention written into the founding MLS state
    /// and Welcome; 0 disables it.
    pub disappearing_message_secs: u64,
}

/// A group invite still pending the local device's confirmation decision
/// (`pending_confirmation && !archived` in the account projection). Carries
/// only what an invite policy needs to accept or decline; returned by
/// [`crate::MarmotApp::pending_group_invites`] (mdk#1380).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingGroupInvite {
    pub group_id: GroupId,
    /// Account id of the welcomer who authenticated the invite, when known.
    pub welcomer: Option<MemberId>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupRecord {
    pub group_id_hex: String,
    /// Compatibility profile for all profile-gated behavior in this group.
    #[serde(default)]
    pub protocol_profile: AppProtocolProfile,
    pub endpoint: String,
    pub nostr_routing: AppGroupNostrRoutingComponent,
    /// Highest epoch observed while the current routing address was active.
    /// Kept separately so a rollback can retain the losing branch address for
    /// its real epoch range instead of inferring from the new canonical tip.
    #[serde(default)]
    pub nostr_routing_last_epoch: u64,
    /// Older authenticated routing addresses that still overlap at least one
    /// retained-history window. These are local delivery history, not part of
    /// the current signed component.
    #[serde(default)]
    pub prior_nostr_routes: Vec<AppPriorNostrRoute>,
    pub profile: AppGroupProfileComponent,
    pub image: AppGroupImageComponent,
    /// URL-based group avatar, used when no valid encrypted `image` is available.
    /// When both sources are present, encrypted group image material wins.
    #[serde(default)]
    pub avatar_url: AppGroupAvatarUrlComponent,
    pub admin_policy: AppGroupAdminPolicyComponent,
    #[serde(default)]
    pub message_retention: AppGroupMessageRetentionComponent,
    #[serde(default)]
    pub encrypted_media: AppGroupEncryptedMediaComponent,
    /// Optional GroupContext components this client does not project into typed
    /// fields. Preserved byte-for-byte across unrelated group updates.
    #[serde(default)]
    pub unknown_components: Vec<AppGroupOpaqueComponent>,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub pending_confirmation: bool,
    /// Number of member accounts in the locally observed MLS roster; an
    /// account with several devices in the group counts once. `None` only for
    /// legacy projections that have not yet been hydrated by an upgraded runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_count: Option<u64>,
    /// Hex account ids when this group is currently a Direct conversation
    /// (empty name, two member accounts). Persisted as the peer-keyed reuse index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_member_ids_hex: Option<Vec<String>>,
    /// Current authoritative two-account roster, including explicitly named groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presentation_member_ids_hex: Option<Vec<String>>,
    /// Whether the local account is still a member of this group, and if not,
    /// whether it left voluntarily (`Left`) or was removed (`Removed`).
    #[serde(default)]
    pub self_membership: SelfMembership,
    /// When the local account asked to leave this group, if a durable leave
    /// request is still outstanding.
    ///
    /// Derived from the engine-owned `cgka_leave_requests` table when the record
    /// is read; not part of the stored `account_groups` projection. MLS
    /// SelfRemove proposals are epoch-bound while the product intent is not, so
    /// the engine keeps re-proposing until a commit removes the local member.
    ///
    /// Orthogonal to [`Self::self_membership`]: that field records the locally
    /// classified departure (`Left` is written as soon as the proposal
    /// publishes, before anyone commits it), while this one tracks whether the
    /// request has resolved. Both can be set at once, and this is the only
    /// durable evidence of the intent when a publish failed — so it is also the
    /// only way a cold launch can rediscover it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leave_requested_at_ms: Option<u64>,
    /// The outstanding leave is blocked: the selected branch makes this
    /// account the group's last active admin, so nothing it sends can finish
    /// the leave, and only a user Cancel (`cancel_leave`) clears it (mdk#3014).
    /// Derived with `leave_requested_at_ms` from the same engine row, and only
    /// ever true while that is `Some`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub leave_blocked: bool,
    /// Whether ordinary outbound work is gated by a local request or an
    /// authenticated inbound disband candidate awaiting convergence.
    #[serde(default)]
    pub disbanding: bool,
    /// Local disband request outcome, when this account initiated the action.
    /// `disbanding` can be true with no request when another admin authored the
    /// candidate being settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disband_request: Option<AppDisbandRequest>,
    /// Durable terminal projection used by group-state subscribers after the
    /// request row has been cleared.
    #[serde(default)]
    pub disbanded: bool,
    /// Durable terminal projection for a predecessor group settled into MLS
    /// `ReInit` (`Reinitialized`).
    #[serde(default)]
    pub reinitialized: bool,
    /// For a reinitialized group whose successor has not joined on this
    /// device: the successor's group id, as the `ReInit` Commit named it.
    /// `None` otherwise. Once the successor joins, this group leaves group
    /// lists and [`crate::MarmotApp::group`] given this id returns the
    /// successor's record instead. Derived from the engine's `ReInit`
    /// tombstone when the record is read; not part of the stored projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_group_id_hex: Option<String>,
    /// Where that successor stands, whenever `successor_group_id_hex` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_status: Option<AppReInitSuccessorStatus>,
    /// The engine has frozen this local group copy because it cannot safely
    /// select canonical state from retained material. Sending and applying
    /// group traffic remain blocked until a verified repair replaces it.
    #[serde(default)]
    pub unrecoverable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcomer_account_id_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_welcome_message_id_hex: Option<String>,
}

/// What turning on `marmot.group.account-devices.v1` in a group waits on,
/// told to each member as the app-components disclosure rule allows: every
/// member gets the group's reason, a member whose own account holds it back
/// learns that, and only an active admin learns which accounts hold it back.
/// Nobody learns which of an account's devices, or how many.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppAccountDevicesReadiness {
    /// The group's reason, the same whoever asks.
    pub activation: AppAccountDevicesActivation,
    /// Why this account's own devices hold activation back, when they do, so
    /// the user can update or replace them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_account: Option<AppAccountDevicesBlock>,
    /// Each account that holds activation back, with one reason, so an admin
    /// knows whom to ask. Empty unless this account is an active admin.
    #[serde(default)]
    pub blocking_accounts: Vec<AppAccountDevicesBlocker>,
}

/// One account that holds account-devices activation back.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppAccountDevicesBlocker {
    pub account_id_hex: String,
    pub block: AppAccountDevicesBlock,
}

/// Why one account's devices hold account-devices activation back: the first
/// of these that applies to the account.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppAccountDevicesBlock {
    /// A device of the account runs a client that does not support it yet.
    NeedsUpdate,
    /// A device's leaf carries data under the component's id, which only a
    /// replaced leaf clears.
    NeedsReplacement,
    /// The account has more devices in the group than the limit.
    DeviceLimitExceeded,
}

impl AppAccountDevicesBlock {
    /// The per-account form of an engine leaf reason; `None` for the reasons
    /// that are about the group, not an account.
    pub(crate) fn from_refusal(
        refusal: cgka_traits::error::AccountDevicesActivationRefusal,
    ) -> Option<Self> {
        use cgka_traits::error::AccountDevicesActivationRefusal as Refusal;
        match refusal {
            Refusal::UnsupportedLeaves => Some(Self::NeedsUpdate),
            Refusal::LeafCarriesData => Some(Self::NeedsReplacement),
            Refusal::LeafLimitExceeded => Some(Self::DeviceLimitExceeded),
            Refusal::NotAdmin | Refusal::AlreadyRequired | Refusal::LegacyProfile => None,
        }
    }
}

/// What a member may be told about the accounts that hold an activation
/// back (app-components "Telling users what activation waits on"): its own
/// account's reason when its account is one of them, and every blocking
/// account only when it is an active admin.
pub(crate) fn disclosed_blockers<T: Copy>(
    blockers: Vec<(cgka_traits::MemberId, T)>,
    own: &cgka_traits::MemberId,
    is_admin: bool,
) -> (Option<T>, Vec<(cgka_traits::MemberId, T)>) {
    let own_account = blockers
        .iter()
        .find(|(account, _)| account == own)
        .map(|(_, reason)| *reason);
    (own_account, if is_admin { blockers } else { Vec::new() })
}

/// Whether this device can turn on `marmot.group.account-devices.v1` in a
/// group now, so its own devices can later add and remove each other there
/// without an admin. A host asks before offering the action, or to show any
/// member what the group waits on. Every answer is a fact about the whole
/// group: it never says which members or devices hold it back.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppAccountDevicesActivation {
    /// This device's account is an admin and every device in the group is
    /// ready.
    Eligible,
    /// Every device in the group is ready, and only an admin can turn it on.
    /// A group that something else holds back gives that reason instead,
    /// whoever asks.
    NotAdmin,
    /// The group already has it, for good.
    AlreadyEnabled,
    /// The group predates the current protocol profile and never gets it.
    LegacyGroup,
    /// At least one device in the group runs a client that does not support
    /// it yet.
    MembersNeedUpdate,
    /// At least one device's leaf carries data under the component's id,
    /// which another client wrote before activation. A client update does not
    /// clear it: that device has to replace its leaf without the data, or
    /// leave and be added again.
    DevicesNeedReplacement,
    /// At least one account has more devices in the group than the limit.
    DeviceLimitExceeded,
}

impl From<Option<cgka_traits::error::AccountDevicesActivationRefusal>>
    for AppAccountDevicesActivation
{
    fn from(refusal: Option<cgka_traits::error::AccountDevicesActivationRefusal>) -> Self {
        use cgka_traits::error::AccountDevicesActivationRefusal as Refusal;
        match refusal {
            None => Self::Eligible,
            Some(Refusal::NotAdmin) => Self::NotAdmin,
            Some(Refusal::AlreadyRequired) => Self::AlreadyEnabled,
            Some(Refusal::LegacyProfile) => Self::LegacyGroup,
            Some(Refusal::UnsupportedLeaves) => Self::MembersNeedUpdate,
            Some(Refusal::LeafCarriesData) => Self::DevicesNeedReplacement,
            Some(Refusal::LeafLimitExceeded) => Self::DeviceLimitExceeded,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppProtocolProfile {
    #[default]
    Legacy,
    Current,
}

impl From<ProtocolProfile> for AppProtocolProfile {
    fn from(value: ProtocolProfile) -> Self {
        match value {
            ProtocolProfile::Legacy => Self::Legacy,
            ProtocolProfile::Current => Self::Current,
        }
    }
}

/// One member account of a group. An account with several devices in the
/// group has one leaf per device but still one record here.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupMemberRecord {
    pub member_id_hex: String,
    pub account: Option<String>,
    pub local: bool,
    /// How many of this account's devices (current leaves) are in the group.
    #[serde(default = "one_device")]
    pub device_count: u32,
}

fn one_device() -> u32 {
    1
}

/// Group the engine's per-leaf roster by account, in first-leaf order, with
/// each account's leaf count (spec `foundation/identity.md`, "Devices").
/// Every projection a host sees counts and lists these accounts, never leaves.
pub(crate) fn member_accounts(members: &[cgka_traits::group::Member]) -> Vec<(MemberId, u32)> {
    let mut accounts: Vec<(MemberId, u32)> = Vec::with_capacity(members.len());
    let mut positions: HashMap<&MemberId, usize> = HashMap::with_capacity(members.len());
    for member in members {
        match positions.entry(&member.id) {
            std::collections::hash_map::Entry::Occupied(position) => {
                let devices = &mut accounts[*position.get()].1;
                *devices = devices.saturating_add(1);
            }
            std::collections::hash_map::Entry::Vacant(position) => {
                position.insert(accounts.len());
                accounts.push((member.id.clone(), 1));
            }
        }
    }
    accounts
}

/// Number of distinct member accounts in a per-leaf roster.
pub(crate) fn member_account_count(members: &[cgka_traits::group::Member]) -> usize {
    members
        .iter()
        .map(|member| &member.id)
        .collect::<std::collections::HashSet<_>>()
        .len()
}

/// Lightweight local roster projection for one group.
///
/// This deliberately contains identifiers only: profile/display-name
/// enrichment remains on the group-detail path. Admin identifiers come from
/// the durable admin-policy component so recipient-selection screens can
/// decide add-to-group eligibility without a per-group roster read.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupMemberIds {
    pub group_id_hex: String,
    pub member_ids_hex: Vec<String>,
    pub admin_ids_hex: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupMlsState {
    pub group_id_hex: String,
    pub protocol_profile: AppProtocolProfile,
    pub lifecycle_state: AppGroupLifecycleState,
    pub epoch: u64,
    /// Active MLS ciphersuite id for the group (for example `0x0001` or
    /// `0x0020`). Zero when live MLS state was deleted without recording a
    /// prior ciphersuite (for example a disbanded tombstone).
    #[serde(default)]
    pub ciphersuite: u16,
    /// Derived encryption classification for the group's active MLS
    /// ciphersuite, using the engine's suite table. `Unavailable` for terminal
    /// records (removed, disbanded, or reinitialized) or when no live,
    /// recognized MLS ciphersuite is present.
    #[serde(default)]
    pub encryption_status: AppGroupEncryptionStatus,
    /// Number of member accounts. An account with several devices in the
    /// group counts once.
    pub member_count: usize,
    /// Number of MLS leaves currently in the group (one per device, so a
    /// multi-device account contributes more than one leaf).
    #[serde(default)]
    pub leaf_count: u32,
    #[serde(default)]
    pub unrecoverable: bool,
    /// Convergence stopped retrying a batch that kept failing (mdk#2684).
    /// The group waits for new input from another member or an explicit
    /// `retry_group_convergence`; sends stay queued meanwhile. Unlike
    /// `unrecoverable`, nothing is lost and a retry can clear it.
    #[serde(default)]
    pub convergence_parked: bool,
    pub required_app_components: Vec<u16>,
    pub disbanding_enabled: bool,
    /// True while all ordinary outbound group work, including application
    /// messages, is blocked pending terminal convergence.
    #[serde(default)]
    pub disbanding: bool,
    /// Some account's devices do not support disbanding yet, so it cannot be
    /// turned on. Every member sees this.
    #[serde(default)]
    pub has_disbanding_blockers: bool,
    /// This account's own devices are among them, so updating them helps.
    #[serde(default)]
    pub own_account_blocks_disbanding: bool,
    /// The accounts whose devices do not support disbanding yet, so an admin
    /// knows whom to ask. Empty unless this account is an active admin.
    #[serde(default)]
    pub disbanding_blockers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disband_request: Option<AppDisbandRequest>,
}

/// Session-consistent group record, members, and MLS state captured in one live read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppGroupRosterSession {
    pub group_record: AppGroupRecord,
    pub members: Vec<AppGroupMemberRecord>,
    pub mls_state: AppGroupMlsState,
}

/// One conversation-loading view captured from a single account-worker read.
///
/// `group`, `members`, and `mls_state` come from the same live-session or
/// startup-snapshot frontier. The worker does not yield or re-enter its queue
/// while capturing those three projections. `display_names` is optional
/// directory-cache enrichment loaded in one synchronous batch after that
/// authoritative snapshot; it does not participate in group-management
/// decisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppGroupConversationSnapshot {
    pub my_account_id_hex: String,
    pub group: AppGroupRecord,
    pub members: Vec<AppGroupMemberRecord>,
    pub mls_state: AppGroupMlsState,
    pub display_names: HashMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupRosterMember {
    pub member_id_hex: String,
    pub account: Option<String>,
    pub local: bool,
    pub is_admin: bool,
    pub is_self: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// How many of this account's devices (current leaves) are in the group.
    #[serde(default = "one_device")]
    pub device_count: u32,
}

/// Lightweight membership projection for roster screens and change detection.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupRoster {
    pub group_id_hex: String,
    pub members: Vec<AppGroupRosterMember>,
    pub epoch: u64,
    /// Monotonic change token for MLS roster state plus caller membership.
    /// Non-roster MLS commits may bump this revision; directory-only
    /// display-name changes do not.
    pub roster_revision: u64,
    pub self_membership: SelfMembership,
    /// Number of member accounts, one per entry in `members`.
    pub member_count: usize,
    pub lifecycle_state: AppGroupLifecycleState,
}

pub(crate) fn app_group_roster_from_session(
    session: AppGroupRosterSession,
    my_account_id_hex: &str,
    display_names: std::collections::HashMap<String, String>,
) -> AppGroupRoster {
    use std::collections::HashSet;

    let AppGroupRosterSession {
        group_record,
        members,
        mls_state,
    } = session;
    let admin_ids: HashSet<String> = group_record.admin_policy.admins.iter().cloned().collect();
    let members = members
        .into_iter()
        .map(|member| {
            let member_id_hex = member.member_id_hex.clone();
            AppGroupRosterMember {
                member_id_hex,
                account: member.account,
                local: member.local,
                is_admin: admin_ids.contains(&member.member_id_hex),
                is_self: member.member_id_hex == my_account_id_hex,
                display_name: display_names.get(&member.member_id_hex).cloned(),
                device_count: member.device_count,
            }
        })
        .collect();
    let epoch = mls_state.epoch;
    let membership_revision = match group_record.self_membership {
        SelfMembership::Member => 0,
        SelfMembership::Left => 1,
        SelfMembership::Removed => 2,
        SelfMembership::DeviceRemoved => 3,
    };
    AppGroupRoster {
        group_id_hex: group_record.group_id_hex,
        members,
        epoch,
        roster_revision: epoch.saturating_mul(4).saturating_add(membership_revision),
        self_membership: group_record.self_membership,
        member_count: mls_state.member_count,
        lifecycle_state: mls_state.lifecycle_state,
    }
}

/// How long a reinitialized group waits for its successor before it reads as
/// [`AppReInitSuccessorStatus::NotReceived`]. The spec asks for a "short
/// timeout" (`features/group-reinit.md`). A day is short beside the 84-day
/// abandonment deadline, and long enough that a creator whose Phase 2 waits
/// on a backgrounded or offline device does not trigger a notice whose
/// dismissal would then refuse the late Welcome for good.
pub const REINIT_SUCCESSOR_NOTICE_DELAY_SECS: u64 = 24 * 60 * 60;

/// Where a reinitialized group's successor stands on this device, while it
/// has not joined (`features/group-reinit.md`, "successor group not
/// received").
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppReInitSuccessorStatus {
    /// The successor may still arrive.
    Awaiting,
    /// The successor did not arrive: [`REINIT_SUCCESSOR_NOTICE_DELAY_SECS`]
    /// passed since the group was reinitialized, or it can no longer arrive
    /// (its offer lapsed or the abandonment deadline passed). Show the
    /// "successor group not received" notice and offer to dismiss it.
    NotReceived,
    /// The user dismissed the notice. The successor can no longer be joined;
    /// an ordinary invitation can bring the account back.
    Dismissed,
}

impl AppReInitSuccessorStatus {
    fn of(wait: &storage_sqlite::StoredReInitSuccessorWait, now_secs: u64) -> Self {
        let notice_at = wait
            .settled_at
            .saturating_add(REINIT_SUCCESSOR_NOTICE_DELAY_SECS)
            .min(wait.abandonment_deadline);
        if wait.dismissed {
            Self::Dismissed
        } else if wait.resumption_psk_erased || now_secs >= notice_at {
            Self::NotReceived
        } else {
            Self::Awaiting
        }
    }
}

/// Derived encryption classification for a group's active MLS ciphersuite.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppGroupEncryptionStatus {
    /// Terminal record (removed, disbanded, or reinitialized) or no live,
    /// recognized MLS ciphersuite is present.
    #[default]
    Unavailable,
    /// Active group operating on a classical MLS ciphersuite.
    Classical,
    /// Active group operating on a post-quantum MLS ciphersuite.
    PostQuantum,
}

impl AppGroupEncryptionStatus {
    /// Classify a live, non-terminal MLS ciphersuite id using the engine's
    /// suite table. Fails closed to [`Self::Unavailable`] for zero or any
    /// suite this build does not classify as classical default or post-quantum.
    pub(crate) fn from_live_ciphersuite(ciphersuite: u16) -> Self {
        if marmot_session::is_post_quantum_ciphersuite_id(ciphersuite) {
            Self::PostQuantum
        } else if ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID {
            Self::Classical
        } else {
            Self::Unavailable
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppGroupLifecycleState {
    #[default]
    Stable,
    PendingPublish,
    Merging,
    Recovering,
    Unrecoverable,
    Disbanded,
    Reinitialized,
}

impl From<cgka_traits::GroupLifecycleState> for AppGroupLifecycleState {
    fn from(value: cgka_traits::GroupLifecycleState) -> Self {
        match value {
            cgka_traits::GroupLifecycleState::Stable => Self::Stable,
            cgka_traits::GroupLifecycleState::PendingPublish => Self::PendingPublish,
            cgka_traits::GroupLifecycleState::Merging => Self::Merging,
            cgka_traits::GroupLifecycleState::Recovering => Self::Recovering,
            cgka_traits::GroupLifecycleState::Unrecoverable => Self::Unrecoverable,
            cgka_traits::GroupLifecycleState::Disbanded => Self::Disbanded,
            cgka_traits::GroupLifecycleState::Reinitialized => Self::Reinitialized,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppDisbandFailureReason {
    NoLongerAdmin,
    NoLongerMember,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppDisbandRequest {
    Pending {
        requested_at_ms: u64,
    },
    Failed {
        requested_at_ms: u64,
        reason: AppDisbandFailureReason,
    },
}

impl From<cgka_traits::DisbandRequest> for AppDisbandRequest {
    fn from(value: cgka_traits::DisbandRequest) -> Self {
        match value.status {
            cgka_traits::DisbandRequestStatus::Pending => Self::Pending {
                requested_at_ms: value.requested_at_ms,
            },
            cgka_traits::DisbandRequestStatus::Failed(reason) => Self::Failed {
                requested_at_ms: value.requested_at_ms,
                reason: match reason {
                    cgka_traits::DisbandFailureReason::NoLongerAdmin => {
                        AppDisbandFailureReason::NoLongerAdmin
                    }
                    cgka_traits::DisbandFailureReason::NoLongerMember => {
                        AppDisbandFailureReason::NoLongerMember
                    }
                },
            },
        }
    }
}

pub use storage_sqlite::{
    GroupSystemEventProjection as AppGroupSystemEvent, GroupSystemEventProvenance,
    group_system_event_from_message,
};

/// Coarse, app-facing classification of why a stored group failed session-open
/// hydration and was quarantined (mdk#151 / #417). Mirrors
/// [`cgka_traits::engine::GroupHydrationQuarantineReason`] one-to-one so app
/// clients can render per-reason recovery guidance without depending on the
/// engine crate. The categories are deliberately coarse and privacy-safe — they
/// carry no group/member ids, payloads, or key material.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum AppGroupHydrationQuarantineReason {
    /// OpenMLS returned an error while loading the stored group state or while
    /// persisting mandatory runtime-configuration normalization after the
    /// loaded group passed validation.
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
    /// A read of past group state could not restore the live group, which
    /// sits on that past state, in session or at account open. A retry or
    /// re-join cannot clear it, and the next account open restores the live
    /// state.
    RewindRestoreFailed,
    /// Stored group uses an MLS ciphersuite not enabled in this runtime's
    /// supported ciphersuites; reopening with that suite configured and
    /// re-hydrating recovers the group.
    UnsupportedCiphersuite,
}

impl From<GroupHydrationQuarantineReason> for AppGroupHydrationQuarantineReason {
    fn from(reason: GroupHydrationQuarantineReason) -> Self {
        match reason {
            GroupHydrationQuarantineReason::OpenMlsLoadFailed => Self::OpenMlsLoadFailed,
            GroupHydrationQuarantineReason::OpenMlsGroupMissing => Self::OpenMlsGroupMissing,
            GroupHydrationQuarantineReason::MemberValidationFailed => Self::MemberValidationFailed,
            GroupHydrationQuarantineReason::GroupRecordLoadFailed => Self::GroupRecordLoadFailed,
            GroupHydrationQuarantineReason::PendingCommitRecoveryFailed => {
                Self::PendingCommitRecoveryFailed
            }
            GroupHydrationQuarantineReason::RewindRestoreFailed => Self::RewindRestoreFailed,
            GroupHydrationQuarantineReason::UnsupportedCiphersuite => Self::UnsupportedCiphersuite,
        }
    }
}

/// A stored group that failed session-open hydration and was skipped so the
/// rest of the account could open (mdk#151 / #417). Surfaced to the app
/// so it can present a per-group recovery flow (mdk#426) distinct from
/// healthy and archived groups, and offer a non-destructive re-hydration retry.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppQuarantinedGroup {
    pub group_id_hex: String,
    pub reason: AppGroupHydrationQuarantineReason,
}

fn profile_present_by_default() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupOpaqueComponent {
    pub component_id: u16,
    pub component: String,
    pub data_hex: String,
}

impl std::fmt::Debug for AppGroupOpaqueComponent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppGroupOpaqueComponent")
            .field("component_id", &self.component_id)
            .field("component", &self.component)
            .field("data_hex", &"<redacted>")
            .finish()
    }
}

/// GroupContext components the group projection reads from MLS without
/// projecting them into typed fields, keeping them in the record as opaque
/// components. The retired agent text stream component (`0x8006`) is one:
/// groups that require it keep working, so their record keeps it too.
pub(crate) const CARRIED_OPAQUE_COMPONENTS: [(u16, &str); 1] = [(
    AGENT_TEXT_STREAM_QUIC_COMPONENT_ID,
    AGENT_TEXT_STREAM_QUIC_COMPONENT,
)];

pub(crate) fn is_carried_opaque_component(component_id: u16) -> bool {
    CARRIED_OPAQUE_COMPONENTS
        .iter()
        .any(|(id, _)| *id == component_id)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupProfileComponent {
    pub component_id: u16,
    pub component: String,
    #[serde(default = "profile_present_by_default")]
    pub present: bool,
    pub name: String,
    pub description: String,
    pub data_hex: String,
}

/// `image_key_hex`/`image_upload_key_hex` are key material that travels
/// in-band inside the MLS-protected component (`data_hex` carries the same
/// bytes). Serialization is the component's design; the hand-written `Debug`
/// impl below redacts the key fields so a `{:?}` never prints key material,
/// and `Drop` erases the key fields and `data_hex` when dropped.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupImageComponent {
    pub component_id: u16,
    pub component: String,
    pub present: bool,
    pub image_hash_hex: String,
    pub image_key_hex: String,
    pub image_nonce_hex: String,
    pub image_upload_key_hex: String,
    pub media_type: Option<String>,
    pub data_hex: String,
}

impl std::fmt::Debug for AppGroupImageComponent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppGroupImageComponent")
            .field("component_id", &self.component_id)
            .field("component", &self.component)
            .field("present", &self.present)
            .field("image_hash_hex", &self.image_hash_hex)
            .field("image_key_hex", &"<redacted>")
            .field("image_nonce_hex", &self.image_nonce_hex)
            .field("image_upload_key_hex", &"<redacted>")
            .field("media_type", &self.media_type)
            .field("data_hex", &"<redacted>")
            .finish()
    }
}

impl Drop for AppGroupImageComponent {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.image_key_hex.zeroize();
        self.image_upload_key_hex.zeroize();
        self.data_hex.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for AppGroupImageComponent {}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupAvatarUrlComponent {
    pub component_id: u16,
    pub component: String,
    pub present: bool,
    pub url: String,
    pub dim: Option<String>,
    pub thumbhash: Option<String>,
    pub data_hex: String,
}

impl Default for AppGroupAvatarUrlComponent {
    fn default() -> Self {
        Self::absent()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupAdminPolicyComponent {
    pub component_id: u16,
    pub component: String,
    pub admins: Vec<String>,
    pub data_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupMessageRetentionComponent {
    pub component_id: u16,
    pub component: String,
    pub disappearing_message_secs: u64,
    pub data_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupNostrRoutingComponent {
    pub component_id: u16,
    pub component: String,
    pub nostr_group_id_hex: String,
    pub relays: Vec<String>,
    pub data_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppPriorNostrRoute {
    pub nostr_group_id_hex: String,
    pub relays: Vec<String>,
    /// Last epoch known to have used this route.
    pub last_epoch: u64,
    /// Unix seconds when this device saw the route replaced as the group's
    /// current route. The retained route's relay history floor is this less
    /// the clock-skew allowance. A route recorded before this was kept is
    /// stamped by the first account load that finds it. `None` until then,
    /// and on a locally deleted group's route that was replaced while the
    /// group was hidden, until the first load after the group is restored;
    /// such a route is backfilled in full.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppBlobEndpoint {
    pub locator_kind: String,
    pub base_url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppGroupEncryptedMediaComponent {
    pub component_id: u16,
    pub component: String,
    pub required: bool,
    pub media_format: String,
    pub allowed_locator_kinds: Vec<String>,
    pub default_blob_endpoints: Vec<AppBlobEndpoint>,
    pub data_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppEncryptedMediaPolicy {
    pub(crate) component_id: u16,
    pub(crate) version: EncryptedMediaVersion,
    pub(crate) allowed_locator_kinds: Vec<String>,
    pub(crate) default_blob_endpoints: Vec<AppBlobEndpoint>,
}

impl Default for AppGroupEncryptedMediaComponent {
    fn default() -> Self {
        Self::disabled()
    }
}

impl Default for AppGroupMessageRetentionComponent {
    fn default() -> Self {
        Self::disabled()
    }
}

impl std::fmt::Debug for AppGroupRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppGroupRecord")
            .field("member_count", &self.member_count)
            .field("archived", &self.archived)
            .field("pending_confirmation", &self.pending_confirmation)
            .field("self_membership", &self.self_membership)
            .finish_non_exhaustive()
    }
}

impl AppGroupRecord {
    /// Stamp the read-time leave fields from this group's durable request.
    pub(crate) fn stamp_leave_request(
        &mut self,
        request: Option<&cgka_traits::storage::LeaveRequest>,
    ) {
        self.leave_requested_at_ms = request.map(|request| request.requested_at_ms);
        self.leave_blocked = request.is_some_and(|request| request.blocked.is_some());
    }

    /// Stamp the read-time successor fields from this group's wait for its
    /// `ReInit` successor, as of `now_secs`. Only a group the projection
    /// marks reinitialized gets them.
    pub(crate) fn stamp_reinit_successor_wait(
        &mut self,
        wait: Option<&storage_sqlite::StoredReInitSuccessorWait>,
        now_secs: u64,
    ) {
        let wait = wait.filter(|_| self.reinitialized);
        self.successor_group_id_hex = wait.map(|wait| hex::encode(wait.new_group_id.as_slice()));
        self.successor_status = wait.map(|wait| AppReInitSuccessorStatus::of(wait, now_secs));
    }

    pub(crate) fn new(
        group_id_hex: String,
        nostr_routing: AppGroupNostrRoutingComponent,
        profile_name: String,
        profile_description: String,
        image: AppGroupImageInput,
        admin_policy: AppGroupAdminPolicyComponent,
        message_retention: AppGroupMessageRetentionComponent,
    ) -> Self {
        let endpoint = nostr_routing.relays.first().cloned().unwrap_or_default();
        Self {
            group_id_hex,
            protocol_profile: AppProtocolProfile::Legacy,
            endpoint,
            nostr_routing,
            nostr_routing_last_epoch: 0,
            prior_nostr_routes: Vec::new(),
            profile: AppGroupProfileComponent::new(profile_name, profile_description),
            image: AppGroupImageComponent::new(image),
            avatar_url: AppGroupAvatarUrlComponent::absent(),
            admin_policy,
            message_retention,
            encrypted_media: AppGroupEncryptedMediaComponent::disabled(),
            unknown_components: Vec::new(),
            archived: false,
            pending_confirmation: false,
            member_count: None,
            direct_member_ids_hex: None,
            presentation_member_ids_hex: None,
            self_membership: SelfMembership::Member,
            leave_requested_at_ms: None,
            leave_blocked: false,
            disbanding: false,
            disband_request: None,
            disbanded: false,
            reinitialized: false,
            successor_group_id_hex: None,
            successor_status: None,
            unrecoverable: false,
            welcomer_account_id_hex: None,
            via_welcome_message_id_hex: None,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "each input is a separate source of the group record it assembles"
    )]
    pub(crate) fn from_group(
        group_id: &GroupId,
        nostr_routing: AppGroupNostrRoutingComponent,
        group: Option<&Group>,
        admin_policy: AppGroupAdminPolicyComponent,
        message_retention: AppGroupMessageRetentionComponent,
        opaque_components: Vec<AppGroupOpaqueComponent>,
        avatar_url: AppGroupAvatarUrlComponent,
        encrypted_media: AppGroupEncryptedMediaComponent,
        image: AppGroupImageInput,
    ) -> Self {
        let (profile_name, profile_description) = group
            .map(|group| (group.name.clone(), group.description.clone()))
            .unwrap_or_default();
        let mut record = Self::new(
            hex::encode(group_id.as_slice()),
            nostr_routing,
            profile_name,
            profile_description,
            image,
            admin_policy,
            message_retention,
        );
        record.unknown_components = opaque_components;
        record.avatar_url = avatar_url;
        record.encrypted_media = encrypted_media;
        if let Some(group) = group {
            record.protocol_profile = group.protocol_profile.into();
            record.nostr_routing_last_epoch = group.epoch.0;
            record.member_count = u64::try_from(member_account_count(&group.members)).ok();
            record.unrecoverable = group.unrecoverable;
            record.disbanded = group.disbanded.is_some();
            record.reinitialized = group.reinitialized.is_some();
            record.set_direct_member_ids_from_roster(&group.members);
        }
        record
    }

    pub(crate) fn refresh_from_group(&mut self, projection: &EventGroupProjection<'_>) {
        let nostr_routing = projection.nostr_routing.clone();
        let route_changed = !same_nostr_route(&self.nostr_routing, &nostr_routing);
        if route_changed {
            let last_epoch = projection
                .group_metadata
                .map(|group| group.epoch.0.saturating_sub(1))
                .unwrap_or_default()
                .max(self.nostr_routing_last_epoch);
            self.remember_prior_nostr_route(last_epoch, projection.observed_at_secs);
        }
        self.endpoint = nostr_routing.relays.first().cloned().unwrap_or_default();
        self.nostr_routing = nostr_routing;
        self.nostr_routing_last_epoch = match (route_changed, projection.group_metadata) {
            (true, Some(group)) => group.epoch.0,
            (true, None) => 0,
            (false, Some(group)) => self.nostr_routing_last_epoch.max(group.epoch.0),
            (false, None) => self.nostr_routing_last_epoch,
        };
        let current = &self.nostr_routing;
        self.prior_nostr_routes.retain(|route| {
            route.nostr_group_id_hex != current.nostr_group_id_hex
                || normalized_relays(&route.relays) != normalized_relays(&current.relays)
        });
        if !projection.admin_policy_incomplete {
            self.admin_policy = projection.admin_policy.clone();
        }
        self.message_retention = projection.message_retention.clone();
        // MLS is authoritative for the components the projection carries
        // opaquely; any other unknown component stays as stored.
        self.unknown_components
            .retain(|component| !is_carried_opaque_component(component.component_id));
        self.unknown_components
            .extend(projection.opaque_components.iter().cloned());
        self.avatar_url = projection.avatar_url.clone();
        self.encrypted_media = projection.encrypted_media.clone();
        self.image = AppGroupImageComponent::new(projection.image.clone());
        self.profile = projection.profile.clone();
        if let Some(group) = projection.group_metadata {
            self.protocol_profile = group.protocol_profile.into();
            self.member_count = u64::try_from(member_account_count(&group.members)).ok();
            self.unrecoverable = group.unrecoverable;
            self.disbanded = group.disbanded.is_some();
            self.reinitialized |= group.reinitialized.is_some();
            self.set_direct_member_ids_from_roster(&group.members);
        }
    }

    pub(crate) fn set_direct_member_ids_from_roster(
        &mut self,
        members: &[cgka_traits::group::Member],
    ) {
        // Two accounts make a two-person roster however many devices either
        // of them has in the group.
        let accounts = member_accounts(members);
        self.presentation_member_ids_hex = (accounts.len() == 2
            && accounts.iter().all(|(id, _)| id.as_slice().len() == 32))
        .then(|| {
            let mut ids: Vec<_> = accounts
                .iter()
                .map(|(id, _)| hex::encode(id.as_slice()))
                .collect();
            ids.sort_unstable();
            ids
        });
        self.direct_member_ids_hex = if self.profile.name.trim().is_empty() {
            self.presentation_member_ids_hex.clone()
        } else {
            None
        };
    }

    /// Retain the current route as history, replaced at `replaced_at`: the
    /// moment this device saw the switch, which anchors the retained route's
    /// history floor.
    fn remember_prior_nostr_route(&mut self, last_epoch: u64, replaced_at: u64) {
        self.merge_prior_nostr_routes(vec![AppPriorNostrRoute {
            nostr_group_id_hex: self.nostr_routing.nostr_group_id_hex.clone(),
            relays: normalized_relays(&self.nostr_routing.relays),
            last_epoch,
            replaced_at: Some(replaced_at),
        }]);
    }

    /// Merge exact route history recovered from a local-deletion marker into a
    /// newly recreated app projection. The current route is not prior history;
    /// duplicate historical pairs retain the greatest authenticated epoch.
    pub(crate) fn adopt_prior_nostr_routes(&mut self, mut routes: Vec<AppPriorNostrRoute>) {
        let current_relays = normalized_relays(&self.nostr_routing.relays);
        routes.retain(|route| {
            route.nostr_group_id_hex != self.nostr_routing.nostr_group_id_hex
                || normalized_relays(&route.relays) != current_relays
        });
        self.merge_prior_nostr_routes(routes);
    }

    fn merge_prior_nostr_routes(&mut self, routes: Vec<AppPriorNostrRoute>) {
        for mut route in routes {
            route.relays = normalized_relays(&route.relays);
            if let Some(existing) = self.prior_nostr_routes.iter_mut().find(|existing| {
                existing.nostr_group_id_hex == route.nostr_group_id_hex
                    && normalized_relays(&existing.relays) == route.relays
            }) {
                existing.last_epoch = existing.last_epoch.max(route.last_epoch);
                // Keep the earliest known switch: it reaches furthest back.
                existing.replaced_at = match (existing.replaced_at, route.replaced_at) {
                    (Some(kept), Some(new)) => Some(kept.min(new)),
                    (kept, new) => kept.or(new),
                };
            } else {
                self.prior_nostr_routes.push(route);
            }
        }
        self.prior_nostr_routes.sort_by(|left, right| {
            left.last_epoch
                .cmp(&right.last_epoch)
                .then_with(|| left.nostr_group_id_hex.cmp(&right.nostr_group_id_hex))
                .then_with(|| left.relays.cmp(&right.relays))
        });
        let overflow = self
            .prior_nostr_routes
            .len()
            .saturating_sub(MAX_PRIOR_NOSTR_ROUTES);
        if overflow > 0 {
            self.prior_nostr_routes.drain(..overflow);
        }
    }

    fn oldest_live_prior_route_epoch(current_epoch: u64) -> u64 {
        // MDK currently runs the protocol-pinned convergence and application
        // history depths. The only runtime override is settlement timing, so
        // deriving these two depths from the canonical default is intentional.
        let policy = CanonicalizationPolicy::default();
        let retained_depth = policy
            .convergence
            .max_rewind_commits
            .max(policy.app_message_past_epoch_limit);
        current_epoch.saturating_sub(retained_depth)
    }

    /// Whether any prior route has retired past every protocol retention window
    /// at `current_epoch`, checked without taking a mutable borrow on the group
    /// mirror.
    pub(crate) fn has_expired_prior_nostr_routes(&self, current_epoch: u64) -> bool {
        if self.prior_nostr_routes.is_empty() {
            return false;
        }
        let oldest_live_epoch = Self::oldest_live_prior_route_epoch(current_epoch);
        self.prior_nostr_routes
            .iter()
            .any(|route| route.last_epoch < oldest_live_epoch)
    }

    /// Retire prior routes only after every protocol retention window has
    /// advanced beyond the route's last epoch. Returns whether anything was
    /// retired.
    pub(crate) fn prune_prior_nostr_routes(&mut self, current_epoch: u64) -> bool {
        let oldest_live_epoch = Self::oldest_live_prior_route_epoch(current_epoch);
        let before = self.prior_nostr_routes.len();
        self.prior_nostr_routes
            .retain(|route| route.last_epoch >= oldest_live_epoch);
        self.prior_nostr_routes.len() != before
    }

    pub(crate) fn transport_subscriptions(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<TransportGroupSubscription>, AppError> {
        let mut subscriptions = vec![self.nostr_routing.subscription(group_id)?];
        for route in &self.prior_nostr_routes {
            match route.subscription(group_id) {
                Ok(subscription) => subscriptions.push(subscription),
                Err(_) => tracing::warn!(
                    target: "marmot_app::groups",
                    method = "transport_subscriptions",
                    error_kind = "invalid_prior_nostr_route",
                    "skipping invalid prior Nostr route",
                ),
            }
        }
        Ok(subscriptions)
    }

    pub(crate) fn apply_confirmation_state(&mut self, state: GroupConfirmationProjection) {
        match state {
            GroupConfirmationProjection::Preserve => {}
            GroupConfirmationProjection::PendingWithoutWelcome => {
                self.pending_confirmation = true;
            }
            GroupConfirmationProjection::Accepted => {
                self.pending_confirmation = false;
                // Acceptance preserves explicit archive intent. Restore is a separate command.
            }
            GroupConfirmationProjection::ReInitAutoAccepted {
                via_welcome_message_id_hex,
                welcomer_account_id_hex,
            } => {
                // Linked-sibling `kind 444` `i`-tag auto-accept clears pending confirmation
                // while preserving explicit archive standing and any prior welcomer attribution.
                self.pending_confirmation = false;
                self.via_welcome_message_id_hex = Some(via_welcome_message_id_hex);
                if let Some(welcomer) = welcomer_account_id_hex {
                    self.welcomer_account_id_hex = Some(welcomer);
                }
            }
            GroupConfirmationProjection::Welcome {
                explicitly_confirmed,
                via_welcome_message_id_hex,
                welcomer_account_id_hex,
            } => {
                // Short-circuit only on a true replay: an already-resolved
                // group (accepted or declined, so `pending_confirmation` is
                // false) whose recorded welcome id matches the incoming one.
                // A genuine re-invite carries a *different* `via_welcome` id and
                // must re-surface as pending even though MLS auto-joined, so the
                // pending-invite projection stays visible until accepted
                // (see mdk#184).
                if !self.pending_confirmation
                    && self.via_welcome_message_id_hex.as_deref()
                        == Some(via_welcome_message_id_hex.as_str())
                {
                    return;
                }
                self.pending_confirmation = !explicitly_confirmed;
                // Only the engine's successful consented rejoin clears archive.
                // Offers and ordinary invitation acceptance preserve explicit archive intent;
                // the replay guard above prevents an old join from undoing a later archive.
                if explicitly_confirmed {
                    self.archived = false;
                }
                self.via_welcome_message_id_hex = Some(via_welcome_message_id_hex);
                self.welcomer_account_id_hex = welcomer_account_id_hex;
            }
        }
    }
}

impl AppPriorNostrRoute {
    /// The retained route's subscription, floored at its switch less the
    /// clock-skew allowance. Members that have not applied the switch still
    /// send here; history before it arrived while the route was current.
    pub(crate) fn subscription(
        &self,
        group_id: &GroupId,
    ) -> Result<TransportGroupSubscription, AppError> {
        let transport_group_id = hex::decode(&self.nostr_group_id_hex)?;
        if transport_group_id.len() != 32 {
            return Err(AppError::InvalidNostrRouting(
                "prior Nostr group id must be 32 bytes".into(),
            ));
        }
        if self.relays.is_empty() {
            return Err(AppError::InvalidNostrRouting(
                "prior Nostr routing relays must not be empty".into(),
            ));
        }
        Ok(TransportGroupSubscription {
            group_id: group_id.clone(),
            transport_group_id,
            endpoints: self.relays.iter().cloned().map(TransportEndpoint).collect(),
            retained_since: self.replaced_at.map(crate::history_floor),
        })
    }
}

fn same_nostr_route(
    left: &AppGroupNostrRoutingComponent,
    right: &AppGroupNostrRoutingComponent,
) -> bool {
    left.nostr_group_id_hex == right.nostr_group_id_hex
        && normalized_relays(&left.relays) == normalized_relays(&right.relays)
}

fn normalized_relays(relays: &[String]) -> Vec<String> {
    let mut relays = relays.to_vec();
    relays.sort();
    relays.dedup();
    relays
}

/// Advisory recovery state, separate from user invite acceptance and MLS membership.
/// Subscribe to GroupStateUpdated, then re-read this durable snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRecoveryStatus {
    pub group_id_hex: String,
    /// Automatic rejoin for an unrecoverable group exhausted its attempts and
    /// parked (`GroupRejoinStatus::Parked`). Hosts may show "Unable to restore
    /// group synchronization"; this is not removal evidence. Parked epoch-gap
    /// history warnings are reported via `history_may_be_incomplete` and
    /// `history_notice_ids` (`HistoryNotice`).
    pub automatic_recovery_failed: bool,
    /// Lost invitations awaiting fresh material on this inviter device.
    pub pending_reinvites: u32,
    /// Exhausted recovery attempts requiring a new user-initiated invitation.
    pub failed_reinvites: u32,
    pub rejoin_invitations: Vec<GroupRejoinInvitation>,
    /// Automatic recovery parked on this group's own history, so hosts may
    /// show "history may be incomplete". Account-wide occurrences, such as
    /// delivery loss, are listed only by `history_notices`.
    #[serde(default)]
    pub history_may_be_incomplete: bool,
    /// Notice ids of those group-scoped occurrences, oldest first; pass one to
    /// `dismiss_history_notice`. Empty exactly when the flag is false.
    #[serde(default)]
    pub history_notice_ids: Vec<String>,
}

/// A fully validated Welcome awaiting a recipient's explicit decision to
/// replace their existing active group copy. The sender must be shown to the user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRejoinInvitation {
    pub welcome_id_hex: String,
    pub welcomer_account_id_hex: String,
    pub epoch: u64,
    pub local_state_token: String,
}

#[cfg(test)]
mod prior_nostr_route_tests {
    use super::*;
    use cgka_traits::capabilities::GroupCapabilities;
    use cgka_traits::types::EpochId;

    fn routing(id: u8, relay: &str) -> AppGroupNostrRoutingComponent {
        AppGroupNostrRoutingComponent::new(NostrRoutingV1 {
            nostr_group_id: [id; 32],
            relays: vec![relay.to_owned()],
        })
        .unwrap()
    }

    fn group(epoch: u64) -> Group {
        Group {
            id: GroupId::new(vec![1; 16]),
            name: "group".to_owned(),
            description: String::new(),
            epoch: EpochId(epoch),
            members: Vec::new(),
            required_capabilities: GroupCapabilities::default(),
            protocol_profile: ProtocolProfile::Current,
            removed: false,
            unrecoverable: false,
            disbanded: None,
            join_epoch: EpochId(0),
            local_copy_install_epoch: EpochId(0),
            self_removed_sibling_slots: Default::default(),
            local_copy_welcome_created_at: None,
            local_copy_welcome_created_at_is_lower_bound: false,
            device_roster_departures: Vec::new(),
            leaf_incarnations: Default::default(),
            reinit_offers: Vec::new(),
            reinitialized: None,
            reinit_origin: None,
        }
    }

    /// When every projection below is read.
    const OBSERVED_AT: u64 = 1_800_000_000;

    fn projection<'a>(
        nostr_routing: AppGroupNostrRoutingComponent,
        group: &'a Group,
    ) -> EventGroupProjection<'a> {
        EventGroupProjection {
            nostr_routing,
            group_metadata: Some(group),
            profile: AppGroupProfileComponent::new(group.name.clone(), group.description.clone()),
            admin_policy: AppGroupAdminPolicyComponent::new(Vec::new()),
            admin_policy_incomplete: false,
            message_retention: AppGroupMessageRetentionComponent::disabled(),
            opaque_components: Vec::new(),
            avatar_url: AppGroupAvatarUrlComponent::absent(),
            encrypted_media: AppGroupEncryptedMediaComponent::disabled(),
            image: AppGroupImageInput::default(),
            observed_at_secs: OBSERVED_AT,
        }
    }

    #[test]
    fn rotation_retains_prior_route_until_both_epoch_windows_expire() {
        let mut record = AppGroupRecord::new(
            hex::encode([1u8; 16]),
            routing(1, "wss://old.example"),
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        );
        let at_epoch_six = group(6);

        record.refresh_from_group(&projection(
            routing(2, "wss://current.example"),
            &at_epoch_six,
        ));

        assert_eq!(
            record.prior_nostr_routes,
            vec![AppPriorNostrRoute {
                nostr_group_id_hex: hex::encode([1u8; 32]),
                relays: vec!["wss://old.example".to_owned()],
                last_epoch: 5,
                replaced_at: Some(OBSERVED_AT),
            }]
        );
        let subscriptions = record
            .transport_subscriptions(&GroupId::new(vec![1; 16]))
            .unwrap();
        assert_eq!(
            subscriptions
                .iter()
                .map(|subscription| (
                    subscription.transport_group_id[0],
                    subscription.retained_since
                ))
                .collect::<Vec<_>>(),
            vec![(2, None), (1, Some(crate::history_floor(OBSERVED_AT)))],
            "the current route resumes from the account cursor; the retained route \
             from its switch less the clock-skew allowance"
        );

        assert!(!record.prune_prior_nostr_routes(10));
        assert!(record.prune_prior_nostr_routes(11));
        assert!(record.prior_nostr_routes.is_empty());
    }

    #[test]
    fn rotating_back_to_a_prior_address_deduplicates_history() {
        let mut record = AppGroupRecord::new(
            hex::encode([1u8; 16]),
            routing(1, "wss://one.example"),
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        );
        let epoch_two = group(2);
        record.refresh_from_group(&projection(routing(2, "wss://two.example"), &epoch_two));
        let epoch_three = group(3);
        record.refresh_from_group(&projection(routing(1, "wss://one.example"), &epoch_three));

        assert_eq!(record.prior_nostr_routes.len(), 1);
        assert_eq!(
            record.prior_nostr_routes[0].nostr_group_id_hex,
            hex::encode([2u8; 32])
        );
    }

    #[test]
    fn refresh_projects_and_clears_unrecoverable_repair_requirement() {
        let mut record = AppGroupRecord::new(
            hex::encode([1u8; 16]),
            routing(1, "wss://relay.example"),
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        );
        let mut halted = group(6);
        halted.unrecoverable = true;
        record.refresh_from_group(&projection(routing(1, "wss://relay.example"), &halted));
        assert!(record.unrecoverable);

        let repaired = group(7);
        record.refresh_from_group(&projection(routing(1, "wss://relay.example"), &repaired));
        assert!(!record.unrecoverable);
    }

    #[test]
    fn relay_only_rotation_retains_the_prior_relay_set_for_the_same_id() {
        let mut record = AppGroupRecord::new(
            hex::encode([1u8; 16]),
            routing(1, "wss://old.example"),
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        );
        record.nostr_routing_last_epoch = 5;
        let epoch_six = group(6);

        record.refresh_from_group(&projection(routing(1, "wss://current.example"), &epoch_six));

        assert_eq!(
            record.prior_nostr_routes,
            vec![AppPriorNostrRoute {
                nostr_group_id_hex: hex::encode([1u8; 32]),
                relays: vec!["wss://old.example".to_owned()],
                last_epoch: 5,
                replaced_at: Some(OBSERVED_AT),
            }]
        );
        assert_eq!(
            record
                .transport_subscriptions(&GroupId::new(vec![1; 16]))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn rollback_retains_losing_route_through_its_last_observed_epoch() {
        let mut record = AppGroupRecord::new(
            hex::encode([1u8; 16]),
            routing(2, "wss://losing.example"),
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        );
        record.nostr_routing_last_epoch = 10;
        let rolled_back = group(6);

        record.refresh_from_group(&projection(
            routing(1, "wss://selected.example"),
            &rolled_back,
        ));

        assert_eq!(
            record.prior_nostr_routes,
            vec![AppPriorNostrRoute {
                nostr_group_id_hex: hex::encode([2u8; 32]),
                relays: vec!["wss://losing.example".to_owned()],
                last_epoch: 10,
                replaced_at: Some(OBSERVED_AT),
            }]
        );
        assert_eq!(record.nostr_routing_last_epoch, 6);
    }

    #[test]
    fn malformed_prior_route_does_not_discard_current_or_valid_history() {
        let mut record = AppGroupRecord::new(
            hex::encode([1u8; 16]),
            routing(1, "wss://current.example"),
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        );
        record.prior_nostr_routes = vec![
            AppPriorNostrRoute {
                nostr_group_id_hex: "not-hex".to_owned(),
                relays: vec!["wss://invalid.example".to_owned()],
                last_epoch: 1,
                replaced_at: None,
            },
            AppPriorNostrRoute {
                nostr_group_id_hex: hex::encode([2u8; 32]),
                relays: vec!["wss://prior.example".to_owned()],
                last_epoch: 1,
                replaced_at: None,
            },
        ];

        let subscriptions = record
            .transport_subscriptions(&GroupId::new(vec![1; 16]))
            .expect("the valid current route remains usable");

        assert_eq!(subscriptions.len(), 2);
        assert_eq!(subscriptions[0].transport_group_id, vec![1u8; 32]);
        assert_eq!(subscriptions[1].transport_group_id, vec![2u8; 32]);
    }

    #[test]
    fn retained_route_floor_follows_its_earliest_known_switch() {
        let mut record = AppGroupRecord::new(
            hex::encode([1u8; 16]),
            routing(1, "wss://current.example"),
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        );
        let retained = |id: u8, replaced_at| AppPriorNostrRoute {
            nostr_group_id_hex: hex::encode([id; 32]),
            relays: vec![format!("wss://retained-{id}.example")],
            last_epoch: 1,
            replaced_at,
        };
        record.adopt_prior_nostr_routes(vec![
            retained(2, Some(OBSERVED_AT)),
            retained(2, Some(OBSERVED_AT - 60)),
            retained(3, Some(OBSERVED_AT)),
            retained(3, None),
            retained(4, None),
        ]);

        let floors = record
            .transport_subscriptions(&GroupId::new(vec![1; 16]))
            .unwrap()
            .into_iter()
            .map(|subscription| {
                (
                    subscription.transport_group_id[0],
                    subscription.retained_since,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            floors,
            vec![
                (1, None),
                (2, Some(crate::history_floor(OBSERVED_AT - 60))),
                (3, Some(crate::history_floor(OBSERVED_AT))),
                (4, None),
            ],
            "duplicates keep the earliest known switch; a route with no recorded \
             switch has no floor and is backfilled in full"
        );
    }

    #[test]
    fn unsettled_prior_route_history_has_a_fixed_operational_bound() {
        let mut record = AppGroupRecord::new(
            hex::encode([1u8; 16]),
            routing(1, "wss://one.example"),
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        );

        for epoch in 2..=34 {
            let next_group = group(epoch);
            record.refresh_from_group(&projection(
                routing(epoch as u8, "wss://next.example"),
                &next_group,
            ));
        }

        assert_eq!(record.prior_nostr_routes.len(), MAX_PRIOR_NOSTR_ROUTES);
        assert_eq!(
            record
                .prior_nostr_routes
                .first()
                .expect("bounded history remains non-empty")
                .last_epoch,
            2,
            "the oldest route is evicted first"
        );
    }

    #[test]
    fn refresh_from_group_preserves_admin_policy_when_projection_is_incomplete() {
        let mut record = AppGroupRecord::new(
            hex::encode([9u8; 16]),
            routing(1, "wss://current.example"),
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(vec![[0xaa; 32]]),
            AppGroupMessageRetentionComponent::disabled(),
        );
        let group = group(1);

        let mut incomplete = projection(routing(1, "wss://current.example"), &group);
        incomplete.admin_policy_incomplete = true;
        record.refresh_from_group(&incomplete);
        assert_eq!(record.admin_policy.admins, vec!["aa".repeat(32)]);

        let mut complete = projection(routing(1, "wss://current.example"), &group);
        complete.admin_policy = AppGroupAdminPolicyComponent::new(vec![[0xbb; 32]]);
        record.refresh_from_group(&complete);
        assert_eq!(record.admin_policy.admins, vec!["bb".repeat(32)]);
    }
}

impl AppGroupProfileComponent {
    fn new(name: String, description: String) -> Self {
        let data = encode_component_vectors(&[name.as_bytes(), description.as_bytes()]);
        Self {
            component_id: GROUP_PROFILE_COMPONENT_ID,
            component: GROUP_PROFILE_COMPONENT.to_owned(),
            present: true,
            name,
            description,
            data_hex: hex::encode(data),
        }
    }

    pub(crate) fn absent() -> Self {
        Self {
            component_id: GROUP_PROFILE_COMPONENT_ID,
            component: GROUP_PROFILE_COMPONENT.to_owned(),
            present: false,
            name: String::new(),
            description: String::new(),
            data_hex: String::new(),
        }
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        match decode_group_profile_v1(bytes) {
            Ok(GroupProfileV1 { name, description }) => {
                let mut profile = Self::new(name, description);
                profile.data_hex = hex::encode(bytes);
                profile
            }
            Err(_) => Self {
                component_id: GROUP_PROFILE_COMPONENT_ID,
                component: GROUP_PROFILE_COMPONENT.to_owned(),
                present: true,
                name: String::new(),
                description: String::new(),
                data_hex: hex::encode(bytes),
            },
        }
    }
}

impl AppGroupImageComponent {
    pub(crate) fn new(mut input: AppGroupImageInput) -> Self {
        let present = !input.image_hash_hex.is_empty()
            || !input.image_key_hex.is_empty()
            || !input.image_nonce_hex.is_empty()
            || !input.image_upload_key_hex.is_empty()
            || input.media_type.is_some();
        let image_hash = hex::decode(&input.image_hash_hex).unwrap_or_default();
        let image_key =
            zeroize::Zeroizing::new(hex::decode(&input.image_key_hex).unwrap_or_default());
        let image_nonce = hex::decode(&input.image_nonce_hex).unwrap_or_default();
        let image_upload_key =
            zeroize::Zeroizing::new(hex::decode(&input.image_upload_key_hex).unwrap_or_default());
        let media_type_bytes = input.media_type.as_deref().unwrap_or("").as_bytes();
        let data = zeroize::Zeroizing::new(encode_component_vectors(&[
            image_hash.as_slice(),
            image_key.as_slice(),
            image_nonce.as_slice(),
            image_upload_key.as_slice(),
            media_type_bytes,
        ]));
        Self {
            component_id: GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
            component: GROUP_BLOSSOM_IMAGE_COMPONENT.to_owned(),
            present,
            image_hash_hex: std::mem::take(&mut input.image_hash_hex),
            image_key_hex: std::mem::take(&mut input.image_key_hex),
            image_nonce_hex: std::mem::take(&mut input.image_nonce_hex),
            image_upload_key_hex: std::mem::take(&mut input.image_upload_key_hex),
            media_type: input.media_type.take(),
            data_hex: hex::encode(&*data),
        }
    }
}

impl AppGroupAvatarUrlComponent {
    /// Build a present avatar from validated parts (used on the send path).
    pub(crate) fn new(
        url: String,
        dim: Option<String>,
        thumbhash: Option<String>,
    ) -> Result<Self, AppError> {
        let avatar = GroupAvatarUrlV1 {
            url,
            dim: dim.unwrap_or_default().into_bytes(),
            thumbhash: thumbhash.unwrap_or_default().into_bytes(),
        };
        let data = encode_group_avatar_url_v1(&avatar).map_err(AppError::InvalidGroupAvatarUrl)?;
        // Decode the encoded bytes back so the struct fields carry the normalized
        // URL, matching `from_bytes(to_app_component_data(..))` for any input.
        let normalized =
            decode_group_avatar_url_v1(&data).map_err(AppError::InvalidGroupAvatarUrl)?;
        Ok(Self::from_decoded(normalized, data))
    }

    pub(crate) fn absent() -> Self {
        // Encode the canonical empty state (three zero-length fields) so a
        // "clear avatar" update is engine-valid, not raw-empty bytes.
        let data = encode_group_avatar_url_v1(&GroupAvatarUrlV1::default()).unwrap_or_default();
        Self {
            component_id: GROUP_AVATAR_URL_COMPONENT_ID,
            component: GROUP_AVATAR_URL_COMPONENT.to_owned(),
            present: false,
            url: String::new(),
            dim: None,
            thumbhash: None,
            data_hex: hex::encode(data),
        }
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        match decode_group_avatar_url_v1(bytes) {
            Ok(avatar) if !avatar.url.is_empty() => Self::from_decoded(avatar, bytes.to_vec()),
            _ => Self::absent(),
        }
    }

    fn from_decoded(avatar: GroupAvatarUrlV1, data: Vec<u8>) -> Self {
        let GroupAvatarUrlV1 {
            url,
            dim,
            thumbhash,
        } = avatar;
        Self {
            component_id: GROUP_AVATAR_URL_COMPONENT_ID,
            component: GROUP_AVATAR_URL_COMPONENT.to_owned(),
            present: !url.is_empty(),
            url,
            // Rendering interpretation is local: non-UTF-8 opaque hints are
            // treated as absent here without invalidating wire state.
            dim: String::from_utf8(dim).ok().filter(|hint| !hint.is_empty()),
            thumbhash: String::from_utf8(thumbhash)
                .ok()
                .filter(|hint| !hint.is_empty()),
            data_hex: hex::encode(data),
        }
    }

    pub(crate) fn to_app_component_data(&self) -> Result<AppComponentData, AppError> {
        Ok(AppComponentData {
            component_id: GROUP_AVATAR_URL_COMPONENT_ID,
            data: hex::decode(&self.data_hex)?,
        })
    }
}

impl AppGroupAdminPolicyComponent {
    pub(crate) fn new(mut admins: Vec<[u8; 32]>) -> Self {
        admins.sort();
        admins.dedup();
        let mut admin_bytes = Vec::with_capacity(admins.len() * 32);
        for admin in &admins {
            admin_bytes.extend_from_slice(admin);
        }
        let mut data = Vec::new();
        encode_quic_varint(admin_bytes.len() as u64, &mut data)
            .expect("admin policy length fits in QUIC varint");
        data.extend_from_slice(&admin_bytes);
        Self {
            component_id: GROUP_ADMIN_POLICY_COMPONENT_ID,
            component: GROUP_ADMIN_POLICY_COMPONENT.to_owned(),
            admins: admins.iter().map(hex::encode).collect(),
            data_hex: hex::encode(data),
        }
    }

    pub(crate) fn to_app_component_data(&self) -> Result<AppComponentData, AppError> {
        Ok(AppComponentData {
            component_id: GROUP_ADMIN_POLICY_COMPONENT_ID,
            data: hex::decode(&self.data_hex)?,
        })
    }
}

impl AppGroupMessageRetentionComponent {
    pub(crate) fn new(disappearing_message_secs: u64) -> Self {
        Self {
            component_id: GROUP_MESSAGE_RETENTION_COMPONENT_ID,
            component: GROUP_MESSAGE_RETENTION_COMPONENT.to_owned(),
            disappearing_message_secs,
            data_hex: hex::encode(disappearing_message_secs.to_be_bytes()),
        }
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        if bytes.len() != 8 {
            return Self {
                component_id: GROUP_MESSAGE_RETENTION_COMPONENT_ID,
                component: GROUP_MESSAGE_RETENTION_COMPONENT.to_owned(),
                disappearing_message_secs: 0,
                data_hex: hex::encode(bytes),
            };
        }
        let mut value = [0_u8; 8];
        value.copy_from_slice(bytes);
        Self::new(u64::from_be_bytes(value))
    }

    pub(crate) fn disabled() -> Self {
        Self::new(0)
    }

    pub(crate) fn to_app_component_data(&self) -> Result<AppComponentData, AppError> {
        Ok(AppComponentData {
            component_id: GROUP_MESSAGE_RETENTION_COMPONENT_ID,
            data: hex::decode(&self.data_hex)?,
        })
    }
}

impl AppGroupNostrRoutingComponent {
    pub(crate) fn new(routing: NostrRoutingV1) -> Result<Self, AppError> {
        let data = encode_nostr_routing_v1(&routing).map_err(AppError::InvalidNostrRouting)?;
        Ok(Self {
            component_id: NOSTR_ROUTING_COMPONENT_ID,
            component: NOSTR_ROUTING_COMPONENT.to_owned(),
            nostr_group_id_hex: hex::encode(routing.nostr_group_id),
            relays: routing.relays,
            data_hex: hex::encode(data),
        })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, AppError> {
        let routing = decode_nostr_routing_v1(bytes).map_err(AppError::InvalidNostrRouting)?;
        Self::new(routing)
    }

    pub(crate) fn subscription(
        &self,
        group_id: &GroupId,
    ) -> Result<TransportGroupSubscription, AppError> {
        let transport_group_id = hex::decode(&self.nostr_group_id_hex)?;
        if transport_group_id.len() != 32 {
            return Err(AppError::InvalidNostrRouting(
                "Nostr group id must be 32 bytes".into(),
            ));
        }
        if self.relays.is_empty() {
            return Err(AppError::InvalidNostrRouting(
                "Nostr routing relays must not be empty".into(),
            ));
        }
        Ok(TransportGroupSubscription {
            group_id: group_id.clone(),
            transport_group_id,
            endpoints: self.relays.iter().cloned().map(TransportEndpoint).collect(),
            retained_since: None,
        })
    }
}

impl AppGroupEncryptedMediaComponent {
    pub(crate) fn new_v1(policy: EncryptedMediaPolicyV1) -> Result<Self, AppError> {
        let data =
            encode_encrypted_media_policy_v1(&policy).map_err(AppError::InvalidEncryptedMedia)?;
        let decoded =
            decode_encrypted_media_policy_v1(&data).map_err(AppError::InvalidEncryptedMedia)?;
        Ok(Self::from_policy_v1(decoded, data))
    }

    pub(crate) fn new_v2(policy: EncryptedMediaPolicyV2) -> Result<Self, AppError> {
        let data =
            encode_encrypted_media_policy_v2(&policy).map_err(AppError::InvalidEncryptedMedia)?;
        let decoded =
            decode_encrypted_media_policy_v2(&data).map_err(AppError::InvalidEncryptedMedia)?;
        Ok(Self::from_policy_v2(decoded, data))
    }

    pub(crate) fn from_bytes(component_id: u16, bytes: &[u8]) -> Self {
        match component_id {
            GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID => {
                match decode_encrypted_media_policy_v1(bytes) {
                    Ok(policy) => Self::from_policy_v1(policy, bytes.to_vec()),
                    Err(_) => Self::invalid(component_id, bytes),
                }
            }
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID => {
                match decode_encrypted_media_policy_v2(bytes) {
                    Ok(policy) => Self::from_policy_v2(policy, bytes.to_vec()),
                    Err(_) => Self::invalid(component_id, bytes),
                }
            }
            _ => Self::invalid(component_id, bytes),
        }
    }

    fn invalid(component_id: u16, bytes: &[u8]) -> Self {
        let component = match component_id {
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID => GROUP_ENCRYPTED_MEDIA_V2_COMPONENT,
            _ => GROUP_ENCRYPTED_MEDIA_V1_COMPONENT,
        };
        Self {
            component_id,
            component: component.to_owned(),
            required: true,
            media_format: String::new(),
            allowed_locator_kinds: Vec::new(),
            default_blob_endpoints: Vec::new(),
            data_hex: hex::encode(bytes),
        }
    }

    fn from_policy_v1(policy: EncryptedMediaPolicyV1, data: Vec<u8>) -> Self {
        Self {
            component_id: GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            component: GROUP_ENCRYPTED_MEDIA_V1_COMPONENT.to_owned(),
            required: true,
            media_format: policy.media_format,
            allowed_locator_kinds: policy.allowed_locator_kinds,
            default_blob_endpoints: policy
                .default_blob_endpoints
                .into_iter()
                .map(|endpoint| AppBlobEndpoint {
                    locator_kind: endpoint.locator_kind,
                    base_url: endpoint.base_url,
                })
                .collect(),
            data_hex: hex::encode(data),
        }
    }

    fn from_policy_v2(policy: EncryptedMediaPolicyV2, data: Vec<u8>) -> Self {
        Self {
            component_id: GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            component: GROUP_ENCRYPTED_MEDIA_V2_COMPONENT.to_owned(),
            required: true,
            media_format: policy.media_format,
            allowed_locator_kinds: policy.allowed_locator_kinds,
            default_blob_endpoints: policy
                .default_blob_endpoints
                .into_iter()
                .map(|endpoint| AppBlobEndpoint {
                    locator_kind: endpoint.locator_kind,
                    base_url: endpoint.base_url,
                })
                .collect(),
            data_hex: hex::encode(data),
        }
    }

    pub(crate) fn disabled_for_profile(profile: AppProtocolProfile) -> Self {
        let (component_id, component) = match profile {
            AppProtocolProfile::Legacy => (
                GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
                GROUP_ENCRYPTED_MEDIA_V1_COMPONENT,
            ),
            AppProtocolProfile::Current => (
                GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
                GROUP_ENCRYPTED_MEDIA_V2_COMPONENT,
            ),
        };
        Self {
            component_id,
            component: component.to_owned(),
            required: false,
            media_format: String::new(),
            allowed_locator_kinds: Vec::new(),
            default_blob_endpoints: Vec::new(),
            data_hex: String::new(),
        }
    }

    pub(crate) fn disabled() -> Self {
        Self::disabled_for_profile(AppProtocolProfile::Legacy)
    }

    pub(crate) fn to_app_component_data(&self) -> Result<AppComponentData, AppError> {
        Ok(AppComponentData {
            component_id: self.component_id,
            data: hex::decode(&self.data_hex)?,
        })
    }

    pub(crate) fn endpoint_policy(&self) -> Result<AppEncryptedMediaPolicy, AppError> {
        if !self.required {
            // A group created with no media servers is text-only for life:
            // nothing can add the component later.
            return Err(AppError::InvalidEncryptedMedia(
                "group has no encrypted-media servers, so it carries no media".into(),
            ));
        }
        match self.component_id {
            GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID => {
                let policy = EncryptedMediaPolicyV1::new(
                    self.media_format.clone(),
                    self.allowed_locator_kinds.clone(),
                    self.default_blob_endpoints
                        .iter()
                        .map(|endpoint| BlobStoreEndpointV1 {
                            locator_kind: endpoint.locator_kind.clone(),
                            base_url: endpoint.base_url.clone(),
                        }),
                    true,
                )
                .map_err(AppError::InvalidEncryptedMedia)?;
                Ok(AppEncryptedMediaPolicy {
                    component_id: GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
                    version: EncryptedMediaVersion::V1,
                    allowed_locator_kinds: policy.allowed_locator_kinds,
                    default_blob_endpoints: policy
                        .default_blob_endpoints
                        .into_iter()
                        .map(|endpoint| AppBlobEndpoint {
                            locator_kind: endpoint.locator_kind,
                            base_url: endpoint.base_url,
                        })
                        .collect(),
                })
            }
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID => {
                let policy = EncryptedMediaPolicyV2::new(
                    self.media_format.clone(),
                    self.allowed_locator_kinds.clone(),
                    self.default_blob_endpoints
                        .iter()
                        .map(|endpoint| BlobStoreEndpointV2 {
                            locator_kind: endpoint.locator_kind.clone(),
                            base_url: endpoint.base_url.clone(),
                        }),
                )
                .map_err(AppError::InvalidEncryptedMedia)?;
                Ok(AppEncryptedMediaPolicy {
                    component_id: GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
                    version: EncryptedMediaVersion::V2,
                    allowed_locator_kinds: policy.allowed_locator_kinds,
                    default_blob_endpoints: policy
                        .default_blob_endpoints
                        .into_iter()
                        .map(|endpoint| AppBlobEndpoint {
                            locator_kind: endpoint.locator_kind,
                            base_url: endpoint.base_url,
                        })
                        .collect(),
                })
            }
            _ => Err(AppError::InvalidEncryptedMedia(
                "group has an unsupported encrypted media component".into(),
            )),
        }
    }
}

/// `image_key_hex`/`image_upload_key_hex` are key material; the hand-written
/// `Debug` impl below redacts them.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct AppGroupImageInput {
    pub(crate) image_hash_hex: String,
    pub(crate) image_key_hex: String,
    pub(crate) image_nonce_hex: String,
    pub(crate) image_upload_key_hex: String,
    pub(crate) media_type: Option<String>,
}

impl std::fmt::Debug for AppGroupImageInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppGroupImageInput")
            .field("image_hash_hex", &self.image_hash_hex)
            .field("image_key_hex", &"<redacted>")
            .field("image_nonce_hex", &self.image_nonce_hex)
            .field("image_upload_key_hex", &"<redacted>")
            .field("media_type", &self.media_type)
            .finish()
    }
}

impl Drop for AppGroupImageInput {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.image_key_hex.zeroize();
        self.image_upload_key_hex.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for AppGroupImageInput {}

impl AppGroupImageInput {
    /// Whether a usable image is present (matches the engine's all-or-nothing
    /// validation: hash, key, nonce, and media type must all be set).
    pub(crate) fn is_present(&self) -> bool {
        !self.image_hash_hex.is_empty()
            && !self.image_key_hex.is_empty()
            && !self.image_nonce_hex.is_empty()
            && self.media_type.is_some()
    }

    /// Decode the `marmot.group.blossom.image.v1` component wire format
    /// (`encode_component_vectors([hash, key, nonce, upload_key, media_type])`).
    /// Returns the default (absent) input when the component is empty.
    pub(crate) fn from_component_bytes(bytes: &[u8]) -> Option<Self> {
        let mut cursor = bytes;
        let image_hash = read_component_vector(&mut cursor)?;
        let image_key = zeroize::Zeroizing::new(read_component_vector(&mut cursor)?);
        let image_nonce = read_component_vector(&mut cursor)?;
        let image_upload_key = zeroize::Zeroizing::new(read_component_vector(&mut cursor)?);
        let media_type = read_component_vector(&mut cursor)?;
        if !cursor.is_empty() {
            return None;
        }
        let media_type = if media_type.is_empty() {
            None
        } else {
            Some(String::from_utf8(media_type).ok()?)
        };
        Some(Self {
            image_hash_hex: hex::encode(&image_hash),
            image_key_hex: hex::encode(image_key.as_slice()),
            image_nonce_hex: hex::encode(&image_nonce),
            image_upload_key_hex: hex::encode(image_upload_key.as_slice()),
            media_type,
        })
    }
}

/// Read a single QUIC-varint-length-prefixed byte vector, advancing the cursor.
fn read_component_vector(cursor: &mut &[u8]) -> Option<Vec<u8>> {
    let (len, width) = decode_quic_varint(cursor).ok()?;
    let len = len as usize;
    let rest = cursor.get(width..)?;
    if rest.len() < len {
        return None;
    }
    let (head, tail) = rest.split_at(len);
    *cursor = tail;
    Some(head.to_vec())
}

pub(crate) struct EventGroupProjection<'a> {
    pub(crate) nostr_routing: AppGroupNostrRoutingComponent,
    pub(crate) group_metadata: Option<&'a Group>,
    pub(crate) profile: AppGroupProfileComponent,
    pub(crate) admin_policy: AppGroupAdminPolicyComponent,
    pub(crate) admin_policy_incomplete: bool,
    pub(crate) message_retention: AppGroupMessageRetentionComponent,
    /// The [`CARRIED_OPAQUE_COMPONENTS`] the group's MLS state holds.
    pub(crate) opaque_components: Vec<AppGroupOpaqueComponent>,
    pub(crate) avatar_url: AppGroupAvatarUrlComponent,
    pub(crate) encrypted_media: AppGroupEncryptedMediaComponent,
    pub(crate) image: AppGroupImageInput,
    /// Unix seconds when this projection was read. A route change it reveals
    /// is recorded as replaced then.
    pub(crate) observed_at_secs: u64,
}

#[derive(Clone, Debug)]
pub(crate) enum GroupConfirmationProjection {
    Preserve,
    PendingWithoutWelcome,
    Accepted,
    /// Authenticated `ReInit` Welcome addressed to an own-account sibling when the
    /// predecessor chat was already accepted: clears `pending_confirmation`
    /// while preserving explicit `archived` standing.
    ReInitAutoAccepted {
        via_welcome_message_id_hex: String,
        welcomer_account_id_hex: Option<String>,
    },
    Welcome {
        explicitly_confirmed: bool,
        via_welcome_message_id_hex: String,
        welcomer_account_id_hex: Option<String>,
    },
}

/// Send-time preflight for admin actions. The engine stamps final authority
/// from the authenticated source state when the event is encrypted.
pub(crate) fn delete_moderation_grant(
    group: &Group,
    admins: &[[u8; 32]],
    sender_hex: &str,
) -> bool {
    group
        .members
        .iter()
        .any(|member| hex::encode(member.id.as_slice()) == sender_hex)
        && admins.iter().any(|admin| hex::encode(admin) == sender_hex)
}

#[cfg(test)]
mod disclosed_blockers_tests {
    use super::disclosed_blockers;
    use cgka_traits::MemberId;

    /// Every member learns whether its own account blocks, with its reason;
    /// only an active admin gets the list of blocking accounts.
    #[test]
    fn only_an_admin_gets_the_blocking_accounts() {
        let me = MemberId::new(vec![1; 32]);
        let other = MemberId::new(vec![2; 32]);
        let blockers = vec![(other.clone(), 'u'), (me.clone(), 'r')];

        assert_eq!(
            disclosed_blockers(blockers.clone(), &me, false),
            (Some('r'), Vec::new())
        );
        assert_eq!(
            disclosed_blockers(blockers.clone(), &me, true),
            (Some('r'), blockers.clone())
        );
        assert_eq!(
            disclosed_blockers(blockers[..1].to_vec(), &me, false),
            (None, Vec::new())
        );
    }
}

#[cfg(test)]
mod delete_moderation_grant_tests {
    use super::*;
    use cgka_traits::group::Member;
    use cgka_traits::types::{EpochId, MemberId};

    fn group_with(name: &str, member_count: usize) -> Group {
        Group {
            id: GroupId::new(vec![1u8; 16]),
            name: name.to_owned(),
            description: String::new(),
            epoch: EpochId(3),
            members: (0..member_count)
                .map(|index| Member {
                    id: MemberId::new(vec![index as u8; 32]),
                    credential: Vec::new(),
                })
                .collect(),
            required_capabilities: Default::default(),
            protocol_profile: cgka_traits::group::ProtocolProfile::Legacy,
            removed: false,
            unrecoverable: false,
            disbanded: None,
            join_epoch: EpochId(0),
            local_copy_install_epoch: EpochId(0),
            self_removed_sibling_slots: Default::default(),
            local_copy_welcome_created_at: None,
            local_copy_welcome_created_at_is_lower_bound: false,
            device_roster_departures: Vec::new(),
            leaf_incarnations: Default::default(),
            reinit_offers: Vec::new(),
            reinitialized: None,
            reinit_origin: None,
        }
    }

    const ADMIN: [u8; 32] = [0u8; 32];

    #[test]
    fn admin_in_named_group_gets_grant() {
        let group = group_with("ops", 3);
        assert!(delete_moderation_grant(
            &group,
            &[ADMIN],
            &hex::encode(ADMIN)
        ));
    }

    #[test]
    fn non_admin_sender_gets_no_grant() {
        let group = group_with("ops", 3);
        assert!(!delete_moderation_grant(
            &group,
            &[ADMIN],
            &hex::encode([1u8; 32])
        ));
    }

    #[test]
    fn unnamed_pair_allows_admin_removal() {
        let group = group_with("", 2);
        assert!(delete_moderation_grant(
            &group,
            &[ADMIN],
            &hex::encode(ADMIN)
        ));
        // Display names do not affect protocol authorization.
        let group = group_with("  ", 2);
        assert!(delete_moderation_grant(
            &group,
            &[ADMIN],
            &hex::encode(ADMIN)
        ));
    }

    #[test]
    fn named_pair_allows_admin_removal() {
        let group = group_with("pair", 2);
        assert!(delete_moderation_grant(
            &group,
            &[ADMIN],
            &hex::encode(ADMIN)
        ));
    }

    #[test]
    fn unnamed_larger_group_allows_admin_removal() {
        let group = group_with("", 3);
        assert!(delete_moderation_grant(
            &group,
            &[ADMIN],
            &hex::encode(ADMIN)
        ));
    }

    #[test]
    fn admin_without_a_current_member_leaf_gets_no_grant() {
        let group = group_with("ops", 3);
        let departed_admin = [7u8; 32];
        assert!(!delete_moderation_grant(
            &group,
            &[departed_admin],
            &hex::encode(departed_admin)
        ));
    }

    #[test]
    fn multiple_devices_and_display_name_do_not_change_admin_authority() {
        let mut group = group_with("\u{00a0}\u{2007}\u{3000}", 2);
        group.members.push(group.members[0].clone());
        assert!(delete_moderation_grant(
            &group,
            &[ADMIN],
            &hex::encode(ADMIN)
        ));
        group.name = "pair".into();
        assert!(delete_moderation_grant(
            &group,
            &[ADMIN],
            &hex::encode(ADMIN)
        ));
    }

    #[test]
    fn empty_admin_set_grants_nothing() {
        let group = group_with("ops", 3);
        assert!(!delete_moderation_grant(&group, &[], &hex::encode(ADMIN)));
    }
}

/// Strictly decode the inner Marmot app event from MLS plaintext and bind it to
/// the MLS-authenticated sender. Returns `None` (rejecting the message) when the
/// canonical id does not match or the inner `pubkey` is not the authenticated
/// sender — both are integrity failures that must not reach the timeline.
#[expect(
    clippy::too_many_arguments,
    reason = "payload, authenticated sender and receipt context are independent decode inputs"
)]
pub fn decode_received_event(
    payload: &[u8],
    sender_hex: &str,
    sender_display_name: Option<String>,
    group_id: &GroupId,
    source_epoch: u64,
    retention: Option<crate::AppMessageRetentionDecision>,
    source_message_id_hex: &str,
    source_received_at: u64,
    outer_transport_at: Option<u64>,
    allow_loopback_http: bool,
) -> Option<ReceivedMessage> {
    let event = match MarmotInnerEvent::decode(payload) {
        Ok(event) => event,
        Err(_) => {
            tracing::warn!(
                target: "marmot_app::ingest",
                method = "decode_received_event",
                "rejecting MLS application message: inner app event failed strict decode",
            );
            return None;
        }
    };
    if event.validate_sender(sender_hex).is_err() {
        tracing::warn!(
            target: "marmot_app::ingest",
            method = "decode_received_event",
            "rejecting MLS application message: inner author is not the authenticated sender",
        );
        return None;
    }
    if outer_transport_at.is_some_and(|outer| {
        outer.abs_diff(event.created_at) > crate::TRANSPORT_CURSOR_MAX_FUTURE_SKEW.as_secs()
    }) {
        tracing::warn!(
            target: "marmot_app::ingest",
            method = "decode_received_event",
            "outer transport timestamp differs materially from authenticated app timestamp",
        );
    }
    // Inner tags are opaque application content except for the frozen
    // encrypted-media validity rule. V1 made a malformed V1 reference fatal to
    // its carrying message; V2 changed rejection to attachment-local. Preserve
    // that version boundary instead of applying V2 behavior to legacy traffic.
    if (event.kind == MARMOT_APP_EVENT_KIND_CHAT
        || crate::messages::is_nip22_comment(event.kind, &event.tags))
        && !media_imeta_tags_preserve_message(&event.tags, allow_loopback_http)
    {
        tracing::warn!(
            target: "marmot_app::ingest",
            method = "decode_received_event",
            "rejecting MLS application message: structurally invalid encrypted media V1 reference",
        );
        return None;
    }
    Some(ReceivedMessage {
        authority: None,
        message_id_hex: event.id,
        source_message_id_hex: source_message_id_hex.to_owned(),
        sender: sender_hex.to_owned(),
        sender_display_name,
        group_id: group_id.clone(),
        source_epoch,
        retention,
        plaintext: event.content,
        kind: event.kind,
        tags: event.tags,
        recorded_at: event.created_at,
        received_at: source_received_at,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "the observed event plus each account-state table it updates"
)]
pub(crate) fn observe_event(
    state: &mut AccountState,
    display_names: &HashMap<String, String>,
    summary: &mut SyncSummary,
    event: &GroupEvent,
    group_projection: Option<&EventGroupProjection<'_>>,
    source_message_id_hex: &str,
    source_received_at: u64,
    outer_transport_at: Option<u64>,
    allow_loopback_http: bool,
) -> Option<ReceivedMessage> {
    match event {
        GroupEvent::GroupJoined { group_id, .. } | GroupEvent::GroupCreated { group_id } => {
            if let Some(projection) = group_projection {
                add_group(
                    state,
                    group_id,
                    projection,
                    match event {
                        GroupEvent::GroupCreated { .. } => GroupConfirmationProjection::Accepted,
                        GroupEvent::GroupJoined {
                            via_welcome,
                            welcomer,
                            explicitly_confirmed,
                            forwarded,
                            ..
                        } => GroupConfirmationProjection::Welcome {
                            explicitly_confirmed: *explicitly_confirmed,
                            via_welcome_message_id_hex: hex::encode(via_welcome.as_slice()),
                            // A sibling Welcome's author is this account; the
                            // invitation came from whoever its sender names.
                            welcomer_account_id_hex: forwarded.inviter.map(hex::encode).or_else(
                                || {
                                    welcomer
                                        .as_ref()
                                        .map(|member_id| hex::encode(member_id.as_slice()))
                                },
                            ),
                        },
                        _ => GroupConfirmationProjection::Preserve,
                    },
                );
            }
            summary.joined_groups.push(group_id.clone());
            summary.events.push(event.clone());
            None
        }
        GroupEvent::MessageReceived {
            group_id,
            sender,
            epoch,
            payload,
            retention,
            authority,
            ..
        } => {
            if let Some(projection) = group_projection {
                add_group(
                    state,
                    group_id,
                    projection,
                    GroupConfirmationProjection::Preserve,
                );
            }
            let sender_hex = hex::encode(sender.as_slice());
            let sender_display_name = display_names.get(&sender_hex).cloned();
            // The MLS layer authenticated `sender`; the inner Nostr-shaped event
            // must (1) carry a valid canonical id and (2) name `sender` as its
            // author. Reject anything that fails either check rather than
            // rendering an unauthenticated or tampered payload. Media reference
            // structure is checked inside `decode_received_event` only to retain
            // frozen V1's message-fatal rule. V2 rejection is attachment-local,
            // and locator-kind policy gates fetchability at download time rather
            // than delivery.
            let mut message = decode_received_event(
                payload,
                &sender_hex,
                sender_display_name,
                group_id,
                epoch.0,
                *retention,
                source_message_id_hex,
                source_received_at,
                outer_transport_at,
                allow_loopback_http,
            )?;
            message.authority = *authority;
            // A device-group kind is read only in the device group this
            // account trusts, whose events never reach a chat's projection.
            // Anywhere else it is no message: no host summary, no stored row,
            // no notification.
            if crate::client::device_group::is_device_group_kind(message.kind) {
                tracing::debug!(
                    target: "marmot_app::groups",
                    method = "observe_event",
                    kind = message.kind,
                    "ignoring a device-group kind outside the device group",
                );
                return None;
            }
            // A `ReInit` KeyPackage request or offer (kinds 462 and 463) is
            // protocol traffic the session runtime answers: no host summary,
            // no stored row, no unread count, no notification.
            if crate::messages::is_reinit_kind(message.kind) {
                return None;
            }
            // Gossip remains available to native ingestion, but must never enter
            // the host message summary, including a partially applied batch.
            if !crate::notifications::is_push_gossip_kind(message.kind) {
                summary.messages.push(message.clone());
            }
            summary.events.push(host_group_event(event));
            Some(message)
        }
        _ => {
            if let (Some(group_id), Some(projection)) = (event_group_id(event), group_projection) {
                add_group(
                    state,
                    group_id,
                    projection,
                    GroupConfirmationProjection::Preserve,
                );
            }
            summary.events.push(host_group_event(event));
            None
        }
    }
}

/// The copy of an engine event that hosts receive. A departure's removed leaves
/// and a message's sender leaf are device destinations MDK consumes itself, so
/// no leaf index reaches a host. Hosts still learn which accounts left, and
/// `LocalGroupCopyTerminated` tells them when this device's own leaf was
/// removed.
pub(crate) fn host_group_event(event: &GroupEvent) -> GroupEvent {
    match event {
        GroupEvent::MessageReceived {
            sender_leaf_index: Some(_),
            ..
        } => {
            let mut event = event.clone();
            if let GroupEvent::MessageReceived {
                sender_leaf_index, ..
            } = &mut event
            {
                *sender_leaf_index = None;
            }
            event
        }
        GroupEvent::GroupMemberLeavesRemoved {
            group_id,
            epoch,
            departed_members,
            ..
        } => GroupEvent::GroupMemberLeavesRemoved {
            group_id: group_id.clone(),
            epoch: *epoch,
            leaves: Vec::new(),
            departed_members: departed_members.clone(),
        },
        event => event.clone(),
    }
}

pub(crate) fn event_group_id(event: &GroupEvent) -> Option<&GroupId> {
    match event {
        GroupEvent::LocalGroupCopyTerminated { group_id, .. }
        | GroupEvent::LocalGroupCopyRestored { group_id }
        | GroupEvent::QueuedIntentRefused { group_id, .. }
        | GroupEvent::GroupChangeNotDelivered { group_id, .. }
        | GroupEvent::GroupMemberLeavesRemoved { group_id, .. }
        | GroupEvent::GroupCreated { group_id }
        | GroupEvent::GroupJoined { group_id, .. }
        | GroupEvent::TransportObjectResourceRefused { group_id, .. }
        | GroupEvent::MessageReceived { group_id, .. }
        | GroupEvent::AppMessageInvalidated { group_id, .. }
        | GroupEvent::GroupStateChanged { group_id, .. }
        | GroupEvent::EpochChanged { group_id, .. }
        | GroupEvent::CommitRolledBack { group_id, .. }
        | GroupEvent::GroupStateInvalidated { group_id, .. }
        | GroupEvent::GroupStateRevalidated { group_id, .. }
        | GroupEvent::GroupUnrecoverable { group_id, .. }
        | GroupEvent::PendingCommitRecovered { group_id, .. }
        | GroupEvent::GroupHydrationQuarantined { group_id, .. }
        | GroupEvent::GroupHydrationRecovered { group_id, .. } => Some(group_id),
    }
}

pub(crate) fn add_group(
    state: &mut AccountState,
    group_id: &GroupId,
    projection: &EventGroupProjection<'_>,
    confirmation: GroupConfirmationProjection,
) {
    if let Some(existing) = state.groups.get_mut(group_id) {
        existing.refresh_from_group(projection);
        existing.apply_confirmation_state(confirmation);
        return;
    }
    let mut group = AppGroupRecord::from_group(
        group_id,
        projection.nostr_routing.clone(),
        projection.group_metadata,
        projection.admin_policy.clone(),
        projection.message_retention.clone(),
        projection.opaque_components.clone(),
        projection.avatar_url.clone(),
        projection.encrypted_media.clone(),
        projection.image.clone(),
    );
    group.profile = projection.profile.clone();
    if let Some(metadata) = projection.group_metadata {
        group.set_direct_member_ids_from_roster(&metadata.members);
    }
    group.apply_confirmation_state(confirmation);
    state.groups.push(group);
}

/// Decide whether per-endpoint publish failures should abort an app-layer
/// operation, gated on how the underlying MLS pending state resolved.
/// Application sends check their own fanout's outcome first: the MLS
/// resolution in this batch may belong to a different operation.
///
/// A `PublishFailure` lands in `effects.failures` whenever an outbound message
/// fails to reach the required acknowledgement count. On its own that is *not*
/// enough to know whether the operation succeeded: the runtime confirms a
/// create/commit once it is durably live (e.g. a create whose commit is at
/// epoch 1 with at least one welcome exposed), even if some welcomes or relays
/// were unreached. Dropping the local app projection in that case strands the
/// creator with a confirmed MLS group its own UI never recorded, while invitees
/// who did receive a welcome see a real group (mdk#428).
///
/// Resolution semantics:
/// - no failures: success.
/// - any pending `RolledBack`: the commit/create was reverted at the MLS layer,
///   so the publish failure is a genuine hard error the caller must see.
/// - any pending `Confirmed` (and none rolled back): confirmed-but-partial. The
///   operation is live at its new epoch; unreached endpoints are recoverable
///   "ghost member" conditions. Keep the local projection (caller still runs
///   `add_group` / `save_state`) and surface a soft warning only.
/// - a canonical founding create has an immediate `GroupCreated` event and no
///   pending resolution. If every flat publish failure is paired with a
///   structured Welcome failure, the group itself succeeded and only its
///   independently retryable Welcome deliveries remain outstanding.
/// - failures with no pending resolution at all (e.g. a plain application
///   message or proposal publish that never landed): hard error, as before.
///
/// Call this from
/// `AppClient::observe_recovery_evidence_then_fail_if_publish_failed` rather
/// than directly. Gating an effects batch without first observing its
/// epoch-gap recovery evidence drops any one-shot
/// `TransportObjectResourceRefused` the batch carries, and any `EpochChanged`
/// passage that would have ended a stall run; the seams that already observe
/// explicitly are the only exception.
pub(crate) fn fail_if_publish_failed(
    effects: &marmot_session::AccountDeviceEffects,
) -> Result<(), AppError> {
    if effects.failures.is_empty() {
        return Ok(());
    }

    let mut any_confirmed = false;
    let mut any_rolled_back = false;
    for resolution in &effects.pending {
        match resolution {
            marmot_session::PendingResolution::Confirmed { .. } => any_confirmed = true,
            marmot_session::PendingResolution::RolledBack { .. } => any_rolled_back = true,
        }
    }

    if any_rolled_back {
        return Err(publish_failure_error(&effects.failures));
    }

    if any_confirmed {
        tracing::warn!(
            target: "marmot_app",
            method = "fail_if_publish_failed",
            failures = effects.failures.len(),
            "publish reached insufficient endpoints but pending state confirmed; \
             treating unreached endpoints as recoverable and keeping local projection"
        );
        return Ok(());
    }

    let canonical_create_with_only_welcome_failures = effects
        .events
        .iter()
        .any(|event| matches!(event, GroupEvent::GroupCreated { .. }))
        && !effects.welcome_failures.is_empty()
        && effects.failures.iter().all(|failure| {
            effects
                .welcome_failures
                .iter()
                .any(|welcome| welcome.message_id == failure.message_id)
        });
    if canonical_create_with_only_welcome_failures {
        tracing::warn!(
            target: "marmot_app",
            method = "fail_if_publish_failed",
            failures = effects.failures.len(),
            "founding group is canonical but one or more Welcome deliveries remain pending"
        );
        return Ok(());
    }

    Err(publish_failure_error(&effects.failures))
}

pub(crate) fn publish_failure_error(failures: &[marmot_session::PublishFailure]) -> AppError {
    if !failures.is_empty() && failures.iter().all(|failure| failure.no_usable_relay) {
        return AppError::NoUsableRelay;
    }
    if let Some(cause) = failures.first().and_then(|failure| failure.oversized)
        && failures
            .iter()
            .all(|failure| failure.oversized == Some(cause))
    {
        return AppError::EventTooLarge {
            artifact: cause.artifact,
            size_class: cause.size_class,
        };
    }
    AppError::Publish(
        failures
            .iter()
            .map(|failure| failure.reason.as_str())
            .collect::<Vec<_>>()
            .join("; "),
    )
}

pub(crate) fn send_summary_from_effects(
    effects: &marmot_session::AccountDeviceEffects,
) -> SendSummary {
    SendSummary {
        published: effects
            .reports
            .iter()
            .filter(|report| report.accepted_count() > 0)
            .count(),
        message_ids: effects
            .reports
            .iter()
            .filter(|report| report.accepted_count() > 0)
            .map(|report| hex::encode(report.message_id.as_slice()))
            .collect(),
        accept_disposition: accept_disposition_from_effects(effects),
        maintenance_disposition: effects.maintenance_disposition,
    }
}

/// Whether a group-state send pass was published or retained (mdk#1177).
///
/// Any retained intent makes the pass accepted-pending. These callers send
/// group-state intents, which the engine only queues as a whole — it never
/// splits one into a published and a retained half — so a non-empty queue is
/// this send's own outcome.
///
/// The application-message path deliberately does not use this: it has a
/// per-message answer in `effects.published_app_messages` and reports that,
/// because one pass can publish unrelated work alongside a retained message.
pub(crate) fn accept_disposition_from_effects(
    effects: &marmot_session::AccountDeviceEffects,
) -> cgka_traits::SendAcceptDisposition {
    if effects
        .reports
        .iter()
        .any(|report| report.accepted_count() > 0)
    {
        cgka_traits::SendAcceptDisposition::Published
    } else if !effects.unresolved_publishes.is_empty() {
        cgka_traits::SendAcceptDisposition::CompletionUnknown
    } else if effects.queued.is_empty() {
        cgka_traits::SendAcceptDisposition::Published
    } else {
        cgka_traits::SendAcceptDisposition::AcceptedPending
    }
}

pub(crate) fn validate_group_profile(name: &str, description: &str) -> Result<(), AppError> {
    if name.len() > 256 {
        return Err(AppError::InvalidGroupProfile(
            "name must be at most 256 UTF-8 bytes".into(),
        ));
    }
    if description.len() > 4096 {
        return Err(AppError::InvalidGroupProfile(
            "description must be at most 4096 UTF-8 bytes".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod avatar_url_tests {
    use super::*;

    #[test]
    fn avatar_url_component_round_trips_through_bytes() {
        let component = AppGroupAvatarUrlComponent::new(
            "https://cdn.example.com/a.png".to_owned(),
            Some("512x512".to_owned()),
            Some("thumbhash-bytes".to_owned()),
        )
        .unwrap();
        assert!(component.present);

        let data = component.to_app_component_data().unwrap();
        let decoded = AppGroupAvatarUrlComponent::from_bytes(&data.data);
        assert_eq!(decoded, component);
        assert_eq!(decoded.url, "https://cdn.example.com/a.png");
        assert_eq!(decoded.dim.as_deref(), Some("512x512"));
        assert_eq!(decoded.thumbhash.as_deref(), Some("thumbhash-bytes"));
    }

    #[test]
    fn absent_avatar_round_trips_and_is_engine_valid_bytes() {
        let absent = AppGroupAvatarUrlComponent::absent();
        assert!(!absent.present);
        // Clearing the avatar must produce non-empty, decodable bytes.
        let data = absent.to_app_component_data().unwrap();
        assert!(!data.data.is_empty());
        assert!(!AppGroupAvatarUrlComponent::from_bytes(&data.data).present);
    }

    #[test]
    fn non_https_avatar_url_is_rejected() {
        let err =
            AppGroupAvatarUrlComponent::new("http://cdn.example.com/a.png".to_owned(), None, None)
                .unwrap_err();
        assert!(matches!(err, AppError::InvalidGroupAvatarUrl(_)));
    }
}

#[cfg(test)]
mod confirmation_state_tests {
    use super::*;

    fn test_record() -> AppGroupRecord {
        let routing = AppGroupNostrRoutingComponent::new(NostrRoutingV1 {
            nostr_group_id: [0u8; 32],
            relays: vec!["wss://relay.example.com".to_owned()],
        })
        .expect("routing component");
        AppGroupRecord::new(
            hex::encode([1u8; 32]),
            routing,
            "group".to_owned(),
            "desc".to_owned(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        )
    }

    fn pending(via_welcome: &str, welcomer: Option<&str>) -> GroupConfirmationProjection {
        GroupConfirmationProjection::Welcome {
            explicitly_confirmed: false,
            via_welcome_message_id_hex: via_welcome.to_owned(),
            welcomer_account_id_hex: welcomer.map(str::to_owned),
        }
    }

    // A genuine re-invite (a new GroupJoined carrying a *different* welcome id)
    // after the user accepted must re-surface the group as pending and record
    // the new welcome/welcomer. Regression test for mdk#184.
    #[test]
    fn reinvite_after_accept_resurfaces_as_pending() {
        let mut record = test_record();

        record.apply_confirmation_state(pending("welcome-1", Some("welcomer-1")));
        assert!(record.pending_confirmation);

        // User accepts: pending cleared, welcome id retained.
        record.apply_confirmation_state(GroupConfirmationProjection::Accepted);
        assert!(!record.pending_confirmation);
        assert_eq!(
            record.via_welcome_message_id_hex.as_deref(),
            Some("welcome-1")
        );

        // Genuine re-invite: a different welcome id must re-mark pending and
        // update the recorded welcome/welcomer fields.
        record.apply_confirmation_state(pending("welcome-2", Some("welcomer-2")));
        assert!(record.pending_confirmation);
        assert!(!record.archived);
        assert_eq!(
            record.via_welcome_message_id_hex.as_deref(),
            Some("welcome-2")
        );
        assert_eq!(
            record.welcomer_account_id_hex.as_deref(),
            Some("welcomer-2")
        );
    }

    // A new invitation is pending but does not restore explicit archive intent.
    #[test]
    fn reinvite_after_decline_preserves_archive_until_supported_rejoin() {
        let mut record = test_record();
        record.apply_confirmation_state(pending("welcome-1", None));

        // Simulate decline: leave + archive, pending cleared, welcome retained.
        record.pending_confirmation = false;
        record.archived = true;

        record.apply_confirmation_state(pending("welcome-2", Some("welcomer-2")));
        assert!(record.pending_confirmation);
        assert!(record.archived);
        assert_eq!(
            record.via_welcome_message_id_hex.as_deref(),
            Some("welcome-2")
        );
        assert_eq!(
            record.welcomer_account_id_hex.as_deref(),
            Some("welcomer-2")
        );
    }

    #[test]
    fn acceptance_preserves_archive_and_consented_rejoin_restores_once() {
        let mut record = test_record();
        record.apply_confirmation_state(pending("old", None));
        record.archived = true;
        record.apply_confirmation_state(GroupConfirmationProjection::Accepted);
        assert!(record.archived);
        assert!(!record.pending_confirmation);
        let rejoin = GroupConfirmationProjection::Welcome {
            explicitly_confirmed: true,
            via_welcome_message_id_hex: "new".into(),
            welcomer_account_id_hex: None,
        };
        record.apply_confirmation_state(rejoin.clone());
        assert!(!record.archived);
        assert!(!record.pending_confirmation);
        record.archived = true;
        record.apply_confirmation_state(rejoin);
        assert!(record.archived, "replayed join cannot undo a later archive");
    }

    // A true replay (same welcome id on an already-resolved group) must NOT
    // re-mark pending — otherwise an accepted/declined group would bounce back
    // to the invite list on every redelivered GroupJoined.
    #[test]
    fn replay_same_welcome_id_does_not_resurface() {
        let mut record = test_record();
        record.apply_confirmation_state(pending("welcome-1", Some("welcomer-1")));
        record.apply_confirmation_state(GroupConfirmationProjection::Accepted);
        assert!(!record.pending_confirmation);

        // Redelivery of the same welcome id is a replay: stay resolved.
        record.apply_confirmation_state(pending("welcome-1", Some("welcomer-1")));
        assert!(!record.pending_confirmation);
        assert_eq!(
            record.via_welcome_message_id_hex.as_deref(),
            Some("welcome-1")
        );
    }

    // While a group is still pending, a redelivered welcome (same or different
    // id) keeps it pending and refreshes the welcome metadata.
    #[test]
    fn pending_record_keeps_pending_on_redelivery() {
        let mut record = test_record();
        record.apply_confirmation_state(pending("welcome-1", Some("welcomer-1")));
        assert!(record.pending_confirmation);

        record.apply_confirmation_state(pending("welcome-2", Some("welcomer-2")));
        assert!(record.pending_confirmation);
        assert_eq!(
            record.via_welcome_message_id_hex.as_deref(),
            Some("welcome-2")
        );
    }
}

#[cfg(test)]
mod inner_tag_tests {
    use super::*;

    fn decode_with_tags(tags: Vec<Vec<String>>) -> Option<ReceivedMessage> {
        let pubkey = "aa".repeat(32);
        let event =
            MarmotInnerEvent::new(pubkey.clone(), 1, MARMOT_APP_EVENT_KIND_CHAT, tags, "hi");
        let payload = event.encode().unwrap();
        decode_received_event(
            &payload,
            &pubkey,
            None,
            &GroupId::new(vec![0x01; 32]),
            1,
            None,
            &"00".repeat(32),
            0,
            None,
            false,
        )
    }

    // `h`/`p`/`relays`/`expiration` were the old "transport routing tag" denylist;
    // on the inner event they are application content and must pass through.
    #[test]
    fn inner_tags_are_not_policed() {
        for name in ["h", "p", "relays", "expiration", "e", "k"] {
            assert!(
                decode_with_tags(vec![vec![name.to_string(), "ab".repeat(32)]]).is_some(),
                "inner tag {name} must pass through as application content"
            );
        }
    }

    // Accepted tags reach the app projection intact (e.g. a NIP-25 reaction's `e`
    // target and `p` author), not just survive decode.
    #[test]
    fn decoded_event_preserves_tags() {
        let message = decode_with_tags(vec![
            vec!["p".to_string(), "ab".repeat(32)],
            vec!["e".to_string(), "cd".repeat(32)],
        ])
        .expect("event with inner tags is accepted");
        assert_eq!(
            message.tags,
            vec![
                vec!["p".to_string(), "ab".repeat(32)],
                vec!["e".to_string(), "cd".repeat(32)],
            ]
        );
    }
}

#[cfg(test)]
mod fail_if_publish_failed_tests {
    use super::*;
    use cgka_traits::engine_state::PendingStateRef;
    use cgka_traits::{
        GroupId, MemberId, MessageId, TransportEndpoint, TransportEndpointReceipt,
        TransportPublishReport,
    };
    use marmot_session::{
        AccountDeviceEffects, PendingResolution, PublishFailure, UnresolvedPublish,
        UnresolvedPublishReason, WelcomeDeliveryFailure,
    };

    fn failure(reason: &str) -> PublishFailure {
        PublishFailure {
            oversized: None,
            no_usable_relay: false,
            message_id: MessageId::new(vec![0xab; 32]),
            reason: reason.to_owned(),
        }
    }

    fn pending_ref() -> PendingStateRef {
        PendingStateRef::new(7)
    }

    #[test]
    fn no_failures_is_ok() {
        let effects = AccountDeviceEffects::default();
        assert!(fail_if_publish_failed(&effects).is_ok());
    }

    #[test]
    fn unresolved_publish_is_non_failure_with_typed_completion_unknown_disposition() {
        let mut effects = AccountDeviceEffects::default();
        effects.unresolved_publishes.push(UnresolvedPublish {
            message_id: MessageId::new(vec![0xac; 32]),
            reason: UnresolvedPublishReason::AcknowledgementUnknown,
        });

        assert!(fail_if_publish_failed(&effects).is_ok());
        assert_eq!(
            accept_disposition_from_effects(&effects),
            cgka_traits::SendAcceptDisposition::CompletionUnknown
        );
    }

    #[test]
    fn accepted_report_is_published_even_when_sibling_fanout_remains_unresolved() {
        let mut effects = AccountDeviceEffects::default();
        let message_id = MessageId::new(vec![0xad; 32]);
        effects.reports.push(TransportPublishReport {
            message_id: message_id.clone(),
            accepted: vec![TransportEndpointReceipt {
                endpoint: TransportEndpoint("wss://accepted.example".into()),
                accepted_at: None,
                ack_kind: None,
            }],
            failed: Vec::new(),
            required_acks: 1,
        });
        effects.unresolved_publishes.push(UnresolvedPublish {
            message_id,
            reason: UnresolvedPublishReason::AcknowledgementUnknown,
        });

        assert_eq!(
            accept_disposition_from_effects(&effects),
            cgka_traits::SendAcceptDisposition::Published
        );
    }

    // mdk#428: a confirmed-but-partial create/commit (pending Confirmed,
    // welcomes/relays unreached) must NOT abort the app-layer projection. The
    // group is live at its new epoch; unreached endpoints are recoverable.
    #[test]
    fn confirmed_partial_publish_is_soft_pass() {
        let mut effects = AccountDeviceEffects::default();
        effects
            .failures
            .push(failure("insufficient publish acknowledgements"));
        effects.pending.push(PendingResolution::Confirmed {
            pending: pending_ref(),
        });
        assert!(
            fail_if_publish_failed(&effects).is_ok(),
            "confirmed-but-partial create must keep the local projection (mdk#428)"
        );
    }

    // A rolled-back pending means the commit/create was reverted at the MLS
    // layer, so the publish failure is a genuine hard error.
    #[test]
    fn rolled_back_publish_is_hard_error() {
        let mut effects = AccountDeviceEffects::default();
        effects
            .failures
            .push(failure("insufficient publish acknowledgements"));
        effects.pending.push(PendingResolution::RolledBack {
            pending: pending_ref(),
        });
        let err = fail_if_publish_failed(&effects).unwrap_err();
        assert!(matches!(err, AppError::Publish(_)));
    }

    // A plain application-message/proposal publish carries no pending
    // resolution; a failure there means the message never landed, so it stays a
    // hard error (preserves pre-#428 behavior).
    #[test]
    fn failure_without_pending_is_hard_error() {
        let mut effects = AccountDeviceEffects::default();
        effects.failures.push(failure("relay rejected"));
        let err = fail_if_publish_failed(&effects).unwrap_err();
        assert!(matches!(err, AppError::Publish(_)));
    }

    // mdk#3305: a send fails as having no usable relay only when every one of
    // its failures had none; a failure some relay answered keeps the generic
    // error, which another attempt or relay could change.
    #[test]
    fn no_usable_relay_needs_every_failure_to_have_none() {
        let no_usable_relay = PublishFailure {
            no_usable_relay: true,
            ..failure("insufficient publish acknowledgements")
        };
        let mut effects = AccountDeviceEffects::default();
        effects.failures.push(no_usable_relay.clone());
        let err = fail_if_publish_failed(&effects).unwrap_err();
        assert!(matches!(err, AppError::NoUsableRelay), "{err:?}");

        effects.failures.push(failure("relay rejected"));
        let err = fail_if_publish_failed(&effects).unwrap_err();
        assert!(matches!(err, AppError::Publish(_)), "{err:?}");
    }

    #[test]
    fn canonical_founding_create_with_only_welcome_failures_is_soft_pass() {
        let mut effects = AccountDeviceEffects::default();
        let publish_failure = failure("welcome inbox unavailable");
        effects.failures.push(publish_failure.clone());
        effects.events.push(GroupEvent::GroupCreated {
            group_id: GroupId::new(vec![0xcd; 16]),
        });
        effects.welcome_failures.push(WelcomeDeliveryFailure {
            size_class: None,
            message_id: publish_failure.message_id,
            recipient: MemberId::new(vec![0xef; 32]),
            group_id: Some(GroupId::new(vec![0xcd; 16])),
            reason: publish_failure.reason,
        });

        assert!(
            fail_if_publish_failed(&effects).is_ok(),
            "canonical group creation must not be reported as failed solely because a Welcome is pending"
        );
    }

    #[test]
    fn group_created_event_does_not_soften_an_unrelated_publish_failure() {
        let mut effects = AccountDeviceEffects::default();
        effects.failures.push(failure("unrelated publish failed"));
        effects.events.push(GroupEvent::GroupCreated {
            group_id: GroupId::new(vec![0xcd; 16]),
        });
        effects.welcome_failures.push(WelcomeDeliveryFailure {
            size_class: None,
            message_id: MessageId::new(vec![0x11; 32]),
            recipient: MemberId::new(vec![0xef; 32]),
            group_id: Some(GroupId::new(vec![0xcd; 16])),
            reason: "different Welcome".into(),
        });

        assert!(matches!(
            fail_if_publish_failed(&effects),
            Err(AppError::Publish(_))
        ));
    }

    // A mixed resolution where any pending rolled back must hard-fail even if
    // another pending confirmed: a reverted commit is not recoverable.
    #[test]
    fn rolled_back_dominates_confirmed() {
        let mut effects = AccountDeviceEffects::default();
        effects.failures.push(failure("insufficient acks"));
        effects.pending.push(PendingResolution::Confirmed {
            pending: PendingStateRef::new(1),
        });
        effects.pending.push(PendingResolution::RolledBack {
            pending: PendingStateRef::new(2),
        });
        let err = fail_if_publish_failed(&effects).unwrap_err();
        assert!(matches!(err, AppError::Publish(_)));
    }

    // The hard-error message joins all failure reasons, unchanged from the
    // original contract.
    #[test]
    fn only_matching_definitive_size_failures_become_a_typed_error() {
        let cause = marmot_session::OversizedEvent {
            artifact: crate::OversizedArtifact::Commit,
            size_class: crate::EventSizeClass::Under64Kib,
        };
        let mut first = failure("relay rejected event (too-large)");
        first.oversized = Some(cause);
        let mut second = first.clone();
        let mut effects = AccountDeviceEffects {
            failures: vec![first.clone(), second.clone()],
            ..Default::default()
        };
        assert!(matches!(
            fail_if_publish_failed(&effects),
            Err(AppError::EventTooLarge {
                artifact: crate::OversizedArtifact::Commit,
                size_class: crate::EventSizeClass::Under64Kib,
            })
        ));
        second.oversized = None;
        effects.failures[1] = second.clone();
        assert!(matches!(
            fail_if_publish_failed(&effects),
            Err(AppError::Publish(_))
        ));
        second.oversized = Some(marmot_session::OversizedEvent {
            artifact: cause.artifact,
            size_class: crate::EventSizeClass::Over4Mib,
        });
        effects.failures[1] = second.clone();
        assert!(matches!(
            fail_if_publish_failed(&effects),
            Err(AppError::Publish(_))
        ));
        second.oversized = Some(marmot_session::OversizedEvent {
            artifact: crate::OversizedArtifact::Welcome,
            size_class: cause.size_class,
        });
        effects.failures[1] = second;
        assert!(matches!(
            fail_if_publish_failed(&effects),
            Err(AppError::Publish(_))
        ));
        effects.failures = vec![first];
        effects.pending.push(PendingResolution::Confirmed {
            pending: pending_ref(),
        });
        assert!(
            fail_if_publish_failed(&effects).is_ok(),
            "typed cause never replaces an already confirmed outcome"
        );
    }

    #[test]
    fn hard_error_joins_all_failure_reasons() {
        let mut effects = AccountDeviceEffects::default();
        effects.failures.push(failure("reason-a"));
        effects.failures.push(failure("reason-b"));
        match fail_if_publish_failed(&effects).unwrap_err() {
            AppError::Publish(msg) => assert_eq!(msg, "reason-a; reason-b"),
            other => panic!("expected AppError::Publish, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod group_roster_api_tests {
    use super::*;
    use std::collections::HashMap;

    use cgka_traits::NostrRoutingV1;

    fn test_record() -> AppGroupRecord {
        let routing = AppGroupNostrRoutingComponent::new(NostrRoutingV1 {
            nostr_group_id: [0u8; 32],
            relays: vec!["wss://relay.example.com".to_owned()],
        })
        .expect("routing component");
        AppGroupRecord::new(
            hex::encode([1u8; 16]),
            routing,
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        )
    }

    #[test]
    fn app_group_roster_carries_self_membership_and_epoch_revision() {
        let mut record = test_record();
        record.self_membership = SelfMembership::Removed;
        let self_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";
        let self_id_bytes = hex::decode(self_id)
            .expect("self id hex")
            .try_into()
            .expect("32-byte self id");
        record.admin_policy = AppGroupAdminPolicyComponent::new(vec![self_id_bytes]);
        let members = vec![AppGroupMemberRecord {
            member_id_hex: self_id.to_owned(),
            account: Some("alice".to_owned()),
            local: true,
            device_count: 1,
        }];
        let mls_state = AppGroupMlsState {
            group_id_hex: record.group_id_hex.clone(),
            protocol_profile: AppProtocolProfile::Current,
            lifecycle_state: AppGroupLifecycleState::Stable,
            epoch: 7,
            ciphersuite: cgka_traits::DEFAULT_CIPHERSUITE_ID,
            encryption_status: AppGroupEncryptionStatus::Classical,
            member_count: 1,
            leaf_count: 1,
            unrecoverable: false,
            convergence_parked: false,
            required_app_components: Vec::new(),
            disbanding_enabled: false,
            disbanding: false,
            has_disbanding_blockers: false,
            own_account_blocks_disbanding: false,
            disbanding_blockers: Vec::new(),
            disband_request: None,
        };
        let roster = app_group_roster_from_session(
            AppGroupRosterSession {
                group_record: record,
                members,
                mls_state,
            },
            self_id,
            HashMap::from([(self_id.to_owned(), "Alice".to_owned())]),
        );
        assert_eq!(roster.epoch, 7);
        assert_eq!(roster.roster_revision, 30);
        assert_eq!(roster.self_membership, SelfMembership::Removed);
        assert_eq!(roster.member_count, 1);
        assert_eq!(roster.lifecycle_state, AppGroupLifecycleState::Stable);
        assert_eq!(roster.members.len(), 1);
        assert!(roster.members[0].is_admin);
        assert!(roster.members[0].is_self);
        assert_eq!(roster.members[0].display_name.as_deref(), Some("Alice"));
    }

    fn leaves(accounts: &[u8]) -> Vec<cgka_traits::group::Member> {
        accounts
            .iter()
            .map(|account| cgka_traits::group::Member {
                id: MemberId::new(vec![*account; 32]),
                credential: Vec::new(),
            })
            .collect()
    }

    #[test]
    fn member_accounts_list_each_account_once_with_its_devices() {
        let members = leaves(&[0xaa, 0xbb, 0xbb, 0xcc, 0xaa]);
        assert_eq!(
            member_accounts(&members),
            vec![
                (MemberId::new(vec![0xaa; 32]), 2),
                (MemberId::new(vec![0xbb; 32]), 2),
                (MemberId::new(vec![0xcc; 32]), 1),
            ]
        );
        assert_eq!(member_account_count(&members), 3);
    }

    /// Two accounts are a two-person roster however many devices either has;
    /// one account on two devices is not.
    #[test]
    fn two_person_roster_follows_accounts_not_leaves() {
        let pair = Some(vec!["aa".repeat(32), "bb".repeat(32)]);
        for roster in [
            &[0xaa, 0xbb][..],
            &[0xaa, 0xbb, 0xbb],
            &[0xaa, 0xaa, 0xbb],
            &[0xbb, 0xaa, 0xbb, 0xaa],
        ] {
            let mut record = test_record();
            record.profile.name = String::new();
            record.set_direct_member_ids_from_roster(&leaves(roster));
            assert_eq!(record.presentation_member_ids_hex, pair, "{roster:?}");
            assert_eq!(record.direct_member_ids_hex, pair, "{roster:?}");
        }
        for roster in [
            &[0xaa, 0xaa][..],
            &[0xaa, 0xbb, 0xcc],
            &[0xaa, 0xbb, 0xbb, 0xcc],
        ] {
            let mut record = test_record();
            record.profile.name = String::new();
            record.set_direct_member_ids_from_roster(&leaves(roster));
            assert_eq!(record.presentation_member_ids_hex, None, "{roster:?}");
            assert_eq!(record.direct_member_ids_hex, None, "{roster:?}");
        }
    }

    #[test]
    fn observe_event_omits_rejected_and_protocol_messages_from_summary_events() {
        let group_id = GroupId::new(vec![0x42; 16]);
        let sender = MemberId::new(vec![0x11; 32]);
        let sender_hex = hex::encode(sender.as_slice());
        let mut state = AccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: None,
            groups: Vec::new().into(),
        };
        let display_names = HashMap::new();

        // 1. Payload that fails `decode_received_event` (invalid inner JSON).
        let mut summary = SyncSummary::default();
        let malformed = GroupEvent::MessageReceived {
            group_id: group_id.clone(),
            message_id: cgka_traits::MessageId::new(vec![0xaa; 32]),
            sender: sender.clone(),
            sender_leaf_index: Some(1),
            epoch: cgka_traits::EpochId(1),
            payload: b"{}".to_vec(),
            retention: None,
            authority: None,
            encrypted_media_secret: None,
        };
        let source_a = "aa".repeat(32);
        assert!(
            observe_event(
                &mut state,
                &display_names,
                &mut summary,
                &malformed,
                None,
                &source_a,
                100,
                None,
                false,
            )
            .is_none()
        );
        assert!(summary.messages.is_empty());
        assert!(
            summary.events.is_empty(),
            "rejected messages must not be pushed to SyncSummary.events"
        );

        // 2. Validly signed/canonical protocol kinds: a device-group kind
        // received outside a device group, and a `ReInit` KeyPackage request
        // or offer. None is a message: no summary, no row, no unread count.
        for (index, kind) in [
            crate::client::device_group::KIND_DEVICE_HEARTBEAT,
            cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST,
            cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_OFFER,
        ]
        .into_iter()
        .enumerate()
        {
            let inner = cgka_traits::app_event::MarmotAppEvent::new(
                sender_hex.clone(),
                100,
                kind,
                Vec::new(),
                "{}",
            );
            let protocol_event = GroupEvent::MessageReceived {
                group_id: group_id.clone(),
                message_id: cgka_traits::MessageId::new(vec![0xb0 + index as u8; 32]),
                sender: sender.clone(),
                sender_leaf_index: Some(1),
                epoch: cgka_traits::EpochId(1),
                payload: inner.encode().unwrap(),
                retention: None,
                authority: None,
                encrypted_media_secret: None,
            };
            let mut summary = SyncSummary::default();
            let source = format!("{:02x}", 0xb0 + index).repeat(32);
            assert!(
                observe_event(
                    &mut state,
                    &display_names,
                    &mut summary,
                    &protocol_event,
                    None,
                    &source,
                    100,
                    None,
                    false,
                )
                .is_none(),
                "kind {kind}"
            );
            assert!(summary.messages.is_empty(), "kind {kind}");
            assert!(
                summary.events.is_empty(),
                "kind {kind} must not reach SyncSummary.events"
            );
        }
    }

    #[test]
    fn app_group_image_component_zeroizes_on_drop_and_redacts_debug() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<AppGroupImageInput>();
        assert_zeroize_on_drop::<AppGroupImageComponent>();

        let hash_hex = "11".repeat(32);
        let key_hex = "ab".repeat(32);
        let nonce_hex = "22".repeat(12);
        let upload_key_hex = "cd".repeat(32);
        let input = AppGroupImageInput {
            image_hash_hex: hash_hex.clone(),
            image_key_hex: key_hex.clone(),
            image_nonce_hex: nonce_hex.clone(),
            image_upload_key_hex: upload_key_hex.clone(),
            media_type: Some("image/png".to_owned()),
        };

        let component = AppGroupImageComponent::new(input);
        assert!(component.present);
        assert_eq!(component.image_key_hex, key_hex);
        assert_eq!(component.image_upload_key_hex, upload_key_hex);
        assert!(!component.data_hex.is_empty());

        let rendered = format!("{component:?}");
        assert!(rendered.contains(&hash_hex));
        assert!(rendered.contains("<redacted>"));
        assert!(
            !rendered.contains(&key_hex)
                && !rendered.contains(&upload_key_hex)
                && !rendered.contains(&component.data_hex),
            "AppGroupImageComponent Debug must redact keys and encoded component bytes: {rendered}"
        );
    }
}

#[cfg(test)]
mod reinit_successor_status_tests {
    use super::{AppReInitSuccessorStatus, REINIT_SUCCESSOR_NOTICE_DELAY_SECS};
    use cgka_traits::GroupId;
    use storage_sqlite::StoredReInitSuccessorWait;

    const SETTLED_AT: u64 = 1_000_000;

    fn wait(abandonment_deadline: u64) -> StoredReInitSuccessorWait {
        StoredReInitSuccessorWait {
            new_group_id: GroupId::new(vec![0x22; 16]),
            settled_at: SETTLED_AT,
            abandonment_deadline,
            resumption_psk_erased: false,
            dismissed: false,
        }
    }

    /// The "successor group not received" notice (`features/group-reinit.md`)
    /// comes after the notice delay, or as soon as the successor can no
    /// longer arrive (secret erased, or an abandonment deadline that falls
    /// before the delay ends), and a dismissal ends it. Catches a status
    /// that shows the notice early, never shows it for an offer that lapsed,
    /// or shows it again after the user dismissed it.
    #[test]
    fn successor_status_follows_the_notice_delay_erasure_and_dismissal() {
        let notice_at = SETTLED_AT + REINIT_SUCCESSOR_NOTICE_DELAY_SECS;
        let far_deadline = notice_at * 10;
        let status = AppReInitSuccessorStatus::of;
        assert_eq!(
            status(&wait(far_deadline), notice_at - 1),
            AppReInitSuccessorStatus::Awaiting
        );
        assert_eq!(
            status(&wait(far_deadline), notice_at),
            AppReInitSuccessorStatus::NotReceived
        );
        let erased = StoredReInitSuccessorWait {
            resumption_psk_erased: true,
            ..wait(far_deadline)
        };
        assert_eq!(
            status(&erased, SETTLED_AT),
            AppReInitSuccessorStatus::NotReceived
        );
        let early_deadline = SETTLED_AT + 60;
        assert_eq!(
            status(&wait(early_deadline), early_deadline),
            AppReInitSuccessorStatus::NotReceived
        );
        let dismissed = StoredReInitSuccessorWait {
            resumption_psk_erased: true,
            dismissed: true,
            ..wait(far_deadline)
        };
        assert_eq!(
            status(&dismissed, notice_at),
            AppReInitSuccessorStatus::Dismissed
        );
    }
}

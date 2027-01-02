//! The `CgkaEngine` trait — application's sole contact with the engine.
//!
//! Application code never calls OpenMLS directly, never instantiates a
//! concrete engine type, never touches transport bytes beyond passing them
//! into [`CgkaEngine::ingest`]. This trait is the boundary.
//!
//! ### Signature note
//!
//! `drain_events`, `drain_auto_publish`, and `drain_auto_proposals` are
//! explicit drains. They are simple to reason about in a single-threaded
//! coordinator loop and do not force the engine to hold a broadcast channel.
//!
//! Engine calls are synchronous and need no async runtime. The caller handles
//! transport I/O and account-inbox sealing separately.

use crate::app_components::{
    AccountEntryV1, AppComponentData, AppComponentId, DeviceEntryV1, DeviceSlotId,
};
use crate::app_event::AppMessageRetentionDecision;
use crate::capabilities::{Feature, FeatureStatus, GroupCapabilities};
use crate::engine_state::PendingStateRef;
use crate::error::{EngineError, PeelerError};
use crate::group::{Member, ProtocolProfile};
use crate::group_context::{GroupContext, SecretBytes};
use crate::group_recovery::{GroupMemberRecovery, GroupRecoverySource};
use crate::ingest::{IngestOutcome, PeeledMessage};
use crate::ratchet_tree_reference::RatchetTreeReference;
use crate::transport::{EncryptedPayload, Timestamp, TransportMessage};
use crate::transport_adapter::TransportEndpoint;
use crate::types::{EpochId, GroupId, MemberId, MessageId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

// ── Value types on the trait surface ────────────────────────────────────────

/// Transport provenance for an externally published KeyPackage.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyPackageSource {
    /// Nostr event id of the KeyPackage event consumed by the inviter.
    pub event_id: MessageId,
}

/// Metadata a transport wrapper needs when producing a Welcome envelope.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WelcomeMetadata {
    pub key_package_event_id: MessageId,
    /// When present, the kind `444` rumor names an unpublished in-group `ReInit`
    /// KeyPackage offer via its `i` tag (`KeyPackageRef`) rather than an `e`
    /// tag (`key_package_event_id` is empty). Mutually exclusive with `e`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_package_ref: Option<Vec<u8>>,
    pub relays: Vec<TransportEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratchet_tree_reference: Option<RatchetTreeReference>,
    /// When the target KeyPackage carries valid `0x8014` (`NostrWelcomeWrapKeyV1`),
    /// directs the inbox sealer to emit a standard NIP-59 `kind 442`
    /// (`MarmotPqWelcomeV1`) outer envelope bound to this target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_wrap: Option<crate::peeler::PqWelcomeWrapTarget>,
}

impl WelcomeMetadata {
    /// Metadata for a Welcome targeting a published `kind 30443` KeyPackage (`e` tag).
    pub fn published(key_package_event_id: MessageId, relays: Vec<TransportEndpoint>) -> Self {
        Self {
            key_package_event_id,
            key_package_ref: None,
            relays,
            ratchet_tree_reference: None,
            pq_wrap: None,
        }
    }

    /// Metadata for a Welcome targeting an unpublished `kind 463` `ReInit` offer (`i` tag).
    pub fn reinit_offer(key_package_ref: Vec<u8>, relays: Vec<TransportEndpoint>) -> Self {
        Self {
            key_package_event_id: MessageId::new(Vec::new()),
            key_package_ref: Some(key_package_ref),
            relays,
            ratchet_tree_reference: None,
            pq_wrap: None,
        }
    }
}

/// A Welcome the engine staged and the session has not sealed yet.
/// `local_id` names its stored row until the session binds the sealed
/// message; it is never a transport id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundWelcome {
    pub local_id: MessageId,
    pub recipient: MemberId,
    pub payload: EncryptedPayload,
    pub metadata: Option<WelcomeMetadata>,
}

/// A sealed Welcome and the unsealed row it replaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedWelcome {
    pub local_id: MessageId,
    pub message: TransportMessage,
    /// Opaque transport-owned material (for Nostr, the signed NIP-59 kind-13
    /// seal) that allows [`crate::peeler::InboxSealer::rewrap_welcome_with_pow`]
    /// to mine a higher-PoW outer wrapper across restarts without invoking the
    /// account signer again.
    pub rewrap_material: Option<Vec<u8>>,
}

/// Opaque KeyPackage bytes plus optional transport provenance.
///
/// The engine validates and parses the MLS bytes internally. Nostr-routed
/// groups also need the KeyPackage event id when wrapping the Welcome rumor's
/// required `e` tag, so app code that fetched a KeyPackage from a relay keeps
/// that event id attached here until the invite/create path consumes it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyPackage {
    pub bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<KeyPackageSource>,
    /// Persisted application-profile classification asserted by the wrapper.
    ///
    /// Raw KeyPackages constructed before the strict cutover default to
    /// legacy. The engine must verify this value against the decoded
    /// account-proof carrier before any behavior branches on it; it is not a
    /// statement about whether the MLS bytes use `app_data_dictionary`.
    #[serde(default)]
    pub protocol_profile: ProtocolProfile,
}

/// A private KeyPackage a sibling device handed over, with the roster slot of
/// that sibling ([`SendIntent::AddOwnAccountDevices`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiblingKeyPackage {
    pub slot: DeviceSlotId,
    pub key_package: KeyPackage,
}

/// What the adding device's own copy of a chat says about the invitation it
/// came in by, forwarded in the sibling Welcomes of a same-account Add
/// (device-group.md, "Sibling Welcomes"). The adding device is the account's
/// own, so the receiving sibling trusts it as it trusts the Welcome itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardedInvitation {
    /// The raw 32-byte account id of the other account whose invitation
    /// admitted the copy. None for a chat the account founded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inviter: Option<[u8; 32]>,
    /// The copy is confirmed: founded, or its invitation accepted. Only a
    /// chat with no invitation generation carries it; an identified one is
    /// settled by its generation's shared decision (account-sync.md,
    /// "Invitation decisions").
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirmed: bool,
}

impl ForwardedInvitation {
    /// Nothing forwarded: an ordinary Welcome, or a sibling Welcome of an
    /// earlier version.
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

impl KeyPackage {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            source: None,
            protocol_profile: ProtocolProfile::Legacy,
        }
    }

    pub fn with_source_event_id(bytes: Vec<u8>, event_id: MessageId) -> Self {
        Self {
            bytes,
            source: Some(KeyPackageSource { event_id }),
            protocol_profile: ProtocolProfile::Legacy,
        }
    }

    pub fn with_protocol_profile(mut self, protocol_profile: ProtocolProfile) -> Self {
        self.protocol_profile = protocol_profile;
        self
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl PartialEq for KeyPackage {
    fn eq(&self, other: &Self) -> bool {
        // Transport provenance does not change KeyPackage identity, but the
        // application-profile classification is security-relevant metadata
        // and must not disappear from equality assertions or keyed sets.
        self.bytes == other.bytes && self.protocol_profile == other.protocol_profile
    }
}

impl Eq for KeyPackage {}

impl Hash for KeyPackage {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
        self.protocol_profile.hash(state);
    }
}

/// One epoch of a group as this device holds it: its number, and a digest of
/// its MLS epoch authenticator. Two branches of a fork can reach the same
/// number; their authenticators differ, so a pin read on one branch never
/// matches the other. Read it with [`CgkaEngine::epoch_pin`]; pin an
/// application message to it with
/// [`SendIntent::AppMessage::expected_epoch`](SendIntent::AppMessage).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochPin {
    pub epoch: EpochId,
    /// SHA-256 of the epoch's MLS epoch authenticator.
    pub identity: [u8; 32],
}

/// Application's intent when calling [`CgkaEngine::send`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SendIntent {
    /// Encrypt + send an application-layer payload to the group.
    AppMessage {
        group_id: GroupId,
        payload: Vec<u8>,
        /// The MLS epoch this payload must be encrypted under, for payloads
        /// that bind key material to an epoch the wire format does not carry.
        /// An encrypted-media `imeta` reference is the case today: recipients
        /// derive the media key from the epoch of the message that delivers
        /// the tag, so ciphertext produced at epoch N is unreadable when the
        /// tag ships at N+1, or at another N after branch selection.
        ///
        /// `None` (the default, and every ordinary message) lets the engine
        /// retain the intent while the group's epoch is unsettled, or behind
        /// an earlier send still queued for the group, and encrypt it under
        /// whatever epoch the group lands on. A pinned message has
        /// no such freedom: the engine refuses it with
        /// [`EngineError::AppMessageEpochUnsettled`] instead of retaining it,
        /// and with [`EngineError::AppMessageEpochMismatch`] at encryption
        /// time if the send's own convergence moved the group off the pinned
        /// [`EpochPin`]: to another epoch, or to another branch at the same
        /// number. Nothing is persisted or published in either case.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_epoch: Option<EpochPin>,
        /// The member accounts this payload may reach. `Some` makes the
        /// engine encrypt it only into an epoch whose every member account is
        /// listed; one that lists another account refuses it with
        /// [`EngineError::AppMessageNewMembers`], checked at encryption, so a
        /// send retained while an Add merged is refused rather than shown to
        /// the new member. Account, not device: the listed accounts' new
        /// devices still receive it. `None` (the default) sends to whoever
        /// the group holds when it is encrypted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        only_to_members: Option<Vec<MemberId>>,
    },
    /// Invite new members via their KeyPackages.
    ///
    /// A package from a device already in the group, or a second package
    /// from one device, is skipped; an invite that adds no device fails.
    Invite {
        group_id: GroupId,
        key_packages: Vec<KeyPackage>,
        /// Admins granted in the same invite commit as the Adds.
        ///
        /// Each id must be an invited account with no device already in the
        /// group. Empty keeps the add-only commit. The current admin set is
        /// preserved and these invitees are appended.
        #[serde(default)]
        initial_admins: Vec<MemberId>,
    },
    /// Atomically refresh exact member leaves using authenticated, source-bound
    /// recovery grants. Unlike ordinary intents, this is never queued or
    /// automatically reissued after branch supersession: obtain fresh grants.
    RecoverMembers {
        group_id: GroupId,
        members: Vec<GroupMemberRecovery>,
    },
    /// Remove existing members from the group.
    RemoveMembers {
        group_id: GroupId,
        members: Vec<MemberId>,
    },
    /// Remove a member that had left, on a branch that lost. The engine queues
    /// this itself on an admin's device; a caller removes members with
    /// [`Self::RemoveMembers`].
    ///
    /// It names every leaf of the account, not the account, and is checked again whenever it is
    /// prepared: an account that was added again, gained a device or made a
    /// Commit since stays. With nobody left to remove it is
    /// [`SendResult::NoChange`].
    FinishUndoneLeaves {
        group_id: GroupId,
        leaves: Vec<LeafDeparture>,
    },
    /// Add sibling devices of this device's own account, without admin
    /// authority, in a group that requires `marmot.group.account-devices.v1`
    /// (account-devices-v1.md, "Same-account operations").
    ///
    /// The caller supplies every KeyPackage, each a private one a sibling
    /// handed over, named with that sibling's roster slot (device-group.md,
    /// "Sibling Welcomes"). Each must belong to this device's account, carry a
    /// device tag that reads as that slot in the trusted device group's
    /// roster, name no publication, advertise everything the group requires,
    /// and keep the account within the leaf limit. The caller must have taken
    /// each from the KeyPackages handed to it; the engine never selects an
    /// own-account KeyPackage itself ("Sender rules"). Each added device gets
    /// a sibling Welcome, owed once the Commit confirms and sent in the device
    /// group, never through the transport binding.
    AddOwnAccountDevices {
        group_id: GroupId,
        siblings: Vec<SiblingKeyPackage>,
        /// What this device's copy says about the invitation it came in by,
        /// forwarded in each sibling Welcome.
        #[serde(default, skip_serializing_if = "ForwardedInvitation::is_empty")]
        forwarded: ForwardedInvitation,
    },
    /// Remove other devices of this device's own account, without admin
    /// authority, in a group that requires
    /// `marmot.group.account-devices.v1`.
    ///
    /// Each device is named by its leaf's signature key, the
    /// [`Member::credential`](crate::group::Member) bytes reported for that
    /// leaf. This device leaves through [`Self::Leave`] instead.
    RemoveOwnAccountDevices {
        group_id: GroupId,
        leaf_signature_keys: Vec<Vec<u8>>,
    },
    /// Add a newly linked device of this account to the account's device
    /// group and write its roster entry, in one admin Commit (mdk#2628 item
    /// 3.3b, D21). That Commit is the link's approval.
    ///
    /// `key_package` is the one KeyPackage device pairing confirmed: it must
    /// belong to this device's account and advertise everything the group
    /// requires. `roster_update` is a `marmot.account.device-roster.v1`
    /// update with exactly one operation, setting the device entry of a slot
    /// the roster does not list yet, whose announced KeyPackage is
    /// `key_package`'s `KeyPackageRef`. The group must require the roster.
    /// The added device gets its Welcome as an [`Self::Invite`]'s devices do,
    /// except that it is never published from `deliver_until` on, in Unix
    /// seconds: the end of the new device's wait for it (D40), instead of
    /// an invite's own delivery deadline.
    LinkDevice {
        group_id: GroupId,
        key_package: KeyPackage,
        roster_update: Vec<u8>,
        deliver_until: Timestamp,
    },
    /// Remove a device from the account's device group, with its roster
    /// entry, in one admin Commit: a device whose link failed (mdk#2628 item
    /// 3.3b, D40), or a linked device the user removed or that signed out
    /// (3.6b). For a failed link, only the device that approved it sends it,
    /// once the new device made no Commit in the device group by the link's
    /// deadline.
    ///
    /// `leaf_signature_key` names the device's leaf, as
    /// [`Member::credential`](crate::group::Member) reports it: another leaf
    /// of this device's account. The Commit removes that leaf only if the
    /// group's tree still has it, so an entry whose leaf is already gone is
    /// still removed. `roster_update` is a `marmot.account.device-roster.v1`
    /// update that removes the device entry of a slot the roster lists. A
    /// removal also sets that slot's rejected-slot record with reason
    /// `removed` and the `tag_signature_key` the entry had, the key its Add
    /// bound, which is the leaf's signature key ("Key binding", marmot#521);
    /// receivers refuse a record with any other key. A leaf still built from
    /// its Add's KeyPackage is never recorded as `removed` unless its device
    /// founded the group (mdk#3679); a failed link removes the entry alone.
    /// Like a link, it is never queued.
    UnlinkDevice {
        group_id: GroupId,
        leaf_signature_key: Vec<u8>,
        roster_update: Vec<u8>,
    },
    /// Record a slot of the account's device group as `removed`, alone
    /// (mdk#2761): the record a device whose user decided a removal makes
    /// once a failed link's undo took that slot's entry. `roster_update` is a
    /// `marmot.account.device-roster.v1` update of exactly one
    /// `SetRejectedSlot`, with reason `removed` and no `tag_signature_key`
    /// (marmot#520), for a slot the roster lists neither as a device nor as
    /// a rejected slot. Like a link, it is never queued, and a lost fork never re-issues
    /// it: once a roster state the device applied held the record, the device
    /// does not make it again, so only its caller decides whether to send it
    /// again.
    RecordRemovedSlot {
        group_id: GroupId,
        roster_update: Vec<u8>,
    },
    /// Carry original rejected-slot records only into missing destination
    /// slots. Preparation rechecks destination precedence and expiry; never
    /// queued or re-issued, and consumes no unrelated pending proposals.
    ImportDeviceGroupRejections {
        group_id: GroupId,
        roster_update: Vec<u8>,
    },
    /// Set only this device's own complete old roster entry to moved,
    /// preserving all other fields and retaining or producing its old-roster
    /// leaf tag. The host authorizes
    /// the Made old-group exception; native preparation rechecks own slot,
    /// signing key and the entire expected entry. Other proposals stay queued.
    MarkDeviceGroupMoved {
        group_id: GroupId,
        slot: DeviceSlotId,
        expected: Box<DeviceEntryV1>,
    },
    /// Leave the group via MIP-03 SelfRemove.
    ///
    /// Refused with [`crate::error::EngineError::AdminCannotSelfRemove`] while
    /// this account is an active admin; see [`SendIntent::StepDownAndLeave`].
    Leave { group_id: GroupId },
    /// Leave the group, first stepping down as admin when this account is
    /// one. An admin's call records the durable leave request and publishes
    /// nothing: it returns [`SendResult::LeaveRequested`], and the engine
    /// stages the step-down and then, once that state is canonical, the
    /// SelfRemove, re-driving either if it does not land. Refused with
    /// [`crate::error::EngineError::AdminDepletion`] for the last active
    /// admin. A non-admin's call is a [`SendIntent::Leave`], and a call on a
    /// group that already has a leave request returns that request. An
    /// admin's call made while an intent queued earlier still waits is
    /// queued behind it ([`SendResult::Queued`]), and the drain records the
    /// request when it reaches it. That leave has started: if the account
    /// has become the last active admin by then, it is recorded blocked
    /// rather than refused.
    StepDownAndLeave { group_id: GroupId },
    /// Rotate only this sender's MLS LeafNode key material.
    ///
    /// The engine forces an update path and deliberately leaves the proposal
    /// store untouched, so maintenance cannot accidentally commit unrelated
    /// pending proposals.
    SelfUpdate { group_id: GroupId },
    /// Update one or more MLS app-component dictionary entries.
    ///
    /// This is the generic path for group settings such as profile,
    /// admin policy, routing, image metadata, retention, and stream policy.
    /// Component-specific validation and admin authorization live in the
    /// engine and are checked on outbound send and inbound commit ingest.
    UpdateAppComponents {
        group_id: GroupId,
        updates: Vec<AppComponentData>,
    },
    /// Replace the entry of `slot` in the roster of a device group with
    /// `entry`, in one `marmot.account.device-roster.v1` `SetDevice`, while
    /// the roster still holds `expected` there (mdk#2628 3.6).
    ///
    /// `SetDevice` replaces an entry whole, so an entry computed from an
    /// older read would put back every field changed since. The engine
    /// compares the slot's entry with `expected` each time it prepares the
    /// Commit: on a direct send once the send has settled the group's
    /// convergence input, when a queued copy is drained, and when it re-issues
    /// the intent after a lost fork. Any other entry, or none, refuses it with
    /// [`EngineError::DeviceEntryChanged`] and nothing is staged.
    ReplaceDeviceEntry {
        group_id: GroupId,
        slot: DeviceSlotId,
        expected: Box<DeviceEntryV1>,
        entry: Box<DeviceEntryV1>,
    },
    /// Replace the account entry in the roster of a device group with
    /// `entry`, in one `marmot.account.device-roster.v1` `SetAccount`, while
    /// the roster still holds `expected` there (mdk#2628 4.4a): the backup
    /// writer and the recovery key's public half.
    ///
    /// `SetAccount` replaces the entry whole, so it is compared like
    /// [`Self::ReplaceDeviceEntry`]: each time the engine prepares the Commit,
    /// on a direct send or a re-issue after a lost fork. Any other entry
    /// refuses it with [`EngineError::AccountEntryChanged`] and nothing is
    /// staged. A send is never queued: while the group would queue it,
    /// [`EngineError::AccountEntryUnsettled`] refuses it and nothing is kept.
    ReplaceAccountEntry {
        group_id: GroupId,
        expected: Box<AccountEntryV1>,
        entry: Box<AccountEntryV1>,
    },
    /// Update the group's `marmot.group.profile.v1` app component fields.
    UpdateGroupData {
        group_id: GroupId,
        name: Option<String>,
        description: Option<String>,
    },
    /// Install `marmot.group.lifecycle.v1 = active` and require the component
    /// in one admin Commit for a compatible existing group.
    EnableDisbanding { group_id: GroupId },
    /// Require `marmot.group.account-devices.v1` in an existing group, in one
    /// admin Commit (account-devices-v1.md, "Activation in an existing
    /// group"). Only ever sent because the user asked: the engine never turns
    /// it on by itself.
    ///
    /// Refused with [`crate::error::EngineError::AccountDevicesActivationRefused`]
    /// (or [`crate::error::EngineError::NotGroupAdmin`]) before anything is
    /// staged, when the group already requires the component, is on the
    /// legacy profile, or has a leaf that does not advertise it or an account
    /// over the leaf limit. The checks run against the state the Commit is
    /// prepared on, so an intent queued behind other work sees that work.
    EnableAccountDevices { group_id: GroupId },
    /// Persist the irreversible local intent to terminate the group. Preparing
    /// and publishing the terminal Commit is driven asynchronously from this
    /// durable request.
    Disband { group_id: GroupId },
}

/// The engine's response to [`CgkaEngine::send`].
///
/// `GroupEvolution` carries both the commit and any welcomes produced by
/// member additions.
/// Which kind of own commit convergence superseded (mdk#1734).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupersededIntentKind {
    GroupProfile,
    AppComponents,
    RemoveMembers,
    Invite,
}

impl SupersededIntentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GroupProfile => "group_profile",
            Self::AppComponents => "app_components",
            Self::RemoveMembers => "remove_members",
            Self::Invite => "invite",
        }
    }
}

/// What the engine did with a superseded own commit's intent (mdk#1734).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupersededIntentOutcome {
    /// The intent is still valid against the canonical state and has been
    /// queued again; the next outbound drain re-issues it.
    Reissued,
    /// The winning branch changed the same field or component. The caller's
    /// edit is dropped; the winner's value stands.
    Conflict,
    /// The winning branch already produced the requested state (for example
    /// it removed the same members), so there is nothing to re-issue.
    AlreadySatisfied,
    /// A lost invite cannot be replayed: its KeyPackages were consumed by the
    /// parked Welcome. The inviter must re-invite with fresh material.
    ReinviteRequired,
    /// The intent lost more races than the engine will retry, or the outbound
    /// queue is full; the caller must repeat the change deliberately.
    Abandoned,
    /// This device is no longer a member of the group.
    NotMember,
}

impl SupersededIntentOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reissued => "reissued",
            Self::Conflict => "conflict",
            Self::AlreadySatisfied => "already_satisfied",
            Self::ReinviteRequired => "reinvite_required",
            Self::Abandoned => "abandoned",
            Self::NotMember => "not_member",
        }
    }
}

/// One superseded own commit and what became of its intent. Carries no
/// payloads or member identities beyond the group and commit ids so it can
/// travel through effects and runtime events unchanged (mdk#1734).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupersededIntentReport {
    pub group_id: GroupId,
    pub commit_id: MessageId,
    pub kind: SupersededIntentKind,
    pub outcome: SupersededIntentOutcome,
    /// Fixed, privacy-safe explanation for logs and UI copy.
    pub reason: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SendResult {
    /// The requested idempotent mutation was already reflected by canonical
    /// state, so no transport publication is necessary.
    NoChange { group_id: GroupId },
    /// The irreversible disband request is durable. The engine prepares its
    /// terminal Commit asynchronously after any staged publish and the
    /// mandatory convergence gate permit it.
    DisbandRequested {
        request: crate::storage::DisbandRequest,
    },
    /// The leave request is durable and nothing is published yet. The engine
    /// stages this account's step-down as admin and then its SelfRemove from
    /// the request, as convergence allows (see
    /// [`SendIntent::StepDownAndLeave`]).
    LeaveRequested {
        request: crate::storage::LeaveRequest,
    },
    /// Pure application message — publish once, no state advance.
    ApplicationMessage {
        msg: TransportMessage,
        group_id: GroupId,
        /// Inner [`MarmotAppEvent::id`](crate::app_event::MarmotAppEvent)
        /// from the encrypted application payload.
        app_event_id: String,
        /// Exact MLS epoch whose state encrypted this message.
        source_epoch: EpochId,
        /// Retention decision resolved from that same encryption state.
        retention: AppMessageRetentionDecision,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authority: Option<crate::app_event::AppMessageAuthority>,
        /// The message is push-token gossip, which gives way to other sends
        /// ([`OutboundApplicationMessage::gives_way`](crate::OutboundApplicationMessage::gives_way)).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        gives_way: bool,
        /// Terminal 0-ack publication failure keeps its durable fanout until
        /// the app acknowledges handling the failure
        /// ([`OutboundApplicationMessage::await_failure_projection`](crate::OutboundApplicationMessage::await_failure_projection)).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        await_failure_projection: bool,
    },
    /// The engine accepted the local intent but did not publish anything
    /// yet because the group has unresolved convergence input, or an earlier
    /// send to the group is still queued: a send never goes ahead of one
    /// queued before it, though one queued admin change may take the drain's
    /// first attempt after a convergence pass. The intent will be regenerated
    /// from the canonical state when the group becomes stable, after those
    /// queued before it. If that state refuses it, the engine drops it and
    /// announces [`GroupEvent::QueuedIntentRefused`] with this `intent_id`;
    /// if that state already holds the change, the engine drops it with
    /// nothing to publish and the drain returns [`SendResult::NoChange`].
    Queued {
        group_id: GroupId,
        intent_id: MessageId,
    },
    /// A proposal that does not itself advance the epoch — application
    /// publishes it and moves on. The epoch advance happens later via an
    /// auto-committer (per MIP-03 SelfRemove) or another member's commit.
    /// No `confirm_published` required, no `PendingStateRef` issued.
    Proposal { msg: TransportMessage },
    /// Commit (+ optional welcomes) that EXISTING group members need to
    /// process. Used for invite / remove / update to an existing group.
    /// Application must publish `msg` and call
    /// [`CgkaEngine::confirm_published`] with `pending` once the commit meets
    /// the transport's required acknowledgements. Welcome delivery is
    /// independent: a failed welcome must not roll back a live commit.
    GroupEvolution {
        msg: TransportMessage,
        welcomes: Vec<OutboundWelcome>,
        pending: PendingStateRef,
    },
    /// Legacy-profile initial group creation. Only `welcomes` need publishing;
    /// the founding commit is staged until the caller resolves `pending`.
    /// Retained temporarily for explicit legacy-profile compatibility until
    /// strict creation cutover removes this path.
    GroupCreated {
        welcomes: Vec<OutboundWelcome>,
        pending: PendingStateRef,
    },
    /// Current-profile founding creation. The epoch-0 group and its optional
    /// founding Add are already canonical when this result is returned. No
    /// normal group message or pending publish handle exists; each Welcome is
    /// an independent delivery obligation whose failure cannot roll back the
    /// group. This result alone does not imply any Welcome was delivered:
    /// callers must publish and acknowledge every entry independently.
    FoundingGroupCreated { welcomes: Vec<OutboundWelcome> },
}

/// What happened to a send the engine *accepted*, as reported back to the
/// application.
///
/// This is the app-facing projection of "published now", retained before
/// publication, and acknowledgement-unknown. `AcceptedPending` and
/// `CompletionUnknown` are deliberately **not** failures: in both cases the
/// outbound obligation is durable and survives restart. A refused send never
/// reaches this type at all — it returns an error instead.
///
/// It is not an unconditional promise of publication, though. A group that goes
/// terminal — disbanded, or this device's copy removed — discards its outbound
/// queue wholesale, so anything still retained there never publishes. That
/// teardown, not a timeout, is what ends a pending send's wait.
///
/// It exists so a host never has to infer acceptance from an empty published
/// message-id list (mdk#1177).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendAcceptDisposition {
    /// The send reached the transport during this call, or there was nothing
    /// to send because the group already has what was set.
    #[default]
    Published,
    /// The send was accepted and retained in the group's durable outbound
    /// queue. It publishes on a later convergence drain.
    AcceptedPending,
    /// The exact transport event is durably retained because an endpoint may
    /// have exposed it without returning an acknowledgement. Hosts must show
    /// this as unresolved and must not create a semantically new send.
    CompletionUnknown,
}

/// Group evolution produced as a side effect of inbound processing.
///
/// Auto-publish work follows the same publish-before-apply contract as
/// [`SendResult::GroupEvolution`]: the application publishes `msg`, then calls
/// [`CgkaEngine::confirm_published`] or [`CgkaEngine::publish_failed`] with
/// `pending`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoPublish {
    pub msg: TransportMessage,
    pub pending: PendingStateRef,
    /// Exact retained Welcomes to fan out only after commit confirmation.
    /// Restarted member recovery must resume these with its immutable commit.
    #[serde(default)]
    pub welcomes: Vec<OutboundWelcome>,
}

/// Why an application message did not become canonical group output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppMessageInvalidationReason {
    LosingBranch,
    BeyondAnchor,
    BeyondAppRetention,
    UndecryptableInCanonicalState,
}

/// Why the state notifications attributed to a commit were withdrawn
/// (spec `protocol-core/convergence.md` "Applying the selected branch"). The
/// state-notification counterpart of [`AppMessageInvalidationReason`], carried
/// by [`GroupEvent::GroupStateInvalidated`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupStateInvalidationReason {
    /// Branch selection superseded a commit this client previously applied —
    /// including the client's own published and confirmed commit — so every
    /// state notification derived from that commit describes a change that,
    /// canonically, never happened.
    SupersededByBranchSelection,
}

/// Deterministic, content-derived ordering key used to resolve same-epoch
/// commit races. Two replicas processing the same commit derive the same key
/// from authenticated commit metadata and the same MLS wire bytes, independent
/// of transport metadata. Lower keys win: first by `source_epoch`, then by an
/// authorization-aware `priority`, then by the authenticated `committer`, and
/// only finally by `commit_digest` bytes.
///
/// `commit_digest` is `SHA-256(mls_bytes)` — the hash of the serialized MLS
/// message as it appears on the wire. It is intentionally the last
/// same-committer tie-breaker only: the commit bytes include committer-chosen
/// UpdatePath randomness, so digest order alone is grindable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitOrderingPriority {
    /// A commit shape requiring admin authorization, such as membership or
    /// group-policy changes. This outranks ordinary member self-updates so an
    /// authorized remove cannot be defeated by grinding a concurrent update.
    Privileged,
    /// A commit shape allowed for any member, such as a pure self-update or a
    /// SelfRemove-only commit.
    Ordinary,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitOrderingKey {
    pub source_epoch: EpochId,
    pub priority: CommitOrderingPriority,
    pub committer: MemberId,
    pub commit_digest: [u8; 32],
}

impl CommitOrderingKey {
    /// Build an ordering key from authenticated commit metadata and serialized
    /// MLS wire bytes.
    pub fn from_commit_bytes(
        source_epoch: EpochId,
        priority: CommitOrderingPriority,
        committer: MemberId,
        mls_bytes: &[u8],
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(mls_bytes);
        Self {
            source_epoch,
            priority,
            committer,
            commit_digest: hasher.finalize().into(),
        }
    }
}

impl Ord for CommitOrderingKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.source_epoch
            .cmp(&other.source_epoch)
            .then_with(|| self.priority.cmp(&other.priority))
            .then_with(|| self.committer.as_slice().cmp(other.committer.as_slice()))
            .then_with(|| self.commit_digest.cmp(&other.commit_digest))
    }
}

impl PartialOrd for CommitOrderingKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A specific, MLS-authenticated change to durable group state, carried by
/// [`GroupEvent::GroupStateChanged`]. Each variant maps to one renderable
/// group system row (inner kind 1210). The `member` carried by the member /
/// admin variants is the **subject** of the change, not the actor — the actor
/// (committer) travels alongside on [`GroupEvent::GroupStateChanged`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupStateChange {
    /// The account gained its first group leaf (by `actor`); sibling additions are not invitations.
    MemberAdded { member: MemberId },
    /// The account lost its last group leaf to another member (admin action).
    MemberRemoved { member: MemberId },
    /// The account lost its last group leaf through SelfRemove. For this variant
    /// the subject and the originating actor are the same member, regardless of
    /// which member sequenced the auto-commit.
    MemberLeft { member: MemberId },
    /// `member` was granted group admin.
    AdminAdded { member: MemberId },
    /// `member`'s group admin was revoked.
    AdminRemoved { member: MemberId },
    /// The group display name changed to `name`. `previous_name` is present
    /// when the pre-change non-empty display name is known. Downstream
    /// kind-1210 row synthesis includes it in the canonical row id, so live and
    /// replay paths must derive it from the same pre-change snapshot.
    GroupRenamed {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        previous_name: Option<String>,
    },
    /// The group avatar/image changed (avatar-url or blossom-image component).
    GroupAvatarChanged,
    /// The per-group disappearing-message retention changed. `0` means disabled.
    MessageRetentionChanged { old_seconds: u64, new_seconds: u64 },
    /// The selected Commit terminalized the group. The authenticated committer
    /// is carried as the surrounding event actor.
    GroupDisbanded,
    /// The selected `ReInit` Commit transitioned `G_old` to terminal
    /// `Reinitialized`, recording the successor group id and ciphersuite.
    GroupReinitialized {
        new_group_id: GroupId,
        new_ciphersuite: u16,
    },
}

/// Why a stored group was skipped during session-open hydration.
///
/// Hydration is best-effort per group: one corrupt, missing, or validation-
/// failing group must not abort opening the whole account. The engine emits
/// this reason with [`GroupEvent::GroupHydrationQuarantined`] so the app can
/// surface per-group recovery while keeping healthy groups available.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupHydrationQuarantineReason {
    /// OpenMLS returned an error while loading the stored group state or while
    /// persisting mandatory configuration normalization during hydration.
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
    /// An older version read past group state by going back to it in storage,
    /// was interrupted there, and opening the account could not restore the
    /// live state. The stored group may sit on that past state. Neither a
    /// hydration retry nor a re-join clears it: the group stays quarantined
    /// until the account is reopened, which tries again. Input that arrives
    /// meanwhile is retained and replays then.
    RewindRestoreFailed,
    /// Stored group uses an MLS ciphersuite not enabled in this engine's
    /// `supported_ciphersuites`; reopening with that suite configured and
    /// re-hydrating recovers the group.
    UnsupportedCiphersuite,
}

/// Encrypted-media exporter secret carried on [`GroupEvent::MessageReceived`].
/// Wiped on drop and redacted from `Debug`, since events are routinely logged
/// in tests and diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedMediaSecret(SecretBytes);

impl EncryptedMediaSecret {
    pub fn new(secret: SecretBytes) -> Self {
        Self(secret)
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl std::fmt::Debug for EncryptedMediaSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EncryptedMediaSecret([REDACTED])")
    }
}

impl Serialize for EncryptedMediaSecret {
    fn serialize<Ser: serde::Serializer>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error> {
        self.0.as_slice().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EncryptedMediaSecret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<u8>::deserialize(deserializer).map(|bytes| Self(SecretBytes::new(bytes)))
    }
}

/// One authenticated MLS leaf. Account identity alone does not identify a sibling device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberLeaf {
    pub member: MemberId,
    pub leaf_index: u32,
}

/// A leaf that a Commit removed on the leaf's own authenticated SelfRemove.
/// `encryption_key` names the leaf's exact state: every Commit its device
/// makes replaces the key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafDeparture {
    pub leaf_index: u32,
    pub encryption_key: Vec<u8>,
    pub source_epoch: EpochId,
}

/// Ordered, decrypted output the application should render / act on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupEvent {
    /// The engine discarded this local copy's retained outbound work. This is a
    /// device-local effect, not account-level timeline activity. Emit even when
    /// the engine queue is empty, since app projections can still contain pending rows.
    LocalGroupCopyTerminated {
        group_id: GroupId,
        /// Known voluntary intent at the termination seam. Recovery without
        /// that evidence preserves the app's existing Left/Removed classification.
        voluntary: bool,
    },
    /// Canonical branch selection restored this device's active MLS leaf.
    /// Restores participation without an invitation or changing local archive intent.
    LocalGroupCopyRestored {
        group_id: GroupId,
    },
    /// A queued intent was dropped unsent: once the group settled, the
    /// settled state refused it, as it would have refused the same intent
    /// sent directly (the sender is no longer an admin, a precondition no
    /// longer holds, the change is not valid on that state), one of its
    /// events fits none of its relays (mdk#2334), or its commit reached none
    /// of its relays and was given up (mdk#2332). The engine does not prepare
    /// it again; the user may ask again (mdk#2694).
    QueuedIntentRefused {
        group_id: GroupId,
        /// The id [`SendResult::Queued`] returned for the intent.
        intent_id: MessageId,
        /// Stable name of the intent's kind, such as `update_group_data`.
        intent_kind: String,
        /// Stable, privacy-safe name of the refusal: the
        /// [`EngineError::privacy_safe_kind`](crate::error::EngineError::privacy_safe_kind)
        /// of the error the preparation returned, such as `not_group_admin`,
        /// or `event_too_large`; or `not_delivered` for a commit that no
        /// relay received and that was rolled back.
        reason: String,
        /// For `event_too_large`, which event fit none of its relays: the
        /// commit, or a Welcome whose invitee's inbox relays all refuse it.
        /// `None` for every other reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        artifact: Option<crate::OversizedArtifact>,
        /// For `event_too_large`, that event's size class. `None` for every
        /// other reason.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size_class: Option<crate::EventSizeClass>,
    },
    /// A change the host asked for directly was not applied (mdk#2332): the
    /// call that staged its commit returned with the commit unresolved, and a
    /// later pass rolled it back because no relay received it or none would
    /// take it. The durable record
    /// ([`ChangeNotDelivered`](crate::storage::ChangeNotDelivered)) is what a
    /// host reads; this event only announces it. A queued intent's outcome is
    /// announced as [`Self::QueuedIntentRefused`].
    GroupChangeNotDelivered {
        group_id: GroupId,
        /// The rolled-back commit, which names the record.
        commit_id: MessageId,
        /// Stable name of the intent's kind, such as `remove_members`.
        intent_kind: String,
        /// Stable name of why, as the record names it: `not_delivered`,
        /// `event_too_large` or `refused`.
        reason: String,
    },
    /// Device destinations invalidated by an actual canonical state transition.
    /// Derived from the live pre-apply tree and the final selected tree, rather
    /// than replaying removals from an already-applied common prefix.
    GroupMemberLeavesRemoved {
        group_id: GroupId,
        epoch: EpochId,
        /// Removed device destinations, for MDK's own push-token cleanup.
        /// `marmot-app` empties this list before hosts receive the event, so
        /// no leaf index reaches a host.
        leaves: Vec<GroupMemberLeaf>,
        /// Accounts with no surviving leaf. Only these lose their tombstones.
        departed_members: Vec<MemberId>,
    },
    GroupCreated {
        group_id: GroupId,
    },
    GroupJoined {
        group_id: GroupId,
        via_welcome: MessageId,
        /// MLS-authenticated Welcome author derived from the GroupInfo signer
        /// leaf. Transport-wrapper authorship is not used for attribution.
        welcomer: Option<MemberId>,
        /// Local recipient explicitly authorized replacement of an active branch.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        explicitly_confirmed: bool,
        /// For a join by a sibling Welcome, what the adding sibling's copy
        /// said about the invitation it came in by. `welcomer` stays the
        /// Welcome's MLS author, which for a sibling is this account.
        #[serde(default, skip_serializing_if = "ForwardedInvitation::is_empty")]
        forwarded: ForwardedInvitation,
    },
    /// A raw transport object was released solely because a local durable
    /// resource budget expired. This is not a protocol validity verdict and
    /// does not create terminal duplicate state; exact-id redelivery remains
    /// eligible. Applications use it to arm transport-history recovery.
    TransportObjectResourceRefused {
        group_id: GroupId,
        message_id: MessageId,
        resource: crate::ingest::InboundResourceLimit,
    },
    MessageReceived {
        group_id: GroupId,
        /// Content-derived transport message id. This binds application-layer
        /// decisions to the engine's durable ingress order rather than to a
        /// sender-controlled wall clock.
        message_id: MessageId,
        sender: MemberId,
        /// The MLS leaf that sent the message at `epoch`; `sender` names only
        /// its account, which may hold several leaves. `None` on the
        /// moderation-authority retry rail and for events stored before it was
        /// recorded. A device destination: `marmot-app` clears it before
        /// hosts receive the event.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender_leaf_index: Option<u32>,
        epoch: EpochId,
        payload: Vec<u8>,
        /// Retention policy resolved from the authenticated MLS source epoch.
        /// `None` is a safe legacy/recovery result when that historical policy
        /// is not recoverable; callers must not substitute the live policy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retention: Option<AppMessageRetentionDecision>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authority: Option<crate::app_event::AppMessageAuthority>,
        /// Encrypted-media exporter secret of the source epoch, captured while
        /// that epoch was live for a chat message that references attachments.
        /// A convergence pass can advance past the source epoch and prune its
        /// retained anchor before this event is drained, so the app caches this
        /// instead of deriving the secret afterwards. `None` means the caller
        /// must derive it (live or retained export) if it still can.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encrypted_media_secret: Option<EncryptedMediaSecret>,
    },
    AppMessageInvalidated {
        group_id: GroupId,
        message_id: MessageId,
        epoch: EpochId,
        reason: AppMessageInvalidationReason,
        decrypted_payload_ref: Option<String>,
    },
    /// A durable, MLS-authenticated change to group state that the application
    /// SHOULD surface as a group system row (inner kind 1210). Synthesized
    /// locally on each client that applies the change, so the row is derived
    /// from authenticated state rather than a separately delivered message.
    /// `actor` is the authenticated committing member, or the authenticated
    /// departing member for a SelfRemove proposal. Canonical replay resolves
    /// actors against each commit's source tree; legacy unattributed changes
    /// may still carry `None`.
    GroupStateChanged {
        group_id: GroupId,
        /// The epoch the group reached when this change was applied. Used as the
        /// synthesized system row's timeline sort key so it interleaves with
        /// chat correctly.
        epoch: EpochId,
        actor: Option<MemberId>,
        change: GroupStateChange,
        /// Transport-layer `MessageId` of the commit that produced this change,
        /// when it can be attributed to a single commit. The application stamps
        /// it onto the synthesized kind-1210 system row so that, if the commit
        /// later loses a fork and is rolled back, the row can be invalidated by
        /// origin commit (one commit → many rows, 1:N). `None` for changes whose
        /// origin commit is unavailable in legacy unattributed notifications.
        /// Canonical apply stamps each replayed commit individually.
        origin_commit_id: Option<MessageId>,
    },
    /// A persisted group was skipped during session-open hydration. Hydration
    /// remains best-effort across groups; this event identifies the quarantined
    /// group and a coarse recovery reason for application UX / telemetry.
    GroupHydrationQuarantined {
        group_id: GroupId,
        reason: GroupHydrationQuarantineReason,
    },
    EpochChanged {
        group_id: GroupId,
        from: EpochId,
        to: EpochId,
    },
    /// A previously-applied commit lost a same-epoch fork during a stored
    /// distributed-convergence reorg and was rolled back off the canonical
    /// branch.
    ///
    /// The application uses `invalidated_commit_id` to invalidate any kind-1210
    /// group system rows that commit synthesized (matched by `origin_commit_id`),
    /// so a losing branch's "Alice added Bob"-style rows do not persist as stale
    /// history.
    CommitRolledBack {
        group_id: GroupId,
        /// Transport-layer `MessageId` of the rolled-back (losing) commit.
        invalidated_commit_id: MessageId,
    },
    /// Every state notification attributed to `invalidated_commit_id` is
    /// withdrawn: the application MUST treat the changes those
    /// [`GroupEvent::GroupStateChanged`] events announced as not having
    /// happened (spec `protocol-core/convergence.md` "Applying the selected
    /// branch" and `protocol-core/inbound-processing.md` "Application-visible
    /// output"). This is the state-notification counterpart of
    /// [`GroupEvent::AppMessageInvalidated`], and it covers the client's own
    /// published-and-confirmed commit when branch selection supersedes it —
    /// e.g. a losing concurrent rename must not survive as a completed
    /// "renamed the group" system row.
    ///
    /// The engine emits this alongside the commit-level rollback event
    /// ([`GroupEvent::CommitRolledBack`] on the stored-convergence seam), as the
    /// explicit withdrawal signal for state notifications. `invalidated_commit_id`
    /// is in the same identifier space as `origin_commit_id` on
    /// [`GroupEvent::GroupStateChanged`], so withdrawal is an exact match over
    /// previously synthesized notifications.
    GroupStateInvalidated {
        group_id: GroupId,
        /// Source epoch the superseded commit branched from (the epoch of the
        /// fork it lost).
        epoch: EpochId,
        /// Transport-layer `MessageId` of the superseded commit. Matches the
        /// `origin_commit_id` stamped on every [`GroupEvent::GroupStateChanged`]
        /// that commit produced.
        invalidated_commit_id: MessageId,
        reason: GroupStateInvalidationReason,
    },
    /// The exact inverse of [`GroupEvent::GroupStateInvalidated`]: a commit
    /// whose state notifications were withdrawn by
    /// [`GroupStateInvalidationReason::SupersededByBranchSelection`] is back on
    /// the selected branch, so those notifications describe canonical history
    /// again and the application MUST restore them.
    ///
    /// A branch-selection withdrawal is not terminal, because the state it
    /// reports on is not: convergence parks a losing commit *reconsiderable*
    /// (`MessageState::ConvergenceDeferred`), and a later pass holding deeper
    /// evidence can re-adopt it. Without this event the application's
    /// withdrawal is permanent while the engine's is not, and the re-adopted
    /// commit's system rows stay tombstoned under a branch decision that has
    /// since been reversed.
    ///
    /// Scope: this revives only what `SupersededByBranchSelection` withdrew.
    /// Every other withdrawal reason stays terminal.
    GroupStateRevalidated {
        group_id: GroupId,
        /// Epoch the re-adopted commit branched from — the same value its
        /// withdrawal carried.
        epoch: EpochId,
        /// Transport-layer `MessageId` of the re-adopted commit, in the same
        /// identifier space as `invalidated_commit_id` and the
        /// `origin_commit_id` stamped on [`GroupEvent::GroupStateChanged`].
        revalidated_commit_id: MessageId,
    },
    /// The group entered the `Unrecoverable` state: convergence reported a
    /// `MissingRetainedAnchor` inside the rollback horizon, so the client
    /// stopped applying group-state changes and now needs a verified repair
    /// path. See `spec/protocol-core/group-state.md:54-66`.
    GroupUnrecoverable {
        group_id: GroupId,
    },
    /// A staged commit persisted by OpenMLS under the publish-before-apply
    /// contract was found unresolved at session open. This happens when the
    /// process crashed between transport publish and the matching
    /// `confirm_published` / `publish_failed` call: the durable
    /// `MlsGroupState::PendingCommit` survives, but the in-memory
    /// `PendingStateRef` needed to resolve it does not. Hydrate cleared the
    /// staged commit — treating it as publish-failed — so the group is usable
    /// again at `recovered_epoch` and no longer wedged on `PendingCommit`.
    ///
    /// The application SHOULD trigger a resync for this group: if relays
    /// accepted the commit before the crash, this device is now behind the
    /// rest of the group and must catch up via normal inbound delivery /
    /// fork recovery.
    PendingCommitRecovered {
        group_id: GroupId,
        recovered_epoch: EpochId,
    },
    /// A previously hydration-quarantined group
    /// ([`GroupEvent::GroupHydrationQuarantined`]) was successfully re-hydrated
    /// by an application-initiated retry and is now a live group again.
    ///
    /// Emitted only by the engine's quarantine-retry recovery path
    /// (mdk#426), never at session-open hydration. The group is usable
    /// at `recovered_epoch`; the application SHOULD move it out of any
    /// "needs recovery" surface, refresh its chat-list / projection, and
    /// trigger a normal resync so it catches up on anything missed while it was
    /// quarantined.
    GroupHydrationRecovered {
        group_id: GroupId,
        recovered_epoch: EpochId,
    },
}

/// Request shape for [`CgkaEngine::create_group`]. Carries the intended
/// transports so the engine can populate the right extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateGroupRequest {
    pub name: String,
    pub description: String,
    pub members: Vec<KeyPackage>,
    pub required_features: Vec<Feature>,
    /// Initial app-component state that must be present in the new group.
    /// The engine requires every founding member to advertise these component
    /// ids and writes the bytes into the group's `app_data_dictionary`.
    pub app_components: Vec<AppComponentData>,
    /// Initial admin set, projected to `marmot.group.admin-policy.v1`.
    /// The **creator is always implicitly added** to this set — pass
    /// additional `MemberId`s here to bootstrap a multi-admin group.
    /// Default (empty) → creator is sole admin.
    ///
    /// Per MIP-03 §149/§150, admins cannot self-remove if doing so would
    /// deplete the admin set. Bootstrapping with co-admins is the only
    /// way (in 0.1.0) for an admin to subsequently leave the group, since
    /// engine-level admin promotion lands in a follow-on plan.
    pub initial_admins: Vec<MemberId>,
}

/// How to found the group that a [`CreateGroupRequest`] describes. The default
/// founds it in the engine's own MLS ciphersuite, under a random id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreateGroupOptions {
    /// Registered id of the MLS ciphersuite. `None` is the engine's own.
    pub ciphersuite: Option<u16>,
    /// Initial app-component state that is deliberately not added to the
    /// group's required-component list. It suits progressive presentation
    /// features such as group avatars: capable members can render it, while it
    /// does not become a permanent membership gate.
    pub optional_app_components: Vec<AppComponentData>,
    /// Private KeyPackages of the account's other devices, authenticated by
    /// the trusted device group. They cannot weaken the requirements
    /// negotiated for the request's members, and one whose eligibility cannot
    /// be established is left out before staging. Their Welcomes are retained
    /// atomically with the creation, for delivery inside the device group.
    pub siblings: Vec<SiblingKeyPackage>,
    /// The group's id, when it has to be known before the group exists.
    pub chosen: Option<ChosenGroup>,
}

/// A group id the host chose before the group exists, for a device link
/// (mdk#2628 item 3.3b) or to bind durable state to the group before its
/// creation commits. It has 1 to 255 bytes and names no group this device
/// holds in any state, removed or forgotten copies included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChosenGroup {
    pub group_id: GroupId,
    /// Set if the group is founded for a device link.
    pub link: Option<FoundingLink>,
}

/// What a device link asks of the group it founds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundingLink {
    /// The founding Welcomes are never published from this time on, the end
    /// of the new device's wait (D40).
    pub welcome_deliver_until: Timestamp,
    /// A device group founded with a member adds exactly one KeyPackage, the
    /// linked device's, and its founding Add sets that device's entry by this
    /// update: one `SetDevice` for a slot the founding roster does not list,
    /// announcing that KeyPackage (mdk#2628 D41). No other create carries a
    /// roster update, and an ordinary create founds a device group with no
    /// member.
    pub roster_update: Option<Vec<u8>>,
}

// ── The trait ───────────────────────────────────────────────────────────────

/// The application-facing contract of the engine.
///
/// Method docs describe legal state transitions and error classes.
pub trait CgkaEngine: Send + Sync {
    // ── Inbound ─────────────────────────────────────────────────────────────

    /// Ingest a raw transport message.
    ///
    /// **Invariants.** May be called in any order — the engine's coordinator
    /// stores and sequences internally. Calls while the group is in
    /// [`crate::engine_state::EpochState::PendingPublish`] or
    /// [`crate::engine_state::EpochState::Merging`] return
    /// [`IngestOutcome::Buffered`] and replay once the state returns to
    /// `Stable`.
    ///
    /// **Errors.** `UnknownGroup`, `Peeler`, `ForkedEpoch`, `Backend`.
    /// Duplicate/routing exclusions return `Ignored`, canonical local blocks
    /// return `LocalState`, and stale convergence dispositions return `Stale`;
    /// none are `Err`.
    fn ingest(&mut self, msg: TransportMessage) -> Result<IngestOutcome, EngineError>;

    /// Finish ingesting an account-inbox delivery that [`Self::ingest`]
    /// returned as [`IngestOutcome::InboxSealed`]. `unsealed` is the caller's
    /// unseal result; a failed unseal gets the disposition a failed peel got.
    fn ingest_unsealed(
        &mut self,
        msg: TransportMessage,
        unsealed: Result<PeeledMessage, PeelerError>,
    ) -> Result<IngestOutcome, EngineError>;

    /// Drain ordered `GroupEvent`s produced since the last drain. Application
    /// typically calls this right after every `ingest` batch.
    fn drain_events(&mut self) -> Vec<GroupEvent>;

    /// Drain group evolution the engine produced as a side effect of `ingest`
    /// (e.g. a SelfRemove-only commit for a received SelfRemove proposal).
    /// These are not tied to a `SendIntent`, but they are still
    /// publish-before-apply obligations: the application must publish each
    /// message and then call [`Self::confirm_published`] or
    /// [`Self::publish_failed`] with its pending reference.
    fn drain_auto_publish(&mut self) -> Vec<AutoPublish>;

    /// Drain standalone proposals the engine produced as a side effect of
    /// lifecycle repair (for example, re-proposing a durable local SelfRemove
    /// request after a later accepted commit made the prior proposal stale).
    /// These messages do not carry a pending reference: the application only
    /// needs to publish the proposal bytes.
    fn drain_auto_proposals(&mut self) -> Vec<TransportMessage>;

    /// Drain groups that need a future convergence tick even though the last
    /// ingest outcome was fully processed. Used for delayed lifecycle work such
    /// as jittered SelfRemove auto-commit attempts: applications should schedule
    /// these groups through the same convergence timer they use for
    /// [`IngestOutcome::Buffered`].
    fn drain_pending_convergence_groups(&mut self) -> Vec<GroupId>;

    /// Prepare this group's durable pass and return its remaining process-local
    /// cutoff delay.
    ///
    /// This command may open a pass for eligible retained input, consume a
    /// dormant fairness slot, or persist restart deadline rebasing. `None`
    /// means no eligible pass is active. Applications use it only to arm
    /// independent per-group timers; it is not a diagnostic query or a
    /// branch-selection input.
    fn prepare_convergence_cutoff_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Option<u64>, EngineError>;

    // ── Outbound ────────────────────────────────────────────────────────────

    /// Encrypt + prepare an outbound message or group operation.
    ///
    /// **State.** Group-state intents (commits, admin changes) are valid only
    /// from `Stable`; any other state returns `InvalidTransition`. The one
    /// exception is [`SendIntent::Disband`] — see below.
    ///
    /// [`SendIntent::AppMessage`] is additionally accepted while
    /// [`EpochState::is_resolving_local_publish`], because a publication this
    /// client staged owes its exit to a transport outcome and then a local
    /// merge — neither of which the user who is typing controls, and both of
    /// which can take minutes when relays misbehave. The payload is stored and
    /// [`SendResult::Queued`] returned; the engine re-prepares it against
    /// whatever canonical state the group lands on, so a message retained
    /// across an epoch change is encrypted under the *later* epoch.
    ///
    /// Every other non-`Stable` state refuses it. `Recovering` awaits a
    /// convergence decision over remote branches rather than a local
    /// publication, which is a separate retention question; terminal states
    /// (`Unrecoverable`, `Disbanded`) accept no new work at all. Refusal here is
    /// about *new* work: intents already retained when a group halts persist for
    /// its one legal exit, and a drain after a verified repair prepares them
    /// under the post-repair epoch.
    ///
    /// Unresolved convergence input queues every intent kind the same way.
    /// Foreground deferred peels use a cooperative budget measured by the
    /// engine's monotonic clock. A row that starts is allowed to finish even
    /// if it runs past the deadline. No async runtime is required.
    ///
    /// [`SendIntent::Disband`] is not epoch-state gated at all: it only
    /// persists the irreversible request, so `PendingPublish`, `Merging`, and
    /// `Unrecoverable` all still accept it. Preparing its Commit keeps the
    /// ordinary `Stable` requirement, so a halted group records the request
    /// without acting on it. A `Disbanded` group refuses it like every other
    /// intent.
    ///
    /// [`EpochState::is_resolving_local_publish`]:
    ///     crate::engine_state::EpochState::is_resolving_local_publish
    fn send(&mut self, intent: SendIntent) -> Result<SendResult, EngineError>;

    /// Durably accept an application-message intent without preparing MLS or
    /// transport bytes yet.
    ///
    /// This is the transport-lifecycle fallback for a locally ready signing
    /// account whose transport is not active. The same authoritative
    /// quarantine, disband, removal, unrecoverable, leave, and epoch-state
    /// gates as [`Self::send`] still apply — including its retention boundary:
    /// a state resolving a local publication accepts the payload, every other
    /// non-`Stable` state refuses it. On success the group is scheduled for
    /// convergence so the intent is regenerated from current canonical state
    /// before publication.
    fn queue_app_message(
        &mut self,
        group_id: GroupId,
        payload: Vec<u8>,
    ) -> Result<SendResult, EngineError>;

    /// Advance convergence for a group and release any queued outbound work
    /// that is now safe to regenerate from the selected canonical state.
    /// Accepted inbound application messages from the canonical branch are
    /// appended to [`Self::drain_events`] as [`GroupEvent::MessageReceived`].
    /// Invalidated application messages are appended as
    /// [`GroupEvent::AppMessageInvalidated`] so applications can decide
    /// whether to hide, annotate, or surface them separately.
    ///
    /// Applications should call this after relay sync batches, reconnect
    /// catch-up, or a convergence timer tick. The engine uses its local
    /// monotonic lifecycle clock to decide whether the quiescence window has
    /// elapsed.
    ///
    /// Returns publishable [`SendResult`] values. If a queued group evolution
    /// is regenerated, the engine stops after that result because the group
    /// enters `PendingPublish` until the application reports
    /// [`Self::confirm_published`] or [`Self::publish_failed`]. Calls made
    /// while the group is already in `PendingPublish` / `Merging` return no
    /// publishable work.
    fn advance_convergence(&mut self, group_id: &GroupId) -> Result<Vec<SendResult>, EngineError>;

    /// Retire a durable queued intent after its regenerated standalone
    /// message or proposal was accepted by the transport. Group-evolution
    /// intents are retired automatically by [`Self::confirm_published`].
    fn confirm_queued_outbound_intent(&mut self, intent_id: &MessageId) -> Result<(), EngineError>;

    /// Re-arm a group after a regenerated standalone queued publish reached no
    /// endpoint. The durable intent remains intact until confirmation; the
    /// named intent's in-flight association is cleared so the next drain
    /// regenerates a fresh artifact for it.
    fn retry_queued_outbound_intent(&mut self, group_id: &GroupId, intent_id: &MessageId);

    /// Confirm that a [`SendResult::GroupEvolution`] (or legacy-profile
    /// [`SendResult::GroupCreated`]) was successfully published to the
    /// transport. The engine applies the staged commit to local MLS state,
    /// updates Marmot bookkeeping + capability cache, and emits
    /// `GroupEvent::EpochChanged` (or `GroupCreated`).
    ///
    /// **Publish-before-apply contract.** The engine must NOT have applied
    /// the commit before this call: if the application calls
    /// `epoch()` between `send` and `confirm_published`, the visible
    /// `EpochState` is `PendingPublish`. Other clients can only observe the
    /// new epoch once `confirm_published` returns, ensuring the engine's
    /// reported epoch is always one the network has had a chance to see.
    ///
    /// **Errors.** `UnknownPending` if the ref has already been confirmed,
    /// rolled back, or was never issued.
    fn confirm_published(&mut self, pending: PendingStateRef) -> Result<GroupEvent, EngineError>;

    /// Report that a [`SendResult::GroupEvolution`] (or legacy-profile
    /// [`SendResult::GroupCreated`]) failed to publish. The engine discards
    /// the staged commit
    /// (`MlsGroup::clear_pending_commit`), rewinds Marmot/cache state to its
    /// pre-stage shape, and transitions back to `Stable` at the prior epoch.
    /// The group is immediately usable for a fresh `send`.
    ///
    /// **Errors.** `UnknownPending` if the ref has already been confirmed,
    /// rolled back, or was never issued. After any other error the commit is
    /// still pending, and the call can be repeated, if the storage's
    /// `with_transaction` is atomic.
    fn publish_failed(&mut self, pending: PendingStateRef) -> Result<(), EngineError>;

    // ── Lifecycle ───────────────────────────────────────────────────────────

    /// Create a new group with the named members (via their KeyPackages) and
    /// the requested required features.
    ///
    /// Current-profile creation returns
    /// [`SendResult::FoundingGroupCreated`]: the group is already canonical
    /// locally and the result carries only independently deliverable
    /// Welcomes. Explicit legacy-profile creation temporarily returns
    /// [`SendResult::GroupCreated`] with its older pending lifecycle.
    ///
    /// **Validation.** Every invitee's KeyPackage must advertise the union of
    /// capabilities required by `required_features`. On mismatch, returns
    /// `MissingRequiredCapabilities`.
    fn create_group(
        &mut self,
        req: CreateGroupRequest,
    ) -> Result<(GroupId, SendResult), EngineError>;

    /// Accept a welcome addressed to the local identity. `unsealed` is the
    /// caller's unsealed content of `welcome_msg`.
    ///
    /// **Errors.** Returns `Peeler(...)` if the welcome was not addressed to
    /// us; `UnknownGroup` if the welcome references an already-joined group.
    fn join_welcome(
        &mut self,
        welcome_msg: TransportMessage,
        unsealed: PeeledMessage,
    ) -> Result<GroupId, EngineError>;

    // ── Capabilities ────────────────────────────────────────────────────────

    /// Current status of a feature in a group.
    fn feature_status(
        &self,
        group_id: &GroupId,
        feature: &Feature,
    ) -> Result<FeatureStatus, EngineError>;

    /// Capabilities that would result from constructing a group with the
    /// given members (intersection of the creator's and every invitee's
    /// advertised caps).
    fn constructable_capabilities(
        &self,
        key_packages: &[KeyPackage],
    ) -> Result<GroupCapabilities, EngineError>;

    /// Capabilities the group's current members could support but that are
    /// not yet in `RequiredCapabilities`. Applying
    /// [`Self::upgrade_group_capabilities`] adds all of these atomically.
    fn upgradeable_capabilities(
        &self,
        group_id: &GroupId,
    ) -> Result<GroupCapabilities, EngineError>;

    /// Upgrade the group to require every currently-upgradeable capability.
    /// Produces a `SendResult::GroupEvolution` whose commit updates
    /// `RequiredCapabilities`.
    ///
    /// A state-bearing app component must already have optional GroupContext
    /// state before this method can promote it to required. Install and publish
    /// that state first with [`SendIntent::UpdateAppComponents`], then call this
    /// method and publish its second commit. Promotion fails closed without
    /// staging a commit when the component state is absent; there is currently
    /// no atomic require-and-populate API.
    fn upgrade_group_capabilities(&mut self, group_id: &GroupId)
    -> Result<SendResult, EngineError>;

    // ── Inspection ──────────────────────────────────────────────────────────

    /// Current engine-internal view of the group (exporter secrets, epoch,
    /// transport group id). Read-only. Returns `Box<dyn>` because the
    /// underlying type varies with the storage parameter.
    fn group_context(&self, group_id: &GroupId) -> Result<Box<dyn GroupContext + '_>, EngineError>;

    /// Derive and consume a forward-secure MLS app-component export secret.
    ///
    /// This is OpenMLS's SafeExportSecret(ComponentID) path. It mutates the
    /// MLS application export tree so the same component secret cannot be
    /// derived twice in the same epoch. Returned bytes are key material and
    /// must not be logged, persisted in plaintext, or surfaced in diagnostics.
    fn safe_export_secret(
        &mut self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<SecretBytes, EngineError>;

    /// Signed app-component bytes from the group's current
    /// `app_data_dictionary`.
    fn app_component(
        &self,
        group_id: &GroupId,
        component_id: AppComponentId,
    ) -> Result<Option<Vec<u8>>, EngineError>;

    /// Batched [`Self::app_component`]: one entry per requested id, in
    /// request order. Implementations that load group state per read should
    /// override this to answer every id from a single load.
    fn app_components(
        &self,
        group_id: &GroupId,
        component_ids: &[AppComponentId],
    ) -> Result<Vec<Option<Vec<u8>>>, EngineError> {
        component_ids
            .iter()
            .map(|component_id| self.app_component(group_id, *component_id))
            .collect()
    }

    /// Local client's current MLS leaf index in this group.
    ///
    /// This is the MLS tree leaf index, not the current roster enumeration
    /// index. Roster order can diverge from MLS leaf positions after removals
    /// blank leaves in the tree.
    fn own_leaf_index(&self, group_id: &GroupId) -> Result<u32, EngineError>;

    /// Bind a recovery challenge to the current authenticated branch and exact
    /// current leaf whose signing-key SHA256 is `device_key_hash`, owned by
    /// `member`. Requires a healthy, settled copy and current member-edit
    /// authority: an admin, or an own-account sibling when account-devices is
    /// required. The coordinator's own leaf is never a replacement target.
    /// Device groups require `LinkDevice` and cannot supply recovery sources.
    fn group_recovery_source(
        &self,
        group_id: &GroupId,
        member: &MemberId,
        device_key_hash: &[u8; 32],
    ) -> Result<GroupRecoverySource, EngineError>;

    fn members(&self, group_id: &GroupId) -> Result<Vec<Member>, EngineError>;

    fn epoch(&self, group_id: &GroupId) -> Result<EpochId, EngineError>;

    /// The group's [`EpochPin`]: its epoch and the branch it reached that
    /// epoch on. While a commit of this device awaits its publication, that
    /// is the commit's epoch, whose secrets [`Self::group_context`] exports;
    /// the pin matches the group once the commit merges.
    fn epoch_pin(&self, group_id: &GroupId) -> Result<EpochPin, EngineError>;

    /// Stable identity of the local client across every group.
    fn self_id(&self) -> MemberId;

    /// This device's MLS signature public key. In this engine it is the
    /// `signature_key` of every leaf the device creates, in every group, since
    /// the signer is made once per account-device and never rotated; the
    /// protocol does not require that (mdk#2628 D33). So it is also this
    /// device's leaf key in the device group, which device pairing names in
    /// the existing device's confirmation even before the group exists
    /// (mdk#2628 D28).
    fn own_signature_key(&self) -> Vec<u8>;

    /// Expect the Welcome into the account's device group that a confirmed
    /// device link names; the new device records it before it sends its own
    /// confirmation (mdk#2628 D28, D30, D41). Until `expires_at` the engine
    /// joins `group_id` only through a Welcome into a group that requires the
    /// device roster, sent by the leaf whose signature key is
    /// `sender_signature_key`, that adds this device by the KeyPackage whose
    /// `KeyPackageRef` is `key_package_ref`, and that join consumes the
    /// expectation. It refuses every other Welcome into that group id, every
    /// Welcome into another group that adds this device by that KeyPackage,
    /// and every Welcome into a group that requires the device roster that no
    /// expectation names, with [`EngineError::UnexpectedDeviceGroupWelcome`].
    /// Replaces an earlier expectation for the same group.
    fn expect_device_group_welcome(
        &mut self,
        expectation: &crate::storage::DeviceGroupWelcomeExpectation,
    ) -> Result<(), EngineError>;

    /// Drop the expectation for `group_id`, when its link is withdrawn or its
    /// wait ends. Whether there was one.
    fn withdraw_device_group_welcome(&mut self, group_id: &GroupId) -> Result<bool, EngineError>;

    /// Produce a fresh KeyPackage suitable for publishing to a KeyPackage
    /// directory. Expiry and refresh scheduling live above the engine.
    fn fresh_key_package(&mut self) -> Result<KeyPackage, EngineError>;

    /// Delete a previously generated KeyPackage bundle from storage.
    ///
    /// `fresh_key_package` persists the bundle's private HPKE init key material
    /// as a side effect of building it. Callers that fail to publish a
    /// generated KeyPackage must call this to prune the orphaned private bundle,
    /// otherwise retries against a failing publisher accumulate unused private
    /// key material indefinitely (mdk#160). Deleting a KeyPackage that is
    /// not present in storage is a no-op, so this is safe to call idempotently.
    fn delete_key_package(&mut self, key_package: &KeyPackage) -> Result<(), EngineError>;
}

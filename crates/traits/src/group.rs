//! `Group` and `Member` records as seen by storage.
//!
//! **Invariant (enforced at trait-definition time):** neither [`Group`] nor
//! [`Member`] contains any transport-layer types. No `nostr_group_id`, no
//! relay URLs, no FIPS mesh ids. That mapping lives in the transport adapter
//! (see `docs/marmot-architecture/further-context/cgka-engine-design.md:247-268`).

use crate::capabilities::GroupCapabilities;
use crate::types::{EpochId, GroupId, MemberId, MessageId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The immutable invitation associated with this installed local copy.
///
/// Derived from a validated admission context, or inherited from an
/// authenticated sibling Welcome. Older unidentified copies have no record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitationAdmission {
    pub generation: [u8; 32],
    /// This device founded the group rather than joining a Welcome.
    pub created_locally: bool,
    /// Exact local successful join output; never a shared generation seed.
    /// None only for native founding.
    pub via_welcome: Option<crate::MessageId>,
}

/// Marmot application-profile generation for a group or KeyPackage.
///
/// This is the strict-cutover classification used for decisions that differ
/// between the deployed legacy application profile and the adopted current
/// profile, including the account-identity-proof carrier, encrypted-media
/// component, and mixed-profile rejection. It does **not** identify which MLS
/// extension carrier encodes application data: legacy-classified state may
/// already use the current `app_data_dictionary` carrier.
///
/// Existing persisted records predate profile classification and therefore
/// deserialize as [`ProtocolProfile::Legacy`]. Current-profile state is always
/// explicit; code must not infer a hybrid profile independently for each
/// application component.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolProfile {
    #[default]
    Legacy,
    Current,
}

/// A group, as storage sees it. Mirrors the engine's view of the group's
/// metadata — not the MLS tree (OpenMLS owns that).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub name: String,
    pub description: String,
    pub epoch: EpochId,
    pub members: Vec<Member>,
    pub required_capabilities: GroupCapabilities,
    /// Persisted application-profile generation for this group. Records
    /// written before profile classification existed are deterministically
    /// legacy, regardless of the MLS carrier used by their latest state.
    #[serde(default)]
    pub protocol_profile: ProtocolProfile,
    /// The local copy of this group is marked removed: retained canonical
    /// state records the local member's own removal (spec
    /// `protocol-core/member-departure.md`, "Realizing removal"). The record
    /// is retained inactive — history may be kept, but the group must not be
    /// presented as active and nothing may be sent or published to it. This
    /// flag is the idempotence marker for the realization obligation: it is
    /// set together with the self-removed state notification, so later input
    /// classified `SelfEvicted` does not re-emit the notification. Terminal
    /// for the group on this client while the removal stays canonical; it
    /// clears on an authenticated re-join, or when branch selection
    /// supersedes the removal that set it — the selected canonical branch
    /// then records the local member's membership, so the removal "is treated
    /// as not having happened" (spec `protocol-core/convergence.md`,
    /// "Applying the selected branch"). Defaults to `false` for records
    /// persisted before this field existed.
    #[serde(default)]
    pub removed: bool,
    /// Local copy cannot safely select a canonical branch from retained
    /// material (e.g. `MissingRetainedAnchor` inside the rollback horizon).
    /// Canonical state is frozen; the client MUST stop applying and ingesting
    /// group-state changes until a verified repair path
    /// (`spec/protocol-core/group-state.md:54-66`). Persisted so process
    /// restart cannot silently clear the halt (mdk#971). Clears only through
    /// an authenticated re-join welcome (or another verified repair that
    /// rebuilds the group record). Defaults to `false` for records persisted
    /// before this field existed.
    #[serde(default)]
    pub unrecoverable: bool,
    /// Authenticated terminal tombstone. When present, live OpenMLS state has
    /// been deleted and the group must never hydrate, route, send, converge, or
    /// rejoin under this group id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disbanded: Option<DisbandTombstone>,
    /// Epoch at which this device's first known membership began
    /// (welcome-join or group creation). Post-peel
    /// classification lower bound: an application message whose MLS epoch
    /// precedes it is pre-membership — permanently undecryptable by design
    /// and never worth retrying. `EpochId(0)` (the default for records
    /// persisted before this field existed) means "unknown — no bound".
    /// Authenticated rejoin/repair resets this to zero because a single lower
    /// bound cannot represent multiple membership intervals; classifying all
    /// earlier epochs as absent would incorrectly reject prior-membership
    /// traffic.
    #[serde(default)]
    pub join_epoch: EpochId,
    /// Epoch at which this device's CURRENT local copy of the group was
    /// installed — group creation, a first welcome-join, or the replacement
    /// welcome that discarded the previous copy.
    ///
    /// Distinct from [`Group::join_epoch`], which is a membership lower bound
    /// for application messages and is deliberately reset to zero by a
    /// replacement welcome so prior-interval messages stay decryptable from
    /// retained anchors. This field is the copy's own start: below it no
    /// commit can be a rival, because this copy holds no state at that epoch
    /// to rewind to and never will. It is the live-ingest counterpart of the
    /// bound `retire_commits_superseded_by_replacement_welcome` already
    /// applies to retained rows.
    ///
    /// `EpochId(0)` (the default for records persisted before this field
    /// existed) means "unknown" and applies no floor, exactly like
    /// `join_epoch`.
    #[serde(default)]
    pub local_copy_install_epoch: EpochId,
    /// Sibling slots whose authenticated own SelfRemove this copy applied.
    /// Kept for this local membership, including across anchor rewind; cleared
    /// only when a selected leaf reads as that slot again, or by a fresh Welcome.
    /// Unknown legacy tags and ordinary Remove proposals create no entry.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub self_removed_sibling_slots: std::collections::BTreeSet<crate::app_components::DeviceSlotId>,
    /// When the Welcome that installed this local copy was created, in Unix
    /// seconds, clamped at join to no later than the joining device's own
    /// clock. `None` on a copy this device created itself, on transports that
    /// cannot establish the value, and on records persisted before this field
    /// existed.
    ///
    /// For `kind 442` post-quantum Welcomes whose NIP-59 rumor timestamp is
    /// randomized, this records the local KeyPackage wrap-key creation time
    /// clamped to join time (a safe lower bound for history floors and rejoin
    /// debt retirement) and sets `local_copy_welcome_created_at_is_lower_bound`.
    ///
    /// A **soft** signal, and only ever that. The epoch fields above are the
    /// post-peel floor: they can classify only a message the device managed to
    /// open, and the traffic published while a removed device was away never
    /// peels at all, so it never reaches them. This is the one thing known
    /// about such a message before decryption — but it is not enough to refuse
    /// it, because pre-peel a commit and an application message are
    /// indistinguishable and their envelope times mean different things: a
    /// commit carries wrap time, while an application message carries the
    /// sender's compose time (`peeler::GroupMessageMetadata::outer_created_at`).
    /// The offline outbox holds plaintext and re-encrypts at drain, so a
    /// message composed hours before it was sent is ordinary live traffic
    /// wearing an old timestamp. Anything terminal keyed on this value would
    /// eventually lose one of those for good.
    ///
    /// Use it only where being wrong is free: see
    /// [`Group::transport_message_predates_local_copy`], or
    /// [`Group::exact_welcome_created_at`] when an exact Welcome timestamp is
    /// required rather than a lower bound.
    ///
    /// The clamp is why the inviter's clock cannot become this device's
    /// problem. The value for legacy `kind 444` and sibling Welcomes is the
    /// NIP-59 welcome rumor's `created_at`, which no relay validates, so an
    /// inviter running fast — or lying — would otherwise place the floor in the
    /// future and make every later message look like history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_copy_welcome_created_at: Option<crate::transport::Timestamp>,
    /// True when [`Group::local_copy_welcome_created_at`] is only a
    /// conservative lower bound (e.g. a `kind 442` wrap-key creation time)
    /// rather than an exact transport-authenticated Welcome creation time.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_copy_welcome_created_at_is_lower_bound: bool,
    /// Latest selected departure per roster slot, with the actual source
    /// entry/Commit. Group snapshots rewind this cause; a current entry ends
    /// it. Never an observed-ever exception for another admission or branch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_roster_departures: Vec<DeviceRosterDeparture>,
    /// Durable per-leaf slot `(leaf_index -> incarnation_start_epoch)` map.
    /// Initialized to `E_join` on Welcome join and updated whenever a leaf
    /// slot is newly populated, emptied, or removed. Rewinds with snapshots.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub leaf_incarnations: BTreeMap<u32, EpochId>,
    /// Canonical latest valid `kind 463` `ReInit` KeyPackage offer retained per
    /// `(sender_leaf_index, old_leaf_signature_key, target_ciphersuite)` inside `G_old`.
    /// Evicted on leaf update/removal and rewound with snapshots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reinit_offers: Vec<ReceivedReInitOffer>,
    /// Authenticated terminal predecessor `ReInit` tombstone (`ReInitInfo`).
    /// Present once `G_old` settles `Recovering -> Reinitialized`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reinitialized: Option<ReInitTombstone>,
    /// Predecessor origin binding recorded on `G_new` when established via
    /// `ReInit` Phase 2, authenticated Epoch-1 `ReInit` Welcome, or trusted
    /// Epoch >= 2 `kind 461` sibling Welcome matching active `ReInitInfo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reinit_origin: Option<GroupReInitLineage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRosterDeparture {
    pub label: String,
    pub slot: crate::app_components::DeviceSlotId,
    pub tag_signature_key: Option<Vec<u8>>,
    pub linked_at: u64,
    pub entry_rename_id: Option<crate::app_components::DeviceRenameId>,
    pub source_epoch: EpochId,
    pub commit_id: crate::types::MessageId,
    pub cause: DeviceRosterDepartureCause,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceRosterDepartureCause {
    Moved,
    Ordinary,
}

impl Group {
    /// Is this local copy of the group terminal — nothing may be routed, sent,
    /// or ingested for it any more?
    ///
    /// Two distinct reasons, both terminal here and neither implying the
    /// other: [`Group::removed`] means this device is out of a group that goes
    /// on without it, and [`Group::disbanded`] means the group itself is gone
    /// for everyone. [`Group::unrecoverable`] is deliberately excluded: that
    /// copy is halted pending a verified repair, not finished.
    pub fn is_terminal(&self) -> bool {
        self.removed || self.disbanded.is_some() || self.reinitialized.is_some()
    }

    /// Could traffic carrying `timestamp` be the group's history from before
    /// this copy's Welcome, rather than traffic of this copy's own epochs?
    ///
    /// This copy's epochs begin at the commit that minted its Welcome, so a
    /// message genuinely published before then can never be opened here. A
    /// sender whose clock runs ahead of the inviter's stamps such history after
    /// the Welcome time, and siblings still finishing the link go on sending
    /// under the epoch before this copy's for a moment after it, so anything
    /// earlier than the Welcome plus [`PRE_WELCOME_CLOCK_SKEW_SECS`] counts
    /// (mdk#3536). The converse does not hold either — an application message
    /// carries its sender's compose time, which the offline outbox can leave
    /// hours behind the moment the message actually went out — so a `true`
    /// here is a guess, not a verdict.
    ///
    /// Callers may therefore let it decide only what counts as recovery
    /// evidence: dropping a piece of stall evidence, and suppressing the
    /// refusal notification and epoch-gap arm for a release that happens
    /// either way. A wrong guess there can delay a stall's detection but loses
    /// no message. Never gate persistence, decryption, retry, redelivery, or
    /// any terminal classification on it.
    pub fn transport_message_predates_local_copy(
        &self,
        timestamp: crate::transport::Timestamp,
    ) -> bool {
        self.local_copy_welcome_created_at.is_some_and(|welcome| {
            timestamp.0 < welcome.0.saturating_add(PRE_WELCOME_CLOCK_SKEW_SECS)
        })
    }

    /// Authenticated Welcome creation time when established by the transport
    /// (`kind 444` / sibling Welcome), or `None` when absent or only a lower
    /// bound (`kind 442` PQ Welcome).
    pub fn exact_welcome_created_at(&self) -> Option<crate::transport::Timestamp> {
        (!self.local_copy_welcome_created_at_is_lower_bound)
            .then_some(self.local_copy_welcome_created_at)
            .flatten()
    }
}

/// Clock-skew tolerance for [`Group::transport_message_predates_local_copy`].
///
/// The margin lies *after* the Welcome. Both decisions it gates are
/// reversible, and their costs are lopsided. Counting pre-Welcome history as
/// evidence arms a false epoch gap at the epoch this copy sits at: a freshly
/// linked device's first sweep hands it a busy group's recent history, which
/// is enough to report it as unable to catch up and to hold its device-group
/// work, the private KeyPackages that adding it to chats waits on included
/// (mdk#3536, mdk#3535). Dropping evidence from the first minutes of this
/// copy's own epochs is the cheaper error, but not free: messages stamped in
/// that window never count, then or after a restart, so a commit missed just
/// after joining is detected only from undecryptable traffic stamped after the
/// margin. A group that falls quiet right after such a miss raises no stall
/// until it speaks again.
///
/// Five minutes is the sender-clock tolerance this project already assumes
/// elsewhere — `marmot-app`'s transport cursor allows the same drift. That
/// constant is deliberately not imported: it bounds a different quantity and
/// lives above the transport boundary, while this one must stay
/// transport-agnostic. Only the shared assumption about real clocks is reused.
pub const PRE_WELCOME_CLOCK_SKEW_SECS: u64 = 5 * 60;

/// Durable evidence and read-only projection material retained after a
/// selected disband Commit deletes live MLS state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisbandTombstone {
    pub epoch: EpochId,
    pub actor: MemberId,
    pub origin_commit_id: Option<crate::types::MessageId>,
    pub commit_digest: [u8; 32],
    /// True only on the exact account-device leaf that authored the selected
    /// Commit. Sibling leaves for the same account are removed.
    pub local_was_committer_leaf: bool,
    /// Deduplicated account roster captured immediately before disbanding.
    pub former_members: Vec<Member>,
    /// Whether hydration has already replayed this guard's terminal
    /// `GroupDisbanded` to the application.
    ///
    /// The guard itself is immortal — nothing may consume or clear it — so
    /// suppressing the *replay* is the only thing this marker does. Rows
    /// written before the marker existed carry no field and default to
    /// unannounced, which replays them exactly once more and then marks them.
    ///
    /// The failure direction is deliberate: losing the marker costs one
    /// redundant replay (the application's terminal projection is replay-safe
    /// by construction), while a marker set too early would suppress an
    /// announcement the application never received. Only
    /// `Engine::restore_disband_tombstone` sets it, and only after it has
    /// produced the replay.
    #[serde(default)]
    pub announced: bool,
}

/// Heap-owned secret blob zeroized on drop and redacted from `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RedactedSecretBlob(Zeroizing<Vec<u8>>);

impl RedactedSecretBlob {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for RedactedSecretBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedSecretBlob([REDACTED])")
    }
}

impl Serialize for RedactedSecretBlob {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RedactedSecretBlob {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<u8>::deserialize(deserializer).map(Self::new)
    }
}

/// Surviving non-creator leaf entry captured in `ReInitInfo.old_leaf_keys`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReInitOldLeafKey {
    pub old_leaf_index: u32,
    pub account_identity: MemberId,
    pub old_leaf_signature_key: Vec<u8>,
}

/// Accepted Epoch-1 `ReInit` Welcome digest recorded for idempotent duplicate detection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedReInitWelcome {
    pub new_group_id: GroupId,
    pub welcome_digest: [u8; 32],
}

/// Staged single-use `C_new` offer retained by `primary_creator` between
/// `ReInit` Commit staging and Phase-2 `G_new` construction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedReInitCreatorOffer {
    pub old_leaf_index: u32,
    pub account_identity: MemberId,
    pub key_package_ref: Vec<u8>,
    pub key_package_bytes: Vec<u8>,
    pub not_after: u64,
}

/// Canonical latest valid in-group `kind 463` KeyPackage offer retained per
/// `(sender_leaf_index, old_leaf_signature_key, target_ciphersuite)` on `G_old`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivedReInitOffer {
    pub sender_leaf_index: u32,
    pub account_identity: MemberId,
    pub old_leaf_signature_key: Vec<u8>,
    pub target_ciphersuite: u16,
    pub sending_epoch: u64,
    pub created_at: u64,
    pub key_package_ref: Vec<u8>,
    pub key_package_bytes: Vec<u8>,
    pub not_before: u64,
    pub not_after: u64,
}

/// Durable `ReInitInfo` and terminal guard retained on `G_old` once `Recovering`
/// settles onto a validated `ReInit` Commit (`protocol-core/reinit.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReInitTombstone {
    pub old_group_epoch: EpochId,
    #[serde(default)]
    pub old_ciphersuite: u16,
    pub new_group_id: GroupId,
    pub new_version: u16,
    pub new_ciphersuite: u16,
    pub new_extensions_tls: Vec<u8>,
    pub primary_creator: MemberId,
    pub old_creator_leaf_index: u32,
    pub primary_creator_signature_key: Vec<u8>,
    pub local_was_committer_leaf: bool,
    pub old_leaf_keys: Vec<ReInitOldLeafKey>,
    pub former_members: Vec<Member>,
    pub origin_commit_id: Option<MessageId>,
    pub commit_digest: [u8; 32],
    /// Serialized `openmls::group::ReInitInfo` (containing `resumption_psk_secret`).
    /// Atomically cleared to `None` when `G_new` is created/installed, when
    /// Phase 2 aborts on offer lapse, when `abandonment_deadline` expires, or
    /// on explicit dismissal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openmls_reinit_info: Option<RedactedSecretBlob>,
    #[serde(default)]
    pub resumption_psk_erased: bool,
    /// Staged non-creator offers copied from `ReInitRequest` when `primary_creator`
    /// settled `G_old` into `Reinitialized`, cleared once Phase 2 runs or erases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_creator_offers: Option<Vec<StagedReInitCreatorOffer>>,
    pub settled_at: u64,
    pub abandonment_deadline: u64,
    #[serde(default)]
    pub dismissed: bool,
    #[serde(default)]
    pub announced: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_reinit_welcomes: Vec<AcceptedReInitWelcome>,
}

impl ReInitTombstone {
    /// Return a copy with internal secret/staging blobs scrubbed so public
    /// accessors never expose serialized `resumption_psk_secret` material.
    pub fn without_secrets(mut self) -> Self {
        self.openmls_reinit_info = None;
        self.staged_creator_offers = None;
        self
    }
}

/// Authenticated `G_old -> G_new` lineage recorded on `G_new`'s `Group` record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupReInitLineage {
    pub old_group_id: GroupId,
    pub old_group_epoch: EpochId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome_digest: Option<[u8; 32]>,
    /// Durable Epoch-1 TLS-serialized external ratchet tree persisted by Phase 2 when
    /// `primary_creator` created `G_new` with `inline_ratchet_tree == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch1_external_ratchet_tree: Option<Vec<u8>>,
    /// True only when this local copy was installed via an authenticated Epoch-1
    /// `ReInit` Welcome (`resumption_psk`) or verified `kind 461` sibling `ReInit`
    /// Welcome matching `G_old.reinitialized`; false for locally created copies and
    /// for later ordinary `Delivery` re-invites into Epoch >= 2.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reinit_welcome_verified: bool,
}

/// Persisted protocol-side `G_old -> G_new` ReInit lineage edge (`cgka_group_reinit_lineage`).
///
/// Written only after OpenMLS cryptographically verifies the `ReInit` commit,
/// resumption PSK binding, and `0x8010` origin/lineage for a non-device group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupReInitLineageEdge {
    pub predecessor_group_id: GroupId,
    pub successor_group_id: GroupId,
    pub old_group_epoch: EpochId,
    pub new_ciphersuite: u16,
    pub authenticated_at: crate::transport::Timestamp,
}

/// One member of a group, as storage sees it.
///
/// `id` is the stable cross-epoch identifier (signature public key). The MLS
/// leaf index is **not** stored here — it changes as the tree mutates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub id: MemberId,
    pub credential: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::GroupCapabilities;
    use crate::transport::Timestamp;

    fn copy_installed_at(welcome: Option<u64>) -> Group {
        Group {
            id: GroupId::new(vec![7; 16]),
            name: String::new(),
            description: String::new(),
            epoch: EpochId(4),
            members: Vec::new(),
            required_capabilities: GroupCapabilities::default(),
            protocol_profile: ProtocolProfile::Current,
            removed: false,
            unrecoverable: false,
            disbanded: None,
            join_epoch: EpochId(4),
            local_copy_install_epoch: EpochId(4),
            self_removed_sibling_slots: Default::default(),
            local_copy_welcome_created_at: welcome.map(Timestamp),
            local_copy_welcome_created_at_is_lower_bound: false,
            device_roster_departures: Vec::new(),
            leaf_incarnations: BTreeMap::new(),
            reinit_offers: Vec::new(),
            reinitialized: None,
            reinit_origin: None,
        }
    }

    const WELCOME: u64 = 1_700_000_000;

    #[test]
    fn a_copy_this_device_created_never_predates_itself() {
        let created_here = copy_installed_at(None);

        assert!(!created_here.transport_message_predates_local_copy(Timestamp(0)));
        assert!(!created_here.transport_message_predates_local_copy(Timestamp(WELCOME - 99_999)));
    }

    #[test]
    fn history_stamped_up_to_the_margin_after_the_welcome_may_predate_it() {
        let joined = copy_installed_at(Some(WELCOME));
        let margin = PRE_WELCOME_CLOCK_SKEW_SECS;

        assert!(joined.transport_message_predates_local_copy(Timestamp(0)));
        assert!(joined.transport_message_predates_local_copy(Timestamp(WELCOME)));
        // A sender running ahead of the inviter, to the margin's last second.
        assert!(joined.transport_message_predates_local_copy(Timestamp(WELCOME + margin - 1)));
    }

    #[test]
    fn a_message_from_the_margin_on_never_predates_the_welcome() {
        let joined = copy_installed_at(Some(WELCOME));
        let margin = PRE_WELCOME_CLOCK_SKEW_SECS;

        assert!(!joined.transport_message_predates_local_copy(Timestamp(WELCOME + margin)));
        assert!(!joined.transport_message_predates_local_copy(Timestamp(u64::MAX)));
    }
}

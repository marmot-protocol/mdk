//! Pending-welcome persistence.
//!
//! Validated replacement invitations await explicit local confirmation.
//! Declining stores durable transport and content deduplication markers.

use crate::ingest::IngestOutcome;
use crate::transport::Timestamp;
use crate::types::{EpochId, GroupId, MemberId, MessageId};
use serde::{Deserialize, Serialize};

/// A welcome the engine has received but not yet processed (e.g. because the
/// client is offline or joining hasn't been confirmed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWelcome {
    pub message_id: MessageId,
    pub group_id: GroupId,
    pub welcome_bytes: Vec<u8>,
    /// Present only for a validated replacement awaiting explicit local consent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejoin: Option<RejoinWelcome>,
    /// Present only for an Epoch-1 `ReInit` Welcome or concurrent non-`ReInit`
    /// successor Welcome deferred while `G_old` converges (`protocol-core/reinit.md`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reinit_deferred: Option<DeferredReInitWelcome>,
}

/// Metadata retained alongside a deferred `ReInit` (Epoch 1) or concurrent
/// external non-`ReInit` Welcome awaiting settlement of predecessor `G_old`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredReInitWelcome {
    pub old_group_id: GroupId,
    pub is_reinit_welcome: bool,
    pub psk_epoch: Option<EpochId>,
    pub key_package_not_after: u64,
    /// Unsealed TLS-serialized MLS `Welcome` bytes peeled from the NIP-59 kind
    /// `444` rumor (`PeeledContent::Welcome.bytes`). Retained alongside the
    /// original transport envelope (`PendingWelcome.welcome_bytes`) so engine
    /// retries after settlement or restart do not misparse sealed GiftWrap
    /// ciphertexts as MLS bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsealed_welcome_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_package_event_id: Option<MessageId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_package_ref: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratchet_tree: Option<Vec<u8>>,
    /// Cryptographic provenance when a `kind 442` (`MarmotPqWelcomeV1`) outer
    /// envelope was deferred across a `ReInit` settlement boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_welcome: Option<crate::ingest::PqWelcomeProvenance>,
}

/// Authenticated replacement identity plus a revision of the local branch the
/// user is choosing to discard. The opaque revision binds the local epoch authenticator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejoinWelcome {
    pub epoch: EpochId,
    pub content_id: MessageId,
    pub welcomer: MemberId,
    pub local_state_token: Vec<u8>,
}

/// What joining from a sibling Welcome came to (mdk#2628 3.5b).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiblingWelcomeJoin {
    /// Settled as an ingested Welcome settles: joined, or refused for a
    /// reason.
    Settled(IngestOutcome),
    /// Into `group_id`, a chat this device still holds an active copy of.
    /// Nothing was written and the KeyPackage is still held: the caller keeps
    /// the Welcome and joins it again once that copy reads removed or
    /// unrecoverable.
    Held { group_id: GroupId },
}

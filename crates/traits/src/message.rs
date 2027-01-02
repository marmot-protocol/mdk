//! Stored message records and their state machine.
//!
//! Messages live in
//! a typed state that the engine + coordinator walk through as processing
//! progresses. Kept here (and not inside the engine) so the storage backend
//! can query "what's retryable?" without cracking engine internals.

use crate::engine::{CommitOrderingPriority, OutboundWelcome, WelcomeMetadata};
use crate::peeler::PqWelcomeWrapTarget;
use crate::ratchet_tree_reference::{
    PendingRatchetTreeRef, RatchetTreeLocator, RatchetTreeReference,
};
use crate::transport::{EncryptedPayload, TransportMessage};
use crate::transport::{Timestamp, TransportEnvelope, TransportSource};
use crate::transport_adapter::TransportEndpoint;
use crate::types::{EpochId, GroupId, MemberId, MessageId};
use serde::{Deserialize, Serialize};
use std::fmt;

const STORED_MESSAGE_PAYLOAD_MAGIC: &[u8; 5] = b"MDKMP";
const STORED_MESSAGE_PAYLOAD_VERSION: u16 = 2;
const MAX_STORED_MESSAGE_FIELD_LEN: usize = 1 << 30;
const MAX_STORED_MESSAGE_LIST_ITEMS: usize = 1 << 20;

/// Convergence-relevant ordering metadata for a commit this device published
/// and confirmed, captured at confirm time (while the staged commit is still
/// attached) and persisted alongside the stored wire bytes.
///
/// MLS cannot process a device's own commit through `process_message`, so
/// after an engine restart the stored wire record is the ONLY source from
/// which stored convergence can rebuild the own commit's branch-selection
/// ordering key (priority + authenticated committer; the digest is recomputed
/// from the stored bytes) and its consumed proposal references.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnCommitConvergenceStamp {
    /// This device's member identity — the authenticated committer of the
    /// stored commit.
    pub committer: MemberId,
    /// Authorization-aware ordering priority derived from the staged commit's
    /// shape at confirm time.
    pub priority: CommitOrderingPriority,
    /// Hex-encoded proposal references the commit consumed, in sorted order.
    pub consumed_proposal_refs: Vec<String>,
    /// Immutable canonical-state checkpoint produced by this commit.  The id
    /// is derived from the MLS wire commit digest rather than the epoch, so
    /// sibling branches can never replace one another's state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    /// Epoch authenticator of the checkpointed resulting state.  Restore
    /// verifies this value before the checkpoint can realize an own commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resulting_epoch_authenticator: Option<String>,
}

/// Branch provenance for an application message authored by this device.
///
/// MLS sender ratchets are encryption-only, so a device cannot later decrypt
/// and authenticate its own private-message ciphertext during candidate
/// replay. The send path therefore captures the authenticated local source
/// state while it still owns it. Stored convergence may credit the message
/// only to candidate states whose epoch authenticator matches this stamp.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnApplicationConvergenceStamp {
    /// This device's authenticated Marmot member identity at send time.
    pub sender: MemberId,
    /// Hex-encoded MLS epoch authenticator of the state that encrypted the
    /// application message.
    pub source_epoch_authenticator: String,
}

/// The canonical operation that produced a retained sibling Welcome.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SiblingWelcomeOrigin {
    /// Older development payloads did not retain their origin. They cannot
    /// establish that the Welcome is still deliverable.
    #[default]
    LegacyUnproven,
    /// The founding Add was made canonical in the creation transaction.
    CanonicalFounding,
    /// A published Add whose stored disposition must still be selected.
    ConfirmedCommit(MessageId),
}

/// The durable mark of an outbound Welcome whose delivery deadline passed
/// with no relay acknowledging it (mdk#3589). The runtime writes it once, the
/// first time it sees that deadline passed, on the Welcome's row, which turns
/// `Failed` in the same write. From then on the Welcome is settled as expired
/// whatever the clock reads: nothing publishes it again, and a later
/// acknowledgement cannot mark it delivered. Reopening it is one explicit
/// transition, made only on a host's request: the row back to `Sent` with a
/// new deadline and no mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WelcomeExpiry {
    /// Marked, while its `welcome_withdrawn` (`expired`) audit row and its
    /// delivery notice may not be recorded yet: the next start records them.
    Unrecorded,
    /// Marked and recorded.
    Recorded,
}

/// What staged an unsealed Welcome, which decides the sealed shape binding
/// writes in its place.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnsealedWelcomeOrigin {
    /// An Add Commit with this transport id, not yet confirmed.
    StagedCommit(MessageId),
    /// A confirmed reference-tree Add Commit awaiting release-time sealing
    /// (`available_until` is computed at release rather than Commit stage).
    ConfirmedCommit(MessageId),
    /// A current-profile founding create, already canonical.
    Founding,
    /// A legacy-profile create, staged with its founding Commit.
    LegacyCreate,
}

/// Typed envelope for the opaque bytes stored in [`MessageRecord::payload`].
///
/// The database column remains a byte blob so backends do not need a schema
/// change every time the engine stores a new payload flavor. The bytes inside
/// the blob are this versioned JSON shape:
///
/// - `RawTransport`: original transport-wrapped message. Used when peeling is
///   deferred or the engine needs to retry with a different epoch context.
/// - `OutboundWelcome`: a locally produced Welcome retained until its
///   independent transport acknowledgement policy is satisfied. Keeping this
///   distinct from historical `RawTransport` `Sent` rows lets cold-restart
///   recovery find only delivery obligations created by versions that track
///   their completion.
/// - `StagedInviteWelcome`: a locally produced Welcome that is bound to one
///   exact, not-yet-confirmed invite commit. This representation is deliberately
///   not deliverable until that commit is confirmed.
///
///   Both Welcome flavors keep the `KeyPackageRef` of the KeyPackage they
///   answer, so a caller that knows the KeyPackage but lost the Welcome's id
///   can still find the Welcome (mdk#2628 item 3.3b). Promotion from staged to
///   outbound carries it across. A Welcome stored before the ref was kept has
///   none.
///
///   Both also keep `deliver_until`, in Unix seconds, from which the Welcome
///   is never published: for a device link's, when the new device stops
///   waiting for it (D40); for an invite's or a founding create's, a fixed
///   window after it was staged, or its KeyPackage's end if sooner
///   (mdk#3589). Promotion carries it across too. A Welcome stored before
///   Welcomes kept one has none, and the engine reads its deadline from its
///   transport timestamp.
///
///   Once an owed (`OutboundWelcome`) Welcome's deadline has passed
///   undelivered, the row is `Failed` and keeps its [`WelcomeExpiry`] mark
///   (`expiry`); any other Welcome has none, and a staged one is never
///   marked.
///
///   A Welcome built for a KeyPackage fetched from a transport keeps that
///   KeyPackage's transport event id (`key_package_event_id`), the one its
///   rumor names, so the sender's audit names exactly the KeyPackage the
///   Welcome answers. Promotion carries it across; a Welcome stored before
///   it was kept, or built for a KeyPackage with no transport source, has
///   none.
/// - `OpenMlsWire`: transport metadata plus payload replaced with peeled MLS
///   wire bytes. This variant, `SignedOpenMlsWire`, and `OwnCommitWire` are
///   eligible for OpenMLS projection and convergence replay.
/// - `SignedOpenMlsWire`: the exact signed outer transport message alongside
///   the projection-friendly MLS wire message. This is the current outbound
///   representation and supports byte-identical retry after restart. Locally
///   authored applications also carry [`OwnApplicationConvergenceStamp`].
/// - `OwnCommitWire`: an `OpenMlsWire` commit this device published and
///   confirmed, enriched with its [`OwnCommitConvergenceStamp`] so stored
///   convergence can treat it as a pre-validated candidate branch after a
///   restart.
/// - `StagedSiblingWelcome`: a Welcome for one of this account's own devices
///   from a private KeyPackage that device handed over (mdk#2628 D19), staged
///   with its unconfirmed Commit as a `StagedInviteWelcome` is. It holds the
///   encoded sibling Welcome that a kind-461 device-group message carries,
///   never a transport message: no transport publish path reads it.
///   `deliver_until` is the KeyPackage's lifetime end, after which the device
///   no longer holds its key.
/// - `OutboundSiblingWelcome`: such a Welcome once its Commit confirmed, owed
///   until a 461 carrying it is published. `carrier` is that 461's app event
///   id, recorded before its send; a failed send clears it once no frozen
///   retry remains. Its explicit origin survives promotion and restart;
///   older development payloads without one decode as `LegacyUnproven`.
/// - `UnsealedWelcome`: a Welcome staged before the session sealed it, keyed
///   by its `local_id`. Binding replaces it with the sealed shape its origin
///   names. Nothing reads it as a transport message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "message", rename_all = "snake_case")]
pub enum StoredMessagePayload {
    RawTransport(TransportMessage),
    OutboundWelcome {
        // Flattened so a Welcome stored as legacy JSON, before the binary
        // format, still decodes: its content is the bare transport message.
        #[serde(flatten)]
        message: TransportMessage,
        /// Confirmed Commit that produced this Welcome; founding and legacy
        /// payloads have no ordinary Commit origin.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin_commit_id: Option<MessageId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_package_ref: Option<Vec<u8>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deliver_until: Option<Timestamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_package_event_id: Option<MessageId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expiry: Option<WelcomeExpiry>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ratchet_tree_blob_sha256: Option<[u8; 32]>,
        /// Opaque transport re-wrap material (for Nostr, the signed kind-13
        /// seal) so reactive NIP-13 PoW retries survive restarts and large
        /// invite batches without invoking the account signer again.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rewrap_material: Option<Vec<u8>>,
    },
    StagedInviteWelcome {
        message: TransportMessage,
        origin_commit_id: MessageId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_package_ref: Option<Vec<u8>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deliver_until: Option<Timestamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_package_event_id: Option<MessageId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rewrap_material: Option<Vec<u8>>,
    },
    OpenMlsWire(TransportMessage),
    SignedOpenMlsWire {
        exact_message: TransportMessage,
        openmls_message: TransportMessage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stamp: Option<OwnCommitConvergenceStamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        own_application_stamp: Option<Box<OwnApplicationConvergenceStamp>>,
        /// Durable per-message evidence that a selecting convergence pass
        /// parked this locally authored application on a losing-but-eligible
        /// branch (`NonSelectedEligibleBranch`) and announced its provisional
        /// `LosingBranch` withdrawal. Distinguishes a losing-branch park from
        /// a `NoCanonicalBranchSelected` park across restarts and prevents
        /// repeat announcements when unrelated branches lose later passes.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        provisional_losing_branch_withdrawal: bool,
    },
    OwnCommitWire {
        message: TransportMessage,
        stamp: OwnCommitConvergenceStamp,
    },
    StagedSiblingWelcome {
        welcome: Vec<u8>,
        origin_commit_id: MessageId,
        key_package_ref: Vec<u8>,
        deliver_until: Timestamp,
    },
    OutboundSiblingWelcome {
        welcome: Vec<u8>,
        key_package_ref: Vec<u8>,
        deliver_until: Timestamp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        carrier: Option<Vec<u8>>,
        #[serde(default)]
        origin: SiblingWelcomeOrigin,
    },
    /// A `kind 479` sibling recovery Welcome staged with its unconfirmed
    /// `RecoverMembers` Commit (`mdk#5252`). Never a normal-transport Welcome:
    /// promotes to `OutboundSiblingRecoveryWelcome` on Commit confirm (stamping
    /// any released external ratchet-tree reference) and to `Failed` on rollback.
    StagedSiblingRecoveryWelcome {
        recovery_welcome: Vec<u8>,
        origin_commit_id: MessageId,
        key_package_ref: Vec<u8>,
        deliver_until: Timestamp,
    },
    /// A confirmed `kind 479` sibling recovery Welcome owed for delivery over
    /// the trusted device group until a carrier publishes it or its KeyPackage
    /// expires (`mdk#5252`).
    OutboundSiblingRecoveryWelcome {
        recovery_welcome: Vec<u8>,
        key_package_ref: Vec<u8>,
        deliver_until: Timestamp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        carrier: Option<Vec<u8>>,
        #[serde(default)]
        origin: SiblingWelcomeOrigin,
    },
    UnsealedWelcome {
        welcome: OutboundWelcome,
        origin: UnsealedWelcomeOrigin,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_package_ref: Option<Vec<u8>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deliver_until: Option<Timestamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_package_event_id: Option<MessageId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expiry: Option<WelcomeExpiry>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ratchet_tree_pending: Option<PendingRatchetTreeRef>,
    },
}

impl StoredMessagePayload {
    pub fn raw_transport(message: TransportMessage) -> Self {
        Self::RawTransport(message)
    }

    pub fn outbound_welcome(
        message: TransportMessage,
        origin_commit_id: Option<MessageId>,
        key_package_ref: Option<Vec<u8>>,
        deliver_until: Option<Timestamp>,
    ) -> Self {
        Self::OutboundWelcome {
            message,
            origin_commit_id,
            key_package_ref,
            deliver_until,
            key_package_event_id: None,
            expiry: None,
            ratchet_tree_blob_sha256: None,
            rewrap_material: None,
        }
    }

    pub fn staged_invite_welcome(
        message: TransportMessage,
        origin_commit_id: MessageId,
        key_package_ref: Option<Vec<u8>>,
        deliver_until: Option<Timestamp>,
    ) -> Self {
        Self::StagedInviteWelcome {
            message,
            origin_commit_id,
            key_package_ref,
            deliver_until,
            key_package_event_id: None,
            rewrap_material: None,
        }
    }

    /// This Welcome, recording the transport event id of the KeyPackage it
    /// answers. Any other payload is returned unchanged.
    pub fn with_key_package_event_id(mut self, event_id: Option<MessageId>) -> Self {
        if let Self::OutboundWelcome {
            key_package_event_id,
            ..
        }
        | Self::StagedInviteWelcome {
            key_package_event_id,
            ..
        } = &mut self
        {
            *key_package_event_id = event_id;
        }
        self
    }

    /// This Welcome with its expiry mark set to `mark`. Any other payload is
    /// returned unchanged.
    pub fn with_welcome_expiry(mut self, mark: Option<WelcomeExpiry>) -> Self {
        if let Self::OutboundWelcome { expiry, .. }
        | Self::UnsealedWelcome {
            origin: UnsealedWelcomeOrigin::Founding,
            expiry,
            ..
        } = &mut self
        {
            *expiry = mark;
        }
        self
    }

    /// Attach or clear the external ratchet-tree blob SHA-256 on an `OutboundWelcome`.
    pub fn with_ratchet_tree_blob_sha256(mut self, blob_sha256: Option<[u8; 32]>) -> Self {
        if let Self::OutboundWelcome {
            ratchet_tree_blob_sha256,
            ..
        } = &mut self
        {
            *ratchet_tree_blob_sha256 = blob_sha256;
        }
        self
    }

    /// Attach or clear opaque transport re-wrap material on an `OutboundWelcome`
    /// or `StagedInviteWelcome`.
    pub fn with_rewrap_material(mut self, material: Option<Vec<u8>>) -> Self {
        if let Self::OutboundWelcome {
            rewrap_material, ..
        }
        | Self::StagedInviteWelcome {
            rewrap_material, ..
        } = &mut self
        {
            *rewrap_material = material;
        }
        self
    }

    pub fn openmls_wire(message: TransportMessage) -> Self {
        Self::OpenMlsWire(message)
    }

    pub fn signed_openmls_wire(
        exact_message: TransportMessage,
        openmls_message: TransportMessage,
    ) -> Self {
        Self::SignedOpenMlsWire {
            exact_message,
            openmls_message,
            stamp: None,
            own_application_stamp: None,
            provisional_losing_branch_withdrawal: false,
        }
    }

    pub fn signed_openmls_application_wire(
        exact_message: TransportMessage,
        openmls_message: TransportMessage,
        own_application_stamp: OwnApplicationConvergenceStamp,
    ) -> Self {
        Self::SignedOpenMlsWire {
            exact_message,
            openmls_message,
            stamp: None,
            own_application_stamp: Some(Box::new(own_application_stamp)),
            provisional_losing_branch_withdrawal: false,
        }
    }

    pub fn own_commit_wire(message: TransportMessage, stamp: OwnCommitConvergenceStamp) -> Self {
        Self::OwnCommitWire { message, stamp }
    }

    pub fn staged_sibling_welcome(
        welcome: Vec<u8>,
        origin_commit_id: MessageId,
        key_package_ref: Vec<u8>,
        deliver_until: Timestamp,
    ) -> Self {
        Self::StagedSiblingWelcome {
            welcome,
            origin_commit_id,
            key_package_ref,
            deliver_until,
        }
    }

    pub fn outbound_sibling_welcome(
        welcome: Vec<u8>,
        key_package_ref: Vec<u8>,
        deliver_until: Timestamp,
        carrier: Option<Vec<u8>>,
        origin: SiblingWelcomeOrigin,
    ) -> Self {
        Self::OutboundSiblingWelcome {
            welcome,
            key_package_ref,
            deliver_until,
            carrier,
            origin,
        }
    }

    pub fn staged_sibling_recovery_welcome(
        recovery_welcome: Vec<u8>,
        origin_commit_id: MessageId,
        key_package_ref: Vec<u8>,
        deliver_until: Timestamp,
    ) -> Self {
        Self::StagedSiblingRecoveryWelcome {
            recovery_welcome,
            origin_commit_id,
            key_package_ref,
            deliver_until,
        }
    }

    pub fn outbound_sibling_recovery_welcome(
        recovery_welcome: Vec<u8>,
        key_package_ref: Vec<u8>,
        deliver_until: Timestamp,
        carrier: Option<Vec<u8>>,
        origin: SiblingWelcomeOrigin,
    ) -> Self {
        Self::OutboundSiblingRecoveryWelcome {
            recovery_welcome,
            key_package_ref,
            deliver_until,
            carrier,
            origin,
        }
    }

    /// Encode the MDK-local storage payload format.
    ///
    /// Version 2 deliberately follows Marmot's binary grammar (fixed-width
    /// network-order integers and canonical QUIC-varint length prefixes), but
    /// it is an implementation storage format rather than a Marmot wire type.
    pub fn encode(&self) -> Result<Vec<u8>, StoredMessagePayloadCodecError> {
        encode_stored_message_payload_v2(self)
    }

    /// Decode the current binary format, the previous tagged JSON envelope,
    /// or the oldest bare-`TransportMessage` JSON representation.
    pub fn decode(bytes: &[u8]) -> Result<Self, StoredMessagePayloadCodecError> {
        if bytes.starts_with(STORED_MESSAGE_PAYLOAD_MAGIC) {
            return decode_stored_message_payload_v2(bytes);
        }
        match serde_json::from_slice(bytes) {
            Ok(payload) => Ok(payload),
            Err(envelope_error) => match serde_json::from_slice(bytes) {
                Ok(legacy) => Ok(Self::OpenMlsWire(legacy)),
                Err(_) => Err(StoredMessagePayloadCodecError::LegacyJson(envelope_error)),
            },
        }
    }

    pub fn as_raw_transport(&self) -> Option<&TransportMessage> {
        match self {
            Self::RawTransport(message) => Some(message),
            _ => None,
        }
    }

    pub fn as_outbound_welcome(&self) -> Option<&TransportMessage> {
        match self {
            Self::OutboundWelcome { message, .. } => Some(message),
            _ => None,
        }
    }

    pub fn as_staged_invite_welcome(&self) -> Option<(&TransportMessage, &MessageId)> {
        match self {
            Self::StagedInviteWelcome {
                message,
                origin_commit_id,
                ..
            } => Some((message, origin_commit_id)),
            _ => None,
        }
    }

    /// The `KeyPackageRef` of the KeyPackage a retained outbound Welcome
    /// answers, staged, owed or still unsealed, when the Welcome recorded one.
    pub fn welcome_key_package_ref(&self) -> Option<&[u8]> {
        match self {
            Self::OutboundWelcome {
                key_package_ref, ..
            }
            | Self::StagedInviteWelcome {
                key_package_ref, ..
            }
            | Self::UnsealedWelcome {
                key_package_ref, ..
            } => key_package_ref.as_deref(),
            _ => None,
        }
    }

    /// The transport event id of the KeyPackage a retained outbound Welcome
    /// answers, staged, owed or still unsealed, when the Welcome recorded one.
    pub fn welcome_key_package_event_id(&self) -> Option<&MessageId> {
        match self {
            Self::OutboundWelcome {
                key_package_event_id,
                ..
            }
            | Self::StagedInviteWelcome {
                key_package_event_id,
                ..
            }
            | Self::UnsealedWelcome {
                key_package_event_id,
                ..
            } => key_package_event_id.as_ref(),
            _ => None,
        }
    }

    /// When a retained outbound Welcome, staged, owed or still unsealed, stops
    /// being deliverable, if it has a delivery deadline: a device link's
    /// Welcome does.
    pub fn welcome_deliver_until(&self) -> Option<Timestamp> {
        match self {
            Self::OutboundWelcome { deliver_until, .. }
            | Self::StagedInviteWelcome { deliver_until, .. }
            | Self::UnsealedWelcome { deliver_until, .. } => *deliver_until,
            _ => None,
        }
    }

    /// A retained outbound Welcome's expiry mark, staged or not, once its
    /// delivery deadline passed undelivered.
    pub fn welcome_expiry(&self) -> Option<WelcomeExpiry> {
        match self {
            Self::OutboundWelcome { expiry, .. }
            | Self::UnsealedWelcome {
                origin: UnsealedWelcomeOrigin::Founding,
                expiry,
                ..
            } => *expiry,
            _ => None,
        }
    }

    /// The external ratchet-tree blob SHA-256 associated with a sealed or unsealed
    /// external Welcome payload, if any.
    pub fn welcome_ratchet_tree_blob_sha256(&self) -> Option<[u8; 32]> {
        match self {
            Self::OutboundWelcome {
                ratchet_tree_blob_sha256,
                ..
            } => *ratchet_tree_blob_sha256,
            Self::UnsealedWelcome {
                ratchet_tree_pending,
                ..
            } => ratchet_tree_pending.map(|pending| pending.blob_sha256),
            _ => None,
        }
    }

    /// Pending external ratchet-tree identity staged on an `UnsealedWelcome`, if any.
    pub fn welcome_ratchet_tree_pending(&self) -> Option<PendingRatchetTreeRef> {
        match self {
            Self::UnsealedWelcome {
                ratchet_tree_pending,
                ..
            } => *ratchet_tree_pending,
            _ => None,
        }
    }

    /// Opaque transport re-wrap material stored alongside a sealed Welcome, if any.
    pub fn welcome_rewrap_material(&self) -> Option<&[u8]> {
        match self {
            Self::OutboundWelcome {
                rewrap_material, ..
            }
            | Self::StagedInviteWelcome {
                rewrap_material, ..
            } => rewrap_material.as_deref(),
            _ => None,
        }
    }

    pub fn as_openmls_wire(&self) -> Option<&TransportMessage> {
        match self {
            Self::OpenMlsWire(message) | Self::OwnCommitWire { message, .. } => Some(message),
            Self::SignedOpenMlsWire {
                openmls_message, ..
            } => Some(openmls_message),
            _ => None,
        }
    }

    /// Exact signed outer event retained for restart-safe retransmission.
    pub fn as_exact_transport(&self) -> Option<&TransportMessage> {
        match self {
            Self::RawTransport(message) | Self::OutboundWelcome { message, .. } => Some(message),
            Self::SignedOpenMlsWire { exact_message, .. } => Some(exact_message),
            _ => None,
        }
    }

    /// The confirm-time convergence stamp, when this payload is an own
    /// published-and-confirmed commit.
    pub fn own_commit_stamp(&self) -> Option<&OwnCommitConvergenceStamp> {
        match self {
            Self::SignedOpenMlsWire { stamp, .. } => stamp.as_ref(),
            Self::OwnCommitWire { stamp, .. } => Some(stamp),
            _ => None,
        }
    }

    /// Send-time branch provenance for a locally authored application message.
    pub fn own_application_stamp(&self) -> Option<&OwnApplicationConvergenceStamp> {
        match self {
            Self::SignedOpenMlsWire {
                own_application_stamp,
                ..
            } => own_application_stamp.as_deref(),
            _ => None,
        }
    }

    /// Whether a selecting convergence pass has durably marked this locally
    /// authored application message as provisionally withdrawn on a losing
    /// branch (`NonSelectedEligibleBranch`).
    pub fn is_own_application_provisionally_withdrawn(&self) -> bool {
        matches!(
            self,
            Self::SignedOpenMlsWire {
                own_application_stamp: Some(_),
                provisional_losing_branch_withdrawal: true,
                ..
            }
        )
    }

    /// Update the durable provisional losing-branch withdrawal flag on a
    /// locally authored application payload. Returns `true` when the flag
    /// changed; non-own-application payloads are unaffected and return `false`.
    pub fn set_own_application_provisional_withdrawal(&mut self, withdrawn: bool) -> bool {
        match self {
            Self::SignedOpenMlsWire {
                own_application_stamp: Some(_),
                provisional_losing_branch_withdrawal,
                ..
            } => {
                if *provisional_losing_branch_withdrawal == withdrawn {
                    return false;
                }
                *provisional_losing_branch_withdrawal = withdrawn;
                true
            }
            _ => false,
        }
    }

    /// The transport message this payload holds. A sibling or unsealed
    /// Welcome holds none.
    pub fn into_message(self) -> Option<TransportMessage> {
        match self {
            Self::RawTransport(message)
            | Self::OutboundWelcome { message, .. }
            | Self::OpenMlsWire(message)
            | Self::OwnCommitWire { message, .. } => Some(message),
            Self::StagedInviteWelcome { message, .. } => Some(message),
            Self::SignedOpenMlsWire {
                openmls_message, ..
            } => Some(openmls_message),
            Self::StagedSiblingWelcome { .. }
            | Self::OutboundSiblingWelcome { .. }
            | Self::StagedSiblingRecoveryWelcome { .. }
            | Self::OutboundSiblingRecoveryWelcome { .. }
            | Self::UnsealedWelcome { .. } => None,
        }
    }
}

/// Failure to decode an MDK-local stored-message payload.
#[derive(Debug)]
pub enum StoredMessagePayloadCodecError {
    Invalid(String),
    LegacyJson(serde_json::Error),
}

impl fmt::Display for StoredMessagePayloadCodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) => formatter.write_str(message),
            Self::LegacyJson(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for StoredMessagePayloadCodecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(_) => None,
            Self::LegacyJson(error) => Some(error),
        }
    }
}

fn encode_stored_message_payload_v2(
    payload: &StoredMessagePayload,
) -> Result<Vec<u8>, StoredMessagePayloadCodecError> {
    let mut out = Vec::new();
    out.extend_from_slice(STORED_MESSAGE_PAYLOAD_MAGIC);
    out.extend_from_slice(&STORED_MESSAGE_PAYLOAD_VERSION.to_be_bytes());
    match payload {
        StoredMessagePayload::RawTransport(message) => {
            out.push(0);
            encode_transport_message(message, &mut out)?;
        }
        StoredMessagePayload::OutboundWelcome {
            message,
            origin_commit_id,
            key_package_ref,
            deliver_until,
            key_package_event_id,
            expiry,
            ratchet_tree_blob_sha256,
            rewrap_material,
        } => {
            // Use the oldest variant that carries every field. The last field
            // is bare. Later variants prefix it with an option discriminant.
            let tag = if rewrap_material.is_some() {
                21
            } else if ratchet_tree_blob_sha256.is_some() {
                19
            } else if expiry.is_some() {
                16
            } else if key_package_event_id.is_some() {
                14
            } else if origin_commit_id.is_some() {
                13
            } else if deliver_until.is_some() {
                8
            } else if key_package_ref.is_some() {
                6
            } else {
                1
            };
            out.push(tag);
            encode_transport_message(message, &mut out)?;
            let encode_origin = |id: &MessageId, out: &mut Vec<u8>| {
                encode_var_bytes(id.as_slice(), out, "Welcome origin commit id")
            };
            if tag >= 14 {
                encode_option(origin_commit_id.as_ref(), &mut out, encode_origin)?;
            } else if let Some(id) = origin_commit_id {
                encode_origin(id, &mut out)?;
            }
            encode_welcome_tail(
                tag,
                key_package_ref.as_ref(),
                *deliver_until,
                key_package_event_id.as_ref(),
                &mut out,
            )?;
            if tag >= 19 {
                encode_option(expiry.as_ref(), &mut out, |value, out| {
                    out.push(welcome_expiry_byte(*value));
                    Ok(())
                })?;
            } else if let Some(mark) = expiry {
                out.push(welcome_expiry_byte(*mark));
            }
            if let Some(material) = rewrap_material {
                encode_option(ratchet_tree_blob_sha256.as_ref(), &mut out, |value, out| {
                    out.extend_from_slice(value);
                    Ok(())
                })?;
                encode_var_bytes(material, &mut out, "Welcome rewrap material")?;
            } else if let Some(blob) = ratchet_tree_blob_sha256 {
                out.extend_from_slice(blob);
            }
        }
        StoredMessagePayload::StagedInviteWelcome {
            message,
            origin_commit_id,
            key_package_ref,
            deliver_until,
            key_package_event_id,
            rewrap_material,
        } => {
            // A staged Welcome always names its origin and never has an expiry mark.
            let tag = if rewrap_material.is_some() {
                22
            } else if key_package_event_id.is_some() {
                15
            } else if deliver_until.is_some() {
                9
            } else if key_package_ref.is_some() {
                7
            } else {
                5
            };
            out.push(tag);
            encode_transport_message(message, &mut out)?;
            encode_var_bytes(
                origin_commit_id.as_slice(),
                &mut out,
                "staged Welcome origin commit id",
            )?;
            encode_welcome_tail(
                tag,
                key_package_ref.as_ref(),
                *deliver_until,
                key_package_event_id.as_ref(),
                &mut out,
            )?;
            if let Some(material) = rewrap_material {
                encode_var_bytes(material, &mut out, "staged Welcome rewrap material")?;
            }
        }
        StoredMessagePayload::OpenMlsWire(message) => {
            out.push(2);
            encode_transport_message(message, &mut out)?;
        }
        StoredMessagePayload::SignedOpenMlsWire {
            exact_message,
            openmls_message,
            stamp,
            own_application_stamp,
            provisional_losing_branch_withdrawal,
        } => {
            out.push(if *provisional_losing_branch_withdrawal {
                26
            } else {
                3
            });
            encode_transport_message(exact_message, &mut out)?;
            encode_transport_message(openmls_message, &mut out)?;
            encode_option(stamp.as_ref(), &mut out, encode_own_commit_stamp)?;
            encode_option(
                own_application_stamp.as_deref(),
                &mut out,
                encode_own_application_stamp,
            )?;
        }
        StoredMessagePayload::OwnCommitWire { message, stamp } => {
            out.push(4);
            encode_transport_message(message, &mut out)?;
            encode_own_commit_stamp(stamp, &mut out)?;
        }
        StoredMessagePayload::StagedSiblingWelcome {
            welcome,
            origin_commit_id,
            key_package_ref,
            deliver_until,
        } => {
            out.push(10);
            encode_var_bytes(welcome, &mut out, "sibling Welcome")?;
            encode_var_bytes(
                origin_commit_id.as_slice(),
                &mut out,
                "staged Welcome origin commit id",
            )?;
            encode_var_bytes(key_package_ref, &mut out, "Welcome KeyPackageRef")?;
            out.extend_from_slice(&deliver_until.0.to_be_bytes());
        }
        StoredMessagePayload::OutboundSiblingWelcome {
            welcome,
            key_package_ref,
            deliver_until,
            carrier,
            origin,
        } => {
            out.push(if *origin == SiblingWelcomeOrigin::LegacyUnproven {
                11
            } else {
                12
            });
            encode_var_bytes(welcome, &mut out, "sibling Welcome")?;
            encode_var_bytes(key_package_ref, &mut out, "Welcome KeyPackageRef")?;
            out.extend_from_slice(&deliver_until.0.to_be_bytes());
            encode_option(carrier.as_ref(), &mut out, |carrier, out| {
                encode_var_bytes(carrier, out, "sibling Welcome carrier")
            })?;
            match origin {
                SiblingWelcomeOrigin::LegacyUnproven => {}
                SiblingWelcomeOrigin::CanonicalFounding => out.push(1),
                SiblingWelcomeOrigin::ConfirmedCommit(id) => {
                    out.push(2);
                    encode_var_bytes(id.as_slice(), &mut out, "sibling Welcome origin commit id")?;
                }
            }
        }
        StoredMessagePayload::StagedSiblingRecoveryWelcome {
            recovery_welcome,
            origin_commit_id,
            key_package_ref,
            deliver_until,
        } => {
            out.push(24);
            encode_var_bytes(recovery_welcome, &mut out, "sibling recovery Welcome")?;
            encode_var_bytes(
                origin_commit_id.as_slice(),
                &mut out,
                "staged recovery Welcome origin commit id",
            )?;
            encode_var_bytes(key_package_ref, &mut out, "Welcome KeyPackageRef")?;
            out.extend_from_slice(&deliver_until.0.to_be_bytes());
        }
        StoredMessagePayload::OutboundSiblingRecoveryWelcome {
            recovery_welcome,
            key_package_ref,
            deliver_until,
            carrier,
            origin,
        } => {
            out.push(25);
            encode_var_bytes(recovery_welcome, &mut out, "sibling recovery Welcome")?;
            encode_var_bytes(key_package_ref, &mut out, "Welcome KeyPackageRef")?;
            out.extend_from_slice(&deliver_until.0.to_be_bytes());
            encode_option(carrier.as_ref(), &mut out, |carrier, out| {
                encode_var_bytes(carrier, out, "sibling recovery Welcome carrier")
            })?;
            match origin {
                SiblingWelcomeOrigin::LegacyUnproven => out.push(0),
                SiblingWelcomeOrigin::CanonicalFounding => out.push(1),
                SiblingWelcomeOrigin::ConfirmedCommit(id) => {
                    out.push(2);
                    encode_var_bytes(
                        id.as_slice(),
                        &mut out,
                        "sibling recovery Welcome origin commit id",
                    )?;
                }
            }
        }
        StoredMessagePayload::UnsealedWelcome {
            welcome,
            origin,
            key_package_ref,
            deliver_until,
            key_package_event_id,
            expiry,
            ratchet_tree_pending,
        } => {
            let metadata = welcome.metadata.as_ref();
            let tag = if metadata.is_some_and(|meta| meta.pq_wrap.is_some()) {
                23
            } else if matches!(origin, UnsealedWelcomeOrigin::ConfirmedCommit(_))
                || ratchet_tree_pending.is_some()
                || metadata.is_some_and(|meta| meta.ratchet_tree_reference.is_some())
            {
                20
            } else if metadata.is_some_and(|meta| meta.key_package_ref.is_some()) {
                18
            } else {
                17
            };
            out.push(tag);
            encode_outbound_welcome_fields(welcome, tag, &mut out)?;
            match origin {
                UnsealedWelcomeOrigin::StagedCommit(id)
                | UnsealedWelcomeOrigin::ConfirmedCommit(id) => {
                    out.push(
                        if matches!(origin, UnsealedWelcomeOrigin::StagedCommit(_)) {
                            0
                        } else {
                            3
                        },
                    );
                    encode_var_bytes(id.as_slice(), &mut out, "unsealed Welcome origin commit id")?;
                }
                UnsealedWelcomeOrigin::Founding => out.push(1),
                UnsealedWelcomeOrigin::LegacyCreate => out.push(2),
            }
            encode_welcome_tail(
                tag,
                key_package_ref.as_ref(),
                *deliver_until,
                key_package_event_id.as_ref(),
                &mut out,
            )?;
            if expiry.is_some() && *origin != UnsealedWelcomeOrigin::Founding {
                return Err(invalid("expiry mark on a non-founding unsealed Welcome"));
            }
            if tag >= 20 {
                encode_option(expiry.as_ref(), &mut out, |mark, out| {
                    out.push(welcome_expiry_byte(*mark));
                    Ok(())
                })?;
                encode_option(ratchet_tree_pending.as_ref(), &mut out, |pending, out| {
                    out.push(pending.version);
                    out.extend_from_slice(&pending.blob_sha256);
                    out.extend_from_slice(&pending.blob_size.to_be_bytes());
                    Ok(())
                })?;
            } else if let Some(mark) = expiry {
                out.push(welcome_expiry_byte(*mark));
            }
        }
    }
    Ok(out)
}

fn decode_stored_message_payload_v2(
    bytes: &[u8],
) -> Result<StoredMessagePayload, StoredMessagePayloadCodecError> {
    let mut decoder = Decoder::new(bytes);
    decoder.expect(STORED_MESSAGE_PAYLOAD_MAGIC, "stored-message payload magic")?;
    let version = decoder.u16("stored-message payload version")?;
    if version != STORED_MESSAGE_PAYLOAD_VERSION {
        return Err(invalid(format!(
            "unsupported stored-message payload version {version}"
        )));
    }
    let payload = match decoder.u8("stored-message payload variant")? {
        0 => StoredMessagePayload::RawTransport(decoder.transport_message()?),
        tag @ (1 | 5..=9 | 13..=16 | 19 | 21 | 22) => decoder.sealed_welcome(tag)?,
        2 => StoredMessagePayload::OpenMlsWire(decoder.transport_message()?),
        tag @ (3 | 26) => StoredMessagePayload::SignedOpenMlsWire {
            exact_message: decoder.transport_message()?,
            openmls_message: decoder.transport_message()?,
            stamp: decoder.option(|decoder| decoder.own_commit_stamp())?,
            own_application_stamp: decoder
                .option(|decoder| decoder.own_application_stamp())?
                .map(Box::new),
            provisional_losing_branch_withdrawal: tag == 26,
        },
        4 => StoredMessagePayload::OwnCommitWire {
            message: decoder.transport_message()?,
            stamp: decoder.own_commit_stamp()?,
        },
        10 => StoredMessagePayload::StagedSiblingWelcome {
            welcome: decoder.var_bytes("sibling Welcome")?,
            origin_commit_id: MessageId::new(decoder.var_bytes("staged Welcome origin commit id")?),
            key_package_ref: decoder.var_bytes("Welcome KeyPackageRef")?,
            deliver_until: Timestamp(decoder.u64("Welcome delivery deadline")?),
        },
        tag @ (11 | 12) => StoredMessagePayload::OutboundSiblingWelcome {
            welcome: decoder.var_bytes("sibling Welcome")?,
            key_package_ref: decoder.var_bytes("Welcome KeyPackageRef")?,
            deliver_until: Timestamp(decoder.u64("Welcome delivery deadline")?),
            carrier: decoder.option(|decoder| decoder.var_bytes("sibling Welcome carrier"))?,
            origin: if tag == 11 {
                SiblingWelcomeOrigin::LegacyUnproven
            } else {
                match decoder.u8("sibling Welcome origin")? {
                    1 => SiblingWelcomeOrigin::CanonicalFounding,
                    2 => SiblingWelcomeOrigin::ConfirmedCommit(MessageId::new(
                        decoder.var_bytes("sibling Welcome origin commit id")?,
                    )),
                    value => {
                        return Err(invalid(format!("unknown sibling Welcome origin {value}")));
                    }
                }
            },
        },
        tag @ (17 | 18 | 20 | 23) => decoder.unsealed_welcome(tag)?,
        24 => StoredMessagePayload::StagedSiblingRecoveryWelcome {
            recovery_welcome: decoder.var_bytes("sibling recovery Welcome")?,
            origin_commit_id: MessageId::new(
                decoder.var_bytes("staged recovery Welcome origin commit id")?,
            ),
            key_package_ref: decoder.var_bytes("Welcome KeyPackageRef")?,
            deliver_until: Timestamp(decoder.u64("Welcome delivery deadline")?),
        },
        25 => StoredMessagePayload::OutboundSiblingRecoveryWelcome {
            recovery_welcome: decoder.var_bytes("sibling recovery Welcome")?,
            key_package_ref: decoder.var_bytes("Welcome KeyPackageRef")?,
            deliver_until: Timestamp(decoder.u64("Welcome delivery deadline")?),
            carrier: decoder
                .option(|decoder| decoder.var_bytes("sibling recovery Welcome carrier"))?,
            origin: match decoder.u8("sibling recovery Welcome origin")? {
                0 => SiblingWelcomeOrigin::LegacyUnproven,
                1 => SiblingWelcomeOrigin::CanonicalFounding,
                2 => SiblingWelcomeOrigin::ConfirmedCommit(MessageId::new(
                    decoder.var_bytes("sibling recovery Welcome origin commit id")?,
                )),
                value => {
                    return Err(invalid(format!(
                        "unknown sibling recovery Welcome origin {value}"
                    )));
                }
            },
        },
        variant => {
            return Err(invalid(format!(
                "unknown stored-message payload variant {variant}"
            )));
        }
    };
    decoder.finish("stored-message payload")?;
    Ok(payload)
}

fn encode_transport_message(
    message: &TransportMessage,
    out: &mut Vec<u8>,
) -> Result<(), StoredMessagePayloadCodecError> {
    encode_var_bytes(message.id.as_slice(), out, "message id")?;
    encode_var_bytes(&message.payload, out, "transport payload")?;
    out.extend_from_slice(&message.timestamp.0.to_be_bytes());
    encode_list(&message.causal_deps, out, |dependency, body| {
        encode_var_bytes(dependency.as_slice(), body, "causal dependency")
    })?;
    encode_var_bytes(message.source.0.as_bytes(), out, "transport source")?;
    match &message.envelope {
        TransportEnvelope::GroupMessage { transport_group_id } => {
            out.push(0);
            encode_var_bytes(transport_group_id, out, "transport group id")?;
        }
        TransportEnvelope::Welcome { recipient } => {
            out.push(1);
            encode_var_bytes(recipient.as_slice(), out, "welcome recipient")?;
        }
    }
    Ok(())
}

/// The variants that add a KeyPackageRef (6, 7), deadline (8, 9) or
/// KeyPackage event id (14, 15) store that field bare. Later variants
/// carry earlier fields as options, even when the new field is absent.
fn encode_welcome_tail(
    tag: u8,
    key_package_ref: Option<&Vec<u8>>,
    deliver_until: Option<Timestamp>,
    key_package_event_id: Option<&MessageId>,
    out: &mut Vec<u8>,
) -> Result<(), StoredMessagePayloadCodecError> {
    let encode_ref =
        |value: &Vec<u8>, out: &mut Vec<u8>| encode_var_bytes(value, out, "Welcome KeyPackageRef");
    if tag >= 8 {
        encode_option(key_package_ref, out, encode_ref)?;
    } else if let Some(value) = key_package_ref {
        encode_ref(value, out)?;
    }
    if tag >= 13 {
        encode_option(deliver_until.as_ref(), out, |value, out| {
            out.extend_from_slice(&value.0.to_be_bytes());
            Ok(())
        })?;
    } else if let Some(value) = deliver_until {
        out.extend_from_slice(&value.0.to_be_bytes());
    }
    let encode_event = |value: &MessageId, out: &mut Vec<u8>| {
        encode_var_bytes(value.as_slice(), out, "Welcome KeyPackage event id")
    };
    if tag >= 16 {
        encode_option(key_package_event_id, out, encode_event)?;
    } else if let Some(value) = key_package_event_id {
        encode_event(value, out)?;
    }
    Ok(())
}

fn welcome_expiry_byte(expiry: WelcomeExpiry) -> u8 {
    match expiry {
        WelcomeExpiry::Unrecorded => 1,
        WelcomeExpiry::Recorded => 2,
    }
}

/// An unsealed Welcome stores its local id, recipient, ciphertext, AAD,
/// and optional metadata. Tag 18 adds the ReInit KeyPackageRef, tag 20
/// adds the ratchet-tree reference and tag 23 adds the PQ wrap target.
fn encode_outbound_welcome_fields(
    welcome: &OutboundWelcome,
    tag: u8,
    out: &mut Vec<u8>,
) -> Result<(), StoredMessagePayloadCodecError> {
    encode_var_bytes(
        welcome.local_id.as_slice(),
        out,
        "unsealed Welcome local id",
    )?;
    encode_var_bytes(welcome.recipient.as_slice(), out, "welcome recipient")?;
    encode_var_bytes(&welcome.payload.ciphertext, out, "Welcome ciphertext")?;
    encode_var_bytes(&welcome.payload.aad, out, "Welcome AAD")?;
    encode_option(welcome.metadata.as_ref(), out, |metadata, out| {
        encode_var_bytes(
            metadata.key_package_event_id.as_slice(),
            out,
            "Welcome KeyPackage event id",
        )?;
        encode_list(&metadata.relays, out, |relay, body| {
            encode_var_bytes(relay.as_str().as_bytes(), body, "Welcome relay")
        })?;
        if tag >= 18 {
            encode_option(metadata.key_package_ref.as_ref(), out, |kp_ref, body| {
                encode_var_bytes(kp_ref, body, "Welcome metadata KeyPackageRef")
            })?;
        }
        if tag >= 20 {
            encode_option(
                metadata.ratchet_tree_reference.as_ref(),
                out,
                |reference, body| {
                    body.push(reference.version);
                    body.extend_from_slice(&reference.blob_sha256);
                    body.extend_from_slice(&reference.blob_size.to_be_bytes());
                    body.extend_from_slice(&reference.available_until.to_be_bytes());
                    encode_list(&reference.locators, body, |locator, item| {
                        encode_var_bytes(
                            locator.kind.as_bytes(),
                            item,
                            "ratchet_tree locator kind",
                        )?;
                        encode_var_bytes(
                            locator.value.as_bytes(),
                            item,
                            "ratchet_tree locator value",
                        )
                    })
                },
            )?;
        }
        if tag == 23 {
            encode_option(metadata.pq_wrap.as_ref(), out, |pq_wrap, body| {
                body.extend_from_slice(&pq_wrap.kem_id.to_be_bytes());
                encode_var_bytes(&pq_wrap.wrap_pk, body, "PQ Welcome wrap_pk")?;
                encode_var_bytes(&pq_wrap.key_package_ref, body, "PQ Welcome KeyPackageRef")?;
                body.push(pq_wrap.delivery_kind);
                Ok(())
            })?;
        }
        Ok(())
    })
}

fn encode_own_commit_stamp(
    stamp: &OwnCommitConvergenceStamp,
    out: &mut Vec<u8>,
) -> Result<(), StoredMessagePayloadCodecError> {
    encode_var_bytes(stamp.committer.as_slice(), out, "commit stamp committer")?;
    out.push(match stamp.priority {
        CommitOrderingPriority::Privileged => 0,
        CommitOrderingPriority::Ordinary => 1,
    });
    encode_list(&stamp.consumed_proposal_refs, out, |proposal_ref, body| {
        encode_var_bytes(proposal_ref.as_bytes(), body, "consumed proposal reference")
    })?;
    encode_option(stamp.checkpoint_id.as_ref(), out, |value, body| {
        encode_var_bytes(value.as_bytes(), body, "checkpoint id")
    })?;
    encode_option(
        stamp.resulting_epoch_authenticator.as_ref(),
        out,
        |value, body| encode_var_bytes(value.as_bytes(), body, "epoch authenticator"),
    )
}

fn encode_own_application_stamp(
    stamp: &OwnApplicationConvergenceStamp,
    out: &mut Vec<u8>,
) -> Result<(), StoredMessagePayloadCodecError> {
    encode_var_bytes(stamp.sender.as_slice(), out, "application stamp sender")?;
    encode_var_bytes(
        stamp.source_epoch_authenticator.as_bytes(),
        out,
        "source epoch authenticator",
    )
}

fn encode_option<T>(
    value: Option<&T>,
    out: &mut Vec<u8>,
    encode: impl FnOnce(&T, &mut Vec<u8>) -> Result<(), StoredMessagePayloadCodecError>,
) -> Result<(), StoredMessagePayloadCodecError> {
    match value {
        None => out.push(0),
        Some(value) => {
            out.push(1);
            encode(value, out)?;
        }
    }
    Ok(())
}

fn encode_list<T>(
    values: &[T],
    out: &mut Vec<u8>,
    mut encode: impl FnMut(&T, &mut Vec<u8>) -> Result<(), StoredMessagePayloadCodecError>,
) -> Result<(), StoredMessagePayloadCodecError> {
    if values.len() > MAX_STORED_MESSAGE_LIST_ITEMS {
        return Err(invalid("stored-message list exceeds item limit"));
    }
    let mut body = Vec::new();
    for value in values {
        encode(value, &mut body)?;
    }
    encode_var_bytes(&body, out, "stored-message list")
}

fn encode_var_bytes(
    bytes: &[u8],
    out: &mut Vec<u8>,
    label: &str,
) -> Result<(), StoredMessagePayloadCodecError> {
    if bytes.len() > MAX_STORED_MESSAGE_FIELD_LEN {
        return Err(invalid(format!("{label} exceeds storage format limit")));
    }
    crate::app_components::encode_quic_varint(bytes.len() as u64, out).map_err(invalid)?;
    out.extend_from_slice(bytes);
    Ok(())
}

struct Decoder<'a> {
    remaining: &'a [u8],
}

impl<'a> Decoder<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn expect(
        &mut self,
        expected: &[u8],
        label: &str,
    ) -> Result<(), StoredMessagePayloadCodecError> {
        if !self.remaining.starts_with(expected) {
            return Err(invalid(format!("invalid {label}")));
        }
        self.remaining = &self.remaining[expected.len()..];
        Ok(())
    }

    fn fixed<const N: usize>(
        &mut self,
        label: &str,
    ) -> Result<[u8; N], StoredMessagePayloadCodecError> {
        let (bytes, remaining) = self
            .remaining
            .split_first_chunk()
            .ok_or_else(|| invalid(format!("truncated {label}")))?;
        self.remaining = remaining;
        Ok(*bytes)
    }

    fn u8(&mut self, label: &str) -> Result<u8, StoredMessagePayloadCodecError> {
        self.fixed(label).map(u8::from_be_bytes)
    }

    fn u16(&mut self, label: &str) -> Result<u16, StoredMessagePayloadCodecError> {
        self.fixed(label).map(u16::from_be_bytes)
    }

    fn u32(&mut self, label: &str) -> Result<u32, StoredMessagePayloadCodecError> {
        self.fixed(label).map(u32::from_be_bytes)
    }

    fn u64(&mut self, label: &str) -> Result<u64, StoredMessagePayloadCodecError> {
        self.fixed(label).map(u64::from_be_bytes)
    }

    fn var_bytes(&mut self, label: &str) -> Result<Vec<u8>, StoredMessagePayloadCodecError> {
        self.var_slice(label).map(<[u8]>::to_vec)
    }

    fn var_slice(&mut self, label: &str) -> Result<&'a [u8], StoredMessagePayloadCodecError> {
        let (len, prefix_len) = crate::app_components::decode_quic_varint(self.remaining)
            .map_err(|error| invalid(format!("{label} length: {error}")))?;
        let len = usize::try_from(len).map_err(|_| invalid(format!("{label} is too large")))?;
        if len > MAX_STORED_MESSAGE_FIELD_LEN {
            return Err(invalid(format!("{label} exceeds storage format limit")));
        }
        let end = prefix_len
            .checked_add(len)
            .ok_or_else(|| invalid(format!("{label} length overflow")))?;
        if self.remaining.len() < end {
            return Err(invalid(format!("truncated {label}")));
        }
        let value = &self.remaining[prefix_len..end];
        self.remaining = &self.remaining[end..];
        Ok(value)
    }

    fn string(&mut self, label: &str) -> Result<String, StoredMessagePayloadCodecError> {
        String::from_utf8(self.var_bytes(label)?)
            .map_err(|_| invalid(format!("{label} is not UTF-8")))
    }

    fn list<T>(
        &mut self,
        label: &str,
        mut decode: impl FnMut(&mut Decoder<'_>) -> Result<T, StoredMessagePayloadCodecError>,
    ) -> Result<Vec<T>, StoredMessagePayloadCodecError> {
        let mut decoder = Decoder::new(self.var_slice(label)?);
        let mut values = Vec::new();
        while !decoder.remaining.is_empty() {
            if values.len() == MAX_STORED_MESSAGE_LIST_ITEMS {
                return Err(invalid(format!("{label} exceeds item limit")));
            }
            values.push(decode(&mut decoder)?);
        }
        Ok(values)
    }

    fn welcome_expiry(&mut self) -> Result<WelcomeExpiry, StoredMessagePayloadCodecError> {
        match self.u8("Welcome expiry mark")? {
            1 => Ok(WelcomeExpiry::Unrecorded),
            2 => Ok(WelcomeExpiry::Recorded),
            value => Err(invalid(format!("unknown Welcome expiry mark {value}"))),
        }
    }

    fn option<T>(
        &mut self,
        decode: impl FnOnce(&mut Decoder<'_>) -> Result<T, StoredMessagePayloadCodecError>,
    ) -> Result<Option<T>, StoredMessagePayloadCodecError> {
        match self.u8("option discriminant")? {
            0 => Ok(None),
            1 => decode(self).map(Some),
            value => Err(invalid(format!("invalid option discriminant {value}"))),
        }
    }

    fn sealed_welcome(
        &mut self,
        tag: u8,
    ) -> Result<StoredMessagePayload, StoredMessagePayloadCodecError> {
        let message = self.transport_message()?;
        let (staged_origin, origin_commit_id) = match tag {
            5 | 7 | 9 | 15 | 22 => (
                Some(MessageId::new(
                    self.var_bytes("staged Welcome origin commit id")?,
                )),
                None,
            ),
            13 => (
                None,
                Some(MessageId::new(self.var_bytes("Welcome origin commit id")?)),
            ),
            14 | 16 | 19 | 21 => (
                None,
                self.option(|d| d.var_bytes("Welcome origin commit id").map(MessageId::new))?,
            ),
            _ => (None, None),
        };
        let key_package_ref = match tag {
            1 | 5 => None,
            6 | 7 => Some(self.var_bytes("Welcome KeyPackageRef")?),
            _ => self.option(|d| d.var_bytes("Welcome KeyPackageRef"))?,
        };
        let deliver_until = match tag {
            1 | 5..=7 => None,
            8 | 9 => Some(Timestamp(self.u64("Welcome delivery deadline")?)),
            _ => self.option(|d| d.u64("Welcome delivery deadline").map(Timestamp))?,
        };
        let key_package_event_id = match tag {
            14 | 15 => Some(MessageId::new(
                self.var_bytes("Welcome KeyPackage event id")?,
            )),
            16.. => self.option(|d| {
                d.var_bytes("Welcome KeyPackage event id")
                    .map(MessageId::new)
            })?,
            _ => None,
        };
        if let Some(origin_commit_id) = staged_origin {
            return Ok(StoredMessagePayload::StagedInviteWelcome {
                message,
                origin_commit_id,
                key_package_ref,
                deliver_until,
                key_package_event_id,
                rewrap_material: (tag == 22)
                    .then(|| self.var_bytes("staged Welcome rewrap material"))
                    .transpose()?,
            });
        }
        Ok(StoredMessagePayload::OutboundWelcome {
            message,
            origin_commit_id,
            key_package_ref,
            deliver_until,
            key_package_event_id,
            expiry: match tag {
                16 => Some(self.welcome_expiry()?),
                19 | 21 => self.option(|d| d.welcome_expiry())?,
                _ => None,
            },
            ratchet_tree_blob_sha256: match tag {
                19 => Some(self.fixed("ratchet_tree blob sha256")?),
                21 => self.option(|d| d.fixed("ratchet_tree blob sha256"))?,
                _ => None,
            },
            rewrap_material: (tag == 21)
                .then(|| self.var_bytes("Welcome rewrap material"))
                .transpose()?,
        })
    }

    fn unsealed_welcome(
        &mut self,
        tag: u8,
    ) -> Result<StoredMessagePayload, StoredMessagePayloadCodecError> {
        let welcome = self.decode_outbound_welcome_fields(tag)?;
        let origin = match self.u8("unsealed Welcome origin")? {
            0 => UnsealedWelcomeOrigin::StagedCommit(MessageId::new(
                self.var_bytes("unsealed Welcome origin commit id")?,
            )),
            1 => UnsealedWelcomeOrigin::Founding,
            2 => UnsealedWelcomeOrigin::LegacyCreate,
            3 if tag >= 20 => UnsealedWelcomeOrigin::ConfirmedCommit(MessageId::new(
                self.var_bytes("unsealed Welcome origin commit id")?,
            )),
            _ => return Err(invalid("unsealed Welcome origin")),
        };
        let key_package_ref = self.option(|decoder| decoder.var_bytes("Welcome KeyPackageRef"))?;
        let deliver_until =
            self.option(|decoder| Ok(Timestamp(decoder.u64("Welcome delivery deadline")?)))?;
        let key_package_event_id = self.option(|decoder| {
            Ok(MessageId::new(
                decoder.var_bytes("Welcome KeyPackage event id")?,
            ))
        })?;
        let expiry = if tag >= 20 {
            self.option(|decoder| decoder.welcome_expiry())?
        } else if origin == UnsealedWelcomeOrigin::Founding && !self.remaining.is_empty() {
            Some(self.welcome_expiry()?)
        } else {
            None
        };
        if expiry.is_some() && origin != UnsealedWelcomeOrigin::Founding {
            return Err(invalid("expiry mark on a non-founding unsealed Welcome"));
        }
        let ratchet_tree_pending = if tag >= 20 {
            self.option(|decoder| {
                Ok(PendingRatchetTreeRef {
                    version: decoder.u8("pending ratchet_tree version")?,
                    blob_sha256: decoder.fixed("pending ratchet_tree sha256")?,
                    blob_size: decoder.u32("pending ratchet_tree blob_size")?,
                })
            })?
        } else {
            None
        };
        Ok(StoredMessagePayload::UnsealedWelcome {
            welcome,
            origin,
            key_package_ref,
            deliver_until,
            key_package_event_id,
            expiry,
            ratchet_tree_pending,
        })
    }

    fn decode_outbound_welcome_fields(
        &mut self,
        tag: u8,
    ) -> Result<OutboundWelcome, StoredMessagePayloadCodecError> {
        Ok(OutboundWelcome {
            local_id: MessageId::new(self.var_bytes("unsealed Welcome local id")?),
            recipient: MemberId::new(self.var_bytes("welcome recipient")?),
            payload: EncryptedPayload {
                ciphertext: self.var_bytes("Welcome ciphertext")?,
                aad: self.var_bytes("Welcome AAD")?,
            },
            metadata: self.option(|decoder| {
                let key_package_event_id =
                    MessageId::new(decoder.var_bytes("Welcome KeyPackage event id")?);
                let relays = decoder.list("Welcome relays", |decoder| {
                    decoder.string("Welcome relay").map(TransportEndpoint)
                })?;
                let key_package_ref = if tag >= 18 {
                    decoder.option(|decoder| decoder.var_bytes("Welcome metadata KeyPackageRef"))?
                } else {
                    None
                };
                let ratchet_tree_reference = if tag >= 20 {
                    decoder.option(|decoder| {
                        Ok(RatchetTreeReference {
                            version: decoder.u8("ratchet_tree reference version")?,
                            blob_sha256: decoder.fixed("ratchet_tree reference sha256")?,
                            blob_size: decoder.u32("ratchet_tree reference blob_size")?,
                            available_until: decoder
                                .u64("ratchet_tree reference available_until")?,
                            locators: decoder.list(
                                "ratchet_tree reference locators",
                                |decoder| {
                                    Ok(RatchetTreeLocator {
                                        kind: decoder.string("ratchet_tree locator kind")?,
                                        value: decoder.string("ratchet_tree locator value")?,
                                    })
                                },
                            )?,
                        })
                    })?
                } else {
                    None
                };
                let pq_wrap = if tag == 23 {
                    decoder.option(|decoder| {
                        Ok(PqWelcomeWrapTarget {
                            kem_id: decoder.u16("PQ Welcome kem_id")?,
                            wrap_pk: decoder.var_bytes("PQ Welcome wrap_pk")?,
                            key_package_ref: decoder.var_bytes("PQ Welcome KeyPackageRef")?,
                            delivery_kind: decoder.u8("PQ Welcome delivery_kind")?,
                        })
                    })?
                } else {
                    None
                };
                Ok(WelcomeMetadata {
                    key_package_event_id,
                    key_package_ref,
                    relays,
                    ratchet_tree_reference,
                    pq_wrap,
                })
            })?,
        })
    }

    fn transport_message(&mut self) -> Result<TransportMessage, StoredMessagePayloadCodecError> {
        let id = MessageId::new(self.var_bytes("message id")?);
        let payload = self.var_bytes("transport payload")?;
        let timestamp = Timestamp(self.u64("transport timestamp")?);
        let causal_deps = self.list("causal dependencies", |decoder| {
            decoder.var_bytes("causal dependency").map(MessageId::new)
        })?;
        let source = TransportSource(self.string("transport source")?);
        let envelope = match self.u8("transport envelope variant")? {
            0 => TransportEnvelope::GroupMessage {
                transport_group_id: self.var_bytes("transport group id")?,
            },
            1 => TransportEnvelope::Welcome {
                recipient: MemberId::new(self.var_bytes("welcome recipient")?),
            },
            value => {
                return Err(invalid(format!(
                    "unknown transport envelope variant {value}"
                )));
            }
        };
        Ok(TransportMessage {
            id,
            payload,
            timestamp,
            causal_deps,
            source,
            envelope,
        })
    }

    fn own_commit_stamp(
        &mut self,
    ) -> Result<OwnCommitConvergenceStamp, StoredMessagePayloadCodecError> {
        let committer = MemberId::new(self.var_bytes("commit stamp committer")?);
        let priority = match self.u8("commit ordering priority")? {
            0 => CommitOrderingPriority::Privileged,
            1 => CommitOrderingPriority::Ordinary,
            value => return Err(invalid(format!("unknown commit ordering priority {value}"))),
        };
        let consumed_proposal_refs = self.list("consumed proposal references", |decoder| {
            decoder.string("consumed proposal reference")
        })?;
        let checkpoint_id = self.option(|decoder| decoder.string("checkpoint id"))?;
        let resulting_epoch_authenticator =
            self.option(|decoder| decoder.string("epoch authenticator"))?;
        Ok(OwnCommitConvergenceStamp {
            committer,
            priority,
            consumed_proposal_refs,
            checkpoint_id,
            resulting_epoch_authenticator,
        })
    }

    fn own_application_stamp(
        &mut self,
    ) -> Result<OwnApplicationConvergenceStamp, StoredMessagePayloadCodecError> {
        Ok(OwnApplicationConvergenceStamp {
            sender: MemberId::new(self.var_bytes("application stamp sender")?),
            source_epoch_authenticator: self.string("source epoch authenticator")?,
        })
    }

    fn finish(self, label: &str) -> Result<(), StoredMessagePayloadCodecError> {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(invalid(format!("{label} has trailing bytes")))
        }
    }
}

fn invalid(message: impl Into<String>) -> StoredMessagePayloadCodecError {
    StoredMessagePayloadCodecError::Invalid(message.into())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredPeelLifecycle {
    /// Wall-clock time when this account-device first retained the opaque
    /// transport object. This is local resource metadata, never wire data.
    pub first_observed_wall_ms: u64,
    /// Greatest wall-clock observation persisted for this row. A later
    /// backwards jump cannot erase already-observed residence.
    pub wall_high_water_ms: u64,
    /// Process-local convergence clock instance that owns
    /// `residence_deadline_monotonic_ms`.
    pub clock_instance_id: u64,
    /// Live-process deadline. It is rebased from the durable wall deadline
    /// after restart because monotonic clock values do not survive processes.
    pub residence_deadline_monotonic_ms: u64,
    /// Durable deadline used only to reconstruct the monotonic deadline after
    /// restart. Backwards wall movement must never make this deadline earlier.
    pub residence_deadline_wall_ms: u64,
    /// Re-peels this row has actually performed: one per full peel context
    /// (live state plus stored commit graph) it was offered. Work done, not
    /// budget spent — the retry budget is `live_context_attempts`.
    pub distinct_context_attempts: u32,
    /// Last full peel-context fingerprint attempted — live context plus the
    /// stored commit graph. Gates re-attempts; an unchanged one is wasted work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_context_fingerprint: Option<[u8; 32]>,
    /// Distinct *live* peel contexts — the group's epoch plus its retained
    /// anchor set — this row failed to peel under. The unit
    /// `MAX_DEFERRED_PEEL_ATTEMPTS` is spent in.
    #[serde(default)]
    pub live_context_attempts: u32,
    /// Last live peel context `live_context_attempts` was charged under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_live_context_fingerprint: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    pub id: MessageId,
    pub group_id: GroupId,
    pub epoch: EpochId,
    pub state: MessageState,
    pub payload: Vec<u8>,
    /// Durable local bookkeeping for raw transport objects in
    /// [`MessageState::PeelDeferred`]. Older rows deserialize without it and
    /// receive a fresh conservative residence window on first maintenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_peel: Option<DeferredPeelLifecycle>,
}

/// Payload-free view of a deferred row for scheduling, resource accounting and
/// selecting bounded peel work. Payload bytes are fetched only for chosen rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeferredMessageMetadata {
    pub id: MessageId,
    pub group_id: GroupId,
    pub epoch: EpochId,
    /// Exact byte length of the encoded `MessageRecord::payload`, not a wire estimate.
    pub payload_len: usize,
    pub deferred_peel: Option<DeferredPeelLifecycle>,
}

impl From<MessageRecord> for DeferredMessageMetadata {
    fn from(record: MessageRecord) -> Self {
        Self {
            id: record.id,
            group_id: record.group_id,
            epoch: record.epoch,
            payload_len: record.payload.len(),
            deferred_peel: record.deferred_peel,
        }
    }
}

/// Per-message state.
///
/// Transitions:
///   `Sent` → `Sent` (outbound message recorded for durable own-echo checks)
///   `Sent` → `Processed` (a retained outbound Welcome met its delivery policy)
///   `Created` → `Processed` (happy path after successful ingest)
///   `Created` → `Failed` (terminal error — no retry)
///   `Created` → `Retryable` (transient error — can be re-tried later)
///   `Created` → `ConvergenceDeferred` (retained for a later convergence pass)
///   `Created` → `PeelDeferred` (transport bytes retained for later peel)
///   `Retryable` → `Processed` (retry succeeded)
///   `ConvergenceDeferred` → `Processed` (later evidence selects the input)
///   `PeelDeferred` → `Created` (peel succeeded and MLS bytes are buffered)
///   `PeelDeferred` → deleted (local retry budget exhausted; redelivery remains eligible)
///   any → `EpochInvalidated` (group forked past; message will never apply)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageState {
    /// Locally produced outbound message. If the transport echoes it back,
    /// the engine can classify it as `OwnEcho` even after restart.
    Sent,
    /// Stored but not yet processed.
    Created,
    /// Successfully applied to the group state, or a retained outbound
    /// Welcome whose independent delivery obligation completed.
    Processed,
    /// Terminal failure — do not retry.
    Failed,
    /// Transient failure — eligible for retry (e.g. awaiting out-of-order
    /// commit that hasn't arrived yet).
    Retryable,
    /// The convergence engine evaluated this input but cannot give it a
    /// terminal disposition in the completed pass. It remains graph input for
    /// a later pass, but does not by itself reopen convergence or gate sends.
    ConvergenceDeferred,
    /// Transport-wrapped bytes are stored, but no available epoch context has
    /// peeled them yet. The engine may retry when it learns or retains more
    /// group epoch state.
    PeelDeferred,
    /// The epoch this message targets has been superseded by a fork recovery
    /// transition; the message will never apply. Kept for audit.
    EpochInvalidated,
}

#[cfg(test)]
mod stored_payload_codec_tests {
    use super::*;

    fn transport(envelope: TransportEnvelope) -> TransportMessage {
        TransportMessage {
            id: MessageId::new([0xaa]),
            payload: vec![0xbb, 0xcc],
            timestamp: Timestamp(7),
            causal_deps: vec![MessageId::new([0x11]), MessageId::new([0x22, 0x23])],
            source: TransportSource("nostr".to_owned()),
            envelope,
        }
    }

    #[test]
    fn v2_round_trips_every_payload_variant() {
        let group_message = transport(TransportEnvelope::GroupMessage {
            transport_group_id: vec![0xdd; 32],
        });
        let welcome = transport(TransportEnvelope::Welcome {
            recipient: MemberId::new(vec![0xee; 32]),
        });
        let commit_stamp = OwnCommitConvergenceStamp {
            committer: MemberId::new(vec![0x33; 32]),
            priority: CommitOrderingPriority::Privileged,
            consumed_proposal_refs: vec!["01".to_owned(), "0203".to_owned()],
            checkpoint_id: Some("checkpoint".to_owned()),
            resulting_epoch_authenticator: Some("authenticator".to_owned()),
        };
        let app_stamp = OwnApplicationConvergenceStamp {
            sender: MemberId::new(vec![0x44; 32]),
            source_epoch_authenticator: "source-authenticator".to_owned(),
        };
        let unsealed = OutboundWelcome {
            local_id: MessageId::new([0x63; 32]),
            recipient: MemberId::new(vec![0xee; 32]),
            payload: EncryptedPayload {
                ciphertext: vec![0x64; 50],
                aad: vec![0x65],
            },
            metadata: Some(WelcomeMetadata::published(
                MessageId::new([0x59; 32]),
                vec![
                    TransportEndpoint("wss://a.example".to_owned()),
                    TransportEndpoint("wss://b.example".to_owned()),
                ],
            )),
        };
        let reinit_unsealed = OutboundWelcome {
            metadata: Some(WelcomeMetadata::reinit_offer(
                vec![0x7a; 48],
                vec![TransportEndpoint("wss://a.example".to_owned())],
            )),
            ..unsealed.clone()
        };
        let outbound = |origin, reference, deadline| {
            StoredMessagePayload::outbound_welcome(welcome.clone(), origin, reference, deadline)
        };
        let staged = |reference, deadline| {
            StoredMessagePayload::staged_invite_welcome(
                welcome.clone(),
                MessageId::new([0x55, 0x56]),
                reference,
                deadline,
            )
        };
        let event = || Some(MessageId::new([0x59; 32]));
        let deadline = Some(Timestamp(1_700_000_600));
        let values = [
            StoredMessagePayload::RawTransport(transport(TransportEnvelope::Welcome {
                recipient: MemberId::new(vec![0xef; 32]),
            })),
            StoredMessagePayload::RawTransport(group_message.clone()),
            outbound(None, None, None),
            outbound(None, Some(vec![0x57; 32]), None),
            outbound(None, Some(vec![0x57; 32]), deadline),
            outbound(None, None, Some(Timestamp(9))),
            staged(None, None),
            staged(Some(vec![0x58; 32]), None),
            staged(Some(vec![0x58; 32]), deadline),
            staged(None, Some(Timestamp(9))),
            outbound(None, None, None).with_key_package_event_id(event()),
            outbound(
                Some(MessageId::new([0x55, 0x56])),
                Some(vec![0x57; 32]),
                Some(Timestamp(9)),
            )
            .with_key_package_event_id(event()),
            staged(None, None).with_key_package_event_id(event()),
            staged(Some(vec![0x58; 32]), deadline).with_key_package_event_id(event()),
            StoredMessagePayload::OpenMlsWire(group_message.clone()),
            StoredMessagePayload::SignedOpenMlsWire {
                exact_message: group_message.clone(),
                openmls_message: group_message.clone(),
                stamp: Some(commit_stamp.clone()),
                own_application_stamp: Some(Box::new(app_stamp.clone())),
                provisional_losing_branch_withdrawal: false,
            },
            StoredMessagePayload::SignedOpenMlsWire {
                exact_message: group_message.clone(),
                openmls_message: group_message.clone(),
                stamp: None,
                own_application_stamp: Some(Box::new(app_stamp)),
                provisional_losing_branch_withdrawal: true,
            },
            StoredMessagePayload::OwnCommitWire {
                message: group_message,
                stamp: commit_stamp,
            },
            StoredMessagePayload::staged_sibling_welcome(
                vec![0x61; 40],
                MessageId::new([0x55, 0x56]),
                vec![0x58; 32],
                Timestamp(1_700_000_600),
            ),
            StoredMessagePayload::outbound_sibling_welcome(
                vec![0x61; 40],
                vec![0x58; 32],
                Timestamp(1_700_000_600),
                None,
                SiblingWelcomeOrigin::CanonicalFounding,
            ),
            StoredMessagePayload::outbound_sibling_welcome(
                vec![0x61; 40],
                vec![0x58; 32],
                Timestamp(1_700_000_600),
                Some(vec![0x62; 32]),
                SiblingWelcomeOrigin::ConfirmedCommit(MessageId::new([0x55, 0x56])),
            ),
            StoredMessagePayload::UnsealedWelcome {
                welcome: unsealed.clone(),
                origin: UnsealedWelcomeOrigin::StagedCommit(MessageId::new([0x55, 0x56])),
                key_package_ref: Some(vec![0x58; 32]),
                deliver_until: Some(Timestamp(1_700_000_600)),
                key_package_event_id: Some(MessageId::new([0x59; 32])),
                expiry: None,
                ratchet_tree_pending: None,
            },
            StoredMessagePayload::UnsealedWelcome {
                welcome: OutboundWelcome {
                    metadata: None,
                    ..unsealed.clone()
                },
                origin: UnsealedWelcomeOrigin::Founding,
                key_package_ref: Some(vec![0x58; 32]),
                deliver_until: None,
                key_package_event_id: None,
                expiry: None,
                ratchet_tree_pending: None,
            },
            StoredMessagePayload::UnsealedWelcome {
                welcome: unsealed.clone(),
                origin: UnsealedWelcomeOrigin::Founding,
                key_package_ref: Some(vec![0x58; 32]),
                deliver_until: Some(Timestamp(1_700_000_600)),
                key_package_event_id: Some(MessageId::new([0x59; 32])),
                expiry: Some(WelcomeExpiry::Unrecorded),
                ratchet_tree_pending: None,
            },
            StoredMessagePayload::UnsealedWelcome {
                welcome: unsealed.clone(),
                origin: UnsealedWelcomeOrigin::LegacyCreate,
                key_package_ref: None,
                deliver_until: None,
                key_package_event_id: None,
                expiry: None,
                ratchet_tree_pending: None,
            },
            StoredMessagePayload::UnsealedWelcome {
                welcome: reinit_unsealed,
                origin: UnsealedWelcomeOrigin::Founding,
                key_package_ref: Some(vec![0x7a; 48]),
                deliver_until: Some(Timestamp(1_700_000_600)),
                key_package_event_id: None,
                expiry: Some(WelcomeExpiry::Unrecorded),
                ratchet_tree_pending: None,
            },
            StoredMessagePayload::UnsealedWelcome {
                welcome: OutboundWelcome {
                    metadata: Some(WelcomeMetadata {
                        key_package_event_id: MessageId::new([0x59; 32]),
                        key_package_ref: None,
                        relays: vec![TransportEndpoint("wss://a.example".to_owned())],
                        ratchet_tree_reference: Some(RatchetTreeReference {
                            version: 1,
                            blob_sha256: [0xaa; 32],
                            blob_size: 128,
                            available_until: 1_900_000_000,
                            locators: vec![RatchetTreeLocator {
                                kind: "blossom-v1".to_owned(),
                                value: format!("https://b.example/{}", hex::encode([0xaa; 32])),
                            }],
                        }),
                        pq_wrap: None,
                    }),
                    ..unsealed.clone()
                },
                origin: UnsealedWelcomeOrigin::ConfirmedCommit(MessageId::new([0x55, 0x56])),
                key_package_ref: Some(vec![0x58; 32]),
                deliver_until: Some(Timestamp(1_700_000_600)),
                key_package_event_id: Some(MessageId::new([0x59; 32])),
                expiry: None,
                ratchet_tree_pending: Some(PendingRatchetTreeRef {
                    version: 1,
                    blob_sha256: [0xaa; 32],
                    blob_size: 128,
                }),
            },
            StoredMessagePayload::UnsealedWelcome {
                welcome: OutboundWelcome {
                    metadata: Some(WelcomeMetadata {
                        key_package_event_id: MessageId::new(Vec::new()),
                        key_package_ref: Some(vec![0x7a; 48]),
                        relays: vec![TransportEndpoint("wss://a.example".to_owned())],
                        ratchet_tree_reference: Some(RatchetTreeReference {
                            version: 1,
                            blob_sha256: [0xbb; 32],
                            blob_size: 256,
                            available_until: 1_900_000_100,
                            locators: vec![RatchetTreeLocator {
                                kind: "blossom-v1".to_owned(),
                                value: format!("https://b.example/{}", hex::encode([0xbb; 32])),
                            }],
                        }),
                        pq_wrap: None,
                    }),
                    ..unsealed
                },
                origin: UnsealedWelcomeOrigin::Founding,
                key_package_ref: Some(vec![0x7a; 48]),
                deliver_until: Some(Timestamp(1_700_000_600)),
                key_package_event_id: None,
                expiry: Some(WelcomeExpiry::Recorded),
                ratchet_tree_pending: Some(PendingRatchetTreeRef {
                    version: 1,
                    blob_sha256: [0xbb; 32],
                    blob_size: 256,
                }),
            },
            StoredMessagePayload::outbound_welcome(
                welcome,
                Some(MessageId::new([0x55, 0x56])),
                Some(vec![0x57; 32]),
                Some(Timestamp(1_700_000_600)),
            )
            .with_key_package_event_id(Some(MessageId::new([0x59; 32])))
            .with_ratchet_tree_blob_sha256(Some([0xaa; 32])),
        ];

        for value in values {
            let encoded = value.encode().unwrap();
            assert!(encoded.starts_with(b"MDKMP\0\x02"));
            assert_eq!(StoredMessagePayload::decode(&encoded).unwrap(), value);
            assert_eq!(
                StoredMessagePayload::decode(&serde_json::to_vec(&value).unwrap()).unwrap(),
                value
            );
        }
    }

    #[test]
    fn v2_simple_payload_has_stable_golden_bytes() {
        let value = StoredMessagePayload::OpenMlsWire(TransportMessage {
            id: MessageId::new([0xaa]),
            payload: vec![0xbb, 0xcc],
            timestamp: Timestamp(7),
            causal_deps: Vec::new(),
            source: TransportSource("x".to_owned()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![0xdd],
            },
        });
        assert_eq!(
            hex::encode(value.encode().unwrap()),
            "4d444b4d5000020201aa02bbcc00000000000000070001780001dd"
        );
    }

    fn golden_welcome() -> TransportMessage {
        TransportMessage {
            id: MessageId::new([0xaa]),
            payload: vec![0xbb, 0xcc],
            timestamp: Timestamp(7),
            causal_deps: vec![],
            source: TransportSource("x".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: MemberId::new([0xdd]),
            },
        }
    }

    /// A Welcome naming its KeyPackage's event takes variant 14 (outbound) or
    /// 15 (staged), whose optional fields are each tagged, and keeps that
    /// event id across a decode. Without it a Welcome keeps its old variant.
    #[test]
    fn a_welcome_naming_its_key_package_event_takes_the_full_variant() {
        let welcome = golden_welcome();
        let body = "01aa02bbcc00000000000000070001780101dd";
        let event = Some(MessageId::new([0xef]));
        let outbound =
            StoredMessagePayload::outbound_welcome(welcome.clone(), None, Some(vec![0xee]), None)
                .with_key_package_event_id(event.clone());
        let staged = StoredMessagePayload::staged_invite_welcome(
            welcome.clone(),
            MessageId::new([0x55]),
            None,
            Some(Timestamp(9)),
        )
        .with_key_package_event_id(event.clone());
        for (value, expected) in [
            (&outbound, format!("4d444b4d5000020e{body}000101ee0001ef")),
            (
                &staged,
                format!("4d444b4d5000020f{body}01550001000000000000000901ef"),
            ),
        ] {
            assert_eq!(hex::encode(value.encode().unwrap()), expected);
            let decoded = StoredMessagePayload::decode(&value.encode().unwrap()).unwrap();
            assert_eq!(decoded.welcome_key_package_event_id(), event.as_ref());
        }
        assert_eq!(
            StoredMessagePayload::outbound_welcome(welcome, None, Some(vec![0xee]), None)
                .encode()
                .unwrap()[7],
            6,
            "no event id keeps the old variant"
        );
    }

    /// Historical ordinary variants keep their exact bytes; a confirmed
    /// Commit origin uses a distinct variant with independent optional tails.
    #[test]
    fn welcome_origin_keeps_bytes() {
        let body = "01aa02bbcc00000000000000070001780101dd";
        for (variant, tail) in [(1, ""), (6, "01ee"), (8, "0101ee0000000000000009")] {
            let bytes = hex::decode(format!("4d444b4d500002{variant:02x}{body}{tail}")).unwrap();
            let payload = StoredMessagePayload::decode(&bytes).unwrap();
            assert!(matches!(
                &payload,
                StoredMessagePayload::OutboundWelcome {
                    origin_commit_id: None,
                    ..
                }
            ));
            assert_eq!(
                payload.encode().unwrap(),
                bytes,
                "historical bytes must not migrate implicitly"
            );
        }
        for (reference, deadline, tail) in [
            (None, None, "0000"),
            (Some(vec![0xee]), None, "0101ee00"),
            (None, Some(Timestamp(9)), "00010000000000000009"),
            (
                Some(vec![0xee]),
                Some(Timestamp(9)),
                "0101ee010000000000000009",
            ),
        ] {
            let value = StoredMessagePayload::outbound_welcome(
                golden_welcome(),
                Some(MessageId::new([0xcc])),
                reference,
                deadline,
            );
            let expected = hex::decode(format!("4d444b4d5000020d{body}01cc{tail}")).unwrap();
            assert_eq!(value.encode().unwrap(), expected);
            assert_eq!(StoredMessagePayload::decode(&expected).unwrap(), value);
            let json = serde_json::to_value(&value).unwrap();
            assert_eq!(
                json["message"]["origin_commit_id"],
                serde_json::json!([204])
            );
            assert_eq!(
                StoredMessagePayload::decode(&serde_json::to_vec(&json).unwrap()).unwrap(),
                value
            );
        }
    }

    /// Old development rows retain their exact bytes but cannot establish
    /// canonical provenance. New rows distinguish founding from a real Add.
    #[test]
    fn sibling_welcome_origin_has_distinct_bytes_and_legacy_is_unproven() {
        let legacy = b"MDKMP\0\x02\x0b\x01w\x01k\0\0\0\0\0\0\0\x09\0";
        let decoded = StoredMessagePayload::decode(legacy).unwrap();
        assert!(matches!(
            decoded,
            StoredMessagePayload::OutboundSiblingWelcome {
                origin: SiblingWelcomeOrigin::LegacyUnproven,
                ..
            }
        ));
        assert_eq!(decoded.encode().unwrap(), legacy);
        for (origin, tail) in [
            (SiblingWelcomeOrigin::CanonicalFounding, vec![1]),
            (
                SiblingWelcomeOrigin::ConfirmedCommit(MessageId::new(b"c")),
                vec![2, 1, b'c'],
            ),
        ] {
            let payload = StoredMessagePayload::outbound_sibling_welcome(
                b"w".to_vec(),
                b"k".to_vec(),
                Timestamp(9),
                None,
                origin,
            );
            let mut expected = legacy.to_vec();
            expected[7] = 12;
            expected.extend(tail);
            assert_eq!(payload.encode().unwrap(), expected);
            assert_eq!(StoredMessagePayload::decode(&expected).unwrap(), payload);
        }
    }

    #[test]
    fn v2_inbox_envelope_tag() {
        let value = StoredMessagePayload::OpenMlsWire(golden_welcome());
        let encoded =
            hex::decode("4d444b4d5000020201aa02bbcc00000000000000070001780101dd").unwrap();
        assert_eq!(value.encode().unwrap(), encoded);
        assert_eq!(StoredMessagePayload::decode(&encoded).unwrap(), value);
    }

    #[test]
    fn decode_accepts_both_legacy_json_shapes() {
        let message = transport(TransportEnvelope::GroupMessage {
            transport_group_id: vec![0xdd; 32],
        });
        let envelope = StoredMessagePayload::RawTransport(message.clone());
        assert_eq!(
            StoredMessagePayload::decode(&serde_json::to_vec(&envelope).unwrap()).unwrap(),
            envelope
        );
        assert_eq!(
            StoredMessagePayload::decode(&serde_json::to_vec(&message).unwrap()).unwrap(),
            StoredMessagePayload::OpenMlsWire(message)
        );
    }

    /// A Welcome written as legacy JSON, whose content is the bare transport
    /// message, still decodes, with no KeyPackageRef; one with a ref keeps
    /// it, and only a Welcome with a ref changes its binary variant.
    #[test]
    fn welcomes_decode_from_legacy_json_and_keep_their_key_package_ref() {
        let welcome = transport(TransportEnvelope::Welcome {
            recipient: MemberId::new([0x22; 32]),
        });
        let legacy = serde_json::json!({ "kind": "outbound_welcome", "message": &welcome });
        assert_eq!(
            StoredMessagePayload::decode(&serde_json::to_vec(&legacy).unwrap()).unwrap(),
            StoredMessagePayload::outbound_welcome(welcome.clone(), None, None, None)
        );
        let key_package_ref = Some(vec![0x44; 32]);
        for value in [
            StoredMessagePayload::outbound_welcome(
                welcome.clone(),
                None,
                key_package_ref.clone(),
                None,
            ),
            StoredMessagePayload::staged_invite_welcome(
                welcome.clone(),
                MessageId::new([0x55]),
                key_package_ref.clone(),
                None,
            ),
        ] {
            assert_eq!(
                StoredMessagePayload::decode(&serde_json::to_vec(&value).unwrap()).unwrap(),
                value
            );
            assert_eq!(value.welcome_key_package_ref(), key_package_ref.as_deref());
        }
        let without = StoredMessagePayload::outbound_welcome(welcome.clone(), None, None, None);
        assert_eq!(without.encode().unwrap()[7], 1);
        let with = StoredMessagePayload::outbound_welcome(welcome, None, key_package_ref, None);
        assert_eq!(with.encode().unwrap()[7], 6);
    }

    /// A link's Welcome keeps its delivery deadline through every encoding
    /// and through promotion's re-encoding, and only a Welcome with one
    /// takes the variants that add it: every other Welcome's bytes are
    /// unchanged.
    #[test]
    fn a_welcome_keeps_its_delivery_deadline_and_only_it_changes_variant() {
        let welcome = transport(TransportEnvelope::Welcome {
            recipient: MemberId::new([0x22; 32]),
        });
        let key_package_ref = Some(vec![0x44; 32]);
        let deadline = Some(Timestamp(1_700_000_600));
        let outbound = StoredMessagePayload::outbound_welcome(
            welcome.clone(),
            None,
            key_package_ref.clone(),
            deadline,
        );
        let staged = StoredMessagePayload::staged_invite_welcome(
            welcome.clone(),
            MessageId::new([0x55]),
            key_package_ref.clone(),
            deadline,
        );
        for (value, variant) in [(&outbound, 8), (&staged, 9)] {
            let encoded = value.encode().unwrap();
            assert_eq!(encoded[7], variant);
            assert!(encoded.ends_with(&1_700_000_600_u64.to_be_bytes()));
            assert_eq!(&StoredMessagePayload::decode(&encoded).unwrap(), value);
            assert_eq!(
                &StoredMessagePayload::decode(&serde_json::to_vec(value).unwrap()).unwrap(),
                value
            );
            assert_eq!(value.welcome_deliver_until(), deadline);
            assert_eq!(value.welcome_key_package_ref(), key_package_ref.as_deref());
        }
        for (with, without) in [
            (
                outbound,
                StoredMessagePayload::outbound_welcome(
                    welcome.clone(),
                    None,
                    key_package_ref.clone(),
                    None,
                ),
            ),
            (
                staged,
                StoredMessagePayload::staged_invite_welcome(
                    welcome.clone(),
                    MessageId::new([0x55]),
                    key_package_ref.clone(),
                    None,
                ),
            ),
        ] {
            let mut stripped = with.clone();
            match &mut stripped {
                StoredMessagePayload::OutboundWelcome { deliver_until, .. }
                | StoredMessagePayload::StagedInviteWelcome { deliver_until, .. } => {
                    *deliver_until = None;
                }
                _ => unreachable!(),
            }
            assert_eq!(stripped.encode().unwrap(), without.encode().unwrap());
            assert_eq!(without.welcome_deliver_until(), None);
        }
        assert!(
            !serde_json::to_string(&StoredMessagePayload::outbound_welcome(
                welcome, None, None, None
            ))
            .unwrap()
            .contains("deliver_until")
        );
    }

    /// An expired Welcome keeps its mark across a decode, from the binary
    /// variant 16 and from JSON, with every other field; its mark is the last
    /// byte. Without a mark a Welcome keeps the variant it had, so marking is
    /// the only change a Welcome's bytes make. A staged Welcome takes no mark.
    #[test]
    fn an_expired_welcome_keeps_its_mark_and_every_field() {
        let welcome = transport(TransportEnvelope::Welcome {
            recipient: MemberId::new([0x22; 32]),
        });
        let outbound = StoredMessagePayload::outbound_welcome(
            welcome.clone(),
            Some(MessageId::new([0x55])),
            Some(vec![0x44; 32]),
            Some(Timestamp(1_700_000_600)),
        )
        .with_key_package_event_id(Some(MessageId::new([0x59; 32])));
        for (mark, byte) in [(WelcomeExpiry::Unrecorded, 1), (WelcomeExpiry::Recorded, 2)] {
            let marked = outbound.clone().with_welcome_expiry(Some(mark));
            let encoded = marked.encode().unwrap();
            assert_eq!((encoded[7], *encoded.last().unwrap()), (16, byte));
            let decoded = StoredMessagePayload::decode(&encoded).unwrap();
            assert_eq!(decoded, marked);
            assert_eq!(decoded.welcome_expiry(), Some(mark));
            assert_eq!(
                StoredMessagePayload::decode(&serde_json::to_vec(&marked).unwrap()).unwrap(),
                marked
            );
            assert_eq!(
                decoded.with_welcome_expiry(None).encode().unwrap(),
                outbound.encode().unwrap()
            );
        }
        let mut bad_mark = outbound
            .clone()
            .with_welcome_expiry(Some(WelcomeExpiry::Recorded))
            .encode()
            .unwrap();
        *bad_mark.last_mut().unwrap() = 3;
        assert!(matches!(
            StoredMessagePayload::decode(&bad_mark),
            Err(StoredMessagePayloadCodecError::Invalid(reason)) if reason == "unknown Welcome expiry mark 3"
        ));
        let mut unknown = outbound.encode().unwrap();
        unknown[7] = 255;
        assert!(matches!(
            StoredMessagePayload::decode(&unknown),
            Err(StoredMessagePayloadCodecError::Invalid(reason)) if reason == "unknown stored-message payload variant 255"
        ));
        let staged = StoredMessagePayload::staged_invite_welcome(
            welcome,
            MessageId::new([0x55]),
            None,
            None,
        );
        let marked = staged
            .clone()
            .with_welcome_expiry(Some(WelcomeExpiry::Recorded));
        assert_eq!(marked, staged);
        assert_eq!(marked.welcome_expiry(), None);
    }

    #[test]
    fn v2_decode_rejects_trailing_and_noncanonical_bytes() {
        let value = StoredMessagePayload::OpenMlsWire(TransportMessage {
            id: MessageId::new([0xaa]),
            payload: Vec::new(),
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: TransportSource(String::new()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: Vec::new(),
            },
        });
        let mut trailing = value.encode().unwrap();
        trailing.push(0);
        assert!(StoredMessagePayload::decode(&trailing).is_err());

        let mut noncanonical = value.encode().unwrap();
        noncanonical.splice(8..9, [0x40, 0x01]);
        assert!(StoredMessagePayload::decode(&noncanonical).is_err());
    }

    #[test]
    fn v2_welcome_rewrap_material_round_trips_and_none_keeps_prior_encoding() {
        let welcome = TransportMessage {
            id: MessageId::new([0x41; 32]),
            payload: b"gift-wrap-json".to_vec(),
            timestamp: Timestamp(1_700_000_000),
            causal_deps: Vec::new(),
            source: TransportSource("nostr".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: MemberId::new([0x42; 32]),
            },
        };
        let outbound_without = StoredMessagePayload::outbound_welcome(
            welcome.clone(),
            Some(MessageId::new([0x43; 32])),
            Some(vec![0x44; 32]),
            Some(Timestamp(1_700_000_999)),
        )
        .with_key_package_event_id(Some(MessageId::new([0x45; 32])))
        .with_ratchet_tree_blob_sha256(Some([0x46; 32]));
        let outbound_with = outbound_without
            .clone()
            .with_rewrap_material(Some(b"signed-kind-13-seal".to_vec()));
        let encoded_with = outbound_with.encode().unwrap();
        assert_eq!(encoded_with[7], 21);
        let decoded_with = StoredMessagePayload::decode(&encoded_with).unwrap();
        assert_eq!(decoded_with, outbound_with);
        assert_eq!(
            decoded_with.welcome_rewrap_material(),
            Some(b"signed-kind-13-seal".as_slice())
        );
        assert_eq!(
            decoded_with.with_rewrap_material(None).encode().unwrap(),
            outbound_without.encode().unwrap()
        );

        let staged_without = StoredMessagePayload::staged_invite_welcome(
            welcome,
            MessageId::new([0x47; 32]),
            Some(vec![0x48; 32]),
            Some(Timestamp(1_700_001_000)),
        )
        .with_key_package_event_id(Some(MessageId::new([0x49; 32])));
        let staged_with = staged_without
            .clone()
            .with_rewrap_material(Some(b"staged-kind-13-seal".to_vec()));
        let encoded_staged = staged_with.encode().unwrap();
        assert_eq!(encoded_staged[7], 22);
        let decoded_staged = StoredMessagePayload::decode(&encoded_staged).unwrap();
        assert_eq!(decoded_staged, staged_with);
        assert_eq!(
            decoded_staged.welcome_rewrap_material(),
            Some(b"staged-kind-13-seal".as_slice())
        );
        assert_eq!(
            decoded_staged.with_rewrap_material(None).encode().unwrap(),
            staged_without.encode().unwrap()
        );
    }

    #[test]
    fn v2_unsealed_welcome_pq_wrap_round_trips_and_none_keeps_prior_encoding() {
        let base_meta = WelcomeMetadata::published(
            MessageId::new([0x51; 32]),
            vec![TransportEndpoint("wss://relay.example".to_owned())],
        );
        let pq_meta = WelcomeMetadata {
            pq_wrap: Some(PqWelcomeWrapTarget {
                kem_id: 0x647a,
                wrap_pk: vec![0x01; 1216],
                key_package_ref: vec![0x33; 48],
                delivery_kind: 1,
            }),
            ..base_meta.clone()
        };
        let unsealed = |metadata| StoredMessagePayload::UnsealedWelcome {
            welcome: OutboundWelcome {
                local_id: MessageId::new([0x61; 32]),
                recipient: MemberId::new([0x62; 32]),
                payload: EncryptedPayload {
                    ciphertext: vec![0x63; 64],
                    aad: Vec::new(),
                },
                metadata: Some(metadata),
            },
            origin: UnsealedWelcomeOrigin::Founding,
            key_package_ref: Some(vec![0x33; 48]),
            deliver_until: Some(Timestamp(1_700_000_600)),
            key_package_event_id: Some(MessageId::new([0x51; 32])),
            expiry: None,
            ratchet_tree_pending: None,
        };
        let without_pq = unsealed(base_meta);
        let with_pq = unsealed(pq_meta);
        assert_eq!(without_pq.encode().unwrap()[7], 17);
        let encoded_pq = with_pq.encode().unwrap();
        assert_eq!(encoded_pq[7], 23);
        assert_eq!(StoredMessagePayload::decode(&encoded_pq).unwrap(), with_pq);
    }

    #[test]
    fn v2_unsealed_reinit_welcome_pq_wrap_round_trips_inline_and_external() {
        let kp_ref = vec![0x44; 48];
        let base_reinit = WelcomeMetadata::reinit_offer(
            kp_ref.clone(),
            vec![TransportEndpoint("wss://relay.example".to_owned())],
        );
        let pq_target = PqWelcomeWrapTarget {
            kem_id: crate::app_components::NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
            wrap_pk: vec![0x02; 1216],
            key_package_ref: kp_ref.clone(),
            delivery_kind: crate::peeler::PQ_WELCOME_DELIVERY_KIND_REINIT,
        };
        let rt_ref = RatchetTreeReference {
            version: crate::ratchet_tree_reference::RATCHET_TREE_REFERENCE_VERSION,
            blob_sha256: [0x7a; 32],
            blob_size: 512,
            available_until: 1_900_000_000,
            locators: vec![
                crate::ratchet_tree_reference::RatchetTreeLocator::canonical_blossom_v1(
                    "https://blossom.example",
                    &[0x7a; 32],
                )
                .unwrap(),
            ],
        };
        for ratchet_tree_reference in [None, Some(rt_ref)] {
            let mut meta = base_reinit.clone();
            meta.ratchet_tree_reference = ratchet_tree_reference;
            meta.pq_wrap = Some(pq_target.clone());
            let record = StoredMessagePayload::UnsealedWelcome {
                welcome: OutboundWelcome {
                    local_id: MessageId::new([0x71; 32]),
                    recipient: MemberId::new([0x72; 32]),
                    payload: EncryptedPayload {
                        ciphertext: vec![0x73; 96],
                        aad: Vec::new(),
                    },
                    metadata: Some(meta),
                },
                origin: UnsealedWelcomeOrigin::Founding,
                key_package_ref: Some(kp_ref.clone()),
                deliver_until: Some(Timestamp(1_700_000_900)),
                key_package_event_id: None,
                expiry: None,
                ratchet_tree_pending: None,
            };
            let encoded = record.encode().unwrap();
            assert_eq!(encoded[7], 23);
            let decoded = StoredMessagePayload::decode(&encoded).unwrap();
            assert_eq!(decoded, record);
        }
    }

    #[test]
    fn sibling_recovery_welcome_variants_round_trip_binary_and_json() {
        let staged = StoredMessagePayload::staged_sibling_recovery_welcome(
            br#"{"type":"recovery_welcome"}"#.to_vec(),
            MessageId::new(vec![0xaa; 32]),
            vec![0xbb; 32],
            Timestamp(1_800_000_000),
        );
        let staged_bytes = staged.encode().unwrap();
        assert_eq!(staged_bytes[7], 24);
        assert_eq!(StoredMessagePayload::decode(&staged_bytes).unwrap(), staged);

        for origin in [
            SiblingWelcomeOrigin::LegacyUnproven,
            SiblingWelcomeOrigin::CanonicalFounding,
            SiblingWelcomeOrigin::ConfirmedCommit(MessageId::new(vec![0xcc; 32])),
        ] {
            let outbound = StoredMessagePayload::outbound_sibling_recovery_welcome(
                br#"{"type":"recovery_welcome"}"#.to_vec(),
                vec![0xbb; 32],
                Timestamp(1_800_000_000),
                Some(vec![0xdd; 32]),
                origin,
            );
            let out_bytes = outbound.encode().unwrap();
            assert_eq!(out_bytes[7], 25);
            assert_eq!(StoredMessagePayload::decode(&out_bytes).unwrap(), outbound);
        }
    }
}

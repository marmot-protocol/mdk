//! Trusted device-group sibling chat recovery (`kind 479`, `marmot-protocol/mdk#5252`,
//! `marmot-protocol/marmot#571`).
//!
//! Enables a silently forked or `Unrecoverable` linked device to probe healthy
//! siblings inside the trusted device group, check authority and peer-account
//! corroboration, sign a single-use grant bound to the exact same
//! [`cgka_traits::group_recovery::group_recovery_grant_bytes`] preimage as
//! `#2672`, stage one atomic `RecoverMembers` commit, and admit the resulting
//! `RecoveryWelcome` under hybrid consent — while leaving ordinary `kind 461`
//! sibling Welcomes 100% D72-locked (`SiblingWelcomeHeld` on usable copies).

use crate::engine::Engine;
use crate::group_lifecycle::{
    RatchetTreeFetchInspection, SIBLING_RECOVERY_WELCOME_SOURCE, WelcomeRoute,
};
use crate::key_package::{key_package_device_tag_claim, key_package_ref};
use crate::own_account_devices::OwedSiblingWelcome;
use crate::private_key_packages::{SiblingWelcome, private_storage};
use crate::reinit::{decode_base64_standard, encode_base64_standard};
use cgka_traits::app_components::{DeviceRosterV1, DeviceSlotId, DeviceTagClaim};
use cgka_traits::engine::{ForwardedInvitation, KeyPackage, KeyPackageSource};
use cgka_traits::error::EngineError;
use cgka_traits::group::{Group, ProtocolProfile};
use cgka_traits::group_recovery::{
    GroupMemberRecovery, GroupRecoverySource, MAX_GROUP_RECOVERY_GROUP_ID_BYTES,
    MAX_GROUP_RECOVERY_KEY_PACKAGE_BYTES, MAX_GROUP_RECOVERY_SIGNATURE_BYTES,
    group_recovery_grant_bytes,
};
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::message::{
    MessageRecord, MessageState, SiblingWelcomeOrigin, StoredMessagePayload,
};
use cgka_traits::ratchet_tree_reference::{OutboundRatchetTreeBlobState, OutboundRatchetTreeMode};
pub use cgka_traits::sibling_recovery::{
    ExpectedSiblingRecoveryGrant, KIND_SIBLING_RECOVERY, MAX_SIBLING_RECOVERY_BODY_BYTES,
    MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES, SiblingRecoveryIneligibleReason,
    SiblingRecoveryJoinOutcome, SiblingRecoveryProbeEvaluation, SiblingRecoveryStageOutcome,
};
use cgka_traits::storage::{
    IssuedPrivateKeyPackage, OpenMlsContentFilter, PrivateKeyPackageKind, StorageError,
    StorageProvider,
};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use openmls::group::{MlsGroup, StagedCommit};
use openmls::prelude::{
    BasicCredential, ContentType, LeafNode, MlsMessageBodyIn, MlsMessageIn, Sender,
};
use openmls_traits::signatures::Signer as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tls_codec::{Deserialize as _, Serialize as _};

/// Maximum unexpired `kind 479` sibling recovery KeyPackages retained per
/// `(group_id, coordinator_slot)`.
pub const MAX_RETAINED_SIBLING_RECOVERY_KPS_PER_GROUP_SLOT: usize = 4;

/// Maximum total unexpired `kind 479` sibling recovery KeyPackages retained
/// across all groups and coordinator slots on one device.
pub const MAX_RETAINED_SIBLING_RECOVERY_KPS: usize = 32;

/// Internal staging metadata passed from [`Engine::stage_sibling_recovery_grant`]
/// into [`Engine::do_send_member_adds`] so the recovery Welcome is constructed
/// via the private sibling Welcome path (never calling the published `0x8014`
/// wrap-key validator) and persisted as `StagedSiblingRecoveryWelcome` (never
/// misrouted onto normal transport).
pub(crate) struct SiblingRecoveryWelcomeStaging {
    pub(crate) request_id: [u8; 32],
    pub(crate) from: DeviceSlotId,
    pub(crate) to: DeviceSlotId,
    pub(crate) relays: Vec<String>,
    pub(crate) invitation_generation: Option<[u8; 32]>,
    pub(crate) forwarded: ForwardedInvitation,
}

/// Durable row id for a staged/outbound `kind 479` sibling recovery Welcome
/// produced by `commit_id` for `key_package_ref`.
pub(crate) fn sibling_recovery_welcome_row_id(
    commit_id: &MessageId,
    key_package_ref: &[u8],
) -> MessageId {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot sibling recovery welcome row v1");
    hasher.update((commit_id.as_slice().len() as u64).to_be_bytes());
    hasher.update(commit_id.as_slice());
    hasher.update(key_package_ref);
    MessageId::new(hasher.finalize().to_vec())
}

/// Versioned payload persisted inside `PendingWelcome.welcome_bytes` (as
/// `TransportMessage.payload` with `source = SIBLING_RECOVERY_WELCOME_SOURCE`)
/// when a `kind 479` `RecoveryWelcome` lands in `AwaitingConfirmation`.
/// Preserves the original grant's expiry and `local_state_token` so neither
/// `rejoin_offers` nor `confirm_group_rejoin` nor `PreparedRejoin` can bypass
/// grant expiration or replace a branch that moved after the grant was signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredSiblingRecoveryOffer {
    pub(crate) version: u8,
    pub(crate) group_id: GroupId,
    pub(crate) request_id: [u8; 32],
    pub(crate) coordinator_slot: DeviceSlotId,
    pub(crate) key_package_ref: Vec<u8>,
    pub(crate) local_state_token: [u8; 32],
    pub(crate) expires_at: u64,
    pub(crate) welcome: Vec<u8>,
}

impl StoredSiblingRecoveryOffer {
    const VERSION: u8 = 1;

    pub(crate) fn encode(&self) -> Result<Vec<u8>, EngineError> {
        serde_json::to_vec(self).map_err(|_| {
            EngineError::Serialize("stored sibling recovery offer encode failed".into())
        })
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, EngineError> {
        let offer: Self = serde_json::from_slice(bytes)
            .map_err(|_| EngineError::Serialize("invalid stored sibling recovery offer".into()))?;
        if offer.version != Self::VERSION || offer.expires_at == 0 {
            return Err(EngineError::Serialize(
                "invalid stored sibling recovery offer version or expiry".into(),
            ));
        }
        Ok(offer)
    }
}

/// Read-only probe broadcast by a stuck or unrecoverable sibling inside the
/// trusted device group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryProbe {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    pub expires_at: u64,
    pub epoch: EpochId,
    pub epoch_authenticator_hash: [u8; 32],
    pub device_key_hash: [u8; 32],
    pub recent_own_message_ids: Vec<[u8; 32]>,
    pub recent_own_message_ids_truncated: bool,
    /// True when the requester's local copy is durably halted `Unrecoverable`.
    /// Lets the coordinator stage a replacement even when the requester's last
    /// canonical `(epoch, epoch_authenticator_hash)` still matches.
    pub unrecoverable: bool,
}

/// Healthy sibling's response to a [`SiblingRecoveryProbe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryProbeResponse {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    pub expires_at: u64,
    pub source: GroupRecoverySource,
    pub already_converged: bool,
    pub corroborated_by_other_account: bool,
    pub local_history_floor_epoch: EpochId,
    pub local_history_floor_timestamp: u64,
    pub missing_own_message_ids: Vec<[u8; 32]>,
}

/// Self-signed replacement authorization sent by the requester to one chosen
/// coordinator slot, signed over [`group_recovery_grant_bytes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryGrant {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    pub expires_at: u64,
    pub to: DeviceSlotId,
    pub source: GroupRecoverySource,
    pub key_package: KeyPackage,
    pub device_signature: Vec<u8>,
    /// True when the requester's local copy is durably halted `Unrecoverable`.
    pub requester_unrecoverable: bool,
}

/// Replacement Welcome emitted by the chosen coordinator after its atomic
/// `RecoverMembers` Commit confirms. Reuses [`SiblingWelcome`] verbatim so
/// inline and `SiblingWelcomeV4` external ratchet-tree deliveries behave
/// identically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryWelcome {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    pub to: DeviceSlotId,
    pub welcome: SiblingWelcome,
}

/// Four-message `kind 479` sibling recovery protocol envelope carried inside
/// the trusted device group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiblingRecoveryMessage {
    Probe(SiblingRecoveryProbe),
    ProbeResponse(SiblingRecoveryProbeResponse),
    Grant(SiblingRecoveryGrant),
    RecoveryWelcome(SiblingRecoveryWelcome),
}

// ── Bounded strict JSON wire codec ──────────────────────────────────────────

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum WireMessage {
    Probe {
        group_id: String,
        request_id: String,
        expires_at: u64,
        epoch: u64,
        epoch_authenticator_hash: String,
        device_key_hash: String,
        recent_own_message_ids: Vec<String>,
        recent_own_message_ids_truncated: bool,
        #[serde(default)]
        unrecoverable: bool,
    },
    ProbeResponse {
        group_id: String,
        request_id: String,
        expires_at: u64,
        source: WireRecoverySource,
        already_converged: bool,
        corroborated_by_other_account: bool,
        local_history_floor_epoch: u64,
        local_history_floor_timestamp: u64,
        missing_own_message_ids: Vec<String>,
    },
    Grant {
        group_id: String,
        request_id: String,
        expires_at: u64,
        to: String,
        source: WireRecoverySource,
        key_package: WireKeyPackage,
        device_signature: String,
        #[serde(default)]
        requester_unrecoverable: bool,
    },
    RecoveryWelcome {
        group_id: String,
        request_id: String,
        to: String,
        welcome: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRecoverySource {
    epoch: u64,
    epoch_authenticator_hash: String,
    leaf_index: u32,
    leaf_hash: String,
    device_key_hash: String,
    coordinator_key_hash: String,
}

fn default_current_profile() -> ProtocolProfile {
    ProtocolProfile::Current
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireKeyPackage {
    bytes: String,
    #[serde(default = "default_current_profile")]
    protocol_profile: ProtocolProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_event_id: Option<String>,
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], EngineError> {
    if s.len() != 64 || !is_lower_hex(s) {
        return Err(EngineError::Serialize(
            "invalid sibling recovery 32-byte hex field".into(),
        ));
    }
    let bytes = hex::decode(s)
        .map_err(|_| EngineError::Serialize("invalid sibling recovery 32-byte hex field".into()))?;
    bytes
        .try_into()
        .map_err(|_| EngineError::Serialize("invalid sibling recovery 32-byte hex field".into()))
}

fn decode_group_id_hex(s: &str) -> Result<GroupId, EngineError> {
    if s.is_empty()
        || !s.len().is_multiple_of(2)
        || s.len() > MAX_GROUP_RECOVERY_GROUP_ID_BYTES * 2
        || !is_lower_hex(s)
    {
        return Err(EngineError::Serialize(
            "invalid sibling recovery group_id".into(),
        ));
    }
    let bytes = hex::decode(s)
        .map_err(|_| EngineError::Serialize("invalid sibling recovery group_id".into()))?;
    Ok(GroupId::new(bytes))
}

fn validate_group_id(group_id: &GroupId) -> Result<String, EngineError> {
    let bytes = group_id.as_slice();
    if bytes.is_empty() || bytes.len() > MAX_GROUP_RECOVERY_GROUP_ID_BYTES {
        return Err(EngineError::Serialize(
            "invalid sibling recovery group_id length".into(),
        ));
    }
    Ok(hex::encode(bytes))
}

impl From<&GroupRecoverySource> for WireRecoverySource {
    fn from(source: &GroupRecoverySource) -> Self {
        Self {
            epoch: source.epoch.0,
            epoch_authenticator_hash: hex::encode(source.epoch_authenticator_hash),
            leaf_index: source.leaf_index,
            leaf_hash: hex::encode(source.leaf_hash),
            device_key_hash: hex::encode(source.device_key_hash),
            coordinator_key_hash: hex::encode(source.coordinator_key_hash),
        }
    }
}

impl TryFrom<WireRecoverySource> for GroupRecoverySource {
    type Error = EngineError;

    fn try_from(wire: WireRecoverySource) -> Result<Self, Self::Error> {
        Ok(Self {
            epoch: EpochId(wire.epoch),
            epoch_authenticator_hash: decode_hex_32(&wire.epoch_authenticator_hash)?,
            leaf_index: wire.leaf_index,
            leaf_hash: decode_hex_32(&wire.leaf_hash)?,
            device_key_hash: decode_hex_32(&wire.device_key_hash)?,
            coordinator_key_hash: decode_hex_32(&wire.coordinator_key_hash)?,
        })
    }
}

impl SiblingRecoveryMessage {
    /// Encode to strict, bounded JSON suitable for a `kind 479` device-group
    /// app-event `content`.
    pub fn encode(&self) -> Result<String, EngineError> {
        let wire = match self {
            Self::Probe(probe) => {
                if probe.expires_at == 0 {
                    return Err(EngineError::Serialize(
                        "sibling recovery probe requires nonzero expires_at".into(),
                    ));
                }
                if probe.recent_own_message_ids.len() > MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES {
                    return Err(EngineError::Serialize(
                        "sibling recovery probe exceeds recent_own_message_ids limit".into(),
                    ));
                }
                WireMessage::Probe {
                    group_id: validate_group_id(&probe.group_id)?,
                    request_id: hex::encode(probe.request_id),
                    expires_at: probe.expires_at,
                    epoch: probe.epoch.0,
                    epoch_authenticator_hash: hex::encode(probe.epoch_authenticator_hash),
                    device_key_hash: hex::encode(probe.device_key_hash),
                    recent_own_message_ids: probe
                        .recent_own_message_ids
                        .iter()
                        .map(hex::encode)
                        .collect(),
                    recent_own_message_ids_truncated: probe.recent_own_message_ids_truncated,
                    unrecoverable: probe.unrecoverable,
                }
            }
            Self::ProbeResponse(resp) => {
                if resp.expires_at == 0 {
                    return Err(EngineError::Serialize(
                        "sibling recovery probe response requires nonzero expires_at".into(),
                    ));
                }
                if resp.missing_own_message_ids.len() > MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES {
                    return Err(EngineError::Serialize(
                        "sibling recovery probe response exceeds missing_own_message_ids limit"
                            .into(),
                    ));
                }
                WireMessage::ProbeResponse {
                    group_id: validate_group_id(&resp.group_id)?,
                    request_id: hex::encode(resp.request_id),
                    expires_at: resp.expires_at,
                    source: WireRecoverySource::from(&resp.source),
                    already_converged: resp.already_converged,
                    corroborated_by_other_account: resp.corroborated_by_other_account,
                    local_history_floor_epoch: resp.local_history_floor_epoch.0,
                    local_history_floor_timestamp: resp.local_history_floor_timestamp,
                    missing_own_message_ids: resp
                        .missing_own_message_ids
                        .iter()
                        .map(hex::encode)
                        .collect(),
                }
            }
            Self::Grant(grant) => {
                if grant.expires_at == 0 {
                    return Err(EngineError::Serialize(
                        "sibling recovery grant requires nonzero expires_at".into(),
                    ));
                }
                if grant.key_package.bytes.is_empty()
                    || grant.key_package.bytes.len() > MAX_GROUP_RECOVERY_KEY_PACKAGE_BYTES
                {
                    return Err(EngineError::Serialize(
                        "sibling recovery grant key_package exceeds bounds".into(),
                    ));
                }
                let source_event_id = match &grant.key_package.source {
                    None => None,
                    Some(src) if src.event_id.as_slice().len() == 32 => {
                        Some(hex::encode(src.event_id.as_slice()))
                    }
                    Some(_) => {
                        return Err(EngineError::Serialize(
                            "sibling recovery grant key_package source event_id must be 32 bytes"
                                .into(),
                        ));
                    }
                };
                if grant.device_signature.is_empty()
                    || grant.device_signature.len() > MAX_GROUP_RECOVERY_SIGNATURE_BYTES
                {
                    return Err(EngineError::Serialize(
                        "sibling recovery grant device_signature exceeds bounds".into(),
                    ));
                }
                WireMessage::Grant {
                    group_id: validate_group_id(&grant.group_id)?,
                    request_id: hex::encode(grant.request_id),
                    expires_at: grant.expires_at,
                    to: hex::encode(grant.to),
                    source: WireRecoverySource::from(&grant.source),
                    key_package: WireKeyPackage {
                        bytes: encode_base64_standard(&grant.key_package.bytes),
                        protocol_profile: grant.key_package.protocol_profile,
                        source_event_id,
                    },
                    device_signature: encode_base64_standard(&grant.device_signature),
                    requester_unrecoverable: grant.requester_unrecoverable,
                }
            }
            Self::RecoveryWelcome(rw) => {
                if rw.welcome.to != rw.to {
                    return Err(EngineError::Serialize(
                        "sibling recovery welcome recipient slot mismatch".into(),
                    ));
                }
                let welcome_bytes = rw.welcome.encode()?;
                WireMessage::RecoveryWelcome {
                    group_id: validate_group_id(&rw.group_id)?,
                    request_id: hex::encode(rw.request_id),
                    to: hex::encode(rw.to),
                    welcome: encode_base64_standard(&welcome_bytes),
                }
            }
        };
        let encoded = serde_json::to_string(&wire)
            .map_err(|_| EngineError::Serialize("sibling recovery JSON encode failed".into()))?;
        if encoded.len() > MAX_SIBLING_RECOVERY_BODY_BYTES {
            return Err(EngineError::Serialize(
                "sibling recovery message exceeds byte limit".into(),
            ));
        }
        Ok(encoded)
    }

    /// Decode a strict, bounded `kind 479` JSON payload. Rejects oversized
    /// bodies, unknown or duplicate fields, non-lowercase/malformed hex,
    /// invalid base64, out-of-bounds lengths, and mismatched recipient slots.
    pub fn decode(content: &str) -> Result<Self, EngineError> {
        if content.len() > MAX_SIBLING_RECOVERY_BODY_BYTES {
            return Err(EngineError::Serialize(
                "sibling recovery message exceeds byte limit".into(),
            ));
        }
        let wire: WireMessage = serde_json::from_str(content)
            .map_err(|_| EngineError::Serialize("invalid sibling recovery JSON".into()))?;
        match wire {
            WireMessage::Probe {
                group_id,
                request_id,
                expires_at,
                epoch,
                epoch_authenticator_hash,
                device_key_hash,
                recent_own_message_ids,
                recent_own_message_ids_truncated,
                unrecoverable,
            } => {
                if expires_at == 0 {
                    return Err(EngineError::Serialize(
                        "sibling recovery probe requires nonzero expires_at".into(),
                    ));
                }
                if recent_own_message_ids.len() > MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES {
                    return Err(EngineError::Serialize(
                        "sibling recovery probe exceeds recent_own_message_ids limit".into(),
                    ));
                }
                let ids = recent_own_message_ids
                    .iter()
                    .map(|id| decode_hex_32(id))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Self::Probe(SiblingRecoveryProbe {
                    group_id: decode_group_id_hex(&group_id)?,
                    request_id: decode_hex_32(&request_id)?,
                    expires_at,
                    epoch: EpochId(epoch),
                    epoch_authenticator_hash: decode_hex_32(&epoch_authenticator_hash)?,
                    device_key_hash: decode_hex_32(&device_key_hash)?,
                    recent_own_message_ids: ids,
                    recent_own_message_ids_truncated,
                    unrecoverable,
                }))
            }
            WireMessage::ProbeResponse {
                group_id,
                request_id,
                expires_at,
                source,
                already_converged,
                corroborated_by_other_account,
                local_history_floor_epoch,
                local_history_floor_timestamp,
                missing_own_message_ids,
            } => {
                if expires_at == 0 {
                    return Err(EngineError::Serialize(
                        "sibling recovery probe response requires nonzero expires_at".into(),
                    ));
                }
                if missing_own_message_ids.len() > MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES {
                    return Err(EngineError::Serialize(
                        "sibling recovery probe response exceeds missing_own_message_ids limit"
                            .into(),
                    ));
                }
                let missing = missing_own_message_ids
                    .iter()
                    .map(|id| decode_hex_32(id))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Self::ProbeResponse(SiblingRecoveryProbeResponse {
                    group_id: decode_group_id_hex(&group_id)?,
                    request_id: decode_hex_32(&request_id)?,
                    expires_at,
                    source: GroupRecoverySource::try_from(source)?,
                    already_converged,
                    corroborated_by_other_account,
                    local_history_floor_epoch: EpochId(local_history_floor_epoch),
                    local_history_floor_timestamp,
                    missing_own_message_ids: missing,
                }))
            }
            WireMessage::Grant {
                group_id,
                request_id,
                expires_at,
                to,
                source,
                key_package,
                device_signature,
                requester_unrecoverable,
            } => {
                if expires_at == 0 {
                    return Err(EngineError::Serialize(
                        "sibling recovery grant requires nonzero expires_at".into(),
                    ));
                }
                let kp_bytes = decode_base64_standard(&key_package.bytes)?;
                if kp_bytes.is_empty() || kp_bytes.len() > MAX_GROUP_RECOVERY_KEY_PACKAGE_BYTES {
                    return Err(EngineError::Serialize(
                        "sibling recovery grant key_package exceeds bounds".into(),
                    ));
                }
                let kp_source = key_package
                    .source_event_id
                    .as_deref()
                    .map(decode_hex_32)
                    .transpose()?
                    .map(|id| KeyPackageSource {
                        event_id: MessageId::new(id.to_vec()),
                    });
                let sig_bytes = decode_base64_standard(&device_signature)?;
                if sig_bytes.is_empty() || sig_bytes.len() > MAX_GROUP_RECOVERY_SIGNATURE_BYTES {
                    return Err(EngineError::Serialize(
                        "sibling recovery grant device_signature exceeds bounds".into(),
                    ));
                }
                Ok(Self::Grant(SiblingRecoveryGrant {
                    group_id: decode_group_id_hex(&group_id)?,
                    request_id: decode_hex_32(&request_id)?,
                    expires_at,
                    to: decode_hex_32(&to)?,
                    source: GroupRecoverySource::try_from(source)?,
                    key_package: KeyPackage {
                        bytes: kp_bytes,
                        source: kp_source,
                        protocol_profile: key_package.protocol_profile,
                    },
                    device_signature: sig_bytes,
                    requester_unrecoverable,
                }))
            }
            WireMessage::RecoveryWelcome {
                group_id,
                request_id,
                to,
                welcome,
            } => {
                let to_slot = decode_hex_32(&to)?;
                let welcome_bytes = decode_base64_standard(&welcome)?;
                let decoded_welcome = SiblingWelcome::decode(&welcome_bytes)?;
                if decoded_welcome.to != to_slot {
                    return Err(EngineError::Serialize(
                        "sibling recovery welcome recipient slot mismatch".into(),
                    ));
                }
                Ok(Self::RecoveryWelcome(SiblingRecoveryWelcome {
                    group_id: decode_group_id_hex(&group_id)?,
                    request_id: decode_hex_32(&request_id)?,
                    to: to_slot,
                    welcome: decoded_welcome,
                }))
            }
        }
    }
}

/// Distinct synthetic message id derived from the `kind 479` device-group
/// carrier message id so it collides with neither the device-group message nor
/// `kind 461`'s `sibling_welcome_id`.
pub(crate) fn sibling_recovery_welcome_id(message_id: &MessageId) -> MessageId {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot sibling recovery welcome v1");
    hasher.update(message_id.as_slice());
    MessageId::new(hasher.finalize().to_vec())
}

// ── Engine coordinator & requester helpers ──────────────────────────────────

impl<S: StorageProvider> Engine<S> {
    /// Coordinator-side evaluation of a `kind 479` sibling recovery `Probe`.
    ///
    /// Returns [`SiblingRecoveryProbeEvaluation::Ineligible`] for any
    /// coordinator-side disqualifier (device-group self-healing, terminal or
    /// unrecoverable copy, unsettled state, missing edit authority, self-removed
    /// sibling, or missing/inactive leaf), and
    /// [`SiblingRecoveryProbeEvaluation::Eligible`] with the exact
    /// [`GroupRecoverySource`], `already_converged` flag, and
    /// `corroborated_by_other_account` flag.
    ///
    /// **Corroboration semantics:** `corroborated_by_other_account` is `true`
    /// iff the coordinator's settled lineage contains authenticated activity
    /// from an account other than `self.identity.self_id()` strictly above
    /// `probe.epoch` — namely a merged commit whose resulting epoch exceeds
    /// `probe.epoch`, a processed application message at an epoch exceeding
    /// `probe.epoch`, or a Welcome from another account installing the copy at
    /// an epoch exceeding `probe.epoch`. It is `false` when `already_converged`
    /// is true, when all post-`probe.epoch` activity came from this account's
    /// own devices, or when `probe.epoch >= source.epoch` (e.g. requester sits
    /// on a taller losing fork, failing closed to explicit confirmation).
    pub fn evaluate_sibling_recovery_probe(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe: &SiblingRecoveryProbe,
    ) -> Result<SiblingRecoveryProbeEvaluation, EngineError> {
        use SiblingRecoveryIneligibleReason as Reason;
        if probe.group_id != *group_id || probe.expires_at <= self.wall_clock.now().0 {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        self.ensure_group_live(group_id)?;
        let record = match self.live_group_record(group_id) {
            Ok(record) => record,
            Err(EngineError::Storage(StorageError::NotFound)) => {
                return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                    reason: Reason::NotMember,
                });
            }
            Err(error) => return Err(error),
        };
        let mls_group = match self.load_mls_group(group_id) {
            Ok(group) => group,
            Err(EngineError::UnknownGroup(_)) => {
                return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                    reason: Reason::NotMember,
                });
            }
            Err(error) => return Err(error),
        };

        if crate::app_components::group_requires_device_roster(&mls_group)? {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::DeviceGroupForbidden,
            });
        }
        if record.is_terminal() {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::GroupTerminal,
            });
        }
        if record.unrecoverable || self.epoch_manager.is_unrecoverable(group_id) {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::GroupUnrecoverable,
            });
        }
        if self.new_protocol_profile == ProtocolProfile::Current
            && record.protocol_profile == ProtocolProfile::Legacy
        {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::LegacyProfile,
            });
        }
        let epoch = EpochId(mls_group.epoch().as_u64());
        if self.leave_in_progress(group_id)?
            || self.disbanding_in_progress(group_id)?
            || self.reinitializing_in_progress(group_id)?
            || !self
                .epoch_manager
                .state(group_id)
                .is_some_and(|state| state.is_stable())
            || mls_group.pending_commit().is_some()
            || mls_group.has_pending_proposals()
            || self.has_unresolved_convergence_inputs(group_id)?
            || record.epoch != epoch
        {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::GroupUnsettled,
            });
        }

        // Authority check: non-admin own-account sibling authority when
        // `account-devices.v1` is required, admin authority otherwise.
        if crate::commit_class::classify_member_edit(
            &mls_group,
            self.identity.self_id(),
            self.identity.self_id(),
        )?
        .requires_admin()
            && crate::app_components::require_admin(&mls_group, group_id, self.identity.self_id())
                .is_err()
        {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::RequiresAdminAuthority,
            });
        }

        // Never resurrect a sibling that self-removed from this chat.
        if record.self_removed_sibling_slots.contains(&requester_slot) {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::SelfRemovedSibling,
            });
        }

        // Require the requester slot to be an active device in the trusted
        // roster (not absent, not rejected/removed, and not this device's slot).
        if !roster.devices.contains_key(&requester_slot)
            || roster.rejected_slots.contains_key(&requester_slot)
        {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::NotActiveLeaf,
            });
        }
        let own_tag = self.own_device_tag(&self.storage)?;
        if own_tag
            .as_ref()
            .is_some_and(|own| own.slot() == requester_slot)
        {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::NotActiveLeaf,
            });
        }
        let tag_ciphersuite = own_tag
            .as_ref()
            .map(|own| own.tag_ciphersuite())
            .unwrap_or(crate::DEFAULT_CIPHERSUITE);

        let Some(own_leaf) = mls_group.own_leaf_node() else {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::NotMember,
            });
        };
        let coordinator_key_hash: [u8; 32] =
            Sha256::digest(own_leaf.signature_key().as_slice()).into();

        // Requester's exact active leaf signing key must exist in the settled
        // tree, belong to this account, not be this coordinator's own leaf,
        // and (if tagged) not claim a removed slot or a different device slot.
        let Some((leaf_index, leaf)) = crate::app_components::group_tree_leaves(&mls_group)
            .find(|(_, leaf)| {
                <[u8; 32]>::from(Sha256::digest(leaf.signature_key().as_slice()))
                    == probe.device_key_hash
            })
            .map(|(index, leaf)| (index.u32(), leaf))
        else {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::NotActiveLeaf,
            });
        };
        if crate::identity::validated_member_id_of_leaf(leaf)? != *self.identity.self_id()
            || leaf_index == mls_group.own_leaf_index().u32()
        {
            return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                reason: Reason::NotActiveLeaf,
            });
        }
        match crate::device_tag::device_tag_claim_for_ciphersuite(leaf, roster, tag_ciphersuite) {
            DeviceTagClaim::Device(claimed) if claimed != requester_slot => {
                return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                    reason: Reason::NotActiveLeaf,
                });
            }
            DeviceTagClaim::RejectedSlot(_) => {
                return Ok(SiblingRecoveryProbeEvaluation::Ineligible {
                    reason: Reason::NotActiveLeaf,
                });
            }
            DeviceTagClaim::Device(_) | DeviceTagClaim::Unclaimed => {}
        }

        let leaf_bytes = leaf
            .tls_serialize_detached()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        let epoch_authenticator_hash: [u8; 32] =
            Sha256::digest(mls_group.epoch_authenticator().as_slice()).into();
        let source = GroupRecoverySource {
            epoch,
            epoch_authenticator_hash,
            leaf_index,
            leaf_hash: Sha256::digest(leaf_bytes).into(),
            device_key_hash: probe.device_key_hash,
            coordinator_key_hash,
        };
        let already_converged = !probe.unrecoverable
            && source.epoch == probe.epoch
            && source.epoch_authenticator_hash == probe.epoch_authenticator_hash;
        let corroborated_by_other_account = if already_converged {
            false
        } else {
            self.has_other_account_activity_above(group_id, &mls_group, &record, probe.epoch)?
        };
        Ok(SiblingRecoveryProbeEvaluation::Eligible {
            source,
            already_converged,
            corroborated_by_other_account,
        })
    }

    /// Check whether authenticated non-self-account activity exists on this
    /// coordinator's settled lineage strictly above `probe_epoch`.
    fn has_other_account_activity_above(
        &self,
        group_id: &GroupId,
        mls_group: &MlsGroup,
        record: &Group,
        probe_epoch: EpochId,
    ) -> Result<bool, EngineError> {
        let current_epoch = mls_group.epoch().as_u64();
        if current_epoch <= probe_epoch.0 {
            return Ok(false);
        }

        // 1. Authoritative durable high-water mark maintained atomically across
        //    commits, direct/replayed application messages, Welcome joins, and
        //    cleared fail-closed above the rewind point on branch reorgs.
        if self
            .storage
            .other_account_activity_epoch(group_id)?
            .is_some_and(|epoch| epoch > probe_epoch && epoch.0 <= current_epoch)
        {
            return Ok(true);
        }

        // 2. Fallback for databases upgraded prior to migration 0270 or custom
        //    storage backends using the default `GroupStorage` implementation:
        //    inspect `Processed` commits strictly at or above
        //    `local_copy_install_epoch` whose confirmation tag matches the
        //    settled lineage (never unacknowledged pending application events,
        //    which are not branch-bound and survive rewinds).
        let scan_floor = EpochId(probe_epoch.0.max(record.local_copy_install_epoch.0));
        let commits = self.storage.list_openmls_messages_in_states(
            group_id,
            &[MessageState::Processed],
            scan_floor,
            OpenMlsContentFilter::Commits,
        )?;
        for msg_record in commits {
            let Ok(stored) = StoredMessagePayload::decode(&msg_record.payload) else {
                continue;
            };
            if stored.own_commit_stamp().is_some() {
                continue;
            }
            let Some(wire) = stored.as_openmls_wire() else {
                continue;
            };
            let Ok(mls_msg) = MlsMessageIn::tls_deserialize_exact(&wire.payload) else {
                continue;
            };
            let MlsMessageBodyIn::PublicMessage(public) = mls_msg.extract() else {
                continue;
            };
            if public.content_type() != ContentType::Commit
                || public.group_id().as_slice() != group_id.as_slice()
            {
                continue;
            }
            let source_epoch = public.epoch().as_u64();
            let resulting_epoch = source_epoch.saturating_add(1);
            if source_epoch < scan_floor.0 || resulting_epoch > current_epoch {
                continue;
            }
            let Sender::Member(sender_leaf) = public.sender() else {
                continue;
            };
            // Verify this commit actually belongs to the settled lineage at
            // `resulting_epoch` before trusting its committer identity.
            let settled_match = if resulting_epoch == current_epoch {
                public.confirmation_tag() == Some(mls_group.confirmation_tag())
            } else {
                crate::openmls_projection::with_retained_anchor_group(
                    self.storage.as_ref(),
                    &self.crypto,
                    group_id,
                    EpochId(resulting_epoch),
                    |anchor_group, _| {
                        Ok(Some(
                            public.confirmation_tag() == Some(anchor_group.confirmation_tag()),
                        ))
                    },
                )?
                .unwrap_or(false)
            };
            if !settled_match {
                continue;
            }
            let committer = crate::openmls_projection::with_retained_anchor_group(
                self.storage.as_ref(),
                &self.crypto,
                group_id,
                EpochId(source_epoch),
                |anchor_group, _| {
                    Ok(crate::identity::member_id_at_leaf(
                        anchor_group,
                        *sender_leaf,
                    ))
                },
            )?;
            let committer = match committer {
                Some(id) => Some(id),
                None if record
                    .leaf_incarnations
                    .get(&sender_leaf.u32())
                    .is_some_and(|since| since.0 <= source_epoch) =>
                {
                    crate::identity::member_id_at_leaf(mls_group, *sender_leaf)
                }
                None => None,
            };
            if committer.is_some_and(|id| id != *self.identity.self_id()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Coordinator-side staging of a validated sibling recovery `Grant` into
    /// one atomic `RecoverMembers` Commit.
    ///
    /// Refuses with [`SiblingRecoveryStageOutcome::AlreadyConverged`] when
    /// `(probe_epoch, probe_authenticator_hash)` already matches the
    /// coordinator's settled branch, and with
    /// [`SiblingRecoveryStageOutcome::Ineligible`] if coordinator eligibility
    /// no longer holds. Uses the exact same `RecoverMembers` atomic Remove+Add
    /// pipeline and `group_recovery_grant_bytes` signature check as `#2672`.
    #[expect(
        clippy::too_many_arguments,
        reason = "coordinator grant staging binds group, trusted roster, requester slot, probed state, grant, and tree mode"
    )]
    pub fn stage_sibling_recovery_grant(
        &mut self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe_epoch: EpochId,
        probe_authenticator_hash: [u8; 32],
        grant: &SiblingRecoveryGrant,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> Result<SiblingRecoveryStageOutcome, EngineError> {
        let now = self.wall_clock.now().0;
        if grant.group_id != *group_id || grant.expires_at <= now {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        if grant.key_package.source.is_some() {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let synthetic_probe = SiblingRecoveryProbe {
            group_id: group_id.clone(),
            request_id: grant.request_id,
            expires_at: grant.expires_at,
            epoch: probe_epoch,
            epoch_authenticator_hash: probe_authenticator_hash,
            device_key_hash: grant.source.device_key_hash,
            recent_own_message_ids: Vec::new(),
            recent_own_message_ids_truncated: false,
            unrecoverable: grant.requester_unrecoverable,
        };
        let evaluated = self.evaluate_sibling_recovery_probe(
            group_id,
            roster,
            requester_slot,
            &synthetic_probe,
        )?;
        match evaluated {
            SiblingRecoveryProbeEvaluation::Ineligible { reason } => {
                return Ok(SiblingRecoveryStageOutcome::Ineligible(reason));
            }
            SiblingRecoveryProbeEvaluation::Eligible {
                already_converged: true,
                ..
            } => {
                return Ok(SiblingRecoveryStageOutcome::AlreadyConverged);
            }
            SiblingRecoveryProbeEvaluation::Eligible {
                source,
                already_converged: false,
                ..
            } => {
                if source != grant.source {
                    return Err(EngineError::GroupRecoverySourceMismatch {
                        group_id: group_id.clone(),
                    });
                }
            }
        }
        // Verify the replacement KeyPackage is single-use private material
        // (never last-resort, no 0x8014 wrap key) and its device tag (if any)
        // does not claim another or removed slot.
        let parsed_kp = self
            .parse_sibling_key_package(&grant.key_package)
            .map_err(|_| EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            })?;
        if parsed_kp.last_resort() {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let tag_ciphersuite = self
            .own_device_tag(&self.storage)?
            .map(|own| own.tag_ciphersuite())
            .unwrap_or(crate::DEFAULT_CIPHERSUITE);
        match key_package_device_tag_claim(&parsed_kp, roster, tag_ciphersuite)? {
            DeviceTagClaim::Device(slot) if slot != requester_slot => {
                return Err(EngineError::GroupRecoverySourceMismatch {
                    group_id: group_id.clone(),
                });
            }
            DeviceTagClaim::RejectedSlot(_) => {
                return Err(EngineError::GroupRecoverySourceMismatch {
                    group_id: group_id.clone(),
                });
            }
            DeviceTagClaim::Device(_) | DeviceTagClaim::Unclaimed => {}
        }

        if grant.to == requester_slot || !roster.devices.contains_key(&grant.to) {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        if let Some(own) = self.own_device_tag(&self.storage)?
            && own.slot() != grant.to
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let mls_group = self.load_mls_group(group_id)?;
        let relays: Vec<String> = crate::group_lifecycle::welcome_relays_for_group(&mls_group)?
            .unwrap_or_default()
            .into_iter()
            .map(|endpoint| endpoint.0)
            .collect();
        let invitation_generation = self
            .storage
            .invitation_admission(group_id)?
            .map(|admission| admission.generation);
        let staging = SiblingRecoveryWelcomeStaging {
            request_id: grant.request_id,
            from: grant.to,
            to: requester_slot,
            relays,
            invitation_generation,
            forwarded: ForwardedInvitation::default(),
        };

        let recovery = GroupMemberRecovery {
            member: self.identity.self_id().clone(),
            source: grant.source.clone(),
            key_package: grant.key_package.clone(),
            request_id: grant.request_id,
            expires_at: grant.expires_at,
            device_signature: grant.device_signature.clone(),
        };
        let send_result = self.do_send_member_adds(
            group_id.clone(),
            Vec::new(),
            Vec::new(),
            vec![recovery],
            ratchet_tree_mode,
            Some(staging),
        )?;
        Ok(SiblingRecoveryStageOutcome::Staged(Box::new(send_result)))
    }

    /// Confirmed `kind 479` sibling recovery Welcomes owed for delivery over
    /// the trusted device group at `now` (`content` is the ready-to-send UTF-8
    /// `kind 479` JSON bytes, including any released external ratchet-tree
    /// reference). Survives coordinator restart and never leaks onto normal
    /// transport Welcome sealing.
    pub fn owed_sibling_recovery_welcomes(
        &self,
        now: Timestamp,
    ) -> Result<Vec<OwedSiblingWelcome>, EngineError> {
        let mut owed = Vec::new();
        for group_id in self.storage.list_groups()? {
            for record in self.storage.list_messages_in_states(
                &group_id,
                &[MessageState::Sent],
                EpochId(0),
            )? {
                let Ok(StoredMessagePayload::OutboundSiblingRecoveryWelcome {
                    recovery_welcome,
                    deliver_until,
                    carrier,
                    origin,
                    ..
                }) = StoredMessagePayload::decode(&record.payload)
                else {
                    continue;
                };
                if self.sibling_recovery_welcome_expired(&recovery_welcome, deliver_until, now) {
                    self.update_stored_message_state(&record.id, MessageState::Failed)?;
                    continue;
                }
                if !self.sibling_recovery_welcome_origin_ready(&record, &origin)? {
                    continue;
                }
                owed.push(OwedSiblingWelcome {
                    id: record.id,
                    group_id: record.group_id,
                    content: recovery_welcome,
                    carrier,
                });
            }
        }
        Ok(owed)
    }

    /// Record `carrier` (the device-group event id) before publishing a `kind 479`
    /// `RecoveryWelcome` row. Returns `false` if already carried, expired, or settled.
    pub fn carry_sibling_recovery_welcome(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> Result<bool, EngineError> {
        self.update_owed_sibling_recovery_welcome(id, true, |current, _| {
            if current.is_some() {
                return false;
            }
            *current = Some(carrier.to_vec());
            true
        })
    }

    /// Mark the owed `kind 479` `RecoveryWelcome` row `id` delivered once
    /// `carrier` published cleanly.
    pub fn sibling_recovery_welcome_delivered(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> Result<bool, EngineError> {
        self.update_owed_sibling_recovery_welcome(id, false, |current, state| {
            let carried = current.as_deref() == Some(carrier);
            if carried {
                *state = MessageState::Processed;
            }
            carried
        })
    }

    /// Clear `carrier` on `id` if that `kind 479` publish failed without
    /// reaching any peer so another delivery attempt can take it.
    pub fn sibling_recovery_welcome_send_failed(
        &self,
        id: &MessageId,
        carrier: &[u8],
    ) -> Result<bool, EngineError> {
        self.update_owed_sibling_recovery_welcome(id, false, |current, _| {
            let carried = current.as_deref() == Some(carrier);
            if carried {
                *current = None;
            }
            carried
        })
    }

    fn update_owed_sibling_recovery_welcome(
        &self,
        id: &MessageId,
        new_handoff: bool,
        update: impl FnOnce(&mut Option<Vec<u8>>, &mut MessageState) -> bool,
    ) -> Result<bool, EngineError> {
        let mut record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(false),
            Err(error) => return Err(EngineError::Storage(error)),
        };
        let previous = record.state;
        if previous != MessageState::Sent {
            return Ok(false);
        }
        let Ok(StoredMessagePayload::OutboundSiblingRecoveryWelcome {
            recovery_welcome,
            key_package_ref,
            deliver_until,
            mut carrier,
            origin,
        }) = StoredMessagePayload::decode(&record.payload)
        else {
            return Ok(false);
        };
        if new_handoff
            && self.sibling_recovery_welcome_expired(
                &recovery_welcome,
                deliver_until,
                self.wall_clock.now(),
            )
        {
            self.update_stored_message_state(id, MessageState::Failed)?;
            return Ok(false);
        }
        if new_handoff && !self.sibling_recovery_welcome_origin_ready(&record, &origin)? {
            return Ok(false);
        }
        if !update(&mut carrier, &mut record.state) {
            return Ok(false);
        }
        record.payload = StoredMessagePayload::outbound_sibling_recovery_welcome(
            recovery_welcome,
            key_package_ref,
            deliver_until,
            carrier,
            origin,
        )
        .encode()
        .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        self.storage.put_message(&record)?;
        if record.state != previous {
            self.audit_group(
                &record.group_id,
                crate::audit_helpers::message_state_transition_event(
                    hex::encode(id.as_slice()),
                    Some(previous),
                    record.state,
                    Some(record.epoch),
                    "state_update",
                ),
            );
        }
        Ok(true)
    }

    fn sibling_recovery_welcome_origin_ready(
        &self,
        record: &MessageRecord,
        origin: &SiblingWelcomeOrigin,
    ) -> Result<bool, EngineError> {
        if record.state == MessageState::Failed {
            return Ok(false);
        }
        let terminal_chat = self.epoch_manager.is_unrecoverable(&record.group_id)
            || self.epoch_manager.is_disbanded(&record.group_id)
            || self.epoch_manager.is_reinitialized(&record.group_id)
            || match self.live_group_record(&record.group_id) {
                Ok(group) => group.disbanded.is_some() || group.reinitialized.is_some(),
                Err(EngineError::Storage(StorageError::NotFound)) => true,
                Err(EngineError::UnknownGroup(_)) => {
                    self.storage.disband_tombstone(&record.group_id)?.is_some()
                        || self.has_reinit_tombstone(&record.group_id)?
                }
                Err(error) => return Err(error),
            };
        if terminal_chat {
            self.update_stored_message_state(&record.id, MessageState::Failed)?;
            return Ok(false);
        }
        let commit_ready = match origin {
            SiblingWelcomeOrigin::LegacyUnproven => {
                self.update_stored_message_state(&record.id, MessageState::Failed)?;
                return Ok(false);
            }
            SiblingWelcomeOrigin::CanonicalFounding => true,
            SiblingWelcomeOrigin::ConfirmedCommit(commit_id) => {
                match self.storage.get_message(commit_id) {
                    Ok(commit) if commit.group_id != record.group_id => {
                        self.update_stored_message_state(&record.id, MessageState::Failed)?;
                        return Ok(false);
                    }
                    Ok(commit) => match commit.state {
                        MessageState::EpochInvalidated | MessageState::Failed => {
                            self.update_stored_message_state(&record.id, MessageState::Failed)?;
                            return Ok(false);
                        }
                        MessageState::Processed => true,
                        _ => false,
                    },
                    Err(StorageError::NotFound) => false,
                    Err(error) => return Err(error.into()),
                }
            }
        };
        Ok(commit_ready
            && self.ensure_group_live(&record.group_id).is_ok()
            && self
                .epoch_state(&record.group_id)
                .is_some_and(|state| state.is_stable()))
    }

    fn sibling_recovery_welcome_expired(
        &self,
        recovery_welcome: &[u8],
        deliver_until: Timestamp,
        now: Timestamp,
    ) -> bool {
        if now >= deliver_until {
            return true;
        }
        if let Ok(json) = std::str::from_utf8(recovery_welcome)
            && let Ok(SiblingRecoveryMessage::RecoveryWelcome(rw)) =
                SiblingRecoveryMessage::decode(json)
            && let Some(ratchet_tree) = rw.welcome.ratchet_tree
        {
            if now.0 >= ratchet_tree.available_until {
                return true;
            }
            if let Ok(Some(blob)) = self
                .storage
                .get_outbound_ratchet_tree_blob(&ratchet_tree.blob_sha256)
                && (blob.state == OutboundRatchetTreeBlobState::Condemned
                    || blob.available_until.is_some_and(|until| now.0 >= until))
            {
                return true;
            }
        }
        false
    }

    /// Requester-side construction of a `kind 479` `Probe` message plus the
    /// live copy's `local_state_token` (`SHA-256(epoch_authenticator)`).
    ///
    /// Works for BOTH usable (`Stable`) AND `Unrecoverable` copies. Refuses
    /// terminal copies (`removed`, `disbanded`, `reinitialized`), in-flight
    /// leave/disband/reinit transitions, unsettled usable copies, legacy-profile
    /// copies under strict cutover, and the device group itself.
    pub fn build_sibling_recovery_probe(
        &self,
        group_id: &GroupId,
        request_id: [u8; 32],
        expires_at: u64,
        recent_own_message_ids: Vec<[u8; 32]>,
        recent_own_message_ids_truncated: bool,
    ) -> Result<(SiblingRecoveryMessage, [u8; 32]), EngineError> {
        if expires_at <= self.wall_clock.now().0 {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        if recent_own_message_ids.len() > MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES {
            return Err(EngineError::Serialize(
                "sibling recovery probe exceeds recent_own_message_ids limit".into(),
            ));
        }
        let (mls_group, record) = self.requester_eligible_group(group_id)?;
        let own_leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::NotAMember {
                group_id: group_id.clone(),
            })?;
        let epoch = EpochId(mls_group.epoch().as_u64());
        let local_state_token: [u8; 32] =
            Sha256::digest(mls_group.epoch_authenticator().as_slice()).into();
        let device_key_hash: [u8; 32] = Sha256::digest(own_leaf.signature_key().as_slice()).into();
        let probe = SiblingRecoveryMessage::Probe(SiblingRecoveryProbe {
            group_id: group_id.clone(),
            request_id,
            expires_at,
            epoch,
            epoch_authenticator_hash: local_state_token,
            device_key_hash,
            recent_own_message_ids,
            recent_own_message_ids_truncated,
            unrecoverable: record.unrecoverable,
        });
        Ok((probe, local_state_token))
    }

    /// Issue one fresh, single-use private sibling KeyPackage matching
    /// `group_id`'s ciphersuite and reserved exclusively for `kind 479` sibling
    /// recovery targeting `(group_id, coordinator_slot)`.
    ///
    /// Persisted atomically in OpenMLS + `cgka_private_key_packages` under
    /// [`PrivateKeyPackageKind::SiblingRecovery`] so ordinary `kind 460`
    /// hand-off stock and at-cap reissuance never see or reuse it, and
    /// unsolicited `kind 461` sibling Welcomes cannot consume it. Prunes
    /// expired recovery KeyPackages first and enforces bounded retention
    /// ([`MAX_RETAINED_SIBLING_RECOVERY_KPS_PER_GROUP_SLOT`] per
    /// `(group_id, coordinator_slot)`, [`MAX_RETAINED_SIBLING_RECOVERY_KPS`]
    /// per account).
    pub fn issue_sibling_recovery_key_package(
        &mut self,
        group_id: &GroupId,
        coordinator_slot: &DeviceSlotId,
    ) -> Result<(KeyPackage, Vec<u8>), EngineError> {
        let (mls_group, _) = self.requester_eligible_group(group_id)?;
        let ciphersuite = mls_group.ciphersuite();
        self.ensure_ciphersuite_supported(ciphersuite)?;
        let now = self.wall_clock.now().0;
        self.storage.with_transaction(|storage| {
            let private = private_storage(storage)?;
            let existing = private.list_issued_private_key_packages()?;
            let mut per_group_slot = 0usize;
            let mut total = 0usize;
            for record in existing {
                let PrivateKeyPackageKind::SiblingRecovery {
                    group_id: ref rec_group,
                    grant_expires_at,
                } = record.kind
                else {
                    continue;
                };
                if now >= record.not_after || grant_expires_at.is_some_and(|exp| now >= exp) {
                    crate::private_key_packages::delete_issued(storage, &record)?;
                    continue;
                }
                total = total.saturating_add(1);
                if rec_group == group_id && &record.recipient_slot == coordinator_slot {
                    per_group_slot = per_group_slot.saturating_add(1);
                }
            }
            if per_group_slot >= MAX_RETAINED_SIBLING_RECOVERY_KPS_PER_GROUP_SLOT
                || total >= MAX_RETAINED_SIBLING_RECOVERY_KPS
            {
                return Err(EngineError::Other(
                    "sibling recovery key package retention limit reached".into(),
                ));
            }
            let (wire, mls_kp) =
                self.build_private_sibling_key_package_for_ciphersuite(storage, ciphersuite)?;
            let kp_ref = key_package_ref(&mls_kp)?.as_slice().to_vec();
            private_storage(storage)?.put_issued_private_key_package(&IssuedPrivateKeyPackage {
                key_package_ref: kp_ref.clone(),
                recipient_slot: *coordinator_slot,
                not_before: mls_kp.life_time().not_before(),
                not_after: mls_kp.life_time().not_after(),
                key_package: wire.bytes().to_vec(),
                issued_at: now,
                hand_off_queued: true,
                counted: false,
                request_id: None,
                kind: PrivateKeyPackageKind::SiblingRecovery {
                    group_id: group_id.clone(),
                    grant_expires_at: None,
                },
            })?;
            Ok((wire, kp_ref))
        })
    }

    /// Explicitly release an abandoned, refused, or timed-out `kind 479`
    /// sibling recovery KeyPackage (and its OpenMLS private bundle) so it no
    /// longer counts against retention caps. Returns `true` if a matching
    /// `SiblingRecovery` record for `group_id` was deleted, `false` otherwise.
    pub fn abandon_sibling_recovery_key_package(
        &mut self,
        group_id: &GroupId,
        key_package_ref: &[u8],
    ) -> Result<bool, EngineError> {
        self.storage.with_transaction(|storage| {
            let Some(record) =
                crate::private_key_packages::issued_record(storage, key_package_ref)?
            else {
                return Ok(false);
            };
            if !matches!(
                record.kind,
                PrivateKeyPackageKind::SiblingRecovery {
                    group_id: ref target_group,
                    ..
                } if target_group == group_id
            ) {
                return Ok(false);
            }
            crate::private_key_packages::delete_issued(storage, &record)?;
            Ok(true)
        })
    }

    /// Sign a `kind 479` sibling recovery `Grant` for either a usable (`Stable`)
    /// OR an `Unrecoverable` copy, bound to `expected_local_state_token`,
    /// `coordinator_slot`, `request_id`, and a single-use private sibling
    /// KeyPackage issued to `coordinator_slot`.
    ///
    /// Uses the EXACT same [`group_recovery_grant_bytes`] preimage as `#2672`
    /// while leaving [`Engine::sign_group_recovery`] strictly `Unrecoverable`-only.
    #[expect(
        clippy::too_many_arguments,
        reason = "grant signing binds group, coordinator slot, request nonce, expiry, local branch token, coordinator source, and private KP"
    )]
    pub fn sign_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
        coordinator_slot: DeviceSlotId,
        request_id: [u8; 32],
        expires_at: u64,
        expected_local_state_token: &[u8; 32],
        source: &GroupRecoverySource,
        key_package: &KeyPackage,
    ) -> Result<SiblingRecoveryMessage, EngineError> {
        if expires_at <= self.wall_clock.now().0 || key_package.source.is_some() {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let (mls_group, record) = self.requester_eligible_group(group_id)?;
        let current_token: [u8; 32] =
            Sha256::digest(mls_group.epoch_authenticator().as_slice()).into();
        if &current_token != expected_local_state_token {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let local_epoch = EpochId(mls_group.epoch().as_u64());
        // Never sign a replacement grant if this usable copy is already at the
        // coordinator's exact (epoch, epoch_authenticator_hash).
        if !record.unrecoverable
            && source.epoch == local_epoch
            && source.epoch_authenticator_hash == current_token
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let own_leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::NotAMember {
                group_id: group_id.clone(),
            })?;
        let device_hash: [u8; 32] = Sha256::digest(own_leaf.signature_key().as_slice()).into();
        let group_ciphersuite = mls_group.ciphersuite();

        let parsed = self.parse_sibling_key_package(key_package).map_err(|_| {
            EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            }
        })?;
        if parsed.last_resort() {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let package_hash: [u8; 32] =
            Sha256::digest(parsed.leaf_node().signature_key().as_slice()).into();
        if parsed.ciphersuite() != group_ciphersuite
            || source.device_key_hash != device_hash
            || package_hash != device_hash
            || key_package.protocol_profile != record.protocol_profile
            || crate::identity::validated_member_id_of_leaf(parsed.leaf_node())?
                != *self.identity.self_id()
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let kp_ref = key_package_ref(&parsed)?;
        let Some(mut issued) =
            crate::private_key_packages::issued_record(self.storage.as_ref(), kp_ref.as_slice())?
        else {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        };
        if !matches!(
            issued.kind,
            PrivateKeyPackageKind::SiblingRecovery {
                group_id: ref target_group,
                ..
            } if target_group == group_id
        ) || issued.recipient_slot != coordinator_slot
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }

        let signed = group_recovery_grant_bytes(
            group_id,
            self.identity.self_id(),
            &request_id,
            expires_at,
            source,
            key_package,
        )
        .map_err(EngineError::Peeler)?;
        let device_signature = self
            .signer_for_ciphersuite(group_ciphersuite)?
            .sign(&signed)
            .map_err(|error| EngineError::Backend(format!("recovery signature: {error:?}")))?;
        // Record the signed grant's expiry on the reserved KP record so
        // expired attempts are reclaimed automatically on subsequent issuance.
        issued.kind = PrivateKeyPackageKind::SiblingRecovery {
            group_id: group_id.clone(),
            grant_expires_at: Some(expires_at),
        };
        private_storage(self.storage.as_ref())?.put_issued_private_key_package(&issued)?;
        Ok(SiblingRecoveryMessage::Grant(SiblingRecoveryGrant {
            group_id: group_id.clone(),
            request_id,
            expires_at,
            to: coordinator_slot,
            source: source.clone(),
            key_package: key_package.clone(),
            device_signature,
            requester_unrecoverable: record.unrecoverable,
        }))
    }

    /// Non-consuming pre-fetch R9 ratchet-tree inspection for a `kind 479`
    /// `RecoveryWelcome` carrying a `SiblingWelcomeV4` external ratchet-tree
    /// reference. Unlike `kind 461`'s `inspect_sibling_welcome_for_ratchet_tree_fetch`,
    /// this does not return `SiblingHeld` when the local copy matches
    /// `expected_grant`.
    pub fn inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
        &self,
        message_id: &MessageId,
        welcome_envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        created_at: Option<Timestamp>,
    ) -> Result<RatchetTreeFetchInspection, EngineError> {
        let SiblingRecoveryMessage::RecoveryWelcome(rw) = welcome_envelope else {
            return Ok(RatchetTreeFetchInspection::Rejected(
                EngineError::InvalidWelcome,
            ));
        };
        if let Err(error) = self.validate_recovery_welcome_expectation(rw, expected_grant) {
            return Ok(RatchetTreeFetchInspection::Rejected(error));
        }
        let encoded_offer = match self.encode_stored_offer(rw, expected_grant) {
            Ok(bytes) => bytes,
            Err(error) => return Ok(RatchetTreeFetchInspection::Rejected(error)),
        };
        let (msg, peeled) = self.build_recovery_welcome_messages(
            message_id,
            &rw.welcome,
            encoded_offer,
            created_at,
        );
        self.inspect_welcome_route_for_ratchet_tree_fetch(
            &msg,
            &peeled,
            WelcomeRoute::SiblingRecovery {
                from: rw.welcome.from,
                key_package_ref: rw.welcome.key_package_ref.clone(),
                invitation_generation: rw.welcome.invitation_generation,
                forwarded: rw.welcome.forwarded.clone(),
                expected_group_id: expected_grant.group_id.clone(),
                expected_local_state_token: Some(expected_grant.local_state_token),
                expires_at: Some(expected_grant.expires_at),
                allow_auto_install: expected_grant.corroborated_by_other_account
                    && expected_grant.allow_auto_install,
            },
            false,
        )
    }

    /// Admit a `kind 479` `RecoveryWelcome` on the requester against an active
    /// [`ExpectedSiblingRecoveryGrant`], enforcing exact grant binding, fresh
    /// `local_state_token`, and the hybrid consent rule:
    ///
    /// - If the exact same Welcome was already installed into
    ///   `expected_grant.group_id`, returns [`SiblingRecoveryJoinOutcome::Installed`]
    ///   idempotently even though the local branch token moved on install.
    /// - If the local copy is `Unrecoverable`, OR if
    ///   `expected_grant.corroborated_by_other_account && expected_grant.allow_auto_install`:
    ///   atomically installs the replacement Welcome (consuming the private KP,
    ///   retiring superseded commits/proposals, preserving stored application
    ///   history, setting `join_epoch = 0` and `local_copy_install_epoch`) and
    ///   returns [`SiblingRecoveryJoinOutcome::Installed`].
    /// - Otherwise (usable copy AND either uncorroborated OR fork-local own
    ///   messages exist/uncertain): validates the Welcome without consuming the
    ///   active copy or private KP, persists a `PendingWelcome` with `rejoin`
    ///   metadata (preserving the original `local_state_token` and `expires_at`),
    ///   and returns [`SiblingRecoveryJoinOutcome::AwaitingConfirmation`] so the
    ///   user confirms via [`Engine::confirm_group_rejoin`].
    pub fn join_sibling_recovery_welcome(
        &mut self,
        message_id: &MessageId,
        welcome_envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        ratchet_tree: Option<&[u8]>,
        created_at: Option<Timestamp>,
    ) -> Result<SiblingRecoveryJoinOutcome, EngineError> {
        let SiblingRecoveryMessage::RecoveryWelcome(rw) = welcome_envelope else {
            return Err(EngineError::InvalidWelcome);
        };
        if rw.welcome.to != rw.to {
            return Err(EngineError::InvalidWelcome);
        }
        if rw.group_id != expected_grant.group_id
            || rw.request_id != expected_grant.request_id
            || rw.welcome.from != expected_grant.coordinator_slot
            || rw.welcome.key_package_ref != expected_grant.key_package_ref
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: expected_grant.group_id.clone(),
            });
        }
        self.ensure_hydrated(&expected_grant.group_id)?;
        let encoded_offer = self.encode_stored_offer(rw, expected_grant)?;
        let (msg, peeled) = self.build_recovery_welcome_messages(
            message_id,
            &rw.welcome,
            encoded_offer,
            created_at,
        );
        let welcome_id = msg.id.clone();
        let content_id = crate::welcome_content::WelcomeContentId::of(&peeled)?;
        // Idempotent redelivery: if this exact Welcome was already installed
        // into `expected_grant.group_id` (under the same carrier OR a resent
        // carrier after `sibling_recovery_welcome_send_failed`), recognise it
        // before checking the pre-install `local_state_token`. A declined offer
        // never writes a `Processed` Welcome message row, so declined offers
        // still fail cleanly.
        if content_id.is_settled(self.storage.as_ref())?
            && self.welcome_already_installed_for_group(
                &expected_grant.group_id,
                &welcome_id,
                &rw.welcome.welcome,
            )?
        {
            return Ok(SiblingRecoveryJoinOutcome::Installed {
                group_id: expected_grant.group_id.clone(),
            });
        }

        let (record, current_token) =
            self.validate_recovery_welcome_expectation(rw, expected_grant)?;
        // For usable copies with `allow_auto_install == true`, `do_join_welcome`
        // additionally verifies that every confirmed local non-`SelfUpdate`
        // mutation still active on the local branch survives in the
        // authenticated replacement `MlsGroup` (and that no owed outbound
        // invite Welcomes or unconfirmed intents remain), downgrading to
        // `AwaitingConfirmation` otherwise without consuming the copy or KP.
        let auto_install = record.unrecoverable
            || (expected_grant.corroborated_by_other_account && expected_grant.allow_auto_install);
        let route = WelcomeRoute::SiblingRecovery {
            from: rw.welcome.from,
            key_package_ref: rw.welcome.key_package_ref.clone(),
            invitation_generation: rw.welcome.invitation_generation,
            forwarded: rw.welcome.forwarded.clone(),
            expected_group_id: expected_grant.group_id.clone(),
            expected_local_state_token: Some(current_token),
            expires_at: Some(expected_grant.expires_at),
            allow_auto_install: auto_install,
        };

        match self.do_join_welcome(msg, (&peeled, content_id.clone()), route, ratchet_tree) {
            Ok(group_id) => Ok(SiblingRecoveryJoinOutcome::Installed { group_id }),
            Err(error @ EngineError::InvalidTransition(_)) => {
                // `do_join_welcome` validates the Welcome and persists (or
                // deduplicates) a `PendingWelcome` rejoin offer whenever
                // confirmation is required (including when `allow_auto_install`
                // was downgraded because a confirmed local mutation did not
                // survive in the replacement state). Propagate any other
                // `InvalidTransition` (such as an in-flight local publish).
                if let Some(stored_id) = self
                    .storage
                    .list_welcomes()?
                    .into_iter()
                    .find(|offer| {
                        offer.group_id == expected_grant.group_id
                            && offer
                                .rejoin
                                .as_ref()
                                .is_some_and(|rejoin| content_id.offered_by(rejoin))
                    })
                    .map(|offer| offer.message_id)
                {
                    Ok(SiblingRecoveryJoinOutcome::AwaitingConfirmation {
                        group_id: expected_grant.group_id.clone(),
                        welcome_id: stored_id,
                        local_state_token: current_token,
                    })
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Decode a stored sibling recovery [`PendingWelcome`]'s synthetic
    /// `TransportMessage` (returned by [`Engine::stored_welcome`]) into the
    /// [`PeeledMessage`] expected by [`Engine::confirm_group_rejoin`] /
    /// [`Engine::confirm_group_rejoin_with_ratchet_tree`].
    ///
    /// Returns `Ok(None)` when `welcome` is not a sibling recovery offer
    /// (callers should unseal ordinary transport offers through the sealer).
    pub fn peel_stored_sibling_recovery_welcome(
        &self,
        welcome: &TransportMessage,
    ) -> Result<Option<PeeledMessage>, EngineError> {
        if welcome.source.0 != SIBLING_RECOVERY_WELCOME_SOURCE {
            return Ok(None);
        }
        let offer = StoredSiblingRecoveryOffer::decode(&welcome.payload)?;
        let sibling_welcome = SiblingWelcome::decode(&offer.welcome)?;
        Ok(Some(PeeledMessage {
            id: welcome.id.clone(),
            group_id: None,
            sender: Some(self.identity.self_id().clone()),
            content: PeeledContent::Welcome {
                bytes: sibling_welcome.welcome,
                created_at: (welcome.timestamp.0 != 0).then_some(welcome.timestamp),
                key_package_event_id: None,
                key_package_ref: None,
                ratchet_tree_reference: sibling_welcome.ratchet_tree,
                pq_welcome: None,
            },
            origin: welcome.clone(),
        }))
    }

    fn welcome_already_installed_for_group(
        &self,
        group_id: &GroupId,
        welcome_id: &MessageId,
        mls_welcome_bytes: &[u8],
    ) -> Result<bool, EngineError> {
        if self
            .storage
            .get_message(welcome_id)
            .ok()
            .is_some_and(|rec| rec.group_id == *group_id && rec.state == MessageState::Processed)
        {
            return Ok(true);
        }
        // Fallback for redelivery under a different carrier id (for example
        // after `sibling_recovery_welcome_send_failed` re-sent the same
        // Welcome): visit `Processed` rows streaming and stop on the first
        // sibling-recovery Welcome carrying the exact same MLS Welcome bytes.
        let mut matched = false;
        self.storage.visit_messages_in_states(
            group_id,
            &[MessageState::Processed],
            EpochId(0),
            &mut |rec| {
                let Ok(StoredMessagePayload::RawTransport(transport)) =
                    StoredMessagePayload::decode(&rec.payload)
                else {
                    return true;
                };
                if transport.source.0 != SIBLING_RECOVERY_WELCOME_SOURCE {
                    return true;
                }
                if let Ok(offer) = StoredSiblingRecoveryOffer::decode(&transport.payload)
                    && let Ok(sw) = SiblingWelcome::decode(&offer.welcome)
                    && sw.welcome.as_slice() == mls_welcome_bytes
                {
                    matched = true;
                    return false;
                }
                true
            },
        )?;
        Ok(matched)
    }

    fn encode_stored_offer(
        &self,
        rw: &SiblingRecoveryWelcome,
        expected_grant: &ExpectedSiblingRecoveryGrant,
    ) -> Result<Vec<u8>, EngineError> {
        StoredSiblingRecoveryOffer {
            version: StoredSiblingRecoveryOffer::VERSION,
            group_id: expected_grant.group_id.clone(),
            request_id: expected_grant.request_id,
            coordinator_slot: expected_grant.coordinator_slot,
            key_package_ref: expected_grant.key_package_ref.clone(),
            local_state_token: expected_grant.local_state_token,
            expires_at: expected_grant.expires_at,
            welcome: rw.welcome.encode()?,
        }
        .encode()
    }

    fn requester_eligible_group(
        &self,
        group_id: &GroupId,
    ) -> Result<(MlsGroup, Group), EngineError> {
        self.ensure_group_live(group_id)?;
        let record = self.live_group_record(group_id)?;
        if record.is_terminal() {
            return Err(EngineError::NotAMember {
                group_id: group_id.clone(),
            });
        }
        let native_unrecoverable = self.epoch_manager.is_unrecoverable(group_id);
        if record.unrecoverable != native_unrecoverable {
            return Err(EngineError::GroupRecoveryUnsettled {
                group_id: group_id.clone(),
            });
        }
        if self.leave_in_progress(group_id)?
            || self.disbanding_in_progress(group_id)?
            || self.reinitializing_in_progress(group_id)?
        {
            return Err(EngineError::GroupRecoveryUnsettled {
                group_id: group_id.clone(),
            });
        }
        if self.new_protocol_profile == ProtocolProfile::Current
            && record.protocol_profile == ProtocolProfile::Legacy
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let mls_group = self.load_mls_group(group_id)?;
        if crate::app_components::group_requires_device_roster(&mls_group)? {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        if !record.unrecoverable
            && (!self
                .epoch_manager
                .state(group_id)
                .is_some_and(|state| state.is_stable())
                || mls_group.pending_commit().is_some()
                || record.epoch != EpochId(mls_group.epoch().as_u64()))
        {
            return Err(EngineError::GroupRecoveryUnsettled {
                group_id: group_id.clone(),
            });
        }
        Ok((mls_group, record))
    }

    fn validate_recovery_welcome_expectation(
        &self,
        rw: &SiblingRecoveryWelcome,
        expected_grant: &ExpectedSiblingRecoveryGrant,
    ) -> Result<(Group, [u8; 32]), EngineError> {
        if rw.welcome.to != rw.to {
            return Err(EngineError::InvalidWelcome);
        }
        if rw.group_id != expected_grant.group_id
            || rw.request_id != expected_grant.request_id
            || rw.welcome.from != expected_grant.coordinator_slot
            || rw.welcome.key_package_ref != expected_grant.key_package_ref
            || expected_grant.expires_at <= self.wall_clock.now().0
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: expected_grant.group_id.clone(),
            });
        }
        let (mls_group, record) = self.requester_eligible_group(&expected_grant.group_id)?;
        let current_token: [u8; 32] =
            Sha256::digest(mls_group.epoch_authenticator().as_slice()).into();
        if current_token != expected_grant.local_state_token {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: expected_grant.group_id.clone(),
            });
        }
        Ok((record, current_token))
    }

    fn build_recovery_welcome_messages(
        &self,
        message_id: &MessageId,
        welcome: &SiblingWelcome,
        encoded_sibling_welcome: Vec<u8>,
        created_at: Option<Timestamp>,
    ) -> (TransportMessage, PeeledMessage) {
        let msg = TransportMessage {
            id: sibling_recovery_welcome_id(message_id),
            payload: encoded_sibling_welcome,
            timestamp: created_at.unwrap_or_default(),
            causal_deps: Vec::new(),
            source: TransportSource(SIBLING_RECOVERY_WELCOME_SOURCE.into()),
            envelope: TransportEnvelope::Welcome {
                recipient: self.identity.self_id().clone(),
            },
        };
        let peeled = PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            sender: Some(self.identity.self_id().clone()),
            content: PeeledContent::Welcome {
                bytes: welcome.welcome.clone(),
                created_at,
                key_package_event_id: None,
                key_package_ref: None,
                ratchet_tree_reference: welcome.ratchet_tree.clone(),
                pq_welcome: None,
            },
            origin: msg.clone(),
        };
        (msg, peeled)
    }
}

/// Durable, versioned summary of confirmed non-`SelfUpdate` local group
/// mutations authored by this device on its current copy of a group.
///
/// Persisted in `cgka_group_local_mutations` independently of
/// `cgka_own_commit_intents` (which prunes past `max_rewind_commits` and
/// excludes same-account device changes and capability toggles). Peer activity
/// never clears this record; only a replacement Welcome install clears it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalConfirmedMutations {
    version: u8,
    #[serde(default)]
    added_members: Vec<MemberId>,
    #[serde(default)]
    removed_members: Vec<MemberId>,
    #[serde(default)]
    added_leaves: Vec<TrackedMutationLeaf>,
    #[serde(default)]
    removed_leaves: Vec<TrackedMutationLeaf>,
    #[serde(default)]
    app_components: BTreeMap<u16, Option<Vec<u8>>>,
    #[serde(default)]
    required_proposals: BTreeSet<u16>,
    #[serde(default)]
    required_extensions: BTreeSet<u16>,
    #[serde(default)]
    required_app_components: BTreeSet<u16>,
    #[serde(default)]
    opaque_mutation: bool,
}

impl LocalConfirmedMutations {
    const VERSION: u8 = 1;

    fn empty() -> Self {
        Self {
            version: Self::VERSION,
            ..Self::default()
        }
    }

    fn is_empty(&self) -> bool {
        !self.opaque_mutation
            && self.added_members.is_empty()
            && self.removed_members.is_empty()
            && self.added_leaves.is_empty()
            && self.removed_leaves.is_empty()
            && self.app_components.is_empty()
            && self.required_proposals.is_empty()
            && self.required_extensions.is_empty()
            && self.required_app_components.is_empty()
    }

    fn encode(&self) -> Result<Vec<u8>, EngineError> {
        serde_json::to_vec(self)
            .map_err(|_| EngineError::Serialize("local confirmed mutations encode failed".into()))
    }

    fn decode(bytes: &[u8]) -> Result<Self, EngineError> {
        let decoded: Self = serde_json::from_slice(bytes)
            .map_err(|_| EngineError::Serialize("invalid local confirmed mutations".into()))?;
        if decoded.version != Self::VERSION {
            return Err(EngineError::Serialize(
                "unsupported local confirmed mutations version".into(),
            ));
        }
        Ok(decoded)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrackedMutationLeaf {
    member_id: MemberId,
    signature_key: Vec<u8>,
    #[serde(default)]
    device_slot: Option<DeviceSlotId>,
}

impl TrackedMutationLeaf {
    fn same_identity(&self, other: &Self) -> bool {
        self.member_id == other.member_id
            && (self.signature_key == other.signature_key
                || (self.device_slot.is_some() && self.device_slot == other.device_slot))
    }
}

/// Pre-merge snapshot captured while a confirmed own commit's `StagedCommit`
/// is still attached, so `record_confirmed_own_mutation_in` can diff the exact
/// membership, leaf, AppDataDictionary, and RequiredCapabilities changes.
pub(crate) struct PreMergeOwnCommitSnapshot {
    before_members: BTreeSet<Vec<u8>>,
    added_leaves: Vec<TrackedMutationLeaf>,
    removed_leaves: Vec<TrackedMutationLeaf>,
    before_app_components: BTreeMap<u16, Vec<u8>>,
    before_required_caps: cgka_traits::capabilities::GroupCapabilities,
}

/// Active local mutations captured from `old` before clearing its OpenMLS
/// state during a usable-copy sibling recovery auto-install, then checked
/// against the authenticated replacement `MlsGroup`.
pub(crate) struct ActiveLocalMutationCheck {
    force_confirmation: bool,
    active_mutations: LocalConfirmedMutations,
}

fn leaf_member_id(leaf: &LeafNode) -> Option<MemberId> {
    BasicCredential::try_from(leaf.credential().clone())
        .ok()
        .map(|cred| MemberId::new(cred.identity().to_vec()))
}

fn resolve_own_leaf_slot(
    leaf: &LeafNode,
    member_id: &MemberId,
    own_account: &MemberId,
    own_device_tag: Option<&crate::device_tag::OwnDeviceTag>,
) -> Option<DeviceSlotId> {
    if member_id != own_account {
        return None;
    }
    let own = own_device_tag?;
    let sig_key = leaf.signature_key().as_slice();
    if let Some((slot, _)) = own
        .roster()
        .devices
        .iter()
        .find(|(_, entry)| entry.tag_signature_key.as_deref() == Some(sig_key))
    {
        return Some(*slot);
    }
    match crate::device_tag::device_tag_claim_for_ciphersuite(
        leaf,
        own.roster(),
        own.tag_ciphersuite(),
    ) {
        DeviceTagClaim::Device(slot) => Some(slot),
        _ => None,
    }
}

fn tracked_leaf_from_node(
    leaf: &LeafNode,
    own_account: &MemberId,
    own_device_tag: Option<&crate::device_tag::OwnDeviceTag>,
) -> Option<TrackedMutationLeaf> {
    let member_id = leaf_member_id(leaf)?;
    let device_slot = resolve_own_leaf_slot(leaf, &member_id, own_account, own_device_tag);
    Some(TrackedMutationLeaf {
        member_id,
        signature_key: leaf.signature_key().as_slice().to_vec(),
        device_slot,
    })
}

fn group_member_ids(mls_group: &MlsGroup) -> BTreeSet<Vec<u8>> {
    mls_group
        .members()
        .filter_map(|member| {
            BasicCredential::try_from(member.credential)
                .ok()
                .map(|cred| cred.identity().to_vec())
        })
        .collect()
}

fn group_tracked_leaves(
    mls_group: &MlsGroup,
    own_account: &MemberId,
    own_device_tag: Option<&crate::device_tag::OwnDeviceTag>,
) -> Vec<TrackedMutationLeaf> {
    mls_group
        .members()
        .filter_map(|member| {
            let leaf = mls_group.public_group().leaf(member.index)?;
            tracked_leaf_from_node(leaf, own_account, own_device_tag)
        })
        .collect()
}

fn group_app_components(mls_group: &MlsGroup) -> BTreeMap<u16, Vec<u8>> {
    let mut out = BTreeMap::new();
    if let Some(dict) = mls_group.extensions().app_data_dictionary() {
        for entry in dict.dictionary().entries() {
            out.insert(entry.id(), entry.data().to_vec());
        }
    }
    out
}

fn push_unique_member(list: &mut Vec<MemberId>, member: MemberId) {
    if !list.contains(&member) {
        list.push(member);
    }
}

fn push_unique_leaf(list: &mut Vec<TrackedMutationLeaf>, leaf: TrackedMutationLeaf) {
    if let Some(existing) = list.iter_mut().find(|item| item.same_identity(&leaf)) {
        *existing = leaf;
    } else {
        list.push(leaf);
    }
}

fn group_contains_tracked_leaf(
    leaves: &[TrackedMutationLeaf],
    target: &TrackedMutationLeaf,
) -> bool {
    leaves.iter().any(|leaf| leaf.same_identity(target))
}

pub(crate) fn capture_pre_merge_own_commit_snapshot(
    mls_group: &MlsGroup,
    staged: &StagedCommit,
    own_account: &MemberId,
    own_device_tag: Option<&crate::device_tag::OwnDeviceTag>,
) -> Result<Option<PreMergeOwnCommitSnapshot>, EngineError> {
    let class = crate::commit_class::classify_staged_commit(
        mls_group,
        staged,
        Some(mls_group.own_leaf_index()),
    )?;
    if class == crate::commit_class::CommitClass::SelfUpdate {
        return Ok(None);
    }
    let before_members = group_member_ids(mls_group);
    let mut added_leaves = Vec::new();
    for add in staged.add_proposals() {
        if let Some(leaf) = tracked_leaf_from_node(
            add.add_proposal().key_package().leaf_node(),
            own_account,
            own_device_tag,
        ) {
            push_unique_leaf(&mut added_leaves, leaf);
        }
    }
    let mut removed_leaves = Vec::new();
    for remove in staged.remove_proposals() {
        if let Some(leaf) = mls_group
            .public_group()
            .leaf(remove.remove_proposal().removed())
            && let Some(tracked) = tracked_leaf_from_node(leaf, own_account, own_device_tag)
        {
            push_unique_leaf(&mut removed_leaves, tracked);
        }
    }
    Ok(Some(PreMergeOwnCommitSnapshot {
        before_members,
        added_leaves,
        removed_leaves,
        before_app_components: group_app_components(mls_group),
        before_required_caps: crate::capability_manager::required_capabilities_from_group(
            mls_group,
        ),
    }))
}

pub(crate) fn record_confirmed_own_mutation_in<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    pre: PreMergeOwnCommitSnapshot,
    post_group: &MlsGroup,
    own_account: &MemberId,
    own_device_tag: Option<&crate::device_tag::OwnDeviceTag>,
) -> Result<(), EngineError> {
    let mut mutations = match storage.group_local_confirmed_mutations(group_id)? {
        Some(bytes) => LocalConfirmedMutations::decode(&bytes).unwrap_or_else(|_| {
            let mut fail_closed = LocalConfirmedMutations::empty();
            fail_closed.opaque_mutation = true;
            fail_closed
        }),
        None => LocalConfirmedMutations::empty(),
    };

    let after_members = group_member_ids(post_group);
    let after_app_components = group_app_components(post_group);
    let after_required_caps =
        crate::capability_manager::required_capabilities_from_group(post_group);
    let _ = (own_account, own_device_tag);
    let mut recorded_any = false;

    // 1. Whole-member additions and removals.
    for member_bytes in after_members.difference(&pre.before_members) {
        let member = MemberId::new(member_bytes.clone());
        mutations.removed_members.retain(|m| m != &member);
        mutations.removed_leaves.retain(|l| l.member_id != member);
        push_unique_member(&mut mutations.added_members, member);
        recorded_any = true;
    }
    for member_bytes in pre.before_members.difference(&after_members) {
        let member = MemberId::new(member_bytes.clone());
        mutations.added_members.retain(|m| m != &member);
        mutations.added_leaves.retain(|l| l.member_id != member);
        mutations.removed_leaves.retain(|l| l.member_id != member);
        push_unique_member(&mut mutations.removed_members, member);
        recorded_any = true;
    }

    // 2. Partial-account leaf additions and removals (e.g. AddOwnAccountDevices,
    // RemoveOwnAccountDevices, RecoverMembers). If the same device slot is both
    // removed and re-added in one commit (leaf replacement / recovery), treat it
    // as an addition rather than a removal.
    for leaf in &pre.added_leaves {
        if pre.before_members.contains(leaf.member_id.as_slice()) {
            mutations.removed_leaves.retain(|l| !l.same_identity(leaf));
            push_unique_leaf(&mut mutations.added_leaves, leaf.clone());
            recorded_any = true;
        }
    }
    for leaf in &pre.removed_leaves {
        let replaced_in_same_commit = pre.added_leaves.iter().any(|added| {
            added.member_id == leaf.member_id
                && leaf.device_slot.is_some()
                && added.device_slot == leaf.device_slot
        });
        if after_members.contains(leaf.member_id.as_slice()) && !replaced_in_same_commit {
            mutations.added_leaves.retain(|l| !l.same_identity(leaf));
            push_unique_leaf(&mut mutations.removed_leaves, leaf.clone());
            recorded_any = true;
        }
    }

    // 3. AppDataDictionary changes (GroupProfile, admins, account-devices,
    // disbanding, and custom AppComponents).
    let all_component_ids: BTreeSet<u16> = pre
        .before_app_components
        .keys()
        .chain(after_app_components.keys())
        .copied()
        .collect();
    for id in all_component_ids {
        let before = pre.before_app_components.get(&id);
        let after = after_app_components.get(&id);
        if before != after {
            mutations.app_components.insert(id, after.cloned());
            recorded_any = true;
        }
    }

    // 4. RequiredCapabilities additions (e.g. EnableAccountDevices / EnableDisbanding).
    for id in after_required_caps
        .proposals
        .difference(&pre.before_required_caps.proposals)
    {
        mutations.required_proposals.insert(*id);
        recorded_any = true;
    }
    for id in after_required_caps
        .extensions
        .difference(&pre.before_required_caps.extensions)
    {
        mutations.required_extensions.insert(*id);
        recorded_any = true;
    }
    for id in after_required_caps
        .app_components
        .ids
        .difference(&pre.before_required_caps.app_components.ids)
    {
        mutations.required_app_components.insert(*id);
        recorded_any = true;
    }

    // Fail-closed safety net for any non-SelfUpdate commit whose effect was not
    // captured above (for example legacy extensions or future proposal types).
    if !recorded_any {
        mutations.opaque_mutation = true;
    }

    let encoded = mutations.encode()?;
    storage.put_group_local_confirmed_mutations(group_id, Some(&encoded))?;
    Ok(())
}

pub(crate) fn capture_active_local_mutations_for_replacement<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    old_group: &MlsGroup,
    own_account: &MemberId,
    own_device_tag: Option<&crate::device_tag::OwnDeviceTag>,
) -> Result<ActiveLocalMutationCheck, EngineError> {
    // 1. Any owed outbound invite Welcome means this copy still holds an
    // undelivered invitation obligation; require explicit confirmation.
    let mut has_owed_invite = false;
    storage.visit_messages_in_states(group_id, &[MessageState::Sent], EpochId(0), &mut |row| {
        if matches!(
            StoredMessagePayload::decode(&row.payload),
            Ok(StoredMessagePayload::OutboundWelcome { .. }
                | StoredMessagePayload::StagedInviteWelcome { .. }
                | StoredMessagePayload::UnsealedWelcome { .. })
        ) {
            has_owed_invite = true;
            return false;
        }
        true
    })?;
    if has_owed_invite {
        return Ok(ActiveLocalMutationCheck {
            force_confirmation: true,
            active_mutations: LocalConfirmedMutations::empty(),
        });
    }

    // 2. Any non-reinvite OwnCommitIntent whose commit is NOT yet Processed
    // (still unconfirmed/re-queued) requires confirmation. Processed commits
    // are verified by effect preservation below so shared pre-fork changes
    // within `max_rewind_commits` still auto-install when preserved.
    for intent in storage.list_own_commit_intents(Some(group_id))? {
        if intent.reinvite.is_some() {
            continue;
        }
        let is_processed = storage
            .get_message(&intent.commit_id)
            .ok()
            .is_some_and(|rec| rec.state == MessageState::Processed);
        if !is_processed {
            return Ok(ActiveLocalMutationCheck {
                force_confirmation: true,
                active_mutations: LocalConfirmedMutations::empty(),
            });
        }
    }

    // 3. Filter durable confirmed local mutations down to those whose effects
    // still hold in the current local `old_group`.
    let Some(raw) = storage.group_local_confirmed_mutations(group_id)? else {
        return Ok(ActiveLocalMutationCheck {
            force_confirmation: false,
            active_mutations: LocalConfirmedMutations::empty(),
        });
    };
    let Ok(mutations) = LocalConfirmedMutations::decode(&raw) else {
        return Ok(ActiveLocalMutationCheck {
            force_confirmation: true,
            active_mutations: LocalConfirmedMutations::empty(),
        });
    };
    if mutations.opaque_mutation {
        return Ok(ActiveLocalMutationCheck {
            force_confirmation: true,
            active_mutations: LocalConfirmedMutations::empty(),
        });
    }

    let old_members = group_member_ids(old_group);
    let old_leaves = group_tracked_leaves(old_group, own_account, own_device_tag);
    let old_components = group_app_components(old_group);
    let old_caps = crate::capability_manager::required_capabilities_from_group(old_group);

    let mut active = LocalConfirmedMutations::empty();
    for member in mutations.added_members {
        if old_members.contains(member.as_slice()) {
            active.added_members.push(member);
        }
    }
    for member in mutations.removed_members {
        if !old_members.contains(member.as_slice()) {
            active.removed_members.push(member);
        }
    }
    for leaf in mutations.added_leaves {
        if group_contains_tracked_leaf(&old_leaves, &leaf) {
            active.added_leaves.push(leaf);
        }
    }
    for leaf in mutations.removed_leaves {
        if !group_contains_tracked_leaf(&old_leaves, &leaf) {
            active.removed_leaves.push(leaf);
        }
    }
    for (id, expected) in mutations.app_components {
        if old_components.get(&id).cloned() == expected {
            active.app_components.insert(id, expected);
        }
    }
    for id in mutations.required_proposals {
        if old_caps.proposals.contains(&id) {
            active.required_proposals.insert(id);
        }
    }
    for id in mutations.required_extensions {
        if old_caps.extensions.contains(&id) {
            active.required_extensions.insert(id);
        }
    }
    for id in mutations.required_app_components {
        if old_caps.app_components.ids.contains(&id) {
            active.required_app_components.insert(id);
        }
    }

    Ok(ActiveLocalMutationCheck {
        force_confirmation: false,
        active_mutations: active,
    })
}

pub(crate) fn active_local_mutations_survive_replacement(
    check: &ActiveLocalMutationCheck,
    replacement_group: &MlsGroup,
    own_account: &MemberId,
    own_device_tag: Option<&crate::device_tag::OwnDeviceTag>,
) -> bool {
    if check.force_confirmation {
        return false;
    }
    let active = &check.active_mutations;
    if active.is_empty() {
        return true;
    }

    let rep_members = group_member_ids(replacement_group);
    if active
        .added_members
        .iter()
        .any(|member| !rep_members.contains(member.as_slice()))
    {
        return false;
    }
    if active
        .removed_members
        .iter()
        .any(|member| rep_members.contains(member.as_slice()))
    {
        return false;
    }

    if !active.added_leaves.is_empty() || !active.removed_leaves.is_empty() {
        // If any active leaf mutation relies on a device slot (e.g. a
        // `RemoveOwnAccountDevices` that must still be detected across leaf
        // key rotation) and the device-group tag context is unavailable, fail
        // closed to `AwaitingConfirmation` rather than silently skipping slot
        // verification.
        if own_device_tag.is_none()
            && (active.added_leaves.iter().any(|l| l.device_slot.is_some())
                || active
                    .removed_leaves
                    .iter()
                    .any(|l| l.device_slot.is_some()))
        {
            return false;
        }
        let rep_leaves = group_tracked_leaves(replacement_group, own_account, own_device_tag);
        if active
            .added_leaves
            .iter()
            .any(|leaf| !group_contains_tracked_leaf(&rep_leaves, leaf))
        {
            return false;
        }
        if active
            .removed_leaves
            .iter()
            .any(|leaf| group_contains_tracked_leaf(&rep_leaves, leaf))
        {
            return false;
        }
    }

    if !active.app_components.is_empty() {
        let rep_components = group_app_components(replacement_group);
        for (id, expected) in &active.app_components {
            if rep_components.get(id) != expected.as_ref() {
                return false;
            }
        }
    }

    if !active.required_proposals.is_empty()
        || !active.required_extensions.is_empty()
        || !active.required_app_components.is_empty()
    {
        let rep_caps =
            crate::capability_manager::required_capabilities_from_group(replacement_group);
        if !active.required_proposals.is_subset(&rep_caps.proposals)
            || !active.required_extensions.is_subset(&rep_caps.extensions)
            || !active
                .required_app_components
                .is_subset(&rep_caps.app_components.ids)
        {
            return false;
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::engine::ForwardedInvitation;
    use cgka_traits::ratchet_tree_reference::{RatchetTreeLocator, RatchetTreeReference};

    fn sample_source() -> GroupRecoverySource {
        GroupRecoverySource {
            epoch: EpochId(9),
            epoch_authenticator_hash: [0x11; 32],
            leaf_index: 2,
            leaf_hash: [0x22; 32],
            device_key_hash: [0x33; 32],
            coordinator_key_hash: [0x44; 32],
        }
    }

    fn sample_mls_welcome_bytes() -> Vec<u8> {
        use openmls::prelude::{
            BasicCredential, Capabilities, CredentialType, CredentialWithKey,
            KeyPackage as MlsKeyPackage, MlsGroup, MlsGroupCreateConfig,
        };
        use openmls_basic_credential::SignatureKeyPair;
        use openmls_rust_crypto::OpenMlsRustCrypto;

        let provider = OpenMlsRustCrypto::default();
        let suite = crate::engine::DEFAULT_CIPHERSUITE;
        let creator_signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        let caps = Capabilities::new(
            None,
            Some(&[suite]),
            None,
            None,
            Some(&[CredentialType::Basic]),
        );
        let group_cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(suite)
            .capabilities(caps.clone())
            .wire_format_policy(crate::wire_format::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut group = MlsGroup::new(
            &provider,
            &creator_signer,
            &group_cfg,
            CredentialWithKey {
                credential: BasicCredential::new(vec![0x01; 32]).into(),
                signature_key: creator_signer.public().into(),
            },
        )
        .unwrap();
        let member_signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
        let member_kp = MlsKeyPackage::builder()
            .leaf_node_capabilities(caps)
            .build(
                suite,
                &provider,
                &member_signer,
                CredentialWithKey {
                    credential: BasicCredential::new(vec![0x02; 32]).into(),
                    signature_key: member_signer.public().into(),
                },
            )
            .unwrap();
        let (_, welcome_out, _) = group
            .add_members(
                &provider,
                &creator_signer,
                &[member_kp.key_package().clone()],
            )
            .unwrap();
        welcome_out.tls_serialize_detached().unwrap()
    }

    #[test]
    fn sibling_recovery_codec_round_trips_all_four_messages() {
        let gid = GroupId::new(vec![0xaa; 16]);
        let req_id = [0xbb; 32];
        let to_slot = [0xcc; 32];
        let from_slot = [0xdd; 32];

        let probe = SiblingRecoveryMessage::Probe(SiblingRecoveryProbe {
            group_id: gid.clone(),
            request_id: req_id,
            expires_at: 1_800_000_000,
            epoch: EpochId(5),
            epoch_authenticator_hash: [0x12; 32],
            device_key_hash: [0x34; 32],
            recent_own_message_ids: vec![[0x56; 32], [0x78; 32]],
            recent_own_message_ids_truncated: false,
            unrecoverable: true,
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&probe.encode().unwrap()).unwrap(),
            probe
        );

        let resp = SiblingRecoveryMessage::ProbeResponse(SiblingRecoveryProbeResponse {
            group_id: gid.clone(),
            request_id: req_id,
            expires_at: 1_800_000_060,
            source: sample_source(),
            already_converged: false,
            corroborated_by_other_account: true,
            local_history_floor_epoch: EpochId(2),
            local_history_floor_timestamp: 1_799_000_000,
            missing_own_message_ids: vec![[0x56; 32]],
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&resp.encode().unwrap()).unwrap(),
            resp
        );

        let grant = SiblingRecoveryMessage::Grant(SiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            expires_at: 1_800_000_120,
            to: to_slot,
            source: sample_source(),
            key_package: KeyPackage::new(vec![1, 2, 3, 4])
                .with_protocol_profile(ProtocolProfile::Current),
            device_signature: vec![0x9a; 64],
            requester_unrecoverable: true,
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&grant.encode().unwrap()).unwrap(),
            grant
        );

        // Both inline SiblingWelcome and SiblingWelcomeV4 (Blossom ratchet-tree ref)
        // round-trip verbatim inside RecoveryWelcome.
        let welcome_bytes = sample_mls_welcome_bytes();
        let inline_rw = SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
            group_id: gid.clone(),
            request_id: req_id,
            to: to_slot,
            welcome: SiblingWelcome {
                from: from_slot,
                to: to_slot,
                invitation_generation: None,
                forwarded: ForwardedInvitation::default(),
                key_package_ref: vec![0x42; 32],
                welcome: welcome_bytes.clone(),
                relays: vec!["wss://relay.example".into()],
                ratchet_tree: None,
            },
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&inline_rw.encode().unwrap()).unwrap(),
            inline_rw
        );

        let v4_rw = SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
            group_id: gid,
            request_id: req_id,
            to: to_slot,
            welcome: SiblingWelcome {
                from: from_slot,
                to: to_slot,
                invitation_generation: None,
                forwarded: ForwardedInvitation::default(),
                key_package_ref: vec![0x42; 32],
                welcome: welcome_bytes,
                relays: vec!["wss://relay.example".into()],
                ratchet_tree: Some(RatchetTreeReference {
                    version: 1,
                    blob_sha256: [0xee; 32],
                    blob_size: 4096,
                    available_until: 1_800_100_000,
                    locators: vec![RatchetTreeLocator {
                        kind: "blossom-v1".into(),
                        value: "https://blossom.example/blob".into(),
                    }],
                }),
            },
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&v4_rw.encode().unwrap()).unwrap(),
            v4_rw
        );
    }

    #[test]
    fn sibling_recovery_codec_rejects_malformed_oversized_and_unknown_fields() {
        let gid = GroupId::new(vec![0xaa; 16]);
        let probe = SiblingRecoveryMessage::Probe(SiblingRecoveryProbe {
            group_id: gid.clone(),
            request_id: [0xbb; 32],
            expires_at: 100,
            epoch: EpochId(1),
            epoch_authenticator_hash: [0x11; 32],
            device_key_hash: [0x22; 32],
            recent_own_message_ids: vec![[0x33; 32]; MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES],
            recent_own_message_ids_truncated: true,
            unrecoverable: false,
        });
        let encoded = probe.encode().unwrap();
        assert_eq!(SiblingRecoveryMessage::decode(&encoded).unwrap(), probe);

        // Unknown field rejected
        let unknown = encoded.replacen('}', r#","extra":1}"#, 1);
        assert!(SiblingRecoveryMessage::decode(&unknown).is_err());

        // Duplicate field rejected
        let duplicate = encoded.replacen(
            r#""expires_at":100"#,
            r#""expires_at":100,"expires_at":100"#,
            1,
        );
        assert!(SiblingRecoveryMessage::decode(&duplicate).is_err());

        // Uppercase hex rejected
        let upper = encoded.replace("aa", "AA");
        assert!(SiblingRecoveryMessage::decode(&upper).is_err());

        // Zero expires_at rejected
        let zero_exp = encoded.replace(r#""expires_at":100"#, r#""expires_at":0"#);
        assert!(SiblingRecoveryMessage::decode(&zero_exp).is_err());

        // Oversized body rejected
        let mut huge = encoded.clone();
        huge.push_str(&" ".repeat(MAX_SIBLING_RECOVERY_BODY_BYTES));
        assert!(SiblingRecoveryMessage::decode(&huge).is_err());

        // 65 recent_own_message_ids rejected on both encode and decode
        let too_many = SiblingRecoveryMessage::Probe(SiblingRecoveryProbe {
            group_id: gid.clone(),
            request_id: [0xbb; 32],
            expires_at: 100,
            epoch: EpochId(1),
            epoch_authenticator_hash: [0x11; 32],
            device_key_hash: [0x22; 32],
            recent_own_message_ids: vec![[0x33; 32]; MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES + 1],
            recent_own_message_ids_truncated: true,
            unrecoverable: false,
        });
        assert!(too_many.encode().is_err());

        // Mismatched RecoveryWelcome.to vs inner SiblingWelcome.to rejected
        let mismatched_rw = SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
            group_id: gid,
            request_id: [0xbb; 32],
            to: [0xcc; 32],
            welcome: SiblingWelcome {
                from: [0xdd; 32],
                to: [0xee; 32],
                invitation_generation: None,
                forwarded: ForwardedInvitation::default(),
                key_package_ref: vec![0x42; 32],
                welcome: sample_mls_welcome_bytes(),
                relays: vec!["wss://relay.example".into()],
                ratchet_tree: None,
            },
        });
        assert!(mismatched_rw.encode().is_err());
    }
}

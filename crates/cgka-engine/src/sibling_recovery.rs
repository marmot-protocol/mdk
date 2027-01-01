//! Trusted device-group sibling chat recovery (`kind 479`, `marmot-protocol/mdk#5252`,
//! `marmot-protocol/marmot#574`).
//!
//! Enables a silently forked, stalled, or `Unrecoverable` linked device to
//! broadcast a `probe` inside the trusted device group, collect `offer`s from
//! healthy siblings, sign a single-use replacement `grant` over canonical
//! [`sibling_recovery_grant_tbs`] with its existing chat leaf signing key for
//! one fresh single-use private `KeyPackage` (retaining OR rotating the leaf
//! signing key), stage one atomic `Remove+Add` Commit resolved by exact active
//! signer hash on the coordinator's current settled epoch, and install the
//! resulting `recovery_welcome` after full tentative Welcome validation —
//! while keeping ordinary `kind 461` sibling Welcomes 100% D72-locked.

use crate::engine::Engine;
pub use crate::group_lifecycle::SIBLING_RECOVERY_WELCOME_SOURCE;
use crate::group_lifecycle::{RatchetTreeFetchInspection, WelcomeRoute};
use crate::key_package::{key_package_device_tag_claim, key_package_ref};
use crate::own_account_devices::{
    OwedSiblingWelcome, SiblingWelcomeOriginState, SiblingWelcomeResendOutcome,
};
use crate::private_key_packages::private_storage;
use crate::reinit::{decode_base64_standard, encode_base64_standard};
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, DeviceRosterV1,
    DeviceSlotId, DeviceStatusV1, DeviceTagClaim, valid_sibling_welcome_relays,
};
use cgka_traits::engine::KeyPackage;
use cgka_traits::error::EngineError;
use cgka_traits::group::{Group, ProtocolProfile};
use cgka_traits::group_recovery::MAX_GROUP_RECOVERY_SIGNATURE_BYTES;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::message::{MessageState, SiblingWelcomeOrigin, StoredMessagePayload};
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeMode, RatchetTreeLocator, RatchetTreeReference,
};
pub use cgka_traits::sibling_recovery::{
    ActiveSiblingRecoveryGrant, ExpectedSiblingRecoveryGrant, KIND_SIBLING_RECOVERY,
    MAX_RETAINED_SIBLING_RECOVERY_SUPERSEDED_PAIRS, MAX_SIBLING_RECOVERY_BODY_BYTES,
    MAX_SIBLING_RECOVERY_CONTROL_BODY_BYTES, MAX_SIBLING_RECOVERY_GROUP_ID_BYTES,
    MAX_SIBLING_RECOVERY_JSON_INTEGER, MAX_SIBLING_RECOVERY_KEY_PACKAGE_BYTES,
    MAX_SIBLING_RECOVERY_KEY_PACKAGE_LIFETIME_SECS, RetainedSiblingRecoveryPair,
    SIBLING_RECOVERY_GRANT_TBS_DOMAIN, SIBLING_RECOVERY_KEY_PACKAGE_MIN_MARGIN_SECS,
    SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS, SIBLING_RECOVERY_MAX_SEND_TTL_SECS,
    SIBLING_RECOVERY_WIRE_VERSION, SiblingRecoveryGrantOptions, SiblingRecoveryIneligibleReason,
    SiblingRecoveryJoinOutcome, SiblingRecoveryProbeEvaluation, SiblingRecoveryStageOutcome,
    sibling_recovery_grant_tbs,
};
use cgka_traits::storage::{
    DisbandFailureReason, DisbandRequestStatus, IssuedPrivateKeyPackage, OpenMlsContentFilter,
    PrivateKeyPackageKind, ROSTER_TAG_KEY_RETENTION_SECS, SiblingRecoveryGrantStorage,
    StorageError, StorageProvider,
};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::types::{EpochId, GroupId, MessageId};
use openmls::extensions::Extensions;
use openmls::group::MlsGroup;
use openmls::prelude::{ContentType, Lifetime, MlsMessageBodyIn, MlsMessageIn, Sender};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer as _;
use openmls_traits::types::Ciphersuite;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use tls_codec::{Deserialize as _, Serialize as _};

/// Maximum unexpired `kind 479` sibling recovery KeyPackages retained per
/// `(group_id, coordinator_slot)`.
pub const MAX_RETAINED_SIBLING_RECOVERY_KPS_PER_GROUP_SLOT: usize = 4;

/// Maximum total unexpired `kind 479` sibling recovery KeyPackages retained
/// across all groups and coordinator slots on one device.
pub const MAX_RETAINED_SIBLING_RECOVERY_KPS: usize = 32;

/// Recommended forward lifetime (30 days) for a freshly issued `kind 479`
/// sibling recovery KeyPackage (`features/sibling-recovery.md`).
const SIBLING_RECOVERY_KP_RECOMMENDED_LIFETIME_SECS: u64 = 30 * 24 * 60 * 60;
const SIBLING_RECOVERY_KP_BACKDATE_MARGIN_SECS: u64 = 60 * 60;

/// Internal staging metadata passed from [`Engine::stage_sibling_recovery_grant`]
/// into [`Engine::do_send_member_adds`] so the recovery Commit validates under
/// strict `#574` rules and persists `StagedSiblingRecoveryWelcome` directly.
pub(crate) struct SiblingRecoveryWelcomeStaging {
    pub(crate) request_id: [u8; 32],
    pub(crate) from: DeviceSlotId,
    pub(crate) to: DeviceSlotId,
    pub(crate) relays: Vec<String>,
    pub(crate) corroborated_by_other_account: bool,
    pub(crate) resolved_leaf_index: u32,
    pub(crate) grant: SiblingRecoveryGrant,
    pub(crate) roster: DeviceRosterV1,
    pub(crate) tag_ciphersuite: Ciphersuite,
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
/// when a `kind 479` `recovery_welcome` lands in `AwaitingConfirmation`.
///
/// Bumped to `VERSION = 3` for `marmot#574` Wave 2A to separate
/// `grant_expires_at` from `kp_not_after` (Welcome install eligibility) and
/// carry `offer_corroborated`, so any older stored offers decode cleanly as
/// invalid and are retired on reopen without panicking or quarantining.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredSiblingRecoveryOffer {
    pub(crate) version: u8,
    pub(crate) group_id: GroupId,
    pub(crate) request_id: [u8; 32],
    pub(crate) coordinator_slot: DeviceSlotId,
    pub(crate) coordinator_key_hash: [u8; 32],
    pub(crate) old_device_key_hash: [u8; 32],
    pub(crate) key_package_ref: Vec<u8>,
    pub(crate) local_state_token: [u8; 32],
    pub(crate) grant_expires_at: u64,
    pub(crate) kp_not_after: u64,
    pub(crate) offer_corroborated: bool,
    pub(crate) corroborated_by_other_account: bool,
    pub(crate) welcome: Vec<u8>,
    pub(crate) ratchet_tree: Option<RatchetTreeReference>,
    /// Durable device-group carrier message id (present when the carrying
    /// `kind 479` message exists in `cgka_messages`), checked on reopen and
    /// confirmation so a carrier withdrawn before app cleanup ran cannot be
    /// surfaced or confirmed while valid resends still work.
    #[serde(default)]
    pub(crate) carrier_message_id: Option<MessageId>,
}

impl StoredSiblingRecoveryOffer {
    pub(crate) const VERSION: u8 = 3;

    pub(crate) fn encode(&self) -> Result<Vec<u8>, EngineError> {
        serde_json::to_vec(self).map_err(|_| {
            EngineError::Serialize("stored sibling recovery offer encode failed".into())
        })
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, EngineError> {
        let offer: Self = serde_json::from_slice(bytes)
            .map_err(|_| EngineError::Serialize("invalid stored sibling recovery offer".into()))?;
        if offer.version != Self::VERSION || offer.kp_not_after == 0 {
            return Err(EngineError::Serialize(
                "invalid stored sibling recovery offer version or expiry".into(),
            ));
        }
        if let Some(reference) = &offer.ratchet_tree {
            reference
                .validate()
                .map_err(|_| EngineError::Serialize("invalid stored ratchet_tree ref".into()))?;
        }
        Ok(offer)
    }
}

/// Evidence captured from the selected Commit that removed the local leaf,
/// used to classify Commit-first delivery as covered by the active grant,
/// covered by a carried-forward superseded public pair, or unrelated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SelfRemovalCommitEvidence {
    /// `Some((committer_sig_key_hash, added_kp_ref))` iff the Commit carried
    /// by value exactly two proposals — one `Remove(own_leaf)` and one
    /// `Add(kp)` — authored by another leaf of this same account whose
    /// `UpdatePath` (if present) preserved its signature key.
    pub(crate) atomic_replacement: Option<([u8; 32], Vec<u8>)>,
    /// `SHA-256` of `epoch_authenticator` on the Commit's immediate parent state.
    pub(crate) parent_epoch_authenticator_hash: [u8; 32],
}

/// Classification of a local-leaf removal against any active sibling recovery
/// grant (`marmot#574` Commit-first delivery).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SiblingRecoveryRemovalDisposition {
    /// Removal matched the active grant or a carried-forward retained pair:
    /// keep `active_grant`, its private keys, and any active `Disbanding` /
    /// `Leaving` gates across restarts and `grant.expires_at`.
    Covered,
    /// Unrelated removal (or no active grant / expired grant): discard any
    /// active grant and unused private recovery keys, and proceed with normal
    /// terminal removal cleanup.
    Unrelated,
}

pub(crate) fn grant_storage<S: StorageProvider>(
    storage: &S,
) -> Result<&dyn SiblingRecoveryGrantStorage, EngineError> {
    storage
        .sibling_recovery_grant_storage()
        .ok_or_else(|| EngineError::Backend("sibling recovery grant storage is unavailable".into()))
}

/// Non-null `(epoch, epoch_authenticator_hash)` pair carried by a `probe` from
/// a usable (`Stable`) local copy. Absent (`None`) for an `Unrecoverable` copy,
/// making mismatched null pairs unrepresentable in Rust.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiblingRecoveryProbeTip {
    pub epoch: EpochId,
    pub epoch_authenticator_hash: [u8; 32],
}

/// Read-only `probe` broadcast by a stuck or `Unrecoverable` sibling inside
/// the trusted device group (`marmot#574` v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryProbe {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    pub expires_at: u64,
    pub old_device_key_hash: [u8; 32],
    /// `Some` for a usable (`Stable`) copy; `None` (`epoch: null`,
    /// `epoch_authenticator_hash: null` on the wire) for an `Unrecoverable` copy.
    pub tip: Option<SiblingRecoveryProbeTip>,
}

/// Healthy sibling's `offer` in reply to a [`SiblingRecoveryProbe`]
/// (`marmot#574` v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryOffer {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    pub to: DeviceSlotId,
    pub expires_at: u64,
    pub epoch: EpochId,
    pub epoch_authenticator_hash: [u8; 32],
    pub already_converged: bool,
    pub corroborated_by_other_account: bool,
    pub coordinator_key_hash: [u8; 32],
}

/// Self-signed replacement authorization (`grant`) sent by the requester to one
/// chosen coordinator slot, signed over [`sibling_recovery_grant_tbs`]
/// (`marmot#574` v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryGrant {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    pub to: DeviceSlotId,
    pub expires_at: u64,
    pub old_device_key_hash: [u8; 32],
    pub coordinator_key_hash: [u8; 32],
    /// Exact decoded `MLSMessage` (`wire_format = mls_key_package`) bytes
    /// (`1..=32,768`).
    pub key_package: Vec<u8>,
    /// Raw signature bytes produced by the requester's existing chat leaf
    /// signing key over [`sibling_recovery_grant_tbs`].
    pub device_signature: Vec<u8>,
}

/// Replacement Welcome (`recovery_welcome`) emitted by the chosen coordinator
/// after its atomic `Remove+Add` Commit confirms (`marmot#574` v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryWelcome {
    pub group_id: GroupId,
    pub request_id: [u8; 32],
    pub to: DeviceSlotId,
    /// `KeyPackageRef` of `grant.key_package` (`32` bytes for `0x0001`, `48`
    /// bytes for `0x0020`).
    pub key_package_ref: Vec<u8>,
    /// Coordinator's corroboration check re-evaluated against the replacement
    /// Commit's actual parent canonical branch.
    pub corroborated_by_other_account: bool,
    /// Exact `MLSMessage` (`wire_format = mls_welcome`) bytes.
    pub welcome: Vec<u8>,
    /// `1..=16` unique validated transport relay URLs in order.
    pub relays: Vec<String>,
    /// `None` when `welcome` carries the ratchet tree inline; `Some` for an
    /// out-of-band ratchet-tree reference (`features/ratchet-tree-reference.md`).
    pub ratchet_tree: Option<RatchetTreeReference>,
}

/// Four-message `kind 479` sibling recovery protocol envelope carried inside
/// the trusted device group (`marmot#574` v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiblingRecoveryMessage {
    Probe(SiblingRecoveryProbe),
    Offer(SiblingRecoveryOffer),
    Grant(SiblingRecoveryGrant),
    RecoveryWelcome(SiblingRecoveryWelcome),
}

// ── Strict JSON pre-validator & v1 wire structs ─────────────────────────────

const MAX_JSON_NESTING_DEPTH: usize = 8;

/// Strictly validate UTF-8 JSON syntax for `kind 479` BEFORE deserialization:
/// - top-level value must be a JSON object with no trailing content;
/// - every object at every nesting depth must have unique decoded member names
///   (catching both literal and `\uXXXX`-escaped duplicates);
/// - every JSON number must be a canonical non-negative integer (`0` or
///   `[1-9][0-9]*`, no `-`, `.`, `e`/`E`, or leading zero) within
///   `0..=9_007_199_254_740_991` (`MAX_SIBLING_RECOVERY_JSON_INTEGER`);
/// - nesting depth is bounded to prevent stack exhaustion.
fn validate_strict_sibling_recovery_json(input: &str) -> Result<(), EngineError> {
    struct Scanner<'a> {
        src: &'a str,
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> Scanner<'a> {
        fn err() -> EngineError {
            EngineError::Serialize("invalid sibling recovery JSON".into())
        }

        fn skip_ws(&mut self) {
            while let Some(&b) = self.bytes.get(self.pos) {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn parse_string_slice(&mut self) -> Result<&'a str, EngineError> {
            if self.peek() != Some(b'"') {
                return Err(Self::err());
            }
            let start = self.pos;
            self.pos += 1;
            while let Some(&b) = self.bytes.get(self.pos) {
                match b {
                    b'"' => {
                        self.pos += 1;
                        return Ok(&self.src[start..self.pos]);
                    }
                    b'\\' => {
                        self.pos += 1;
                        let Some(&esc) = self.bytes.get(self.pos) else {
                            return Err(Self::err());
                        };
                        match esc {
                            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                                self.pos += 1;
                            }
                            b'u' => {
                                self.pos += 1;
                                for _ in 0..4 {
                                    let Some(&h) = self.bytes.get(self.pos) else {
                                        return Err(Self::err());
                                    };
                                    if !h.is_ascii_hexdigit() {
                                        return Err(Self::err());
                                    }
                                    self.pos += 1;
                                }
                            }
                            _ => return Err(Self::err()),
                        }
                    }
                    0x00..=0x1F => return Err(Self::err()),
                    _ => self.pos += 1,
                }
            }
            Err(Self::err())
        }

        fn parse_canonical_integer(&mut self) -> Result<(), EngineError> {
            let start = self.pos;
            let Some(&first) = self.bytes.get(self.pos) else {
                return Err(Self::err());
            };
            match first {
                b'0' => {
                    self.pos += 1;
                    // Reject leading zeros (`01`), floats (`0.0`), exponents (`0e0`).
                    if matches!(self.peek(), Some(b'0'..=b'9' | b'.' | b'e' | b'E')) {
                        return Err(Self::err());
                    }
                }
                b'1'..=b'9' => {
                    self.pos += 1;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                    // Reject floats (`1.0`) and exponents (`1e2`, `1E2`).
                    if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
                        return Err(Self::err());
                    }
                }
                // Reject negative numbers (`-0`, `-1`), `+`, etc.
                _ => return Err(Self::err()),
            }
            let num: u64 = self.src[start..self.pos].parse().map_err(|_| Self::err())?;
            if num > MAX_SIBLING_RECOVERY_JSON_INTEGER {
                return Err(Self::err());
            }
            Ok(())
        }

        fn parse_literal(&mut self, lit: &[u8]) -> Result<(), EngineError> {
            if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
                self.pos += lit.len();
                Ok(())
            } else {
                Err(Self::err())
            }
        }

        fn parse_object(&mut self, depth: usize) -> Result<(), EngineError> {
            if depth > MAX_JSON_NESTING_DEPTH || self.peek() != Some(b'{') {
                return Err(Self::err());
            }
            self.pos += 1;
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(());
            }
            let mut seen_keys = HashSet::new();
            loop {
                self.skip_ws();
                let raw_key = self.parse_string_slice()?;
                let decoded_key: String = serde_json::from_str(raw_key).map_err(|_| Self::err())?;
                if !seen_keys.insert(decoded_key) {
                    return Err(Self::err());
                }
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err(Self::err());
                }
                self.pos += 1;
                self.parse_value(depth + 1)?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => {
                        self.pos += 1;
                        return Ok(());
                    }
                    _ => return Err(Self::err()),
                }
            }
        }

        fn parse_array(&mut self, depth: usize) -> Result<(), EngineError> {
            if depth > MAX_JSON_NESTING_DEPTH || self.peek() != Some(b'[') {
                return Err(Self::err());
            }
            self.pos += 1;
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(());
            }
            loop {
                self.parse_value(depth + 1)?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => {
                        self.pos += 1;
                        return Ok(());
                    }
                    _ => return Err(Self::err()),
                }
            }
        }

        fn parse_value(&mut self, depth: usize) -> Result<(), EngineError> {
            self.skip_ws();
            match self.peek() {
                Some(b'{') => self.parse_object(depth),
                Some(b'[') => self.parse_array(depth),
                Some(b'"') => {
                    let raw = self.parse_string_slice()?;
                    // Ensure valid JSON string escapes (e.g. no unpaired surrogates).
                    let _: String = serde_json::from_str(raw).map_err(|_| Self::err())?;
                    Ok(())
                }
                Some(b't') => self.parse_literal(b"true"),
                Some(b'f') => self.parse_literal(b"false"),
                Some(b'n') => self.parse_literal(b"null"),
                Some(b'0'..=b'9') => self.parse_canonical_integer(),
                _ => Err(Self::err()),
            }
        }
    }

    let mut scanner = Scanner {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
    };
    scanner.skip_ws();
    scanner.parse_object(0)?;
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        return Err(Scanner::err());
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProbe {
    v: u64,
    #[serde(rename = "type")]
    msg_type: String,
    group_id: String,
    request_id: String,
    expires_at: u64,
    old_device_key_hash: String,
    epoch: Option<u64>,
    epoch_authenticator_hash: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireOffer {
    v: u64,
    #[serde(rename = "type")]
    msg_type: String,
    group_id: String,
    request_id: String,
    to: String,
    expires_at: u64,
    epoch: u64,
    epoch_authenticator_hash: String,
    already_converged: bool,
    corroborated_by_other_account: bool,
    coordinator_key_hash: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireGrant {
    v: u64,
    #[serde(rename = "type")]
    msg_type: String,
    group_id: String,
    request_id: String,
    to: String,
    expires_at: u64,
    old_device_key_hash: String,
    coordinator_key_hash: String,
    key_package: String,
    device_signature: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRatchetTreeLocator {
    kind: String,
    value: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRatchetTreeReference {
    version: u8,
    blob_sha256: String,
    blob_size: u32,
    available_until: u64,
    locators: Vec<WireRatchetTreeLocator>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRecoveryWelcome {
    v: u64,
    #[serde(rename = "type")]
    msg_type: String,
    group_id: String,
    request_id: String,
    to: String,
    key_package_ref: String,
    corroborated_by_other_account: bool,
    welcome: String,
    relays: Vec<String>,
    ratchet_tree: Option<WireRatchetTreeReference>,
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
        || s.len() > MAX_SIBLING_RECOVERY_GROUP_ID_BYTES * 2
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
    if bytes.is_empty() || bytes.len() > MAX_SIBLING_RECOVERY_GROUP_ID_BYTES {
        return Err(EngineError::Serialize(
            "invalid sibling recovery group_id length".into(),
        ));
    }
    Ok(hex::encode(bytes))
}

fn validate_json_int(value: u64, field: &str) -> Result<u64, EngineError> {
    if value > MAX_SIBLING_RECOVERY_JSON_INTEGER {
        return Err(EngineError::Serialize(format!(
            "sibling recovery {field} exceeds canonical JSON integer bound"
        )));
    }
    Ok(value)
}

fn validate_mls_key_package_wire(bytes: &[u8]) -> Result<(), EngineError> {
    if bytes.is_empty() || bytes.len() > MAX_SIBLING_RECOVERY_KEY_PACKAGE_BYTES {
        return Err(EngineError::Serialize(
            "sibling recovery grant key_package exceeds bounds".into(),
        ));
    }
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| {
        EngineError::Serialize("sibling recovery grant key_package is not an MLSMessage".into())
    })?;
    if !matches!(msg.extract(), MlsMessageBodyIn::KeyPackage(_)) {
        return Err(EngineError::Serialize(
            "sibling recovery grant key_package must be wire_format mls_key_package".into(),
        ));
    }
    Ok(())
}

/// Validate `welcome` as an exact `MLSMessage(mls_welcome)` and check
/// `key_package_ref` length against its ciphersuite's hash length (`32` bytes
/// for `0x0001`, `48` bytes for `0x0020`), plus single-recipient
/// `EncryptedGroupSecrets` when `has_external_ratchet_tree` is true.
fn validate_recovery_welcome_wire(
    welcome_bytes: &[u8],
    key_package_ref: &[u8],
    has_external_ratchet_tree: bool,
) -> Result<(), EngineError> {
    let msg = MlsMessageIn::tls_deserialize_exact(welcome_bytes).map_err(|_| {
        EngineError::Serialize("sibling recovery welcome is not an MLSMessage".into())
    })?;
    let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else {
        return Err(EngineError::Serialize(
            "sibling recovery welcome must be wire_format mls_welcome".into(),
        ));
    };
    let expected_ref_len = welcome.ciphersuite().hash_length();
    if key_package_ref.len() != expected_ref_len {
        return Err(EngineError::Serialize(
            "sibling recovery key_package_ref length does not match welcome ciphersuite".into(),
        ));
    }
    if has_external_ratchet_tree {
        let secrets = welcome.secrets();
        if secrets.len() != 1 || secrets[0].new_member().as_slice() != key_package_ref {
            return Err(EngineError::Serialize(
                "external-tree recovery_welcome must carry only the target EncryptedGroupSecrets"
                    .into(),
            ));
        }
    }
    Ok(())
}

impl TryFrom<&RatchetTreeReference> for WireRatchetTreeReference {
    type Error = EngineError;

    fn try_from(reference: &RatchetTreeReference) -> Result<Self, Self::Error> {
        reference
            .validate()
            .map_err(|err| EngineError::Serialize(err.into()))?;
        validate_json_int(reference.available_until, "ratchet_tree.available_until")?;
        Ok(Self {
            version: reference.version,
            blob_sha256: hex::encode(reference.blob_sha256),
            blob_size: reference.blob_size,
            available_until: reference.available_until,
            locators: reference
                .locators
                .iter()
                .map(|loc| WireRatchetTreeLocator {
                    kind: loc.kind.clone(),
                    value: loc.value.clone(),
                })
                .collect(),
        })
    }
}

impl TryFrom<WireRatchetTreeReference> for RatchetTreeReference {
    type Error = EngineError;

    fn try_from(wire: WireRatchetTreeReference) -> Result<Self, Self::Error> {
        validate_json_int(wire.available_until, "ratchet_tree.available_until")?;
        let reference = Self {
            version: wire.version,
            blob_sha256: decode_hex_32(&wire.blob_sha256)?,
            blob_size: wire.blob_size,
            available_until: wire.available_until,
            locators: wire
                .locators
                .into_iter()
                .map(|loc| RatchetTreeLocator {
                    kind: loc.kind,
                    value: loc.value,
                })
                .collect(),
        };
        reference
            .validate()
            .map_err(|err| EngineError::Serialize(err.into()))?;
        Ok(reference)
    }
}

impl SiblingRecoveryMessage {
    /// Encode to strict, compact, bounded v1 JSON suitable for a `kind 479`
    /// device-group app-event `content` (`marmot#574`).
    pub fn encode(&self) -> Result<String, EngineError> {
        let (encoded, max_bytes) = match self {
            Self::Probe(probe) => {
                validate_json_int(probe.expires_at, "expires_at")?;
                let (epoch, epoch_authenticator_hash) = match probe.tip {
                    Some(tip) => (
                        Some(validate_json_int(tip.epoch.0, "epoch")?),
                        Some(hex::encode(tip.epoch_authenticator_hash)),
                    ),
                    None => (None, None),
                };
                let wire = WireProbe {
                    v: SIBLING_RECOVERY_WIRE_VERSION,
                    msg_type: "probe".into(),
                    group_id: validate_group_id(&probe.group_id)?,
                    request_id: hex::encode(probe.request_id),
                    expires_at: probe.expires_at,
                    old_device_key_hash: hex::encode(probe.old_device_key_hash),
                    epoch,
                    epoch_authenticator_hash,
                };
                (
                    serde_json::to_string(&wire).map_err(|_| {
                        EngineError::Serialize("sibling recovery JSON encode failed".into())
                    })?,
                    MAX_SIBLING_RECOVERY_CONTROL_BODY_BYTES,
                )
            }
            Self::Offer(offer) => {
                validate_json_int(offer.expires_at, "expires_at")?;
                validate_json_int(offer.epoch.0, "epoch")?;
                let wire = WireOffer {
                    v: SIBLING_RECOVERY_WIRE_VERSION,
                    msg_type: "offer".into(),
                    group_id: validate_group_id(&offer.group_id)?,
                    request_id: hex::encode(offer.request_id),
                    to: hex::encode(offer.to),
                    expires_at: offer.expires_at,
                    epoch: offer.epoch.0,
                    epoch_authenticator_hash: hex::encode(offer.epoch_authenticator_hash),
                    already_converged: offer.already_converged,
                    corroborated_by_other_account: offer.corroborated_by_other_account,
                    coordinator_key_hash: hex::encode(offer.coordinator_key_hash),
                };
                (
                    serde_json::to_string(&wire).map_err(|_| {
                        EngineError::Serialize("sibling recovery JSON encode failed".into())
                    })?,
                    MAX_SIBLING_RECOVERY_CONTROL_BODY_BYTES,
                )
            }
            Self::Grant(grant) => {
                validate_json_int(grant.expires_at, "expires_at")?;
                validate_mls_key_package_wire(&grant.key_package)?;
                if grant.device_signature.is_empty()
                    || grant.device_signature.len() > MAX_GROUP_RECOVERY_SIGNATURE_BYTES
                {
                    return Err(EngineError::Serialize(
                        "sibling recovery grant device_signature exceeds bounds".into(),
                    ));
                }
                let wire = WireGrant {
                    v: SIBLING_RECOVERY_WIRE_VERSION,
                    msg_type: "grant".into(),
                    group_id: validate_group_id(&grant.group_id)?,
                    request_id: hex::encode(grant.request_id),
                    to: hex::encode(grant.to),
                    expires_at: grant.expires_at,
                    old_device_key_hash: hex::encode(grant.old_device_key_hash),
                    coordinator_key_hash: hex::encode(grant.coordinator_key_hash),
                    key_package: encode_base64_standard(&grant.key_package),
                    device_signature: encode_base64_standard(&grant.device_signature),
                };
                (
                    serde_json::to_string(&wire).map_err(|_| {
                        EngineError::Serialize("sibling recovery JSON encode failed".into())
                    })?,
                    MAX_SIBLING_RECOVERY_CONTROL_BODY_BYTES,
                )
            }
            Self::RecoveryWelcome(rw) => {
                if !valid_sibling_welcome_relays(&rw.relays) {
                    return Err(EngineError::Serialize(
                        "sibling recovery welcome relays are invalid".into(),
                    ));
                }
                validate_recovery_welcome_wire(
                    &rw.welcome,
                    &rw.key_package_ref,
                    rw.ratchet_tree.is_some(),
                )?;
                let wire_tree = rw
                    .ratchet_tree
                    .as_ref()
                    .map(WireRatchetTreeReference::try_from)
                    .transpose()?;
                let wire = WireRecoveryWelcome {
                    v: SIBLING_RECOVERY_WIRE_VERSION,
                    msg_type: "recovery_welcome".into(),
                    group_id: validate_group_id(&rw.group_id)?,
                    request_id: hex::encode(rw.request_id),
                    to: hex::encode(rw.to),
                    key_package_ref: hex::encode(&rw.key_package_ref),
                    corroborated_by_other_account: rw.corroborated_by_other_account,
                    welcome: encode_base64_standard(&rw.welcome),
                    relays: rw.relays.clone(),
                    ratchet_tree: wire_tree,
                };
                (
                    serde_json::to_string(&wire).map_err(|_| {
                        EngineError::Serialize("sibling recovery JSON encode failed".into())
                    })?,
                    MAX_SIBLING_RECOVERY_BODY_BYTES,
                )
            }
        };
        if encoded.len() > max_bytes {
            return Err(EngineError::Serialize(
                "sibling recovery message exceeds byte limit".into(),
            ));
        }
        Ok(encoded)
    }

    /// Decode a strict, bounded `marmot#574` v1 `kind 479` JSON payload.
    /// Rejects pre-`#574` / mixed-version payloads, duplicate/unknown fields,
    /// non-canonical JSON integers, non-lowercase/malformed hex, invalid padded
    /// standard base64, mismatched null pairs, invalid relays, and oversized
    /// payloads fail-closed.
    pub fn decode(content: &str) -> Result<Self, EngineError> {
        if content.len() > MAX_SIBLING_RECOVERY_BODY_BYTES {
            return Err(EngineError::Serialize(
                "sibling recovery message exceeds byte limit".into(),
            ));
        }
        validate_strict_sibling_recovery_json(content)?;
        let value: serde_json::Value = serde_json::from_str(content)
            .map_err(|_| EngineError::Serialize("invalid sibling recovery JSON".into()))?;
        let Some(obj) = value.as_object() else {
            return Err(EngineError::Serialize(
                "sibling recovery payload must be a JSON object".into(),
            ));
        };
        let Some(msg_type) = obj.get("type").and_then(serde_json::Value::as_str) else {
            return Err(EngineError::Serialize(
                "missing sibling recovery message type".into(),
            ));
        };
        if matches!(msg_type, "probe" | "offer" | "grant")
            && content.len() > MAX_SIBLING_RECOVERY_CONTROL_BODY_BYTES
        {
            return Err(EngineError::Serialize(
                "sibling recovery control message exceeds 128 KiB limit".into(),
            ));
        }
        match msg_type {
            "probe" => {
                if !obj.contains_key("epoch") || !obj.contains_key("epoch_authenticator_hash") {
                    return Err(EngineError::Serialize(
                        "sibling recovery probe must explicitly include epoch and epoch_authenticator_hash"
                            .into(),
                    ));
                }
                let wire: WireProbe = serde_json::from_value(value)
                    .map_err(|_| EngineError::Serialize("invalid sibling recovery probe".into()))?;
                if wire.v != SIBLING_RECOVERY_WIRE_VERSION || wire.msg_type != "probe" {
                    return Err(EngineError::Serialize(
                        "unsupported sibling recovery version".into(),
                    ));
                }
                validate_json_int(wire.expires_at, "expires_at")?;
                let tip = match (wire.epoch, wire.epoch_authenticator_hash) {
                    (Some(epoch), Some(auth_hex)) => {
                        validate_json_int(epoch, "epoch")?;
                        Some(SiblingRecoveryProbeTip {
                            epoch: EpochId(epoch),
                            epoch_authenticator_hash: decode_hex_32(&auth_hex)?,
                        })
                    }
                    (None, None) => None,
                    _ => {
                        return Err(EngineError::Serialize(
                            "sibling recovery probe epoch and epoch_authenticator_hash must both be null or both non-null"
                                .into(),
                        ));
                    }
                };
                Ok(Self::Probe(SiblingRecoveryProbe {
                    group_id: decode_group_id_hex(&wire.group_id)?,
                    request_id: decode_hex_32(&wire.request_id)?,
                    expires_at: wire.expires_at,
                    old_device_key_hash: decode_hex_32(&wire.old_device_key_hash)?,
                    tip,
                }))
            }
            "offer" => {
                let wire: WireOffer = serde_json::from_value(value)
                    .map_err(|_| EngineError::Serialize("invalid sibling recovery offer".into()))?;
                if wire.v != SIBLING_RECOVERY_WIRE_VERSION || wire.msg_type != "offer" {
                    return Err(EngineError::Serialize(
                        "unsupported sibling recovery version".into(),
                    ));
                }
                validate_json_int(wire.expires_at, "expires_at")?;
                validate_json_int(wire.epoch, "epoch")?;
                Ok(Self::Offer(SiblingRecoveryOffer {
                    group_id: decode_group_id_hex(&wire.group_id)?,
                    request_id: decode_hex_32(&wire.request_id)?,
                    to: decode_hex_32(&wire.to)?,
                    expires_at: wire.expires_at,
                    epoch: EpochId(wire.epoch),
                    epoch_authenticator_hash: decode_hex_32(&wire.epoch_authenticator_hash)?,
                    already_converged: wire.already_converged,
                    corroborated_by_other_account: wire.corroborated_by_other_account,
                    coordinator_key_hash: decode_hex_32(&wire.coordinator_key_hash)?,
                }))
            }
            "grant" => {
                let wire: WireGrant = serde_json::from_value(value)
                    .map_err(|_| EngineError::Serialize("invalid sibling recovery grant".into()))?;
                if wire.v != SIBLING_RECOVERY_WIRE_VERSION || wire.msg_type != "grant" {
                    return Err(EngineError::Serialize(
                        "unsupported sibling recovery version".into(),
                    ));
                }
                validate_json_int(wire.expires_at, "expires_at")?;
                let kp_bytes = decode_base64_standard(&wire.key_package)?;
                validate_mls_key_package_wire(&kp_bytes)?;
                let sig_bytes = decode_base64_standard(&wire.device_signature)?;
                if sig_bytes.is_empty() || sig_bytes.len() > MAX_GROUP_RECOVERY_SIGNATURE_BYTES {
                    return Err(EngineError::Serialize(
                        "sibling recovery grant device_signature exceeds bounds".into(),
                    ));
                }
                Ok(Self::Grant(SiblingRecoveryGrant {
                    group_id: decode_group_id_hex(&wire.group_id)?,
                    request_id: decode_hex_32(&wire.request_id)?,
                    to: decode_hex_32(&wire.to)?,
                    expires_at: wire.expires_at,
                    old_device_key_hash: decode_hex_32(&wire.old_device_key_hash)?,
                    coordinator_key_hash: decode_hex_32(&wire.coordinator_key_hash)?,
                    key_package: kp_bytes,
                    device_signature: sig_bytes,
                }))
            }
            "recovery_welcome" => {
                if !obj.contains_key("ratchet_tree") {
                    return Err(EngineError::Serialize(
                        "sibling recovery welcome must explicitly include ratchet_tree".into(),
                    ));
                }
                let wire: WireRecoveryWelcome = serde_json::from_value(value).map_err(|_| {
                    EngineError::Serialize("invalid sibling recovery welcome".into())
                })?;
                if wire.v != SIBLING_RECOVERY_WIRE_VERSION || wire.msg_type != "recovery_welcome" {
                    return Err(EngineError::Serialize(
                        "unsupported sibling recovery version".into(),
                    ));
                }
                if !valid_sibling_welcome_relays(&wire.relays) {
                    return Err(EngineError::Serialize(
                        "sibling recovery welcome relays are invalid".into(),
                    ));
                }
                if wire.key_package_ref.is_empty()
                    || !wire.key_package_ref.len().is_multiple_of(2)
                    || !is_lower_hex(&wire.key_package_ref)
                {
                    return Err(EngineError::Serialize(
                        "invalid sibling recovery key_package_ref hex".into(),
                    ));
                }
                let kp_ref = hex::decode(&wire.key_package_ref).map_err(|_| {
                    EngineError::Serialize("invalid sibling recovery key_package_ref hex".into())
                })?;
                let welcome_bytes = decode_base64_standard(&wire.welcome)?;
                let ratchet_tree = wire
                    .ratchet_tree
                    .map(RatchetTreeReference::try_from)
                    .transpose()?;
                validate_recovery_welcome_wire(&welcome_bytes, &kp_ref, ratchet_tree.is_some())?;
                Ok(Self::RecoveryWelcome(SiblingRecoveryWelcome {
                    group_id: decode_group_id_hex(&wire.group_id)?,
                    request_id: decode_hex_32(&wire.request_id)?,
                    to: decode_hex_32(&wire.to)?,
                    key_package_ref: kp_ref,
                    corroborated_by_other_account: wire.corroborated_by_other_account,
                    welcome: welcome_bytes,
                    relays: wire.relays,
                    ratchet_tree,
                }))
            }
            _ => Err(EngineError::Serialize(
                "unrecognized sibling recovery message type".into(),
            )),
        }
    }
}

/// Distinct synthetic message id derived from the `kind 479` device-group
/// carrier message id so it collides with neither the device-group message nor
/// `kind 461`'s `sibling_welcome_id`.
pub fn sibling_recovery_welcome_id(message_id: &MessageId) -> MessageId {
    let mut hasher = Sha256::new();
    hasher.update(b"marmot sibling recovery welcome v1");
    hasher.update(message_id.as_slice());
    MessageId::new(hasher.finalize().to_vec())
}

fn roster_entry_eligible_status(roster: &DeviceRosterV1, slot: &DeviceSlotId) -> bool {
    !roster.rejected_slots.contains_key(slot)
        && roster.devices.get(slot).is_some_and(|entry| {
            matches!(
                entry.status,
                DeviceStatusV1::Active | DeviceStatusV1::Inactive
            )
        })
}

/// Result of resolving a unique active non-self requester leaf in the
/// coordinator's current settled tree.
struct ResolvedRequesterLeaf {
    leaf_index: u32,
    coordinator_key_hash: [u8; 32],
    tag_ciphersuite: Ciphersuite,
    own_slot: DeviceSlotId,
}

struct ProceedGate {
    grant: ActiveSiblingRecoveryGrant,
    live_token: [u8; 32],
    route: WelcomeRoute,
}

enum GateDecision {
    Proceed(Box<ProceedGate>),
    Hold,
    RefuseAndDiscard(EngineError),
}

// ── Engine coordinator & requester helpers ──────────────────────────────────

impl<S: StorageProvider> Engine<S> {
    /// Whether `requester_slot` is currently covered by the 30-day `removed`
    /// exclusion recorded in `roster_tag_keys` for the named device group.
    fn slot_in_removed_exclusion(
        &self,
        requester_slot: &DeviceSlotId,
        now: u64,
    ) -> Result<bool, EngineError> {
        let Some(device_group_id) = self.device_tag_group.as_ref() else {
            return Ok(false);
        };
        let Some(store) = self.storage.roster_tag_key_storage() else {
            return Ok(false);
        };
        let since = now.saturating_sub(ROSTER_TAG_KEY_RETENTION_SECS);
        let keys = store.roster_tag_keys(device_group_id, since)?;
        Ok(keys
            .iter()
            .any(|k| &k.slot == requester_slot && k.held_as_removed))
    }

    /// Whether `kp_ref` was already used in a staged or outbound sibling
    /// recovery Welcome for `group_id` on this coordinator.
    pub(crate) fn is_sibling_recovery_kp_ref_consumed(
        &self,
        group_id: &GroupId,
        kp_ref: &[u8],
    ) -> Result<bool, EngineError> {
        let mut consumed = false;
        self.storage.visit_messages_in_states(
            group_id,
            &[
                MessageState::Created,
                MessageState::Sent,
                MessageState::Processed,
            ],
            EpochId(0),
            &mut |rec| {
                let matched = matches!(
                    StoredMessagePayload::decode(&rec.payload),
                    Ok(StoredMessagePayload::StagedSiblingRecoveryWelcome {
                        key_package_ref,
                        ..
                    }
                    | StoredMessagePayload::OutboundSiblingRecoveryWelcome {
                        key_package_ref,
                        ..
                    }) if key_package_ref.as_slice() == kp_ref
                );
                if matched {
                    consumed = true;
                    return false;
                }
                true
            },
        )?;
        Ok(consumed)
    }

    /// Shared coordinator eligibility check + exact-uniqueness active-leaf
    /// resolution for both `probe` evaluation and `grant` staging.
    fn evaluate_coordinator_eligibility(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        old_device_key_hash: &[u8; 32],
    ) -> Result<
        Result<(MlsGroup, Group, ResolvedRequesterLeaf), SiblingRecoveryIneligibleReason>,
        EngineError,
    > {
        use SiblingRecoveryIneligibleReason as Reason;
        self.ensure_group_live(group_id)?;
        let record = match self.live_group_record(group_id) {
            Ok(record) => record,
            Err(EngineError::Storage(StorageError::NotFound)) => {
                return Ok(Err(Reason::NotMember));
            }
            Err(error) => return Err(error),
        };
        let mls_group = match self.load_mls_group(group_id) {
            Ok(group) => group,
            Err(EngineError::UnknownGroup(_)) => {
                return Ok(Err(Reason::NotMember));
            }
            Err(error) => return Err(error),
        };

        if crate::app_components::group_requires_device_roster(&mls_group)? {
            return Ok(Err(Reason::DeviceGroupForbidden));
        }
        if record.is_terminal() {
            return Ok(Err(Reason::GroupTerminal));
        }
        if record.unrecoverable || self.epoch_manager.is_unrecoverable(group_id) {
            return Ok(Err(Reason::GroupUnrecoverable));
        }
        if self.new_protocol_profile == ProtocolProfile::Current
            && record.protocol_profile == ProtocolProfile::Legacy
        {
            return Ok(Err(Reason::LegacyProfile));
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
            return Ok(Err(Reason::GroupUnsettled));
        }

        // Authority check: non-admin own-account sibling authority when
        // `0x800d` is required, admin authority (`0x8003`) otherwise.
        if crate::commit_class::classify_member_edit(
            &mls_group,
            self.identity.self_id(),
            self.identity.self_id(),
        )?
        .requires_admin()
            && crate::app_components::require_admin(&mls_group, group_id, self.identity.self_id())
                .is_err()
        {
            return Ok(Err(Reason::RequiresAdminAuthority));
        }

        // Never resurrect a sibling that self-removed from this chat.
        if record.self_removed_sibling_slots.contains(&requester_slot) {
            return Ok(Err(Reason::SelfRemovedSibling));
        }

        // Coordinator must have a valid own device-group tag, and both
        // coordinator and requester slots must be `active` or `inactive` in
        // the trusted roster (never `leaving`, `moved`, rejected, or covered
        // by the 30-day `removed` exclusion).
        let Some(own_tag) = self.own_device_tag(&self.storage)? else {
            return Ok(Err(Reason::NotActiveLeaf));
        };
        let own_slot = own_tag.slot();
        if own_slot == requester_slot
            || !roster_entry_eligible_status(roster, &own_slot)
            || !roster_entry_eligible_status(roster, &requester_slot)
            || self.slot_in_removed_exclusion(&requester_slot, self.wall_clock.now().0)?
        {
            return Ok(Err(Reason::NotActiveLeaf));
        }
        let tag_ciphersuite = own_tag.tag_ciphersuite();

        let Some(own_leaf) = mls_group.own_leaf_node() else {
            return Ok(Err(Reason::NotMember));
        };
        let coordinator_key_hash: [u8; 32] =
            Sha256::digest(own_leaf.signature_key().as_slice()).into();

        // Exact-uniqueness resolution: there MUST be exactly one active leaf
        // belonging to this account whose SHA-256(signature_key) matches
        // `old_device_key_hash`, it must NOT be the coordinator's own leaf,
        // and if it carries a readable `0x800f` tag it must read as
        // `requester_slot`.
        let mut matched: Option<(u32, &openmls::prelude::LeafNode)> = None;
        for (idx, leaf) in crate::app_components::group_tree_leaves(&mls_group) {
            if crate::identity::validated_member_id_of_leaf(leaf)? != *self.identity.self_id() {
                continue;
            }
            if <[u8; 32]>::from(Sha256::digest(leaf.signature_key().as_slice()))
                == *old_device_key_hash
            {
                if matched.is_some() {
                    return Ok(Err(Reason::NotActiveLeaf));
                }
                matched = Some((idx.u32(), leaf));
            }
        }
        let Some((leaf_index, leaf)) = matched else {
            return Ok(Err(Reason::NotActiveLeaf));
        };
        if leaf_index == mls_group.own_leaf_index().u32() {
            return Ok(Err(Reason::NotActiveLeaf));
        }
        match crate::device_tag::device_tag_claim_for_ciphersuite(leaf, roster, tag_ciphersuite) {
            DeviceTagClaim::Device(claimed) if claimed != requester_slot => {
                return Ok(Err(Reason::NotActiveLeaf));
            }
            DeviceTagClaim::RejectedSlot(_) => {
                return Ok(Err(Reason::NotActiveLeaf));
            }
            DeviceTagClaim::Device(_) | DeviceTagClaim::Unclaimed => {}
        }

        Ok(Ok((
            mls_group,
            record,
            ResolvedRequesterLeaf {
                leaf_index,
                coordinator_key_hash,
                tag_ciphersuite,
                own_slot,
            },
        )))
    }

    /// Coordinator-side evaluation of a `kind 479` sibling recovery `probe`.
    pub fn evaluate_sibling_recovery_probe(
        &self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe: &SiblingRecoveryProbe,
    ) -> Result<SiblingRecoveryProbeEvaluation, EngineError> {
        let now = self.wall_clock.now().0;
        if probe.group_id != *group_id
            || probe.expires_at <= now
            || probe.expires_at > now.saturating_add(SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS)
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let (mls_group, record, resolved) = match self.evaluate_coordinator_eligibility(
            group_id,
            roster,
            requester_slot,
            &probe.old_device_key_hash,
        )? {
            Ok(ok) => ok,
            Err(reason) => return Ok(SiblingRecoveryProbeEvaluation::Ineligible { reason }),
        };

        let epoch = EpochId(mls_group.epoch().as_u64());
        let epoch_authenticator_hash: [u8; 32] =
            Sha256::digest(mls_group.epoch_authenticator().as_slice()).into();
        let already_converged = probe.tip.is_some_and(|tip| {
            tip.epoch == epoch && tip.epoch_authenticator_hash == epoch_authenticator_hash
        });
        let corroborated_by_other_account = if already_converged {
            false
        } else {
            self.has_other_account_activity_for_probe(
                group_id,
                &mls_group,
                &record,
                probe.tip.map(|tip| tip.epoch),
            )?
        };
        Ok(SiblingRecoveryProbeEvaluation::Eligible {
            epoch,
            epoch_authenticator_hash,
            coordinator_key_hash: resolved.coordinator_key_hash,
            already_converged,
            corroborated_by_other_account,
        })
    }

    /// Check whether authenticated non-self-account activity exists on this
    /// coordinator's settled canonical branch strictly above `probe_epoch`
    /// (when `Some`), or anywhere on its settled canonical branch (when `None`,
    /// for an `Unrecoverable` copy's `null` probe).
    fn has_other_account_activity_for_probe(
        &self,
        group_id: &GroupId,
        mls_group: &MlsGroup,
        record: &Group,
        probe_epoch: Option<EpochId>,
    ) -> Result<bool, EngineError> {
        let current_epoch = mls_group.epoch().as_u64();
        if let Some(pe) = probe_epoch
            && current_epoch <= pe.0
        {
            return Ok(false);
        }

        // 1. Authoritative durable high-water mark maintained atomically across
        //    commits, direct/replayed application messages, Welcome joins, and
        //    cleared fail-closed above the rewind point on branch reorgs.
        if let Some(activity_epoch) = self.storage.other_account_activity_epoch(group_id)?
            && activity_epoch.0 <= current_epoch
            && probe_epoch.is_none_or(|pe| activity_epoch > pe)
        {
            return Ok(true);
        }

        // 2. Fallback for databases upgraded prior to migration 0270 or custom
        //    storage backends using default `GroupStorage` methods: inspect
        //    `Processed` commits on the settled lineage.
        let scan_floor = match probe_epoch {
            Some(pe) => EpochId(pe.0.max(record.local_copy_install_epoch.0)),
            None => record.local_copy_install_epoch,
        };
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
            if probe_epoch.is_some_and(|pe| resulting_epoch <= pe.0) {
                continue;
            }
            let Sender::Member(sender_leaf) = public.sender() else {
                continue;
            };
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

    /// Coordinator-side staging of a validated `marmot#574` sibling recovery
    /// `grant` into one atomic `Remove+Add` Commit resolved on the
    /// coordinator's **current** settled epoch (grant pins neither epoch nor
    /// leaf index, so ordinary epoch advancement between `offer` and `grant`
    /// succeeds seamlessly).
    ///
    /// - Refuses with [`SiblingRecoveryStageOutcome::AlreadyConverged`] when
    ///   `probe_tip` is `Some` and matches the coordinator's current tip.
    /// - Refuses with [`SiblingRecoveryStageOutcome::Ineligible`] if
    ///   coordinator eligibility no longer holds.
    /// - Refuses with `GroupRecoverySourceMismatch` if a usable-copy offer
    ///   (`probe_tip.is_some()`) reported `offer_corroborated == true` and the
    ///   actual Commit parent is no longer corroborated, or if `0x8004` routing
    ///   lacks valid relays, or if `grant` fails cryptographic/KeyPackage
    ///   validation.
    #[expect(
        clippy::too_many_arguments,
        reason = "coordinator grant staging binds group, trusted roster, requester slot, original probe tip, offer corroboration, grant, and tree mode"
    )]
    pub fn stage_sibling_recovery_grant(
        &mut self,
        group_id: &GroupId,
        roster: &DeviceRosterV1,
        requester_slot: DeviceSlotId,
        probe_tip: Option<SiblingRecoveryProbeTip>,
        offer_corroborated: bool,
        grant: &SiblingRecoveryGrant,
        ratchet_tree_mode: OutboundRatchetTreeMode,
    ) -> Result<SiblingRecoveryStageOutcome, EngineError> {
        let now = self.wall_clock.now().0;
        if grant.group_id != *group_id
            || grant.expires_at <= now
            || grant.expires_at > now.saturating_add(SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS)
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let (mls_group, record, resolved) = match self.evaluate_coordinator_eligibility(
            group_id,
            roster,
            requester_slot,
            &grant.old_device_key_hash,
        )? {
            Ok(ok) => ok,
            Err(reason) => return Ok(SiblingRecoveryStageOutcome::Ineligible(reason)),
        };

        if grant.to != resolved.own_slot
            || grant.coordinator_key_hash != resolved.coordinator_key_hash
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }

        let current_epoch = EpochId(mls_group.epoch().as_u64());
        let current_auth_hash: [u8; 32] =
            Sha256::digest(mls_group.epoch_authenticator().as_slice()).into();
        if probe_tip.is_some_and(|tip| {
            tip.epoch == current_epoch && tip.epoch_authenticator_hash == current_auth_hash
        }) {
            return Ok(SiblingRecoveryStageOutcome::AlreadyConverged);
        }

        // Recompute corroboration on the actual Commit parent. If a usable-copy
        // offer reported `true` and the parent no longer qualifies, refuse
        // cleanly with `CorroborationLost` without staging or publishing.
        let corroborated_by_other_account = self.has_other_account_activity_for_probe(
            group_id,
            &mls_group,
            &record,
            probe_tip.map(|tip| tip.epoch),
        )?;
        if probe_tip.is_some() && offer_corroborated && !corroborated_by_other_account {
            return Ok(SiblingRecoveryStageOutcome::CorroborationLost);
        }

        // Enforce valid `0x8004` routing relays (`1..=16` valid URLs) BEFORE
        // staging the Commit.
        let relays: Vec<String> = crate::group_lifecycle::welcome_relays_for_group(&mls_group)?
            .unwrap_or_default()
            .into_iter()
            .map(|endpoint| endpoint.0)
            .collect();
        if !valid_sibling_welcome_relays(&relays) {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }

        let staging = SiblingRecoveryWelcomeStaging {
            request_id: grant.request_id,
            from: resolved.own_slot,
            to: requester_slot,
            relays,
            corroborated_by_other_account,
            resolved_leaf_index: resolved.leaf_index,
            grant: grant.clone(),
            roster: roster.clone(),
            tag_ciphersuite: resolved.tag_ciphersuite,
        };

        let send_result = self.do_send_member_adds(
            group_id.clone(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            ratchet_tree_mode,
            Some(staging),
        )?;
        Ok(SiblingRecoveryStageOutcome::Staged(Box::new(send_result)))
    }

    /// Whether a staged `kind 479` `StagedSiblingRecoveryWelcome` for
    /// `(group_id, commit_id)` has reached its `Lifetime.not_after`
    /// (`deliver_until`) before first publication (`marmot#574`).
    pub fn staged_sibling_recovery_welcome_expired(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
        now: Timestamp,
    ) -> Result<bool, EngineError> {
        for record in self.storage.list_openmls_messages_in_states(
            group_id,
            &[MessageState::Sent],
            EpochId(0),
            OpenMlsContentFilter::NoOpenMlsMessage,
        )? {
            if let Ok(StoredMessagePayload::StagedSiblingRecoveryWelcome {
                origin_commit_id,
                deliver_until,
                ..
            }) = StoredMessagePayload::decode(&record.payload)
                && &origin_commit_id == commit_id
            {
                return Ok(now >= deliver_until);
            }
        }
        Ok(false)
    }

    fn condemn_recovery_welcome_blob_if_present(
        &self,
        group_id: &GroupId,
        origin: &SiblingWelcomeOrigin,
        reason: &str,
        now: Timestamp,
    ) -> Result<(), EngineError> {
        if let SiblingWelcomeOrigin::ConfirmedCommit(commit_id) = origin {
            crate::ratchet_tree_custody::condemn_blob_for_commit(
                self.storage.as_ref(),
                group_id,
                commit_id,
                reason,
                true,
                now.0,
            )?;
        }
        Ok(())
    }

    /// Confirmed `kind 479` sibling recovery Welcomes owed for delivery over
    /// the trusted device group at `now` (`content` is the ready-to-send UTF-8
    /// `kind 479` JSON bytes, including any released external ratchet-tree
    /// reference). Survives coordinator restart, suspends while the Commit is
    /// `ConvergenceDeferred` (retaining prepared Welcome and blob), resumes if
    /// reselected before `Lifetime.not_after` / `available_until`, and retires
    /// (condemning any uploaded blob) on expiry or terminal invalidation.
    pub fn owed_sibling_recovery_welcomes(
        &self,
        now: Timestamp,
    ) -> Result<Vec<OwedSiblingWelcome>, EngineError> {
        let mut owed = Vec::new();
        for group_id in self.storage.list_groups()? {
            for record in self.storage.list_openmls_messages_in_states(
                &group_id,
                &[MessageState::Sent],
                EpochId(0),
                OpenMlsContentFilter::NoOpenMlsMessage,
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
                // Cleanly retire any pre-#574 stored outbound recovery welcome.
                let decodable_v1 = std::str::from_utf8(&recovery_welcome)
                    .ok()
                    .and_then(|s| SiblingRecoveryMessage::decode(s).ok())
                    .is_some_and(|m| matches!(m, SiblingRecoveryMessage::RecoveryWelcome(_)));
                if !decodable_v1
                    || self.sibling_recovery_welcome_expired(&recovery_welcome, deliver_until, now)
                {
                    self.condemn_recovery_welcome_blob_if_present(
                        &record.group_id,
                        &origin,
                        "kp_expired_before_release",
                        now,
                    )?;
                    self.update_stored_message_state(&record.id, MessageState::Failed)?;
                    continue;
                }
                match self.check_sibling_welcome_origin(&record, &origin, true)? {
                    SiblingWelcomeOriginState::Ready => {
                        owed.push(OwedSiblingWelcome {
                            id: record.id,
                            group_id: record.group_id,
                            content: recovery_welcome,
                            carrier,
                        });
                    }
                    SiblingWelcomeOriginState::Held => {}
                    SiblingWelcomeOriginState::Withdrawn => {
                        self.condemn_recovery_welcome_blob_if_present(
                            &record.group_id,
                            &origin,
                            "commit_terminally_invalidated",
                            now,
                        )?;
                    }
                }
            }
        }
        Ok(owed)
    }

    /// Carried `kind 479` sibling recovery Welcomes matching any of `carriers`,
    /// excluding terminally withdrawn origins while allowing exact carrier
    /// settlement while temporarily `Held` (`ConvergenceDeferred`).
    pub fn carried_sibling_recovery_welcomes_for_carriers(
        &self,
        carriers: &[&[u8]],
    ) -> Result<Vec<(MessageId, Vec<u8>)>, EngineError> {
        if carriers.is_empty() {
            return Ok(Vec::new());
        }
        let mut carried = Vec::new();
        for group_id in self.storage.list_groups()? {
            for record in self.storage.list_openmls_messages_in_states(
                &group_id,
                &[MessageState::Sent],
                EpochId(0),
                OpenMlsContentFilter::NoOpenMlsMessage,
            )? {
                let Ok(StoredMessagePayload::OutboundSiblingRecoveryWelcome {
                    carrier: Some(carrier),
                    origin,
                    ..
                }) = StoredMessagePayload::decode(&record.payload)
                else {
                    continue;
                };
                if !carriers.contains(&carrier.as_slice()) {
                    continue;
                }
                if self.check_sibling_welcome_origin(&record, &origin, true)?
                    != SiblingWelcomeOriginState::Withdrawn
                {
                    carried.push((record.id, carrier));
                }
            }
        }
        Ok(carried)
    }

    /// Heartbeat-driven / device-group-withdrawal resend for a finalized
    /// `kind 479` `recovery_welcome` (`marmot#574`, mirroring `kind 461`'s
    /// `rearm_sibling_welcome`): re-arms `MessageState::Processed -> Sent`
    /// (with `carrier = None`) until the newly added leaf updates or commits,
    /// `Lifetime.not_after` / `available_until` passes, the requester's slot
    /// is gone, the replacement Commit is terminally invalidated, or the chat
    /// becomes terminal/discarded.
    pub fn rearm_sibling_recovery_welcome(
        &self,
        id: &MessageId,
        carrier: &[u8],
        now: Timestamp,
        roster: &DeviceRosterV1,
    ) -> Result<SiblingWelcomeResendOutcome, EngineError> {
        let mut record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(SiblingWelcomeResendOutcome::Complete),
            Err(error) => return Err(error.into()),
        };
        if self.sibling_recovery_welcome_resend_has_ended(id, now)? {
            return Ok(SiblingWelcomeResendOutcome::Complete);
        }
        let StoredMessagePayload::OutboundSiblingRecoveryWelcome {
            recovery_welcome,
            key_package_ref,
            deliver_until,
            origin,
            carrier: current_carrier,
        } = StoredMessagePayload::decode(&record.payload)
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?
        else {
            return Ok(SiblingWelcomeResendOutcome::Complete);
        };
        if !matches!(record.state, MessageState::Processed | MessageState::Sent)
            || self.check_sibling_welcome_origin(&record, &origin, true)?
                != SiblingWelcomeOriginState::Ready
        {
            return Ok(SiblingWelcomeResendOutcome::Held);
        }
        let json = std::str::from_utf8(&recovery_welcome).map_err(|_| {
            EngineError::Other("invalid UTF-8 in retained sibling recovery Welcome".into())
        })?;
        let SiblingRecoveryMessage::RecoveryWelcome(rw) = SiblingRecoveryMessage::decode(json)?
        else {
            return Ok(SiblingWelcomeResendOutcome::Complete);
        };
        let target = rw.to;
        let Some(entry) = roster.devices.get(&target) else {
            self.condemn_recovery_welcome_blob_if_present(
                &record.group_id,
                &origin,
                "recipient_slot_gone",
                now,
            )?;
            self.update_stored_message_state(id, MessageState::Failed)?;
            return Ok(SiblingWelcomeResendOutcome::Complete);
        };
        if matches!(
            entry.status,
            DeviceStatusV1::Leaving | DeviceStatusV1::Moved
        ) || entry.tag_signature_key.is_none()
        {
            return Ok(SiblingWelcomeResendOutcome::Held);
        }
        if self.has_own_device_participation(&record.group_id, roster, &target)? {
            if record.state == MessageState::Sent {
                self.update_stored_message_state(id, MessageState::Processed)?;
            }
            return Ok(SiblingWelcomeResendOutcome::Complete);
        }
        if record.state != MessageState::Processed || current_carrier.as_deref() != Some(carrier) {
            return Ok(SiblingWelcomeResendOutcome::Held);
        }
        record.state = MessageState::Sent;
        record.payload = StoredMessagePayload::outbound_sibling_recovery_welcome(
            recovery_welcome,
            key_package_ref,
            deliver_until,
            None,
            origin,
        )
        .encode()
        .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
        self.storage.put_message(&record)?;
        self.audit_group(
            &record.group_id,
            crate::audit_helpers::message_state_transition_event(
                hex::encode(id.as_slice()),
                Some(MessageState::Processed),
                MessageState::Sent,
                Some(record.epoch),
                "state_update",
            ),
        );
        Ok(SiblingWelcomeResendOutcome::Rearmed)
    }

    /// Whether retained heartbeat-resend metadata for `kind 479`
    /// `recovery_welcome` `id` has ended (expiry, terminal Commit invalidation,
    /// or terminal/discarded chat). Condemns any associated blob on expiry or
    /// terminal invalidation.
    pub fn sibling_recovery_welcome_resend_has_ended(
        &self,
        id: &MessageId,
        now: Timestamp,
    ) -> Result<bool, EngineError> {
        let record = match self.storage.get_message(id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(true),
            Err(error) => return Err(error.into()),
        };
        let Ok(StoredMessagePayload::OutboundSiblingRecoveryWelcome {
            recovery_welcome,
            deliver_until,
            origin,
            ..
        }) = StoredMessagePayload::decode(&record.payload)
        else {
            return Ok(true);
        };
        if record.state == MessageState::Failed {
            return Ok(true);
        }
        if self.sibling_recovery_welcome_expired(&recovery_welcome, deliver_until, now) {
            self.condemn_recovery_welcome_blob_if_present(
                &record.group_id,
                &origin,
                "kp_expired_before_release",
                now,
            )?;
            self.update_stored_message_state(id, MessageState::Failed)?;
            return Ok(true);
        }
        if self.check_sibling_welcome_origin(&record, &origin, true)?
            == SiblingWelcomeOriginState::Withdrawn
        {
            self.condemn_recovery_welcome_blob_if_present(
                &record.group_id,
                &origin,
                "commit_terminally_invalidated",
                now,
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Record `carrier` (the device-group event id) before publishing a `kind 479`
    /// `recovery_welcome` row. Returns `false` if already carried, expired, or settled.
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

    /// Mark the owed `kind 479` `recovery_welcome` row `id` delivered once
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
            self.condemn_recovery_welcome_blob_if_present(
                &record.group_id,
                &origin,
                "kp_expired_before_release",
                self.wall_clock.now(),
            )?;
            self.update_stored_message_state(id, MessageState::Failed)?;
            return Ok(false);
        }
        match self.check_sibling_welcome_origin(&record, &origin, true)? {
            SiblingWelcomeOriginState::Withdrawn => {
                self.condemn_recovery_welcome_blob_if_present(
                    &record.group_id,
                    &origin,
                    "commit_terminally_invalidated",
                    self.wall_clock.now(),
                )?;
                return Ok(false);
            }
            SiblingWelcomeOriginState::Held if new_handoff => return Ok(false),
            _ => {}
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

    fn sibling_recovery_welcome_expired(
        &self,
        recovery_welcome: &[u8],
        deliver_until: Timestamp,
        now: Timestamp,
    ) -> bool {
        self.sibling_welcome_delivery_expired(deliver_until, now, || {
            let json = std::str::from_utf8(recovery_welcome).ok()?;
            match SiblingRecoveryMessage::decode(json).ok()? {
                SiblingRecoveryMessage::RecoveryWelcome(rw) => rw.ratchet_tree,
                _ => None,
            }
        })
    }

    /// Requester-side construction of a `kind 479` `probe` message plus the
    /// live copy's `(local_state_token, old_device_key_hash)`.
    ///
    /// Emits `epoch: null, epoch_authenticator_hash: null` (`tip: None`) for
    /// an `Unrecoverable` copy, and `tip: Some((epoch, local_state_token))`
    /// for a usable (`Stable`) copy.
    pub fn build_sibling_recovery_probe(
        &self,
        group_id: &GroupId,
        request_id: [u8; 32],
        expires_at: u64,
    ) -> Result<(SiblingRecoveryMessage, [u8; 32], [u8; 32]), EngineError> {
        let now = self.wall_clock.now().0;
        if expires_at <= now || expires_at > now.saturating_add(SIBLING_RECOVERY_MAX_SEND_TTL_SECS)
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let (mls_group, record) = self.requester_eligible_group(group_id)?;
        // Verify we retain the private signing key for our existing chat leaf.
        let signer_kp = self.group_signer_key_pair(&mls_group)?;
        let own_leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::NotAMember {
                group_id: group_id.clone(),
            })?;
        if signer_kp.public() != own_leaf.signature_key().as_slice() {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let epoch = EpochId(mls_group.epoch().as_u64());
        let local_state_token: [u8; 32] =
            Sha256::digest(mls_group.epoch_authenticator().as_slice()).into();
        let old_device_key_hash: [u8; 32] =
            Sha256::digest(own_leaf.signature_key().as_slice()).into();
        let tip = (!record.unrecoverable).then_some(SiblingRecoveryProbeTip {
            epoch,
            epoch_authenticator_hash: local_state_token,
        });
        let probe = SiblingRecoveryMessage::Probe(SiblingRecoveryProbe {
            group_id: group_id.clone(),
            request_id,
            expires_at,
            old_device_key_hash,
            tip,
        });
        Ok((probe, local_state_token, old_device_key_hash))
    }

    /// Issue one fresh, single-use, unpublished non-last-resort private
    /// KeyPackage matching `group_id`'s ciphersuite and reserved exclusively
    /// for `kind 479` sibling recovery targeting `(group_id, coordinator_slot)`.
    ///
    /// - `retain_signer = true`: reuses the chat's existing leaf signing key
    ///   (with a fresh `init_key` and fresh LeafNode encryption key).
    /// - `retain_signer = false`: generates a fresh signing keypair (with fresh
    ///   `0x8009`/`0x8011` account identity proofs and `0x800f` device tag),
    ///   storing it in OpenMLS storage alongside the KeyPackage bundle.
    /// - Always carries a valid `0x800f` device tag reading as this device's
    ///   own slot, omits `0x8013` and `0x8014`, and sets a 30-day `Lifetime`
    ///   within `<= 7,261,200` s and `>= grant.expires_at + 86,400` s.
    pub fn issue_sibling_recovery_key_package(
        &mut self,
        group_id: &GroupId,
        coordinator_slot: &DeviceSlotId,
        retain_signer: bool,
    ) -> Result<(KeyPackage, Vec<u8>), EngineError> {
        let (mls_group, _) = self.requester_eligible_group(group_id)?;
        let ciphersuite = mls_group.ciphersuite();
        self.ensure_ciphersuite_supported(ciphersuite)?;
        let own_leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::NotAMember {
                group_id: group_id.clone(),
            })?;
        let old_encryption_key = own_leaf.encryption_key().clone();
        let own_tag = self.own_device_tag(&self.storage)?.ok_or_else(|| {
            EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            }
        })?;
        if own_tag.slot() == *coordinator_slot {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }

        let now = self.wall_clock.now().0;
        let sys_now = crate::key_package::lifetime_clock_now();
        let mut not_before = now
            .min(sys_now)
            .saturating_sub(SIBLING_RECOVERY_KP_BACKDATE_MARGIN_SECS);
        let not_after = now
            .max(sys_now)
            .saturating_add(SIBLING_RECOVERY_KP_RECOMMENDED_LIFETIME_SECS);
        if not_after.saturating_sub(not_before) > MAX_SIBLING_RECOVERY_KEY_PACKAGE_LIFETIME_SECS {
            not_before = not_after.saturating_sub(MAX_SIBLING_RECOVERY_KEY_PACKAGE_LIFETIME_SECS);
        }
        let lifetime = Lifetime::init(not_before, not_after);

        // Prepare signer + account identity proofs + 0x800f tag OUTSIDE the
        // SQLite transaction (so external proof_signer calls never hold a tx).
        let (fresh_signer_to_store, signer_kp, leaf_extensions) = if retain_signer {
            let existing_signer = self.group_signer_key_pair(&mls_group)?;
            let pub_key = existing_signer.public().to_vec();
            let device_tag = self.seal_own_device_tag_for_leaf_key(&own_tag, &pub_key)?;
            let leaf_extensions = self.build_retained_signer_leaf_extensions(
                ciphersuite,
                own_leaf,
                Some(device_tag),
            )?;
            (false, existing_signer, leaf_extensions)
        } else {
            let scheme = ciphersuite.signature_algorithm();
            let fresh_signer = SignatureKeyPair::generate(&self.crypto, scheme)
                .map_err(|e| EngineError::Backend(format!("fresh sibling recovery signer: {e}")))?;
            if fresh_signer.public() == own_leaf.signature_key().as_slice() {
                return Err(EngineError::Backend(
                    "fresh sibling recovery signer collided with existing leaf key".into(),
                ));
            }
            let device_tag =
                self.seal_own_device_tag_for_leaf_key(&own_tag, fresh_signer.public())?;
            let leaf_extensions = self.build_fresh_signer_leaf_extensions(
                ciphersuite,
                fresh_signer.public(),
                now,
                device_tag,
            )?;
            (
                true,
                crate::engine::GroupSignerKeyPair::Owned(fresh_signer),
                leaf_extensions,
            )
        };

        self.storage.with_transaction(|storage| {
            let private = private_storage(storage)?;
            let existing = private.list_issued_private_key_packages()?;
            let mut per_group_slot = 0usize;
            let mut total = 0usize;
            for record in existing {
                let PrivateKeyPackageKind::SiblingRecovery {
                    group_id: ref rec_group,
                    ..
                } = record.kind
                else {
                    continue;
                };
                // `marmot#574`: timeout (`grant.expires_at`) alone NEVER discards
                // recovery keys; only `Lifetime.not_after` (or explicit discard /
                // supersession / unrelated removal) deletes private recovery KPs.
                if now >= record.not_after {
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
            if fresh_signer_to_store {
                signer_kp
                    .as_ref()
                    .store(storage.mls_storage())
                    .map_err(|e| EngineError::Backend(format!("store fresh signer: {e:?}")))?;
            }
            let (wire, mls_kp) = self.build_sibling_recovery_key_package_for_ciphersuite(
                storage,
                ciphersuite,
                signer_kp.as_ref(),
                leaf_extensions,
                lifetime,
            )?;
            if mls_kp.leaf_node().encryption_key() == &old_encryption_key {
                return Err(EngineError::Backend(
                    "sibling recovery KeyPackage reused existing leaf encryption key".into(),
                ));
            }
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

    /// Build and durably track a fresh unpublished `#2672` account-inbox
    /// recovery KeyPackage when `group_id`'s own leaf uses a custom per-group
    /// signing key (for example after a `retain_signer = false` sibling
    /// recovery join). Returns `Ok(None)` when the group's own leaf already
    /// uses the device's default per-scheme signing key so callers keep the
    /// standard published KeyPackage lifecycle path.
    ///
    /// Tracked in `PrivateKeyPackageStorage` as
    /// `PrivateKeyPackageKind::AccountInboxRecovery` for the KeyPackage's full
    /// MLS `Lifetime.not_after` (retaining earlier still-valid records until
    /// consumption, abandonment, group deletion, or KeyPackage expiry so a
    /// delayed NIP-59 Welcome for an already-committed grant can still join
    /// even if the request deadline passed or a retry issued another grant).
    pub fn fresh_group_recovery_key_package(
        &mut self,
        group_id: &GroupId,
        expires_at: u64,
    ) -> Result<Option<(KeyPackage, Vec<u8>)>, EngineError> {
        self.ensure_group_live(group_id)?;
        let record = self.live_group_record(group_id)?;
        let mls_group = self.load_mls_group(group_id)?;
        let ciphersuite = mls_group.ciphersuite();
        self.ensure_ciphersuite_supported(ciphersuite)?;
        let own_leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::NotAMember {
                group_id: group_id.clone(),
            })?;
        let uses_default_signer = self
            .signer_key_pair_for_ciphersuite(ciphersuite)
            .ok()
            .is_some_and(|kp| kp.public() == own_leaf.signature_key().as_slice());
        if uses_default_signer {
            return Ok(None);
        }
        let existing_signer = self.group_signer_key_pair(&mls_group)?;
        let device_tag = self
            .own_device_tag(&self.storage)?
            .map(|own_tag| {
                self.seal_own_device_tag_for_leaf_key(&own_tag, existing_signer.public())
            })
            .transpose()?;
        let leaf_extensions =
            self.build_retained_signer_leaf_extensions(ciphersuite, own_leaf, device_tag)?;
        let now = self.wall_clock.now().0;
        let sys_now = crate::key_package::lifetime_clock_now();
        let not_before = now
            .min(sys_now)
            .saturating_sub(SIBLING_RECOVERY_KP_BACKDATE_MARGIN_SECS);
        let not_after = expires_at.max(
            now.max(sys_now)
                .saturating_add(SIBLING_RECOVERY_KEY_PACKAGE_MIN_MARGIN_SECS),
        );
        let lifetime = Lifetime::init(not_before, not_after);
        let storage = std::sync::Arc::clone(&self.storage);
        let (wire, kp_ref) = storage.with_transaction(|tx| {
            let (wire, mls_kp) = self.build_custom_signer_recovery_key_package_for_ciphersuite(
                tx,
                ciphersuite,
                existing_signer.as_ref(),
                leaf_extensions,
                record.protocol_profile,
                lifetime,
            )?;
            let kp_ref = key_package_ref(&mls_kp)?.as_slice().to_vec();
            let kp_not_after = mls_kp.life_time().not_after();
            private_storage(tx)?.put_issued_private_key_package(&IssuedPrivateKeyPackage {
                key_package_ref: kp_ref.clone(),
                recipient_slot: [0u8; 32],
                not_before: mls_kp.life_time().not_before(),
                not_after: kp_not_after,
                key_package: wire.bytes().to_vec(),
                issued_at: now,
                hand_off_queued: true,
                counted: false,
                request_id: None,
                kind: PrivateKeyPackageKind::AccountInboxRecovery {
                    group_id: group_id.clone(),
                },
            })?;
            Ok::<_, EngineError>((wire, kp_ref))
        })?;
        Ok(Some((wire, kp_ref)))
    }

    /// Explicitly retire an unused custom-signer `#2672` account-inbox recovery
    /// KeyPackage (for example after failed grant signing or superseded recovery).
    pub fn abandon_group_recovery_key_package(
        &mut self,
        group_id: &GroupId,
        key_package_ref: &[u8],
    ) -> Result<bool, EngineError> {
        let storage = std::sync::Arc::clone(&self.storage);
        storage.with_transaction(|tx| {
            let Some(record) = private_storage(tx)?.issued_private_key_package(key_package_ref)?
            else {
                return Ok(false);
            };
            if !matches!(
                &record.kind,
                PrivateKeyPackageKind::AccountInboxRecovery { group_id: target }
                    if target == group_id
            ) {
                return Ok(false);
            }
            crate::private_key_packages::delete_issued(tx, &record)?;
            Ok(true)
        })
    }

    pub(crate) fn build_retained_signer_leaf_extensions(
        &self,
        ciphersuite: Ciphersuite,
        own_leaf: &openmls::prelude::LeafNode,
        device_tag: Option<Vec<u8>>,
    ) -> Result<Extensions<openmls::prelude::LeafNode>, EngineError> {
        let leaf_uses_default_signer = self
            .signer_key_pair_for_ciphersuite(ciphersuite)
            .ok()
            .is_some_and(|kp| kp.public() == own_leaf.signature_key().as_slice());
        if leaf_uses_default_signer {
            return self.identity.leaf_extensions_for_with_options(
                ciphersuite,
                &self.supported_app_components,
                device_tag,
                None,
                None,
            );
        }
        // Retained non-default per-group signer: reuse the leaf's existing
        // validated 0x8009 / 0x8011 proofs while omitting 0x8013 and embedding
        // the fresh 0x800f device tag when present.
        let dict = own_leaf
            .extensions()
            .app_data_dictionary()
            .map(|ext| ext.dictionary());
        let v2_proof = dict.and_then(|d| d.get(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
        let v3_proof = dict.and_then(|d| d.get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
        if v2_proof.is_none() && v3_proof.is_none() {
            return Err(EngineError::InvalidAccountIdentityProof(
                "retained chat leaf is missing account identity proof".into(),
            ));
        }
        let ext = crate::app_components::leaf_app_components_extension_with_options(
            &self.supported_app_components,
            v2_proof,
            v3_proof,
            device_tag,
            None,
            None,
        )?;
        Extensions::from_vec(vec![ext])
            .map_err(|error| EngineError::Backend(format!("leaf extensions: {error:?}")))
    }

    fn build_fresh_signer_leaf_extensions(
        &self,
        ciphersuite: Ciphersuite,
        public_key: &[u8],
        created_at: u64,
        device_tag: Vec<u8>,
    ) -> Result<Extensions<openmls::prelude::LeafNode>, EngineError> {
        let scheme = ciphersuite.signature_algorithm();
        let v2_raw = match self.account_identity_proof_signer.as_deref() {
            Some(signer) => {
                let material = crate::account_identity_proof::account_identity_proof_material(
                    self.identity.self_id().as_slice(),
                    public_key,
                    ciphersuite,
                    scheme,
                    self.new_protocol_profile,
                    created_at,
                    signer,
                )?;
                match material {
                    crate::account_identity_proof::AccountIdentityProofMaterial::CurrentComponent(
                        raw,
                    ) => {
                        crate::account_identity_proof::validate_current_proof_for_key(
                            &raw,
                            self.identity.self_id().as_slice(),
                            public_key,
                            ciphersuite,
                        )?;
                        Some(raw)
                    }
                    crate::account_identity_proof::AccountIdentityProofMaterial::LegacyExtension(
                        _,
                    ) => {
                        return Err(EngineError::InvalidAccountIdentityProof(
                            "legacy proof material cannot back current-profile recovery KeyPackage"
                                .into(),
                        ));
                    }
                }
            }
            None => None,
        };
        let v3_raw = match self.account_identity_proof_v3_signer.as_deref() {
            Some(signer) if self.new_protocol_profile == ProtocolProfile::Current => Some(
                crate::account_identity_proof::account_identity_proof_v3_component(
                    self.identity.self_id().as_slice(),
                    public_key,
                    ciphersuite,
                    scheme,
                    created_at,
                    signer,
                )?,
            ),
            _ => None,
        };
        if v2_raw.is_none() {
            return Err(EngineError::InvalidAccountIdentityProof(
                "fresh sibling recovery KeyPackage requires a 0x8009 account identity proof".into(),
            ));
        }
        let ext = crate::app_components::leaf_app_components_extension_with_options(
            &self.supported_app_components,
            v2_raw.as_deref(),
            v3_raw.as_deref(),
            Some(device_tag),
            None,
            None,
        )?;
        Extensions::from_vec(vec![ext])
            .map_err(|error| EngineError::Backend(format!("leaf extensions: {error:?}")))
    }

    /// Explicitly release an abandoned, refused, or timed-out `kind 479`
    /// sibling recovery KeyPackage (and its OpenMLS private bundle) without
    /// ever deleting a signing key still used by the active chat or device
    /// signer.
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

    /// Inspect the durable requester-side active `kind 479` sibling recovery
    /// grant for `group_id`, if any (`marmot#574`).
    pub fn active_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ActiveSiblingRecoveryGrant>, EngineError> {
        let Some(store) = self.storage.sibling_recovery_grant_storage() else {
            return Ok(None);
        };
        Ok(store.active_sibling_recovery_grant(group_id)?)
    }

    /// Whether `group_id` currently holds a live active sibling recovery grant
    /// that covered a Commit-first local removal and has not yet reached
    /// `Lifetime.not_after` (`marmot#574`).
    pub(crate) fn has_live_covered_sibling_recovery_grant_in(
        &self,
        storage: &S,
        group_id: &GroupId,
    ) -> Result<bool, StorageError> {
        let Some(store) = storage.sibling_recovery_grant_storage() else {
            return Ok(false);
        };
        let Some(grant) = store.active_sibling_recovery_grant(group_id)? else {
            return Ok(false);
        };
        Ok(
            (grant.covered_by_active_commit || grant.covered_by_retained_pair)
                && self.wall_clock.now().0 < grant.kp_not_after,
        )
    }

    /// Cancel an already-sent active `kind 479` sibling recovery grant without
    /// discarding the chat copy (`marmot#574`):
    /// - marks `cancelled = true` and `user_confirmed = false` WITHOUT deleting
    ///   `active_grant`'s private keys while `Lifetime.not_after` has not passed;
    /// - if `Lifetime.not_after` has already passed, discards the grant and
    ///   resolves any covered post-grant `Disbanding`/`Leaving` gate.
    pub fn cancel_sibling_recovery_grant(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        let now = self.wall_clock.now().0;
        let cleared_leave = self.storage.with_transaction(|storage| {
            let store = grant_storage(storage)?;
            let Some(mut grant) = store.active_sibling_recovery_grant(group_id)? else {
                return Ok::<Option<bool>, EngineError>(None);
            };
            if now >= grant.kp_not_after {
                let cleared = Self::discard_sibling_recovery_grant_in(storage, group_id)?;
                return Ok(Some(cleared));
            }
            grant.cancelled = true;
            grant.user_confirmed = false;
            store.put_active_sibling_recovery_grant(&grant)?;
            Ok(Some(false))
        })?;
        match cleared_leave {
            None => Ok(false),
            Some(cleared) => {
                if cleared {
                    self.leave_requests.remove(group_id);
                    self.leaving_groups.remove(group_id);
                }
                Ok(true)
            }
        }
    }

    /// Explicitly discard the active `kind 479` sibling recovery grant for
    /// `group_id`, delete its unused private KeyPackage material (preserving
    /// shared signing keys), retire any stored `SIBLING_RECOVERY_WELCOME_SOURCE`
    /// offer, and apply the post-grant `Disbanding`/`Leaving` gate rules:
    /// - Outcome (1) (old leaf still present / not covered-removed): leave
    ///   both `Disbanding` and `Leaving` unchanged.
    /// - Outcome (3) (after Commit-first covered removal): fail `Pending`
    ///   `Disbanding` with `NoLongerMember` and release `Leaving`.
    pub fn discard_sibling_recovery_grant(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        let existed = self
            .storage
            .sibling_recovery_grant_storage()
            .map(|s| s.active_sibling_recovery_grant(group_id))
            .transpose()?
            .flatten()
            .is_some();
        if !existed {
            return Ok(false);
        }
        let cleared_leave = self.storage.with_transaction(|storage| {
            Self::discard_sibling_recovery_grant_in(storage, group_id)
        })?;
        if cleared_leave {
            self.leave_requests.remove(group_id);
            self.leaving_groups.remove(group_id);
        }
        Ok(true)
    }

    /// Transactional core of [`Self::discard_sibling_recovery_grant`]. Returns
    /// `true` iff a durable `LeaveRequest` was cleared (Outcome 3) so the
    /// caller should also clear in-memory `leave_requests`/`leaving_groups`.
    pub(crate) fn discard_sibling_recovery_grant_in(
        storage: &S,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        let Some(store) = storage.sibling_recovery_grant_storage() else {
            return Ok(false);
        };
        let Some(grant) = store.active_sibling_recovery_grant(group_id)? else {
            return Ok(false);
        };
        store.delete_active_sibling_recovery_grant(group_id)?;
        if let Some(kp_record) =
            crate::private_key_packages::issued_record(storage, &grant.key_package_ref)?
            && matches!(
                kp_record.kind,
                PrivateKeyPackageKind::SiblingRecovery {
                    group_id: ref target_group,
                    ..
                } if target_group == group_id
            )
        {
            crate::private_key_packages::delete_issued(storage, &kp_record)?;
        }
        for welcome in storage.list_welcomes()? {
            if welcome.group_id != *group_id {
                continue;
            }
            if let Ok(msg) = serde_json::from_slice::<TransportMessage>(&welcome.welcome_bytes)
                && msg.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE
            {
                let _ = storage.take_welcome(&welcome.message_id)?;
            }
        }
        // Outcome (3): if Commit-first covered removal already removed the old
        // leaf, installation is now impossible — resolve `Disbanding` with a
        // local typed failure and end `Leaving`. Outcome (1): if the old leaf
        // is still present (not covered-removed), leave both gates untouched.
        if grant.covered_by_active_commit || grant.covered_by_retained_pair {
            if let Some(mut request) = storage.disband_request(group_id)?
                && request.status == DisbandRequestStatus::Pending
            {
                request.status = DisbandRequestStatus::Failed(DisbandFailureReason::NoLongerMember);
                request.last_prepared_epoch = None;
                storage.put_disband_request(&request)?;
            }
            let had_leave = storage.leave_request(group_id)?.is_some();
            if had_leave {
                storage.clear_leave_request(group_id)?;
            }
            return Ok(had_leave);
        }
        Ok(false)
    }

    /// Mark the active `kind 479` sibling recovery grant's probe baseline
    /// broken (for example after a post-probe same-epoch local application
    /// send), forcing fresh explicit confirmation if `recovery_welcome`
    /// arrives without deleting the grant or its private keys.
    pub fn invalidate_sibling_recovery_probe_baseline(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        self.storage.with_transaction(|storage| {
            Self::invalidate_sibling_recovery_probe_baseline_in(storage, group_id)
        })
    }

    pub(crate) fn invalidate_sibling_recovery_probe_baseline_in(
        storage: &S,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        let Some(store) = storage.sibling_recovery_grant_storage() else {
            return Ok(false);
        };
        let Some(mut grant) = store.active_sibling_recovery_grant(group_id)? else {
            return Ok(false);
        };
        if !grant.baseline_intact {
            return Ok(false);
        }
        grant.baseline_intact = false;
        store.put_active_sibling_recovery_grant(&grant)?;
        Ok(true)
    }

    /// Clear `matching_welcome_observed` on the active grant for `(group_id,
    /// request_id)` after a terminal external ratchet-tree blob failure or
    /// withdrawn-carrier drop when no viable delivery remains, so manual
    /// timeout supersession / fallback is not wedged until `kp_not_after`
    /// while `active_grant` and its private KeyPackage stay intact for any
    /// valid resend.
    pub fn clear_sibling_recovery_matching_welcome_observed(
        &mut self,
        group_id: &GroupId,
        request_id: &[u8; 32],
    ) -> Result<bool, EngineError> {
        self.storage.with_transaction(|storage| {
            let Some(store) = storage.sibling_recovery_grant_storage() else {
                return Ok(false);
            };
            let Some(mut grant) = store.active_sibling_recovery_grant(group_id)? else {
                return Ok(false);
            };
            if grant.request_id != *request_id || !grant.matching_welcome_observed {
                return Ok(false);
            }
            let has_stored_offer = storage.list_welcomes()?.into_iter().any(|w| {
                w.group_id == *group_id
                    && serde_json::from_slice::<TransportMessage>(&w.welcome_bytes)
                        .ok()
                        .filter(|msg| msg.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE)
                        .and_then(|msg| StoredSiblingRecoveryOffer::decode(&msg.payload).ok())
                        .is_some_and(|offer| {
                            offer.request_id == grant.request_id
                                && offer.key_package_ref == grant.key_package_ref
                        })
            });
            if has_stored_offer {
                return Ok(false);
            }
            grant.matching_welcome_observed = false;
            store.put_active_sibling_recovery_grant(&grant)?;
            Ok(true)
        })
    }

    /// Whether a usable local copy of `group_id` has local assurance that no
    /// uncorroborated authored group mutations, owed invites, or non-reinvite
    /// own commit intents would be overwritten (`marmot#574` pre-grant check).
    pub fn sibling_recovery_usable_copy_is_clean(
        &self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        usable_copy_allows_sibling_recovery_auto_install(self.storage.as_ref(), group_id)
    }

    /// Whether the durable device-group carrier recorded on a stored
    /// `SIBLING_RECOVERY_WELCOME_SOURCE` rejoin offer is still `Processed`
    /// (not withdrawn by device-group branch selection).
    ///
    /// Legacy stored offers without a recorded `carrier_message_id` cannot
    /// prove their carrier was not withdrawn and fail closed (`Ok(false)`) so
    /// their delivery wrapper is retired delivery-only while keeping the
    /// active grant and private KeyPackage intact for a valid resend.
    pub(crate) fn stored_sibling_recovery_offer_carrier_active(
        &self,
        offer: &StoredSiblingRecoveryOffer,
    ) -> Result<bool, EngineError> {
        let Some(carrier_id) = offer.carrier_message_id.as_ref() else {
            return Ok(false);
        };
        match self.storage.get_message(carrier_id) {
            Ok(rec) => Ok(rec.state == MessageState::Processed),
            Err(StorageError::NotFound) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Resume a durably recorded active `kind 479` sibling recovery grant for
    /// `(group_id, request_id)` across a crash between the engine's
    /// active-grant transaction and the app's `Probing -> Granted` episode
    /// write. Rebuilds and re-signs the exact `Grant` message from the stored
    /// `IssuedPrivateKeyPackage` without minting a second KeyPackage or
    /// mutating the active grant.
    pub fn resume_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
        request_id: &[u8; 32],
    ) -> Result<Option<(SiblingRecoveryMessage, ActiveSiblingRecoveryGrant)>, EngineError> {
        let Some(grant) = self.active_sibling_recovery_grant(group_id)? else {
            return Ok(None);
        };
        if grant.request_id != *request_id || grant.cancelled {
            return Ok(None);
        }
        let Some(issued) = crate::private_key_packages::issued_record(
            self.storage.as_ref(),
            &grant.key_package_ref,
        )?
        else {
            return Ok(None);
        };
        if !matches!(
            issued.kind,
            PrivateKeyPackageKind::SiblingRecovery {
                group_id: ref target_group,
                ..
            } if target_group == group_id
        ) || issued.recipient_slot != grant.coordinator_slot
        {
            return Ok(None);
        }
        let (mls_group, _) = self.requester_eligible_group(group_id)?;
        let own_leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::NotAMember {
                group_id: group_id.clone(),
            })?;
        let old_device_key_hash: [u8; 32] =
            Sha256::digest(own_leaf.signature_key().as_slice()).into();
        if old_device_key_hash != grant.old_device_key_hash {
            return Ok(None);
        }
        let tbs = sibling_recovery_grant_tbs(
            group_id,
            &grant.request_id,
            grant.grant_expires_at,
            &grant.coordinator_slot,
            &grant.old_device_key_hash,
            &grant.coordinator_key_hash,
            &issued.key_package,
        )
        .map_err(EngineError::Peeler)?;
        let signer_kp = self.group_signer_key_pair(&mls_group)?;
        if signer_kp.public() != own_leaf.signature_key().as_slice() {
            return Ok(None);
        }
        let device_signature = signer_kp
            .signer(&self.crypto)
            .sign(&tbs)
            .map_err(|error| EngineError::Backend(format!("recovery signature: {error:?}")))?;
        let msg = SiblingRecoveryMessage::Grant(SiblingRecoveryGrant {
            group_id: group_id.clone(),
            request_id: grant.request_id,
            to: grant.coordinator_slot,
            expires_at: grant.grant_expires_at,
            old_device_key_hash: grant.old_device_key_hash,
            coordinator_key_hash: grant.coordinator_key_hash,
            key_package: issued.key_package,
            device_signature,
        });
        Ok(Some((msg, grant)))
    }

    /// Discard a held unconsumed `recovery_welcome` delivery whose carrying
    /// device-group `kind 479` message (`carrier_message_id`) was withdrawn by
    /// device-group branch selection (`marmot#574`):
    /// - if installation already consumed `grant.key_package` (`Processed`),
    ///   this is a no-op (returns `Ok(false)`) and the join stands;
    /// - otherwise retires ONLY that carrier wrapper (taking any stored
    ///   `PendingWelcome` for it and marking its wrapper id in ingress dedup)
    ///   without mutating chat state, discarding `active_grant`, or deleting
    ///   `grant.key_package`, so a fresh valid resend carrier still installs.
    pub fn discard_withdrawn_sibling_recovery_welcome_carrier(
        &mut self,
        carrier_message_id: &MessageId,
    ) -> Result<bool, EngineError> {
        let welcome_id = sibling_recovery_welcome_id(carrier_message_id);
        if self
            .storage
            .get_message(&welcome_id)
            .ok()
            .is_some_and(|rec| rec.state == MessageState::Processed)
        {
            return Ok(false);
        }
        self.storage.with_transaction(|storage| {
            let had_pending = storage
                .list_welcomes()?
                .into_iter()
                .any(|offer| offer.message_id == welcome_id);
            if had_pending {
                let _ = storage.take_welcome(&welcome_id)?;
            }
            let already_marked = storage.has_ingress_dedup_marker(&welcome_id)?;
            if !already_marked {
                storage.put_ingress_dedup_marker(&welcome_id)?;
            }
            Ok(had_pending || !already_marked)
        })
    }

    /// Reconcile any active sibling recovery grant inside the canonical
    /// local-removal transaction (`marmot#574` Commit-first delivery).
    pub(crate) fn reconcile_sibling_recovery_on_local_removal_in(
        storage: &S,
        group_id: &GroupId,
        evidence: Option<&SelfRemovalCommitEvidence>,
        now: u64,
    ) -> Result<SiblingRecoveryRemovalDisposition, EngineError> {
        let Some(store) = storage.sibling_recovery_grant_storage() else {
            return Ok(SiblingRecoveryRemovalDisposition::Unrelated);
        };
        let Some(mut grant) = store.active_sibling_recovery_grant(group_id)? else {
            return Ok(SiblingRecoveryRemovalDisposition::Unrelated);
        };
        if now >= grant.kp_not_after {
            let _ = Self::discard_sibling_recovery_grant_in(storage, group_id)?;
            return Ok(SiblingRecoveryRemovalDisposition::Unrelated);
        }
        if let Some(ev) = evidence
            && let Some((committer_key_hash, added_kp_ref)) = &ev.atomic_replacement
        {
            if *committer_key_hash == grant.coordinator_key_hash
                && *added_kp_ref == grant.key_package_ref
            {
                grant.covered_by_active_commit = true;
                if ev.parent_epoch_authenticator_hash != grant.probe_local_state_token {
                    grant.baseline_intact = false;
                }
                store.put_active_sibling_recovery_grant(&grant)?;
                return Ok(SiblingRecoveryRemovalDisposition::Covered);
            }
            if grant.retained_superseded_pairs.iter().any(|pair| {
                pair.coordinator_key_hash == *committer_key_hash
                    && pair.key_package_ref == *added_kp_ref
            }) {
                grant.covered_by_retained_pair = true;
                grant.baseline_intact = false;
                store.put_active_sibling_recovery_grant(&grant)?;
                return Ok(SiblingRecoveryRemovalDisposition::Covered);
            }
        } else if evidence.is_none()
            && (grant.covered_by_active_commit || grant.covered_by_retained_pair)
        {
            // Fallback realization (`realize_self_eviction`) after Commit-first
            // already recorded coverage: keep covered state intact.
            return Ok(SiblingRecoveryRemovalDisposition::Covered);
        }
        // Unrelated removal: immediately discard active grant, clear retained
        // pairs, and delete unused private recovery keys (preserving shared signers).
        let _ = Self::discard_sibling_recovery_grant_in(storage, group_id)?;
        Ok(SiblingRecoveryRemovalDisposition::Unrelated)
    }

    /// Clear Commit-first coverage flags if convergence reorgs the group back
    /// onto a branch where the local leaf is active again.
    pub(crate) fn clear_sibling_recovery_coverage_on_restore_in(
        storage: &S,
        group_id: &GroupId,
    ) -> Result<(), EngineError> {
        let Some(store) = storage.sibling_recovery_grant_storage() else {
            return Ok(());
        };
        let Some(mut grant) = store.active_sibling_recovery_grant(group_id)? else {
            return Ok(());
        };
        if grant.covered_by_active_commit || grant.covered_by_retained_pair {
            grant.covered_by_active_commit = false;
            grant.covered_by_retained_pair = false;
            store.put_active_sibling_recovery_grant(&grant)?;
        }
        Ok(())
    }

    /// Sign and durably persist a `marmot#574` `kind 479` sibling recovery
    /// `grant` for either a usable (`Stable`) OR an `Unrecoverable` copy,
    /// signing canonical [`sibling_recovery_grant_tbs`] with the requester's
    /// existing chat leaf signing key.
    ///
    /// Enforces single-active-grant and timeout-supersession rules atomically:
    /// - Refuses with [`EngineError::SiblingRecoveryGrantActive`] while an
    ///   existing grant has not reached `grant.expires_at` or has already
    ///   observed a matching Commit or Welcome.
    /// - Refuses with
    ///   [`EngineError::SiblingRecoverySupersessionConfirmationRequired`] when
    ///   superseding an expired grant that retained the signing key unless
    ///   `options.confirm_supersede_retained_signer` is `true`.
    /// - Carries forward ONLY public `(coordinator_key_hash, key_package_ref)`
    ///   pairs from superseded grants retaining the same `old_device_key_hash`
    ///   (refusing supersession atomically if they cannot be persisted, keeping
    ///   the old grant active) and deletes unused superseded private material
    ///   while preserving shared signers.
    #[expect(
        clippy::too_many_arguments,
        reason = "grant signing binds group, coordinator slot/key hash, request nonce, expiry, local state token, private KP, and supersession/consent options"
    )]
    pub fn sign_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
        coordinator_slot: DeviceSlotId,
        coordinator_key_hash: [u8; 32],
        request_id: [u8; 32],
        expires_at: u64,
        expected_local_state_token: &[u8; 32],
        key_package: &KeyPackage,
        options: SiblingRecoveryGrantOptions,
    ) -> Result<SiblingRecoveryMessage, EngineError> {
        let now = self.wall_clock.now().0;
        if expires_at <= now
            || expires_at > now.saturating_add(SIBLING_RECOVERY_MAX_SEND_TTL_SECS)
            || key_package.source.is_some()
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let (mls_group, record) = self.requester_eligible_group(group_id)?;
        let current_token: [u8; 32] =
            Sha256::digest(mls_group.epoch_authenticator().as_slice()).into();
        let token_matches_probe = &current_token == expected_local_state_token;
        let baseline_intact = !options.probe_baseline_broken && token_matches_probe;
        if !options.user_confirmed && !baseline_intact {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let own_leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::NotAMember {
                group_id: group_id.clone(),
            })?;
        let old_device_key_hash: [u8; 32] =
            Sha256::digest(own_leaf.signature_key().as_slice()).into();
        let group_ciphersuite = mls_group.ciphersuite();

        let parsed = self.parse_sibling_key_package(key_package).map_err(|_| {
            EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            }
        })?;
        if parsed.last_resort()
            || parsed.ciphersuite() != group_ciphersuite
            || key_package.protocol_profile != record.protocol_profile
            || crate::key_package::welcome_wrap_key_of_key_package(&parsed)?.is_some()
            || parsed.leaf_node().encryption_key() == own_leaf.encryption_key()
            || crate::identity::validated_member_id_of_leaf(parsed.leaf_node())?
                != *self.identity.self_id()
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let lifetime = parsed.life_time();
        if lifetime.not_before() > now
            || now >= lifetime.not_after()
            || lifetime.not_after().saturating_sub(lifetime.not_before())
                > MAX_SIBLING_RECOVERY_KEY_PACKAGE_LIFETIME_SECS
            || lifetime.not_after()
                < expires_at.saturating_add(SIBLING_RECOVERY_KEY_PACKAGE_MIN_MARGIN_SECS)
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let own_tag = self.own_device_tag(&self.storage)?.ok_or_else(|| {
            EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            }
        })?;
        if key_package_device_tag_claim(&parsed, own_tag.roster(), own_tag.tag_ciphersuite())?
            != DeviceTagClaim::Device(own_tag.slot())
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let kp_ref = key_package_ref(&parsed)?;
        let retained_signer =
            parsed.leaf_node().signature_key().as_slice() == own_leaf.signature_key().as_slice();
        let probe_epoch = (!record.unrecoverable).then_some(EpochId(mls_group.epoch().as_u64()));

        let tbs = sibling_recovery_grant_tbs(
            group_id,
            &request_id,
            expires_at,
            &coordinator_slot,
            &old_device_key_hash,
            &coordinator_key_hash,
            key_package.bytes(),
        )
        .map_err(EngineError::Peeler)?;
        let signer_kp = self.group_signer_key_pair(&mls_group)?;
        if signer_kp.public() != own_leaf.signature_key().as_slice() {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let device_signature = signer_kp
            .signer(&self.crypto)
            .sign(&tbs)
            .map_err(|error| EngineError::Backend(format!("recovery signature: {error:?}")))?;

        self.storage.with_transaction(|storage| {
            let Some(mut issued) =
                crate::private_key_packages::issued_record(storage, kp_ref.as_slice())?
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

            let store = grant_storage(storage)?;
            let mut retained_superseded_pairs = Vec::new();
            let mut superseded_kp_ref: Option<Vec<u8>> = None;

            if let Some(old) = store.active_sibling_recovery_grant(group_id)? {
                // Idempotent resumption for the exact same active grant across
                // a crash between this transaction and the caller's durable
                // episode write.
                if old.request_id == request_id
                    && old.coordinator_slot == coordinator_slot
                    && old.coordinator_key_hash == coordinator_key_hash
                    && old.old_device_key_hash == old_device_key_hash
                    && old.key_package_ref == kp_ref.as_slice()
                    && old.grant_expires_at == expires_at
                    && !old.cancelled
                    && now < old.grant_expires_at
                {
                    return Ok::<_, EngineError>(());
                }
                // Supersession is permitted ONLY after `old.grant_expires_at`
                // and before observing either a matching Commit or Welcome.
                let welcome_observed = storage.list_welcomes()?.into_iter().any(|w| {
                    w.group_id == *group_id
                        && serde_json::from_slice::<TransportMessage>(&w.welcome_bytes)
                            .ok()
                            .filter(|msg| msg.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE)
                            .and_then(|msg| StoredSiblingRecoveryOffer::decode(&msg.payload).ok())
                            .is_some_and(|offer| {
                                offer.request_id == old.request_id
                                    && offer.key_package_ref == old.key_package_ref
                            })
                });
                if now < old.grant_expires_at
                    || old.covered_by_active_commit
                    || old.covered_by_retained_pair
                    || old.matching_welcome_observed
                    || welcome_observed
                    || self.sibling_recovery_request_installed(group_id, &old.request_id)?
                {
                    return Err(EngineError::SiblingRecoveryGrantActive {
                        group_id: group_id.clone(),
                    });
                }
                if old.retained_signer && !options.confirm_supersede_retained_signer {
                    return Err(
                        EngineError::SiblingRecoverySupersessionConfirmationRequired {
                            group_id: group_id.clone(),
                        },
                    );
                }
                if old.key_package_ref == kp_ref.as_slice() {
                    return Err(EngineError::GroupRecoverySourceMismatch {
                        group_id: group_id.clone(),
                    });
                }
                if old.old_device_key_hash == old_device_key_hash {
                    retained_superseded_pairs = old.retained_superseded_pairs;
                    if old.retained_signer {
                        let pair = RetainedSiblingRecoveryPair {
                            coordinator_key_hash: old.coordinator_key_hash,
                            key_package_ref: old.key_package_ref.clone(),
                        };
                        if !retained_superseded_pairs.contains(&pair) {
                            if retained_superseded_pairs.len()
                                >= MAX_RETAINED_SIBLING_RECOVERY_SUPERSEDED_PAIRS
                            {
                                return Err(EngineError::Other(
                                    "cannot retain superseded sibling recovery public pair".into(),
                                ));
                            }
                            retained_superseded_pairs.push(pair);
                        }
                    }
                }
                superseded_kp_ref = Some(old.key_package_ref);
            }

            let new_grant = ActiveSiblingRecoveryGrant {
                group_id: group_id.clone(),
                request_id,
                requester_slot: own_tag.slot(),
                coordinator_slot,
                coordinator_key_hash,
                old_device_key_hash,
                key_package_ref: kp_ref.as_slice().to_vec(),
                probe_epoch,
                probe_local_state_token: *expected_local_state_token,
                probe_unrecoverable: record.unrecoverable,
                grant_expires_at: expires_at,
                kp_not_after: lifetime.not_after(),
                retained_signer,
                offer_corroborated: options.offer_corroborated,
                user_confirmed: options.user_confirmed,
                cancelled: false,
                covered_by_active_commit: false,
                covered_by_retained_pair: false,
                matching_welcome_observed: false,
                baseline_intact,
                retained_superseded_pairs,
            };
            // Persist the new active grant (including carried-forward pairs)
            // BEFORE deleting superseded private material; any persistence
            // failure rolls back the transaction and leaves the old grant active.
            store.put_active_sibling_recovery_grant(&new_grant)?;
            issued.kind = PrivateKeyPackageKind::SiblingRecovery {
                group_id: group_id.clone(),
                grant_expires_at: Some(expires_at),
            };
            private_storage(storage)?.put_issued_private_key_package(&issued)?;
            if let Some(old_ref) = superseded_kp_ref
                && let Some(old_kp) = crate::private_key_packages::issued_record(storage, &old_ref)?
                && matches!(
                    old_kp.kind,
                    PrivateKeyPackageKind::SiblingRecovery {
                        group_id: ref target_group,
                        ..
                    } if target_group == group_id
                )
            {
                crate::private_key_packages::delete_issued(storage, &old_kp)?;
            }
            Ok::<_, EngineError>(())
        })?;

        Ok(SiblingRecoveryMessage::Grant(SiblingRecoveryGrant {
            group_id: group_id.clone(),
            request_id,
            to: coordinator_slot,
            expires_at,
            old_device_key_hash,
            coordinator_key_hash,
            key_package: key_package.bytes().to_vec(),
            device_signature,
        }))
    }

    /// Pre-fetch R9 ratchet-tree inspection for a `kind 479` `recovery_welcome`
    /// carrying an external `ratchet_tree` reference. Does not consume the
    /// KeyPackage on `Ready` or `Hold` (recording `matching_welcome_observed`
    /// on `Ready`), while a `GateDecision::RefuseAndDiscard` refusal discards
    /// the active grant, deletes its unused private KeyPackage, and resolves
    /// any covered `Disbanding`/`Leaving` gate.
    pub fn inspect_sibling_recovery_welcome_for_ratchet_tree_fetch(
        &mut self,
        message_id: &MessageId,
        sender_slot: DeviceSlotId,
        welcome_envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        created_at: Option<Timestamp>,
    ) -> Result<RatchetTreeFetchInspection, EngineError> {
        let SiblingRecoveryMessage::RecoveryWelcome(rw) = welcome_envelope else {
            return Ok(RatchetTreeFetchInspection::Rejected(
                EngineError::InvalidWelcome,
            ));
        };
        let eval = match self.evaluate_recovery_welcome_gate(sender_slot, rw, expected_grant) {
            Ok(eval) => eval,
            Err(error @ EngineError::Storage(_)) => return Err(error),
            Err(error) => return Ok(RatchetTreeFetchInspection::Rejected(error)),
        };
        let GateDecision::Proceed(decision) = eval else {
            return match eval {
                GateDecision::Hold => Ok(RatchetTreeFetchInspection::Rejected(
                    EngineError::GroupRecoveryUnsettled {
                        group_id: expected_grant.group_id.clone(),
                    },
                )),
                GateDecision::RefuseAndDiscard(error) => {
                    self.discard_sibling_recovery_grant(&expected_grant.group_id)?;
                    Ok(RatchetTreeFetchInspection::Rejected(error))
                }
                GateDecision::Proceed(_) => unreachable!(),
            };
        };
        let encoded_offer =
            match self.encode_stored_offer(message_id, rw, &decision.grant, decision.live_token) {
                Ok(bytes) => bytes,
                Err(error) => return Ok(RatchetTreeFetchInspection::Rejected(error)),
            };
        let (msg, peeled) =
            self.build_recovery_welcome_messages(message_id, rw, encoded_offer, created_at);
        let inspection = self.inspect_welcome_route_for_ratchet_tree_fetch(
            &msg,
            &peeled,
            decision.route,
            false,
        )?;
        if matches!(inspection, RatchetTreeFetchInspection::Ready { .. })
            && !decision.grant.matching_welcome_observed
        {
            let mut observed = decision.grant;
            observed.matching_welcome_observed = true;
            grant_storage(self.storage.as_ref())?.put_active_sibling_recovery_grant(&observed)?;
        }
        Ok(inspection)
    }

    /// Admit a `kind 479` `recovery_welcome` on the requester against the
    /// durable [`ActiveSiblingRecoveryGrant`] and [`ExpectedSiblingRecoveryGrant`],
    /// enforcing the full `marmot#574` Installation Gate and all 5 tentative
    /// Welcome validations before mutating state or consuming `grant.key_package`.
    pub fn join_sibling_recovery_welcome(
        &mut self,
        message_id: &MessageId,
        sender_slot: DeviceSlotId,
        welcome_envelope: &SiblingRecoveryMessage,
        expected_grant: &ExpectedSiblingRecoveryGrant,
        ratchet_tree: Option<&[u8]>,
        created_at: Option<Timestamp>,
    ) -> Result<SiblingRecoveryJoinOutcome, EngineError> {
        let SiblingRecoveryMessage::RecoveryWelcome(rw) = welcome_envelope else {
            return Err(EngineError::InvalidWelcome);
        };
        if sender_slot != expected_grant.coordinator_slot
            || rw.to != expected_grant.requester_slot
            || rw.group_id != expected_grant.group_id
            || rw.request_id != expected_grant.request_id
            || rw.key_package_ref != expected_grant.key_package_ref
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: expected_grant.group_id.clone(),
            });
        }
        self.ensure_hydrated(&expected_grant.group_id)?;
        let welcome_id = sibling_recovery_welcome_id(message_id);
        let dummy_peeled = PeeledMessage {
            id: welcome_id.clone(),
            group_id: None,
            sender: Some(self.identity.self_id().clone()),
            content: PeeledContent::Welcome {
                bytes: rw.welcome.clone(),
                created_at,
                key_package_event_id: None,
                key_package_ref: None,
                ratchet_tree_reference: rw.ratchet_tree.clone(),
                pq_welcome: None,
            },
            origin: TransportMessage {
                id: welcome_id.clone(),
                payload: Vec::new(),
                timestamp: created_at.unwrap_or_default(),
                causal_deps: Vec::new(),
                source: TransportSource(SIBLING_RECOVERY_WELCOME_SOURCE.into()),
                envelope: TransportEnvelope::Welcome {
                    recipient: self.identity.self_id().clone(),
                },
            },
        };
        let content_id = crate::welcome_content::WelcomeContentId::of(&dummy_peeled)?;
        if content_id.is_settled(self.storage.as_ref())?
            && self.welcome_already_installed_for_group(
                &expected_grant.group_id,
                &welcome_id,
                &rw.welcome,
            )?
        {
            return Ok(SiblingRecoveryJoinOutcome::Installed {
                group_id: expected_grant.group_id.clone(),
            });
        }

        let decision = match self.evaluate_recovery_welcome_gate(sender_slot, rw, expected_grant)? {
            GateDecision::Hold => {
                return Ok(SiblingRecoveryJoinOutcome::PendingSettlement {
                    group_id: expected_grant.group_id.clone(),
                });
            }
            GateDecision::RefuseAndDiscard(error) => {
                self.discard_sibling_recovery_grant(&expected_grant.group_id)?;
                return Err(error);
            }
            GateDecision::Proceed(decision) => decision,
        };
        let encoded_offer =
            self.encode_stored_offer(message_id, rw, &decision.grant, decision.live_token)?;
        let (msg, peeled) =
            self.build_recovery_welcome_messages(message_id, rw, encoded_offer, created_at);

        match self.do_join_welcome(
            msg,
            (&peeled, content_id.clone()),
            decision.route,
            ratchet_tree,
        ) {
            Ok(group_id) => Ok(SiblingRecoveryJoinOutcome::Installed { group_id }),
            Err(error @ EngineError::InvalidTransition(_)) => {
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
                        local_state_token: decision.live_token,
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
    pub fn peel_stored_sibling_recovery_welcome(
        &self,
        welcome: &TransportMessage,
    ) -> Result<Option<PeeledMessage>, EngineError> {
        if welcome.source.0 != SIBLING_RECOVERY_WELCOME_SOURCE {
            return Ok(None);
        }
        let offer = StoredSiblingRecoveryOffer::decode(&welcome.payload)?;
        Ok(Some(PeeledMessage {
            id: welcome.id.clone(),
            group_id: None,
            sender: Some(self.identity.self_id().clone()),
            content: PeeledContent::Welcome {
                bytes: offer.welcome,
                created_at: (welcome.timestamp.0 != 0).then_some(welcome.timestamp),
                key_package_event_id: None,
                key_package_ref: None,
                ratchet_tree_reference: offer.ratchet_tree,
                pq_welcome: None,
            },
            origin: welcome.clone(),
        }))
    }

    /// Retire every stored `kind 479` sibling recovery rejoin offer whose
    /// `Lifetime.not_after` or `ratchet_tree.available_until` has passed, whose
    /// active grant is gone/mismatched, or whose stored format is outdated, AND
    /// retire any expired `ActiveSiblingRecoveryGrant` (`now >= kp_not_after`,
    /// resolving Outcome (3) for covered `Disbanding`/`Leaving` gates).
    pub fn retire_expired_sibling_recovery_offers(&mut self) -> Result<Vec<GroupId>, EngineError> {
        let now = self.wall_clock.now().0;
        let mut retired_groups = Vec::new();
        if let Some(store) = self.storage.sibling_recovery_grant_storage() {
            for grant in store.list_active_sibling_recovery_grants()? {
                if now >= grant.kp_not_after {
                    let gid = grant.group_id.clone();
                    if self.discard_sibling_recovery_grant(&gid)? && !retired_groups.contains(&gid)
                    {
                        retired_groups.push(gid);
                    }
                }
            }
        }
        let candidates = self.stored_rejoin_welcomes()?;
        for candidate in candidates {
            let Ok(welcome) = serde_json::from_slice::<TransportMessage>(&candidate.welcome_bytes)
            else {
                continue;
            };
            if welcome.source.0 != SIBLING_RECOVERY_WELCOME_SOURCE {
                continue;
            }
            let group_id = candidate.group_id.clone();
            let welcome_id = candidate.message_id.clone();
            let checked = self.rejoin_offers(vec![candidate]);
            if checked.every_offer_read && checked.offers.is_empty() {
                let decoded_offer = StoredSiblingRecoveryOffer::decode(&welcome.payload).ok();
                let offer_expired = decoded_offer.as_ref().is_some_and(|offer| {
                    now >= offer.kp_not_after
                        || offer
                            .ratchet_tree
                            .as_ref()
                            .is_some_and(|rt| now >= rt.available_until)
                });
                let active_grant_live = match decoded_offer.as_ref() {
                    Some(offer) => match self.active_sibling_recovery_grant(&group_id) {
                        Ok(Some(grant)) => {
                            grant.request_id == offer.request_id && now < grant.kp_not_after
                        }
                        Ok(None) => false,
                        Err(_) => continue,
                    },
                    None => false,
                };
                let carrier_inactive = match decoded_offer.as_ref() {
                    Some(offer) => match self.stored_sibling_recovery_offer_carrier_active(offer) {
                        Ok(active) => !active,
                        Err(_) => continue,
                    },
                    None => false,
                };
                if !offer_expired && active_grant_live && carrier_inactive {
                    // Withdrawn carrier (or unverifiable legacy v3 wrapper)
                    // while the active grant is still live: retire ONLY the
                    // delivery wrapper so the private KeyPackage stays intact
                    // for a valid resend (`marmot#574`).
                    self.reject_rejoin_offer_delivery_only(&welcome_id)?;
                } else {
                    self.retire_expired_rejoin_offer(&welcome_id)?;
                    // If an offer expired on `ratchet_tree.available_until` while
                    // covered, discard the active grant so Outcome (3) resolves.
                    if offer_expired {
                        let _ = self.discard_sibling_recovery_grant(&group_id)?;
                    }
                }
                if !retired_groups.contains(&group_id) {
                    retired_groups.push(group_id);
                }
            }
        }
        Ok(retired_groups)
    }

    /// Estimate the raw byte size of an inline `MLSMessage(Welcome)` for a
    /// `RecoverMembers` commit on `group_id` before staging it, so Policy A
    /// can choose external Blossom delivery upfront when oversized.
    pub fn estimate_inline_sibling_recovery_welcome_bytes(
        &self,
        group_id: &GroupId,
    ) -> Result<usize, EngineError> {
        let mls_group = self.load_mls_group(group_id)?;
        let tree_len = mls_group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(|error| EngineError::Serialize(format!("{error:?}")))?
            .len();
        Ok(tree_len.saturating_add(4096))
    }

    fn has_processed_sibling_recovery_offer(
        &self,
        group_id: &GroupId,
        mut predicate: impl FnMut(&StoredSiblingRecoveryOffer) -> bool,
    ) -> Result<bool, EngineError> {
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
                    && predicate(&offer)
                {
                    matched = true;
                    return false;
                }
                true
            },
        )?;
        Ok(matched)
    }

    /// Whether a `kind 479` sibling recovery Welcome carrying `request_id` has
    /// already been durably installed (`MessageState::Processed`) into
    /// `group_id`.
    pub fn sibling_recovery_request_installed(
        &self,
        group_id: &GroupId,
        request_id: &[u8; 32],
    ) -> Result<bool, EngineError> {
        self.has_processed_sibling_recovery_offer(group_id, |offer| offer.request_id == *request_id)
    }

    /// Whether `group_id` is currently eligible to build a requester-side
    /// `kind 479` `probe`.
    pub fn is_sibling_recovery_probe_eligible(&self, group_id: &GroupId) -> bool {
        self.requester_eligible_group(group_id).is_ok()
    }

    /// Whether `commit_id` is a `kind 479` sibling recovery Commit so
    /// `publish_confirmed` skips recording an ordinary `SiblingAdd` row that
    /// would otherwise trigger a full-history export.
    pub(crate) fn is_sibling_recovery_commit_in(
        storage: &S,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> Result<bool, EngineError> {
        let mut matched = false;
        storage.visit_messages_in_states(
            group_id,
            &[MessageState::Created, MessageState::Sent],
            EpochId(0),
            &mut |rec| {
                if matches!(
                    StoredMessagePayload::decode(&rec.payload),
                    Ok(StoredMessagePayload::StagedSiblingRecoveryWelcome {
                        origin_commit_id,
                        ..
                    }) if &origin_commit_id == commit_id
                ) || matches!(
                    StoredMessagePayload::decode(&rec.payload),
                    Ok(StoredMessagePayload::OutboundSiblingRecoveryWelcome {
                        origin: SiblingWelcomeOrigin::ConfirmedCommit(id),
                        ..
                    }) if &id == commit_id
                ) {
                    matched = true;
                    return false;
                }
                true
            },
        )?;
        Ok(matched)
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
        self.has_processed_sibling_recovery_offer(group_id, |offer| {
            offer.welcome.as_slice() == mls_welcome_bytes
        })
    }

    fn encode_stored_offer(
        &self,
        carrier_message_id: &MessageId,
        rw: &SiblingRecoveryWelcome,
        grant: &ActiveSiblingRecoveryGrant,
        live_token: [u8; 32],
    ) -> Result<Vec<u8>, EngineError> {
        // Verify the device-group carrier lookup does not silently swallow a
        // storage read error, and always bind the offer to its carrier id so
        // restart/confirmation checks verify the carrier was not withdrawn.
        let recorded_carrier = match self.storage.get_message(carrier_message_id) {
            Ok(_) | Err(StorageError::NotFound) => Some(carrier_message_id.clone()),
            Err(error) => return Err(error.into()),
        };
        StoredSiblingRecoveryOffer {
            version: StoredSiblingRecoveryOffer::VERSION,
            group_id: grant.group_id.clone(),
            request_id: grant.request_id,
            coordinator_slot: grant.coordinator_slot,
            coordinator_key_hash: grant.coordinator_key_hash,
            old_device_key_hash: grant.old_device_key_hash,
            key_package_ref: grant.key_package_ref.clone(),
            local_state_token: live_token,
            grant_expires_at: grant.grant_expires_at,
            kp_not_after: grant.kp_not_after,
            offer_corroborated: grant.offer_corroborated,
            corroborated_by_other_account: rw.corroborated_by_other_account,
            welcome: rw.welcome.clone(),
            ratchet_tree: rw.ratchet_tree.clone(),
            carrier_message_id: recorded_carrier,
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

    /// Evaluate the normative `marmot#574` Installation Gate for an incoming
    /// `recovery_welcome` without mutating group state or consuming keys
    /// (durably recording `matching_welcome_observed = true` when holding on
    /// `PendingSettlement`; callers perform any `RefuseAndDiscard` cleanup
    /// cleanly outside read-only paths).
    fn evaluate_recovery_welcome_gate(
        &self,
        sender_slot: DeviceSlotId,
        rw: &SiblingRecoveryWelcome,
        expected_grant: &ExpectedSiblingRecoveryGrant,
    ) -> Result<GateDecision, EngineError> {
        let group_id = &expected_grant.group_id;
        if sender_slot != expected_grant.coordinator_slot
            || rw.to != expected_grant.requester_slot
            || rw.group_id != *group_id
            || rw.request_id != expected_grant.request_id
            || rw.key_package_ref != expected_grant.key_package_ref
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        let Some(active_grant) = self.active_sibling_recovery_grant(group_id)? else {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        };
        // A Welcome for a superseded or non-matching grant MUST be rejected
        // WITHOUT discarding `active_grant` or `active_grant`'s private keys!
        if sender_slot != active_grant.coordinator_slot
            || rw.to != active_grant.requester_slot
            || rw.group_id != active_grant.group_id
            || rw.request_id != active_grant.request_id
            || rw.key_package_ref != active_grant.key_package_ref
            || expected_grant.coordinator_key_hash != active_grant.coordinator_key_hash
            || expected_grant.old_device_key_hash != active_grant.old_device_key_hash
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }

        let now = self.wall_clock.now().0;
        let refused_mismatch = || {
            GateDecision::RefuseAndDiscard(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            })
        };
        // Refusal checks (discard active_grant + unused private keys):
        // Disbanded, Reinitialized, unrelated-removed, or past `kp_not_after`
        // or `ratchet_tree.available_until` (NEVER `grant.expires_at`).
        if self.storage.disband_tombstone(group_id)?.is_some()
            || self.epoch_manager.is_disbanded(group_id)
            || self.has_reinit_tombstone(group_id)?
            || self.epoch_manager.is_reinitialized(group_id)
            || now >= active_grant.kp_not_after
            || rw
                .ratchet_tree
                .as_ref()
                .is_some_and(|rt| now >= rt.available_until)
        {
            return Ok(refused_mismatch());
        }
        self.ensure_group_live(group_id)?;
        let record = self.live_group_record(group_id)?;
        if record.disbanded.is_some()
            || record.reinitialized.is_some()
            || (record.removed
                && !active_grant.covered_by_active_commit
                && !active_grant.covered_by_retained_pair)
        {
            return Ok(refused_mismatch());
        }
        if self.new_protocol_profile == ProtocolProfile::Current
            && record.protocol_profile == ProtocolProfile::Legacy
        {
            return Ok(refused_mismatch());
        }
        let mls_group = self.load_mls_group(group_id)?;
        if crate::app_components::group_requires_device_roster(&mls_group)? {
            return Ok(refused_mismatch());
        }

        // Hold check: `PendingPublish`, `Merging`, or `Recovering` (or a live
        // pending commit) holds without mutating state or discarding keys,
        // while durably recording that a matching `recovery_welcome` was
        // observed so timeout supersession remains refused across settlement
        // and restart (`marmot#574`).
        if self.epoch_manager.state(group_id).is_some_and(|state| {
            matches!(
                state,
                cgka_traits::engine_state::EpochState::PendingPublish { .. }
                    | cgka_traits::engine_state::EpochState::Merging { .. }
                    | cgka_traits::engine_state::EpochState::Recovering { .. }
            )
        }) || mls_group.pending_commit().is_some()
        {
            if !active_grant.matching_welcome_observed {
                let mut observed = active_grant;
                observed.matching_welcome_observed = true;
                grant_storage(self.storage.as_ref())?
                    .put_active_sibling_recovery_grant(&observed)?;
            }
            return Ok(GateDecision::Hold);
        }

        let live_token: [u8; 32] =
            Sha256::digest(mls_group.epoch_authenticator().as_slice()).into();
        let offer_corroborated =
            active_grant.offer_corroborated || expected_grant.corroborated_by_other_account;
        let corroboration_downgraded = offer_corroborated && !rw.corroborated_by_other_account;
        // At probe time no local gate (`Leaving`, `Disbanding`, `Reinitializing`)
        // was active; a gate started after probe time changes the probe baseline
        // and disqualifies automatic installation (requiring fresh confirmation).
        let post_probe_gate_changed = self.leave_in_progress(group_id)?
            || self.disbanding_in_progress(group_id)?
            || self.reinitializing_in_progress(group_id)?;
        let baseline_ok = if post_probe_gate_changed || active_grant.covered_by_retained_pair {
            false
        } else if active_grant.covered_by_active_commit {
            active_grant.baseline_intact
        } else {
            active_grant.baseline_intact && live_token == active_grant.probe_local_state_token
        };

        let (allow_auto_install, require_local_assurance, require_epoch_advance_above) =
            if active_grant.cancelled || !baseline_ok || corroboration_downgraded {
                (false, false, None)
            } else if active_grant.probe_unrecoverable {
                (true, false, None)
            } else if active_grant.user_confirmed {
                (expected_grant.allow_auto_install, false, None)
            } else {
                // Automatic usable-copy grant: requires corroboration in the
                // Welcome, local assurance (`authored_group_mutation == Some(false)`
                // + no owed invites / retained non-reinvite intents + caller
                // `allow_auto_install`), and `GroupContext.epoch > probe.epoch`.
                let ok = rw.corroborated_by_other_account && expected_grant.allow_auto_install;
                (ok, ok, ok.then_some(active_grant.probe_epoch).flatten())
            };

        let route = WelcomeRoute::SiblingRecovery {
            from: sender_slot,
            key_package_ref: rw.key_package_ref.clone(),
            expected_group_id: group_id.clone(),
            expected_coordinator_key_hash: active_grant.coordinator_key_hash,
            expected_old_device_key_hash: active_grant.old_device_key_hash,
            expected_local_state_token: Some(live_token),
            kp_not_after: active_grant.kp_not_after,
            ratchet_tree_available_until: rw.ratchet_tree.as_ref().map(|rt| rt.available_until),
            allow_auto_install,
            require_local_assurance,
            require_epoch_advance_above,
        };
        Ok(GateDecision::Proceed(Box::new(ProceedGate {
            grant: active_grant,
            live_token,
            route,
        })))
    }

    fn build_recovery_welcome_messages(
        &self,
        message_id: &MessageId,
        rw: &SiblingRecoveryWelcome,
        encoded_offer: Vec<u8>,
        created_at: Option<Timestamp>,
    ) -> (TransportMessage, PeeledMessage) {
        let msg = TransportMessage {
            id: sibling_recovery_welcome_id(message_id),
            payload: encoded_offer,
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
                bytes: rw.welcome.clone(),
                created_at,
                key_package_event_id: None,
                key_package_ref: None,
                ratchet_tree_reference: rw.ratchet_tree.clone(),
                pq_welcome: None,
            },
            origin: msg.clone(),
        };
        (msg, peeled)
    }
}

/// Whether a usable local copy of `group_id` is eligible for automatic
/// (non-prompting) sibling recovery Welcome installation.
pub(crate) fn usable_copy_allows_sibling_recovery_auto_install<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
) -> Result<bool, EngineError> {
    if storage.group_authored_mutation(group_id)? != Some(false) {
        return Ok(false);
    }
    if storage
        .list_own_commit_intents(Some(group_id))?
        .iter()
        .any(|intent| intent.reinvite.is_none())
    {
        return Ok(false);
    }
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
    Ok(!has_owed_invite)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::ratchet_tree_reference::{RatchetTreeLocator, RatchetTreeReference};
    use openmls::prelude::{
        BasicCredential, Capabilities, CredentialType, CredentialWithKey,
        KeyPackage as MlsKeyPackage, MlsGroup, MlsGroupCreateConfig, MlsMessageOut,
        SignatureScheme,
    };
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use openmls_traits::crypto::OpenMlsCrypto as _;

    fn sample_mls_artifacts(suite: Ciphersuite) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let provider = OpenMlsRustCrypto::default();
        let crypto = crate::provider::new_crypto();
        let creator_signer =
            SignatureKeyPair::generate(&crypto, suite.signature_algorithm()).unwrap();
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
            &creator_signer.signer(&crypto),
            &group_cfg,
            CredentialWithKey {
                credential: BasicCredential::new(vec![0x01; 32]).into(),
                signature_key: creator_signer.public().into(),
            },
        )
        .unwrap();
        let member_signer =
            SignatureKeyPair::generate(&crypto, suite.signature_algorithm()).unwrap();
        let member_kp = MlsKeyPackage::builder()
            .leaf_node_capabilities(caps)
            .build(
                suite,
                &provider,
                &member_signer.signer(&crypto),
                CredentialWithKey {
                    credential: BasicCredential::new(vec![0x02; 32]).into(),
                    signature_key: member_signer.public().into(),
                },
            )
            .unwrap();
        let kp_ref = member_kp
            .key_package()
            .hash_ref(&crypto)
            .unwrap()
            .as_slice()
            .to_vec();
        let kp_bytes = MlsMessageOut::from(member_kp.key_package().clone())
            .tls_serialize_detached()
            .unwrap();
        let (_, welcome_out, _) = group
            .add_members(
                &provider,
                &creator_signer.signer(&crypto),
                &[member_kp.key_package().clone()],
            )
            .unwrap();
        let welcome_bytes = welcome_out.tls_serialize_detached().unwrap();
        (kp_bytes, kp_ref, welcome_bytes)
    }

    #[test]
    fn normative_test_vector_0x0001_ed25519_matches_spec_verbatim() {
        let crypto = crate::provider::new_crypto();
        let group_id = GroupId::new(hex::decode("000102030405060708090a0b0c0d0e0f").unwrap());
        let request_id = [0x11_u8; 32];
        let expires_at = 1_798_560_000_u64;
        let coordinator_slot = [0xaa_u8; 32];
        let coordinator_key_hash = [0x55_u8; 32];
        let key_package_tls = hex::decode("deadbeef").unwrap();

        let seed = [0x66_u8; 32];
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pub_key = signing_key.verifying_key().to_bytes();
        assert_eq!(
            hex::encode(pub_key),
            "34b4d9043156cb6dcf0beb0a2949b7559c940d2bcb6dbe8c53a9b30278e3a746"
        );
        let old_device_key_hash: [u8; 32] = Sha256::digest(pub_key).into();
        assert_eq!(
            hex::encode(old_device_key_hash),
            "f7b7676c94df7e8fd9998e38f9fff04d8588b00d1801764e3f1877a3feae4477"
        );

        let tbs = sibling_recovery_grant_tbs(
            &group_id,
            &request_id,
            expires_at,
            &coordinator_slot,
            &old_device_key_hash,
            &coordinator_key_hash,
            &key_package_tls,
        )
        .unwrap();
        assert_eq!(tbs.len(), 191);
        assert_eq!(
            hex::encode(Sha256::digest(&tbs)),
            "a06e6dc7abaa3edd1e3a4b589f1b45153b07be0dceed6f682ce394a9d895cbf8"
        );

        let kp =
            SignatureKeyPair::from_raw(SignatureScheme::ED25519, seed.to_vec(), pub_key.to_vec());
        let sig = kp.signer(&crypto).sign(&tbs).unwrap();
        assert_eq!(sig.len(), 64);
        assert_eq!(
            hex::encode(&sig),
            "ccae60963d8fc93326ebbcf9cc43328270c6024930a60c48706d14061fbadbc6\
             fdc767794c03da11632ccbe7db11517ba096f8c1f360377c9009d9d5102b950c"
        );
        crypto
            .verify_signature(SignatureScheme::ED25519, &tbs, &pub_key, &sig)
            .expect("Ed25519 spec vector signature must verify via OpenMlsCrypto");
    }

    #[test]
    fn normative_test_vector_0x0020_mldsa44_matches_spec_verbatim_and_accepts_hedged() {
        use ml_dsa::{MlDsa44, SigningKey};

        let crypto = crate::provider::new_crypto();
        let group_id = GroupId::new(hex::decode("000102030405060708090a0b0c0d0e0f").unwrap());
        let request_id = [0x11_u8; 32];
        let expires_at = 1_798_560_000_u64;
        let coordinator_slot = [0xaa_u8; 32];
        let coordinator_key_hash = [0x55_u8; 32];
        let key_package_tls = hex::decode("deadbeef").unwrap();

        let seed_bytes: [u8; 32] =
            hex::decode("0000000000000000000000000000000000000000000000000000000000000001")
                .unwrap()
                .try_into()
                .unwrap();
        let ml_seed = ml_dsa::B32::from(seed_bytes);
        let sk = SigningKey::<MlDsa44>::from_seed(&ml_seed);
        let pk_bytes = sk.as_ref().encode();
        assert_eq!(pk_bytes.len(), 1_312);
        let old_device_key_hash: [u8; 32] = Sha256::digest(pk_bytes.as_slice()).into();
        assert_eq!(
            hex::encode(old_device_key_hash),
            "40e1dc0c5dabf496225cf8d8883d1862c899d15c4956c4805d52ec028fca5eee"
        );

        let tbs = sibling_recovery_grant_tbs(
            &group_id,
            &request_id,
            expires_at,
            &coordinator_slot,
            &old_device_key_hash,
            &coordinator_key_hash,
            &key_package_tls,
        )
        .unwrap();
        assert_eq!(tbs.len(), 191);
        assert_eq!(
            hex::encode(Sha256::digest(&tbs)),
            "a759581f8bdb1ea664b9380fd9e9f1ecbc10ad6a9d3ad2bf6520b9001f1b49e6"
        );

        // Deterministic Pure FIPS 204 ML-DSA-44 with empty context "" (domain_sep = [0x00, 0x00], rnd = 0^32).
        let det_sig = sk
            .expanded_key()
            .sign_internal(&[&[0x00_u8, 0x00_u8], &tbs], &ml_dsa::B32::from([0u8; 32]));
        let det_sig_bytes = det_sig.encode();
        assert_eq!(det_sig_bytes.len(), 2_420);
        assert_eq!(
            hex::encode(Sha256::digest(det_sig_bytes.as_slice())),
            "4a119777f2acf36731aee226a8ec67ec1741703dfc514765201c2cb2ebcb06d2"
        );
        assert_eq!(
            hex::encode(&det_sig_bytes.as_slice()[..16]),
            "630c4533848dddead42167c7e9caa922"
        );
        assert_eq!(
            hex::encode(&det_sig_bytes.as_slice()[det_sig_bytes.len() - 16..]),
            "000000000000000000000000111d2f3d"
        );
        crypto
            .verify_signature(
                SignatureScheme::MLDSA44,
                &tbs,
                pk_bytes.as_slice(),
                det_sig_bytes.as_slice(),
            )
            .expect("Deterministic ML-DSA-44 spec vector must verify via OpenMlsCrypto");

        // Hedged ML-DSA-44 signature (non-zero random `rnd`) must ALSO verify!
        let hedged_sig = sk.expanded_key().sign_internal(
            &[&[0x00_u8, 0x00_u8], &tbs],
            &ml_dsa::B32::from([0x42_u8; 32]),
        );
        let hedged_bytes = hedged_sig.encode();
        assert_ne!(hedged_bytes.as_slice(), det_sig_bytes.as_slice());
        assert_eq!(hedged_bytes.len(), 2_420);
        crypto
            .verify_signature(
                SignatureScheme::MLDSA44,
                &tbs,
                pk_bytes.as_slice(),
                hedged_bytes.as_slice(),
            )
            .expect("Hedged ML-DSA-44 signature must verify via OpenMlsCrypto");
    }

    #[test]
    fn sibling_recovery_v1_codec_round_trips_all_four_messages_classical_and_pq() {
        let gid = GroupId::new(vec![0xaa; 16]);
        let req_id = [0xbb; 32];
        let to_slot = [0xcc; 32];

        let probe_stable = SiblingRecoveryMessage::Probe(SiblingRecoveryProbe {
            group_id: gid.clone(),
            request_id: req_id,
            expires_at: 1_800_000_000,
            old_device_key_hash: [0x34; 32],
            tip: Some(SiblingRecoveryProbeTip {
                epoch: EpochId(5),
                epoch_authenticator_hash: [0x12; 32],
            }),
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&probe_stable.encode().unwrap()).unwrap(),
            probe_stable
        );

        let probe_unrecoverable = SiblingRecoveryMessage::Probe(SiblingRecoveryProbe {
            group_id: gid.clone(),
            request_id: req_id,
            expires_at: 1_800_000_000,
            old_device_key_hash: [0x34; 32],
            tip: None,
        });
        let encoded_unrec = probe_unrecoverable.encode().unwrap();
        assert!(encoded_unrec.contains(r#""epoch":null"#));
        assert!(encoded_unrec.contains(r#""epoch_authenticator_hash":null"#));
        assert_eq!(
            SiblingRecoveryMessage::decode(&encoded_unrec).unwrap(),
            probe_unrecoverable
        );

        let offer = SiblingRecoveryMessage::Offer(SiblingRecoveryOffer {
            group_id: gid.clone(),
            request_id: req_id,
            to: to_slot,
            expires_at: 1_800_000_060,
            epoch: EpochId(9),
            epoch_authenticator_hash: [0x11; 32],
            already_converged: false,
            corroborated_by_other_account: true,
            coordinator_key_hash: [0x44; 32],
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&offer.encode().unwrap()).unwrap(),
            offer
        );

        let (kp_0001, kp_ref_0001, welcome_0001) =
            sample_mls_artifacts(crate::engine::DEFAULT_CIPHERSUITE);
        let grant = SiblingRecoveryMessage::Grant(SiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: req_id,
            to: to_slot,
            expires_at: 1_800_000_120,
            old_device_key_hash: [0x34; 32],
            coordinator_key_hash: [0x44; 32],
            key_package: kp_0001,
            device_signature: vec![0x9a; 64],
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&grant.encode().unwrap()).unwrap(),
            grant
        );

        let inline_rw = SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
            group_id: gid.clone(),
            request_id: req_id,
            to: to_slot,
            key_package_ref: kp_ref_0001.clone(),
            corroborated_by_other_account: true,
            welcome: welcome_0001.clone(),
            relays: vec!["wss://relay.example".into()],
            ratchet_tree: None,
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&inline_rw.encode().unwrap()).unwrap(),
            inline_rw
        );

        let ext_rw = SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
            group_id: gid.clone(),
            request_id: req_id,
            to: to_slot,
            key_package_ref: kp_ref_0001,
            corroborated_by_other_account: false,
            welcome: welcome_0001,
            relays: vec!["wss://relay.example".into()],
            ratchet_tree: Some(RatchetTreeReference {
                version: 1,
                blob_sha256: [0xee; 32],
                blob_size: 4096,
                available_until: 1_800_100_000,
                locators: vec![RatchetTreeLocator {
                    kind: "blossom-v1".into(),
                    value: format!("https://blossom.example/{}", "ee".repeat(32)),
                }],
            }),
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&ext_rw.encode().unwrap()).unwrap(),
            ext_rw
        );

        // 0x0020 (ML-DSA-44) recovery_welcome carries 48-byte (96 hex chars) key_package_ref.
        let (_, kp_ref_0020, welcome_0020) = sample_mls_artifacts(
            Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        );
        assert_eq!(kp_ref_0020.len(), 48);
        let pq_rw = SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
            group_id: gid,
            request_id: req_id,
            to: to_slot,
            key_package_ref: kp_ref_0020,
            corroborated_by_other_account: true,
            welcome: welcome_0020,
            relays: vec!["wss://relay.example".into()],
            ratchet_tree: None,
        });
        assert_eq!(
            SiblingRecoveryMessage::decode(&pq_rw.encode().unwrap()).unwrap(),
            pq_rw
        );
    }

    #[test]
    fn sibling_recovery_v1_codec_rejects_malformed_duplicate_noncanonical_and_legacy_572_payloads()
    {
        let gid = GroupId::new(vec![0xaa; 16]);
        let probe = SiblingRecoveryMessage::Probe(SiblingRecoveryProbe {
            group_id: gid.clone(),
            request_id: [0xbb; 32],
            expires_at: 1_800_000_000,
            old_device_key_hash: [0x22; 32],
            tip: Some(SiblingRecoveryProbeTip {
                epoch: EpochId(1),
                epoch_authenticator_hash: [0x11; 32],
            }),
        });
        let encoded = probe.encode().unwrap();
        assert_eq!(SiblingRecoveryMessage::decode(&encoded).unwrap(), probe);

        // Unknown field rejected
        assert!(
            SiblingRecoveryMessage::decode(&encoded.replacen('}', r#","extra":1}"#, 1)).is_err()
        );

        // Duplicate field (literal AND unicode-escaped) rejected
        let dup_lit = encoded.replacen(
            r#""expires_at":1800000000"#,
            r#""expires_at":1800000000,"expires_at":1800000000"#,
            1,
        );
        assert!(SiblingRecoveryMessage::decode(&dup_lit).is_err());
        let dup_escaped = encoded.replacen(r#""v":1"#, r#""v":1,"\u0076":1"#, 1);
        assert!(SiblingRecoveryMessage::decode(&dup_escaped).is_err());

        // Wrong version / missing version rejected
        assert!(SiblingRecoveryMessage::decode(&encoded.replace(r#""v":1"#, r#""v":2"#)).is_err());
        assert!(SiblingRecoveryMessage::decode(&encoded.replace(r#""v":1,"#, "")).is_err());

        // Non-canonical JSON integers rejected (float, exponent, -0, > 2^53-1)
        for bad_int in ["1.0", "1e2", "1E2", "-0", "-1", "01", "9007199254740992"] {
            let mutated = encoded.replace(r#""epoch":1"#, &format!(r#""epoch":{bad_int}"#));
            assert!(
                SiblingRecoveryMessage::decode(&mutated).is_err(),
                "expected rejection for non-canonical integer {bad_int}"
            );
        }

        // Uppercase hex, 0x prefix, odd-length hex rejected
        assert!(SiblingRecoveryMessage::decode(&encoded.replace("aa", "AA")).is_err());
        assert!(
            SiblingRecoveryMessage::decode(&encoded.replace(
                &format!(r#""group_id":"{}""#, "aa".repeat(16)),
                &format!(r#""group_id":"0x{}""#, "aa".repeat(16)),
            ))
            .is_err()
        );
        assert!(
            SiblingRecoveryMessage::decode(&encoded.replace(
                &format!(r#""group_id":"{}""#, "aa".repeat(16)),
                r#""group_id":"aaa""#,
            ))
            .is_err()
        );

        // Mismatched null pair on probe rejected
        let null_epoch_only = encoded.replace(r#""epoch":1"#, r#""epoch":null"#);
        assert!(SiblingRecoveryMessage::decode(&null_epoch_only).is_err());
        let null_auth_only = encoded.replace(
            &format!(r#""epoch_authenticator_hash":"{}""#, "11".repeat(32)),
            r#""epoch_authenticator_hash":null"#,
        );
        assert!(SiblingRecoveryMessage::decode(&null_auth_only).is_err());
        // Omitting epoch or epoch_authenticator_hash (either one or both) MUST be rejected.
        let omitted_epoch = encoded.replace(r#","epoch":1"#, "");
        assert!(SiblingRecoveryMessage::decode(&omitted_epoch).is_err());
        let omitted_both = encoded.replace(r#","epoch":1"#, "").replace(
            &format!(r#","epoch_authenticator_hash":"{}""#, "11".repeat(32)),
            "",
        );
        assert!(SiblingRecoveryMessage::decode(&omitted_both).is_err());
        let omitted_epoch_with_null_auth = encoded.replace(r#","epoch":1"#, "").replace(
            &format!(r#""epoch_authenticator_hash":"{}""#, "11".repeat(32)),
            r#""epoch_authenticator_hash":null"#,
        );
        assert!(SiblingRecoveryMessage::decode(&omitted_epoch_with_null_auth).is_err());
        let null_epoch_with_omitted_auth =
            encoded.replace(r#""epoch":1"#, r#""epoch":null"#).replace(
                &format!(r#","epoch_authenticator_hash":"{}""#, "11".repeat(32)),
                "",
            );
        assert!(SiblingRecoveryMessage::decode(&null_epoch_with_omitted_auth).is_err());
        // Explicitly setting both to null succeeds.
        let both_null = encoded.replace(r#""epoch":1"#, r#""epoch":null"#).replace(
            &format!(r#""epoch_authenticator_hash":"{}""#, "11".repeat(32)),
            r#""epoch_authenticator_hash":null"#,
        );
        assert!(matches!(
            SiblingRecoveryMessage::decode(&both_null).unwrap(),
            SiblingRecoveryMessage::Probe(p) if p.tip.is_none()
        ));

        // > 128 KiB control message rejected
        let mut huge_probe = encoded.clone();
        huge_probe.push_str(&" ".repeat(MAX_SIBLING_RECOVERY_CONTROL_BODY_BYTES));
        assert!(SiblingRecoveryMessage::decode(&huge_probe).is_err());

        // Unpadded base64 rejected on grant
        let (kp_bytes, kp_ref, welcome_bytes) =
            sample_mls_artifacts(crate::engine::DEFAULT_CIPHERSUITE);
        let grant = SiblingRecoveryMessage::Grant(SiblingRecoveryGrant {
            group_id: gid.clone(),
            request_id: [0xbb; 32],
            to: [0xcc; 32],
            expires_at: 1_800_000_120,
            old_device_key_hash: [0x34; 32],
            coordinator_key_hash: [0x44; 32],
            key_package: kp_bytes,
            device_signature: vec![0x9a; 64],
        });
        let grant_json = grant.encode().unwrap();
        let unpadded = grant_json.replace('=', "");
        if unpadded != grant_json {
            assert!(SiblingRecoveryMessage::decode(&unpadded).is_err());
        }

        // Duplicate nested keys inside ratchet_tree and locators rejected
        let ext_rw = SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
            group_id: gid,
            request_id: [0xbb; 32],
            to: [0xcc; 32],
            key_package_ref: kp_ref,
            corroborated_by_other_account: true,
            welcome: welcome_bytes,
            relays: vec!["wss://relay.example".into()],
            ratchet_tree: Some(RatchetTreeReference {
                version: 1,
                blob_sha256: [0xee; 32],
                blob_size: 4096,
                available_until: 1_800_100_000,
                locators: vec![RatchetTreeLocator {
                    kind: "blossom-v1".into(),
                    value: format!("https://blossom.example/{}", "ee".repeat(32)),
                }],
            }),
        });
        let ext_json = ext_rw.encode().unwrap();
        let dup_tree = ext_json.replacen(
            r#""blob_size":4096"#,
            r#""blob_size":4096,"blob_size":4096"#,
            1,
        );
        assert!(SiblingRecoveryMessage::decode(&dup_tree).is_err());
        let dup_loc = ext_json.replacen(
            r#""kind":"blossom-v1""#,
            r#""kind":"blossom-v1","kind":"blossom-v1""#,
            1,
        );
        assert!(SiblingRecoveryMessage::decode(&dup_loc).is_err());

        // Omitting `ratchet_tree` from `recovery_welcome` MUST be rejected,
        // while explicitly passing `"ratchet_tree":null` MUST succeed.
        let inline_rw = SiblingRecoveryMessage::RecoveryWelcome(SiblingRecoveryWelcome {
            group_id: GroupId::new(vec![0xaa; 16]),
            request_id: [0xbb; 32],
            to: [0xcc; 32],
            key_package_ref: sample_mls_artifacts(crate::engine::DEFAULT_CIPHERSUITE).1,
            corroborated_by_other_account: true,
            welcome: sample_mls_artifacts(crate::engine::DEFAULT_CIPHERSUITE).2,
            relays: vec!["wss://relay.example".into()],
            ratchet_tree: None,
        });
        let inline_json = inline_rw.encode().unwrap();
        assert!(SiblingRecoveryMessage::decode(&inline_json).is_ok());
        let omitted_rt = inline_json.replace(r#","ratchet_tree":null"#, "");
        assert_ne!(omitted_rt, inline_json);
        assert!(SiblingRecoveryMessage::decode(&omitted_rt).is_err());

        // Exact legacy `#572` / `0.26.0-rc.3` wire payloads MUST be rejected fail-closed!
        let legacy_572_probe = format!(
            r#"{{"type":"probe","group_id":"{}","request_id":"{}","expires_at":1800000000,"epoch":5,"epoch_authenticator_hash":"{}","device_key_hash":"{}","recent_own_message_ids":[],"recent_own_message_ids_truncated":false,"unrecoverable":false}}"#,
            "aa".repeat(16),
            "bb".repeat(32),
            "11".repeat(32),
            "22".repeat(32),
        );
        assert!(SiblingRecoveryMessage::decode(&legacy_572_probe).is_err());

        let legacy_572_probe_response = format!(
            r#"{{"type":"probe_response","group_id":"{}","request_id":"{}","expires_at":1800000060,"source":{{"epoch":9,"epoch_authenticator_hash":"{}","leaf_index":2,"leaf_hash":"{}","device_key_hash":"{}","coordinator_key_hash":"{}"}},"already_converged":false,"corroborated_by_other_account":true,"local_history_floor_epoch":0,"local_history_floor_timestamp":0,"missing_own_message_ids":[]}}"#,
            "aa".repeat(16),
            "bb".repeat(32),
            "11".repeat(32),
            "22".repeat(32),
            "33".repeat(32),
            "44".repeat(32),
        );
        assert!(SiblingRecoveryMessage::decode(&legacy_572_probe_response).is_err());

        let legacy_572_grant = format!(
            r#"{{"type":"grant","group_id":"{}","request_id":"{}","expires_at":1800000120,"to":"{}","source":{{"epoch":9,"epoch_authenticator_hash":"{}","leaf_index":2,"leaf_hash":"{}","device_key_hash":"{}","coordinator_key_hash":"{}"}},"key_package":{{"bytes":"AQIDBA==","protocol_profile":"current"}},"device_signature":"{}","requester_unrecoverable":false}}"#,
            "aa".repeat(16),
            "bb".repeat(32),
            "cc".repeat(32),
            "11".repeat(32),
            "22".repeat(32),
            "33".repeat(32),
            "44".repeat(32),
            encode_base64_standard(&[0x9a; 64]),
        );
        assert!(SiblingRecoveryMessage::decode(&legacy_572_grant).is_err());

        let legacy_572_rw = format!(
            r#"{{"type":"recovery_welcome","group_id":"{}","request_id":"{}","to":"{}","welcome":"AQIDBA=="}}"#,
            "aa".repeat(16),
            "bb".repeat(32),
            "cc".repeat(32),
        );
        assert!(SiblingRecoveryMessage::decode(&legacy_572_rw).is_err());
    }

    /// Independent hand-crafted raw JSON wire fixtures per `marmot#574` v1
    /// schema (`features/sibling-recovery.md` — Conformance Case 9 & normative
    /// wire grammar). Every payload is constructed directly as a raw JSON
    /// document (NOT round-tripped from Rust structs), testing both valid
    /// acceptance (classical `0x0001` & PQ `0x0020`, inline & external
    /// `ratchet_tree`) and strict fail-closed rejection.
    #[test]
    fn independent_hand_crafted_wire_fixtures_match_marmot_574_v1_schema() {
        let gid_hex = "000102030405060708090a0b0c0d0e0f";
        let req_hex = "1111111111111111111111111111111111111111111111111111111111111111";
        let to_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let old_kh_0001 = "f7b7676c94df7e8fd9998e38f9fff04d8588b00d1801764e3f1877a3feae4477";
        let coord_kh_hex = "5555555555555555555555555555555555555555555555555555555555555555";
        let auth_hex = "2222222222222222222222222222222222222222222222222222222222222222";
        let blob_sha = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

        // 1. Valid `probe` with canonical tip
        let raw_probe_tip = format!(
            r#"{{"v":1,"type":"probe","group_id":"{gid_hex}","request_id":"{req_hex}","expires_at":1798560000,"old_device_key_hash":"{old_kh_0001}","epoch":7,"epoch_authenticator_hash":"{auth_hex}"}}"#
        );
        match SiblingRecoveryMessage::decode(&raw_probe_tip).unwrap() {
            SiblingRecoveryMessage::Probe(p) => {
                assert_eq!(
                    p.group_id.as_slice(),
                    hex::decode(gid_hex).unwrap().as_slice()
                );
                assert_eq!(p.request_id, [0x11; 32]);
                assert_eq!(p.expires_at, 1_798_560_000);
                assert_eq!(
                    p.old_device_key_hash.as_slice(),
                    hex::decode(old_kh_0001).unwrap().as_slice()
                );
                let tip = p.tip.expect("probe tip");
                assert_eq!(tip.epoch, EpochId(7));
                assert_eq!(tip.epoch_authenticator_hash, [0x22; 32]);
            }
            other => panic!("expected Probe, got {other:?}"),
        }

        // 2. Valid `probe` for Unrecoverable copy (`epoch: null, epoch_authenticator_hash: null`)
        let raw_probe_null = format!(
            r#"{{"v":1,"type":"probe","group_id":"{gid_hex}","request_id":"{req_hex}","expires_at":1798560000,"old_device_key_hash":"{old_kh_0001}","epoch":null,"epoch_authenticator_hash":null}}"#
        );
        match SiblingRecoveryMessage::decode(&raw_probe_null).unwrap() {
            SiblingRecoveryMessage::Probe(p) => assert!(p.tip.is_none()),
            other => panic!("expected null Probe, got {other:?}"),
        }

        // 3. Valid `offer` (both advancing & already_converged)
        let raw_offer = format!(
            r#"{{"v":1,"type":"offer","group_id":"{gid_hex}","request_id":"{req_hex}","to":"{to_hex}","expires_at":1798560060,"epoch":12,"epoch_authenticator_hash":"{auth_hex}","already_converged":false,"corroborated_by_other_account":true,"coordinator_key_hash":"{coord_kh_hex}"}}"#
        );
        match SiblingRecoveryMessage::decode(&raw_offer).unwrap() {
            SiblingRecoveryMessage::Offer(o) => {
                assert_eq!(o.to, [0xaa; 32]);
                assert_eq!(o.epoch, EpochId(12));
                assert!(!o.already_converged);
                assert!(o.corroborated_by_other_account);
                assert_eq!(o.coordinator_key_hash, [0x55; 32]);
            }
            other => panic!("expected Offer, got {other:?}"),
        }

        // 4. Valid `grant` (classical `0x0001` Ed25519 + PQ `0x0020` ML-DSA-44)
        let (kp_0001, kp_ref_0001, welcome_0001) =
            sample_mls_artifacts(crate::engine::DEFAULT_CIPHERSUITE);
        let sig_0001 = hex::decode(
            "ccae60963d8fc93326ebbcf9cc43328270c6024930a60c48706d14061fbadbc6\
             fdc767794c03da11632ccbe7db11517ba096f8c1f360377c9009d9d5102b950c",
        )
        .unwrap();
        let raw_grant_0001 = format!(
            r#"{{"v":1,"type":"grant","group_id":"{gid_hex}","request_id":"{req_hex}","to":"{to_hex}","expires_at":1798560000,"old_device_key_hash":"{old_kh_0001}","coordinator_key_hash":"{coord_kh_hex}","key_package":"{}","device_signature":"{}"}}"#,
            encode_base64_standard(&kp_0001),
            encode_base64_standard(&sig_0001),
        );
        match SiblingRecoveryMessage::decode(&raw_grant_0001).unwrap() {
            SiblingRecoveryMessage::Grant(g) => {
                assert_eq!(g.key_package, kp_0001);
                assert_eq!(g.device_signature, sig_0001);
            }
            other => panic!("expected Grant, got {other:?}"),
        }

        let (kp_0020, kp_ref_0020, welcome_0020) = sample_mls_artifacts(
            Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        );
        let raw_grant_0020 = format!(
            r#"{{"v":1,"type":"grant","group_id":"{gid_hex}","request_id":"{req_hex}","to":"{to_hex}","expires_at":1798560000,"old_device_key_hash":"40e1dc0c5dabf496225cf8d8883d1862c899d15c4956c4805d52ec028fca5eee","coordinator_key_hash":"{coord_kh_hex}","key_package":"{}","device_signature":"{}"}}"#,
            encode_base64_standard(&kp_0020),
            encode_base64_standard(&vec![0x33; 2420]),
        );
        match SiblingRecoveryMessage::decode(&raw_grant_0020).unwrap() {
            SiblingRecoveryMessage::Grant(g) => {
                assert_eq!(g.key_package, kp_0020);
                assert_eq!(g.device_signature.len(), 2420);
            }
            other => panic!("expected PQ Grant, got {other:?}"),
        }

        // 5. Valid `recovery_welcome` (inline `0x0001`, external `0x0001`, inline `0x0020` 48-byte kp_ref)
        let raw_rw_inline_0001 = format!(
            r#"{{"v":1,"type":"recovery_welcome","group_id":"{gid_hex}","request_id":"{req_hex}","to":"{to_hex}","key_package_ref":"{}","corroborated_by_other_account":true,"welcome":"{}","relays":["wss://relay.example"],"ratchet_tree":null}}"#,
            hex::encode(&kp_ref_0001),
            encode_base64_standard(&welcome_0001),
        );
        match SiblingRecoveryMessage::decode(&raw_rw_inline_0001).unwrap() {
            SiblingRecoveryMessage::RecoveryWelcome(rw) => {
                assert_eq!(rw.key_package_ref, kp_ref_0001);
                assert!(rw.corroborated_by_other_account);
                assert!(rw.ratchet_tree.is_none());
            }
            other => panic!("expected inline RecoveryWelcome, got {other:?}"),
        }

        let raw_rw_external_0001 = format!(
            r#"{{"v":1,"type":"recovery_welcome","group_id":"{gid_hex}","request_id":"{req_hex}","to":"{to_hex}","key_package_ref":"{}","corroborated_by_other_account":false,"welcome":"{}","relays":["wss://relay.example"],"ratchet_tree":{{"version":1,"blob_sha256":"{blob_sha}","blob_size":8192,"available_until":1801152000,"locators":[{{"kind":"blossom-v1","value":"https://blossom.example/{blob_sha}"}}]}}}}"#,
            hex::encode(&kp_ref_0001),
            encode_base64_standard(&welcome_0001),
        );
        match SiblingRecoveryMessage::decode(&raw_rw_external_0001).unwrap() {
            SiblingRecoveryMessage::RecoveryWelcome(rw) => {
                assert!(!rw.corroborated_by_other_account);
                let rt = rw.ratchet_tree.expect("external ratchet_tree");
                assert_eq!(rt.version, 1);
                assert_eq!(rt.blob_sha256, [0xee; 32]);
                assert_eq!(rt.blob_size, 8192);
                assert_eq!(rt.available_until, 1_801_152_000);
                assert_eq!(rt.locators.len(), 1);
            }
            other => panic!("expected external RecoveryWelcome, got {other:?}"),
        }

        let raw_rw_inline_0020 = format!(
            r#"{{"v":1,"type":"recovery_welcome","group_id":"{gid_hex}","request_id":"{req_hex}","to":"{to_hex}","key_package_ref":"{}","corroborated_by_other_account":true,"welcome":"{}","relays":["wss://relay.example"],"ratchet_tree":null}}"#,
            hex::encode(&kp_ref_0020),
            encode_base64_standard(&welcome_0020),
        );
        match SiblingRecoveryMessage::decode(&raw_rw_inline_0020).unwrap() {
            SiblingRecoveryMessage::RecoveryWelcome(rw) => {
                assert_eq!(rw.key_package_ref.len(), 48);
                assert_eq!(rw.key_package_ref, kp_ref_0020);
            }
            other => panic!("expected PQ RecoveryWelcome, got {other:?}"),
        }

        // 6. Strict rejection of hand-crafted invalid wire fixtures
        let max_relays_17 = (0..17)
            .map(|i| format!(r#""wss://relay{i}.example""#))
            .collect::<Vec<_>>()
            .join(",");
        let bad_fixtures: Vec<(&str, String)> = vec![
            (
                "unknown type",
                format!(
                    r#"{{"v":1,"type":"cancel","group_id":"{gid_hex}","request_id":"{req_hex}","expires_at":1798560000,"old_device_key_hash":"{old_kh_0001}","epoch":1,"epoch_authenticator_hash":"{auth_hex}"}}"#
                ),
            ),
            (
                "empty group_id",
                format!(
                    r#"{{"v":1,"type":"probe","group_id":"","request_id":"{req_hex}","expires_at":1798560000,"old_device_key_hash":"{old_kh_0001}","epoch":1,"epoch_authenticator_hash":"{auth_hex}"}}"#
                ),
            ),
            (
                "1025-byte group_id",
                format!(
                    r#"{{"v":1,"type":"probe","group_id":"{}","request_id":"{req_hex}","expires_at":1798560000,"old_device_key_hash":"{old_kh_0001}","epoch":1,"epoch_authenticator_hash":"{auth_hex}"}}"#,
                    "ab".repeat(1025)
                ),
            ),
            (
                "wrong-length request_id (31 bytes)",
                format!(
                    r#"{{"v":1,"type":"probe","group_id":"{gid_hex}","request_id":"{}","expires_at":1798560000,"old_device_key_hash":"{old_kh_0001}","epoch":1,"epoch_authenticator_hash":"{auth_hex}"}}"#,
                    "11".repeat(31)
                ),
            ),
            (
                "uppercase hex in offer to",
                raw_offer.replace(to_hex, &"AA".repeat(32)),
            ),
            (
                "wrong-length key_package_ref (31 bytes)",
                raw_rw_inline_0001.replace(&hex::encode(&kp_ref_0001), &"aa".repeat(31)),
            ),
            (
                "empty relays array",
                raw_rw_inline_0001.replace(r#"["wss://relay.example"]"#, "[]"),
            ),
            (
                "17 relays (> 16 max)",
                raw_rw_inline_0001
                    .replace(r#"["wss://relay.example"]"#, &format!("[{max_relays_17}]")),
            ),
            (
                "non-wss relay URL",
                raw_rw_inline_0001.replace("wss://relay.example", "https://relay.example"),
            ),
            (
                "whitespace inside base64 welcome",
                raw_rw_inline_0001.replace(
                    &encode_base64_standard(&welcome_0001),
                    &format!(" {} ", encode_base64_standard(&welcome_0001)),
                ),
            ),
            (
                "invalid ratchet_tree version",
                raw_rw_external_0001.replace(
                    r#""ratchet_tree":{"version":1"#,
                    r#""ratchet_tree":{"version":2"#,
                ),
            ),
            (
                "unknown field inside ratchet_tree",
                raw_rw_external_0001
                    .replace(r#""blob_size":8192"#, r#""blob_size":8192,"extra":true"#),
            ),
            (
                "non-canonical float blob_size",
                raw_rw_external_0001.replace(r#""blob_size":8192"#, r#""blob_size":8192.0"#),
            ),
            (
                "recovery_welcome > 256 KiB cap",
                format!(
                    "{}{}",
                    raw_rw_inline_0001,
                    " ".repeat(MAX_SIBLING_RECOVERY_BODY_BYTES)
                ),
            ),
        ];
        for (label, payload) in bad_fixtures {
            assert!(
                SiblingRecoveryMessage::decode(&payload).is_err(),
                "independent wire fixture MUST reject {label}"
            );
        }
    }
}

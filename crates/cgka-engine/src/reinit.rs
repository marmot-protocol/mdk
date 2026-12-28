//! Group reinitialization (`marmot.group.reinit.v1` / RFC 9420 §11.2 two-phase `ReInit`).
//!
//! Owns:
//! - Ciphersuite upgrade security ordering, and the exclusion of `0x800e` device groups and legacy-profile groups.
//! - In-group `kind 462` (`ReInitKeyPackageRequestV1`) and `kind 463`
//!   (`ReInitKeyPackageOfferV1`) codecs, O(1) offer reuse, incarnation tracking,
//!   and canonical latest offer retention.
//! - `validate_reinit_proposal_against_parent` (inline sole-proposal, all-leaf
//!   capability readiness, carried components, rotated `0x8004`, `0x8010` origin).
//! - Durable `leaf_incarnations` transitions, `Reinitializing` staging gate,
//!   Phase-1 `Recovering -> Reinitialized` convergence settlement (`ReInitInfo`),
//!   Phase-2 fail-closed lapse checks & `G_new` construction (with external ratchet
//!   tree support), and abandonment / explicit dismissal cleanup.

use std::collections::{BTreeMap, BTreeSet};

use openmls::group::{MlsGroup, ReInitInfo};
use openmls::messages::proposals::{Proposal, ReInitProposal};
use openmls::prelude::{
    Extension, ExtensionType, Extensions, KeyPackage as MlsKeyPackage, KeyPackageBundle,
    KeyPackageIn, LeafNode, LeafNodeIndex, LeafNodeLifetimePolicy, Lifetime, MlsMessageBodyIn,
    MlsMessageIn, ProposalType, ProtocolVersion, RequiredCapabilitiesExtension,
};
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::signatures::Signer as _;
use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
use openmls_traits::types::Ciphersuite;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as _, Serialize as _};

use cgka_traits::MarmotAppEvent;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    APP_COMPONENTS_COMPONENT_ID, AppComponentSet, BLOSSOM_LOCATOR_KIND_V1,
    DEVICE_ROSTER_COMPONENT_ID, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID,
    GroupReInitOriginV1, NOSTR_ROUTING_COMPONENT_ID, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
    NostrRoutingV1, REINIT_MAX_OFFER_LIFETIME_SECS, REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS,
    ReInitLeafProofContentV1, ReInitLeafProofV1, decode_encrypted_media_policy_v2,
    decode_group_reinit_origin_v1, decode_nostr_routing_v1, decode_quic_varint,
    decode_reinit_leaf_proof_v1, encode_components_list, encode_group_reinit_origin_v1,
    encode_nostr_routing_v1, encode_quic_varint, encode_reinit_leaf_proof_v1,
    reinit_leaf_proof_sign_content,
};
use cgka_traits::engine::{
    GroupEvent, GroupStateChange, OutboundWelcome, SendResult, WelcomeMetadata,
};
use cgka_traits::engine_state::InvalidTransition;
use cgka_traits::error::EngineError::{self, ReInitAuthorizationFailed};
use cgka_traits::group::{
    AcceptedReInitWelcome, Group, GroupReInitLineage, GroupReInitLineageEdge, ProtocolProfile,
    ReInitOldLeafKey, ReInitTombstone, ReceivedReInitOffer, RedactedSecretBlob,
    StagedReInitCreatorOffer,
};
use cgka_traits::maintenance::{GroupMaintenanceState, ReInitCandidate, ReInitRequest};
use cgka_traits::message::{
    DeferredMessageMetadata, MessageRecord, MessageState, StoredMessagePayload,
    UnsealedWelcomeOrigin,
};
use cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_REINIT;
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlobState, PendingRatchetTreeRef, RatchetTreeInviteCustodyRecord,
    RatchetTreeLocator, RatchetTreeReference,
};
use cgka_traits::storage::{
    IssuedPrivateKeyPackage, MaintenanceStorage, PrivateKeyPackageKind, StorageProvider,
};
use cgka_traits::transport::{EncryptedPayload, Timestamp};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};

use crate::app_components::{
    app_components_of_leaf, group_requires_device_roster, group_tree_leaves, leaf_has_reinit_proof,
    optional_required_app_components_of_extensions, required_app_components_of_group,
    validate_current_profile_group_context, validate_signature_public_key_for_ciphersuite,
};
use crate::capabilities::{advertised_ciphersuites_from_caps, leaf_capabilities};
use crate::disband::former_members_of;
use crate::engine::{DEFAULT_CIPHERSUITE, Engine};
use crate::epoch_manager::PendingKind;
use crate::key_package::key_package_ref;
use crate::provider::EngineOpenMlsProvider;
use crate::welcome_split::SplitWelcome;
use crate::wire_format::{PURE_PLAINTEXT_WIRE_FORMAT_POLICY, default_sender_ratchet_configuration};

/// Nostr inner app event kind for in-group `ReInit` KeyPackage requests (`kind 462`).
pub const KIND_REINIT_KEY_PACKAGE_REQUEST: u64 = 462;
/// Nostr inner app event kind for in-group `ReInit` KeyPackage offers (`kind 463`).
pub const KIND_REINIT_KEY_PACKAGE_OFFER: u64 = 463;

const REINIT_KEY_PACKAGE_OFFER_VERSION: u8 = 1;
const REINIT_OFFER_PADDING_ALIGNMENT: usize = 2048;
const REINIT_OFFER_MAX_KEY_PACKAGE_LEN: usize = 65_535;
const REQUEST_ID_HEX_LEN: usize = 64;
/// OpenMLS permits `MAX_LEAF_NODE_LIFETIME_RANGE_SECONDS = 7_257_600 + 3_600 = 7_261_200`.
const REINIT_OFFER_FORWARD_LIFETIME_SECS: u64 = REINIT_MAX_OFFER_LIFETIME_SECS - 3_600;
const REINIT_OFFER_BACKDATE_MARGIN_SECS: u64 = 3_600;
/// Maximum number of distinct `request_id` strings retained per local `ReInitOffer` key record.
pub const MAX_ANSWERED_REINIT_REQUEST_IDS: usize = 64;

/// Strict canonical RFC 4648 standard base64 encoder with `=` padding.
pub(crate) fn encode_base64_standard(input: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(input)
}

/// Strict canonical RFC 4648 standard base64 decoder.
///
/// Rejects whitespace, non-alphabet characters, unpadded input, premature `=`,
/// and non-canonical non-zero trailing pad bits.
pub(crate) fn decode_base64_standard(input: &str) -> Result<Vec<u8>, EngineError> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|_| EngineError::Serialize("invalid standard base64".into()))
}

/// Whether `old -> new` is a permitted upward ciphersuite transition under `ReInit`.
pub fn is_allowed_reinit_upgrade(old: Ciphersuite, new: Ciphersuite) -> bool {
    if old == new {
        return false;
    }
    match (
        crate::ciphersuite_security_rank(old),
        crate::ciphersuite_security_rank(new),
    ) {
        (Some(old_rank), Some(new_rank)) => new_rank > old_rank,
        _ => false,
    }
}

/// Decoded `kind 462` `ReInitKeyPackageRequestV1` content payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReInitKeyPackageRequestV1 {
    pub target_ciphersuite: u16,
    pub request_id: String,
}

impl ReInitKeyPackageRequestV1 {
    pub fn new(
        target_ciphersuite: u16,
        request_id: impl Into<String>,
    ) -> Result<Self, EngineError> {
        let req = Self {
            target_ciphersuite,
            request_id: request_id.into(),
        };
        req.validate()?;
        Ok(req)
    }

    pub fn validate(&self) -> Result<(), EngineError> {
        if !is_valid_request_id(&self.request_id) {
            return Err(EngineError::Serialize(
                "reinit request_id must be 64 lowercase hex characters".into(),
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<String, EngineError> {
        self.validate()?;
        serde_json::to_string(self).map_err(|e| EngineError::Serialize(format!("{e}")))
    }

    pub fn decode(content: &str) -> Result<Self, EngineError> {
        let req: Self = serde_json::from_str(content)
            .map_err(|e| EngineError::Serialize(format!("invalid kind 462 request JSON: {e}")))?;
        req.validate()?;
        // Enforce canonical minified JSON without extraneous whitespace/escaping.
        if req.encode()? != content {
            return Err(EngineError::Serialize(
                "kind 462 request content is not canonical JSON".into(),
            ));
        }
        Ok(req)
    }
}

fn is_valid_request_id(request_id: &str) -> bool {
    request_id.len() == REQUEST_ID_HEX_LEN
        && request_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Decoded `kind 463` `ReInitKeyPackageOfferV1` payload (`features/group-reinit.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReInitKeyPackageOfferV1 {
    pub target_ciphersuite: u16,
    pub sender_leaf_index: u32,
    pub sending_epoch: u64,
    pub key_package: Vec<u8>,
}

impl ReInitKeyPackageOfferV1 {
    /// Encode to canonical 2048-byte-aligned binary form, then standard base64.
    pub fn encode_base64(&self) -> Result<String, EngineError> {
        Ok(encode_base64_standard(&self.encode_binary()?))
    }

    /// Encode to canonical binary form aligned to a multiple of 2048 bytes.
    pub fn encode_binary(&self) -> Result<Vec<u8>, EngineError> {
        if self.key_package.is_empty() || self.key_package.len() > REINIT_OFFER_MAX_KEY_PACKAGE_LEN
        {
            return Err(EngineError::Serialize(
                "kind 463 key_package length must be 1..=65535".into(),
            ));
        }
        let mut out = Vec::new();
        out.push(REINIT_KEY_PACKAGE_OFFER_VERSION);
        out.extend_from_slice(&self.target_ciphersuite.to_be_bytes());
        out.extend_from_slice(&self.sender_leaf_index.to_be_bytes());
        out.extend_from_slice(&self.sending_epoch.to_be_bytes());
        encode_quic_varint(self.key_package.len() as u64, &mut out)
            .map_err(|e| EngineError::Serialize(format!("kind 463 varint: {e}")))?;
        out.extend_from_slice(&self.key_package);
        // Header length including the fixed 2-byte big-endian `padding_len` field.
        let unpadded_len = out.len().checked_add(2).ok_or_else(|| {
            EngineError::Serialize("kind 463 offer binary length overflow".into())
        })?;
        let rem = unpadded_len % REINIT_OFFER_PADDING_ALIGNMENT;
        let padding_len = if rem == 0 {
            0usize
        } else {
            REINIT_OFFER_PADDING_ALIGNMENT - rem
        };
        let padding_u16 = u16::try_from(padding_len)
            .map_err(|_| EngineError::Serialize("kind 463 padding_len out of range".into()))?;
        out.extend_from_slice(&padding_u16.to_be_bytes());
        out.resize(out.len() + padding_len, 0x00);
        debug_assert_eq!(out.len() % REINIT_OFFER_PADDING_ALIGNMENT, 0);
        Ok(out)
    }

    /// Decode from standard base64 + canonical binary layout.
    pub fn decode_base64(content: &str) -> Result<Self, EngineError> {
        let bytes = decode_base64_standard(content)?;
        Self::decode_binary(&bytes)
    }

    /// Decode from canonical 2048-byte-aligned binary layout.
    pub fn decode_binary(bytes: &[u8]) -> Result<Self, EngineError> {
        let invalid = |msg: &str| EngineError::Serialize(format!("invalid kind 463 offer: {msg}"));
        if bytes.is_empty() || !bytes.len().is_multiple_of(REINIT_OFFER_PADDING_ALIGNMENT) {
            return Err(invalid("binary length is not a positive multiple of 2048"));
        }
        // Minimum header: version(1) + suite(2) + sender_leaf(4) + epoch(8) + kp_len(1) + padding_len(2)
        if bytes.len() < 18 {
            return Err(invalid("truncated header"));
        }
        if bytes[0] != REINIT_KEY_PACKAGE_OFFER_VERSION {
            return Err(invalid("unsupported version"));
        }
        let target_ciphersuite = u16::from_be_bytes([bytes[1], bytes[2]]);
        let sender_leaf_index = u32::from_be_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
        let sending_epoch = u64::from_be_bytes([
            bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
        ]);
        let rest = &bytes[15..];
        let (kp_len_u64, prefix_len) =
            decode_quic_varint(rest).map_err(|e| invalid(&format!("varint: {e}")))?;
        let kp_len = usize::try_from(kp_len_u64).map_err(|_| invalid("key_package length"))?;
        if kp_len == 0 || kp_len > REINIT_OFFER_MAX_KEY_PACKAGE_LEN {
            return Err(invalid("key_package length out of bounds 1..=65535"));
        }
        let kp_end = prefix_len
            .checked_add(kp_len)
            .ok_or_else(|| invalid("key_package length overflow"))?;
        let pad_len_end = kp_end
            .checked_add(2)
            .ok_or_else(|| invalid("padding_len overflow"))?;
        if rest.len() < pad_len_end {
            return Err(invalid("truncated key_package or padding_len"));
        }
        let key_package = rest[prefix_len..kp_end].to_vec();
        let padding_len = usize::from(u16::from_be_bytes([rest[kp_end], rest[kp_end + 1]]));
        if padding_len >= REINIT_OFFER_PADDING_ALIGNMENT {
            return Err(invalid("padding_len must be < 2048"));
        }
        let padding = &rest[pad_len_end..];
        if padding.len() != padding_len {
            return Err(invalid("padding byte count mismatch or trailing bytes"));
        }
        if !padding.iter().all(|&b| b == 0x00) {
            return Err(invalid("padding contains non-zero byte"));
        }
        Ok(Self {
            target_ciphersuite,
            sender_leaf_index,
            sending_epoch,
            key_package,
        })
    }
}

/// Privacy-safe aggregate upgrade readiness for a group (`features/group-reinit.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReInitReadiness {
    pub target_ciphersuite: Ciphersuite,
    pub total_leaves: usize,
    pub capability_ready_leaves: usize,
    pub offer_required_leaves: usize,
    pub offer_ready_leaves: usize,
    pub all_capabilities_ready: bool,
    pub all_offers_ready: bool,
}

/// Output of preparing a local `kind 463` KeyPackage offer in response to `kind 462`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReInitOfferPlan {
    pub request_id: String,
    pub target_ciphersuite: Ciphersuite,
    pub key_package_ref: Vec<u8>,
    pub offer_content_base64: String,
    pub reused_retained_key_package: bool,
}

/// Output of `primary_creator`'s Phase-2 `G_new` Epoch-1 creation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReInitPhase2Output {
    pub old_group_id: GroupId,
    pub new_group_id: GroupId,
    pub new_ciphersuite: Ciphersuite,
    pub welcomes: Vec<OutboundWelcome>,
    pub external_ratchet_tree: Option<Vec<u8>>,
}

/// Phase 2's inline Welcomes, measured without creating `G_new`
/// ([`Engine::measure_reinit_phase2_inline_welcomes`]).
#[derive(Clone, Debug)]
pub struct ReInitPhase2InlineMeasurement {
    pub welcomes: Vec<OutboundWelcome>,
    /// Whether every offer KeyPackage advertises `0xF2E1`, so the Welcomes
    /// may carry the ratchet tree by reference instead.
    pub all_support_ratchet_tree_ref: bool,
}

/// What Phase 2 of a `ReInit` not committed yet would send
/// ([`Engine::measure_reinit_phase2_before_commit`], mdk#4199).
#[derive(Clone, Debug)]
pub struct ReInitPhase2DeliveryMeasurement {
    /// Its Welcomes with the ratchet tree inline.
    pub inline: ReInitPhase2InlineMeasurement,
    /// The same Welcomes with the tree by reference, no smaller than Phase 2
    /// can send them after an upload, whichever endpoints it uploads to;
    /// `None` unless every offer takes the tree by reference and it was
    /// asked for.
    pub by_reference: Option<Vec<OutboundWelcome>>,
}

/// An external-tree Phase 2 staged by
/// [`Engine::prepare_reinit_phase2_reference`], waiting for its blob's upload
/// before [`Engine::commit_prepared_reinit_phase2`]. Dropping or aborting it
/// deletes the staged `G_new` and condemns the blob.
pub struct PreparedReInitPhase2<S: StorageProvider> {
    plan: Box<ReInitPhase2Plan>,
    mls_group: MlsGroup,
    welcomes: Vec<OutboundWelcome>,
    blob_sha256: [u8; 32],
    custody_records: Vec<RatchetTreeInviteCustodyRecord>,
    new_group_guard: crate::group_lifecycle::NewGroupCleanupGuard<S>,
    /// Keeps the predecessor in the engine's `reinit_phase2_in_flight`.
    _in_flight: std::sync::Arc<()>,
}

impl<S: StorageProvider> PreparedReInitPhase2<S> {
    /// The predecessor whose Phase 2 this is.
    pub fn old_group_id(&self) -> &GroupId {
        &self.plan.old_group_id
    }

    /// SHA-256 of the encrypted ratchet tree blob to upload before commit.
    pub fn blob_sha256(&self) -> &[u8; 32] {
        &self.blob_sha256
    }

    /// The Epoch-1 Welcomes, without a ratchet tree reference yet, for
    /// checking their size before the upload.
    pub fn welcomes(&self) -> &[OutboundWelcome] {
        &self.welcomes
    }
}

/// What [`Engine::plan_reinit_commit`] read and chose for a `ReInit` Commit.
struct ReInitCommitPlan {
    mls_group: MlsGroup,
    staged_offers: Vec<StagedReInitCreatorOffer>,
    reinit_proposal: ReInitProposal,
    new_group_id: GroupId,
    primary_creator_signature_key: Vec<u8>,
}

/// What a Phase 2 builds `G_new` from, read and checked before any write.
struct ReInitPhase2Plan {
    old_group_id: GroupId,
    old_group_epoch: EpochId,
    staged_offers: Vec<StagedReInitCreatorOffer>,
    new_ciphersuite: Ciphersuite,
    parsed_kps: Vec<MlsKeyPackage>,
    pq_wraps: Vec<Option<cgka_traits::peeler::PqWelcomeWrapTarget>>,
    reinit_info: ReInitInfo,
    new_group_id: GroupId,
    creator_leaf_exts: Extensions<LeafNode>,
    leaf_caps: openmls::prelude::Capabilities,
    enrolled_at: Timestamp,
}

enum ReInitPhase2Start {
    /// `G_new` already exists; its Epoch-1 Welcomes.
    Created(ReInitPhase2Output),
    Plan(Box<ReInitPhase2Plan>),
}

/// The ratchet tree an external-tree Phase 2 delivers by reference.
struct ExternalReInitTree<'a> {
    tree: Vec<u8>,
    pending: PendingRatchetTreeRef,
    custody_records: &'a [RatchetTreeInviteCustodyRecord],
}

/// One Welcome per staged offer, in offer order, split from `G_new`'s Epoch-1
/// Welcome and addressed by each offer's KeyPackage.
fn reinit_phase2_welcomes(
    plan: &ReInitPhase2Plan,
    new_mls_group: &MlsGroup,
    welcome: Option<openmls::prelude::MlsMessageOut>,
) -> Result<Vec<OutboundWelcome>, EngineError> {
    if plan.staged_offers.is_empty() {
        return Ok(Vec::new());
    }
    let welcome = welcome.ok_or_else(|| {
        EngineError::Backend("build_reinit produced no Welcome for non-creator leaves".into())
    })?;
    let split = SplitWelcome::from_mls_message(&welcome)?;
    let relays =
        crate::group_lifecycle::welcome_relays_for_group(new_mls_group)?.unwrap_or_default();
    let mut welcomes = Vec::with_capacity(plan.staged_offers.len());
    for (offer, pq_wrap) in plan.staged_offers.iter().zip(&plan.pq_wraps) {
        let ciphertext = split.for_key_package_ref(&offer.key_package_ref)?;
        let mut metadata =
            WelcomeMetadata::reinit_offer(offer.key_package_ref.clone(), relays.clone());
        metadata.pq_wrap = pq_wrap.clone();
        welcomes.push(OutboundWelcome {
            local_id: crate::message_processor::welcome_local_id(
                plan.new_group_id.as_slice(),
                &offer.key_package_ref,
            ),
            recipient: offer.account_identity.clone(),
            payload: EncryptedPayload {
                ciphertext,
                aad: vec![],
            },
            metadata: Some(metadata),
        });
    }
    Ok(welcomes)
}

/// Run `measure` in a storage savepoint that always rolls back, returning
/// what it measured. A savepoint undoes `measure`'s writes even inside a
/// caller's transaction, where a nested transaction would only join it, so
/// a backend without atomic savepoints is refused before anything is written.
fn measure_rolled_back<S: StorageProvider, T>(
    storage: &S,
    group_id: &GroupId,
    measure: impl FnOnce(&S) -> Result<T, EngineError>,
) -> Result<T, EngineError> {
    if !storage.has_atomic_group_savepoints() {
        return Err(EngineError::Backend(
            "a ReInit measurement needs storage savepoints to roll back".into(),
        ));
    }
    enum Exit<T> {
        Measured(T),
        Engine(EngineError),
        Storage(cgka_traits::storage::StorageError),
    }
    impl<T> From<cgka_traits::storage::StorageError> for Exit<T> {
        fn from(error: cgka_traits::storage::StorageError) -> Self {
            Self::Storage(error)
        }
    }
    let result = storage.with_group_savepoint(
        group_id,
        "reinit_measurement",
        |storage| -> Result<(), Exit<T>> {
            Err(match measure(storage) {
                Ok(measured) => Exit::Measured(measured),
                Err(error) => Exit::Engine(error),
            })
        },
    );
    match result {
        Err(Exit::Measured(measured)) => Ok(measured),
        Err(Exit::Engine(error)) => Err(error),
        Err(Exit::Storage(error)) => Err(error.into()),
        Ok(()) => Err(EngineError::Backend(
            "rolled-back measurement exited without a result".into(),
        )),
    }
}

/// Snapshot of non-blank leaf signature keys keyed by MLS leaf index prior to a Commit merge.
pub(crate) fn snapshot_leaf_keys(mls_group: &MlsGroup) -> BTreeMap<u32, Vec<u8>> {
    group_tree_leaves(mls_group)
        .map(|(index, leaf)| (index.u32(), leaf.signature_key().as_slice().to_vec()))
        .collect()
}

/// Initialize durable `(leaf_index -> epoch)` incarnations across every currently non-blank leaf.
pub(crate) fn init_group_leaf_incarnations(
    mls_group: &MlsGroup,
    epoch: EpochId,
) -> BTreeMap<u32, EpochId> {
    group_tree_leaves(mls_group)
        .map(|(index, _)| (index.u32(), epoch))
        .collect()
}

/// Update `group.leaf_incarnations` and evict stale `group.reinit_offers` after a Commit merges.
///
/// Spec (`protocol-core/reinit.md`, `features/group-reinit.md`):
/// - Newly populated slots (were blank/absent before commit) get `incarnation_start_epoch = resulting_epoch`.
/// - Blanked/removed slots are removed from `leaf_incarnations` and lose cached offers.
/// - Surviving slots whose `LeafNode.signature_key` changed (self-update / commit path) keep their
///   `incarnation_start_epoch` if non-blank, and lose cached offers bound to their stale `pk_old`.
pub(crate) fn apply_commit_incarnations_and_evict_offers(
    group: &mut Group,
    before_leaves: &BTreeMap<u32, Vec<u8>>,
    removed_leaf_indices: &BTreeSet<u32>,
    after_group: &MlsGroup,
    resulting_epoch: EpochId,
) {
    let after_leaves = snapshot_leaf_keys(after_group);
    let mut updated = BTreeMap::new();
    for &leaf_index in after_leaves.keys() {
        let is_new_incarnation =
            removed_leaf_indices.contains(&leaf_index) || !before_leaves.contains_key(&leaf_index);
        let start_epoch = if is_new_incarnation {
            resulting_epoch
        } else {
            group
                .leaf_incarnations
                .get(&leaf_index)
                .copied()
                .unwrap_or(group.join_epoch)
        };
        updated.insert(leaf_index, start_epoch);
    }
    group.leaf_incarnations = updated;
    if group.reinit_offers.is_empty() {
        return;
    }
    let required_after = required_app_components_of_group(after_group).ok();
    let added_required = required_after.as_ref().is_some_and(|after| {
        !after
            .missing_from(&group.required_capabilities.app_components)
            .is_empty()
    });
    let proofs_after = if added_required {
        crate::account_identity_proof::required_account_proofs_of_group_extensions(
            after_group.extensions(),
        )
        .ok()
    } else {
        None
    };
    let crypto = added_required.then(crate::provider::new_crypto);
    group.reinit_offers.retain(|offer| {
        if removed_leaf_indices.contains(&offer.sender_leaf_index)
            || !after_leaves
                .get(&offer.sender_leaf_index)
                .is_some_and(|pk| pk == &offer.old_leaf_signature_key)
        {
            return false;
        }
        if !added_required {
            return true;
        }
        let Ok(msg_in) = MlsMessageIn::tls_deserialize_exact(&offer.key_package_bytes) else {
            return false;
        };
        let MlsMessageBodyIn::KeyPackage(kp_in) = msg_in.extract() else {
            return false;
        };
        let Some(ref crypto) = crypto else {
            return false;
        };
        let Ok(parsed_kp) = kp_in.validate_with_lifetime_policy(
            crypto,
            ProtocolVersion::Mls10,
            LeafNodeLifetimePolicy::Skip,
        ) else {
            return false;
        };
        let leaf = parsed_kp.leaf_node();
        if let Some(required) = required_after.as_ref()
            && app_components_of_leaf(leaf)
                .is_ok_and(|advertised| !required.missing_from(&advertised).is_empty())
        {
            return false;
        }
        if let Some((profile, required_proofs)) = proofs_after
            && crate::account_identity_proof::validate_leaf_satisfies_group_account_proofs(
                leaf,
                parsed_kp.ciphersuite(),
                profile,
                required_proofs.for_key_package(),
                crate::account_identity_proof::ProofScope::Local,
                "retained reinit offer",
            )
            .is_err()
        {
            return false;
        }
        true
    });
    if let Some(after) = required_after {
        group.required_capabilities.app_components = after;
    }
}

pub(crate) fn staged_removed_leaf_indices(staged: &openmls::group::StagedCommit) -> BTreeSet<u32> {
    let mut removed = BTreeSet::new();
    for prop in staged.queued_proposals() {
        match prop.proposal() {
            Proposal::Remove(rem) => {
                removed.insert(rem.removed().u32());
            }
            Proposal::SelfRemove => {
                if let openmls::prelude::Sender::Member(idx) = prop.sender() {
                    removed.insert(idx.u32());
                }
            }
            _ => {}
        }
    }
    removed
}

/// The epoch `leaf_index`'s slot was last filled (`leaf_incarnations`), or
/// the join epoch for a slot the map does not hold.
pub(crate) fn leaf_incarnation_start(group: &Group, leaf_index: u32) -> u64 {
    group
        .leaf_incarnations
        .get(&leaf_index)
        .copied()
        .unwrap_or(group.join_epoch)
        .0
}

/// Delete all locally issued `kind 463` (`PrivateKeyPackageKind::ReInitOffer`) records
/// and their OpenMLS private `KeyPackageBundle`s for `group_id`.
pub(crate) fn delete_local_reinit_offers_for_group<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
) -> Result<(), EngineError> {
    let Some(private) = storage.private_key_package_storage() else {
        return Ok(());
    };
    for record in private.list_issued_private_key_packages()? {
        if let PrivateKeyPackageKind::ReInitOffer { old_group_id, .. } = &record.kind
            && old_group_id == group_id
        {
            crate::private_key_packages::delete_issued(storage, &record)?;
        }
    }
    Ok(())
}

/// Refuse the groups `ReInit` does not cover: an account's device group, and a
/// legacy-profile group. The new group is always current-profile, and the protocol
/// defines no conversion, so upgrading a legacy group would end it with no successor.
fn require_reinit_eligible_group(group: &MlsGroup) -> Result<(), EngineError> {
    if crate::account_identity_proof::protocol_profile_of_group(group)? == ProtocolProfile::Legacy {
        return Err(ReInitAuthorizationFailed(
            "reinit_disallowed_on_legacy_group",
        ));
    }
    if group_requires_device_roster(group)? {
        return Err(ReInitAuthorizationFailed(
            "reinit_disallowed_on_device_group",
        ));
    }
    Ok(())
}

fn require_reinit_upgrade(group: &MlsGroup, target: Ciphersuite) -> Result<(), EngineError> {
    if !is_allowed_reinit_upgrade(group.ciphersuite(), target) {
        return Err(ReInitAuthorizationFailed(
            "reinit_ciphersuite_not_allowed_upgrade",
        ));
    }
    Ok(())
}

fn reinit_origin(reinit: &ReInitProposal) -> Result<GroupReInitOriginV1, EngineError> {
    let origin_bytes = reinit
        .extensions()
        .app_data_dictionary()
        .and_then(|d| d.dictionary().get(&GROUP_REINIT_COMPONENT_ID))
        .ok_or_else(|| EngineError::Serialize("ReInit extensions missing 0x8010 origin".into()))?;
    decode_group_reinit_origin_v1(origin_bytes)
        .map_err(|e| EngineError::Serialize(format!("invalid ReInit 0x8010 origin: {e}")))
}

/// Required extensions & proposals carried from `G_old` plus `0x0006` & `0x0008`.
fn expected_required_capabilities_sets(
    old_group: &MlsGroup,
) -> (BTreeSet<ExtensionType>, BTreeSet<ProposalType>) {
    let mut exts = BTreeSet::from([ExtensionType::AppDataDictionary]);
    let mut props = BTreeSet::from([ProposalType::AppDataUpdate]);
    if let Some(req) = old_group.extensions().required_capabilities() {
        exts.extend(req.extension_types().iter().copied());
        props.extend(req.proposal_types().iter().copied());
    }
    (exts, props)
}

pub(crate) fn protocol_version_u16(version: ProtocolVersion) -> u16 {
    version
        .tls_serialize_detached()
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(u16::from_be_bytes)
        .unwrap_or(0)
}

fn leaf_meets_reinit_capabilities(
    leaf: &LeafNode,
    target_version: ProtocolVersion,
    target_ciphersuite: Ciphersuite,
    req_extensions: &BTreeSet<ExtensionType>,
    req_proposals: &BTreeSet<ProposalType>,
    required_components: &BTreeSet<u16>,
) -> Result<bool, EngineError> {
    let caps = leaf.capabilities();
    if !caps.versions().contains(&target_version)
        || !advertised_ciphersuites_from_caps(caps).contains(&u16::from(target_ciphersuite))
    {
        return Ok(false);
    }
    if !req_extensions.iter().all(|ext| {
        crate::capabilities::DEFAULT_MLS_EXTENSION_TYPES.contains(&u16::from(*ext))
            || caps.extensions().contains(ext)
    }) {
        return Ok(false);
    }
    if !req_proposals.iter().all(|prop| {
        crate::capabilities::DEFAULT_MLS_PROPOSAL_TYPES.contains(&u16::from(*prop))
            || caps.proposals().contains(prop)
    }) {
        return Ok(false);
    }
    let advertised = app_components_of_leaf(leaf)?;
    if !advertised.contains(GROUP_REINIT_COMPONENT_ID) {
        return Ok(false);
    }
    if !required_components
        .iter()
        .all(|component| advertised.contains(*component))
    {
        return Ok(false);
    }
    Ok(true)
}

/// Validate an inbound or staged sole `ReInitProposal` against `parent` (`G_old`).
///
/// Enforces (`protocol-core/reinit.md`):
/// - `0x800e` device groups and legacy-profile groups forbidden (`ReInitAuthorizationFailed`).
/// - Registered strictly-higher `target_ciphersuite` (`0x0020 -> 0x0001` rejected) and `version >= G_old.version`.
/// - `new_group_id` `1..=255` bytes distinct from `G_old.group_id`.
/// - Preserved carried group components & admin policy (`0x8003`), fresh rotated `0x8004` `nostr_group_id`
///   (if `G_old` has `0x8004`), `0x8010` in required `0x0001`, valid `GroupReInitOriginV1` with
///   `old_group_epoch == parent.epoch + 1`, and zero `0x800e`.
/// - Current-profile `GroupContext` structural validity.
/// - 100% non-blank leaf capability readiness in `parent`.
pub(crate) fn validate_reinit_proposal_against_parent(
    parent: &MlsGroup,
    reinit: &ReInitProposal,
) -> Result<GroupReInitOriginV1, EngineError> {
    require_reinit_eligible_group(parent)?;
    let new_gid_bytes = reinit.group_id().as_slice();
    if new_gid_bytes.is_empty() || new_gid_bytes.len() > 255 {
        return Err(EngineError::Serialize(
            "ReInit.group_id must be 1..=255 bytes".into(),
        ));
    }
    if reinit.group_id() == parent.group_id() {
        return Err(ReInitAuthorizationFailed(
            "reinit_new_group_id_not_distinct",
        ));
    }
    if protocol_version_u16(reinit.version())
        < protocol_version_u16(parent.public_group().group_context().protocol_version())
        || reinit.version() != ProtocolVersion::Mls10
    {
        return Err(ReInitAuthorizationFailed(
            "reinit_version_downgrade_or_unsupported",
        ));
    }
    require_reinit_upgrade(parent, reinit.ciphersuite())?;

    let new_exts = reinit.extensions();
    let (_, old_proofs) =
        crate::account_identity_proof::required_account_proofs_of_group_extensions(
            parent.extensions(),
        )?;
    validate_current_profile_group_context(new_exts, "reinit proposal")?;
    let (_, new_proofs) =
        crate::account_identity_proof::required_account_proofs_of_group_extensions(new_exts)?;
    if old_proofs.v3 && !new_proofs.v3 {
        return Err(ReInitAuthorizationFailed(
            "reinit_cannot_drop_account_identity_proof_v3",
        ));
    }
    let new_required = optional_required_app_components_of_extensions(new_exts, "reinit proposal")?;
    crate::app_components::reject_never_required_group_context_capabilities(
        new_exts,
        "reinit proposal",
    )?;
    let old_required = required_app_components_of_group(parent)?;
    if new_required.contains(DEVICE_ROSTER_COMPONENT_ID) {
        return Err(ReInitAuthorizationFailed("reinit_cannot_add_device_roster"));
    }
    if !new_required.contains(GROUP_REINIT_COMPONENT_ID) {
        return Err(ReInitAuthorizationFailed(
            "reinit_extensions_must_require_0x8010",
        ));
    }
    for component in &old_required.ids {
        if !new_required.contains(*component) {
            if *component == ACCOUNT_IDENTITY_PROOF_COMPONENT_ID && new_proofs.v3 {
                continue;
            }
            return Err(ReInitAuthorizationFailed(
                "reinit_drops_carried_required_component",
            ));
        }
    }

    let old_dict = parent
        .extensions()
        .app_data_dictionary()
        .map(|ext| ext.dictionary());
    let new_dict = new_exts
        .app_data_dictionary()
        .ok_or_else(|| {
            EngineError::Serialize("ReInit extensions missing app_data_dictionary".into())
        })?
        .dictionary();
    if new_dict.contains(&DEVICE_ROSTER_COMPONENT_ID) {
        return Err(ReInitAuthorizationFailed("reinit_cannot_add_device_roster"));
    }

    let all_component_ids: BTreeSet<_> = old_dict
        .into_iter()
        .flat_map(|d| d.entries())
        .chain(new_dict.entries())
        .map(|entry| entry.id())
        .collect();
    for id in all_component_ids {
        match id {
            APP_COMPONENTS_COMPONENT_ID | GROUP_REINIT_COMPONENT_ID => {}
            NOSTR_ROUTING_COMPONENT_ID => {
                let old_bytes = old_dict.and_then(|d| d.get(&id));
                let new_bytes = new_dict.get(&id);
                if old_bytes.is_some() != new_bytes.is_some() {
                    return Err(ReInitAuthorizationFailed(
                        "reinit_routing_component_presence_mismatch",
                    ));
                }
                if let (Some(old_b), Some(new_b)) = (old_bytes, new_bytes) {
                    let old_routing = decode_nostr_routing_v1(old_b)
                        .map_err(|e| EngineError::Serialize(format!("old 0x8004 invalid: {e}")))?;
                    let new_routing = decode_nostr_routing_v1(new_b)
                        .map_err(|e| EngineError::Serialize(format!("new 0x8004 invalid: {e}")))?;
                    if new_routing.nostr_group_id == old_routing.nostr_group_id {
                        return Err(ReInitAuthorizationFailed(
                            "reinit_must_rotate_nostr_group_id",
                        ));
                    }
                    // Active admins may migrate `0x8004` routing relays during
                    // `ReInit` (`app-components/nostr-routing-v1.md`); admin
                    // authorization is enforced by `authorize_proposal`, and
                    // `decode_nostr_routing_v1` above validates the relay list.
                }
            }
            other => {
                let old_bytes = old_dict.and_then(|d| d.get(&other));
                let new_bytes = new_dict.get(&other);
                if old_bytes != new_bytes
                    || new_required.contains(other) != old_required.contains(other)
                {
                    return Err(ReInitAuthorizationFailed(
                        "reinit_must_preserve_carried_components",
                    ));
                }
            }
        }
    }

    for id in &new_required.ids {
        if *id != GROUP_REINIT_COMPONENT_ID
            && *id != ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID
            && !old_required.contains(*id)
        {
            return Err(ReInitAuthorizationFailed(
                "reinit_cannot_require_new_unrelated_components",
            ));
        }
    }

    let origin = reinit_origin(reinit)?;
    if origin.old_group_id != parent.group_id().as_slice() {
        return Err(ReInitAuthorizationFailed(
            "reinit_origin_old_group_id_mismatch",
        ));
    }
    let expected_old_epoch = parent.epoch().as_u64().saturating_add(1);
    if origin.old_group_epoch != expected_old_epoch {
        return Err(ReInitAuthorizationFailed(
            "reinit_origin_old_group_epoch_mismatch",
        ));
    }
    validate_signature_public_key_for_ciphersuite(
        &crate::provider::new_crypto(),
        reinit.ciphersuite(),
        &origin.primary_creator_signature_key,
    )?;

    let (mut req_extensions, mut req_proposals) = expected_required_capabilities_sets(parent);
    let Some(reinit_req_caps) = new_exts.required_capabilities() else {
        return Err(EngineError::Serialize(
            "ReInit extensions missing required_capabilities".into(),
        ));
    };
    if !req_extensions
        .iter()
        .all(|ext| reinit_req_caps.extension_types().contains(ext))
        || !req_proposals
            .iter()
            .all(|prop| reinit_req_caps.proposal_types().contains(prop))
    {
        return Err(ReInitAuthorizationFailed(
            "reinit_extensions_drop_required_capabilities",
        ));
    }
    req_extensions.extend(reinit_req_caps.extension_types().iter().copied());
    req_proposals.extend(reinit_req_caps.proposal_types().iter().copied());

    for (_, leaf) in group_tree_leaves(parent) {
        let caps = leaf.capabilities();
        if !reinit_req_caps
            .credential_types()
            .iter()
            .all(|cred| caps.credentials().contains(cred))
            || !leaf_meets_reinit_capabilities(
                leaf,
                reinit.version(),
                reinit.ciphersuite(),
                &req_extensions,
                &req_proposals,
                &new_required.ids,
            )?
        {
            return Err(ReInitAuthorizationFailed(
                "reinit_leaf_missing_required_capabilities",
            ));
        }
        if crate::account_identity_proof::validate_leaf_satisfies_group_account_proofs(
            leaf,
            parent.ciphersuite(),
            ProtocolProfile::Current,
            new_proofs,
            crate::account_identity_proof::ProofScope::Shared,
            "ReInit parent leaf",
        )
        .is_err()
        {
            return Err(ReInitAuthorizationFailed(
                "reinit_leaf_missing_required_account_proof",
            ));
        }
    }

    Ok(origin)
}

fn load_or_default_maintenance(
    maintenance: &dyn MaintenanceStorage,
    group_id: &GroupId,
) -> Result<GroupMaintenanceState, EngineError> {
    if let Some(state) = maintenance.group_maintenance(group_id)? {
        return Ok(state);
    }
    Ok(GroupMaintenanceState {
        group_id: group_id.clone(),
        enrolled_at: None,
        periodic_enrolled: false,
        last_own_leaf_rotation_at: None,
        next_periodic_rotation_at: None,
        leaf_refresh_due_at: None,
        post_join_history: None,
        reinit_request: None,
        reinit_candidates: Vec::new(),
        reinit_auto_upgrade: None,
    })
}

fn maintenance_state_is_empty(state: &GroupMaintenanceState) -> bool {
    state.enrolled_at.is_none()
        && !state.periodic_enrolled
        && state.last_own_leaf_rotation_at.is_none()
        && state.next_periodic_rotation_at.is_none()
        && state.leaf_refresh_due_at.is_none()
        && state.post_join_history.is_none()
        && state.reinit_request.is_none()
        && state.reinit_candidates.is_empty()
        && state.reinit_auto_upgrade.is_none()
}

fn save_or_prune_maintenance(
    maintenance: &dyn MaintenanceStorage,
    state: &GroupMaintenanceState,
) -> Result<(), EngineError> {
    if maintenance_state_is_empty(state) {
        maintenance.delete_group_maintenance(&state.group_id)?;
    } else {
        maintenance.put_group_maintenance(state)?;
    }
    Ok(())
}

pub(crate) fn persist_reinit_candidate_in_storage<S: StorageProvider>(
    storage: &S,
    candidate: ReInitCandidate,
) -> Result<(), EngineError> {
    let maintenance = storage
        .maintenance_storage()
        .ok_or_else(|| EngineError::Backend("maintenance storage unavailable".into()))?;
    let mut state = load_or_default_maintenance(maintenance, &candidate.group_id)?;
    if !state
        .reinit_candidates
        .iter()
        .any(|existing| existing.commit_id == candidate.commit_id)
    {
        state.reinit_candidates.push(candidate);
        maintenance.put_group_maintenance(&state)?;
    }
    Ok(())
}

pub(crate) fn clear_reinit_staging_in_storage<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    clear_request: bool,
    clear_candidates: bool,
) -> Result<(), EngineError> {
    let Some(maintenance) = storage.maintenance_storage() else {
        return Ok(());
    };
    let Some(mut state) = maintenance.group_maintenance(group_id)? else {
        return Ok(());
    };
    if clear_request {
        state.reinit_request = None;
    }
    if clear_candidates {
        state.reinit_candidates.clear();
    }
    save_or_prune_maintenance(maintenance, &state)
}

/// Capture a complete `ReInitCandidate` from a validated inline sole `ReInit` `StagedCommit`
/// prior to merge.
///
/// `old_leaf_keys` captures EVERY surviving non-blank leaf in `mls_group` ordered by
/// `old_leaf_index` (including `old_creator_leaf_index`).
pub(crate) fn build_reinit_candidate_from_staged(
    mls_group: &MlsGroup,
    reinit: &ReInitProposal,
    commit_id: MessageId,
    content_commit_id: MessageId,
    commit_digest: [u8; 32],
    actor: MemberId,
    old_creator_leaf_index: u32,
) -> Result<ReInitCandidate, EngineError> {
    let origin = reinit_origin(reinit)?;

    let proposal_tls = reinit
        .tls_serialize_detached()
        .map_err(|e| EngineError::Serialize(format!("serialize ReInitProposal: {e:?}")))?;
    let new_extensions_tls = reinit
        .extensions()
        .tls_serialize_detached()
        .map_err(|e| EngineError::Serialize(format!("serialize ReInit extensions: {e:?}")))?;

    let mut old_leaf_keys = Vec::new();
    for (leaf_idx, leaf) in group_tree_leaves(mls_group) {
        let account_identity = crate::identity::validated_member_id_of_leaf(leaf)?;
        old_leaf_keys.push(ReInitOldLeafKey {
            old_leaf_index: leaf_idx.u32(),
            account_identity,
            old_leaf_signature_key: leaf.signature_key().as_slice().to_vec(),
        });
    }
    old_leaf_keys.sort_by_key(|entry| entry.old_leaf_index);

    Ok(ReInitCandidate {
        group_id: GroupId::new(mls_group.group_id().as_slice().to_vec()),
        source_epoch: EpochId(mls_group.epoch().as_u64()),
        old_ciphersuite: u16::from(mls_group.ciphersuite()),
        commit_id,
        content_commit_id,
        commit_digest,
        actor,
        old_creator_leaf_index,
        local_was_committer_leaf: old_creator_leaf_index == mls_group.own_leaf_index().u32(),
        proposal_tls,
        new_group_id: GroupId::new(reinit.group_id().as_slice().to_vec()),
        new_version: protocol_version_u16(reinit.version()),
        new_ciphersuite: u16::from(reinit.ciphersuite()),
        new_extensions_tls,
        primary_creator_signature_key: origin.primary_creator_signature_key,
        old_leaf_keys,
        former_members: former_members_of(mls_group),
    })
}

fn validate_reinit_key_package_at(
    crypto: &crate::provider::EngineCrypto,
    bytes: &[u8],
    now_secs: u64,
    context: &str,
) -> Result<MlsKeyPackage, EngineError> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(bytes)
        .map_err(|e| EngineError::Serialize(format!("{context} decode: {e:?}")))?;
    let kp_in: KeyPackageIn = match msg_in.extract() {
        MlsMessageBodyIn::KeyPackage(kp) => kp,
        _ => {
            return Err(EngineError::Serialize(format!(
                "{context} payload did not carry an MLS KeyPackage"
            )));
        }
    };
    let parsed = kp_in
        .validate_with_lifetime_policy(
            crypto,
            ProtocolVersion::Mls10,
            LeafNodeLifetimePolicy::VerifyAt(now_secs),
        )
        .map_err(|e| EngineError::Serialize(format!("{context} validate: {e:?}")))?;
    let _ = crate::key_package::welcome_wrap_target_for_reinit_key_package(&parsed, &[])?;
    Ok(parsed)
}

/// Account identity proof transition requested for the target epoch of a `ReInit`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReInitAccountProofTransition {
    /// Preserve `G_old`'s required account-identity proof components (`{0x8009}`,
    /// `{0x8009, 0x8011}`, or `{0x8011}`).
    #[default]
    Preserve,
    /// Require `0x8011` alongside existing `0x8009` in `ReInit.extensions`
    /// (valid only when `G_old` already requires `0x8009`).
    RequireV3AndKeepV2,
    /// Require `{0x8011}` and omit `0x8009` from `ReInit.extensions` (valid only
    /// when every surviving leaf and staged offer carries a valid `LeafNode[0x8011]`).
    RequireV3Only,
}

struct ReInitOfferValidationContext<'a> {
    sender_leaf_index: u32,
    sender_id: &'a MemberId,
    now_secs: u64,
    require_min_remaining_lifetime: bool,
    target_required_components: Option<&'a AppComponentSet>,
}

/// Validate a decoded `kind 463` `KeyPackage` against leaf `ctx.sender_leaf_index` in `mls_group`.
fn validate_reinit_offer_key_package(
    crypto: &crate::provider::EngineCrypto,
    mls_group: &MlsGroup,
    group_record: &Group,
    offer: &ReInitKeyPackageOfferV1,
    ctx: ReInitOfferValidationContext<'_>,
) -> Result<MlsKeyPackage, EngineError> {
    let ReInitOfferValidationContext {
        sender_leaf_index,
        sender_id,
        now_secs,
        require_min_remaining_lifetime,
        target_required_components,
    } = ctx;
    let old_group_id = GroupId::new(mls_group.group_id().as_slice().to_vec());
    require_reinit_eligible_group(mls_group)?;
    let target_suite = Ciphersuite::try_from(offer.target_ciphersuite)
        .map_err(|_| ReInitAuthorizationFailed("reinit_offer_unknown_ciphersuite"))?;
    if !is_allowed_reinit_upgrade(mls_group.ciphersuite(), target_suite) {
        return Err(ReInitAuthorizationFailed(
            "reinit_offer_ciphersuite_not_allowed_upgrade",
        ));
    }
    if offer.sender_leaf_index != sender_leaf_index {
        return Err(ReInitAuthorizationFailed(
            "reinit_offer_sender_leaf_index_mismatch",
        ));
    }
    let incarnation_start = leaf_incarnation_start(group_record, sender_leaf_index);
    if offer.sending_epoch < incarnation_start || offer.sending_epoch > mls_group.epoch().as_u64() {
        return Err(ReInitAuthorizationFailed(
            "reinit_offer_outside_leaf_incarnation",
        ));
    }
    let Some(current_old_leaf) = mls_group.member_at(LeafNodeIndex::new(sender_leaf_index)) else {
        return Err(ReInitAuthorizationFailed("reinit_offer_sender_leaf_blank"));
    };
    let current_old_member = crate::identity::validated_member_id(&current_old_leaf.credential)?;
    if &current_old_member != sender_id {
        return Err(ReInitAuthorizationFailed(
            "reinit_offer_sender_identity_mismatch",
        ));
    }

    let parsed_kp = validate_reinit_key_package_at(
        crypto,
        &offer.key_package,
        now_secs,
        "kind 463 key_package",
    )?;

    if parsed_kp.ciphersuite() != target_suite {
        return Err(ReInitAuthorizationFailed(
            "reinit_offer_ciphersuite_mismatch",
        ));
    }
    if parsed_kp.last_resort() {
        return Err(ReInitAuthorizationFailed(
            "reinit_offer_cannot_be_last_resort",
        ));
    }
    if parsed_kp
        .extensions()
        .app_data_dictionary()
        .is_some_and(|d| d.dictionary().contains(&GROUP_REINIT_COMPONENT_ID))
    {
        return Err(EngineError::Serialize(
            "kind 463 KeyPackage extensions cannot carry 0x8010".into(),
        ));
    }
    if !parsed_kp.life_time().has_acceptable_range() {
        return Err(EngineError::InvalidKeyPackageLifetime {
            not_before: Some(parsed_kp.life_time().not_before()),
            not_after: Some(parsed_kp.life_time().not_after()),
        });
    }
    if require_min_remaining_lifetime
        && parsed_kp.life_time().not_after()
            < now_secs.saturating_add(REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS)
    {
        return Err(EngineError::ReInitOfferLapsed);
    }

    if crate::account_identity_proof::key_package_carries_top_level_account_proof(&parsed_kp) {
        return Err(EngineError::InvalidAccountIdentityProof(
            "kind 463 KeyPackage extensions cannot carry leaf-only account proof".into(),
        ));
    }
    let leaf = parsed_kp.leaf_node();
    let kp_member_id = crate::identity::validated_member_id_of_leaf(leaf)?;
    if &kp_member_id != sender_id {
        return Err(ReInitAuthorizationFailed(
            "reinit_offer_leaf_identity_mismatch",
        ));
    }

    let (req_extensions, req_proposals) = expected_required_capabilities_sets(mls_group);
    let mut required_components = match target_required_components {
        Some(target) => target.ids.clone(),
        None => required_app_components_of_group(mls_group)?.ids,
    };
    required_components.extend([APP_COMPONENTS_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID]);
    let required_proofs = crate::account_identity_proof::AccountProofSet {
        v2: required_components.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID),
        v3: required_components.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
    };
    crate::account_identity_proof::validate_leaf_satisfies_group_account_proofs(
        leaf,
        target_suite,
        ProtocolProfile::Current,
        required_proofs.for_key_package(),
        crate::account_identity_proof::ProofScope::Local,
        "kind 463 KeyPackage",
    )?;
    if !leaf_meets_reinit_capabilities(
        leaf,
        ProtocolVersion::Mls10,
        target_suite,
        &req_extensions,
        &req_proposals,
        &required_components,
    )? {
        return Err(ReInitAuthorizationFailed(
            "reinit_offer_missing_required_capabilities",
        ));
    }

    let proof_bytes = leaf
        .extensions()
        .app_data_dictionary()
        .and_then(|dict| dict.dictionary().get(&GROUP_REINIT_COMPONENT_ID))
        .ok_or_else(|| {
            EngineError::Serialize("kind 463 KeyPackage missing LeafNode[0x8010] proof".into())
        })?;
    let leaf_proof = decode_reinit_leaf_proof_v1(proof_bytes)
        .map_err(|e| EngineError::Serialize(format!("invalid LeafNode[0x8010] proof: {e}")))?;
    if leaf_proof.old_leaf_index != sender_leaf_index {
        return Err(EngineError::ReInitLeafMismatch);
    }
    let sign_content = reinit_leaf_proof_sign_content(&ReInitLeafProofContentV1 {
        old_group_id: old_group_id.as_slice().to_vec(),
        old_leaf_index: sender_leaf_index,
        old_leaf_signature_key: current_old_leaf.signature_key.clone(),
        new_leaf_signature_key: leaf.signature_key().as_slice().to_vec(),
    })
    .map_err(|e| EngineError::Serialize(format!("encode ReInitLeafProofContentV1: {e}")))?;
    crypto
        .verify_signature(
            mls_group.ciphersuite().signature_algorithm(),
            &sign_content,
            &current_old_leaf.signature_key,
            &leaf_proof.predecessor_signature,
        )
        .map_err(|_| EngineError::ReInitLeafMismatch)?;

    Ok(parsed_kp)
}

fn offer_account_proof_set_of_leaf(
    leaf: &openmls::prelude::LeafNode,
) -> crate::account_identity_proof::AccountProofSet {
    let dict = leaf
        .extensions()
        .app_data_dictionary()
        .map(|ext| ext.dictionary());
    crate::account_identity_proof::AccountProofSet {
        v2: dict.is_some_and(|d| d.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID)),
        v3: dict.is_some_and(|d| d.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)),
    }
}

fn offer_account_proof_set_from_kp_bytes(
    crypto: &crate::provider::EngineCrypto,
    key_package_bytes: &[u8],
) -> Option<crate::account_identity_proof::AccountProofSet> {
    let msg_in = MlsMessageIn::tls_deserialize_exact(key_package_bytes).ok()?;
    let MlsMessageBodyIn::KeyPackage(kp_in) = msg_in.extract() else {
        return None;
    };
    let parsed_kp = kp_in
        .validate_with_lifetime_policy(crypto, ProtocolVersion::Mls10, LeafNodeLifetimePolicy::Skip)
        .ok()?;
    Some(offer_account_proof_set_of_leaf(parsed_kp.leaf_node()))
}

fn offer_sort_key(offer: &ReceivedReInitOffer) -> (u64, u64, &[u8]) {
    (
        offer.sending_epoch,
        offer.created_at,
        offer.key_package_ref.as_slice(),
    )
}

struct SelectReInitOfferQuery<'a, 'b> {
    mls_group: &'b MlsGroup,
    group: &'a Group,
    leaf_idx: u32,
    leaf_pk: &'b [u8],
    sender_id: &'b MemberId,
    target_u16: u16,
    now_secs: u64,
    target_required_components: Option<&'b AppComponentSet>,
    allow_account_proof_fallback: bool,
}

fn select_and_validate_reinit_offer<'a>(
    crypto: &crate::provider::EngineCrypto,
    query: SelectReInitOfferQuery<'a, '_>,
) -> Result<(&'a ReceivedReInitOffer, MlsKeyPackage), EngineError> {
    let SelectReInitOfferQuery {
        mls_group,
        group,
        leaf_idx,
        leaf_pk,
        sender_id,
        target_u16,
        now_secs,
        target_required_components,
        allow_account_proof_fallback,
    } = query;
    let incarnation_start = leaf_incarnation_start(group, leaf_idx);
    let mut candidates: Vec<&ReceivedReInitOffer> = group
        .reinit_offers
        .iter()
        .filter(|offer| {
            offer.sender_leaf_index == leaf_idx
                && offer.target_ciphersuite == target_u16
                && offer.old_leaf_signature_key.as_slice() == leaf_pk
                && offer.sending_epoch >= incarnation_start
                && offer.not_before <= now_secs
                && offer.not_after
                    >= now_secs.saturating_add(REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS)
        })
        .collect();
    candidates.sort_by(|a, b| offer_sort_key(a).cmp(&offer_sort_key(b)));

    let validate = |chosen: &ReceivedReInitOffer, target: Option<&AppComponentSet>| {
        let offer_wire = ReInitKeyPackageOfferV1 {
            target_ciphersuite: target_u16,
            sender_leaf_index: chosen.sender_leaf_index,
            sending_epoch: chosen.sending_epoch,
            key_package: chosen.key_package_bytes.clone(),
        };
        validate_reinit_offer_key_package(
            crypto,
            mls_group,
            group,
            &offer_wire,
            ReInitOfferValidationContext {
                sender_leaf_index: leaf_idx,
                sender_id,
                now_secs,
                require_min_remaining_lifetime: true,
                target_required_components: target,
            },
        )
    };

    if !allow_account_proof_fallback {
        let Some(chosen) = candidates.pop() else {
            return Err(ReInitAuthorizationFailed("reinit_missing_valid_leaf_offer"));
        };
        let parsed_kp = validate(chosen, target_required_components)?;
        return Ok((chosen, parsed_kp));
    }

    let mut last_err = None;
    for chosen in candidates.into_iter().rev() {
        match validate(chosen, target_required_components) {
            Ok(parsed_kp) => return Ok((chosen, parsed_kp)),
            Err(err) => {
                // Only inspect older per-proof-set slots when the newest offer is
                // otherwise valid for `G_old` and lacks only the transitioned
                // account proof (never fall back on corrupt `0x8014` or KP bytes).
                let proof_only_mismatch = matches!(
                    err,
                    EngineError::InvalidAccountIdentityProof(_)
                        | ReInitAuthorizationFailed("reinit_offer_missing_required_capabilities")
                ) && validate(chosen, None).is_ok();
                if !proof_only_mismatch {
                    return Err(err);
                }
                last_err = Some(err);
            }
        }
    }
    Err(last_err.unwrap_or(ReInitAuthorizationFailed("reinit_missing_valid_leaf_offer")))
}

pub(crate) fn record_valid_reinit_offer_in_group(
    crypto: &crate::provider::EngineCrypto,
    mls_group: &MlsGroup,
    group_record: &mut Group,
    sender_leaf_index: u32,
    sender_id: &MemberId,
    app_event: &MarmotAppEvent,
    now_secs: u64,
) -> Result<(), EngineError> {
    let offer = ReInitKeyPackageOfferV1::decode_base64(&app_event.content)?;
    let parsed_kp = validate_reinit_offer_key_package(
        crypto,
        mls_group,
        group_record,
        &offer,
        ReInitOfferValidationContext {
            sender_leaf_index,
            sender_id,
            now_secs,
            require_min_remaining_lifetime: false,
            target_required_components: None,
        },
    )?;
    let candidate_proofs = offer_account_proof_set_of_leaf(parsed_kp.leaf_node());
    let kp_ref = key_package_ref(&parsed_kp)?.as_slice().to_vec();
    let old_leaf = mls_group
        .member_at(LeafNodeIndex::new(sender_leaf_index))
        .ok_or(ReInitAuthorizationFailed("reinit_offer_sender_leaf_blank"))?;

    let candidate = ReceivedReInitOffer {
        sender_leaf_index,
        account_identity: sender_id.clone(),
        old_leaf_signature_key: old_leaf.signature_key,
        target_ciphersuite: offer.target_ciphersuite,
        sending_epoch: offer.sending_epoch,
        created_at: app_event.created_at,
        key_package_ref: kp_ref,
        key_package_bytes: offer.key_package,
        not_before: parsed_kp.life_time().not_before(),
        not_after: parsed_kp.life_time().not_after(),
    };

    // Retain the newest offer per carried AccountProofSet so a later V2-only
    // offer never evicts an already-verified V3-bearing offer for the same slot.
    if let Some(existing) = group_record.reinit_offers.iter_mut().find(|existing| {
        existing.sender_leaf_index == candidate.sender_leaf_index
            && existing.old_leaf_signature_key == candidate.old_leaf_signature_key
            && existing.target_ciphersuite == candidate.target_ciphersuite
            && offer_account_proof_set_from_kp_bytes(crypto, &existing.key_package_bytes)
                == Some(candidate_proofs)
    }) {
        if offer_sort_key(&candidate) >= offer_sort_key(existing) {
            *existing = candidate;
        }
    } else {
        group_record.reinit_offers.push(candidate);
    }
    Ok(())
}

/// Validate inbound `kind 462` inside `G_old`'s application message path.
pub(crate) fn validate_inbound_reinit_request_event(
    mls_group: &MlsGroup,
    sender_leaf_index: u32,
    sender_id: &MemberId,
    event: &MarmotAppEvent,
) -> Result<ReInitKeyPackageRequestV1, EngineError> {
    require_reinit_eligible_group(mls_group)?;
    let Some(sender_member) = mls_group.member_at(LeafNodeIndex::new(sender_leaf_index)) else {
        return Err(ReInitAuthorizationFailed("reinit_request_sender_blank"));
    };
    let leaf_member_id = crate::identity::validated_member_id(&sender_member.credential)?;
    if &leaf_member_id != sender_id {
        return Err(ReInitAuthorizationFailed(
            "reinit_request_sender_identity_mismatch",
        ));
    }
    let group_id = GroupId::new(mls_group.group_id().as_slice().to_vec());
    if crate::app_components::require_admin(mls_group, &group_id, sender_id).is_err() {
        return Err(ReInitAuthorizationFailed("reinit_request_sender_not_admin"));
    }
    let req = ReInitKeyPackageRequestV1::decode(&event.content)?;
    let target_suite = Ciphersuite::try_from(req.target_ciphersuite)
        .map_err(|_| ReInitAuthorizationFailed("reinit_request_unknown_ciphersuite"))?;
    if !is_allowed_reinit_upgrade(mls_group.ciphersuite(), target_suite) {
        return Err(ReInitAuthorizationFailed(
            "reinit_request_ciphersuite_not_allowed_upgrade",
        ));
    }
    Ok(req)
}

/// Extract the predecessor group's already-authenticated `encrypted-media.v2`
/// `blossom-v1` `default_blob_endpoints` preserved in a settled
/// [`ReInitTombstone`]'s `new_extensions_tls` (`marmot-protocol/mdk#4432`).
///
/// Phase 1 validation (`validate_reinit_proposal_against_parent`) guarantees
/// carried components such as `0x800b` (`GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID`)
/// in `new_extensions_tls` match `G_old`'s authenticated `GroupContext`
/// byte-for-byte. Fails closed to an empty list if `new_extensions_tls` is
/// absent/undecodable or carries no valid `encrypted-media.v2` Blossom policy.
pub fn reinit_tombstone_encrypted_media_v2_blossom_endpoints(
    tombstone: &ReInitTombstone,
) -> Vec<String> {
    let Ok(extensions) = Extensions::<openmls::prelude::GroupContext>::tls_deserialize_exact(
        &tombstone.new_extensions_tls,
    ) else {
        return Vec::new();
    };
    let Some(bytes) = crate::app_components::app_component_bytes_of_extensions(
        &extensions,
        GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    ) else {
        return Vec::new();
    };
    let Ok(policy) = decode_encrypted_media_policy_v2(bytes) else {
        return Vec::new();
    };
    if !policy
        .allowed_locator_kinds
        .iter()
        .any(|kind| kind == BLOSSOM_LOCATOR_KIND_V1)
    {
        return Vec::new();
    }
    policy
        .default_blob_endpoints
        .into_iter()
        .filter(|endpoint| endpoint.locator_kind == BLOSSOM_LOCATOR_KIND_V1)
        .map(|endpoint| endpoint.base_url)
        .collect()
}

/// Verify Epoch-1 `G_new` tree `GroupInfo.signer` and 1-to-1 leaf continuity / `ReInitLeafProofV1`
/// bijection against `tombstone` (`protocol-core/reinit.md#receiver-validation-of-reinit-welcomes`).
pub(crate) fn verify_staged_reinit_welcome_tree<'a>(
    crypto: &crate::provider::EngineCrypto,
    old_group_id: &GroupId,
    tombstone: &ReInitTombstone,
    welcome_sender: &LeafNode,
    leaves: impl IntoIterator<Item = (LeafNodeIndex, &'a LeafNode)>,
) -> Result<(), EngineError> {
    if welcome_sender.signature_key().as_slice()
        != tombstone.primary_creator_signature_key.as_slice()
        || leaf_has_reinit_proof(welcome_sender)
    {
        return Err(EngineError::ReInitPredecessorMismatch);
    }
    let welcome_sender_id = crate::identity::validated_member_id_of_leaf(welcome_sender)
        .map_err(|_| EngineError::ReInitPredecessorMismatch)?;
    if welcome_sender_id != tombstone.primary_creator {
        return Err(EngineError::ReInitPredecessorMismatch);
    }

    let old_ciphersuite = if tombstone.old_ciphersuite != 0 {
        Ciphersuite::try_from(tombstone.old_ciphersuite)
            .map_err(|_| EngineError::ReInitPredecessorMismatch)?
    } else {
        DEFAULT_CIPHERSUITE
    };
    let old_scheme = old_ciphersuite.signature_algorithm();

    let old_by_index: BTreeMap<u32, &ReInitOldLeafKey> = tombstone
        .old_leaf_keys
        .iter()
        .map(|entry| (entry.old_leaf_index, entry))
        .collect();
    if old_by_index.len() != tombstone.old_leaf_keys.len() {
        return Err(EngineError::ReInitLeafMismatch);
    }
    let Some(old_creator_entry) = old_by_index.get(&tombstone.old_creator_leaf_index) else {
        return Err(EngineError::ReInitPredecessorMismatch);
    };
    if old_creator_entry.account_identity != tombstone.primary_creator {
        return Err(EngineError::ReInitPredecessorMismatch);
    }

    let mut creator_leaf_count = 0usize;
    let mut non_blank_count = 0usize;
    let mut seen_old_indices = BTreeSet::new();

    for (_, leaf) in leaves {
        non_blank_count += 1;
        let leaf_id = crate::identity::validated_member_id_of_leaf(leaf)
            .map_err(|_| EngineError::ReInitLeafMismatch)?;
        if !leaf_has_reinit_proof(leaf) {
            if leaf.signature_key().as_slice() != tombstone.primary_creator_signature_key.as_slice()
                || leaf_id != tombstone.primary_creator
            {
                return Err(EngineError::ReInitLeafMismatch);
            }
            creator_leaf_count += 1;
            continue;
        }
        let proof_bytes = leaf
            .extensions()
            .app_data_dictionary()
            .and_then(|d| d.dictionary().get(&GROUP_REINIT_COMPONENT_ID))
            .ok_or(EngineError::ReInitLeafMismatch)?;
        let proof = decode_reinit_leaf_proof_v1(proof_bytes)
            .map_err(|_| EngineError::ReInitLeafMismatch)?;
        if proof.old_leaf_index == tombstone.old_creator_leaf_index {
            return Err(EngineError::ReInitLeafMismatch);
        }
        let Some(old_entry) = old_by_index.get(&proof.old_leaf_index) else {
            return Err(EngineError::ReInitLeafMismatch);
        };
        if !seen_old_indices.insert(proof.old_leaf_index) {
            return Err(EngineError::ReInitLeafMismatch);
        }
        if leaf_id != old_entry.account_identity {
            return Err(EngineError::ReInitLeafMismatch);
        }
        let sign_content = reinit_leaf_proof_sign_content(&ReInitLeafProofContentV1 {
            old_group_id: old_group_id.as_slice().to_vec(),
            old_leaf_index: proof.old_leaf_index,
            old_leaf_signature_key: old_entry.old_leaf_signature_key.clone(),
            new_leaf_signature_key: leaf.signature_key().as_slice().to_vec(),
        })
        .map_err(|_| EngineError::ReInitLeafMismatch)?;
        crypto
            .verify_signature(
                old_scheme,
                &sign_content,
                &old_entry.old_leaf_signature_key,
                &proof.predecessor_signature,
            )
            .map_err(|_| EngineError::ReInitLeafMismatch)?;
    }

    if creator_leaf_count != 1
        || non_blank_count != tombstone.old_leaf_keys.len()
        || seen_old_indices.len() != tombstone.old_leaf_keys.len().saturating_sub(1)
    {
        return Err(EngineError::ReInitLeafMismatch);
    }
    Ok(())
}

impl<S: StorageProvider> Engine<S> {
    fn reinit_source_group(&self, group_id: &GroupId) -> Result<Group, EngineError> {
        self.ensure_group_live(group_id)?;
        let group = self.live_group_record(group_id)?;
        if group.reinitialized.is_some() {
            return Err(EngineError::UnknownGroup(group_id.clone()));
        }
        Ok(group)
    }

    fn require_reinit_idle(&self, group_id: &GroupId, to: &'static str) -> Result<(), EngineError> {
        if self.disbanding_in_progress(group_id)? {
            return Err(EngineError::InvalidTransition(InvalidTransition {
                from: "Disbanding",
                to,
                reason: "disband requested or awaiting convergence",
            }));
        }
        if self.reinitializing_in_progress(group_id)? {
            return Err(EngineError::InvalidTransition(InvalidTransition {
                from: "Reinitializing",
                to,
                reason: "reinit already in progress",
            }));
        }
        Ok(())
    }

    pub(crate) fn reinit_request_pending(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        let Some(maintenance) = self.storage.maintenance_storage() else {
            return Ok(false);
        };
        Ok(maintenance
            .group_maintenance(group_id)?
            .and_then(|state| state.reinit_request)
            .is_some())
    }

    pub(crate) fn reinit_candidate_pending(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        let Some(maintenance) = self.storage.maintenance_storage() else {
            return Ok(false);
        };
        Ok(maintenance
            .group_maintenance(group_id)?
            .is_some_and(|state| !state.reinit_candidates.is_empty()))
    }

    /// Whether a local `ReInit` request or staged candidate awaits bounded convergence.
    pub fn reinitializing_in_progress(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        Ok(self.reinit_request_pending(group_id)? || self.reinit_candidate_pending(group_id)?)
    }

    /// Durable predecessor `ReInit` tombstone if `group_id` settled into `Reinitialized`.
    /// Internal secret/staging blobs are scrubbed so callers never observe raw PSKs.
    pub fn reinit_tombstone(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ReInitTombstone>, EngineError> {
        Ok(self
            .stored_group_record(group_id)?
            .and_then(|group| group.reinitialized.map(ReInitTombstone::without_secrets)))
    }

    /// Settled `Reinitialized` predecessors whose Phase 2 this device still
    /// owes as `primary_creator`: its `ReInit` Commit won, and `G_new` is not
    /// created yet. Empty until hydration has loaded the account's groups.
    pub fn reinit_phase2_owed_group_ids(&self) -> Result<Vec<GroupId>, EngineError> {
        let Some(reinitialized) = self.reinitialized_group_ids.as_ref() else {
            return Ok(Vec::new());
        };
        let mut owed = Vec::new();
        for group_id in reinitialized {
            if self.quarantined_reason(group_id).is_some() {
                continue;
            }
            let Some(tombstone) = self
                .stored_group_record(group_id)?
                .and_then(|group| group.reinitialized)
            else {
                continue;
            };
            if tombstone.local_was_committer_leaf
                && tombstone.primary_creator == *self.identity.self_id()
                && !tombstone.resumption_psk_erased
                && !tombstone.dismissed
            {
                owed.push(group_id.clone());
            }
        }
        owed.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
        Ok(owed)
    }

    pub(crate) fn has_reinit_tombstone(&self, group_id: &GroupId) -> Result<bool, EngineError> {
        if self.quarantined_reason(group_id).is_some() {
            return Ok(false);
        }
        if let Some(reinitialized) = self.reinitialized_group_ids.as_ref() {
            return Ok(reinitialized.contains(group_id));
        }
        if self.storage.reinit_successor(group_id)?.is_some() {
            return Ok(true);
        }
        Ok(self
            .stored_group_record(group_id)?
            .is_some_and(|group| group.reinitialized.is_some()))
    }

    /// Compute aggregate, privacy-safe `ReInit` upgrade readiness for `group_id`.
    pub fn reinit_readiness(
        &self,
        group_id: &GroupId,
        target_ciphersuite: Ciphersuite,
    ) -> Result<ReInitReadiness, EngineError> {
        let group = self.reinit_source_group(group_id)?;
        let mls_group = self.load_mls_group(group_id)?;
        require_reinit_eligible_group(&mls_group)?;
        require_reinit_upgrade(&mls_group, target_ciphersuite)?;
        let own_leaf_index = mls_group.own_leaf_index().u32();
        let (req_extensions, req_proposals) = expected_required_capabilities_sets(&mls_group);
        let mut required_components = required_app_components_of_group(&mls_group)?.ids;
        required_components.insert(GROUP_REINIT_COMPONENT_ID);

        let target_u16 = u16::from(target_ciphersuite);
        let now_secs = self.wall_clock.now().0;
        let mut total_leaves = 0usize;
        let mut capability_ready_leaves = 0usize;
        let mut offer_required_leaves = 0usize;
        let mut offer_ready_leaves = 0usize;

        for (leaf_idx, leaf) in group_tree_leaves(&mls_group) {
            total_leaves += 1;
            if leaf_meets_reinit_capabilities(
                leaf,
                ProtocolVersion::Mls10,
                target_ciphersuite,
                &req_extensions,
                &req_proposals,
                &required_components,
            )? {
                capability_ready_leaves += 1;
            }
            if leaf_idx.u32() != own_leaf_index {
                offer_required_leaves += 1;
                let account_identity = crate::identity::validated_member_id_of_leaf(leaf)?;
                let leaf_pk = leaf.signature_key().as_slice();
                let has_offer = select_and_validate_reinit_offer(
                    &self.crypto,
                    SelectReInitOfferQuery {
                        mls_group: &mls_group,
                        group: &group,
                        leaf_idx: leaf_idx.u32(),
                        leaf_pk,
                        sender_id: &account_identity,
                        target_u16,
                        now_secs,
                        target_required_components: None,
                        allow_account_proof_fallback: false,
                    },
                )
                .is_ok();
                if has_offer {
                    offer_ready_leaves += 1;
                }
            }
        }

        Ok(ReInitReadiness {
            target_ciphersuite,
            total_leaves,
            capability_ready_leaves,
            offer_required_leaves,
            offer_ready_leaves,
            all_capabilities_ready: capability_ready_leaves == total_leaves,
            all_offers_ready: offer_ready_leaves == offer_required_leaves,
        })
    }

    /// Broadcast a `kind 462` `ReInitKeyPackageRequestV1` application message inside `G_old`.
    pub fn send_reinit_key_package_request(
        &mut self,
        group_id: &GroupId,
        target_ciphersuite: Ciphersuite,
        request_id: Option<String>,
    ) -> Result<SendResult, EngineError> {
        let group_id = group_id.clone();
        self.reinit_source_group(&group_id)?;
        self.require_reinit_idle(&group_id, "ReInitRequest")?;
        self.require_stable_epoch(&group_id, "ReInitRequest", "reinit request requires Stable")?;
        let mls_group = self.load_mls_group(&group_id)?;
        require_reinit_eligible_group(&mls_group)?;
        if crate::app_components::require_admin(&mls_group, &group_id, self.identity.self_id())
            .is_err()
        {
            return Err(ReInitAuthorizationFailed("reinit_request_sender_not_admin"));
        }
        require_reinit_upgrade(&mls_group, target_ciphersuite)?;
        self.ensure_ciphersuite_supported(target_ciphersuite)?;

        let request_id = match request_id {
            Some(id) => id,
            None => {
                let mut bytes = [0u8; 32];
                self.entropy.fill_bytes(&mut bytes);
                hex::encode(bytes)
            }
        };
        let content =
            ReInitKeyPackageRequestV1::new(u16::from(target_ciphersuite), request_id)?.encode()?;
        let pubkey = hex::encode(self.identity.self_id().as_slice());
        let event = cgka_traits::MarmotAppEvent::new(
            pubkey,
            self.wall_clock.now().0,
            KIND_REINIT_KEY_PACKAGE_REQUEST,
            Vec::new(),
            content,
        );
        let payload = event
            .encode()
            .map_err(|e| EngineError::Serialize(format!("encode kind 462 event: {e}")))?;
        self.do_send_app_message(group_id, payload, None, None)
    }

    /// Process a received valid `kind 462` request inside `G_old` and prepare (without sending)
    /// a `kind 463` offer payload.
    ///
    /// Implements mandatory O(1) reuse across distinct `request_id`s whenever this device already
    /// holds an unconsumed retained `ReInitOffer` KeyPackage for `(old_group_id, own_leaf_index,
    /// current_pk_old, target_ciphersuite)` with `not_after >= now + 604_800`.
    pub fn handle_inbound_reinit_request(
        &mut self,
        group_id: &GroupId,
        sender_leaf_index: u32,
        sender_id: &MemberId,
        event: &MarmotAppEvent,
    ) -> Result<Option<ReInitOfferPlan>, EngineError> {
        Ok(self
            .prepare_reinit_request_offer(group_id, sender_leaf_index, sender_id, event, true)?
            .map(|(plan, _)| plan))
    }

    fn prepare_reinit_request_offer(
        &mut self,
        group_id: &GroupId,
        sender_leaf_index: u32,
        sender_id: &MemberId,
        event: &MarmotAppEvent,
        mark_answered_immediately: bool,
    ) -> Result<Option<(ReInitOfferPlan, IssuedPrivateKeyPackage)>, EngineError> {
        self.reinit_source_group(group_id)?;
        let mls_group = self.load_mls_group(group_id)?;
        let req =
            validate_inbound_reinit_request_event(&mls_group, sender_leaf_index, sender_id, event)?;
        let target_suite = Ciphersuite::try_from(req.target_ciphersuite)
            .map_err(|_| ReInitAuthorizationFailed("reinit_request_unknown_ciphersuite"))?;
        if !self.is_ciphersuite_supported(target_suite) {
            return Ok(None);
        }

        let own_leaf_index = mls_group.own_leaf_index().u32();
        let own_leaf = mls_group
            .own_leaf_node()
            .ok_or_else(|| EngineError::NotAMember {
                group_id: group_id.clone(),
            })?;
        let own_pk_old = own_leaf.signature_key().as_slice().to_vec();
        let target_u16 = u16::from(target_suite);
        let now_secs = self.wall_clock.now().0;
        let current_epoch = mls_group.epoch().as_u64();

        let private = self
            .storage
            .private_key_package_storage()
            .ok_or_else(|| EngineError::Backend("private KeyPackage storage unavailable".into()))?;
        let records = private.list_issued_private_key_packages()?;

        // Check request_id deduplication first across matching offers.
        for record in &records {
            if let PrivateKeyPackageKind::ReInitOffer {
                old_group_id,
                old_leaf_index,
                old_leaf_signature_key,
                target_ciphersuite,
                answered_request_ids,
            } = &record.kind
                && old_group_id == group_id
                && *old_leaf_index == own_leaf_index
                && old_leaf_signature_key == &own_pk_old
                && *target_ciphersuite == target_u16
                && answered_request_ids.contains(&req.request_id)
            {
                return Ok(None);
            }
        }

        // Look for a retained valid unconsumed offer meeting >= 604_800s remaining lifetime
        // and still matching current group required capabilities, account proofs, and local `0x8014` support.
        let (req_extensions, req_proposals) = expected_required_capabilities_sets(&mls_group);
        let required_now = required_app_components_of_group(&mls_group)?;
        let mut required_components = required_now.ids;
        required_components.extend([APP_COMPONENTS_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID]);
        let group_proofs =
            crate::account_identity_proof::required_account_proofs_of_group_extensions(
                mls_group.extensions(),
            )
            .ok();
        let own_v3 = self
            .identity
            .account_identity_proof_v3_for_ciphersuite(target_suite);
        let locally_supports_wrap_key = self
            .supported_app_components
            .contains(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
        let min_not_after = now_secs.saturating_add(REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS);
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        for record in records {
            let matches_slot = matches!(
                &record.kind,
                PrivateKeyPackageKind::ReInitOffer {
                    old_group_id,
                    old_leaf_index,
                    old_leaf_signature_key,
                    target_ciphersuite,
                    ..
                } if old_group_id == group_id
                    && *old_leaf_index == own_leaf_index
                    && old_leaf_signature_key == &own_pk_old
                    && *target_ciphersuite == target_u16
            );
            if !matches_slot || record.not_before > now_secs || record.not_after < min_not_after {
                continue;
            }
            let Ok(kp_ref) = key_package_ref_from_slice(&record.key_package_ref) else {
                continue;
            };
            let Some(bundle): Option<KeyPackageBundle> =
                OpenMlsStorageProvider::key_package(provider.storage(), &kp_ref)
                    .map_err(|e| EngineError::Backend(format!("key_package lookup: {e:?}")))?
            else {
                continue;
            };
            let kp = bundle.key_package();
            let retained_leaf = kp.leaf_node();
            if !leaf_meets_reinit_capabilities(
                retained_leaf,
                ProtocolVersion::Mls10,
                target_suite,
                &req_extensions,
                &req_proposals,
                &required_components,
            )? {
                continue;
            }
            if let Some((group_profile, proofs_now)) = group_proofs
                && crate::account_identity_proof::validate_leaf_satisfies_group_account_proofs(
                    retained_leaf,
                    target_suite,
                    group_profile,
                    proofs_now.for_key_package(),
                    crate::account_identity_proof::ProofScope::Local,
                    "retained reinit offer",
                )
                .is_err()
            {
                continue;
            }
            if let Some(own_v3) = own_v3
                && retained_leaf
                    .extensions()
                    .app_data_dictionary()
                    .and_then(|d| d.dictionary().get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID))
                    != Some(own_v3)
            {
                continue;
            }
            let leaf_advertises_0x8014 =
                crate::capabilities::advertised_capabilities_of_leaf(retained_leaf)
                    .app_components
                    .contains(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
            let kp_target = crate::key_package::welcome_wrap_target_for_reinit_key_package(
                kp,
                &record.key_package_ref,
            );
            if locally_supports_wrap_key {
                let Ok(Some(target)) = kp_target else {
                    continue;
                };
                let wrap_sk_matches = self
                    .storage
                    .welcome_wrap_key(&record.key_package_ref)?
                    .is_some_and(|w| {
                        w.delivery_kind == PQ_WELCOME_DELIVERY_KIND_REINIT
                            && w.kem_id == target.kem_id
                            && w.wrap_pk == target.wrap_pk
                    });
                if !leaf_advertises_0x8014 || !wrap_sk_matches {
                    continue;
                }
            } else if leaf_advertises_0x8014 || !matches!(kp_target, Ok(None)) {
                continue;
            }
            let mut answered_record = record.clone();
            if let PrivateKeyPackageKind::ReInitOffer {
                answered_request_ids,
                ..
            } = &mut answered_record.kind
            {
                if answered_request_ids.len() >= MAX_ANSWERED_REINIT_REQUEST_IDS {
                    let excess = answered_request_ids.len() + 1 - MAX_ANSWERED_REINIT_REQUEST_IDS;
                    answered_request_ids.drain(0..excess);
                }
                answered_request_ids.push(req.request_id.clone());
            }
            if mark_answered_immediately {
                private.put_issued_private_key_package(&answered_record)?;
            }
            let offer_content_base64 = ReInitKeyPackageOfferV1 {
                target_ciphersuite: target_u16,
                sender_leaf_index: own_leaf_index,
                sending_epoch: current_epoch,
                key_package: record.key_package,
            }
            .encode_base64()?;
            return Ok(Some((
                ReInitOfferPlan {
                    request_id: req.request_id,
                    target_ciphersuite: target_suite,
                    key_package_ref: record.key_package_ref,
                    offer_content_base64,
                    reused_retained_key_package: true,
                },
                answered_record,
            )));
        }

        // Mint one fresh single-use non-last-resort C_new KeyPackage carrying LeafNode[0x8010].
        let old_signer_kp = self.signer_key_pair_for_ciphersuite(mls_group.ciphersuite())?;
        if old_signer_kp.public() != own_pk_old.as_slice() {
            return Err(ReInitAuthorizationFailed("reinit_own_leaf_key_mismatch"));
        }
        let new_kp_signer = self.signer_key_pair_for_ciphersuite(target_suite)?;
        let proof_content = ReInitLeafProofContentV1 {
            old_group_id: group_id.as_slice().to_vec(),
            old_leaf_index: own_leaf_index,
            old_leaf_signature_key: own_pk_old.clone(),
            new_leaf_signature_key: new_kp_signer.public().to_vec(),
        };
        let to_sign = reinit_leaf_proof_sign_content(&proof_content)
            .map_err(|e| EngineError::Serialize(format!("reinit leaf proof sign content: {e}")))?;
        let old_signer = self.signer_for_ciphersuite(mls_group.ciphersuite())?;
        let signature = old_signer
            .sign(&to_sign)
            .map_err(|e| EngineError::Backend(format!("sign ReInitLeafProofV1: {e:?}")))?;
        let proof = ReInitLeafProofV1 {
            old_leaf_index: own_leaf_index,
            predecessor_signature: signature.as_slice().to_vec(),
        };
        let proof_bytes = encode_reinit_leaf_proof_v1(&proof)
            .map_err(|e| EngineError::Serialize(format!("encode ReInitLeafProofV1: {e}")))?;

        let not_before = now_secs.saturating_sub(REINIT_OFFER_BACKDATE_MARGIN_SECS);
        let not_after = now_secs.saturating_add(REINIT_OFFER_FORWARD_LIFETIME_SECS);
        let lifetime = Lifetime::init(not_before, not_after);

        let mut supported = self.supported_app_components.clone();
        supported.insert(GROUP_REINIT_COMPONENT_ID);
        supported
            .ids
            .extend(required_app_components_of_group(&mls_group)?.ids);

        let (kp_raw, kp_ref, answered_record) = self.storage.with_transaction(|storage| {
            let (kp_wire, parsed) = self.build_reinit_offer_key_package_for_ciphersuite(
                storage,
                target_suite,
                supported,
                lifetime,
                proof_bytes,
            )?;
            let kp_raw = kp_wire.bytes().to_vec();
            let _ = validate_reinit_key_package_at(
                &self.crypto,
                &kp_raw,
                now_secs,
                "minted reinit key_package",
            )?;
            let kp_ref = key_package_ref(&parsed)?.as_slice().to_vec();
            let private_tx = storage.private_key_package_storage().ok_or_else(|| {
                EngineError::Backend("private KeyPackage storage unavailable".into())
            })?;
            let persisted = IssuedPrivateKeyPackage {
                key_package_ref: kp_ref.clone(),
                recipient_slot: [0u8; 32],
                not_before,
                not_after,
                key_package: kp_raw.clone(),
                issued_at: now_secs,
                hand_off_queued: false,
                counted: false,
                request_id: None,
                kind: PrivateKeyPackageKind::ReInitOffer {
                    old_group_id: group_id.clone(),
                    old_leaf_index: own_leaf_index,
                    old_leaf_signature_key: own_pk_old.clone(),
                    target_ciphersuite: target_u16,
                    answered_request_ids: if mark_answered_immediately {
                        vec![req.request_id.clone()]
                    } else {
                        Vec::new()
                    },
                },
            };
            private_tx.put_issued_private_key_package(&persisted)?;
            let answered_record = if mark_answered_immediately {
                persisted
            } else {
                IssuedPrivateKeyPackage {
                    kind: PrivateKeyPackageKind::ReInitOffer {
                        old_group_id: group_id.clone(),
                        old_leaf_index: own_leaf_index,
                        old_leaf_signature_key: own_pk_old,
                        target_ciphersuite: target_u16,
                        answered_request_ids: vec![req.request_id.clone()],
                    },
                    ..persisted
                }
            };
            Ok::<_, EngineError>((kp_raw, kp_ref, answered_record))
        })?;

        let offer_content_base64 = ReInitKeyPackageOfferV1 {
            target_ciphersuite: target_u16,
            sender_leaf_index: own_leaf_index,
            sending_epoch: current_epoch,
            key_package: kp_raw,
        }
        .encode_base64()?;

        Ok(Some((
            ReInitOfferPlan {
                request_id: req.request_id,
                target_ciphersuite: target_suite,
                key_package_ref: kp_ref,
                offer_content_base64,
                reused_retained_key_package: false,
            },
            answered_record,
        )))
    }

    /// Encrypt and stage a prepared `kind 463` offer payload for broadcast inside `G_old`.
    pub fn send_reinit_key_package_offer(
        &mut self,
        group_id: &GroupId,
        offer_content_base64: String,
    ) -> Result<SendResult, EngineError> {
        self.send_reinit_key_package_offer_with_answered_record(
            group_id,
            offer_content_base64,
            None,
        )
    }

    fn send_reinit_key_package_offer_with_answered_record(
        &mut self,
        group_id: &GroupId,
        offer_content_base64: String,
        answered_offer: Option<&IssuedPrivateKeyPackage>,
    ) -> Result<SendResult, EngineError> {
        let group_id = group_id.clone();
        let group = self.reinit_source_group(&group_id)?;
        let mls_group = self.load_mls_group(&group_id)?;
        require_reinit_eligible_group(&mls_group)?;
        // Validate offer syntax + self binding before encrypting.
        let offer = ReInitKeyPackageOfferV1::decode_base64(&offer_content_base64)?;
        let now_secs = self.wall_clock.now().0;
        let _ = validate_reinit_offer_key_package(
            &self.crypto,
            &mls_group,
            &group,
            &offer,
            ReInitOfferValidationContext {
                sender_leaf_index: mls_group.own_leaf_index().u32(),
                sender_id: self.identity.self_id(),
                now_secs,
                require_min_remaining_lifetime: false,
                target_required_components: None,
            },
        )?;
        let pubkey = hex::encode(self.identity.self_id().as_slice());
        let event = cgka_traits::MarmotAppEvent::new(
            pubkey,
            now_secs,
            KIND_REINIT_KEY_PACKAGE_OFFER,
            Vec::new(),
            offer_content_base64,
        );
        let payload = event
            .encode()
            .map_err(|e| EngineError::Serialize(format!("encode kind 463 event: {e}")))?;
        self.do_send_app_message_with_reinit_offer(group_id, payload, None, None, answered_offer)
    }

    /// Handle an inbound `kind 462` request event and immediately produce a `kind 463`
    /// `SendResult::ApplicationMessage` when a response is owed.
    pub fn respond_to_reinit_request(
        &mut self,
        group_id: &GroupId,
        sender_leaf_index: u32,
        sender_id: &MemberId,
        event: &MarmotAppEvent,
    ) -> Result<Option<SendResult>, EngineError> {
        self.reinit_source_group(group_id)?;
        self.require_stable_epoch(group_id, "send", "send requires Stable")?;
        let mls_group = self.load_mls_group(group_id)?;
        if crate::maintenance::replay_rotation_required(
            self.storage.as_ref(),
            group_id,
            &mls_group,
        )? {
            return Err(EngineError::InvalidTransition(InvalidTransition {
                from: "RestoredEpoch",
                to: "send",
                reason: "restored epoch requires a confirmed self update",
            }));
        }
        let Some((plan, answered_record)) = self.prepare_reinit_request_offer(
            group_id,
            sender_leaf_index,
            sender_id,
            event,
            false,
        )?
        else {
            return Ok(None);
        };
        let send = self.send_reinit_key_package_offer_with_answered_record(
            group_id,
            plan.offer_content_base64,
            Some(&answered_record),
        )?;
        Ok(Some(send))
    }

    fn ensure_reinit_stageable(&self, group_id: &GroupId) -> Result<Group, EngineError> {
        let group = self.reinit_source_group(group_id)?;
        if group.removed {
            return Err(EngineError::InvalidTransition(InvalidTransition {
                from: "Removed",
                to: "ReInit",
                reason: "local group copy is marked removed (self-evicted)",
            }));
        }
        self.require_reinit_idle(group_id, "ReInit")?;
        self.require_stable_epoch(group_id, "ReInit", "reinit commit requires Stable")?;
        Ok(group)
    }

    /// The account-proof transition an upgrade of `group_id` to
    /// `target_ciphersuite` should request (mdk#4235):
    /// [`ReInitAccountProofTransition::RequireV3Only`] when the target is
    /// post-quantum and that Commit would validate, that is this device and
    /// every other leaf's selected offer carry a valid `0x8011` proof, and
    /// [`ReInitAccountProofTransition::Preserve`] otherwise. A post-quantum
    /// group is push-v2-only whatever it requires, so keeping `0x8009` there
    /// buys no push v1 compatibility. While any leaf lacks `0x8011` the
    /// upgrade still goes ahead and keeps `G_old`'s requirement (`{0x8009}`
    /// stays `{0x8009}`). Any other failure is returned, so a transient read
    /// error never settles the group on the weaker requirement: a `ReInit`
    /// is not repeated.
    pub fn reinit_upgrade_account_proof_transition(
        &self,
        group_id: &GroupId,
        target_ciphersuite: Ciphersuite,
    ) -> Result<ReInitAccountProofTransition, EngineError> {
        if !crate::provider::is_post_quantum_ciphersuite(target_ciphersuite) {
            return Ok(ReInitAccountProofTransition::Preserve);
        }
        let group = self.ensure_reinit_stageable(group_id)?;
        match self.plan_reinit_commit(
            self.storage.as_ref(),
            &group,
            target_ciphersuite,
            None,
            ReInitAccountProofTransition::RequireV3Only,
            &|bytes| bytes.fill(0),
        ) {
            Ok(_) => Ok(ReInitAccountProofTransition::RequireV3Only),
            // This device, or a leaf's every offer, lacks a valid `0x8011`.
            Err(
                EngineError::InvalidAccountIdentityProof(_)
                | ReInitAuthorizationFailed(
                    "reinit_creator_missing_required_account_proof"
                    | "reinit_offer_missing_required_capabilities",
                ),
            ) => Ok(ReInitAccountProofTransition::Preserve),
            Err(error) => Err(error),
        }
    }

    /// Stage an inline sole-proposal `ReInit` Commit (`C_old -> target_ciphersuite`) on `G_old`,
    /// preserving `G_old`'s required account-identity proof components.
    pub fn prepare_reinit_commit(
        &mut self,
        group_id: &GroupId,
        target_ciphersuite: Ciphersuite,
        new_group_id: Option<GroupId>,
    ) -> Result<SendResult, EngineError> {
        self.prepare_reinit_commit_with_account_proof_transition(
            group_id,
            target_ciphersuite,
            new_group_id,
            ReInitAccountProofTransition::Preserve,
        )
    }

    /// Stage an inline sole-proposal `ReInit` Commit (`C_old -> target_ciphersuite`) on `G_old`
    /// with an explicit account-identity-proof transition in `ReInit.extensions`.
    pub fn prepare_reinit_commit_with_account_proof_transition(
        &mut self,
        group_id: &GroupId,
        target_ciphersuite: Ciphersuite,
        new_group_id: Option<GroupId>,
        account_proof_transition: ReInitAccountProofTransition,
    ) -> Result<SendResult, EngineError> {
        let group_id = group_id.clone();
        let _ = self.ensure_reinit_stageable(&group_id)?;
        self.resume_unfinished_staging_cleanup(&group_id)?;
        // Run the convergence preflight before staging so an unresolved Collecting
        // pass or buffered Commit is settled first rather than mutated under.
        if !self.preflight_convergence_for_staging(&group_id)? {
            return Err(EngineError::InvalidTransition(InvalidTransition {
                from: "Converging",
                to: "ReInit",
                reason: "convergence inputs or pass pending before ReInit staging",
            }));
        }
        let group = self.ensure_reinit_stageable(&group_id)?;
        let ReInitCommitPlan {
            mut mls_group,
            staged_offers,
            reinit_proposal,
            new_group_id: chosen_new_group_id,
            primary_creator_signature_key,
        } = self.plan_reinit_commit(
            self.storage.as_ref(),
            &group,
            target_ciphersuite,
            new_group_id,
            account_proof_transition,
            &|bytes| self.entropy.fill_bytes(bytes),
        )?;
        let target_u16 = u16::from(target_ciphersuite);
        let own_leaf_index = mls_group.own_leaf_index().u32();
        let source_epoch = EpochId(mls_group.epoch().as_u64());

        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, self.storage.mls_storage());
        self.epoch_manager.ensure_pending_space()?;
        let pending_commit_guard = self.arm_pending_commit_guard(group_id.clone());
        let pre_commit_ctx =
            crate::group_lifecycle::build_group_context_snapshot(&mls_group, &provider)?;
        let bundle = self.stage_reinit_commit(&provider, &mut mls_group, &reinit_proposal)?;

        let (commit_out, _welcome_opt, _gi_opt) = bundle.into_messages();
        let staged = mls_group.pending_commit().ok_or_else(|| {
            EngineError::Backend("reinit commit produced no pending commit".into())
        })?;
        self.validate_own_commit(&mls_group, &group_id, staged)?;

        let commit_bytes = commit_out
            .tls_serialize_detached()
            .map_err(|e| EngineError::Serialize(format!("reinit commit serialize: {e:?}")))?;
        let commit_digest = Sha256::digest(&commit_bytes).into();
        let (wrapped, commit_bytes) = self.wrap_commit_bytes(commit_bytes, &pre_commit_ctx)?;
        let commit_msg =
            crate::message_processor::route_wrapped_group_message(wrapped, &pre_commit_ctx);
        let content_commit_id = crate::message_processor::content_dedup_id(&commit_bytes);
        let candidate = build_reinit_candidate_from_staged(
            &mls_group,
            &reinit_proposal,
            commit_msg.id.clone(),
            content_commit_id.clone(),
            commit_digest,
            self.identity.self_id().clone(),
            own_leaf_index,
        )?;

        let prepared_pending =
            self.prepare_commit_publication(&group_id, source_epoch, PendingKind::ReInit)?;
        let pending_ref = prepared_pending.pending_ref();
        let requested_at_ms = self.wall_clock.now_ms();
        let request = ReInitRequest {
            target_ciphersuite: target_u16,
            new_group_id: chosen_new_group_id,
            primary_creator_signature_key,
            staged_offers,
            last_prepared_epoch: Some(source_epoch),
            requested_at_ms,
        };

        self.storage
            .with_transaction(|storage| -> Result<(), EngineError> {
                self.persist_sent_openmls_message_with_application_stamp(
                    &commit_msg,
                    commit_bytes.as_slice(),
                    &group_id,
                    source_epoch,
                    None,
                )?;
                let maintenance = storage.maintenance_storage().ok_or_else(|| {
                    EngineError::Backend("maintenance storage unavailable".into())
                })?;
                let mut state = load_or_default_maintenance(maintenance, &group_id)?;
                state.reinit_request = Some(request);
                if !state
                    .reinit_candidates
                    .iter()
                    .any(|existing| existing.commit_id == candidate.commit_id)
                {
                    state.reinit_candidates.push(candidate);
                }
                maintenance.put_group_maintenance(&state)?;
                Ok(())
            })?;

        self.sent_message_ids.insert(commit_msg.id.clone());
        self.sent_message_ids.insert(content_commit_id);
        if let Some(guards) = self.reinit_guard_groups.as_mut() {
            guards.insert(group_id.clone());
        }
        self.invalidate_deferred_peel_candidate_cache(&group_id);
        self.epoch_manager
            .commit_pending(prepared_pending, Some(commit_msg.id.clone()));
        pending_commit_guard.disarm();

        Ok(SendResult::GroupEvolution {
            msg: commit_msg,
            welcomes: Vec::new(),
            pending: pending_ref,
        })
    }

    /// What a `ReInit` Commit of `group` to `target_ciphersuite` proposes,
    /// read and checked from `storage` without writing: `G_old`, every other
    /// leaf's selected offer, the successor's group id and the `ReInit`
    /// proposal. `fill_random` draws the successor's group id and Nostr
    /// route.
    fn plan_reinit_commit<P: StorageProvider>(
        &self,
        storage: &P,
        group: &Group,
        target_ciphersuite: Ciphersuite,
        new_group_id: Option<GroupId>,
        account_proof_transition: ReInitAccountProofTransition,
        fill_random: &dyn Fn(&mut [u8]),
    ) -> Result<ReInitCommitPlan, EngineError> {
        let group_id = group.id.clone();
        let mls_group = self
            .load_mls_group_in(storage.mls_storage(), &group_id)?
            .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
        if !mls_group.is_active()
            || crate::app_components::lifecycle_of_group(&mls_group)?
                == Some(cgka_traits::app_components::GroupLifecycleV1::Disbanded)
        {
            return Err(EngineError::InvalidTransition(InvalidTransition {
                from: "Inactive",
                to: "ReInit",
                reason: "group is not active",
            }));
        }
        require_reinit_eligible_group(&mls_group)?;
        if crate::app_components::require_admin(&mls_group, &group_id, self.identity.self_id())
            .is_err()
        {
            return Err(ReInitAuthorizationFailed("reinit_sender_not_admin"));
        }
        require_reinit_upgrade(&mls_group, target_ciphersuite)?;
        self.ensure_ciphersuite_supported(target_ciphersuite)?;

        let mut new_required = required_app_components_of_group(&mls_group)?;
        new_required.insert(GROUP_REINIT_COMPONENT_ID);
        match account_proof_transition {
            ReInitAccountProofTransition::Preserve => {}
            ReInitAccountProofTransition::RequireV3AndKeepV2 => {
                if !new_required.contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID) {
                    return Err(ReInitAuthorizationFailed(
                        "reinit_cannot_readd_account_identity_proof_v2",
                    ));
                }
                new_required.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
            }
            ReInitAccountProofTransition::RequireV3Only => {
                new_required.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
                new_required
                    .ids
                    .remove(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
            }
        }
        let creator_proofs = self
            .identity
            .account_proof_set_for_ciphersuite(target_ciphersuite);
        let target_proofs = crate::account_identity_proof::AccountProofSet {
            v2: new_required.contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID),
            v3: new_required.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
        };
        if !creator_proofs.satisfies(target_proofs) {
            return Err(ReInitAuthorizationFailed(
                "reinit_creator_missing_required_account_proof",
            ));
        }

        let target_u16 = u16::from(target_ciphersuite);
        let now_secs = self.wall_clock.now().0;
        let own_leaf_index = mls_group.own_leaf_index().u32();

        // Select & strictly verify every non-creator surviving leaf's >=7-day offer
        // against `ReInit.extensions` (`new_required`) before staging.
        let mut staged_offers = Vec::new();
        for (leaf_idx, leaf) in group_tree_leaves(&mls_group) {
            if leaf_idx.u32() == own_leaf_index {
                continue;
            }
            let account_identity = crate::identity::validated_member_id_of_leaf(leaf)?;
            let leaf_pk = leaf.signature_key().as_slice();
            let (chosen, parsed_kp) = select_and_validate_reinit_offer(
                &self.crypto,
                SelectReInitOfferQuery {
                    mls_group: &mls_group,
                    group,
                    leaf_idx: leaf_idx.u32(),
                    leaf_pk,
                    sender_id: &account_identity,
                    target_u16,
                    now_secs,
                    target_required_components: Some(&new_required),
                    allow_account_proof_fallback: account_proof_transition
                        != ReInitAccountProofTransition::Preserve,
                },
            )?;
            staged_offers.push(StagedReInitCreatorOffer {
                old_leaf_index: leaf_idx.u32(),
                account_identity,
                key_package_ref: key_package_ref(&parsed_kp)?.as_slice().to_vec(),
                key_package_bytes: chosen.key_package_bytes.clone(),
                not_after: parsed_kp.life_time().not_after(),
            });
        }

        let chosen_new_group_id = match new_group_id {
            Some(gid) => {
                if gid == group_id {
                    return Err(ReInitAuthorizationFailed(
                        "reinit_new_group_id_not_distinct",
                    ));
                }
                self.ensure_chosen_group_id_is_free(&gid)?;
                gid
            }
            None => {
                let mut picked = None;
                for _ in 0..8 {
                    let mut bytes = vec![0u8; 16];
                    fill_random(&mut bytes);
                    let candidate = GroupId::new(bytes);
                    if candidate != group_id
                        && self.ensure_chosen_group_id_is_free(&candidate).is_ok()
                    {
                        picked = Some(candidate);
                        break;
                    }
                }
                picked.ok_or_else(|| {
                    EngineError::Other("failed to allocate unused successor group id".into())
                })?
            }
        };

        let new_creator_kp = self.signer_key_pair_for_ciphersuite(target_ciphersuite)?;
        let primary_creator_signature_key = new_creator_kp.public().to_vec();

        let old_group_epoch = mls_group.epoch().as_u64().saturating_add(1);

        // Build ReInit extensions using `new_required`, rotating 0x8004, setting 0x8010.
        let mut new_dict = mls_group
            .extensions()
            .app_data_dictionary()
            .map(|ext| ext.dictionary().clone())
            .unwrap_or_default();
        new_dict.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&new_required.ids),
        );
        if let Some(old_routing_bytes) = new_dict.get(&NOSTR_ROUTING_COMPONENT_ID) {
            let old_routing = decode_nostr_routing_v1(old_routing_bytes)
                .map_err(|e| EngineError::Serialize(format!("decode 0x8004: {e}")))?;
            let mut new_route = [0u8; 32];
            fill_random(&mut new_route);
            if new_route == old_routing.nostr_group_id {
                new_route[0] ^= 0xff;
            }
            let encoded_routing = encode_nostr_routing_v1(&NostrRoutingV1 {
                nostr_group_id: new_route,
                relays: old_routing.relays,
            })
            .map_err(|e| EngineError::Serialize(format!("encode 0x8004: {e}")))?;
            new_dict.insert(NOSTR_ROUTING_COMPONENT_ID, encoded_routing);
        }
        let origin_bytes = encode_group_reinit_origin_v1(&GroupReInitOriginV1 {
            old_group_id: group_id.as_slice().to_vec(),
            old_group_epoch,
            primary_creator_signature_key: primary_creator_signature_key.clone(),
        })
        .map_err(|e| EngineError::Serialize(format!("encode GroupReInitOriginV1: {e}")))?;
        new_dict.insert(GROUP_REINIT_COMPONENT_ID, origin_bytes);

        let (req_exts, req_props) = expected_required_capabilities_sets(&mls_group);
        let req_exts: Vec<ExtensionType> = req_exts.into_iter().collect();
        let req_props: Vec<ProposalType> = req_props.into_iter().collect();
        let req_creds: Vec<openmls::prelude::CredentialType> = mls_group
            .extensions()
            .required_capabilities()
            .map(|caps| caps.credential_types().to_vec())
            .unwrap_or_default();
        let req_caps_ext = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &req_exts, &req_props, &req_creds,
        ));
        let new_extensions = Extensions::from_vec(vec![
            req_caps_ext,
            openmls::prelude::Extension::AppDataDictionary(
                openmls::prelude::AppDataDictionaryExtension::new(new_dict),
            ),
        ])
        .map_err(|e| EngineError::Serialize(format!("ReInit extensions: {e:?}")))?;

        let reinit_proposal = ReInitProposal::new(
            openmls::group::GroupId::from_slice(chosen_new_group_id.as_slice()),
            ProtocolVersion::Mls10,
            target_ciphersuite,
            new_extensions,
        );
        validate_reinit_proposal_against_parent(&mls_group, &reinit_proposal)?;
        Ok(ReInitCommitPlan {
            mls_group,
            staged_offers,
            reinit_proposal,
            new_group_id: chosen_new_group_id,
            primary_creator_signature_key,
        })
    }

    /// Stage `G_old`'s sole-proposal `ReInit` Commit carrying `proposal`.
    fn stage_reinit_commit<P: StorageProvider>(
        &self,
        provider: &EngineOpenMlsProvider<'_, P>,
        mls_group: &mut MlsGroup,
        proposal: &ReInitProposal,
    ) -> Result<openmls::group::CommitMessageBundle, EngineError> {
        let old_signer = self.signer_for_ciphersuite(mls_group.ciphersuite())?;
        mls_group
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(false)
            .add_proposal(Proposal::re_init(proposal.clone()))
            .load_psks(provider.storage())
            .map_err(|e| EngineError::Backend(format!("reinit load_psks: {e:?}")))?
            .build(provider.crypto(), &old_signer, |_| true)
            .map_err(|e| EngineError::Backend(format!("reinit commit build: {e:?}")))?
            .stage_commit(provider)
            .map_err(|e| EngineError::Backend(format!("reinit commit stage: {e:?}")))
    }

    fn clear_stale_reinit(
        &mut self,
        group_id: &GroupId,
        tombstone: Option<&ReInitTombstone>,
    ) -> Result<(), EngineError> {
        clear_reinit_staging_in_storage(self.storage.as_ref(), group_id, true, true)?;
        if let Some(guards) = self.reinit_guard_groups.as_mut()
            && tombstone.is_none_or(|t| t.resumption_psk_erased)
        {
            guards.remove(group_id);
        }
        self.reevaluate_deferred_reinit_welcomes(group_id);
        Ok(())
    }

    /// Settle `G_old` into terminal `Reinitialized` once bounded convergence selects
    /// a validated `ReInit` Commit, or clear stale `ReInit` state if another branch won.
    pub(crate) fn settle_reinit_after_convergence(
        &mut self,
        group_id: &GroupId,
        accepted_commits: &[String],
        origin_commit_id: Option<&MessageId>,
    ) -> Result<bool, EngineError> {
        let Some(maintenance) = self.storage.maintenance_storage() else {
            return Ok(false);
        };
        let Some(state) = maintenance.group_maintenance(group_id)? else {
            return Ok(false);
        };
        let candidates = state.reinit_candidates;
        let active_request = state.reinit_request;
        if candidates.is_empty() {
            if active_request.is_some()
                && let Some(group) = self.stored_group_record(group_id).ok().flatten()
                && (group.disbanded.is_some()
                    || group.reinitialized.is_some()
                    || active_request
                        .as_ref()
                        .and_then(|req| req.last_prepared_epoch)
                        .is_some_and(|ep| group.epoch > ep))
            {
                self.clear_stale_reinit(group_id, group.reinitialized.as_ref())?;
            }
            return Ok(false);
        }

        if let Ok(group) = self.live_group_record(group_id)
            && (group.reinitialized.is_some() || group.disbanded.is_some())
        {
            self.clear_stale_reinit(group_id, group.reinitialized.as_ref())?;
            return Ok(false);
        }

        let accepted_hex: BTreeSet<&str> = accepted_commits.iter().map(String::as_str).collect();
        let mut mls_group = self.load_mls_group(group_id)?;
        let selected_epoch = mls_group.epoch().as_u64();
        let mls_inactive = !mls_group.is_active();

        let winning = candidates.into_iter().find(|candidate| {
            let expected_epoch = candidate.source_epoch.0.saturating_add(1);
            if !mls_inactive || selected_epoch != expected_epoch {
                return false;
            }
            if accepted_hex.is_empty() {
                candidate.local_was_committer_leaf
            } else {
                let wire_hex = hex::encode(candidate.commit_id.as_slice());
                let content_hex = hex::encode(candidate.content_commit_id.as_slice());
                accepted_hex.contains(wire_hex.as_str())
                    || accepted_hex.contains(content_hex.as_str())
            }
        });

        let Some(winner) = winning else {
            self.clear_stale_reinit(group_id, None)?;
            return Ok(false);
        };

        let proposal = ReInitProposal::tls_deserialize_exact(&winner.proposal_tls)
            .map_err(|e| EngineError::Serialize(format!("decode ReInitProposal: {e:?}")))?;
        let reinit_info = mls_group.reinit_info(proposal).ok_or_else(|| {
            EngineError::Backend("Inactive post-ReInit group returned None from reinit_info".into())
        })?;
        let serialized_info = serde_json::to_vec(&reinit_info)
            .map_err(|e| EngineError::Serialize(format!("serialize OpenMLS ReInitInfo: {e}")))?;
        let openmls_reinit_info = Some(RedactedSecretBlob::new(serialized_info));

        let staged_creator_offers = active_request.and_then(|req| {
            (winner.local_was_committer_leaf
                && req.new_group_id == winner.new_group_id
                && req.primary_creator_signature_key == winner.primary_creator_signature_key)
                .then_some(req.staged_offers)
        });

        let settled_at = self.wall_clock.now().0;
        let max_deadline = settled_at.saturating_add(REINIT_MAX_OFFER_LIFETIME_SECS);
        let offer_deadline_not_after = if let Some(offers) = &staged_creator_offers {
            offers.iter().map(|o| o.not_after).min()
        } else if let Some(private) = self.storage.private_key_package_storage() {
            private
                .list_issued_private_key_packages()?
                .into_iter()
                .filter_map(|record| {
                    matches!(
                        &record.kind,
                        PrivateKeyPackageKind::ReInitOffer {
                            old_group_id,
                            target_ciphersuite,
                            ..
                        } if old_group_id == group_id
                            && *target_ciphersuite == winner.new_ciphersuite
                    )
                    .then_some(record.not_after)
                })
                .max()
        } else {
            None
        };
        let abandonment_deadline =
            offer_deadline_not_after.map_or(max_deadline, |na| max_deadline.min(na));

        let old_group_epoch = EpochId(winner.source_epoch.0.saturating_add(1));
        let final_origin_commit_id = origin_commit_id
            .cloned()
            .or_else(|| Some(winner.commit_id.clone()));

        let tombstone = ReInitTombstone {
            old_group_epoch,
            old_ciphersuite: winner.old_ciphersuite,
            new_group_id: winner.new_group_id.clone(),
            new_version: winner.new_version,
            new_ciphersuite: winner.new_ciphersuite,
            new_extensions_tls: winner.new_extensions_tls,
            primary_creator: winner.actor.clone(),
            old_creator_leaf_index: winner.old_creator_leaf_index,
            primary_creator_signature_key: winner.primary_creator_signature_key,
            local_was_committer_leaf: winner.local_was_committer_leaf,
            old_leaf_keys: winner.old_leaf_keys,
            former_members: winner.former_members.clone(),
            origin_commit_id: final_origin_commit_id.clone(),
            commit_digest: winner.commit_digest,
            openmls_reinit_info,
            resumption_psk_erased: false,
            staged_creator_offers,
            settled_at,
            abandonment_deadline,
            dismissed: false,
            // Born unannounced so crash-before-drain replays `GroupReinitialized` once on hydration.
            announced: false,
            accepted_reinit_welcomes: Vec::new(),
        };

        let retired_deferred_rows = self.storage.with_transaction(
            |storage| -> Result<Vec<DeferredMessageMetadata>, EngineError> {
                mls_group.delete(storage.mls_storage()).map_err(|e| {
                    EngineError::Backend(format!("delete reinitialized group: {e:?}"))
                })?;
                for snapshot in storage.list_group_snapshots(group_id)? {
                    storage.release_group_snapshot(group_id, &snapshot)?;
                }
                for fanout in storage.list_outbound_fanouts_for_group(group_id)? {
                    storage.delete_outbound_fanout(fanout.message_id())?;
                }
                for welcome in storage.list_welcomes()?.into_iter().filter(|welcome| {
                    &welcome.group_id == group_id && welcome.reinit_deferred.is_none()
                }) {
                    let _ = storage.take_welcome(&welcome.message_id)?;
                }
                storage.delete_convergence_pass(group_id)?;
                storage.delete_deferred_peel_generation(group_id)?;
                let retired_deferred_rows =
                    crate::message_processor::fail_deferred_peel_rows_in_terminal_group(
                        storage, group_id,
                    )?;
                storage.clear_leave_request(group_id)?;
                for intent in storage.list_queued_outbound_intents(group_id)? {
                    storage.delete_queued_outbound_intent(&intent.id)?;
                }
                if let Some(m) = storage.maintenance_storage() {
                    m.delete_group_maintenance(group_id)?;
                    for obligation in m.list_maintenance_obligations_for_group(group_id)? {
                        m.delete_maintenance_obligation(&obligation.id)?;
                    }
                    for evolution in m.list_group_evolutions_for_group(group_id)? {
                        m.delete_group_evolution(&evolution.id)?;
                    }
                    for fanout in m.list_transport_fanouts()? {
                        if fanout.group_id.as_ref() == Some(group_id) {
                            m.delete_transport_fanout(&fanout.id)?;
                        }
                    }
                }

                let mut group = self.live_group_record_in(storage, group_id)?;
                group.epoch = old_group_epoch;
                group.members = winner.former_members;
                group.removed = false;
                group.unrecoverable = false;
                group.reinit_offers.clear();
                group.reinitialized = Some(tombstone);
                storage.put_group_with_roster(
                    &group,
                    &cgka_traits::storage::CommittedMembers::of_members(&group.members),
                )?;
                Ok(retired_deferred_rows)
            },
        )?;
        self.release_retired_deferred_peel_rows(&retired_deferred_rows);

        self.epoch_manager
            .mark_reinitialized(group_id, old_group_epoch)?;
        if let Some(guards) = self.reinit_guard_groups.as_mut() {
            guards.insert(group_id.clone());
        }
        if let Some(reinitialized) = self.reinitialized_group_ids.as_mut() {
            reinitialized.insert(group_id.clone());
        }
        self.clear_group_runtime_shadow_state(group_id);
        let _ = self
            .storage
            .delete_transport_group_routes_for_group(group_id);
        self.events_buf.push_back(GroupEvent::GroupStateChanged {
            group_id: group_id.clone(),
            epoch: old_group_epoch,
            actor: Some(winner.actor),
            change: GroupStateChange::GroupReinitialized {
                new_group_id: winner.new_group_id,
                new_ciphersuite: winner.new_ciphersuite,
            },
            origin_commit_id: final_origin_commit_id,
        });
        self.reevaluate_deferred_reinit_welcomes(group_id);
        Ok(true)
    }

    /// Execute Phase 2 as `primary_creator`, creating Epoch-1 `G_new` with the
    /// ratchet tree inline in its Welcomes. A retry after `G_new` was created,
    /// here or by [`Self::commit_prepared_reinit_phase2`], returns the same
    /// Welcomes.
    pub fn complete_reinit_phase2(
        &mut self,
        old_group_id: &GroupId,
    ) -> Result<ReInitPhase2Output, EngineError> {
        let plan = match self.plan_reinit_phase2(old_group_id)? {
            ReInitPhase2Start::Created(output) => return Ok(output),
            ReInitPhase2Start::Plan(plan) => plan,
        };
        let (welcomes, new_mls_group) =
            self.storage
                .with_transaction(|storage| -> Result<_, EngineError> {
                    self.ensure_chosen_group_id_is_free_in(storage, &plan.new_group_id)?;
                    let provider =
                        EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
                    let (mut new_mls_group, welcome) =
                        self.build_reinit_phase2_group(&provider, &plan, true)?;
                    new_mls_group
                        .merge_pending_commit(&provider)
                        .map_err(|e| EngineError::Backend(format!("merge_reinit_epoch1: {e:?}")))?;
                    crate::app_components::validate_current_profile_group_invariants(
                        &new_mls_group,
                    )?;
                    let welcomes = reinit_phase2_welcomes(&plan, &new_mls_group, welcome)?;
                    self.persist_reinit_phase2(storage, &plan, &new_mls_group, &welcomes, None)?;
                    Ok((welcomes, new_mls_group))
                })?;
        Ok(self.finish_reinit_phase2(plan, &new_mls_group, welcomes, None))
    }

    /// The Welcomes [`Self::complete_reinit_phase2`] would send with the
    /// ratchet tree inline, built inside a rolled-back transaction (no durable
    /// SQLite or OpenMLS write), so the caller can choose inline or external
    /// delivery by their size. `None` when `G_new` already exists.
    pub fn measure_reinit_phase2_inline_welcomes(
        &mut self,
        old_group_id: &GroupId,
    ) -> Result<Option<ReInitPhase2InlineMeasurement>, EngineError> {
        let plan = match self.plan_reinit_phase2(old_group_id)? {
            ReInitPhase2Start::Created(_) => return Ok(None),
            ReInitPhase2Start::Plan(plan) => plan,
        };
        if self.storage.supports_readonly_overlay() {
            return crate::overlay_storage::OverlayStorage::run_read_only(
                self.storage.as_ref(),
                |overlay| {
                    let provider = EngineOpenMlsProvider::<
                        crate::overlay_storage::OverlayStorage<'_, S>,
                    >::new(&self.crypto, overlay.mls_storage());
                    self.measure_reinit_phase2_group(&provider, &plan)
                },
            )
            .map(Some);
        }
        measure_rolled_back(self.storage.as_ref(), &plan.new_group_id, |storage| {
            let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
            self.measure_reinit_phase2_group(&provider, &plan)
        })
        .map(Some)
    }

    /// Phase 2's Welcomes for a `ReInit` of `group_id` to
    /// `target_ciphersuite` that is not committed yet (mdk#4199), so an
    /// automatic upgrade commits Phase 1 only when Phase 2 can reach every
    /// member. Inside a read-only copy-on-write overlay (or rolled-back
    /// savepoint on backends without read-only overlays, with no durable SQLite
    /// or OpenMLS write, even within a caller's transaction) it stages and
    /// merges the Phase 1 Commit
    /// [`Self::prepare_reinit_commit_with_account_proof_transition`] would
    /// stage with `account_proof_transition`, then
    /// builds `G_new` from every other leaf's selected offer as Phase 2
    /// would: with the ratchet tree inline, and also, when `by_reference` and
    /// every offer takes it that way, by reference. It draws
    /// nothing from the engine's entropy: the successor's group id and Nostr
    /// route are zeroed placeholders the size of the real ones, so the
    /// Welcomes measure the same.
    pub fn measure_reinit_phase2_before_commit(
        &self,
        group_id: &GroupId,
        target_ciphersuite: Ciphersuite,
        account_proof_transition: ReInitAccountProofTransition,
        by_reference: bool,
    ) -> Result<ReInitPhase2DeliveryMeasurement, EngineError> {
        let group = self.ensure_reinit_stageable(group_id)?;
        if self.storage.supports_readonly_overlay() {
            return crate::overlay_storage::OverlayStorage::run_read_only(
                self.storage.as_ref(),
                |overlay| {
                    self.measure_reinit_phase2_before_commit_on(
                        overlay,
                        group_id,
                        &group,
                        target_ciphersuite,
                        account_proof_transition,
                        by_reference,
                    )
                },
            );
        }
        measure_rolled_back(self.storage.as_ref(), group_id, |storage| {
            self.measure_reinit_phase2_before_commit_on(
                storage,
                group_id,
                &group,
                target_ciphersuite,
                account_proof_transition,
                by_reference,
            )
        })
    }

    fn measure_reinit_phase2_before_commit_on<P: StorageProvider>(
        &self,
        storage: &P,
        group_id: &GroupId,
        group: &Group,
        target_ciphersuite: Ciphersuite,
        account_proof_transition: ReInitAccountProofTransition,
        by_reference: bool,
    ) -> Result<ReInitPhase2DeliveryMeasurement, EngineError> {
        let ReInitCommitPlan {
            mut mls_group,
            staged_offers,
            reinit_proposal,
            new_group_id,
            ..
        } = self.plan_reinit_commit(
            storage,
            group,
            target_ciphersuite,
            None,
            account_proof_transition,
            &|bytes| bytes.fill(0),
        )?;
        let provider = EngineOpenMlsProvider::<P>::new(&self.crypto, storage.mls_storage());
        let old_group_epoch = EpochId(mls_group.epoch().as_u64().saturating_add(1));
        self.stage_reinit_commit(&provider, &mut mls_group, &reinit_proposal)?;
        mls_group
            .merge_pending_commit(&provider)
            .map_err(|e| EngineError::Backend(format!("merge dry ReInit commit: {e:?}")))?;
        let reinit_info = mls_group
            .reinit_info(reinit_proposal)
            .ok_or_else(|| EngineError::Backend("dry ReInit commit left no ReInitInfo".into()))?;
        let now_secs = self.wall_clock.now().0;
        let (parsed_kps, pq_wraps) = self.parse_reinit_phase2_offers(&staged_offers, now_secs)?;
        let (creator_leaf_exts, leaf_caps) = self.reinit_phase2_creator_leaf(target_ciphersuite)?;
        let plan = ReInitPhase2Plan {
            old_group_id: group_id.clone(),
            old_group_epoch,
            staged_offers,
            new_ciphersuite: target_ciphersuite,
            parsed_kps,
            pq_wraps,
            reinit_info,
            new_group_id,
            creator_leaf_exts,
            leaf_caps,
            enrolled_at: Timestamp(now_secs),
        };
        let all_support = plan
            .parsed_kps
            .iter()
            .all(crate::ratchet_tree_custody::mls_key_package_supports_ratchet_tree_reference);
        // Under the same placeholder id as the inline `G_new` below, so
        // in a nested savepoint that undoes it before that one is built.
        let by_reference = (all_support && by_reference)
            .then(|| {
                measure_rolled_back(storage, &plan.new_group_id, |storage| {
                    let provider =
                        EngineOpenMlsProvider::<P>::new(&self.crypto, storage.mls_storage());
                    self.reinit_phase2_referenced_welcomes(&provider, &plan)
                })
            })
            .transpose()?;
        let inline = self.measure_reinit_phase2_group(&provider, &plan)?;
        Ok(ReInitPhase2DeliveryMeasurement {
            inline,
            by_reference,
        })
    }

    /// `plan`'s Welcomes with the ratchet tree by reference, writing through
    /// `provider`. Their reference is the largest Phase 2 can attach: a
    /// Blossom locator of the longest valid value for each of the most
    /// endpoints a tree is uploaded to, and the widest size and expiry. So
    /// they are no smaller than Phase 2's, whichever endpoints (a group's
    /// policy or the deployment's) it uploads to.
    fn reinit_phase2_referenced_welcomes<P: StorageProvider>(
        &self,
        provider: &EngineOpenMlsProvider<'_, P>,
        plan: &ReInitPhase2Plan,
    ) -> Result<Vec<OutboundWelcome>, EngineError> {
        use cgka_traits::ratchet_tree_reference::{
            RATCHET_TREE_MAX_LOCATOR_VALUE_LEN, RATCHET_TREE_MAX_UPLOAD_ENDPOINTS,
            RATCHET_TREE_REFERENCE_VERSION,
        };
        let (new_mls_group, welcome) = self.build_reinit_phase2_group(provider, plan, false)?;
        let locators = (0..RATCHET_TREE_MAX_UPLOAD_ENDPOINTS)
            .map(|index| {
                let mut value = format!("https://{index}.");
                value.extend(std::iter::repeat_n(
                    'a',
                    RATCHET_TREE_MAX_LOCATOR_VALUE_LEN - value.len(),
                ));
                RatchetTreeLocator {
                    kind: cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                    value,
                }
            })
            .collect();
        let preview = RatchetTreeReference {
            version: RATCHET_TREE_REFERENCE_VERSION,
            blob_sha256: [0xff; 32],
            blob_size: u32::MAX,
            available_until: u64::MAX,
            locators,
        };
        let mut welcomes = reinit_phase2_welcomes(plan, &new_mls_group, welcome)?;
        for welcome in &mut welcomes {
            if let Some(metadata) = welcome.metadata.as_mut() {
                metadata.ratchet_tree_reference = Some(preview.clone());
            }
        }
        Ok(welcomes)
    }

    /// Build `plan`'s `G_new` with the ratchet tree inline and measure its
    /// Welcomes, writing through `provider`.
    fn measure_reinit_phase2_group<P: StorageProvider>(
        &self,
        provider: &EngineOpenMlsProvider<'_, P>,
        plan: &ReInitPhase2Plan,
    ) -> Result<ReInitPhase2InlineMeasurement, EngineError> {
        let (new_mls_group, welcome) = self.build_reinit_phase2_group(provider, plan, true)?;
        Ok(ReInitPhase2InlineMeasurement {
            welcomes: reinit_phase2_welcomes(plan, &new_mls_group, welcome)?,
            all_support_ratchet_tree_ref: plan
                .parsed_kps
                .iter()
                .all(crate::ratchet_tree_custody::mls_key_package_supports_ratchet_tree_reference),
        })
    }

    /// First step of Phase 2 with an external ratchet tree (mdk#4191), as a
    /// founding create's [`Self::prepare_founding_create_reference`]: stage
    /// `G_new`'s Epoch-1 Commit without the ratchet tree extension and persist
    /// the encrypted tree blob (`PendingUpload`). Nothing canonical changes:
    /// `G_old` keeps its resumption secret, so an abort or a crash leaves the
    /// Phase 2 owed. The caller uploads the blob, attaches its locators, then
    /// calls [`Self::commit_prepared_reinit_phase2`]. As for a founding create,
    /// the caller chooses this only when every offer advertises `0xF2E1`
    /// ([`ReInitPhase2InlineMeasurement::all_support_ratchet_tree_ref`]).
    pub fn prepare_reinit_phase2_reference(
        &mut self,
        old_group_id: &GroupId,
    ) -> Result<PreparedReInitPhase2<S>, EngineError> {
        let plan = match self.plan_reinit_phase2(old_group_id)? {
            ReInitPhase2Start::Created(_) => {
                return Err(ReInitAuthorizationFailed("reinit_phase2_already_created"));
            }
            ReInitPhase2Start::Plan(plan) => plan,
        };
        let (mls_group, welcome) =
            self.storage
                .with_transaction(|storage| -> Result<_, EngineError> {
                    self.ensure_chosen_group_id_is_free_in(storage, &plan.new_group_id)?;
                    let provider =
                        EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
                    self.build_reinit_phase2_group(&provider, &plan, false)
                })?;
        let new_group_guard = crate::group_lifecycle::NewGroupCleanupGuard::arm(
            std::sync::Arc::clone(&self.storage),
            std::sync::Arc::clone(&self.wall_clock),
            plan.new_group_id.clone(),
        );
        let welcomes = reinit_phase2_welcomes(&plan, &mls_group, welcome)?;
        let staged = mls_group.pending_commit().ok_or_else(|| {
            EngineError::Backend("external ReInit Phase 2 has no pending commit".into())
        })?;
        let self_id = self.identity.self_id().clone();
        let added_leaves = plan
            .staged_offers
            .iter()
            .zip(&plan.parsed_kps)
            .map(
                |(offer, kp)| crate::ratchet_tree_custody::StagedAddedLeafInput {
                    invitee_identity: offer.account_identity.as_slice().to_vec(),
                    key_package_event_id: MessageId::new(offer.key_package_ref.clone()),
                    leaf_signature_key: kp.leaf_node().signature_key().as_slice().to_vec(),
                    is_own_device: offer.account_identity == self_id,
                },
            )
            .collect::<Vec<_>>();
        let (blob, custody_records) =
            crate::ratchet_tree_custody::build_blob_and_custody_from_staged_commit(
                &self.crypto,
                &mls_group,
                staged,
                crate::ratchet_tree_custody::StagedRatchetTreeCustody {
                    group_id: &plan.new_group_id,
                    source_epoch: EpochId(0),
                    target_epoch: EpochId(1),
                    origin_commit_id: None,
                    added_leaves: &added_leaves,
                    created_at: plan.enrolled_at.0,
                },
            )?;
        self.storage.put_outbound_ratchet_tree_blob(&blob)?;
        let in_flight = std::sync::Arc::new(());
        self.reinit_phase2_in_flight.insert(
            plan.old_group_id.clone(),
            std::sync::Arc::downgrade(&in_flight),
        );
        Ok(PreparedReInitPhase2 {
            plan,
            mls_group,
            welcomes,
            blob_sha256: blob.blob_sha256,
            custody_records,
            new_group_guard,
            _in_flight: in_flight,
        })
    }

    /// Second step of an external-tree Phase 2: require an uploaded locator,
    /// check the final Welcomes with their `ratchet_tree` reference against
    /// `welcome_check`, then create `G_new` as [`Self::complete_reinit_phase2`]
    /// does, its Welcome rows waiting on the blob (`ratchet_tree_pending`). A
    /// refusal before that drops `prepared`, which deletes the staged state
    /// and condemns the blob; `G_old` keeps the Phase 2 owed.
    pub fn commit_prepared_reinit_phase2(
        &mut self,
        prepared: PreparedReInitPhase2<S>,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
    ) -> Result<ReInitPhase2Output, EngineError> {
        let PreparedReInitPhase2 {
            plan,
            mut mls_group,
            welcomes,
            blob_sha256,
            custody_records,
            mut new_group_guard,
            _in_flight,
        } = prepared;
        // The upload took time: an offer that lapsed meanwhile fails closed
        // as in planning, and dropping the guard discards the staged state.
        let now_secs = self.wall_clock.now().0;
        if plan
            .staged_offers
            .iter()
            .any(|offer| now_secs > offer.not_after)
        {
            let old_group = self.live_group_record(&plan.old_group_id)?;
            return Err(self.lapse_reinit_phase2(old_group)?);
        }
        let blob = self
            .storage
            .get_outbound_ratchet_tree_blob(&blob_sha256)?
            .ok_or_else(|| {
                EngineError::Other("staged external ratchet_tree blob missing before commit".into())
            })?;
        if blob.state == OutboundRatchetTreeBlobState::Condemned || blob.locators.is_empty() {
            return Err(EngineError::Other(
                "external ratchet_tree blob has no uploaded Blossom locator".into(),
            ));
        }
        // A reference the Welcomes cannot carry fails before anything is
        // written, whether or not the caller checks sizes.
        let preview_until = self
            .wall_clock
            .now()
            .0
            .saturating_add(self.ratchet_tree_custody_policy.retention_secs);
        let preview_ref = blob
            .to_reference(preview_until)
            .map_err(|error| EngineError::Backend(error.into()))?;
        if let Some(check) = welcome_check {
            let checked: Vec<OutboundWelcome> = welcomes
                .iter()
                .cloned()
                .map(|mut welcome| {
                    if let Some(metadata) = welcome.metadata.as_mut() {
                        metadata.ratchet_tree_reference = Some(preview_ref.clone());
                    }
                    welcome
                })
                .collect();
            if let Some(size_class) = check.oversized_welcome(&checked) {
                return Err(EngineError::EventTooLarge {
                    artifact: cgka_traits::OversizedArtifact::Welcome,
                    size_class,
                });
            }
        }
        let pending = blob.pending_ref();
        let external_ratchet_tree =
            self.storage
                .with_transaction(|storage| -> Result<_, EngineError> {
                    let provider =
                        EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
                    mls_group
                        .merge_pending_commit(&provider)
                        .map_err(|e| EngineError::Backend(format!("merge_reinit_epoch1: {e:?}")))?;
                    crate::app_components::validate_current_profile_group_invariants(&mls_group)?;
                    let tree = mls_group
                        .export_ratchet_tree()
                        .tls_serialize_detached()
                        .map_err(|e| {
                            EngineError::Serialize(format!("export ratchet_tree: {e:?}"))
                        })?;
                    self.persist_reinit_phase2(
                        storage,
                        &plan,
                        &mls_group,
                        &welcomes,
                        Some(ExternalReInitTree {
                            tree: tree.clone(),
                            pending,
                            custody_records: &custody_records,
                        }),
                    )?;
                    Ok(tree)
                })?;
        new_group_guard.disarm();
        Ok(self.finish_reinit_phase2(plan, &mls_group, welcomes, Some(external_ratchet_tree)))
    }

    /// Abandon a prepared external-tree Phase 2: condemn its blob (deleted
    /// remotely if it was uploaded) and delete the staged state. `G_old`
    /// keeps the Phase 2 owed.
    pub fn abort_prepared_reinit_phase2(
        &self,
        prepared: PreparedReInitPhase2<S>,
        reason: &str,
    ) -> Result<(), EngineError> {
        if let Some(blob) = self
            .storage
            .get_outbound_ratchet_tree_blob(&prepared.blob_sha256)?
            && blob.state != OutboundRatchetTreeBlobState::Condemned
        {
            self.storage.condemn_ratchet_tree_blob(
                &blob.blob_sha256,
                reason,
                true,
                self.wall_clock.now().0,
            )?;
        }
        drop(prepared);
        Ok(())
    }

    /// Read and check what Phase 2 of `old_group_id` builds `G_new` from,
    /// before any write except the fail-closed offer lapse. When `G_new`
    /// already exists, return its Epoch-1 Welcomes instead.
    fn plan_reinit_phase2(
        &mut self,
        old_group_id: &GroupId,
    ) -> Result<ReInitPhase2Start, EngineError> {
        if self
            .reinit_phase2_in_flight
            .get(old_group_id)
            .is_some_and(|in_flight| in_flight.strong_count() > 0)
        {
            return Err(ReInitAuthorizationFailed("reinit_phase2_in_flight"));
        }
        let old_group = match self.live_group_record(old_group_id) {
            Ok(group) => group,
            Err(EngineError::Storage(cgka_traits::storage::StorageError::NotFound)) => {
                return Err(EngineError::UnknownGroup(old_group_id.clone()));
            }
            Err(err) => return Err(err),
        };
        let tombstone = old_group
            .reinitialized
            .as_ref()
            .ok_or(ReInitAuthorizationFailed("old_group_not_reinitialized"))?;
        if !tombstone.local_was_committer_leaf
            || tombstone.primary_creator != *self.identity.self_id()
        {
            return Err(ReInitAuthorizationFailed(
                "reinit_phase2_only_primary_creator",
            ));
        }
        if tombstone.resumption_psk_erased || tombstone.openmls_reinit_info.is_none() {
            // If Phase 2 already committed `G_new` durably and erased `openmls_reinit_info`
            // in the same transaction before the caller persisted/published the returned
            // `ReInitPhase2Output`, recover the deterministic Epoch-1 Welcomes and
            // `epoch1_external_ratchet_tree` idempotently.
            let existing_new_group = self.stored_group_record(&tombstone.new_group_id)?;
            if let Some(new_group) = existing_new_group
                && let Some(lineage) = new_group.reinit_origin
                && lineage.old_group_id == *old_group_id
                && lineage.old_group_epoch == tombstone.old_group_epoch
                && lineage.welcome_digest.is_none()
            {
                let new_ciphersuite = Ciphersuite::try_from(tombstone.new_ciphersuite)
                    .map_err(|_| EngineError::ReInitPredecessorMismatch)?;
                self.ensure_ciphersuite_supported(new_ciphersuite)?;
                let mut welcomes = Vec::new();
                for record in self
                    .storage
                    .list_messages(&tombstone.new_group_id, EpochId(1))?
                {
                    if record.epoch != EpochId(1) || record.state != MessageState::Sent {
                        continue;
                    }
                    let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
                        continue;
                    };
                    if let StoredMessagePayload::UnsealedWelcome {
                        welcome,
                        origin: UnsealedWelcomeOrigin::Founding,
                        ..
                    } = payload
                    {
                        welcomes.push(welcome);
                    }
                }
                return Ok(ReInitPhase2Start::Created(ReInitPhase2Output {
                    old_group_id: old_group_id.clone(),
                    new_group_id: tombstone.new_group_id.clone(),
                    new_ciphersuite,
                    welcomes,
                    external_ratchet_tree: lineage.epoch1_external_ratchet_tree,
                }));
            }
            return Err(ReInitAuthorizationFailed("reinit_resumption_psk_erased"));
        }
        let Some(staged_offers) = tombstone.staged_creator_offers.clone() else {
            return Err(ReInitAuthorizationFailed(
                "reinit_missing_staged_creator_offers",
            ));
        };
        let new_ciphersuite = Ciphersuite::try_from(tombstone.new_ciphersuite)
            .map_err(|_| EngineError::ReInitPredecessorMismatch)?;
        self.ensure_ciphersuite_supported(new_ciphersuite)?;
        let new_signer_kp = self.signer_key_pair_for_ciphersuite(new_ciphersuite)?;
        if new_signer_kp.public() != tombstone.primary_creator_signature_key.as_slice() {
            return Err(ReInitAuthorizationFailed(
                "reinit_phase2_creator_key_mismatch",
            ));
        }

        let expected_non_creator_count = tombstone
            .old_leaf_keys
            .iter()
            .filter(|entry| entry.old_leaf_index != tombstone.old_creator_leaf_index)
            .count();
        if staged_offers.len() != expected_non_creator_count {
            return Err(ReInitAuthorizationFailed(
                "reinit_phase2_offer_count_mismatch",
            ));
        }

        // Fail-closed Phase-2 offer lapse check (`protocol-core/reinit.md#phase-2`):
        // if ANY staged KeyPackage passed `not_after`, abort WITHOUT creating partial `G_new`
        // and atomically erase `resumption_psk_secret` + staging secrets + unused `G_old` offers.
        let now_secs = self.wall_clock.now().0;
        if staged_offers.iter().any(|offer| now_secs > offer.not_after) {
            return Err(self.lapse_reinit_phase2(old_group)?);
        }

        let (parsed_kps, pq_wraps) = self.parse_reinit_phase2_offers(&staged_offers, now_secs)?;
        let info_blob = tombstone
            .openmls_reinit_info
            .as_ref()
            .ok_or(ReInitAuthorizationFailed("reinit_psk_missing"))?;
        let reinit_info: ReInitInfo = serde_json::from_slice(info_blob.as_slice())
            .map_err(|e| EngineError::Serialize(format!("decode ReInitInfo: {e}")))?;

        let new_group_id = tombstone.new_group_id.clone();
        self.storage.with_transaction(|storage| {
            self.discard_staged_reinit_successor_in(storage, &new_group_id)
        })?;
        self.ensure_chosen_group_id_is_free(&new_group_id)?;
        let (creator_leaf_exts, leaf_caps) = self.reinit_phase2_creator_leaf(new_ciphersuite)?;
        Ok(ReInitPhase2Start::Plan(Box::new(ReInitPhase2Plan {
            old_group_id: old_group_id.clone(),
            old_group_epoch: tombstone.old_group_epoch,
            staged_offers,
            new_ciphersuite,
            parsed_kps,
            pq_wraps,
            reinit_info,
            new_group_id,
            creator_leaf_exts,
            leaf_caps,
            enrolled_at: Timestamp(now_secs),
        })))
    }

    /// Each staged offer's KeyPackage, validated at `now_secs`, and its
    /// `0x8014` Welcome wrap target.
    fn parse_reinit_phase2_offers(
        &self,
        staged_offers: &[StagedReInitCreatorOffer],
        now_secs: u64,
    ) -> Result<
        (
            Vec<MlsKeyPackage>,
            Vec<Option<cgka_traits::peeler::PqWelcomeWrapTarget>>,
        ),
        EngineError,
    > {
        let mut parsed_kps = Vec::with_capacity(staged_offers.len());
        let mut pq_wraps = Vec::with_capacity(staged_offers.len());
        for offer in staged_offers {
            let msg_in = MlsMessageIn::tls_deserialize_exact(&offer.key_package_bytes)
                .map_err(|e| EngineError::Serialize(format!("decode staged KP: {e:?}")))?;
            let kp_in = match msg_in.extract() {
                MlsMessageBodyIn::KeyPackage(kp) => kp,
                _ => return Err(EngineError::ReInitLeafMismatch),
            };
            let kp = kp_in
                .validate_with_lifetime_policy(
                    &self.crypto,
                    ProtocolVersion::Mls10,
                    LeafNodeLifetimePolicy::VerifyAt(now_secs),
                )
                .map_err(|_| EngineError::ReInitOfferLapsed)?;
            let pq_wrap = crate::key_package::welcome_wrap_target_for_reinit_key_package(
                &kp,
                &offer.key_package_ref,
            )?;
            parsed_kps.push(kp);
            pq_wraps.push(pq_wrap);
        }

        Ok((parsed_kps, pq_wraps))
    }

    /// The creator's `G_new` leaf extensions and capabilities.
    fn reinit_phase2_creator_leaf(
        &self,
        new_ciphersuite: Ciphersuite,
    ) -> Result<(Extensions<LeafNode>, openmls::prelude::Capabilities), EngineError> {
        let own_device_tag = self
            .own_device_tag(&self.storage)
            .ok()
            .flatten()
            .map(|own| self.seal_own_device_tag_for_ciphersuite(&own, new_ciphersuite))
            .transpose()?;
        let mut creator_supported = self.supported_app_components.clone();
        creator_supported.insert(GROUP_REINIT_COMPONENT_ID);
        let creator_leaf_instance = creator_supported
            .contains(cgka_traits::app_components::LEAF_INSTANCE_COMPONENT_ID)
            .then(|| crate::push_v2::generate_leaf_instance_id(&self.crypto))
            .transpose()?;
        let creator_leaf_exts = self.identity.leaf_extensions_for_with_options(
            new_ciphersuite,
            &creator_supported,
            own_device_tag,
            None,
            creator_leaf_instance,
        )?;
        let leaf_caps = leaf_capabilities(
            &self.registry,
            &self.supported_ciphersuites,
            new_ciphersuite,
            ProtocolProfile::Current,
        );
        Ok((creator_leaf_exts, leaf_caps))
    }

    /// Abandon Phase 2 of `old_group` because a staged offer lapsed: erase
    /// its resumption secret, staged offers and unused offers in one
    /// transaction (`protocol-core/reinit.md#phase-2`), and return the error
    /// to report.
    fn lapse_reinit_phase2(
        &mut self,
        mut old_group: cgka_traits::group::Group,
    ) -> Result<EngineError, EngineError> {
        self.storage
            .with_transaction(|storage| self.abandon_reinit_phase2_in(storage, &mut old_group))?;
        if let Some(guards) = self.reinit_guard_groups.as_mut() {
            guards.remove(&old_group.id);
        }
        Ok(EngineError::ReInitOfferLapsed)
    }

    /// Erase `old_group`'s resumption secret, staged offers and unused
    /// offers, and discard any `G_new` state a prepared Phase 2 staged, in
    /// `storage`'s transaction. Every way a Phase 2 is abandoned (offer
    /// lapse, the abandonment sweeps, dismissal) ends here, so no staged
    /// successor outlives the secret it was built from (mdk#4199).
    pub(crate) fn abandon_reinit_phase2_in(
        &self,
        storage: &S,
        old_group: &mut Group,
    ) -> Result<(), EngineError> {
        let Some(tomb) = old_group.reinitialized.as_mut() else {
            return Ok(());
        };
        tomb.openmls_reinit_info = None;
        tomb.resumption_psk_erased = true;
        tomb.staged_creator_offers = None;
        let new_group_id = tomb.new_group_id.clone();
        storage.put_group_keeping_roster(old_group)?;
        delete_local_reinit_offers_for_group(storage, &old_group.id)?;
        self.discard_staged_reinit_successor_in(storage, &new_group_id)
    }

    /// Delete the `G_new` state a prepared external-tree Phase 2 staged under
    /// `new_group_id` (its OpenMLS group; its unreleased ratchet tree blobs
    /// condemned), in `storage`'s transaction. `G_new` has no record until
    /// Phase 2 commits, so state under its id with no record is that
    /// leftover, from a crash before commit or a Phase 2 abandoned since; a
    /// committed `G_new` is left alone.
    fn discard_staged_reinit_successor_in(
        &self,
        storage: &S,
        new_group_id: &GroupId,
    ) -> Result<(), EngineError> {
        match self.live_group_record_in(storage, new_group_id) {
            Ok(_) => return Ok(()),
            Err(EngineError::Storage(cgka_traits::storage::StorageError::NotFound)) => {}
            Err(error) => return Err(error),
        }
        if let Some(mut staged) = self.load_mls_group_in(storage.mls_storage(), new_group_id)? {
            staged.delete(storage.mls_storage()).map_err(|error| {
                EngineError::Backend(format!("delete staged ReInit successor: {error:?}"))
            })?;
        }
        crate::ratchet_tree_custody::condemn_all_unreleased_blobs_for_group(
            storage,
            new_group_id,
            "reinit_phase2_abandoned",
            self.wall_clock.now().0,
        )
    }

    /// Build `G_new` and its Epoch-1 Commit (not yet merged) from `plan`, with
    /// or without the inline ratchet tree extension, returning the Commit's
    /// Welcome for the non-creator leaves.
    fn build_reinit_phase2_group<P: StorageProvider>(
        &self,
        provider: &EngineOpenMlsProvider<'_, P>,
        plan: &ReInitPhase2Plan,
        inline_ratchet_tree: bool,
    ) -> Result<(MlsGroup, Option<openmls::prelude::MlsMessageOut>), EngineError> {
        let new_signer = self.signer_for_ciphersuite(plan.new_ciphersuite)?;
        let new_cred = self.credential_with_key_for_ciphersuite(plan.new_ciphersuite)?;
        let (new_mls_group, bundle) = MlsGroup::builder()
            .with_capabilities(plan.leaf_caps.clone())
            .with_leaf_node_extensions(plan.creator_leaf_exts.clone())
            .map_err(|e| EngineError::Backend(format!("creator leaf exts: {e:?}")))?
            .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .max_past_epochs(self.max_past_epochs)
            .use_ratchet_tree_extension(inline_ratchet_tree)
            .sender_ratchet_configuration(default_sender_ratchet_configuration())
            .reinit(plan.reinit_info.clone())
            .force_self_update(false)
            .build_reinit(provider, &new_signer, new_cred, plan.parsed_kps.clone())
            .map_err(|e| EngineError::Backend(format!("build_reinit: {e:?}")))?;
        let (_epoch1_commit, welcome, _group_info) = bundle.into_messages();
        Ok((new_mls_group, welcome))
    }

    /// Write merged `G_new` and its Epoch-1 Welcome rows, then erase `G_old`'s
    /// resumption secret, staging secrets and unused offers, all in the
    /// caller's transaction. `external` carries the tree and the blob the
    /// Welcomes wait on when they omit the inline tree.
    fn persist_reinit_phase2(
        &self,
        storage: &S,
        plan: &ReInitPhase2Plan,
        new_mls_group: &MlsGroup,
        welcomes: &[OutboundWelcome],
        external: Option<ExternalReInitTree<'_>>,
    ) -> Result<(), EngineError> {
        let new_group_id = &plan.new_group_id;
        let old_group_id = &plan.old_group_id;
        // Read `G_old` again: an external tree's upload awaited after the
        // plan, and a dismissal or abandonment sweep may have ended the
        // Phase 2 since.
        let mut old_group = self.live_group_record_in(storage, old_group_id)?;
        let Some(tomb) = old_group.reinitialized.as_mut().filter(|tomb| {
            !tomb.resumption_psk_erased && !tomb.dismissed && tomb.openmls_reinit_info.is_some()
        }) else {
            return Err(ReInitAuthorizationFailed("reinit_resumption_psk_erased"));
        };
        // Erase `resumption_psk_secret`, creator staging secrets and unused
        // local `G_old` offers in the transaction that creates `G_new`.
        tomb.openmls_reinit_info = None;
        tomb.resumption_psk_erased = true;
        tomb.staged_creator_offers = None;
        let mut new_group = Group {
            id: new_group_id.clone(),
            name: String::new(),
            description: String::new(),
            epoch: EpochId(new_mls_group.epoch().as_u64()),
            members: crate::group_lifecycle::marmot_members(new_mls_group),
            required_capabilities: crate::capability_manager::required_capabilities_from_group(
                new_mls_group,
            ),
            protocol_profile: ProtocolProfile::Current,
            removed: false,
            unrecoverable: false,
            disbanded: None,
            join_epoch: EpochId(1),
            local_copy_install_epoch: EpochId(1),
            self_removed_sibling_slots: Default::default(),
            local_copy_welcome_created_at: None,
            local_copy_welcome_created_at_is_lower_bound: false,
            device_roster_departures: Vec::new(),
            leaf_incarnations: init_group_leaf_incarnations(new_mls_group, EpochId(1)),
            reinit_offers: Vec::new(),
            reinitialized: None,
            reinit_origin: Some(GroupReInitLineage {
                old_group_id: old_group_id.clone(),
                old_group_epoch: plan.old_group_epoch,
                welcome_digest: None,
                epoch1_external_ratchet_tree: external
                    .as_ref()
                    .map(|external| external.tree.clone()),
                reinit_welcome_verified: false,
            }),
        };
        crate::group_lifecycle::mirror_app_components_into_record(new_mls_group, &mut new_group);
        // Persist `groups` row for `new_group_id` before inserting outbound Welcome
        // message rows referencing `messages.group_id -> groups.group_id`.
        storage.put_group_with_roster(
            &new_group,
            &crate::group_lifecycle::committed_members(new_mls_group),
        )?;
        if !crate::app_components::group_requires_device_roster_extensions(
            new_mls_group.extensions(),
        )? {
            storage.record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: old_group_id.clone(),
                successor_group_id: new_group_id.clone(),
                old_group_epoch: plan.old_group_epoch,
                new_ciphersuite: u16::from(plan.new_ciphersuite),
                authenticated_at: plan.enrolled_at,
            })?;
        }
        storage.put_invitation_admission(
            new_group_id,
            Some(&cgka_traits::group::InvitationAdmission {
                generation: self.local_invitation_generation(new_mls_group)?,
                created_locally: true,
                via_welcome: None,
            }),
        )?;
        crate::group_lifecycle::persist_new_group_maintenance(
            storage,
            new_group_id,
            plan.enrolled_at,
            None,
            None,
        )?;
        crate::roster_tag_keys::record_roster_tag_keys(
            storage,
            new_group_id,
            new_mls_group,
            plan.enrolled_at,
        )?;
        self.retain_current_epoch_snapshot_on_storage(
            storage,
            new_group_id,
            EpochId(new_mls_group.epoch().as_u64()),
        )?;

        for (outbound, offer) in welcomes.iter().zip(&plan.staged_offers) {
            let payload = StoredMessagePayload::UnsealedWelcome {
                welcome: outbound.clone(),
                origin: UnsealedWelcomeOrigin::Founding,
                key_package_ref: Some(offer.key_package_ref.clone()),
                deliver_until: Some(crate::welcome_deadline::welcome_deliver_until(
                    plan.enrolled_at,
                    offer.not_after,
                )),
                key_package_event_id: None,
                expiry: None,
                ratchet_tree_pending: external.as_ref().map(|external| external.pending),
            }
            .encode()
            .map_err(|e| EngineError::Serialize(format!("encode ReInit Welcome: {e:?}")))?;
            storage.put_message(&MessageRecord {
                id: outbound.local_id.clone(),
                group_id: new_group_id.clone(),
                epoch: EpochId(1),
                state: MessageState::Sent,
                payload,
                deferred_peel: None,
            })?;
        }
        if let Some(external) = &external {
            storage.put_ratchet_tree_invite_custody(external.custody_records)?;
        }

        storage.put_group_keeping_roster(&old_group)?;
        delete_local_reinit_offers_for_group(storage, old_group_id)?;
        Ok(())
    }

    /// In-memory bookkeeping once Phase 2 committed `G_new`.
    fn finish_reinit_phase2(
        &mut self,
        plan: Box<ReInitPhase2Plan>,
        new_mls_group: &MlsGroup,
        welcomes: Vec<OutboundWelcome>,
        external_ratchet_tree: Option<Vec<u8>>,
    ) -> ReInitPhase2Output {
        let ReInitPhase2Plan {
            old_group_id,
            new_group_id,
            new_ciphersuite,
            ..
        } = *plan;
        self.epoch_manager.set_stable(
            new_group_id.clone(),
            EpochId(new_mls_group.epoch().as_u64()),
        );
        if let Some(guards) = self.reinit_guard_groups.as_mut() {
            guards.remove(&old_group_id);
        }
        if let Some(reinitialized) = self.reinitialized_group_ids.as_mut() {
            reinitialized.insert(old_group_id.clone());
        }
        self.reindex_transport_group_id(&new_group_id);
        ReInitPhase2Output {
            old_group_id,
            new_group_id,
            new_ciphersuite,
            welcomes,
            external_ratchet_tree,
        }
    }

    /// Durable Epoch-1 TLS-serialized external ratchet tree persisted by Phase 2 when
    /// `G_new` was created with `inline_ratchet_tree == false`.
    pub fn reinit_epoch1_external_ratchet_tree(
        &self,
        new_group_id: &GroupId,
    ) -> Result<Option<Vec<u8>>, EngineError> {
        self.ensure_group_live(new_group_id)?;
        Ok(self
            .live_group_record(new_group_id)?
            .reinit_origin
            .and_then(|origin| origin.epoch1_external_ratchet_tree))
    }

    /// Sweep all `Reinitialized` groups whose `abandonment_deadline` has passed without
    /// installing `G_new`, atomically erasing `resumption_psk_secret`, creator staging keys,
    /// and unused local `ReInit` offers, then re-evaluating any deferred Welcomes waiting on them.
    pub fn sweep_expired_reinit_predecessors(&mut self) -> Result<Vec<GroupId>, EngineError> {
        let now_secs = self.wall_clock.now().0;
        let mut erased_groups = Vec::new();
        let all_groups = self.non_quarantined_group_records()?;
        for mut group in all_groups {
            let Some(tomb) = group.reinitialized.as_mut() else {
                continue;
            };
            if tomb.resumption_psk_erased || now_secs < tomb.abandonment_deadline {
                continue;
            }
            let old_group_id = group.id.clone();
            self.storage
                .with_transaction(|storage| self.abandon_reinit_phase2_in(storage, &mut group))?;
            if let Some(guards) = self.reinit_guard_groups.as_mut() {
                guards.remove(&old_group_id);
            }
            self.reevaluate_deferred_reinit_welcomes(&old_group_id);
            erased_groups.push(old_group_id);
        }
        Ok(erased_groups)
    }

    /// Explicitly dismiss a stalled `Reinitialized` predecessor (`G_old`), immediately
    /// erasing `resumption_psk_secret` and unused local offers so ordinary re-invites unblock.
    pub fn dismiss_reinit_predecessor(
        &mut self,
        old_group_id: &GroupId,
    ) -> Result<(), EngineError> {
        let mut group = match self.live_group_record(old_group_id) {
            Ok(group) => group,
            Err(EngineError::Storage(cgka_traits::storage::StorageError::NotFound)) => {
                return Err(EngineError::UnknownGroup(old_group_id.clone()));
            }
            Err(err) => return Err(err),
        };
        let Some(tomb) = group.reinitialized.as_mut() else {
            return Err(ReInitAuthorizationFailed("old_group_not_reinitialized"));
        };
        tomb.dismissed = true;
        self.storage
            .with_transaction(|storage| self.abandon_reinit_phase2_in(storage, &mut group))?;
        if let Some(guards) = self.reinit_guard_groups.as_mut() {
            guards.remove(old_group_id);
        }
        self.reevaluate_deferred_reinit_welcomes(old_group_id);
        Ok(())
    }

    fn take_deferred_reinit_welcome(&mut self, id: &MessageId) -> Result<(), EngineError> {
        let _ = self.storage.take_welcome(id)?;
        self.deferred_reinit_welcome_ids.remove(id);
        Ok(())
    }

    fn reevaluate_one_deferred_reinit_welcome(
        &mut self,
        pending: cgka_traits::welcome::PendingWelcome,
        now_secs: u64,
    ) -> Result<bool, EngineError> {
        let Some(deferred) = pending.reinit_deferred else {
            return Ok(false);
        };
        if now_secs > deferred.key_package_not_after || deferred.unsealed_welcome_bytes.is_empty() {
            self.take_deferred_reinit_welcome(&pending.message_id)?;
            return Ok(false);
        }
        let Ok(welcome_msg) = serde_json::from_slice::<cgka_traits::transport::TransportMessage>(
            &pending.welcome_bytes,
        ) else {
            self.take_deferred_reinit_welcome(&pending.message_id)?;
            return Ok(false);
        };
        let peeled = cgka_traits::ingest::PeeledMessage {
            id: welcome_msg.id.clone(),
            group_id: Some(pending.group_id),
            sender: deferred.sender,
            content: cgka_traits::ingest::PeeledContent::Welcome {
                created_at: deferred.created_at,
                bytes: deferred.unsealed_welcome_bytes,
                key_package_event_id: deferred.key_package_event_id,
                key_package_ref: deferred.key_package_ref,
                ratchet_tree_reference: None,
                pq_welcome: deferred.pq_welcome,
            },
            origin: welcome_msg.clone(),
        };
        let Ok(content_id) = crate::welcome_content::WelcomeContentId::of(&peeled) else {
            self.take_deferred_reinit_welcome(&pending.message_id)?;
            return Ok(false);
        };
        match self.do_join_peeled_welcome(
            welcome_msg,
            &peeled,
            content_id,
            crate::group_lifecycle::WelcomeRoute::Delivery,
            deferred.ratchet_tree.as_deref(),
        ) {
            Ok(_) => {
                self.take_deferred_reinit_welcome(&pending.message_id)?;
                Ok(true)
            }
            Err(EngineError::ReInitDeferred | EngineError::ReInitDeferredCapacity { .. }) => {
                // Still waiting on convergence / deferral condition; retain record.
                Ok(false)
            }
            Err(ref err)
                if crate::group_lifecycle::terminal_welcome_error(err)
                    || matches!(
                        err,
                        EngineError::WelcomeNotAddressedToThisDevice
                            | EngineError::ReInitOfferLapsed
                    ) =>
            {
                self.take_deferred_reinit_welcome(&pending.message_id)?;
                Ok(false)
            }
            Err(EngineError::InvalidTransition(ref t))
                if t.from == "ActiveMember" && t.to == "JoinWelcome" =>
            {
                // `do_join_peeled_welcome` either promoted this `welcomes` row into an
                // unconsented `rejoin` offer (`reinit_deferred: None`) or found an
                // existing rejoin offer for the same content id. Drop any leftover
                // `reinit_deferred` row without removing a promoted `rejoin` offer.
                self.deferred_reinit_welcome_ids.remove(&pending.message_id);
                if self
                    .storage
                    .list_welcomes()?
                    .iter()
                    .any(|w| w.message_id == pending.message_id && w.reinit_deferred.is_some())
                {
                    let _ = self.storage.take_welcome(&pending.message_id)?;
                }
                Ok(false)
            }
            Err(_) => {
                // Retryable failure (Storage, Backend, WelcomeRatchetTreeUnavailable): retain
                // durable deferred Welcome so subsequent retries or restarts can join cleanly.
                tracing::debug!(
                    target: "cgka_engine::reinit",
                    method = "reevaluate_deferred_reinit_welcomes",
                    error_kind = "retryable_welcome_error",
                    "retained deferred ReInit Welcome after retryable join error"
                );
                Ok(false)
            }
        }
    }

    /// Retry all durable deferred `ReInit` Welcomes (e.g. after a transient storage
    /// or external ratchet-tree failure) and return how many joined successfully.
    pub fn reevaluate_pending_reinit_welcomes(&mut self) -> Result<usize, EngineError> {
        let now_secs = self.wall_clock.now().0;
        let welcomes = self.storage.list_welcomes()?;
        let mut joined = 0usize;
        for pending in welcomes {
            if self.reevaluate_one_deferred_reinit_welcome(pending, now_secs)? {
                joined = joined.saturating_add(1);
            }
        }
        Ok(joined)
    }

    /// Re-evaluate any deferred Epoch-1 `ReInit` or non-`ReInit` Welcomes waiting on `old_group_id`.
    ///
    /// Callers come here once their own change is durable. A Welcome that
    /// cannot be read or joined now stays stored for the next retry, which is
    /// no failure of that change.
    pub(crate) fn reevaluate_deferred_reinit_welcomes(&mut self, old_group_id: &GroupId) {
        let now_secs = self.wall_clock.now().0;
        let retried = self
            .storage
            .list_welcomes()
            .map_err(EngineError::from)
            .and_then(|welcomes| {
                for pending in welcomes {
                    if pending
                        .reinit_deferred
                        .as_ref()
                        .is_some_and(|deferred| &deferred.old_group_id == old_group_id)
                    {
                        self.reevaluate_one_deferred_reinit_welcome(pending, now_secs)?;
                    }
                }
                Ok(())
            });
        if retried.is_err() {
            tracing::debug!(
                target: "cgka_engine::reinit",
                method = "reevaluate_deferred_reinit_welcomes",
                error_kind = "reevaluate_deferred_reinit_welcomes_failed",
                "deferred ReInit Welcome retry failed cleanly; retained for retry"
            );
        }
    }

    pub(crate) fn record_reinit_accepted_welcome_in(
        &self,
        storage: &S,
        old_group_id: &GroupId,
        new_group_id: &GroupId,
        welcome_digest: [u8; 32],
    ) -> Result<(), EngineError> {
        let mut old_group = match self.live_group_record_in(storage, old_group_id) {
            Ok(group) => group,
            Err(EngineError::Storage(cgka_traits::storage::StorageError::NotFound)) => {
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let Some(tomb) = old_group.reinitialized.as_mut() else {
            return Ok(());
        };
        tomb.openmls_reinit_info = None;
        tomb.resumption_psk_erased = true;
        tomb.staged_creator_offers = None;
        if !tomb.accepted_reinit_welcomes.iter().any(|entry| {
            entry.welcome_digest == welcome_digest && &entry.new_group_id == new_group_id
        }) {
            tomb.accepted_reinit_welcomes.push(AcceptedReInitWelcome {
                new_group_id: new_group_id.clone(),
                welcome_digest,
            });
        }
        storage.put_group_keeping_roster(&old_group)?;
        delete_local_reinit_offers_for_group(storage, old_group_id)?;
        Ok(())
    }
}

pub(crate) fn key_package_ref_from_slice(
    bytes: &[u8],
) -> Result<openmls::prelude::KeyPackageRef, EngineError> {
    use tls_codec::VLBytes;
    let serialized = VLBytes::new(bytes.to_vec())
        .tls_serialize_detached()
        .map_err(|e| EngineError::Serialize(format!("key_package ref serialize: {e:?}")))?;
    openmls::prelude::KeyPackageRef::tls_deserialize_exact(serialized)
        .map_err(|e| EngineError::Serialize(format!("key_package ref deserialize: {e:?}")))
}

/// Reject sending malformed or unauthorized `kind 462`/`kind 463` payloads from generic callers.
pub(crate) fn validate_outbound_reinit_app_event(
    mls_group: &MlsGroup,
    sender_id: &MemberId,
    app_event: &MarmotAppEvent,
) -> Result<(), EngineError> {
    if app_event.kind == KIND_REINIT_KEY_PACKAGE_REQUEST {
        return validate_inbound_reinit_request_event(
            mls_group,
            mls_group.own_leaf_index().u32(),
            sender_id,
            app_event,
        )
        .map(|_| ());
    }
    if app_event.kind == KIND_REINIT_KEY_PACKAGE_OFFER {
        require_reinit_eligible_group(mls_group)?;
        ReInitKeyPackageOfferV1::decode_base64(&app_event.content)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_identity_proof::MlDsa44ProofKeyPair;
    use crate::engine::test_support::{
        PassthroughPeeler, SeedProofSigner, SeedV3ProofSigner, signing_key,
    };
    use crate::feature_registry::FeatureRegistry;
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, GROUP_ADMIN_POLICY_COMPONENT_ID, decode_components_list,
        default_group_components,
    };
    use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
    use cgka_traits::engine::{CgkaEngine as _, CreateGroupRequest, SendIntent};
    use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension};
    use openmls::prelude::{
        BasicCredential, Capabilities, CredentialType, CredentialWithKey, LeafNodeParameters,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use storage_sqlite::SqliteAccountStorage;

    const PQ_SUITE: Ciphersuite =
        Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

    #[test]
    fn base64_standard_roundtrip_and_strict_rejection() {
        for len in [0usize, 1, 2, 3, 4, 31, 32, 64, 1983, 2047, 2048] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 11) & 0xff) as u8).collect();
            let encoded = encode_base64_standard(&data);
            assert_eq!(decode_base64_standard(&encoded).unwrap(), data);
        }
        // Unpadded or whitespace or non-zero pad bits rejected.
        assert!(decode_base64_standard("QUI").is_err());
        assert!(decode_base64_standard("QUJD\n").is_err());
        assert!(decode_base64_standard("QU=D").is_err());
        // Valid encoding for [0xff] is "/w=="; "/x==" sets non-zero pad bits.
        assert_eq!(encode_base64_standard(&[0xff]), "/w==");
        assert!(decode_base64_standard("/x==").is_err());
    }

    #[test]
    fn kind_462_canonical_json_enforces_hex_request_id_and_strict_fields() {
        let valid_id = "a".repeat(64);
        let req = ReInitKeyPackageRequestV1::new(0x0020, valid_id.clone()).unwrap();
        let encoded = req.encode().unwrap();
        assert_eq!(ReInitKeyPackageRequestV1::decode(&encoded).unwrap(), req);

        assert!(ReInitKeyPackageRequestV1::new(0x0020, "A".repeat(64)).is_err());
        assert!(ReInitKeyPackageRequestV1::new(0x0020, "a".repeat(63)).is_err());
        assert!(
            ReInitKeyPackageRequestV1::decode(&format!(
                r#"{{"target_ciphersuite":32,"request_id":"{valid_id}","extra":1}}"#
            ))
            .is_err()
        );
        assert!(
            ReInitKeyPackageRequestV1::decode(&format!(
                r#"{{ "target_ciphersuite": 32, "request_id": "{valid_id}" }}"#
            ))
            .is_err()
        );
    }

    #[test]
    fn kind_463_offer_padding_hits_exact_2048_boundaries() {
        // Test exact payload sizes causing padding_len == 0, 1, 2047, and 1983 mod 2048.
        // Header before kp: 1 + 2 + 4 + 8 + (varint 1 or 2) + kp + padding_len(2)
        // With 16-byte varint? For kp len in 64..16384: prefix_len = 2, so overhead = 1+2+4+8+2+2 = 19 bytes.
        // Thus kp_len = 2048 - 19 = 2029 => unpadded = 2048 => padding_len = 0!
        // And kp_len = 2028 => unpadded = 2047 => padding_len = 1!
        // And kp_len = 65 => header = 1+2+4+8+2+65+2 = 84 => unpadded % 2048 = 84 => padding_len = 1964;
        // kp_len = 46 (1-byte varint) => overhead = 18 + 46 = 64 => unpadded = 64 => kp_len = 1965 => 1965+19 = 1984.
        for kp_len in [1usize, 46, 63, 64, 1964, 1965, 2028, 2029, 2030] {
            let offer = ReInitKeyPackageOfferV1 {
                target_ciphersuite: 0x0020,
                sender_leaf_index: 3,
                sending_epoch: 17,
                key_package: vec![0xab; kp_len],
            };
            let bin = offer.encode_binary().unwrap();
            assert_eq!(bin.len() % 2048, 0, "kp_len={kp_len}");
            assert_eq!(ReInitKeyPackageOfferV1::decode_binary(&bin).unwrap(), offer);
            let b64 = offer.encode_base64().unwrap();
            assert_eq!(ReInitKeyPackageOfferV1::decode_base64(&b64).unwrap(), offer);
        }

        let kp_zero_pad = ReInitKeyPackageOfferV1 {
            target_ciphersuite: 0x0020,
            sender_leaf_index: 0,
            sending_epoch: 1,
            key_package: vec![0xcd; 2029],
        };
        let bin_zero = kp_zero_pad.encode_binary().unwrap();
        assert_eq!(bin_zero.len(), 2048);

        // Reject non-zero padding byte and trailing bytes.
        let small = ReInitKeyPackageOfferV1 {
            target_ciphersuite: 0x0020,
            sender_leaf_index: 1,
            sending_epoch: 2,
            key_package: vec![0x11; 32],
        };
        let mut corrupt = small.encode_binary().unwrap();
        *corrupt.last_mut().unwrap() = 0x01;
        assert!(ReInitKeyPackageOfferV1::decode_binary(&corrupt).is_err());

        let mut extra = small.encode_binary().unwrap();
        extra.push(0x00);
        assert!(ReInitKeyPackageOfferV1::decode_binary(&extra).is_err());
    }

    #[test]
    fn kind_463_offer_bounds_its_key_package_and_length() {
        let offer = |len: usize| ReInitKeyPackageOfferV1 {
            target_ciphersuite: u16::from(PQ_SUITE),
            sender_leaf_index: 0,
            sending_epoch: 1,
            key_package: vec![0xab; len],
        };
        // The wire layout around a KeyPackage of any length.
        let wire = |len: usize| {
            let mut bytes = vec![REINIT_KEY_PACKAGE_OFFER_VERSION];
            bytes.extend(u16::from(PQ_SUITE).to_be_bytes());
            bytes.extend(0u32.to_be_bytes());
            bytes.extend(1u64.to_be_bytes());
            encode_quic_varint(len as u64, &mut bytes).unwrap();
            bytes.extend(vec![0xab; len]);
            let padding = (2048 - (bytes.len() + 2) % 2048) % 2048;
            bytes.extend(u16::try_from(padding).unwrap().to_be_bytes());
            bytes.resize(bytes.len() + padding, 0);
            bytes
        };

        let longest = offer(65_535).encode_binary().unwrap();
        assert_eq!(longest, wire(65_535));
        assert_eq!(
            ReInitKeyPackageOfferV1::decode_binary(&longest).unwrap(),
            offer(65_535)
        );
        let refusal = |bytes: &[u8]| {
            ReInitKeyPackageOfferV1::decode_binary(bytes)
                .unwrap_err()
                .to_string()
        };
        for len in [0, 65_536] {
            offer(len).encode_binary().unwrap_err();
            assert!(refusal(&wire(len)).contains("key_package length out of bounds"));
        }

        // One padding byte fewer, with a `padding_len` that agrees.
        let mut short = offer(32).encode_binary().unwrap();
        let padding_len = 15 + 1 + 32;
        let padding = u16::from_be_bytes([short[padding_len], short[padding_len + 1]]) - 1;
        short[padding_len..padding_len + 2].copy_from_slice(&padding.to_be_bytes());
        short.pop();
        assert!(refusal(&short).contains("not a positive multiple of 2048"));
    }

    #[test]
    fn ciphersuite_upgrade_ordering_prevents_downgrade() {
        let cs0001 = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let cs0020 =
            Ciphersuite::try_from(0x0020u16).expect("0x0020 variant exists in openmls_traits");
        let cs0002 = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;

        assert!(is_allowed_reinit_upgrade(cs0001, cs0020));
        assert!(!is_allowed_reinit_upgrade(cs0020, cs0001));
        assert!(!is_allowed_reinit_upgrade(cs0001, cs0001));
        assert!(!is_allowed_reinit_upgrade(cs0020, cs0020));
        assert!(!is_allowed_reinit_upgrade(cs0001, cs0002));
        assert!(!is_allowed_reinit_upgrade(cs0020, cs0002));
    }

    const REQUIRES_V2_PROOF: Feature = Feature("test-v2-proof");
    const REQUIRES_APP_EPHEMERAL: Feature = Feature("test-app-ephemeral");

    fn reinit_components() -> BTreeSet<u16> {
        let mut components = default_group_components();
        components.extend([GROUP_REINIT_COMPONENT_ID, ACCOUNT_DEVICES_COMPONENT_ID]);
        components
    }

    /// A client whose leaves carry both account proofs.
    fn client(
        seed: &[u8],
        components: BTreeSet<u16>,
        suites: &[Ciphersuite],
    ) -> Engine<SqliteAccountStorage> {
        let key = signing_key(seed);
        let mut registry = FeatureRegistry::new();
        for (feature, requires) in [
            (
                REQUIRES_V2_PROOF,
                Capability::AppComponent(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID),
            ),
            (
                REQUIRES_APP_EPHEMERAL,
                Capability::Proposal(u16::from(ProposalType::AppEphemeral)),
            ),
        ] {
            registry.register(
                feature,
                CapabilityRequirement {
                    requires,
                    level: RequirementLevel::Optional,
                    description: "a group requirement the test asks for",
                },
            );
        }
        crate::EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
            .identity(key.verifying_key().to_bytes().to_vec())
            .protocol_profile(ProtocolProfile::Current)
            .feature_registry(registry)
            .supported_app_components(components)
            .supported_ciphersuites(suites.iter().copied())
            .account_identity_proof_v3_signer(std::sync::Arc::new(SeedV3ProofSigner(
                key.clone(),
                MlDsa44ProofKeyPair::from_seed(Sha256::digest(seed).into()),
            )))
            .account_identity_proof_signer(std::sync::Arc::new(SeedProofSigner(key)))
            .peeler(Box::new(PassthroughPeeler))
            .build()
            .unwrap()
    }

    /// Alice's group with `members`, requiring `features`.
    fn found_group(
        members: &mut [Engine<SqliteAccountStorage>],
        features: Vec<Feature>,
    ) -> (Engine<SqliteAccountStorage>, GroupId) {
        let mut alice = client(
            b"alice",
            reinit_components(),
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
        );
        let request = CreateGroupRequest {
            name: "Before ReInit".into(),
            description: String::new(),
            members: members
                .iter_mut()
                .map(|member| member.fresh_key_package().unwrap())
                .collect(),
            required_features: features,
            app_components: vec![],
            initial_admins: vec![],
        };
        let (gid, _) = alice.create_group(request).unwrap();
        (alice, gid)
    }

    /// A member able to follow Alice's groups through a ReInit to `PQ_SUITE`.
    fn ready_member() -> Engine<SqliteAccountStorage> {
        client(
            b"bob",
            reinit_components(),
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
        )
    }

    /// The parts of the ReInit a correct client sends to move `parent` to
    /// `PQ_SUITE`, for a test to change one at a time.
    struct Draft {
        group_id: Vec<u8>,
        version: ProtocolVersion,
        dictionary: AppDataDictionary,
        extensions: Vec<ExtensionType>,
        proposals: Vec<ProposalType>,
        credentials: Vec<CredentialType>,
    }

    impl Draft {
        fn new(parent: &MlsGroup, creator_key: &[u8]) -> Self {
            let required = parent.extensions().required_capabilities().unwrap();
            let mut draft = Self {
                group_id: vec![0x51; 16],
                version: ProtocolVersion::Mls10,
                dictionary: parent
                    .extensions()
                    .app_data_dictionary()
                    .unwrap()
                    .dictionary()
                    .clone(),
                extensions: required.extension_types().to_vec(),
                proposals: required.proposal_types().to_vec(),
                credentials: required.credential_types().to_vec(),
            };
            let origin = encode_group_reinit_origin_v1(&GroupReInitOriginV1 {
                old_group_id: parent.group_id().as_slice().to_vec(),
                old_group_epoch: parent.epoch().as_u64() + 1,
                primary_creator_signature_key: creator_key.to_vec(),
            })
            .unwrap();
            draft.dictionary.insert(GROUP_REINIT_COMPONENT_ID, origin);
            draft.edit_required(|ids| ids.insert(GROUP_REINIT_COMPONENT_ID));
            draft
        }

        /// Change the required component list; `edit` reports whether it did.
        fn edit_required(&mut self, edit: impl FnOnce(&mut BTreeSet<u16>) -> bool) {
            let list = self.dictionary.get(&APP_COMPONENTS_COMPONENT_ID).unwrap();
            let mut ids = decode_components_list(list).unwrap();
            assert!(edit(&mut ids));
            self.dictionary
                .insert(APP_COMPONENTS_COMPONENT_ID, encode_components_list(&ids));
        }

        fn into_proposal(self) -> ReInitProposal {
            ReInitProposal::new(
                openmls::group::GroupId::from_slice(&self.group_id),
                self.version,
                PQ_SUITE,
                Extensions::from_vec(vec![
                    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                        &self.extensions,
                        &self.proposals,
                        &self.credentials,
                    )),
                    Extension::AppDataDictionary(AppDataDictionaryExtension::new(self.dictionary)),
                ])
                .unwrap(),
            )
        }
    }

    /// Every rule a ReInit must meet to be followed, each broken on its own in
    /// a proposal that is otherwise the one a correct client sends.
    #[test]
    fn a_reinit_that_breaks_one_rule_is_refused() {
        let creator = SignatureKeyPair::generate(
            &crate::provider::new_crypto(),
            PQ_SUITE.signature_algorithm(),
        )
        .unwrap();
        let judge = |parent: &MlsGroup, edit: &dyn Fn(&mut Draft)| {
            let mut draft = Draft::new(parent, creator.public());
            edit(&mut draft);
            validate_reinit_proposal_against_parent(parent, &draft.into_proposal())
        };
        let accepted = |label: &str, parent: &MlsGroup, edit: &dyn Fn(&mut Draft)| {
            if let Err(error) = judge(parent, edit) {
                panic!("{label}: {error}");
            }
        };
        let refused = |label: &str, parent: &MlsGroup, edit: &dyn Fn(&mut Draft), reason: &str| {
            let error = judge(parent, edit).expect_err(label).to_string();
            assert!(error.contains(reason), "{label}: {error}");
        };

        let (alice, gid) = found_group(
            &mut [ready_member()],
            vec![REQUIRES_V2_PROOF, REQUIRES_APP_EPHEMERAL],
        );
        let mut parent = alice.load_mls_group(&gid).unwrap();
        accepted("unchanged", &parent, &|_| {});

        accepted("longest group id", &parent, &|draft| {
            draft.group_id = vec![0x51; 255]
        });
        for (label, len) in [("empty group id", 0), ("oversized group id", 256)] {
            refused(
                label,
                &parent,
                &|draft| draft.group_id = vec![0x51; len],
                "ReInit.group_id must be 1..=255 bytes",
            );
        }
        refused(
            "unsupported version",
            &parent,
            &|draft| draft.version = ProtocolVersion::Other(2),
            "reinit_version_downgrade_or_unsupported",
        );
        refused(
            "dropped component",
            &parent,
            &|draft| draft.edit_required(|ids| ids.remove(&ACCOUNT_DEVICES_COMPONENT_ID)),
            "reinit_drops_carried_required_component",
        );
        refused(
            "changed admin list",
            &parent,
            &|draft| {
                let admins = crate::app_components::encode_admin_policy(&[[0x07; 32]]).unwrap();
                draft
                    .dictionary
                    .insert(GROUP_ADMIN_POLICY_COMPONENT_ID, admins);
            },
            "reinit_must_preserve_carried_components",
        );
        refused(
            "dropped capability",
            &parent,
            &|draft| {
                draft
                    .proposals
                    .retain(|kind| *kind != ProposalType::AppEphemeral)
            },
            "reinit_extensions_drop_required_capabilities",
        );
        refused(
            "credential type no member has",
            &parent,
            &|draft| draft.credentials.push(CredentialType::X509),
            "reinit_leaf_missing_required_capabilities",
        );

        // Requiring the v3 account proof is an upgrade a ReInit may make, but
        // only when every leaf proves it.
        let require_v3 = |draft: &mut Draft| {
            draft.edit_required(|ids| ids.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID))
        };
        accepted("newly required v3 proof", &parent, &require_v3);
        corrupt_own_v3_proof(&alice, &mut parent);
        accepted("a proof the successor does not need", &parent, &|_| {});
        refused(
            "newly required v3 proof that a leaf fails",
            &parent,
            &require_v3,
            "reinit_leaf_missing_required_account_proof",
        );

        let (alice, gid) = found_group(&mut [ready_member()], vec![]);
        let v3_parent = alice.load_mls_group(&gid).unwrap();
        accepted("v3 group", &v3_parent, &|_| {});
        refused(
            "dropped component in a v3 group",
            &v3_parent,
            &|draft| draft.edit_required(|ids| ids.remove(&ACCOUNT_DEVICES_COMPONENT_ID)),
            "reinit_drops_carried_required_component",
        );

        for (label, mut lagging) in [
            (
                "member without ReInit support",
                client(
                    b"bob",
                    &reinit_components() - &BTreeSet::from([GROUP_REINIT_COMPONENT_ID]),
                    &[DEFAULT_CIPHERSUITE, PQ_SUITE],
                ),
            ),
            (
                "member without the new suite",
                client(b"bob", reinit_components(), &[DEFAULT_CIPHERSUITE]),
            ),
        ] {
            let (alice, gid) = found_group(std::slice::from_mut(&mut lagging), vec![]);
            refused(
                label,
                &alice.load_mls_group(&gid).unwrap(),
                &|_| {},
                "reinit_leaf_missing_required_capabilities",
            );
        }

        let (alice, gid) = group_not_requiring_account_devices();
        let undemanding = alice.load_mls_group(&gid).unwrap();
        accepted("group without account devices", &undemanding, &|_| {});
        refused(
            "newly required component",
            &undemanding,
            &|draft| draft.edit_required(|ids| ids.insert(ACCOUNT_DEVICES_COMPONENT_ID)),
            "reinit_cannot_require_new_unrelated_components",
        );
    }

    /// Alice's group, at epoch 2, whose members all advertise `0x800d` while
    /// the group does not require it: a founder without it has left.
    fn group_not_requiring_account_devices() -> (Engine<SqliteAccountStorage>, GroupId) {
        let outsider = client(
            b"outsider",
            &reinit_components() - &BTreeSet::from([ACCOUNT_DEVICES_COMPONENT_ID]),
            &[DEFAULT_CIPHERSUITE],
        );
        let outsider_id = outsider.self_id();
        let (mut alice, gid) = found_group(&mut [ready_member(), outsider], vec![]);
        let SendResult::GroupEvolution { pending, .. } = alice
            .send(SendIntent::RemoveMembers {
                group_id: gid.clone(),
                members: vec![outsider_id],
            })
            .unwrap()
        else {
            panic!("expected a Commit");
        };
        alice.confirm_published(pending).unwrap();
        (alice, gid)
    }

    /// Advance `parent`, Alice's raw group state, by a Commit whose UpdatePath
    /// leaf still advertises the v3 account proof but carries a broken one.
    fn corrupt_own_v3_proof(alice: &Engine<SqliteAccountStorage>, parent: &mut MlsGroup) {
        let mut extensions = parent.own_leaf_node().unwrap().extensions().clone();
        let mut dictionary = extensions
            .app_data_dictionary()
            .unwrap()
            .dictionary()
            .clone();
        let mut proof = dictionary
            .get(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
            .unwrap()
            .to_vec();
        *proof.last_mut().unwrap() ^= 1;
        dictionary.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, proof);
        extensions
            .add_or_replace(Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(dictionary),
            ))
            .unwrap();
        let provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &alice.crypto,
            alice.storage.mls_storage(),
        );
        let signer = alice
            .signer_key_pair_for_ciphersuite(parent.ciphersuite())
            .unwrap();
        parent
            .commit_builder()
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_extensions(extensions)
                    .build(),
            )
            .force_self_update(true)
            .load_psks(provider.storage())
            .unwrap()
            .build(provider.crypto(), signer, |_| true)
            .unwrap()
            .stage_commit(&provider)
            .unwrap();
        parent.merge_pending_commit(&provider).unwrap();
    }

    fn tombstone() -> ReInitTombstone {
        ReInitTombstone {
            old_group_epoch: EpochId(3),
            old_ciphersuite: 0x0001,
            new_group_id: GroupId::new(vec![0x22; 16]),
            new_version: 1,
            new_ciphersuite: 0x0020,
            new_extensions_tls: Vec::new(),
            primary_creator: MemberId::new(vec![0xaa; 32]),
            old_creator_leaf_index: 0,
            primary_creator_signature_key: vec![0xbb; 32],
            local_was_committer_leaf: false,
            old_leaf_keys: Vec::new(),
            former_members: Vec::new(),
            origin_commit_id: None,
            commit_digest: [0u8; 32],
            openmls_reinit_info: None,
            resumption_psk_erased: false,
            staged_creator_offers: None,
            settled_at: 100,
            abandonment_deadline: 200,
            dismissed: false,
            announced: false,
            accepted_reinit_welcomes: Vec::new(),
        }
    }

    /// A member's offer stands for the leaf that sent it: it counts from the
    /// epoch that leaf joined up to the current one, and only while enough of
    /// its lifetime is left to finish the ReInit.
    #[test]
    fn an_offer_outside_its_leaf_or_lifetime_is_refused() {
        let (mut alice, gid) = group_not_requiring_account_devices();
        let alice_id = alice.self_id();
        let request = ReInitKeyPackageRequestV1::new(u16::from(PQ_SUITE), "a".repeat(64)).unwrap();
        let event = MarmotAppEvent::new(
            hex::encode(alice_id.as_slice()),
            alice.wall_clock.now().0,
            KIND_REINIT_KEY_PACKAGE_REQUEST,
            vec![],
            request.encode().unwrap(),
        );
        let (plan, issued) = alice
            .prepare_reinit_request_offer(&gid, 0, &alice_id, &event, true)
            .unwrap()
            .unwrap();
        let offer = ReInitKeyPackageOfferV1::decode_base64(&plan.offer_content_base64).unwrap();
        let group = alice.load_mls_group(&gid).unwrap();
        assert_eq!(group.epoch().as_u64(), 2);
        let record = alice.live_group_record(&gid).unwrap();
        let last_useful = issued.not_after - REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS;

        let judge = |leaf_since: u64, sending_epoch: u64, now_secs: u64| {
            let mut record = record.clone();
            record.leaf_incarnations.insert(0, EpochId(leaf_since));
            validate_reinit_offer_key_package(
                &alice.crypto,
                &group,
                &record,
                &ReInitKeyPackageOfferV1 {
                    sending_epoch,
                    ..offer.clone()
                },
                ReInitOfferValidationContext {
                    sender_leaf_index: 0,
                    sender_id: &alice_id,
                    now_secs,
                    require_min_remaining_lifetime: true,
                    target_required_components: None,
                },
            )
        };
        for (leaf_since, sending_epoch) in [(0, 0), (0, 2), (1, 1), (2, 2)] {
            judge(leaf_since, sending_epoch, last_useful).unwrap_or_else(|error| {
                panic!("leaf since {leaf_since}, offer from {sending_epoch}: {error}")
            });
        }
        for (leaf_since, sending_epoch) in [(1, 0), (2, 1), (0, 3)] {
            let result = judge(leaf_since, sending_epoch, last_useful);
            assert!(
                matches!(
                    result,
                    Err(ReInitAuthorizationFailed(
                        "reinit_offer_outside_leaf_incarnation"
                    ))
                ),
                "leaf since {leaf_since}, offer from {sending_epoch}: {result:?}"
            );
        }
        assert!(matches!(
            judge(0, 2, last_useful + 1),
            Err(EngineError::ReInitOfferLapsed)
        ));
    }

    /// ReInit requests and offers are ordinary app messages on the wire, so
    /// the generic send path refuses one its receivers would reject.
    #[test]
    fn sending_a_malformed_reinit_event_is_refused() {
        let (mut alice, gid) = found_group(&mut [ready_member()], vec![]);
        let request = ReInitKeyPackageRequestV1::new(u16::from(PQ_SUITE), "a".repeat(64))
            .unwrap()
            .encode()
            .unwrap();
        let author = hex::encode(alice.self_id().as_slice());
        let mut send = |kind: u64, content: &str| {
            alice.send(SendIntent::AppMessage {
                group_id: gid.clone(),
                payload: MarmotAppEvent::new(author.as_str(), 1, kind, vec![], content)
                    .encode()
                    .unwrap(),
                expected_epoch: None,
                only_to_members: None,
            })
        };
        for kind in [
            KIND_REINIT_KEY_PACKAGE_REQUEST,
            KIND_REINIT_KEY_PACKAGE_OFFER,
        ] {
            let result = send(kind, "malformed");
            assert!(
                matches!(result, Err(EngineError::Serialize(_))),
                "kind {kind}: {result:?}"
            );
        }
        send(KIND_REINIT_KEY_PACKAGE_REQUEST, &request).unwrap();
    }

    /// The successor group admits its creator, named by the ReInit, and one
    /// proven leaf per other member. Someone else in the creator's place, as
    /// Welcome sender or as a leaf, is refused.
    #[test]
    fn a_successor_group_with_an_impostor_creator_is_refused() {
        let crypto = crate::provider::new_crypto();
        let old_gid = GroupId::new(vec![0x11; 16]);
        let scheme = DEFAULT_CIPHERSUITE.signature_algorithm();
        let [creator, other, bob, old_creator, old_bob] =
            std::array::from_fn(|_| SignatureKeyPair::new(scheme).unwrap());
        let id = |seed: &[u8]| signing_key(seed).verifying_key().to_bytes().to_vec();
        let (alice_id, bob_id) = (id(b"alice"), id(b"bob"));

        let proof = |new_key: &SignatureKeyPair| {
            let content = reinit_leaf_proof_sign_content(&ReInitLeafProofContentV1 {
                old_group_id: old_gid.as_slice().to_vec(),
                old_leaf_index: 1,
                old_leaf_signature_key: old_bob.public().to_vec(),
                new_leaf_signature_key: new_key.public().to_vec(),
            })
            .unwrap();
            encode_reinit_leaf_proof_v1(&ReInitLeafProofV1 {
                old_leaf_index: 1,
                predecessor_signature: old_bob.sign(&content).unwrap().as_slice().to_vec(),
            })
            .unwrap()
        };
        let leaf = |identity: &[u8], key: &SignatureKeyPair, proof: Option<Vec<u8>>| {
            let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
            let provider =
                EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
            let mut dictionary = AppDataDictionary::new();
            if let Some(proof) = proof {
                dictionary.insert(GROUP_REINIT_COMPONENT_ID, proof);
            }
            MlsKeyPackage::builder()
                .leaf_node_capabilities(Capabilities::new(
                    None,
                    Some(&[DEFAULT_CIPHERSUITE]),
                    Some(&[ExtensionType::AppDataDictionary]),
                    None,
                    Some(&[CredentialType::Basic]),
                ))
                .leaf_node_extensions(
                    Extensions::single(Extension::AppDataDictionary(
                        AppDataDictionaryExtension::new(dictionary),
                    ))
                    .unwrap(),
                )
                .build(
                    DEFAULT_CIPHERSUITE,
                    &provider,
                    key,
                    CredentialWithKey {
                        credential: BasicCredential::new(identity.to_vec()).into(),
                        signature_key: key.public().into(),
                    },
                )
                .unwrap()
                .key_package()
                .leaf_node()
                .clone()
        };

        let old_leaf = |old_leaf_index, identity: &[u8], key: &SignatureKeyPair| ReInitOldLeafKey {
            old_leaf_index,
            account_identity: MemberId::new(identity.to_vec()),
            old_leaf_signature_key: key.public().to_vec(),
        };
        let tombstone = ReInitTombstone {
            primary_creator: MemberId::new(alice_id.clone()),
            primary_creator_signature_key: creator.public().to_vec(),
            old_leaf_keys: vec![
                old_leaf(0, &alice_id, &old_creator),
                old_leaf(1, &bob_id, &old_bob),
            ],
            ..tombstone()
        };
        let judge = |tombstone: &ReInitTombstone, sender: &LeafNode, creator_leaf: &LeafNode| {
            let bob_leaf = leaf(&bob_id, &bob, Some(proof(&bob)));
            verify_staged_reinit_welcome_tree(
                &crypto,
                &old_gid,
                tombstone,
                sender,
                [
                    (LeafNodeIndex::new(0), creator_leaf),
                    (LeafNodeIndex::new(1), &bob_leaf),
                ],
            )
        };

        let genuine = leaf(&alice_id, &creator, None);
        judge(&tombstone, &genuine, &genuine).unwrap();
        // A tombstone written before the predecessor's suite was recorded.
        let unrecorded_suite = ReInitTombstone {
            old_ciphersuite: 0,
            ..tombstone.clone()
        };
        judge(&unrecorded_suite, &genuine, &genuine).unwrap();

        for (label, impostor) in [
            ("another key", leaf(&alice_id, &other, None)),
            ("another account", leaf(&bob_id, &creator, None)),
            (
                "a member's leaf proof",
                leaf(&alice_id, &creator, Some(proof(&creator))),
            ),
        ] {
            assert!(
                matches!(
                    judge(&tombstone, &impostor, &genuine),
                    Err(EngineError::ReInitPredecessorMismatch)
                ),
                "sender with {label}"
            );
            assert!(
                matches!(
                    judge(&tombstone, &genuine, &impostor),
                    Err(EngineError::ReInitLeafMismatch)
                ),
                "creator leaf with {label}"
            );
        }
    }

    #[test]
    fn clearing_a_staged_reinit_keeps_the_groups_other_maintenance() {
        let (alice, gid) = found_group(&mut [ready_member()], vec![]);
        let maintenance = alice.storage.maintenance_storage().unwrap();
        maintenance.delete_group_maintenance(&gid).unwrap();
        let idle = load_or_default_maintenance(maintenance, &gid).unwrap();
        let clear_staged_reinit = |state: &GroupMaintenanceState| {
            let mut staged = state.clone();
            staged.reinit_request = Some(ReInitRequest {
                target_ciphersuite: 0x0020,
                new_group_id: GroupId::new(vec![0x22; 16]),
                primary_creator_signature_key: vec![0xbb; 32],
                staged_offers: Vec::new(),
                last_prepared_epoch: Some(EpochId(3)),
                requested_at_ms: 100_000,
            });
            maintenance.put_group_maintenance(&staged).unwrap();
            clear_reinit_staging_in_storage(alice.storage.as_ref(), &gid, true, true).unwrap();
            maintenance.group_maintenance(&gid).unwrap()
        };

        for keep in [
            |state: &mut GroupMaintenanceState| state.enrolled_at = Some(Timestamp(1)),
            |state: &mut GroupMaintenanceState| state.periodic_enrolled = true,
            |state: &mut GroupMaintenanceState| {
                state.last_own_leaf_rotation_at = Some(Timestamp(1));
            },
            |state: &mut GroupMaintenanceState| {
                state.next_periodic_rotation_at = Some(Timestamp(1));
            },
            |state: &mut GroupMaintenanceState| state.leaf_refresh_due_at = Some(Timestamp(1)),
            |state: &mut GroupMaintenanceState| {
                state.post_join_history =
                    Some(cgka_traits::maintenance::PostJoinHistoryFetch::new(
                        MessageId::new(vec![0x33; 32]),
                    ));
            },
            |state: &mut GroupMaintenanceState| {
                state.reinit_auto_upgrade = Some(cgka_traits::maintenance::ReInitAutoUpgrade {
                    target_ciphersuite: 0x0020,
                    step: cgka_traits::maintenance::ReInitAutoUpgradeStep::Commit,
                    due_at: Timestamp(1),
                    request: None,
                    undeliverable: None,
                });
            },
        ] {
            let mut state = idle.clone();
            keep(&mut state);
            assert_eq!(clear_staged_reinit(&state), Some(state));
        }
        assert_eq!(clear_staged_reinit(&idle), None);
    }

    #[test]
    fn reinit_tombstone_extracts_authenticated_encrypted_media_v2_blossom_endpoints() {
        use cgka_traits::app_components::{
            BlobStoreEndpointV2, ENCRYPTED_MEDIA_FORMAT_V2, EncryptedMediaPolicyV2,
            encode_encrypted_media_policy_v2,
        };

        let make_tombstone = |new_extensions_tls: Vec<u8>| ReInitTombstone {
            new_extensions_tls,
            ..tombstone()
        };

        assert!(
            reinit_tombstone_encrypted_media_v2_blossom_endpoints(&make_tombstone(Vec::new()))
                .is_empty()
        );
        assert!(
            reinit_tombstone_encrypted_media_v2_blossom_endpoints(&make_tombstone(vec![0xff; 8]))
                .is_empty()
        );

        let empty_exts = Extensions::<openmls::prelude::GroupContext>::empty()
            .tls_serialize_detached()
            .unwrap();
        assert!(
            reinit_tombstone_encrypted_media_v2_blossom_endpoints(&make_tombstone(empty_exts))
                .is_empty()
        );

        let policy = EncryptedMediaPolicyV2::new(
            ENCRYPTED_MEDIA_FORMAT_V2.to_owned(),
            vec![BLOSSOM_LOCATOR_KIND_V1.to_owned(), "other-v1".to_owned()],
            [
                BlobStoreEndpointV2 {
                    locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                    base_url: "https://media-a.example/".to_owned(),
                },
                BlobStoreEndpointV2 {
                    locator_kind: "other-v1".to_owned(),
                    base_url: "https://other.example/".to_owned(),
                },
                BlobStoreEndpointV2 {
                    locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                    base_url: "https://media-b.example/sub/".to_owned(),
                },
            ],
        )
        .unwrap();
        let endpoints_of = |policy: &EncryptedMediaPolicyV2| {
            let mut dict = AppDataDictionary::new();
            dict.insert(
                GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
                encode_encrypted_media_policy_v2(policy).unwrap(),
            );
            let exts = Extensions::<openmls::prelude::GroupContext>::single(
                Extension::AppDataDictionary(AppDataDictionaryExtension::new(dict)),
            )
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
            reinit_tombstone_encrypted_media_v2_blossom_endpoints(&make_tombstone(exts))
        };
        assert_eq!(
            endpoints_of(&policy),
            vec![
                "https://media-a.example/".to_owned(),
                "https://media-b.example/sub/".to_owned(),
            ]
        );

        let blossom_only = EncryptedMediaPolicyV2::new(
            ENCRYPTED_MEDIA_FORMAT_V2.to_owned(),
            vec![BLOSSOM_LOCATOR_KIND_V1.to_owned()],
            [BlobStoreEndpointV2 {
                locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                base_url: "https://media-a.example/".to_owned(),
            }],
        )
        .unwrap();
        assert_eq!(
            endpoints_of(&blossom_only),
            vec!["https://media-a.example/".to_owned()]
        );
    }
}

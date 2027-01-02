//! Group lifecycle — `create_group`, `join_welcome`, etc.
//!
//! Current-profile `do_create_group` follows the founding exception to normal
//! publish-before-apply: epoch 0 and its optional founding Add are made
//! canonical locally, no ordinary group message is emitted, and the returned
//! Welcomes are independent delivery obligations. Explicit legacy-profile
//! creation retains the older staged/pending lifecycle until strict cutover.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use crate::capabilities::{
    capabilities_of_key_package, extension_from_group_capabilities, leaf_capabilities,
};
use crate::device_tag::{OwnDeviceTag, own_device_slot};
use crate::engine::Engine;
use crate::provider::EngineOpenMlsProvider;
use crate::ratchet_tree_blob::RatchetTreeBlobKey;
use crate::welcome_content::WelcomeContentId;
use crate::wire_format::{
    PURE_PLAINTEXT_WIRE_FORMAT_POLICY, default_sender_ratchet_configuration, join_config,
};
use cgka_traits::TransportEndpoint;
use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, AppComponentSet, DEVICE_ROSTER_COMPONENT_ID,
    DeviceSlotId, GroupLifecycleV1, GroupReInitOriginV1, decode_device_roster_v1,
    default_group_components,
};
use cgka_traits::capabilities::GroupCapabilities;
use cgka_traits::engine::{
    ChosenGroup, CreateGroupOptions, CreateGroupRequest, KeyPackage, OutboundWelcome, SendIntent,
    SendResult, WelcomeMetadata,
};
use cgka_traits::error::EngineError;
use cgka_traits::group::{
    Group, GroupReInitLineage, GroupReInitLineageEdge, Member, ProtocolProfile, ReInitTombstone,
};
use cgka_traits::maintenance::{
    GroupMaintenanceState, KeyPackageLifecycleState, MaintenanceObligation, MaintenancePhase,
    MaintenanceTrigger, PeriodicMaintenancePolicy, PostJoinHistoryFetch,
};
use cgka_traits::message::{
    MessageRecord, MessageState, StoredMessagePayload, UnsealedWelcomeOrigin,
};
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlobState, PendingRatchetTreeRef, RATCHET_TREE_EXPORTER_CONTEXT,
    RATCHET_TREE_EXPORTER_LABEL, RatchetTreeInviteCustodyRecord, RatchetTreeReference,
};
use cgka_traits::storage::{PrivateKeyPackageKind, StorageError, StorageProvider};
use cgka_traits::transport::{EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use cgka_traits::welcome::{DeferredReInitWelcome, PendingWelcome};
use marmot_forensics::AuditEventKind;
use openmls::group::{MlsGroup, MlsGroupCreateConfig, ReInitInfo, StagedWelcome};
use openmls::messages::proposals::{AppDataUpdateProposal, Proposal};
use openmls::prelude::hash_ref::KeyPackageRef;
use openmls::prelude::{
    BasicCredential, CreationFromExternalError, Extension, Extensions, KeyPackageBundle,
    MlsMessageBodyIn, MlsMessageIn, RatchetTreeIn, ResumptionPskUsage, Welcome, WelcomeError,
};
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
use openmls_traits::types::Ciphersuite;
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as _, Serialize as _};

const POST_JOIN_OPERATIONAL_TARGET_SECS: u64 = 24 * 60 * 60;

pub(crate) fn persist_new_group_maintenance<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    enrolled_at: cgka_traits::Timestamp,
    post_join: Option<(&MessageId, u64)>,
    own_leaf_baseline_hash: Option<Vec<u8>>,
) -> Result<(), EngineError> {
    let Some(maintenance) = storage.maintenance_storage() else {
        return Ok(());
    };
    let periodic_enrolled = matches!(
        maintenance.periodic_maintenance_policy()?,
        PeriodicMaintenancePolicy::EnabledForNewGroups
    );
    let post_join = post_join.map(|(welcome_id, sampled_jitter_ms)| {
        let mut hasher = Sha256::new();
        hasher.update(b"marmot-post-join-maintenance-v1");
        hasher.update((group_id.as_slice().len() as u64).to_be_bytes());
        hasher.update(group_id.as_slice());
        hasher.update(welcome_id.as_slice());
        (
            MessageId::new(hasher.finalize().to_vec()),
            sampled_jitter_ms,
        )
    });
    maintenance.put_group_maintenance(&GroupMaintenanceState {
        group_id: group_id.clone(),
        enrolled_at: Some(enrolled_at),
        periodic_enrolled,
        last_own_leaf_rotation_at: post_join.is_none().then_some(enrolled_at),
        next_periodic_rotation_at: None,
        leaf_refresh_due_at: None,
        // A joined copy owes its history fetch from the moment it exists.
        post_join_history: post_join
            .as_ref()
            .map(|(obligation_id, _)| PostJoinHistoryFetch::new(obligation_id.clone())),
        reinit_request: None,
        reinit_candidates: Vec::new(),
        reinit_auto_upgrade: None,
    })?;
    if let Some((obligation_id, sampled_jitter_ms)) = post_join {
        maintenance.put_maintenance_obligation(&MaintenanceObligation {
            id: obligation_id,
            group_id: group_id.clone(),
            trigger: MaintenanceTrigger::PostJoin,
            phase: MaintenancePhase::CatchUp,
            created_at: enrolled_at,
            operational_target_at: Some(cgka_traits::Timestamp(
                enrolled_at
                    .0
                    .saturating_add(POST_JOIN_OPERATIONAL_TARGET_SECS),
            )),
            overdue: false,
            // Starts when the temporary post-join history subscription is
            // actually installed, not merely when the Welcome transaction commits.
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash,
            sampled_jitter_ms,
            not_before: None,
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        })?;
    }
    Ok(())
}

/// Receiving flow step 2 (`protocol-core/joining.md`): a delivery joins only
/// when it names a KeyPackage this device published. `first_held` is the first
/// Welcome secret, in OpenMLS order, for which this device holds a private
/// bundle; the result is the reference the join consumes.
///
/// A delivery naming one of [`KeyPackageLifecycleState::held_publications`] is
/// this device's join, and a missing bundle fails it as before. One naming any
/// other KeyPackage, such as a sibling device's, is not addressed to this
/// device. The exception is a Welcome that only opens with a bundle whose
/// publication this device never recorded: KeyPackages kept from before ids
/// were recorded must still join after an upgrade, and a sibling's delivery
/// can reach one only when it carries the same Welcome as this device's own.
/// A transport that names no KeyPackage leaves the decision to the MLS match.
pub(crate) fn welcome_key_package_of_this_device(
    lifecycle: Option<&KeyPackageLifecycleState>,
    claimed: Option<&MessageId>,
    first_held: Option<Vec<u8>>,
) -> Result<Vec<u8>, EngineError> {
    let held = || {
        lifecycle
            .into_iter()
            .flat_map(KeyPackageLifecycleState::held_publications)
    };
    match claimed {
        Some(claimed) if !held().any(|(id, _)| id == claimed) => first_held
            .filter(|reference| !held().any(|(_, held_ref)| held_ref == reference.as_slice()))
            .ok_or(EngineError::WelcomeNotAddressedToThisDevice),
        _ => first_held.ok_or(EngineError::MissingWelcomeKeyPackage),
    }
}

/// Synthetic [`cgka_traits::transport::TransportSource`] marker stamped only
/// by [`Engine::join_sibling_recovery_welcome`] when storing an unconfirmed
/// `kind 479` sibling recovery Welcome as a `PendingWelcome` rejoin offer.
/// Source identifier for stored `kind 479` sibling-recovery rejoin offers.
pub const SIBLING_RECOVERY_WELCOME_SOURCE: &str = "sibling-recovery";

/// The route a Welcome arrived by, which decides whether it may consume a
/// private KeyPackage (mdk#2628 3.5).
#[derive(Clone, Debug)]
pub(crate) enum WelcomeRoute {
    /// A transport delivery, a stored rejoin offer or a direct join. It never
    /// consumes a private KeyPackage.
    Delivery,
    /// A sibling Welcome (`kind 461`) the app admitted from the trusted device
    /// group. It consumes only the private KeyPackage it names, and only one
    /// this device issued to `from`'s slot. Always D72-held on an active usable
    /// copy.
    Sibling {
        from: DeviceSlotId,
        key_package_ref: Vec<u8>,
        invitation_generation: Option<[u8; 32]>,
        forwarded: cgka_traits::engine::ForwardedInvitation,
    },
    /// A self-requested sibling recovery Welcome (`kind 479`) matching an
    /// active self-signed grant (or an explicitly confirmed stored sibling
    /// recovery offer). Consumes only the private KeyPackage issued to `from`
    /// named by the grant, never weakens D72 on `kind 461`.
    SiblingRecovery {
        from: DeviceSlotId,
        key_package_ref: Vec<u8>,
        expected_group_id: GroupId,
        expected_coordinator_key_hash: [u8; 32],
        expected_old_device_key_hash: [u8; 32],
        expected_local_state_token: Option<[u8; 32]>,
        kp_not_after: u64,
        ratchet_tree_available_until: Option<u64>,
        allow_auto_install: bool,
        require_local_assurance: bool,
        require_epoch_advance_above: Option<EpochId>,
    },
}

/// What a sibling Welcome forwards counts only when its authenticated author
/// is this account: a sibling asserts facts about a copy of its own, not
/// about another account's Commit it relayed (mdk#3546).
fn forwarded_from(
    forwarded: &cgka_traits::engine::ForwardedInvitation,
    welcome_author: &MemberId,
    own_account: &MemberId,
) -> cgka_traits::engine::ForwardedInvitation {
    if welcome_author == own_account {
        forwarded.clone()
    } else {
        Default::default()
    }
}

/// Whether a delivery of a Welcome this device already joined names a
/// KeyPackage publication this device never held. One Welcome reaches every
/// device it adds, each in its own delivery of the same content, so once this
/// device joined through its own, a sibling's lands on the content dedup
/// marker. It is still not addressed to this device (mdk#2628 3.2). Without
/// a claim or a lifecycle record, it stays a duplicate.
pub(crate) fn joined_welcome_names_another_key_package(
    lifecycle: Option<&KeyPackageLifecycleState>,
    claimed: Option<&MessageId>,
) -> bool {
    match (lifecycle, claimed) {
        (Some(lifecycle), Some(claimed)) => !lifecycle
            .held_publications()
            .any(|(held, _)| held == claimed),
        _ => false,
    }
}

/// Errors that permanently reject this delivery wrapper while leaving the
/// inner Welcome content and any private KeyPackages untouched (Rule R4).
///
/// [`EngineError::WelcomeRatchetTreeUnavailable`] is deliberately excluded: it
/// is non-terminal so callers preserve the delivery wrapper, the Welcome
/// content id, and any pending rejoin offer while retrying ratchet-tree fetch.
pub(crate) fn terminal_welcome_error(error: &EngineError) -> bool {
    matches!(
        error,
        EngineError::Peeler(cgka_traits::error::PeelerError::DecryptFailed)
            | EngineError::Peeler(cgka_traits::error::PeelerError::Malformed(_))
            | EngineError::Peeler(cgka_traits::error::PeelerError::InvalidSignature)
            | EngineError::Peeler(cgka_traits::error::PeelerError::WrongRecipient)
            | EngineError::Peeler(cgka_traits::error::PeelerError::LegacyWelcomeRejected)
            | EngineError::Serialize(_)
            | EngineError::InvalidWelcome
            | EngineError::WelcomeAuthorBlocked
            | EngineError::UnexpectedDeviceGroupWelcome
            | EngineError::MissingWelcomeKeyPackage
            | EngineError::InvalidCredentialIdentity(_)
            | EngineError::InvalidAccountIdentityProof(_)
            | EngineError::MissingRequiredCapabilities { .. }
            | EngineError::UnsupportedCiphersuite { .. }
            | EngineError::NotGroupAdmin { .. }
            | EngineError::WelcomeAlreadyProcessed
            | EngineError::SiblingWelcomePredatesForget
            | EngineError::ReInitPredecessorMismatch
            | EngineError::ReInitLeafMismatch
            | EngineError::ReInitAuthorizationFailed(_)
            | EngineError::GroupRecoverySourceMismatch { .. }
    )
}

/// Whether a terminal rejoin failure genuinely retires the underlying sibling
/// recovery grant (so its reserved `PrivateKeyPackageKind::SiblingRecovery`
/// key package should be reclaimed immediately). Wrapper-only / delivery-specific
/// failures (`Peeler`, `Serialize`, `WelcomeAuthorBlocked`, `WelcomeAlreadyProcessed`,
/// `InvalidWelcome` such as a bad external tree or corrupted delivery wrapper)
/// leave the reserved key package intact so another valid carrier of the same
/// MLS Welcome can still join before grant expiry.
fn retires_sibling_recovery_offer_kp(error: &EngineError) -> bool {
    matches!(
        error,
        EngineError::GroupRecoverySourceMismatch { .. }
            | EngineError::MissingWelcomeKeyPackage
            | EngineError::SiblingWelcomePredatesForget
            | EngineError::UnexpectedDeviceGroupWelcome
            | EngineError::InvalidCredentialIdentity(_)
            | EngineError::InvalidAccountIdentityProof(_)
            | EngineError::MissingRequiredCapabilities { .. }
            | EngineError::UnsupportedCiphersuite { .. }
            | EngineError::NotGroupAdmin { .. }
            | EngineError::ReInitPredecessorMismatch
            | EngineError::ReInitLeafMismatch
            | EngineError::ReInitAuthorizationFailed(_)
    )
}

fn classify_openmls_reinit_welcome_error<StorageError: std::fmt::Debug>(
    error: WelcomeError<StorageError>,
) -> EngineError {
    match error {
        WelcomeError::ReInitPredecessorMismatch
        | WelcomeError::ReInitParameterMismatch
        | WelcomeError::ReInitEpochInvalid => EngineError::ReInitPredecessorMismatch,
        WelcomeError::ReInitLeafMismatch => EngineError::ReInitLeafMismatch,
        other => classify_openmls_welcome_error(other),
    }
}

/// Enforce a strict single tree source (Rule R1) and exact TLS decoding of a
/// caller-supplied `RatchetTreeIn` (Rule R3).
fn resolve_welcome_ratchet_tree(
    has_inline_ratchet_tree: bool,
    supplied_ratchet_tree: Option<&[u8]>,
) -> Result<Option<RatchetTreeIn>, EngineError> {
    match (has_inline_ratchet_tree, supplied_ratchet_tree) {
        (true, None) => Ok(None),
        (false, Some(bytes)) => RatchetTreeIn::tls_deserialize_exact(bytes)
            .map(Some)
            .map_err(|_| EngineError::InvalidWelcome),
        (true, Some(_)) | (false, None) => Err(EngineError::InvalidWelcome),
    }
}

fn classify_openmls_welcome_error<StorageError: std::fmt::Debug>(
    error: WelcomeError<StorageError>,
) -> EngineError {
    match error {
        WelcomeError::NoMatchingKeyPackage => EngineError::MissingWelcomeKeyPackage,
        WelcomeError::StorageError(_)
        | WelcomeError::PublicGroupError(CreationFromExternalError::WriteToStorageError(_)) => {
            // OpenMLS storage errors are backend-specific and cannot be converted
            // into the Marmot storage error type generically. Keep them retryable
            // without leaking backend details into a user-visible error string.
            EngineError::Backend("OpenMLS Welcome storage failure".into())
        }
        _ => EngineError::InvalidWelcome,
    }
}

/// MLS exporter input for the Nostr kind-445 group-event encryption key:
/// `MLS-Exporter("marmot", "group-event", 32)`.
pub(crate) const EXPORTER_LABEL: &str = "marmot";
pub(crate) const EXPORTER_CONTEXT: &[u8] = b"group-event";
pub(crate) const ENCRYPTED_MEDIA_EXPORTER_CONTEXT: &[u8] = b"encrypted-media";

/// Key used in [`cgka_traits::group_context::GroupContextSnapshot`] so peelers
/// can request the registered group-event exporter without separately carrying
/// the MLS label/context pair.
pub(crate) const EXPORTER_SNAPSHOT_KEY: &str = "marmot/group-event";
pub(crate) const ENCRYPTED_MEDIA_EXPORTER_SNAPSHOT_KEY: &str =
    cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY;

/// Deletes a not-yet-owned group if creation exits after OpenMLS persists it.
///
/// Current-profile creation disarms this after its canonical transaction;
/// legacy creation disarms it after handing the staged group to its pending
/// publish lifecycle. Until then no caller has received the group id and no
/// transport work has escaped.
pub(crate) struct NewGroupCleanupGuard<S: StorageProvider> {
    storage: Arc<S>,
    wall_clock: Arc<dyn cgka_traits::maintenance::WallClock>,
    group_id: GroupId,
    armed: bool,
}

impl<S: StorageProvider> NewGroupCleanupGuard<S> {
    pub(crate) fn arm(
        storage: Arc<S>,
        wall_clock: Arc<dyn cgka_traits::maintenance::WallClock>,
        group_id: GroupId,
    ) -> Self {
        Self {
            storage,
            wall_clock,
            group_id,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<S: StorageProvider> Drop for NewGroupCleanupGuard<S> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mls_gid = openmls::group::GroupId::from_slice(self.group_id.as_slice());
        let now = self.wall_clock.now().0;
        let cleanup = self.storage.with_transaction(|storage| {
            let crypto = crate::provider::new_crypto();
            let provider = EngineOpenMlsProvider::<S>::new(&crypto, storage.mls_storage());
            #[expect(
                clippy::disallowed_methods,
                reason = "deletes the group its own create just made"
            )]
            let loaded = MlsGroup::load(provider.storage(), &mls_gid);
            if let Some(mut group) = loaded
                .map_err(|error| StorageError::Backend(format!("load new group: {error:?}")))?
            {
                group.delete(provider.storage()).map_err(|error| {
                    StorageError::Backend(format!("delete new group: {error:?}"))
                })?;
            }
            if let Err(error) = crate::ratchet_tree_custody::condemn_all_unreleased_blobs_for_group(
                storage,
                &self.group_id,
                "refused_founding_write",
                now,
            ) {
                return Err(StorageError::Backend(format!(
                    "condemn aborted founding blob: {error:?}"
                )));
            }
            match storage.delete_group(&self.group_id) {
                Ok(()) | Err(StorageError::NotFound) => Ok(()),
                Err(error) => Err(error),
            }
        });
        if cleanup.is_err() {
            tracing::warn!(
                target: "cgka_engine::group_lifecycle",
                method = "new_group_cleanup",
                "could not remove incomplete group"
            );
        }
    }
}

/// The longest group id a host may choose.
pub(crate) const MAX_CHOSEN_GROUP_ID_LEN: usize = 255;

#[derive(Clone, Copy)]
struct WelcomeClaims<'a> {
    bytes: &'a [u8],
    created_at: Option<Timestamp>,
    key_package_claim: Option<&'a MessageId>,
    key_package_ref_claim: Option<&'a [u8]>,
    pq_welcome: Option<&'a cgka_traits::ingest::PqWelcomeProvenance>,
    ratchet_tree_reference: Option<&'a RatchetTreeReference>,
    welcome_digest: [u8; 32],
    welcome_ciphersuite: Ciphersuite,
}

impl WelcomeClaims<'_> {
    fn reset_time<S: StorageProvider>(
        &self,
        storage: &S,
        consumed: &[u8],
    ) -> Result<Option<Timestamp>, EngineError> {
        // A PQ delivery's rumor timestamp is randomized. Only the local wrap key's
        // creation time can date it for reset and history, not for ReInit or UI.
        if self.pq_welcome.is_some() {
            Ok(storage
                .welcome_wrap_key(consumed)?
                .map(|key| key.created_at))
        } else {
            Ok(self.created_at)
        }
    }
}

struct AuthorizedWelcomeRoute {
    consumed_key_package_ref: Vec<u8>,
    sibling_record: Option<cgka_traits::storage::IssuedPrivateKeyPackage>,
    reinit_offer_record: Option<cgka_traits::storage::IssuedPrivateKeyPackage>,
}

impl<S: StorageProvider> Engine<S> {
    /// A chosen group id must name no group this device holds in any state.
    /// OpenMLS refuses an id with live state on its own, but a removed,
    /// terminal (`Disbanded` / `Reinitialized`), or forgotten copy can keep a
    /// record or tombstone without it, and the cleanup guard of a failed
    /// creation would delete that record.
    pub(crate) fn ensure_chosen_group_id_is_free(
        &self,
        group_id: &GroupId,
    ) -> Result<(), EngineError> {
        self.ensure_chosen_group_id_is_free_in(self.storage.as_ref(), group_id)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a quarantined or terminal group's id is taken too, so this checks any group's record, tombstones, and state exist"
    )]
    pub(crate) fn ensure_chosen_group_id_is_free_in(
        &self,
        storage: &S,
        group_id: &GroupId,
    ) -> Result<(), EngineError> {
        if !(1..=MAX_CHOSEN_GROUP_ID_LEN).contains(&group_id.as_slice().len()) {
            return Err(EngineError::Other(format!(
                "a chosen group id has 1 to {MAX_CHOSEN_GROUP_ID_LEN} bytes"
            )));
        }
        match storage.get_group(group_id) {
            Ok(_) => {
                return Err(EngineError::Other(
                    "a group with the chosen id already exists".into(),
                ));
            }
            Err(cgka_traits::storage::StorageError::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        if storage.disband_tombstone(group_id)?.is_some()
            || storage.reinit_successor(group_id)?.is_some()
        {
            return Err(EngineError::Other(
                "a group with the chosen id already exists".into(),
            ));
        }
        if self.epoch_manager.state(group_id).is_some() {
            return Err(EngineError::Other(
                "a group with the chosen id already exists".into(),
            ));
        }
        // A forgotten id refuses every later record of the group, so a
        // creation under one would leave MLS state no record can join.
        if storage.is_group_forgotten(group_id)? {
            return Err(EngineError::Other(
                "the chosen id names a group this device forgot".into(),
            ));
        }
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
        let live = MlsGroup::load(
            provider.storage(),
            &openmls::group::GroupId::from_slice(group_id.as_slice()),
        )
        .map_err(|error| EngineError::Backend(format!("load: {error:?}")))?;
        if live.is_some() {
            return Err(EngineError::Other(
                "a group with the chosen id already exists".into(),
            ));
        }
        Ok(())
    }
}

/// Measurement outcome from a dry inline founding create (zero persistent
/// SQLite or OpenMLS writes), used to choose inline vs external ratchet tree
/// and to fold automatically selected founding siblings into tree-source
/// selection.
#[derive(Clone, Debug)]
pub struct FoundingInlineMeasurement {
    pub welcomes: Vec<OutboundWelcome>,
    pub all_added_support_ratchet_tree_ref: bool,
    pub all_ordinary_support_ratchet_tree_ref: bool,
    pub selected_sibling_slots: Vec<DeviceSlotId>,
    pub max_sibling_welcome_bytes: usize,
}

/// Staged two-phase external-reference founding create awaiting Blossom upload
/// confirmation (`prepare_founding_create_reference`) before canonical commit
/// (`commit_prepared_founding_create`). Dropping or aborting cleans up OpenMLS
/// state and condemns any unreleased Blossom blob.
pub struct PreparedFoundingCreate<S: StorageProvider> {
    mls_group: MlsGroup,
    pub(crate) group_id: GroupId,
    group_record: Group,
    parsed_kps: Vec<openmls::prelude::KeyPackage>,
    ordinary_member_count: usize,
    req_members: Vec<KeyPackage>,
    siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
    sibling_plan: Option<crate::own_account_devices::SiblingWelcomePlan>,
    welcomes: Vec<OutboundWelcome>,
    split_welcome: crate::welcome_split::SplitWelcome,
    founding_generation: [u8; 32],
    chosen: Option<ChosenGroup>,
    pub(crate) blob_sha256: [u8; 32],
    custody_records: Vec<RatchetTreeInviteCustodyRecord>,
    new_group_guard: NewGroupCleanupGuard<S>,
}

impl<S: StorageProvider> PreparedFoundingCreate<S> {
    /// Identifier of the prepared founding group (valid once committed).
    pub fn group_id(&self) -> &GroupId {
        &self.group_id
    }

    /// SHA-256 digest of the encrypted Blossom ratchet-tree blob to upload
    /// before canonical commit (`R5`).
    pub fn blob_sha256(&self) -> &[u8; 32] {
        &self.blob_sha256
    }

    /// Extracted per-invitee Welcome payloads carrying this Commit's
    /// unsealed GroupInfo (used for pre-upload relay limit validation).
    pub fn welcomes(&self) -> &[OutboundWelcome] {
        &self.welcomes
    }
}

struct FoundingCapabilitySetup {
    required_caps: GroupCapabilities,
    mandatory_components: AppComponentSet,
    required_role_caps: GroupCapabilities,
    parsed_kps: Vec<openmls::prelude::KeyPackage>,
    sibling_candidates: Vec<(
        cgka_traits::engine::SiblingKeyPackage,
        openmls::prelude::KeyPackage,
    )>,
    founding_roster_update: Option<Vec<u8>>,
    creator_pubkey: [u8; 32],
    admin_set_for_coupling: Vec<[u8; 32]>,
    group_config: MlsGroupCreateConfig,
    ordinary_member_count: usize,
}

struct StagedFounding<S: StorageProvider> {
    mls_group: MlsGroup,
    group_id: GroupId,
    split_welcome: Option<crate::welcome_split::SplitWelcome>,
    new_group_guard: NewGroupCleanupGuard<S>,
    siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
    sibling_plan: Option<crate::own_account_devices::SiblingWelcomePlan>,
}

enum DryFoundingMeasureExit {
    Measured(FoundingInlineMeasurement),
    Storage(StorageError),
    Engine(EngineError),
}

impl From<StorageError> for DryFoundingMeasureExit {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl<S: StorageProvider> Engine<S> {
    fn founding_key_package(
        &self,
        kp: &KeyPackage,
        ciphersuite: Ciphersuite,
        required_caps: &GroupCapabilities,
        required_role_caps: &GroupCapabilities,
        mandatory_components: &AppComponentSet,
    ) -> Result<(openmls::prelude::KeyPackage, GroupCapabilities), EngineError> {
        let parsed = self.parse_key_package(kp)?;
        if parsed.ciphersuite() != ciphersuite {
            return Err(EngineError::UnsupportedCiphersuite {
                got: u16::from(parsed.ciphersuite()),
                required: u16::from(ciphersuite),
            });
        }
        if kp.protocol_profile != self.new_protocol_profile {
            return Err(EngineError::InvalidAccountIdentityProof(format!(
                "cannot create a {:?} group from a {:?} KeyPackage",
                self.new_protocol_profile, kp.protocol_profile
            )));
        }
        let had = capabilities_of_key_package(&parsed);
        for required in [required_caps, required_role_caps] {
            if !required.missing_from(&had).is_empty() {
                return Err(EngineError::MissingRequiredCapabilities {
                    required: Box::new(required.clone()),
                    had: Box::new(had),
                });
            }
        }
        if !mandatory_components
            .missing_from(&had.app_components)
            .is_empty()
        {
            return Err(EngineError::MissingRequiredCapabilities {
                required: Box::new(GroupCapabilities {
                    app_components: mandatory_components.clone(),
                    ..GroupCapabilities::default()
                }),
                had: Box::new(had),
            });
        }
        Ok((parsed, had))
    }

    /// Refuse a chosen id that this engine cannot found a group under.
    fn ensure_chosen_id_is_usable(&self, options: &CreateGroupOptions) -> Result<(), EngineError> {
        let Some(chosen) = &options.chosen else {
            return Ok(());
        };
        // A legacy create holds its Welcomes with its pending commit, which
        // keeps no delivery deadline (D40).
        if self.new_protocol_profile == ProtocolProfile::Legacy {
            return Err(EngineError::Other(
                "only a current-profile group is created under a chosen id".into(),
            ));
        }
        self.ensure_chosen_group_id_is_free(&chosen.group_id)
    }

    /// The MLS ciphersuite that `options` ask for, if this engine supports it.
    fn founding_ciphersuite(
        &self,
        options: &CreateGroupOptions,
    ) -> Result<Ciphersuite, EngineError> {
        let ciphersuite = match options.ciphersuite {
            Some(id) => crate::engine::validate_configured_ciphersuite(id)?,
            None => self.ciphersuite,
        };
        self.ensure_ciphersuite_supported(ciphersuite)?;
        Ok(ciphersuite)
    }

    fn build_founding_capability_setup(
        &self,
        req: &CreateGroupRequest,
        ciphersuite: Ciphersuite,
        options: &CreateGroupOptions,
    ) -> Result<FoundingCapabilitySetup, EngineError> {
        let crate::key_package::CreationKeyPackageCapabilities {
            required: mut required_caps,
            mandatory_components,
            required_roles: required_role_caps,
            explicit_account_proofs,
        } = self.creation_key_package_capabilities(req)?;
        let mut desired_components = AppComponentSet::from(default_group_components());
        for component_id in &required_caps.app_components.ids {
            desired_components.insert(*component_id);
        }
        let self_proofs = if self.new_protocol_profile == ProtocolProfile::Current {
            self.identity.account_proof_set_for_ciphersuite(ciphersuite)
        } else {
            crate::account_identity_proof::AccountProofSet::default()
        };
        if self.new_protocol_profile == ProtocolProfile::Current {
            desired_components.insert(ACCOUNT_DEVICES_COMPONENT_ID);
            self_proofs.apply_to(&mut desired_components);
        }
        let mut self_supported_components = self.supported_app_components.clone();
        if self.new_protocol_profile == ProtocolProfile::Current {
            self_proofs.apply_to(&mut self_supported_components);
        }
        let self_missing = required_caps
            .app_components
            .missing_from(&self_supported_components);
        if !self_missing.is_empty() {
            let had = GroupCapabilities {
                app_components: self_supported_components.clone(),
                ..GroupCapabilities::default()
            };
            return Err(EngineError::MissingRequiredCapabilities {
                required: Box::new(required_caps),
                had: Box::new(had),
            });
        }
        let optional_ids = AppComponentSet::new(
            options
                .optional_app_components
                .iter()
                .map(|component| component.component_id),
        );
        let self_optional_missing = optional_ids.missing_from(&self_supported_components);
        if !self_optional_missing.is_empty() {
            return Err(EngineError::MissingRequiredCapabilities {
                required: Box::new(GroupCapabilities {
                    app_components: optional_ids,
                    ..GroupCapabilities::default()
                }),
                had: Box::new(GroupCapabilities {
                    app_components: self_supported_components.clone(),
                    ..GroupCapabilities::default()
                }),
            });
        }

        let mut parsed_kps = Vec::with_capacity(req.members.len());
        let mut negotiated_components = desired_components.intersection(&self_supported_components);
        let mut all_carry_v2 = self_proofs.v2;
        let mut all_carry_v3 = self_proofs.v3;
        for kp in &req.members {
            let (parsed, had) = self.founding_key_package(
                kp,
                ciphersuite,
                &required_caps,
                &required_role_caps,
                &mandatory_components,
            )?;
            if self.new_protocol_profile == ProtocolProfile::Current {
                let (_, kp_proofs) =
                    crate::account_identity_proof::validate_leaf_account_identity_proof_details(
                        parsed.leaf_node(),
                        parsed.ciphersuite(),
                    )?;
                all_carry_v2 &= kp_proofs.v2;
                all_carry_v3 &= kp_proofs.v3;
            }
            negotiated_components = negotiated_components.intersection(&had.app_components);
            parsed_kps.push(parsed);
        }
        if self.new_protocol_profile == ProtocolProfile::Current {
            crate::account_identity_proof::AccountProofSet::default()
                .apply_to(&mut negotiated_components);
            let (require_v2, require_v3) =
                match (explicit_account_proofs.v2, explicit_account_proofs.v3) {
                    (true, false) if all_carry_v2 => (true, false),
                    (false, true) if all_carry_v3 => (false, true),
                    (true, true) if all_carry_v2 && all_carry_v3 => (true, true),
                    // Default negotiation (no explicit proof-version override):
                    // require `{0x8011}` without `0x8009` when creator and all invitees
                    // support `0x8011`, falling back to `{0x8009}` otherwise.
                    (false, false) if all_carry_v3 => (false, true),
                    (false, false) if all_carry_v2 => (true, false),
                    (need_v2, need_v3) => {
                        let mut req_proof = AppComponentSet::default();
                        if need_v2 && !all_carry_v2 {
                            req_proof.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
                        }
                        if need_v3 && !all_carry_v3 {
                            req_proof.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
                        }
                        if req_proof.is_empty() {
                            req_proof.insert(if self_proofs.v3 {
                                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID
                            } else {
                                ACCOUNT_IDENTITY_PROOF_COMPONENT_ID
                            });
                        }
                        return Err(EngineError::MissingRequiredCapabilities {
                            required: Box::new(GroupCapabilities {
                                app_components: req_proof,
                                ..GroupCapabilities::default()
                            }),
                            had: Box::new(GroupCapabilities {
                                app_components: negotiated_components,
                                ..GroupCapabilities::default()
                            }),
                        });
                    }
                };
            crate::account_identity_proof::AccountProofSet {
                v2: require_v2,
                v3: require_v3,
            }
            .apply_to(&mut negotiated_components);
        }
        required_caps.app_components = negotiated_components;
        debug_assert!(
            mandatory_components
                .missing_from(&required_caps.app_components)
                .is_empty(),
            "engine-owned components must not be negotiated out of a created group"
        );

        let founding_add_links = required_caps
            .app_components
            .contains(DEVICE_ROSTER_COMPONENT_ID)
            && !parsed_kps.is_empty();
        let founding_roster_update = options
            .chosen
            .as_ref()
            .and_then(|chosen| chosen.link.as_ref())
            .and_then(|link| link.roster_update.clone());
        match (founding_add_links, founding_roster_update.as_deref()) {
            (true, Some(update)) if parsed_kps.len() == 1 => {
                crate::link_device::validate_link_roster_update(update)?;
            }
            (true, _) => {
                return Err(EngineError::Other(
                    "a device group's founding Add adds exactly one device and sets its roster entry"
                        .into(),
                ));
            }
            (false, Some(_)) => {
                return Err(EngineError::Other(
                    "a founding roster update needs a device group's founding Add".into(),
                ));
            }
            (false, None) => {}
        }

        let ordinary_member_count = parsed_kps.len();
        let sibling_required_proofs = crate::account_identity_proof::AccountProofSet {
            v2: required_caps
                .app_components
                .contains(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID),
            v3: required_caps
                .app_components
                .contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
        };
        let sibling_candidates = if self.new_protocol_profile == ProtocolProfile::Current
            && required_caps
                .app_components
                .contains(ACCOUNT_DEVICES_COMPONENT_ID)
            && !required_caps
                .app_components
                .contains(DEVICE_ROSTER_COMPONENT_ID)
        {
            let mut candidates = Vec::new();
            for sibling in &options.siblings {
                let Ok(parsed) = self.parse_sibling_key_package(&sibling.key_package) else {
                    continue;
                };
                let had = capabilities_of_key_package(&parsed);
                if sibling.key_package.protocol_profile != self.new_protocol_profile
                    || parsed.ciphersuite() != ciphersuite
                    || !required_caps.missing_from(&had).is_empty()
                    || !required_role_caps.missing_from(&had).is_empty()
                    || !optional_ids.missing_from(&had.app_components).is_empty()
                    || crate::account_identity_proof::validate_leaf_satisfies_group_account_proofs(
                        parsed.leaf_node(),
                        parsed.ciphersuite(),
                        self.new_protocol_profile,
                        sibling_required_proofs,
                        crate::account_identity_proof::ProofScope::Local,
                        "sibling KeyPackage",
                    )
                    .is_err()
                {
                    continue;
                }
                candidates.push((sibling.clone(), parsed));
            }
            candidates
        } else {
            Vec::new()
        };
        let required_caps_ext = extension_from_group_capabilities(&required_caps);

        let leaf_caps = leaf_capabilities(
            &self.registry,
            &self.supported_ciphersuites,
            ciphersuite,
            self.new_protocol_profile,
        );
        debug_assert_eq!(
            self.identity.protocol_profile(),
            self.new_protocol_profile,
            "identity proof material must match the new-state profile"
        );
        let own_tag = if required_caps
            .app_components
            .contains(DEVICE_ROSTER_COMPONENT_ID)
        {
            let own_slot = own_device_slot(self.storage.as_ref(), ciphersuite)
                .ok()
                .flatten();
            let own_key = self.signer_key_pair_for_ciphersuite(ciphersuite)?.public();
            req.app_components
                .iter()
                .find(|component| component.component_id == DEVICE_ROSTER_COMPONENT_ID)
                .and_then(|component| decode_device_roster_v1(&component.data).ok())
                .and_then(|roster| OwnDeviceTag::find(roster, own_slot, ciphersuite, own_key))
        } else {
            self.own_device_tag(&self.storage).ok().flatten()
        };
        let device_tag = own_tag
            .as_ref()
            .map(|own| self.seal_own_device_tag_for_ciphersuite(own, ciphersuite))
            .transpose()?;
        let leaf_instance = self
            .supported_app_components
            .contains(cgka_traits::app_components::LEAF_INSTANCE_COMPONENT_ID)
            .then(|| crate::push_v2::generate_leaf_instance_id(&self.crypto))
            .transpose()?;
        let leaf_extensions = self.identity.leaf_extensions_for_with_options(
            ciphersuite,
            &self.supported_app_components,
            device_tag,
            None,
            leaf_instance,
        )?;

        crate::identity::validate_credential_identity(self.identity.self_id().as_slice())?;
        let creator_pubkey =
            crate::app_components::admin_pubkey_from_member_id(self.identity.self_id())?;
        let mut admin_set: Vec<[u8; 32]> = vec![creator_pubkey];
        for extra in &req.initial_admins {
            crate::identity::validate_credential_identity(extra.as_slice())?;
            let pk = crate::app_components::admin_pubkey_from_member_id(extra)?;
            if !admin_set.contains(&pk) {
                admin_set.push(pk);
            }
        }
        let admin_set_for_coupling = admin_set.clone();

        let app_data_ext = crate::app_components::app_data_dictionary_extension_for_group(
            &required_caps.app_components,
            &crate::app_components::InitialComponentState {
                name: req.name.clone(),
                description: req.description.clone(),
                admins: admin_set,
                app_components: req.app_components.clone(),
                optional_app_components: options.optional_app_components.clone(),
            },
        )?;

        let gc_exts = Extensions::from_vec(vec![
            Extension::RequiredCapabilities(required_caps_ext),
            app_data_ext,
        ])
        .map_err(|e| EngineError::Backend(format!("extensions: {e:?}")))?;

        // Always keep `use_ratchet_tree_extension(true)` enabled on the group
        // config so subsequent inline Welcomes still carry the ratchet tree
        // (`R7`); external-reference Commits toggle `use_ratchet_tree_extension(false)`
        // per Commit only.
        let group_config = MlsGroupCreateConfig::builder()
            .ciphersuite(ciphersuite)
            .capabilities(leaf_caps)
            .with_leaf_node_extensions(leaf_extensions)
            .map_err(|e| EngineError::Backend(format!("leaf extensions: {e:?}")))?
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .max_past_epochs(self.max_past_epochs)
            .with_group_context_extensions(gc_exts)
            .use_ratchet_tree_extension(true)
            .sender_ratchet_configuration(default_sender_ratchet_configuration())
            .build();

        Ok(FoundingCapabilitySetup {
            required_caps,
            mandatory_components,
            required_role_caps,
            parsed_kps,
            sibling_candidates,
            founding_roster_update,
            creator_pubkey,
            admin_set_for_coupling,
            group_config,
            ordinary_member_count,
        })
    }

    /// Decision 9 Option A: check whether every legacy invitee omitted from a
    /// smaller founding Commit (`req` containing only `founding_members` +
    /// creator) satisfies every capability, mandatory component, and required
    /// role the smaller founded group takes on (e.g. `0x800d` `account-devices.v1`).
    /// Returns [`EngineError::MissingRequiredCapabilities`] at create time if
    /// any legacy invitee lacks a requirement, before any group or plan exists.
    pub fn validate_legacy_invitees_for_founded_group(
        &self,
        full_req: &CreateGroupRequest,
        options: &CreateGroupOptions,
        founding_members: &[KeyPackage],
        legacy_members: &[KeyPackage],
    ) -> Result<(), EngineError> {
        let ciphersuite = self.founding_ciphersuite(options)?;
        crate::identity::validate_credential_identity(self.identity.self_id().as_slice())?;
        let creator_pubkey =
            crate::app_components::admin_pubkey_from_member_id(self.identity.self_id())?;

        let mut founding_req = full_req.clone();
        founding_req.members = founding_members.to_vec();
        let mut all_account_keys = BTreeSet::from([creator_pubkey]);
        for kp in founding_members {
            let parsed = self.parse_key_package(kp)?;
            let member_id = member_id_of_key_package(&parsed)?;
            let pk = crate::app_components::admin_pubkey_from_member_id(&member_id)?;
            all_account_keys.insert(pk);
        }
        founding_req.initial_admins.retain(|admin| {
            crate::identity::validate_credential_identity(admin.as_slice()).is_ok()
                && crate::app_components::admin_pubkey_from_member_id(admin)
                    .is_ok_and(|pk| all_account_keys.contains(&pk))
        });
        let setup = self.build_founding_capability_setup(&founding_req, ciphersuite, options)?;
        for kp in legacy_members {
            let (parsed, _) = self.founding_key_package(
                kp,
                ciphersuite,
                &setup.required_caps,
                &setup.required_role_caps,
                &setup.mandatory_components,
            )?;
            let member_id = member_id_of_key_package(&parsed)?;
            let pk = crate::app_components::admin_pubkey_from_member_id(&member_id)?;
            all_account_keys.insert(pk);
        }
        let mut all_admins = Vec::new();
        for extra in &full_req.initial_admins {
            crate::identity::validate_credential_identity(extra.as_slice())?;
            all_admins.push(crate::app_components::admin_pubkey_from_member_id(extra)?);
        }
        crate::app_components::reject_admins_without_member_accounts(
            &all_admins,
            &all_account_keys,
            &GroupId::new(vec![0u8; 16]),
        )?;
        Ok(())
    }

    fn create_initial_mls_group(
        &self,
        storage: &S,
        setup: &FoundingCapabilitySetup,
        ciphersuite: Ciphersuite,
        chosen: Option<&ChosenGroup>,
    ) -> Result<MlsGroup, EngineError> {
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
        let signer = self.signer_for_ciphersuite(ciphersuite)?;
        let credential_with_key = self.credential_with_key_for_ciphersuite(ciphersuite)?;
        let mls_group = match chosen {
            Some(ChosenGroup { group_id, .. }) => MlsGroup::new_with_group_id(
                &provider,
                &signer,
                &setup.group_config,
                openmls::group::GroupId::from_slice(group_id.as_slice()),
                credential_with_key,
            ),
            None => MlsGroup::new(&provider, &signer, &setup.group_config, credential_with_key),
        }
        .map_err(|e| EngineError::Backend(format!("group new: {e:?}")))?;
        crate::app_components::validate_current_profile_group_invariants(&mls_group)?;
        Ok(mls_group)
    }

    /// Implementation of [`Self::create_group_with_options`].
    pub(crate) fn do_create_group(
        &mut self,
        req: CreateGroupRequest,
        options: CreateGroupOptions,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let ciphersuite = self.founding_ciphersuite(&options)?;
        if self.new_protocol_profile == ProtocolProfile::Legacy {
            self.epoch_manager.ensure_pending_space()?;
        }
        self.ensure_chosen_id_is_usable(&options)?;
        let mut setup = self.build_founding_capability_setup(&req, ciphersuite, &options)?;

        let chosen = options.chosen;
        let staged = self.stage_founding_group(&mut setup, ciphersuite, chosen.as_ref(), true)?;
        self.finish_do_create_group(req, setup, staged, chosen, welcome_check)
    }

    fn stage_founding_group(
        &self,
        setup: &mut FoundingCapabilitySetup,
        ciphersuite: Ciphersuite,
        chosen: Option<&ChosenGroup>,
        include_ratchet_tree: bool,
    ) -> Result<StagedFounding<S>, EngineError> {
        if chosen.is_some() {
            let group = self.storage.with_transaction(|storage| {
                self.create_initial_mls_group(storage, setup, ciphersuite, chosen)
            })?;
            self.stage_founding_add(
                self.storage.as_ref(),
                group,
                setup,
                ciphersuite,
                include_ratchet_tree,
            )
        } else {
            self.storage.with_transaction(|storage| {
                let group = self.create_initial_mls_group(storage, setup, ciphersuite, None)?;
                self.stage_founding_add(storage, group, setup, ciphersuite, include_ratchet_tree)
            })
        }
    }

    fn stage_founding_add(
        &self,
        storage: &S,
        mut mls_group: MlsGroup,
        setup: &mut FoundingCapabilitySetup,
        ciphersuite: Ciphersuite,
        include_ratchet_tree: bool,
    ) -> Result<StagedFounding<S>, EngineError> {
        let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
        let group_id = GroupId::new(mls_group.group_id().as_slice().to_vec());
        let new_group_guard = NewGroupCleanupGuard::arm(
            Arc::clone(&self.storage),
            Arc::clone(&self.wall_clock),
            group_id.clone(),
        );
        let mut siblings = Vec::new();
        let mut sibling_plan = None;
        for (sibling, parsed) in std::mem::take(&mut setup.sibling_candidates) {
            siblings.push(sibling);
            match self.checked_sibling_welcome_plan(&mls_group, &siblings) {
                Ok(Ok(plan)) => {
                    sibling_plan = Some(plan);
                    setup.parsed_kps.push(parsed);
                }
                _ => {
                    siblings.pop();
                }
            }
        }

        if !include_ratchet_tree
            && !setup
                .parsed_kps
                .iter()
                .all(crate::ratchet_tree_custody::mls_key_package_supports_ratchet_tree_reference)
        {
            return Err(EngineError::Other(
                "external ratchet tree founding requires 0xf2e1 support from every added member"
                    .into(),
            ));
        }

        let mut projected_member_accounts = std::collections::BTreeSet::new();
        projected_member_accounts.insert(setup.creator_pubkey);
        for parsed in &setup.parsed_kps {
            let member_id = member_id_of_key_package(parsed)?;
            projected_member_accounts.insert(crate::app_components::admin_pubkey_from_member_id(
                &member_id,
            )?);
        }
        crate::app_components::reject_admins_without_member_accounts(
            &setup.admin_set_for_coupling,
            &projected_member_accounts,
            &group_id,
        )?;

        let split_welcome: Option<crate::welcome_split::SplitWelcome> = if setup
            .parsed_kps
            .is_empty()
        {
            None
        } else {
            let welcome_out = match setup.founding_roster_update.as_deref() {
                Some(roster_update) => {
                    let roster_proposal =
                        Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
                            DEVICE_ROSTER_COMPONENT_ID,
                            roster_update.to_vec(),
                        )));
                    let (_commit_out, welcome_out) = self.stage_app_data_commit(
                        &mut mls_group,
                        &provider,
                        crate::update_group_data::AppDataCommit {
                            adds: setup.parsed_kps.clone(),
                            include_ratchet_tree,
                            ..crate::update_group_data::AppDataCommit::exact(
                                vec![roster_proposal],
                                "found_device_group",
                            )
                        },
                    )?;
                    welcome_out.ok_or_else(|| {
                        EngineError::Backend("founding add produced no Welcome".into())
                    })?
                }
                None if include_ratchet_tree => {
                    let signer = self.signer_for_ciphersuite(ciphersuite)?;
                    let (_commit_out, welcome_out, _group_info) = mls_group
                        .add_members(&provider, &signer, &setup.parsed_kps)
                        .map_err(|e| EngineError::Backend(format!("add_members: {e:?}")))?;
                    welcome_out
                }
                None => {
                    let signer = self.signer_for_ciphersuite(ciphersuite)?;
                    let mls_store =
                        <EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::storage(
                            &provider,
                        );
                    let mls_crypto =
                        <EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::crypto(
                            &provider,
                        );
                    let (_commit_out, welcome_opt, _group_info) = mls_group
                        .commit_builder()
                        .propose_adds(setup.parsed_kps.clone())
                        .load_psks(mls_store)
                        .map_err(|e| {
                            EngineError::Backend(format!("founding add_members load_psks: {e:?}"))
                        })?
                        .use_ratchet_tree_extension(false)
                        .build(mls_crypto, &signer, |_| true)
                        .map_err(|e| {
                            EngineError::Backend(format!("founding add_members build: {e:?}"))
                        })?
                        .stage_commit(&provider)
                        .map_err(|e| {
                            EngineError::Backend(format!("founding add_members stage: {e:?}"))
                        })?
                        .into_messages();
                    welcome_opt.ok_or_else(|| {
                        EngineError::Backend("founding add_members produced no Welcome".into())
                    })?
                }
            };
            let staged = mls_group.pending_commit().ok_or_else(|| {
                EngineError::Backend("founding add produced no pending commit".into())
            })?;
            self.validate_own_commit(&mls_group, &group_id, staged)?;
            Some(crate::welcome_split::SplitWelcome::from_mls_message(
                &welcome_out,
            )?)
        };
        Ok(StagedFounding {
            mls_group,
            group_id,
            split_welcome,
            new_group_guard,
            siblings,
            sibling_plan,
        })
    }

    fn build_founding_group_record(
        &self,
        req: &CreateGroupRequest,
        setup: &FoundingCapabilitySetup,
        mls_group: &MlsGroup,
        group_id: &GroupId,
    ) -> Result<Group, EngineError> {
        let projected_members = projected_members_with_pending(mls_group, &setup.parsed_kps)?;
        Ok(Group {
            id: group_id.clone(),
            name: req.name.clone(),
            description: req.description.clone(),
            epoch: EpochId(mls_group.epoch().as_u64()),
            members: projected_members,
            required_capabilities: setup.required_caps.clone(),
            protocol_profile: self.new_protocol_profile,
            removed: false,
            unrecoverable: false,
            disbanded: None,
            join_epoch: EpochId(mls_group.epoch().as_u64()),
            local_copy_install_epoch: EpochId(mls_group.epoch().as_u64()),
            self_removed_sibling_slots: Default::default(),
            local_copy_welcome_created_at: None,
            local_copy_welcome_created_at_is_lower_bound: false,
            device_roster_departures: Vec::new(),
            leaf_incarnations: crate::reinit::init_group_leaf_incarnations(
                mls_group,
                EpochId(mls_group.epoch().as_u64()),
            ),
            reinit_offers: Vec::new(),
            reinitialized: None,
            reinit_origin: None,
        })
    }

    fn build_founding_welcomes(
        mls_group: &MlsGroup,
        group_id: &GroupId,
        parsed_kps: &[openmls::prelude::KeyPackage],
        ordinary_members: &[KeyPackage],
        split_welcome: Option<&crate::welcome_split::SplitWelcome>,
    ) -> Result<Vec<OutboundWelcome>, EngineError> {
        let welcome_relays = welcome_relays_for_group(mls_group)?;
        let mut welcomes = Vec::with_capacity(ordinary_members.len());
        if let Some(split_welcome) = split_welcome {
            for (source_kp, parsed_kp) in ordinary_members.iter().zip(parsed_kps.iter()) {
                let key_package_ref = crate::key_package::key_package_ref(parsed_kp)?;
                welcomes.push(OutboundWelcome {
                    local_id: crate::message_processor::welcome_local_id(
                        group_id.as_slice(),
                        key_package_ref.as_slice(),
                    ),
                    recipient: member_id_of_key_package(parsed_kp)?,
                    payload: EncryptedPayload {
                        ciphertext: split_welcome
                            .for_key_package_ref(key_package_ref.as_slice())?,
                        aad: vec![],
                    },
                    metadata: welcome_metadata_for_key_package(
                        source_kp,
                        parsed_kp,
                        key_package_ref.as_slice(),
                        welcome_relays.as_deref(),
                        false,
                    )?,
                });
            }
        }
        Ok(welcomes)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "commits all prepared founding group state, Welcomes, custody rows, and sibling plan atomically"
    )]
    fn persist_and_commit_current_founding_create(
        &mut self,
        mut mls_group: MlsGroup,
        group_id: GroupId,
        group_record: Group,
        parsed_kps: Vec<openmls::prelude::KeyPackage>,
        ordinary_member_count: usize,
        req_members: &[KeyPackage],
        siblings: Vec<cgka_traits::engine::SiblingKeyPackage>,
        sibling_plan: Option<crate::own_account_devices::SiblingWelcomePlan>,
        split_welcome: Option<&crate::welcome_split::SplitWelcome>,
        welcomes: Vec<OutboundWelcome>,
        founding_generation: [u8; 32],
        chosen: Option<&ChosenGroup>,
        ratchet_tree_pending: Option<PendingRatchetTreeRef>,
        custody_records: &[RatchetTreeInviteCustodyRecord],
        ratchet_tree_reference_for_siblings: Option<RatchetTreeReference>,
        enrolled_at: Timestamp,
        available_until_for_siblings: Option<u64>,
        mut new_group_guard: NewGroupCleanupGuard<S>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let sibling_welcomes = match (&sibling_plan, split_welcome) {
            (Some(plan), Some(split)) => {
                crate::own_account_devices::build_sibling_welcomes_with_ref(
                    plan,
                    &siblings,
                    &parsed_kps[ordinary_member_count..],
                    split,
                    &MessageId::new(group_id.as_slice().to_vec()),
                    ratchet_tree_reference_for_siblings,
                )?
            }
            _ => Vec::new(),
        };
        let unique_local_ids = welcomes
            .iter()
            .map(|welcome| welcome.local_id.as_slice().to_vec())
            .collect::<BTreeSet<_>>();
        if welcomes.len() != ordinary_member_count
            || unique_local_ids.len() != ordinary_member_count
            || sibling_welcomes.len() != siblings.len()
        {
            return Err(EngineError::Backend(
                "founding creation did not produce one distinct Welcome per invitee".into(),
            ));
        }

        let canonical_epoch =
            self.storage
                .with_transaction(|storage| -> Result<EpochId, EngineError> {
                    if mls_group.pending_commit().is_some() {
                        storage.put_group_keeping_roster(&group_record)?;
                        {
                            let staged = mls_group.pending_commit().ok_or_else(|| {
                                EngineError::Backend("founding add lost its pending commit".into())
                            })?;
                            crate::capability_manager::check_added_leaf_profiles(
                                group_record.protocol_profile,
                                staged,
                            )?;
                        }
                        let tx_provider =
                            EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
                        mls_group
                            .merge_pending_commit(&tx_provider)
                            .map_err(|error| {
                                EngineError::Backend(format!("merge founding add: {error:?}"))
                            })?;
                        crate::app_components::validate_current_profile_group_invariants(
                            &mls_group,
                        )?;
                    }

                    let canonical_epoch = EpochId(mls_group.epoch().as_u64());
                    let mut canonical_record = group_record.clone();
                    canonical_record.epoch = canonical_epoch;
                    canonical_record.members = marmot_members(&mls_group);
                    canonical_record.leaf_incarnations =
                        crate::reinit::init_group_leaf_incarnations(&mls_group, canonical_epoch);
                    storage
                        .put_group_with_roster(&canonical_record, &committed_members(&mls_group))?;
                    storage.put_invitation_admission(
                        &group_id,
                        Some(&cgka_traits::group::InvitationAdmission {
                            generation: founding_generation,
                            created_locally: true,
                            via_welcome: None,
                        }),
                    )?;
                    storage.put_group_authored_mutation(&group_id, Some(false))?;
                    persist_new_group_maintenance(storage, &group_id, enrolled_at, None, None)?;
                    crate::roster_tag_keys::record_roster_tag_keys(
                        storage,
                        &group_id,
                        &mls_group,
                        enrolled_at,
                    )?;

                    for ((welcome, parsed_kp), source_kp) in
                        welcomes.iter().zip(&parsed_kps).zip(req_members)
                    {
                        let payload = StoredMessagePayload::UnsealedWelcome {
                            welcome: welcome.clone(),
                            origin: UnsealedWelcomeOrigin::Founding,
                            key_package_ref: Some(
                                crate::key_package::key_package_ref(parsed_kp)?
                                    .as_slice()
                                    .to_vec(),
                            ),
                            deliver_until: Some(
                                chosen
                                    .as_ref()
                                    .and_then(|chosen| chosen.link.as_ref())
                                    .map(|link| link.welcome_deliver_until)
                                    .unwrap_or_else(|| {
                                        crate::welcome_deadline::welcome_deliver_until(
                                            enrolled_at,
                                            parsed_kp.life_time().not_after(),
                                        )
                                    }),
                            ),
                            key_package_event_id: source_kp
                                .source
                                .as_ref()
                                .map(|source| source.event_id.clone()),
                            expiry: None,
                            ratchet_tree_pending,
                        }
                        .encode()
                        .map_err(|error| {
                            EngineError::Serialize(format!("encode founding Welcome: {error:?}"))
                        })?;
                        storage.put_message(&MessageRecord {
                            id: welcome.local_id.clone(),
                            group_id: group_id.clone(),
                            epoch: canonical_epoch,
                            state: MessageState::Sent,
                            payload,
                            deferred_peel: None,
                        })?;
                    }
                    for welcome in &sibling_welcomes {
                        let payload = StoredMessagePayload::outbound_sibling_welcome(
                            welcome.content.clone(),
                            welcome.key_package_ref.clone(),
                            welcome.deliver_until,
                            None,
                            cgka_traits::message::SiblingWelcomeOrigin::CanonicalFounding,
                        )
                        .encode()
                        .map_err(|error| {
                            EngineError::Serialize(format!(
                                "encode founding sibling Welcome: {error:?}"
                            ))
                        })?;
                        storage.put_message(&MessageRecord {
                            id: welcome.id.clone(),
                            group_id: group_id.clone(),
                            epoch: canonical_epoch,
                            state: MessageState::Sent,
                            payload,
                            deferred_peel: None,
                        })?;
                    }
                    storage.put_ratchet_tree_invite_custody(custody_records)?;
                    if !sibling_welcomes.is_empty()
                        && let (Some(pending), Some(until)) =
                            (&ratchet_tree_pending, available_until_for_siblings)
                    {
                        storage.release_ratchet_tree_blob(
                            &pending.blob_sha256,
                            enrolled_at.0,
                            until,
                        )?;
                    }
                    crate::capability_manager::check_key_packages_carry_profile(
                        group_record.protocol_profile,
                        &parsed_kps,
                    )?;
                    crate::capability_manager::check_own_leaf(
                        &mls_group,
                        self.identity.self_id(),
                        mls_group.ciphersuite(),
                    )?;
                    self.retain_current_epoch_snapshot_on_storage(
                        storage,
                        &group_id,
                        canonical_epoch,
                    )?;
                    Ok(canonical_epoch)
                })?;

        new_group_guard.disarm();

        if let Ok(transport_group_id) =
            crate::app_components::transport_group_id_of_group(&mls_group)
        {
            self.index_transport_group_route(transport_group_id, &group_id, canonical_epoch);
        }
        self.epoch_manager
            .set_stable(group_id.clone(), canonical_epoch);
        self.audit_group(
            &group_id,
            crate::audit_helpers::epoch_state_changed_event(
                None,
                "stable",
                canonical_epoch,
                "founding_create",
                None,
                None,
            ),
        );
        self.events_buf
            .push_back(cgka_traits::engine::GroupEvent::GroupCreated {
                group_id: group_id.clone(),
            });
        Ok((group_id, SendResult::FoundingGroupCreated { welcomes }))
    }

    fn founding_generation(&self, group: &MlsGroup) -> Result<[u8; 32], EngineError> {
        match group.pending_commit() {
            Some(staged) => crate::invitation_admission::invitation_generation(
                self.identity.self_id(),
                staged.group_context(),
            ),
            None => self.local_invitation_generation(group),
        }
    }

    fn finish_do_create_group(
        &mut self,
        req: CreateGroupRequest,
        setup: FoundingCapabilitySetup,
        staged: StagedFounding<S>,
        chosen: Option<ChosenGroup>,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let StagedFounding {
            mls_group,
            group_id,
            split_welcome,
            mut new_group_guard,
            siblings,
            mut sibling_plan,
        } = staged;
        let group_record = self.build_founding_group_record(&req, &setup, &mls_group, &group_id)?;
        let welcomes = Self::build_founding_welcomes(
            &mls_group,
            &group_id,
            &setup.parsed_kps,
            &req.members,
            split_welcome.as_ref(),
        )?;
        if let Some(check) = welcome_check
            && let Some(size_class) = check.oversized_welcome(&welcomes)
        {
            return Err(EngineError::EventTooLarge {
                artifact: cgka_traits::OversizedArtifact::Welcome,
                size_class,
            });
        }

        let founding_generation = self.founding_generation(&mls_group)?;
        if let Some(plan) = sibling_plan.as_mut() {
            plan.invitation_generation = Some(founding_generation);
        }

        if self.new_protocol_profile == ProtocolProfile::Current {
            let enrolled_at = self.wall_clock.now();
            return self.persist_and_commit_current_founding_create(
                mls_group,
                group_id,
                group_record,
                setup.parsed_kps,
                setup.ordinary_member_count,
                &req.members,
                siblings,
                sibling_plan,
                split_welcome.as_ref(),
                welcomes,
                founding_generation,
                chosen.as_ref(),
                None,
                &[],
                None,
                enrolled_at,
                None,
                new_group_guard,
            );
        }

        // Legacy profile path.
        crate::capability_manager::check_key_packages_carry_profile(
            group_record.protocol_profile,
            &setup.parsed_kps,
        )?;
        crate::capability_manager::check_own_leaf(
            &mls_group,
            self.identity.self_id(),
            mls_group.ciphersuite(),
        )?;
        let projected_epoch = if split_welcome.is_some() {
            EpochId(1)
        } else {
            EpochId(0)
        };
        let prepared_pending = self.epoch_manager.prepare_pending(
            group_id.clone(),
            EpochId(0),
            projected_epoch,
            crate::epoch_manager::PendingKind::CreateGroup,
            self.current_audit_context.clone(),
        )?;
        self.storage.with_transaction(|storage| {
            storage.put_group_with_roster(&group_record, &committed_members(&mls_group))?;
            if let Ok(transport_group_id) =
                crate::app_components::transport_group_id_of_group(&mls_group)
            {
                let _ = storage.put_transport_group_route(
                    &transport_group_id,
                    &group_id,
                    EpochId(mls_group.epoch().as_u64()),
                );
            }
            for welcome in &welcomes {
                self.persist_unsealed_welcome(
                    StoredMessagePayload::UnsealedWelcome {
                        welcome: welcome.clone(),
                        origin: UnsealedWelcomeOrigin::LegacyCreate,
                        key_package_ref: None,
                        deliver_until: None,
                        key_package_event_id: None,
                        expiry: None,
                        ratchet_tree_pending: None,
                    },
                    &group_id,
                    EpochId(0),
                )?;
            }
            Ok::<_, EngineError>(())
        })?;
        let pending_ref = prepared_pending.pending_ref();
        self.invalidate_deferred_peel_candidate_cache(&group_id);
        self.epoch_manager.commit_pending(prepared_pending, None);
        self.audit_group(
            &group_id,
            crate::audit_helpers::epoch_state_changed_event(
                Some("stable"),
                "pending_publish",
                projected_epoch,
                "begin_pending",
                Some(pending_ref),
                Some(crate::audit_helpers::pending_kind_str(
                    crate::epoch_manager::PendingKind::CreateGroup,
                )),
            ),
        );

        if let Ok(transport_group_id) =
            crate::app_components::transport_group_id_of_group(&mls_group)
        {
            self.transport_group_id_index
                .insert(transport_group_id, group_id.clone());
        }

        new_group_guard.disarm();

        Ok((
            group_id,
            SendResult::GroupCreated {
                welcomes,
                pending: pending_ref,
            },
        ))
    }

    /// Measure the inline founding Welcomes of `req` inside a rolled-back
    /// transaction (zero durable SQLite or OpenMLS writes), returning the
    /// built `OutboundWelcome`s and whether every added member (including any
    /// automatically selected founding siblings) supports `0xF2E1`.
    pub fn measure_founding_inline_welcomes(
        &self,
        req: &CreateGroupRequest,
        options: &CreateGroupOptions,
    ) -> Result<FoundingInlineMeasurement, EngineError> {
        let ciphersuite = self.founding_ciphersuite(options)?;
        self.ensure_chosen_id_is_usable(options)?;
        let mut setup = self.build_founding_capability_setup(req, ciphersuite, options)?;
        let result =
            self.storage
                .with_transaction(|storage| -> Result<(), DryFoundingMeasureExit> {
                    let mls_group = self
                        .create_initial_mls_group(
                            storage,
                            &setup,
                            ciphersuite,
                            options.chosen.as_ref(),
                        )
                        .map_err(DryFoundingMeasureExit::Engine)?;
                    let StagedFounding {
                        mut mls_group,
                        group_id,
                        split_welcome,
                        mut new_group_guard,
                        siblings: selected_siblings,
                        mut sibling_plan,
                    } = self
                        .stage_founding_add(storage, mls_group, &mut setup, ciphersuite, true)
                        .map_err(DryFoundingMeasureExit::Engine)?;
                    new_group_guard.disarm();
                    let welcomes = Self::build_founding_welcomes(
                        &mls_group,
                        &group_id,
                        &setup.parsed_kps,
                        &req.members,
                        split_welcome.as_ref(),
                    )
                    .map_err(DryFoundingMeasureExit::Engine)?;
                    let mut max_sibling_welcome_bytes = 0usize;
                    if let (Some(plan), Some(split)) = (&mut sibling_plan, &split_welcome) {
                        let founding_generation = self
                            .founding_generation(&mls_group)
                            .map_err(DryFoundingMeasureExit::Engine)?;
                        plan.invitation_generation = Some(founding_generation);
                        let built_siblings =
                            crate::own_account_devices::build_sibling_welcomes_with_ref(
                                plan,
                                &selected_siblings,
                                &setup.parsed_kps[setup.ordinary_member_count..],
                                split,
                                &MessageId::new(group_id.as_slice().to_vec()),
                                None,
                            )
                            .map_err(DryFoundingMeasureExit::Engine)?;
                        max_sibling_welcome_bytes = built_siblings
                            .iter()
                            .map(|welcome| welcome.content.len())
                            .max()
                            .unwrap_or(0);
                    }
                    let (ordinary, siblings) =
                        setup.parsed_kps.split_at(setup.ordinary_member_count);
                    use crate::ratchet_tree_custody::mls_key_package_supports_ratchet_tree_reference as supports;
                    let all_ordinary_support_ratchet_tree_ref = ordinary.iter().all(supports);
                    let all_added_support_ratchet_tree_ref =
                        all_ordinary_support_ratchet_tree_ref && siblings.iter().all(supports);
                    let selected_sibling_slots = selected_siblings
                        .iter()
                        .map(|sibling| sibling.slot)
                        .collect();
                    let provider =
                        EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
                    let _ = mls_group.delete(provider.storage());
                    Err(DryFoundingMeasureExit::Measured(
                        FoundingInlineMeasurement {
                            welcomes,
                            all_added_support_ratchet_tree_ref,
                            all_ordinary_support_ratchet_tree_ref,
                            selected_sibling_slots,
                            max_sibling_welcome_bytes,
                        },
                    ))
                });
        match result {
            Err(DryFoundingMeasureExit::Measured(measurement)) => Ok(measurement),
            Err(DryFoundingMeasureExit::Storage(error)) => Err(error.into()),
            Err(DryFoundingMeasureExit::Engine(error)) => Err(error),
            Ok(()) => Err(EngineError::Backend(
                "dry founding measurement exited without measurement".into(),
            )),
        }
    }

    /// Phase 1 of two-phase external-reference founding create (`R5`): stages the
    /// founding Add with `use_ratchet_tree_extension(false)` per Commit and
    /// persists the encrypted Blossom blob (`PendingUpload`), before any
    /// canonical `Group` or `UnsealedWelcome` exists.
    pub fn prepare_founding_create_reference(
        &self,
        req: CreateGroupRequest,
        options: CreateGroupOptions,
    ) -> Result<PreparedFoundingCreate<S>, EngineError> {
        let ciphersuite = self.founding_ciphersuite(&options)?;
        if self.new_protocol_profile != ProtocolProfile::Current {
            return Err(EngineError::Other(
                "external ratchet tree founding requires current protocol profile".into(),
            ));
        }
        if req.members.is_empty() && options.siblings.is_empty() {
            return Err(EngineError::Other(
                "solo founding create produces no Welcome or external ratchet tree".into(),
            ));
        }
        self.ensure_chosen_id_is_usable(&options)?;
        let mut setup = self.build_founding_capability_setup(&req, ciphersuite, &options)?;
        let chosen = options.chosen;
        let StagedFounding {
            mls_group,
            group_id,
            split_welcome: split_welcome_opt,
            new_group_guard,
            siblings: selected_siblings,
            mut sibling_plan,
        } = self.stage_founding_group(&mut setup, ciphersuite, chosen.as_ref(), false)?;
        let split_welcome = split_welcome_opt.ok_or_else(|| {
            EngineError::Backend("external founding create produced no Welcome".into())
        })?;
        let group_record = self.build_founding_group_record(&req, &setup, &mls_group, &group_id)?;
        let welcomes = Self::build_founding_welcomes(
            &mls_group,
            &group_id,
            &setup.parsed_kps,
            &req.members,
            Some(&split_welcome),
        )?;
        let staged = mls_group.pending_commit().ok_or_else(|| {
            EngineError::Backend("external founding create has no pending commit".into())
        })?;
        let founding_generation = crate::invitation_admission::invitation_generation(
            self.identity.self_id(),
            staged.group_context(),
        )?;
        if let Some(plan) = sibling_plan.as_mut() {
            plan.invitation_generation = Some(founding_generation);
        }

        let mut added_leaves = Vec::with_capacity(setup.parsed_kps.len());
        for (idx, parsed) in setup.parsed_kps.iter().enumerate() {
            let member_id = member_id_of_key_package(parsed)?;
            let kp_ref = crate::key_package::key_package_ref(parsed)?;
            let kp_event_id = req
                .members
                .get(idx)
                .and_then(|src| src.source.as_ref())
                .map(|src| src.event_id.clone())
                .unwrap_or_else(|| MessageId::new(kp_ref.as_slice().to_vec()));
            added_leaves.push(crate::ratchet_tree_custody::StagedAddedLeafInput {
                invitee_identity: member_id.as_slice().to_vec(),
                key_package_event_id: kp_event_id,
                leaf_signature_key: parsed.leaf_node().signature_key().as_slice().to_vec(),
                is_own_device: idx >= setup.ordinary_member_count,
            });
        }

        let now = self.wall_clock.now().0;
        let (blob, custody_records) =
            crate::ratchet_tree_custody::build_blob_and_custody_from_staged_commit(
                &self.crypto,
                &mls_group,
                staged,
                crate::ratchet_tree_custody::StagedRatchetTreeCustody {
                    group_id: &group_id,
                    source_epoch: EpochId(0),
                    target_epoch: EpochId(1),
                    origin_commit_id: None,
                    added_leaves: &added_leaves,
                    created_at: now,
                },
            )?;
        let blob_sha256 = blob.blob_sha256;
        self.storage.put_outbound_ratchet_tree_blob(&blob)?;

        Ok(PreparedFoundingCreate {
            mls_group,
            group_id,
            group_record,
            parsed_kps: setup.parsed_kps,
            ordinary_member_count: setup.ordinary_member_count,
            req_members: req.members,
            siblings: selected_siblings,
            sibling_plan,
            welcomes,
            split_welcome,
            founding_generation,
            chosen,
            blob_sha256,
            custody_records,
            new_group_guard,
        })
    }

    /// Phase 2 of two-phase external-reference founding create (`R5`): checks
    /// that an uploaded Blossom locator exists, validates final Welcome sizes
    /// with the `ratchet_tree` tag included (`welcome_check`), atomically writes
    /// the canonical group, `UnsealedWelcome`s (`ratchet_tree_pending`), and
    /// `RatchetTreeInviteCustody` records. If refused before disarm, dropping
    /// `prepared` deletes the OpenMLS state and condemns the Blossom blob.
    pub(crate) fn do_commit_prepared_founding_create(
        &mut self,
        prepared: PreparedFoundingCreate<S>,
        welcome_check: Option<&dyn cgka_traits::WelcomeSizeCheck>,
    ) -> Result<(GroupId, SendResult), EngineError> {
        let blob = self
            .storage
            .get_outbound_ratchet_tree_blob(&prepared.blob_sha256)?
            .ok_or_else(|| {
                EngineError::Other("staged external ratchet_tree blob missing before commit".into())
            })?;
        if blob.state == OutboundRatchetTreeBlobState::Condemned || blob.locators.is_empty() {
            return Err(EngineError::Other(
                "external ratchet_tree blob has no uploaded Blossom locator".into(),
            ));
        }
        let enrolled_at = self.wall_clock.now();
        let preview_until = enrolled_at
            .0
            .saturating_add(self.ratchet_tree_custody_policy.retention_secs);
        let preview_ref = blob
            .to_reference(preview_until)
            .map_err(|error| EngineError::Backend(error.into()))?;

        if let Some(check) = welcome_check {
            let checked_welcomes: Vec<OutboundWelcome> = prepared
                .welcomes
                .iter()
                .cloned()
                .map(|mut welcome| {
                    if let Some(metadata) = welcome.metadata.as_mut() {
                        metadata.ratchet_tree_reference = Some(preview_ref.clone());
                    } else {
                        welcome.metadata = Some(WelcomeMetadata {
                            relays: Vec::new(),
                            key_package_event_id: MessageId::new(Vec::new()),
                            key_package_ref: None,
                            ratchet_tree_reference: Some(preview_ref.clone()),
                            pq_wrap: None,
                        });
                    }
                    welcome
                })
                .collect();
            if let Some(size_class) = check.oversized_welcome(&checked_welcomes) {
                return Err(EngineError::EventTooLarge {
                    artifact: cgka_traits::OversizedArtifact::Welcome,
                    size_class,
                });
            }
        }

        let sibling_ref = (!prepared.siblings.is_empty()).then_some(preview_ref);
        let available_until_for_siblings = (!prepared.siblings.is_empty()).then_some(preview_until);

        let PreparedFoundingCreate {
            mls_group,
            group_id,
            group_record,
            parsed_kps,
            ordinary_member_count,
            req_members,
            siblings,
            sibling_plan,
            welcomes,
            split_welcome,
            founding_generation,
            chosen,
            blob_sha256: _,
            custody_records,
            new_group_guard,
        } = prepared;

        self.persist_and_commit_current_founding_create(
            mls_group,
            group_id,
            group_record,
            parsed_kps,
            ordinary_member_count,
            &req_members,
            siblings,
            sibling_plan,
            Some(&split_welcome),
            welcomes,
            founding_generation,
            chosen.as_ref(),
            Some(blob.pending_ref()),
            &custody_records,
            sibling_ref,
            enrolled_at,
            available_until_for_siblings,
            new_group_guard,
        )
    }

    /// Explicitly abort a staged external-reference founding create (`R5`/`R8`),
    /// condemning any uploaded Blossom blob and cleaning up staged OpenMLS
    /// state without committing a group.
    pub fn abort_prepared_founding_create(
        &self,
        prepared: PreparedFoundingCreate<S>,
        reason: &str,
    ) -> Result<(), EngineError> {
        let now = self.wall_clock.now().0;
        if let Some(blob) = self
            .storage
            .get_outbound_ratchet_tree_blob(&prepared.blob_sha256)?
            && blob.state != OutboundRatchetTreeBlobState::Condemned
        {
            self.storage
                .condemn_ratchet_tree_blob(&blob.blob_sha256, reason, true, now)?;
        }
        drop(prepared);
        Ok(())
    }

    /// Filter stored metadata before reading MLS state for consent tokens.
    pub fn pending_group_rejoins_for(
        &self,
        group_id: Option<&GroupId>,
    ) -> Result<Vec<PendingWelcome>, EngineError> {
        let mut stored = self.stored_rejoin_welcomes()?;
        if let Some(group_id) = group_id {
            stored.retain(|candidate| &candidate.group_id == group_id);
        }
        Ok(self.rejoin_offers(stored).offers)
    }

    /// Every stored Welcome that offers a re-join, without its consent
    /// token: one read for callers that hand groups' candidates to
    /// [`Self::rejoin_offers`] one group at a time.
    pub fn stored_rejoin_welcomes(&self) -> Result<Vec<PendingWelcome>, EngineError> {
        let mut stored = self.storage.list_welcomes()?;
        stored.retain(|candidate| candidate.rejoin.is_some());
        Ok(stored)
    }

    /// The offers among `candidates` (from [`Self::stored_rejoin_welcomes`])
    /// whose group's MLS state loads, each with its consent token.
    ///
    /// A candidate whose group has no MLS state, or whose rewind restore
    /// failed, is left out on a fact the group's change generation holds. One
    /// whose load failed on anything else is left out too, so one damaged
    /// group's offer hides no healthy group's offer and blocks no ingress, but
    /// `every_offer_read` is then false: that failure can clear with no write.
    pub fn rejoin_offers(&self, candidates: Vec<PendingWelcome>) -> RejoinOffers {
        let mut offers = Vec::with_capacity(candidates.len());
        let mut every_offer_read = true;
        for mut candidate in candidates {
            let Some(rejoin) = &mut candidate.rejoin else {
                continue;
            };
            // The load refuses a group whose rewind restore failed (mdk#3272):
            // its token would offer the anchor branch for consent, so its
            // offer waits for the next open. Every other quarantine keeps
            // genuine local state, and a re-join repairs it.
            let loaded = self.load_mls_group_in(self.storage.mls_storage(), &candidate.group_id);
            let group = match loaded {
                Ok(Some(group)) => group,
                Ok(None) | Err(EngineError::UnknownGroup(_)) => continue,
                Err(_) => {
                    // Hydration owns quarantine and repair.
                    every_offer_read = false;
                    tracing::debug!(target: "cgka_engine::group_lifecycle",
                        method = "rejoin_offers", "skipping an unreadable group");
                    continue;
                }
            };
            let live_token = Sha256::digest(group.epoch_authenticator().as_slice()).to_vec();
            if let Ok(welcome) =
                serde_json::from_slice::<TransportMessage>(&candidate.welcome_bytes)
                && welcome.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE
            {
                let Ok(offer) =
                    crate::sibling_recovery::StoredSiblingRecoveryOffer::decode(&welcome.payload)
                else {
                    continue;
                };
                let carrier_active = match self.stored_sibling_recovery_offer_carrier_active(&offer)
                {
                    Ok(active) => active,
                    Err(_) => {
                        every_offer_read = false;
                        tracing::debug!(
                            target: "cgka_engine::group_lifecycle",
                            method = "rejoin_offers",
                            "skipping sibling recovery offer after carrier disposition read failure"
                        );
                        continue;
                    }
                };
                let wrapper_withdrawn =
                    match self.storage.has_ingress_dedup_marker(&candidate.message_id) {
                        Ok(withdrawn) => withdrawn,
                        Err(_) => {
                            every_offer_read = false;
                            tracing::debug!(
                                target: "cgka_engine::group_lifecycle",
                                method = "rejoin_offers",
                                "skipping sibling recovery offer after dedup marker read failure"
                            );
                            continue;
                        }
                    };
                if !carrier_active || wrapper_withdrawn {
                    continue;
                }
                let now = self.wall_clock.now().0;
                let grant = match self.active_sibling_recovery_grant(&candidate.group_id) {
                    Ok(Some(grant)) => grant,
                    Ok(None) => continue,
                    Err(_) => {
                        every_offer_read = false;
                        tracing::debug!(
                            target: "cgka_engine::group_lifecycle",
                            method = "rejoin_offers",
                            "skipping sibling recovery offer after active-grant storage read failure"
                        );
                        continue;
                    }
                };
                let disband_tombstone = match self.storage.disband_tombstone(&candidate.group_id) {
                    Ok(value) => value,
                    Err(_) => {
                        every_offer_read = false;
                        tracing::debug!(
                            target: "cgka_engine::group_lifecycle",
                            method = "rejoin_offers",
                            "skipping sibling recovery offer after disband-tombstone read failure"
                        );
                        continue;
                    }
                };
                let has_reinit_tombstone = match self.has_reinit_tombstone(&candidate.group_id) {
                    Ok(value) => value,
                    Err(_) => {
                        every_offer_read = false;
                        tracing::debug!(
                            target: "cgka_engine::group_lifecycle",
                            method = "rejoin_offers",
                            "skipping sibling recovery offer after reinit-tombstone read failure"
                        );
                        continue;
                    }
                };
                if offer.group_id != candidate.group_id
                    || offer.request_id != grant.request_id
                    || offer.key_package_ref != grant.key_package_ref
                    || now >= offer.kp_not_after
                    || now >= grant.kp_not_after
                    || offer
                        .ratchet_tree
                        .as_ref()
                        .is_some_and(|rt| now >= rt.available_until)
                    || disband_tombstone.is_some()
                    || self.epoch_manager.is_disbanded(&candidate.group_id)
                    || has_reinit_tombstone
                    || self.epoch_manager.is_reinitialized(&candidate.group_id)
                {
                    continue;
                }
                let record = match self.stored_group_record(&candidate.group_id) {
                    Ok(Some(record)) => record,
                    Ok(None) => continue,
                    Err(_) => {
                        every_offer_read = false;
                        tracing::debug!(
                            target: "cgka_engine::group_lifecycle",
                            method = "rejoin_offers",
                            "skipping sibling recovery offer after stored-group read failure"
                        );
                        continue;
                    }
                };
                if record.disbanded.is_some()
                    || record.reinitialized.is_some()
                    || (record.removed
                        && !grant.covered_by_active_commit
                        && !grant.covered_by_retained_pair)
                {
                    continue;
                }
                rejoin.local_state_token = live_token;
            } else {
                rejoin.local_state_token = live_token;
            }
            offers.push(candidate);
        }
        RejoinOffers {
            offers,
            every_offer_read,
        }
    }

    /// Whether any stored Welcome is a rejoin offer, which maintenance retries
    /// while it lasts (mdk#3265).
    pub fn has_rejoin_offers(&self) -> Result<bool, EngineError> {
        Ok(self
            .storage
            .list_welcomes()?
            .iter()
            .any(|candidate| candidate.rejoin.is_some()))
    }

    /// Whether any stored rejoin offer is currently actionable by
    /// [`Self::rejoin_retry`] without explicit user confirmation: a rejoin
    /// offer whose group is `removed` or `unrecoverable` (and not disbanded)
    /// and either undecodable (to be retired) or not quarantined.
    ///
    /// Manual rejoin offers on healthy live groups await explicit
    /// [`Self::confirm_group_rejoin`] / [`Self::decline_group_rejoin`] and are
    /// skipped by `rejoin_retry`, so they do not keep maintenance owed.
    pub fn has_retryable_rejoin_offers(&self) -> Result<bool, EngineError> {
        for candidate in self.storage.list_welcomes()? {
            if candidate.rejoin.is_none() {
                continue;
            }
            // Stored `kind 479` sibling recovery offers are ONLY created when
            // explicit confirmation is required; never auto-retry them via
            // `rejoin_retry` even if Commit-first set `group.removed = true` or
            // the group became `Unrecoverable`.
            if let Ok(welcome) =
                serde_json::from_slice::<TransportMessage>(&candidate.welcome_bytes)
                && welcome.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE
            {
                continue;
            }
            let group = match self.stored_group_record(&candidate.group_id) {
                Ok(Some(group)) => group,
                Ok(None) | Err(EngineError::UnknownGroup(_)) => continue,
                Err(error) => return Err(error),
            };
            if (!group.removed && !group.unrecoverable) || group.disbanded.is_some() {
                continue;
            }
            if serde_json::from_slice::<TransportMessage>(&candidate.welcome_bytes).is_err()
                || self.quarantined_reason(&candidate.group_id).is_none()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Retry stored offers after trusted removal or Unrecoverable repair.
    /// The caller unseals each eligible offer before asking for the next one.
    pub fn rejoin_retry(&mut self) -> Result<RejoinRetry<'_, S>, EngineError> {
        let candidates = self.storage.list_welcomes()?.into_iter();
        Ok(RejoinRetry {
            engine: self,
            candidates,
        })
    }

    fn prepare_rejoin_after_trusted_removal(
        &mut self,
        candidate: &PendingWelcome,
    ) -> Result<Option<TransportMessage>, EngineError> {
        if candidate.rejoin.is_none() {
            return Ok(None);
        }
        let group = match self.stored_group_record(&candidate.group_id) {
            Ok(Some(group)) => group,
            Ok(None) => return Ok(None),
            Err(_) => {
                tracing::debug!(target: "cgka_engine::group_lifecycle",
                    method = "prepare_rejoin_after_trusted_removal", "skipping an unreadable group");
                return Ok(None);
            }
        };
        if (!group.removed && !group.unrecoverable) || group.disbanded.is_some() {
            return Ok(None);
        }
        let Ok(welcome) = serde_json::from_slice::<TransportMessage>(&candidate.welcome_bytes)
        else {
            self.storage.take_welcome(&candidate.message_id)?;
            tracing::debug!(target: "cgka_engine::group_lifecycle",
                method = "prepare_rejoin_after_trusted_removal", "retired an undecodable offer");
            return Ok(None);
        };
        if welcome.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE {
            return Ok(None);
        }
        if self.ensure_hydrated(&candidate.group_id).is_err()
            || self.quarantined_reason(&candidate.group_id).is_some()
        {
            tracing::debug!(target: "cgka_engine::group_lifecycle",
                method = "prepare_rejoin_after_trusted_removal", "skipping a group awaiting hydration repair");
            return Ok(None);
        }
        if let Err(error) = self.check_welcome_delivery(&welcome) {
            self.finish_failed_rejoin(&candidate.message_id, &error)?;
            return Ok(None);
        }
        Ok(Some(welcome))
    }

    fn cleanup_retired_sibling_recovery_offer_kp(
        storage: &S,
        candidate: Option<PendingWelcome>,
    ) -> Result<(), EngineError> {
        let Some(candidate) = candidate else {
            return Ok(());
        };
        let Ok(welcome) = serde_json::from_slice::<TransportMessage>(&candidate.welcome_bytes)
        else {
            return Ok(());
        };
        if welcome.source.0 != SIBLING_RECOVERY_WELCOME_SOURCE {
            return Ok(());
        }
        let Ok(offer) =
            crate::sibling_recovery::StoredSiblingRecoveryOffer::decode(&welcome.payload)
        else {
            return Ok(());
        };
        if let Some(record) =
            crate::private_key_packages::issued_record(storage, &offer.key_package_ref)?
            && matches!(
                record.kind,
                PrivateKeyPackageKind::SiblingRecovery { ref group_id, .. }
                    if group_id == &offer.group_id
            )
        {
            crate::private_key_packages::delete_issued(storage, &record)?;
        }
        Ok(())
    }

    fn finish_failed_rejoin(
        &self,
        welcome_id: &MessageId,
        error: &EngineError,
    ) -> Result<(), EngineError> {
        if terminal_welcome_error(error) {
            self.storage.with_transaction(|storage| {
                let taken = storage.take_welcome(welcome_id)?;
                if retires_sibling_recovery_offer_kp(error) {
                    Self::cleanup_retired_sibling_recovery_offer_kp(storage, Some(taken))?;
                }
                Ok::<_, EngineError>(())
            })?;
        } else {
            tracing::debug!(target: "cgka_engine::group_lifecycle",
                method = "rejoin_retry", "rejoin remains pending");
        }
        Ok(())
    }

    /// Explicit recipient consent to discard the exact local branch shown by
    /// the offer. Validation and replacement share a transaction; history stays.
    /// `unsealed` is the session's unseal of [`Self::stored_welcome`].
    pub fn confirm_group_rejoin(
        &mut self,
        welcome_id: &MessageId,
        local_state_token: &[u8],
        unsealed: cgka_traits::ingest::PeeledMessage,
    ) -> Result<GroupId, EngineError> {
        self.confirm_group_rejoin_with_ratchet_tree(welcome_id, local_state_token, unsealed, None)
    }

    /// Explicit recipient consent with an optional caller-supplied TLS ratchet
    /// tree for tree-less replacement Welcomes (marmot-protocol/mdk#3516).
    pub fn confirm_group_rejoin_with_ratchet_tree(
        &mut self,
        welcome_id: &MessageId,
        local_state_token: &[u8],
        unsealed: cgka_traits::ingest::PeeledMessage,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<GroupId, EngineError> {
        let candidate = match self.consented_rejoin_offer(welcome_id, local_state_token) {
            Ok(candidate) => candidate,
            Err(EngineError::GroupRecoverySourceMismatch { group_id }) => {
                // Confirmation never bypasses refusal: if a stored sibling
                // recovery offer matched the active grant and hit a refusal
                // condition (expired `kp_not_after`/`available_until`,
                // Disbanded, Reinitialized, unrelated-removed), discard the
                // active grant and its unused private keys.
                if let Ok(Some(offer_row)) = self
                    .storage
                    .list_welcomes()
                    .map(|list| list.into_iter().find(|c| &c.message_id == welcome_id))
                    && let Ok(welcome) =
                        serde_json::from_slice::<TransportMessage>(&offer_row.welcome_bytes)
                    && welcome.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE
                    && let Ok(offer) = crate::sibling_recovery::StoredSiblingRecoveryOffer::decode(
                        &welcome.payload,
                    )
                    && self
                        .active_sibling_recovery_grant(&group_id)
                        .ok()
                        .flatten()
                        .is_some_and(|grant| {
                            grant.request_id == offer.request_id
                                && grant.key_package_ref == offer.key_package_ref
                        })
                {
                    let _ = self.discard_sibling_recovery_grant(&group_id);
                }
                return Err(EngineError::GroupRecoverySourceMismatch { group_id });
            }
            Err(error) => return Err(error),
        };
        self.ensure_hydrated(&candidate.group_id)?;
        // Recheck the live token inside the replacement transaction below.
        let welcome: TransportMessage = serde_json::from_slice(&candidate.welcome_bytes)
            .map_err(|error| EngineError::Serialize(error.to_string()))?;
        if unsealed.id != candidate.message_id {
            return Err(EngineError::InvalidWelcome);
        }
        let route = if welcome.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE {
            let offer =
                crate::sibling_recovery::StoredSiblingRecoveryOffer::decode(&welcome.payload)
                    .map_err(|_| EngineError::InvalidWelcome)?;
            self.stored_sibling_recovery_route(
                offer,
                &candidate.group_id,
                Some(local_state_token),
                Some(&unsealed),
            )?
        } else {
            WelcomeRoute::Delivery
        };
        let content_id = WelcomeContentId::of(&unsealed)?;
        self.join_peeled_welcome_with_consent(
            welcome,
            &unsealed,
            content_id,
            Some((&candidate.group_id, local_state_token)),
            route,
            ratchet_tree,
        )
    }

    /// The sealed delivery of the stored rejoin offer `welcome_id`, for the
    /// session to unseal before [`Self::confirm_group_rejoin`]. It answers only
    /// while `local_state_token` still names the local branch, so a stale
    /// confirmation never reaches the signer.
    pub fn stored_welcome(
        &self,
        welcome_id: &MessageId,
        local_state_token: &[u8],
    ) -> Result<TransportMessage, EngineError> {
        let candidate = self.consented_rejoin_offer(welcome_id, local_state_token)?;
        serde_json::from_slice(&candidate.welcome_bytes)
            .map_err(|error| EngineError::Serialize(error.to_string()))
    }

    /// The stored rejoin offer `welcome_id`, while `local_state_token` names
    /// the local branch it would replace.
    fn consented_rejoin_offer(
        &self,
        welcome_id: &MessageId,
        local_state_token: &[u8],
    ) -> Result<PendingWelcome, EngineError> {
        let candidate = self
            .storage
            .list_welcomes()?
            .into_iter()
            .find(|candidate| &candidate.message_id == welcome_id)
            .ok_or(EngineError::InvalidWelcome)?;
        candidate
            .rejoin
            .as_ref()
            .ok_or(EngineError::InvalidWelcome)?;
        let is_sibling_recovery =
            serde_json::from_slice::<TransportMessage>(&candidate.welcome_bytes)
                .ok()
                .filter(|welcome| welcome.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE);
        if let Some(welcome) = is_sibling_recovery {
            let offer =
                crate::sibling_recovery::StoredSiblingRecoveryOffer::decode(&welcome.payload)
                    .map_err(|_| EngineError::InvalidWelcome)?;
            // A carrier withdrawn by device-group branch selection MUST NOT be
            // confirmed — return `InvalidWelcome` (not
            // `GroupRecoverySourceMismatch`) so `active_grant` and its private
            // KeyPackage stay intact for any valid resend (`marmot#574`).
            if !self.stored_sibling_recovery_offer_carrier_active(&offer)?
                || self.storage.has_ingress_dedup_marker(welcome_id)?
            {
                return Err(EngineError::InvalidWelcome);
            }
            let now = self.wall_clock.now().0;
            let active_grant = self.active_sibling_recovery_grant(&candidate.group_id)?;
            let Some(grant) = active_grant else {
                return Err(EngineError::GroupRecoverySourceMismatch {
                    group_id: candidate.group_id.clone(),
                });
            };
            if offer.group_id != candidate.group_id
                || offer.request_id != grant.request_id
                || offer.key_package_ref != grant.key_package_ref
                || now >= offer.kp_not_after
                || now >= grant.kp_not_after
                || offer
                    .ratchet_tree
                    .as_ref()
                    .is_some_and(|rt| now >= rt.available_until)
                || self
                    .storage
                    .disband_tombstone(&candidate.group_id)?
                    .is_some()
                || self.epoch_manager.is_disbanded(&candidate.group_id)
                || self.has_reinit_tombstone(&candidate.group_id)?
                || self.epoch_manager.is_reinitialized(&candidate.group_id)
            {
                return Err(EngineError::GroupRecoverySourceMismatch {
                    group_id: candidate.group_id.clone(),
                });
            }
            let Some(record) = self.stored_group_record(&candidate.group_id)? else {
                return Err(EngineError::GroupRecoverySourceMismatch {
                    group_id: candidate.group_id.clone(),
                });
            };
            if record.disbanded.is_some()
                || record.reinitialized.is_some()
                || (record.removed
                    && !grant.covered_by_active_commit
                    && !grant.covered_by_retained_pair)
            {
                return Err(EngineError::GroupRecoverySourceMismatch {
                    group_id: candidate.group_id.clone(),
                });
            }
            // Confirmation never bypasses hold (`PendingPublish`/`Merging`/`Recovering`).
            if self
                .epoch_manager
                .state(&candidate.group_id)
                .is_some_and(|state| {
                    matches!(
                        state,
                        cgka_traits::engine_state::EpochState::PendingPublish { .. }
                            | cgka_traits::engine_state::EpochState::Merging { .. }
                            | cgka_traits::engine_state::EpochState::Recovering { .. }
                    )
                })
            {
                return Err(EngineError::GroupRecoveryUnsettled {
                    group_id: candidate.group_id.clone(),
                });
            }
            let group = self.load_mls_group(&candidate.group_id)?;
            if group.pending_commit().is_some() {
                return Err(EngineError::GroupRecoveryUnsettled {
                    group_id: candidate.group_id.clone(),
                });
            }
            if Sha256::digest(group.epoch_authenticator().as_slice()).as_slice()
                != local_state_token
            {
                return Err(rejoin_confirmation_required());
            }
            return Ok(candidate);
        }
        // The load refuses a group whose rewind restore failed: its local
        // branch is a retained anchor's until the next open (mdk#3272), so no
        // token can consent to discarding it. The offer stays stored and is
        // offered again then.
        let group = self.load_mls_group(&candidate.group_id)?;
        if Sha256::digest(group.epoch_authenticator().as_slice()).as_slice() != local_state_token {
            return Err(rejoin_confirmation_required());
        }
        Ok(candidate)
    }

    /// Reject only the selected offer. Redelivery cannot re-open it.
    pub fn decline_group_rejoin(&mut self, welcome_id: &MessageId) -> Result<(), EngineError> {
        let cleared_leave_group = self.storage.with_transaction(|storage| {
            let candidate = storage
                .list_welcomes()?
                .into_iter()
                .find(|offer| &offer.message_id == welcome_id);
            crate::welcome_content::decline_rejoin_offer(storage, welcome_id)?;
            if let Some(ref candidate) = candidate
                && let Ok(welcome) =
                    serde_json::from_slice::<TransportMessage>(&candidate.welcome_bytes)
                && welcome.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE
            {
                let cleared =
                    Self::discard_sibling_recovery_grant_in(storage, &candidate.group_id)?;
                // Also ensure any orphan KP from an offer without an active
                // grant row is cleaned up.
                Self::cleanup_retired_sibling_recovery_offer_kp(storage, Some(candidate.clone()))?;
                return Ok::<_, EngineError>(cleared.then(|| candidate.group_id.clone()));
            }
            Self::cleanup_retired_sibling_recovery_offer_kp(storage, candidate)?;
            Ok(None)
        })?;
        if let Some(group_id) = cleared_leave_group {
            self.leave_requests.remove(&group_id);
            self.leaving_groups.remove(&group_id);
        }
        Ok(())
    }

    /// Retire an expired external-tree rejoin offer without recording a content
    /// or wrapper validity claim (Rules R4/R10).
    pub fn retire_expired_rejoin_offer(
        &mut self,
        welcome_id: &MessageId,
    ) -> Result<(), EngineError> {
        self.storage.with_transaction(|storage| {
            let taken = storage.take_welcome(welcome_id)?;
            Self::cleanup_retired_sibling_recovery_offer_kp(storage, Some(taken))
        })
    }

    /// Permanently reject ONLY the delivery wrapper of a stored external-tree
    /// rejoin offer after reference verification failure (Rule R4), preserving
    /// any reserved sibling recovery KeyPackage so a valid second carrier of
    /// the same MLS Welcome can still join before grant expiry.
    pub fn reject_rejoin_offer_delivery_only(
        &mut self,
        welcome_id: &MessageId,
    ) -> Result<(), EngineError> {
        self.storage.with_transaction(|storage| {
            storage.take_welcome(welcome_id)?;
            storage.put_ingress_dedup_marker(welcome_id)?;
            Ok::<_, EngineError>(())
        })
    }

    /// Real implementation of `CgkaEngine::join_welcome`.
    ///
    /// Flow:
    /// 1. Dedupe against prior ingest of this welcome
    /// 2. Verify the welcome envelope targets this client
    /// 3. Take the caller's unsealed content
    /// 4. Deserialize the inner MLS Welcome
    /// 5. Stage the welcome into an `MlsGroup` (ratchet tree is embedded)
    /// 6. Persist the Marmot `Group` record
    /// 7. Initialize `EpochState::Stable` at the post-welcome epoch
    /// 8. Persist durable duplicate detection state
    /// 9. Emit `GroupEvent::GroupJoined`
    pub(crate) fn do_join_welcome(
        &mut self,
        welcome_msg: TransportMessage,
        (peeled, content_id): (&cgka_traits::ingest::PeeledMessage, WelcomeContentId),
        route: WelcomeRoute,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<GroupId, EngineError> {
        self.check_welcome_delivery(&welcome_msg)?;
        self.join_checked_welcome(welcome_msg, peeled, content_id, route, ratchet_tree)
    }

    fn check_welcome_delivery(&self, welcome_msg: &TransportMessage) -> Result<(), EngineError> {
        // 1. Dedupe. The ingest-path welcome handler already guards with
        // `seen_message_ids`; direct `CgkaEngine::join_welcome` callers
        // skipped that. Without this check, a re-call would re-stage a
        // Welcome on top of an existing group, which is unsafe.
        if self.seen_message_ids.contains(&welcome_msg.id)
            || self.storage.has_ingress_dedup_marker(&welcome_msg.id)?
        {
            return Err(EngineError::WelcomeAlreadyProcessed);
        }
        if let Ok(record) = self.storage.get_message(&welcome_msg.id)
            && matches!(
                record.state,
                cgka_traits::message::MessageState::Processed
                    | cgka_traits::message::MessageState::Failed
                    | cgka_traits::message::MessageState::EpochInvalidated
            )
        {
            return Err(EngineError::WelcomeAlreadyProcessed);
        }

        // 2. Envelope check.
        self.check_welcome_envelope(welcome_msg)
    }

    fn check_welcome_envelope(&self, welcome_msg: &TransportMessage) -> Result<(), EngineError> {
        match &welcome_msg.envelope {
            TransportEnvelope::Welcome { recipient } => {
                if recipient != self.identity.self_id() {
                    return Err(EngineError::Peeler(
                        cgka_traits::error::PeelerError::Malformed(
                            "welcome not addressed to this client".into(),
                        ),
                    ));
                }
            }
            _ => {
                return Err(EngineError::Peeler(
                    cgka_traits::error::PeelerError::Malformed("expected Welcome envelope".into()),
                ));
            }
        }
        Ok(())
    }

    fn join_checked_welcome(
        &mut self,
        welcome_msg: TransportMessage,
        peeled: &cgka_traits::ingest::PeeledMessage,
        content_id: WelcomeContentId,
        route: WelcomeRoute,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<GroupId, EngineError> {
        let welcome_id = welcome_msg.id.clone();
        if content_id.is_settled(self.storage.as_ref())? {
            self.storage.put_ingress_dedup_marker(&welcome_id)?;
            return Err(EngineError::WelcomeAlreadyProcessed);
        }

        let result =
            self.do_join_peeled_welcome(welcome_msg, peeled, content_id, route, ratchet_tree);
        if let Err(error) = &result
            && terminal_welcome_error(error)
        {
            // A refusal settles this delivery, never the Welcome: another
            // delivery of the same bytes is judged afresh (`welcome_content`).
            self.storage.put_ingress_dedup_marker(&welcome_id)?;
        }
        result
    }

    pub(crate) fn do_join_peeled_welcome(
        &mut self,
        welcome_msg: TransportMessage,
        peeled: &cgka_traits::ingest::PeeledMessage,
        content_id: WelcomeContentId,
        route: WelcomeRoute,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<GroupId, EngineError> {
        self.join_peeled_welcome_with_consent(
            welcome_msg,
            peeled,
            content_id,
            None,
            route,
            ratchet_tree,
        )
    }

    /// Perform non-consuming pre-fetch Welcome inspection under Rules R1, R9,
    /// and R11 using a read-only storage snapshot and throwaway memory KeyPackage
    /// store so zero SQLite writes or KeyPackage deletions happen before the
    /// external ratchet tree blob is fetched and verified.
    pub fn inspect_welcome_for_ratchet_tree_fetch(
        &self,
        welcome_msg: &TransportMessage,
        peeled: &cgka_traits::ingest::PeeledMessage,
    ) -> Result<RatchetTreeFetchInspection, EngineError> {
        self.inspect_welcome_route_for_ratchet_tree_fetch(
            welcome_msg,
            peeled,
            WelcomeRoute::Delivery,
            false,
        )
    }

    fn stored_welcome_group_id(
        &self,
        message_id: &MessageId,
    ) -> Result<Option<GroupId>, EngineError> {
        Ok(self
            .storage
            .list_welcomes()?
            .into_iter()
            .find(|candidate| candidate.message_id == *message_id)
            .map(|candidate| candidate.group_id))
    }

    fn stored_sibling_recovery_route(
        &self,
        offer: crate::sibling_recovery::StoredSiblingRecoveryOffer,
        group_id: &GroupId,
        expected_local_state_token: Option<&[u8]>,
        peeled_to_match: Option<&cgka_traits::ingest::PeeledMessage>,
    ) -> Result<WelcomeRoute, EngineError> {
        let now = self.wall_clock.now().0;
        let Some(active_grant) = self.active_sibling_recovery_grant(group_id)? else {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        };
        if offer.group_id != *group_id
            || offer.request_id != active_grant.request_id
            || offer.key_package_ref != active_grant.key_package_ref
            || now >= offer.kp_not_after
            || now >= active_grant.kp_not_after
            || offer
                .ratchet_tree
                .as_ref()
                .is_some_and(|rt| now >= rt.available_until)
        {
            return Err(EngineError::GroupRecoverySourceMismatch {
                group_id: group_id.clone(),
            });
        }
        if let Some(peeled) = peeled_to_match {
            match &peeled.content {
                cgka_traits::ingest::PeeledContent::Welcome { bytes, .. }
                    if bytes.as_slice() == offer.welcome.as_slice() => {}
                _ => return Err(EngineError::InvalidWelcome),
            }
        }
        let token_arr: Option<[u8; 32]> = expected_local_state_token
            .map(|tok| {
                tok.try_into()
                    .map_err(|_| EngineError::GroupRecoverySourceMismatch {
                        group_id: group_id.clone(),
                    })
            })
            .transpose()?;
        Ok(WelcomeRoute::SiblingRecovery {
            from: offer.coordinator_slot,
            key_package_ref: offer.key_package_ref,
            expected_group_id: offer.group_id,
            expected_coordinator_key_hash: offer.coordinator_key_hash,
            expected_old_device_key_hash: offer.old_device_key_hash,
            expected_local_state_token: token_arr,
            kp_not_after: offer.kp_not_after,
            ratchet_tree_available_until: offer.ratchet_tree.map(|rt| rt.available_until),
            allow_auto_install: false,
            require_local_assurance: false,
            require_epoch_advance_above: None,
        })
    }

    /// Non-consuming pre-fetch inspection for a stored rejoin Welcome offer
    /// whose wrapper delivery is already recorded as seen in `cgka_messages`.
    pub fn inspect_rejoin_welcome_for_ratchet_tree_fetch(
        &self,
        welcome_msg: &TransportMessage,
        peeled: &cgka_traits::ingest::PeeledMessage,
    ) -> Result<RatchetTreeFetchInspection, EngineError> {
        let route = if welcome_msg.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE {
            let Ok(offer) =
                crate::sibling_recovery::StoredSiblingRecoveryOffer::decode(&welcome_msg.payload)
            else {
                return Ok(RatchetTreeFetchInspection::Rejected(
                    EngineError::InvalidWelcome,
                ));
            };
            let Some(group_id) = self.stored_welcome_group_id(&welcome_msg.id)? else {
                return Ok(RatchetTreeFetchInspection::Rejected(
                    EngineError::InvalidWelcome,
                ));
            };
            let live_token = self.load_mls_group(&group_id).ok().map(|group| {
                let tok: [u8; 32] = Sha256::digest(group.epoch_authenticator().as_slice()).into();
                tok
            });
            match self.stored_sibling_recovery_route(
                offer,
                &group_id,
                live_token.as_ref().map(<[u8; 32]>::as_slice),
                None,
            ) {
                Ok(route) => route,
                Err(error) => return Ok(RatchetTreeFetchInspection::Rejected(error)),
            }
        } else {
            WelcomeRoute::Delivery
        };
        self.inspect_welcome_route_for_ratchet_tree_fetch(welcome_msg, peeled, route, true)
    }

    /// Non-consuming pre-fetch inspection for a `SiblingWelcomeV4` received via
    /// the trusted device group (`features/device-group.md#sibling-welcomes`).
    pub fn inspect_sibling_welcome_for_ratchet_tree_fetch(
        &self,
        message_id: &MessageId,
        welcome: &crate::private_key_packages::SiblingWelcome,
        created_at: Option<Timestamp>,
    ) -> Result<RatchetTreeFetchInspection, EngineError> {
        let msg = TransportMessage {
            id: crate::private_key_packages::sibling_welcome_id(message_id),
            payload: welcome.welcome.clone(),
            timestamp: created_at.unwrap_or_default(),
            causal_deps: Vec::new(),
            source: cgka_traits::transport::TransportSource("device-group".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: self.identity.self_id().clone(),
            },
        };
        let peeled = cgka_traits::ingest::PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            sender: Some(self.identity.self_id().clone()),
            content: cgka_traits::ingest::PeeledContent::Welcome {
                bytes: welcome.welcome.clone(),
                created_at,
                key_package_event_id: None,
                key_package_ref: None,
                ratchet_tree_reference: welcome.ratchet_tree.clone(),
                pq_welcome: None,
            },
            origin: msg.clone(),
        };
        if welcome.forwarded.confirmed && welcome.invitation_generation.is_some() {
            return Ok(RatchetTreeFetchInspection::Rejected(
                EngineError::InvalidWelcome,
            ));
        }
        self.inspect_welcome_route_for_ratchet_tree_fetch(
            &msg,
            &peeled,
            WelcomeRoute::Sibling {
                from: welcome.from,
                key_package_ref: welcome.key_package_ref.clone(),
                invitation_generation: welcome.invitation_generation,
                forwarded: welcome.forwarded.clone(),
            },
            false,
        )
    }

    fn parse_welcome<'a>(
        &self,
        peeled: &'a cgka_traits::ingest::PeeledMessage,
        for_tree_fetch: bool,
    ) -> Result<(Welcome, WelcomeClaims<'a>), EngineError> {
        let cgka_traits::ingest::PeeledContent::Welcome {
            bytes: welcome_bytes,
            created_at,
            key_package_event_id,
            key_package_ref,
            ratchet_tree_reference,
            pq_welcome,
        } = &peeled.content
        else {
            return Err(EngineError::Peeler(
                cgka_traits::error::PeelerError::Malformed(
                    "peeled content was not a Welcome".into(),
                ),
            ));
        };
        if (key_package_event_id.is_some() && key_package_ref.is_some())
            || (pq_welcome.is_some()
                && (key_package_event_id.is_some() || key_package_ref.is_some()))
        {
            return Err(EngineError::InvalidWelcome);
        }
        if for_tree_fetch
            && ratchet_tree_reference
                .as_ref()
                .is_none_or(|r| r.validate().is_err())
        {
            return Err(EngineError::InvalidWelcome);
        }
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|e| EngineError::Serialize(format!("welcome deserialize: {e:?}")))?;
        let welcome = match msg_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => {
                return Err(EngineError::Serialize(
                    "MLS message did not carry a Welcome".into(),
                ));
            }
        };
        let welcome_ciphersuite = welcome.ciphersuite();
        self.ensure_ciphersuite_supported(welcome_ciphersuite)?;
        // Rule R11: external-tree Welcomes must carry exactly one secret entry.
        if let Some(reference) = ratchet_tree_reference
            && ((!for_tree_fetch && reference.validate().is_err()) || welcome.secrets().len() != 1)
        {
            return Err(EngineError::InvalidWelcome);
        }
        Ok((
            welcome,
            WelcomeClaims {
                bytes: welcome_bytes,
                created_at: *created_at,
                key_package_claim: key_package_event_id.as_ref(),
                key_package_ref_claim: key_package_ref.as_deref(),
                pq_welcome: pq_welcome.as_ref(),
                ratchet_tree_reference: ratchet_tree_reference.as_ref(),
                welcome_digest: Sha256::digest(welcome_bytes).into(),
                welcome_ciphersuite,
            },
        ))
    }

    fn first_held_key_package(
        storage: &S,
        welcome: &Welcome,
    ) -> Result<Option<(KeyPackageRef, KeyPackageBundle)>, EngineError> {
        // Match in the same order OpenMLS uses: the first Welcome
        // KeyPackageRef for which this account-device has a private
        // bundle. Transport tags are deliberately outside this
        // selection; the delivery's KeyPackage claim only decides
        // below whether it is addressed to this device. Point-query
        // per candidate ref — the same lookup
        // `ProcessedWelcome::new_from_welcome` performs internally —
        // rather than enumerating, JSON-decoding, and re-hashing
        // every stored bundle on each join.
        for secret in welcome.secrets() {
            let reference = secret.new_member();
            if let Some(bundle) =
                OpenMlsStorageProvider::key_package(storage.mls_storage(), &reference).map_err(
                    |error| EngineError::Backend(format!("key_package lookup: {error:?}")),
                )?
            {
                return Ok(Some((reference, bundle)));
            }
        }
        Ok(None)
    }

    fn authorize_welcome_key_package_and_route(
        &self,
        storage: &S,
        welcome_id: &MessageId,
        claims: &WelcomeClaims<'_>,
        matched_key_package_ref: Option<Vec<u8>>,
        route: &WelcomeRoute,
    ) -> Result<AuthorizedWelcomeRoute, EngineError> {
        let WelcomeClaims {
            welcome_ciphersuite,
            key_package_claim,
            key_package_ref_claim,
            pq_welcome,
            welcome_digest,
            ..
        } = *claims;
        if pq_welcome.is_some() && !matches!(route, WelcomeRoute::Delivery) {
            return Err(EngineError::InvalidWelcome);
        }
        let consumed_key_package_ref = if let Some(pq) = pq_welcome {
            if !matches!(
                pq.delivery_kind,
                cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED
                    | cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_REINIT
            ) {
                return Err(EngineError::InvalidWelcome);
            }
            match matched_key_package_ref {
                Some(matched_ref) if matched_ref == pq.key_package_ref => matched_ref,
                Some(_) => return Err(EngineError::InvalidWelcome),
                None => {
                    if self.has_accepted_reinit_digest_in(storage, &welcome_digest)? {
                        return Err(EngineError::WelcomeAlreadyProcessed);
                    }
                    let has_local_key = pq.delivery_kind
                        == cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_REINIT
                        && crate::private_key_packages::issued_record(
                            storage,
                            &pq.key_package_ref,
                        )?
                        .is_some();
                    let has_local_wrap = pq.delivery_kind
                        == cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED
                        && storage.welcome_wrap_key(&pq.key_package_ref)?.is_some();
                    if has_local_key || has_local_wrap {
                        return Err(EngineError::MissingWelcomeKeyPackage);
                    }
                    return Err(EngineError::WelcomeNotAddressedToThisDevice);
                }
            }
        } else if let Some(claimed_ref) = key_package_ref_claim {
            match matched_key_package_ref {
                Some(matched_ref) if matched_ref.as_slice() == claimed_ref => matched_ref,
                _ => {
                    // Only scan Reinitialized tombstones on the missing-KeyPackage fallback
                    // path so accepted ReInit Welcomes remain deduplicated without scanning
                    // on normal Welcome joins.
                    if self.has_accepted_reinit_digest_in(storage, &welcome_digest)? {
                        return Err(EngineError::WelcomeAlreadyProcessed);
                    }
                    if crate::private_key_packages::issued_record(storage, claimed_ref)?.is_some() {
                        return Err(EngineError::MissingWelcomeKeyPackage);
                    }
                    return Err(EngineError::WelcomeNotAddressedToThisDevice);
                }
            }
        } else {
            let lifecycle = match (key_package_claim, storage.maintenance_storage()) {
                (Some(_), Some(maintenance)) => {
                    maintenance.key_package_lifecycle(u16::from(welcome_ciphersuite))?
                }
                _ => None,
            };
            match welcome_key_package_of_this_device(
                lifecycle.as_ref(),
                key_package_claim,
                matched_key_package_ref.clone(),
            ) {
                // An offer this device already holds passed this check when
                // it arrived, or was stored before deliveries were checked,
                // when the MLS match alone decided.
                Err(EngineError::WelcomeNotAddressedToThisDevice)
                    if storage
                        .list_welcomes()?
                        .iter()
                        .any(|offer| &offer.message_id == welcome_id) =>
                {
                    match matched_key_package_ref {
                        Some(matched) => matched,
                        None => {
                            if self.has_accepted_reinit_digest_in(storage, &welcome_digest)? {
                                return Err(EngineError::WelcomeAlreadyProcessed);
                            }
                            return Err(EngineError::MissingWelcomeKeyPackage);
                        }
                    }
                }
                Err(
                    err @ (EngineError::MissingWelcomeKeyPackage
                    | EngineError::WelcomeNotAddressedToThisDevice),
                ) => {
                    if self.has_accepted_reinit_digest_in(storage, &welcome_digest)? {
                        return Err(EngineError::WelcomeAlreadyProcessed);
                    }
                    return Err(err);
                }
                decided => decided?,
            }
        };
        let issued =
            crate::private_key_packages::issued_record(storage, &consumed_key_package_ref)?;
        let (sibling_record, reinit_offer_record) = match (route, issued) {
            (WelcomeRoute::Delivery, None) => {
                if key_package_ref_claim.is_some()
                    || pq_welcome.is_some_and(|pq| {
                        pq.delivery_kind != cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED
                    })
                {
                    return Err(EngineError::ReInitPredecessorMismatch);
                }
                (None, None)
            }
            (WelcomeRoute::Delivery, Some(record))
                if matches!(record.kind, PrivateKeyPackageKind::ReInitOffer { .. }) =>
            {
                if key_package_claim.is_some()
                    || pq_welcome.is_some_and(|pq| {
                        pq.delivery_kind != cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_REINIT
                    })
                {
                    return Err(EngineError::ReInitPredecessorMismatch);
                }
                (None, Some(record))
            }
            (WelcomeRoute::Delivery, Some(record))
                if matches!(
                    record.kind,
                    PrivateKeyPackageKind::AccountInboxRecovery { .. }
                ) =>
            {
                if key_package_claim.is_some()
                    || (key_package_ref_claim.is_none() && pq_welcome.is_none())
                    || pq_welcome.is_some_and(|pq| {
                        pq.delivery_kind != cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED
                    })
                {
                    return Err(EngineError::InvalidWelcome);
                }
                (Some(record), None)
            }
            (
                WelcomeRoute::Sibling {
                    from,
                    key_package_ref,
                    ..
                },
                Some(record),
            ) if matches!(record.kind, PrivateKeyPackageKind::Sibling)
                && &record.recipient_slot == from
                && key_package_ref == &consumed_key_package_ref =>
            {
                (Some(record), None)
            }
            (
                WelcomeRoute::SiblingRecovery {
                    from,
                    key_package_ref,
                    expected_group_id,
                    ..
                },
                Some(record),
            ) if matches!(
                record.kind,
                PrivateKeyPackageKind::SiblingRecovery { ref group_id, .. }
                    if group_id == expected_group_id
            ) && &record.recipient_slot == from
                && key_package_ref == &consumed_key_package_ref =>
            {
                (Some(record), None)
            }
            _ => return Err(EngineError::WelcomeNotAddressedToThisDevice),
        };
        Ok(AuthorizedWelcomeRoute {
            consumed_key_package_ref,
            sibling_record,
            reinit_offer_record,
        })
    }

    fn check_pre_join_reset_and_quarantine(
        &self,
        storage: &S,
        group_id: &GroupId,
        consumed_key_package_ref: &[u8],
        welcome_created_at: Option<Timestamp>,
        is_sibling_route: bool,
    ) -> Result<(Option<Timestamp>, Option<Timestamp>), EngineError> {
        if storage.disband_tombstone(group_id)?.is_some()
            || storage.reinit_successor(group_id)?.is_some()
        {
            return Err(EngineError::InvalidWelcome);
        }
        let reset_cutoff = storage.group_local_reset_cutoff(group_id)?;
        let awaited_by_a_link = storage
            .device_group_welcome_expectation(group_id)?
            .is_some_and(|expected| expected.key_package_ref == consumed_key_package_ref);
        let dated_reset = reset_cutoff.filter(|_| !awaited_by_a_link);
        if let Some(cutoff) = dated_reset
            && welcome_created_at.is_none_or(|created_at| created_at <= cutoff)
        {
            return Err(if is_sibling_route {
                EngineError::SiblingWelcomePredatesForget
            } else {
                EngineError::InvalidWelcome
            });
        }
        if self.quarantined_reason(group_id)
            == Some(cgka_traits::engine::GroupHydrationQuarantineReason::RewindRestoreFailed)
        {
            return Err(EngineError::InvalidTransition(
                cgka_traits::engine_state::InvalidTransition {
                    from: "RewindRestoreFailed",
                    to: "JoinWelcome",
                    reason: "a failed rewind restore quarantines the group until the next open",
                },
            ));
        }
        Ok((reset_cutoff, dated_reset))
    }

    fn validate_welcome_required_capabilities(
        &self,
        group_context_exts: &openmls::extensions::Extensions<openmls::group::GroupContext>,
        group_info_app_data: Option<&openmls::extensions::AppDataDictionaryExtension>,
        ciphersuite: Ciphersuite,
        pre_join_unverified_checks: bool,
    ) -> Result<(), EngineError> {
        crate::app_components::reject_never_required_group_context_capabilities(
            group_context_exts,
            "welcome group state",
        )
        .map_err(|error| match error {
            storage_err @ EngineError::Storage(_) => storage_err,
            _ => EngineError::InvalidWelcome,
        })?;
        if pre_join_unverified_checks {
            let protocol_profile =
                crate::account_identity_proof::protocol_profile_of_group_extensions(
                    group_context_exts,
                )?;
            if self.new_protocol_profile == ProtocolProfile::Current
                && protocol_profile != ProtocolProfile::Current
            {
                return Err(EngineError::InvalidWelcome);
            }
            if protocol_profile == ProtocolProfile::Current {
                crate::app_components::validate_current_profile_group_context(
                    group_context_exts,
                    "group state",
                )
                .map_err(|error| match error {
                    storage_err @ EngineError::Storage(_) => storage_err,
                    _ => EngineError::InvalidWelcome,
                })?;
            }
            crate::app_components::validate_app_component_dictionary_extensions(group_context_exts)
                .map_err(|error| match error {
                    storage_err @ EngineError::Storage(_) => storage_err,
                    _ => EngineError::InvalidWelcome,
                })?;
            match crate::app_components::lifecycle_of_group_extensions(group_context_exts) {
                Ok(Some(GroupLifecycleV1::Disbanded)) | Err(_) => {
                    return Err(EngineError::InvalidWelcome);
                }
                Ok(_) => {}
            }
            if crate::app_components::carries_account_devices_data(group_info_app_data)
                && crate::app_components::group_requires_account_devices_extensions(
                    group_context_exts,
                )?
            {
                return Err(EngineError::InvalidWelcome);
            }
            if group_info_app_data.is_some_and(|ext| {
                crate::app_components::CURRENT_PROFILE_ACCOUNT_PROOF_COMPONENTS
                    .iter()
                    .any(|id| ext.dictionary().contains(id))
            }) {
                return Err(EngineError::InvalidWelcome);
            }
        }

        let mut group_required =
            crate::capability_manager::required_capabilities_from_extensions(group_context_exts);
        crate::capability_manager::merge_capabilities(
            &mut group_required,
            &crate::capability_manager::required_role_capabilities_from_extensions(
                group_context_exts,
            ),
        );
        let had = crate::capabilities::self_supported_capabilities(
            &self.registry,
            ciphersuite,
            &self.supported_app_components,
            self.identity.account_proof_set_for_ciphersuite(ciphersuite),
        );
        if !group_required.missing_from(&had).is_empty() {
            return Err(EngineError::MissingRequiredCapabilities {
                required: Box::new(group_required),
                had: Box::new(had),
            });
        }
        Ok(())
    }

    fn validate_welcome_device_group_expectation(
        storage: &S,
        group_id: &GroupId,
        group_context_exts: &openmls::extensions::Extensions<openmls::group::GroupContext>,
        ciphersuite: Ciphersuite,
        consumed_key_package_ref: &[u8],
        welcome_sender_key: Option<&[u8]>,
        at: Timestamp,
    ) -> Result<Option<cgka_traits::storage::DeviceGroupWelcomeExpectation>, EngineError> {
        let roster_required =
            crate::app_components::group_requires_device_roster_extensions(group_context_exts)?;
        let accepted_device_group = match storage.device_group_welcome_expectation(group_id)? {
            Some(expected)
                if roster_required
                    && welcome_sender_key
                        .is_none_or(|sender_key| expected.sender_signature_key == sender_key)
                    && expected.key_package_ref == consumed_key_package_ref
                    && at.0 < expected.expires_at =>
            {
                Some(expected)
            }
            Some(_) => return Err(EngineError::UnexpectedDeviceGroupWelcome),
            None if roster_required => return Err(EngineError::UnexpectedDeviceGroupWelcome),
            None => None,
        };
        // A post-quantum link joins only a group whose rules require the
        // whole link profile, whatever its leaves advertise (marmot#565,
        // "Link profile"). The founder or approver checked it; the new device
        // cannot tell which link this is, so it checks too.
        if accepted_device_group.is_some()
            && crate::provider::is_post_quantum_ciphersuite(ciphersuite)
        {
            let required = crate::app_components::required_app_components_of_group_extensions(
                group_context_exts,
            )?;
            if !required.contains(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                || !required.contains(ACCOUNT_DEVICES_COMPONENT_ID)
            {
                return Err(EngineError::UnexpectedDeviceGroupWelcome);
            }
        }
        if storage
            .device_group_welcome_expectations()?
            .iter()
            .any(|waiting| {
                waiting.group_id != *group_id
                    && waiting.key_package_ref == consumed_key_package_ref
                    && at.0 < waiting.expires_at
            })
        {
            return Err(EngineError::UnexpectedDeviceGroupWelcome);
        }
        Ok(accepted_device_group)
    }

    fn reinit_predecessor(
        &self,
        storage: &S,
        offer: &cgka_traits::storage::IssuedPrivateKeyPackage,
        psk_old_group_id: &GroupId,
        psk_old_epoch: EpochId,
        welcome_digest: [u8; 32],
    ) -> Result<(ReInitTombstone, ReInitInfo), EngineError> {
        if !matches!(
            &offer.kind,
            PrivateKeyPackageKind::ReInitOffer { old_group_id, .. } if old_group_id == psk_old_group_id
        ) {
            return Err(EngineError::ReInitPredecessorMismatch);
        }
        let old_group = match self.live_group_record_in(storage, psk_old_group_id) {
            Ok(group) => group,
            Err(EngineError::Storage(StorageError::NotFound)) => {
                return Err(EngineError::ReInitPredecessorMismatch);
            }
            Err(err) => return Err(err),
        };
        if old_group.disbanded.is_some() || old_group.unrecoverable {
            return Err(EngineError::ReInitPredecessorMismatch);
        }

        let Some(tombstone) = old_group.reinitialized else {
            let old_state = self.epoch_manager.state(psk_old_group_id);
            let maintenance_pending = storage
                .maintenance_storage()
                .and_then(|m| m.group_maintenance(psk_old_group_id).ok().flatten())
                .is_some_and(|st| st.reinit_request.is_some() || !st.reinit_candidates.is_empty());
            let transient_state = maintenance_pending
                || old_state.is_some_and(|state| {
                    !state.is_stable()
                        && !state.is_unrecoverable()
                        && !state.is_disbanded()
                        && !state.is_reinitialized()
                });
            let reinit_source_epoch = psk_old_epoch.0.saturating_sub(1);
            let high_water_tip = crate::openmls_projection::high_water_tip(storage, &old_group)?;
            let in_horizon = high_water_tip.0.saturating_sub(reinit_source_epoch)
                <= self.convergence_policy.convergence.max_rewind_commits;
            return Err(if transient_state || in_horizon {
                EngineError::ReInitDeferred
            } else {
                EngineError::ReInitPredecessorMismatch
            });
        };
        if tombstone
            .accepted_reinit_welcomes
            .iter()
            .any(|w| w.welcome_digest == welcome_digest)
        {
            return Err(EngineError::WelcomeAlreadyProcessed);
        }
        if tombstone.old_group_epoch != psk_old_epoch || tombstone.resumption_psk_erased {
            return Err(EngineError::ReInitPredecessorMismatch);
        }
        let Some(info_blob) = tombstone.openmls_reinit_info.as_ref() else {
            return Err(EngineError::ReInitPredecessorMismatch);
        };
        let reinit_info: ReInitInfo = serde_json::from_slice(info_blob.as_slice())
            .map_err(|_| EngineError::ReInitPredecessorMismatch)?;
        Ok((tombstone, reinit_info))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "welcome inspection carries decoded welcome metadata, key-package claim, and predecessor expectation"
    )]
    fn inspect_processed_welcome_for_ratchet_tree_fetch(
        &self,
        storage: &S,
        processed: &openmls::group::ProcessedWelcome,
        welcome_ciphersuite: Ciphersuite,
        consumed_key_package_ref: Vec<u8>,
        welcome_created_at: Option<Timestamp>,
        sibling_record: Option<&cgka_traits::storage::IssuedPrivateKeyPackage>,
        route: &WelcomeRoute,
        reinit: Option<ReInitWelcomeTarget<'_>>,
        inspect_at: Timestamp,
    ) -> Result<RatchetTreeFetchInspection, EngineError> {
        // Rule R1: reject deliveries that carry both a reference and an inline tree.
        let info = processed.unverified_group_info();
        if info.extensions().ratchet_tree().is_some() {
            return Ok(RatchetTreeFetchInspection::Rejected(
                EngineError::InvalidWelcome,
            ));
        }
        let group_id = GroupId::new(info.group_id().as_slice().to_vec());
        if let WelcomeRoute::SiblingRecovery {
            expected_group_id, ..
        } = route
            && &group_id != expected_group_id
        {
            return Ok(RatchetTreeFetchInspection::Rejected(
                EngineError::GroupRecoverySourceMismatch {
                    group_id: expected_group_id.clone(),
                },
            ));
        }
        if let Some(reinit) = &reinit
            && &group_id != reinit.successor
        {
            return Ok(RatchetTreeFetchInspection::Rejected(
                EngineError::ReInitPredecessorMismatch,
            ));
        }
        let group_info_app_data = info.extensions().app_data_dictionary();
        let group_context_exts = info.group_context().extensions();
        if let Err(error) = self.check_pre_join_reset_and_quarantine(
            storage,
            &group_id,
            &consumed_key_package_ref,
            welcome_created_at,
            sibling_record.is_some(),
        ) {
            return match error {
                err @ (EngineError::Storage(_) | EngineError::InvalidTransition(_)) => Err(err),
                other => Ok(RatchetTreeFetchInspection::Rejected(other)),
            };
        }
        if let Err(error) = self.validate_welcome_required_capabilities(
            group_context_exts,
            group_info_app_data,
            welcome_ciphersuite,
            true,
        ) {
            return match error {
                storage_err @ EngineError::Storage(_) => Err(storage_err),
                other => Ok(RatchetTreeFetchInspection::Rejected(other)),
            };
        }
        if let Err(error) = Self::validate_welcome_device_group_expectation(
            storage,
            &group_id,
            group_context_exts,
            welcome_ciphersuite,
            &consumed_key_package_ref,
            None,
            inspect_at,
        ) {
            return match error {
                storage_err @ EngineError::Storage(_) => Err(storage_err),
                other => Ok(RatchetTreeFetchInspection::Rejected(other)),
            };
        }
        if sibling_record.is_some() && matches!(route, WelcomeRoute::Sibling { .. }) {
            #[expect(
                clippy::disallowed_methods,
                reason = "sibling welcome inspection checks whether a local copy exists even when quarantined"
            )]
            let existing = match storage.get_group(&group_id) {
                Ok(group) => Some(group),
                Err(StorageError::NotFound) => None,
                Err(error) => return Err(EngineError::Storage(error)),
            };
            if let Some(group) = existing {
                let self_is_recorded_member = group
                    .members
                    .iter()
                    .any(|member| &member.id == self.identity.self_id());
                if self_is_recorded_member && !group.unrecoverable {
                    let old = self
                        .load_mls_group_in(storage.mls_storage(), &group_id)?
                        .ok_or_else(|| EngineError::UnknownGroup(group_id.clone()))?;
                    let trusted_removal =
                        old.pending_commit().is_none() && group.removed && !old.is_active();
                    if !trusted_removal {
                        return Ok(RatchetTreeFetchInspection::SiblingHeld { group_id });
                    }
                }
            }
        }
        let unverified_group_profile = crate::app_components::app_component_bytes_of_extensions(
            group_context_exts,
            cgka_traits::app_components::GROUP_PROFILE_COMPONENT_ID,
        )
        .and_then(|bytes| crate::app_components::decode_group_profile(bytes).ok());
        let (unverified_group_name, unverified_group_description) = match unverified_group_profile {
            Some((name, description)) => (
                (!name.is_empty()).then_some(name),
                (!description.is_empty()).then_some(description),
            ),
            None => (None, None),
        };
        let exported = processed
            .export_secret(
                &self.crypto,
                RATCHET_TREE_EXPORTER_LABEL,
                RATCHET_TREE_EXPORTER_CONTEXT,
                32,
            )
            .map_err(|error| {
                EngineError::Backend(format!("ratchet_tree export_secret: {error:?}"))
            })?;
        let tree_key = RatchetTreeBlobKey::try_from_slice(exported.as_slice())?;
        Ok(RatchetTreeFetchInspection::Ready {
            group_id,
            tree_key,
            consumed_key_package_ref,
            reinit_predecessor: reinit.as_ref().map(|reinit| reinit.predecessor.clone()),
            reinit_predecessor_blob_endpoints: reinit
                .map(|reinit| reinit.predecessor_blob_endpoints)
                .unwrap_or_default(),
            unverified_group_name,
            unverified_group_description,
        })
    }

    pub(crate) fn inspect_welcome_route_for_ratchet_tree_fetch(
        &self,
        welcome_msg: &TransportMessage,
        peeled: &cgka_traits::ingest::PeeledMessage,
        route: WelcomeRoute,
        skip_delivery_dedup: bool,
    ) -> Result<RatchetTreeFetchInspection, EngineError> {
        let welcome_id = &welcome_msg.id;
        let content_id = match WelcomeContentId::of(peeled) {
            Ok(id) => id,
            Err(error) => return Ok(RatchetTreeFetchInspection::Rejected(error)),
        };
        let delivery_check = if skip_delivery_dedup {
            self.check_welcome_envelope(welcome_msg)
        } else {
            self.check_welcome_delivery(welcome_msg)
        };
        let already_processed = match delivery_check {
            Ok(()) => content_id.is_settled(self.storage.as_ref())?,
            Err(EngineError::WelcomeAlreadyProcessed) => true,
            Err(error) => return Ok(RatchetTreeFetchInspection::Rejected(error)),
        };
        if already_processed {
            let not_addressed_to_this_device =
                self.joined_welcome_names_another_key_package(Some(&content_id), Some(peeled))?;
            return Ok(RatchetTreeFetchInspection::AlreadyProcessed {
                not_addressed_to_this_device,
            });
        }

        let (welcome, claims) = match self.parse_welcome(peeled, true) {
            Ok(parsed) => parsed,
            Err(error) => return Ok(RatchetTreeFetchInspection::Rejected(error)),
        };
        let welcome_ciphersuite = claims.welcome_ciphersuite;
        let join_config = join_config(self.max_past_epochs);
        let inspect_at = self.wall_clock.now();
        self.storage.with_read_snapshot(|storage| {
            let matched = Self::first_held_key_package(storage, &welcome)?;
            let AuthorizedWelcomeRoute {
                consumed_key_package_ref,
                sibling_record,
                reinit_offer_record,
            } = match self.authorize_welcome_key_package_and_route(
                storage,
                welcome_id,
                &claims,
                matched
                    .as_ref()
                    .map(|(reference, _)| reference.as_slice().to_vec()),
                &route,
            ) {
                Ok(resolved) => resolved,
                Err(EngineError::WelcomeAlreadyProcessed) => {
                    return Ok(RatchetTreeFetchInspection::AlreadyProcessed {
                        not_addressed_to_this_device: false,
                    });
                }
                Err(storage_err @ EngineError::Storage(_)) => return Err(storage_err),
                Err(error) => return Ok(RatchetTreeFetchInspection::Rejected(error)),
            };
            let reset_cutoff_welcome_time =
                claims.reset_time(storage, &consumed_key_package_ref)?;
            let Some((matched_ref, matched_bundle)) = matched else {
                return Ok(RatchetTreeFetchInspection::Rejected(
                    EngineError::MissingWelcomeKeyPackage,
                ));
            };
            let temp_storage = openmls_rust_crypto::MemoryStorage::default();
            OpenMlsStorageProvider::write_key_package(&temp_storage, &matched_ref, &matched_bundle)
                .map_err(|error| {
                    EngineError::Backend(format!("inspect temp key_package write: {error:?}"))
                })?;
            let temp_provider = ReadOnlyWelcomeInspectProvider {
                crypto: &self.crypto,
                storage: &temp_storage,
            };
            let pending = match StagedWelcome::process_resuming_welcome(
                &temp_provider,
                &join_config,
                welcome,
            ) {
                Ok(pending) => pending,
                Err(error) => {
                    return Ok(RatchetTreeFetchInspection::Rejected(
                        classify_openmls_reinit_welcome_error(error),
                    ));
                }
            };
            match pending.required_resumption_secret().cloned() {
                Some(_) if matches!(route, WelcomeRoute::SiblingRecovery { .. }) => Ok(
                    RatchetTreeFetchInspection::Rejected(EngineError::InvalidWelcome),
                ),
                Some(psk) if psk.usage() == ResumptionPskUsage::Branch => Ok(
                    RatchetTreeFetchInspection::Rejected(EngineError::InvalidWelcome),
                ),
                Some(psk) if psk.usage() == ResumptionPskUsage::Reinit => {
                    let Some(offer) = &reinit_offer_record else {
                        return Ok(RatchetTreeFetchInspection::Rejected(
                            EngineError::ReInitPredecessorMismatch,
                        ));
                    };
                    let psk_old_group_id = GroupId::new(psk.psk_group_id().as_slice().to_vec());
                    let (tombstone, reinit_info) = match self.reinit_predecessor(
                        storage,
                        offer,
                        &psk_old_group_id,
                        EpochId(psk.psk_epoch().as_u64()),
                        claims.welcome_digest,
                    ) {
                        Ok(predecessor) => predecessor,
                        Err(EngineError::WelcomeAlreadyProcessed) => {
                            return Ok(RatchetTreeFetchInspection::AlreadyProcessed {
                                not_addressed_to_this_device: false,
                            });
                        }
                        Err(error @ EngineError::ReInitPredecessorMismatch) => {
                            return Ok(RatchetTreeFetchInspection::Rejected(error));
                        }
                        Err(error) => return Err(error),
                    };
                    let join_builder = match pending.build_from_reinit(&temp_provider, reinit_info)
                    {
                        Ok(jb) => jb,
                        Err(error) => {
                            return Ok(RatchetTreeFetchInspection::Rejected(
                                classify_openmls_reinit_welcome_error(error),
                            ));
                        }
                    };
                    let predecessor_blob_endpoints =
                        crate::reinit::reinit_tombstone_encrypted_media_v2_blossom_endpoints(
                            &tombstone,
                        );
                    self.inspect_processed_welcome_for_ratchet_tree_fetch(
                        storage,
                        join_builder.processed_welcome(),
                        welcome_ciphersuite,
                        consumed_key_package_ref,
                        reset_cutoff_welcome_time,
                        None,
                        &route,
                        Some(ReInitWelcomeTarget {
                            predecessor: &psk_old_group_id,
                            successor: &tombstone.new_group_id,
                            predecessor_blob_endpoints,
                        }),
                        inspect_at,
                    )
                }
                _ => {
                    if reinit_offer_record.is_some() {
                        return Ok(RatchetTreeFetchInspection::Rejected(
                            EngineError::ReInitPredecessorMismatch,
                        ));
                    }
                    let processed = match pending.build(&temp_provider) {
                        Ok(processed) => processed,
                        Err(error) => {
                            return Ok(RatchetTreeFetchInspection::Rejected(
                                classify_openmls_welcome_error(error),
                            ));
                        }
                    };
                    self.inspect_processed_welcome_for_ratchet_tree_fetch(
                        storage,
                        &processed,
                        welcome_ciphersuite,
                        consumed_key_package_ref,
                        reset_cutoff_welcome_time,
                        sibling_record.as_ref(),
                        &route,
                        None,
                        inspect_at,
                    )
                }
            }
        })
    }

    /// The token is supplied only by the explicit recipient-confirmation API.
    fn join_peeled_welcome_with_consent(
        &mut self,
        welcome_msg: TransportMessage,
        peeled: &cgka_traits::ingest::PeeledMessage,
        content_id: WelcomeContentId,
        consent: Option<(&GroupId, &[u8])>,
        route: WelcomeRoute,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<GroupId, EngineError> {
        let welcome_id = welcome_msg.id.clone();
        let forwarded = match &route {
            // An inviter that is no valid account key, or is this account, is
            // no other account to show; the confirmation still stands.
            WelcomeRoute::Sibling { forwarded, .. } => cgka_traits::engine::ForwardedInvitation {
                inviter: forwarded.inviter.filter(|inviter| {
                    crate::identity::validate_credential_identity(inviter).is_ok()
                        && inviter.as_slice() != self.identity.self_id().as_slice()
                }),
                confirmed: forwarded.confirmed,
            },
            WelcomeRoute::Delivery | WelcomeRoute::SiblingRecovery { .. } => Default::default(),
        };
        let own_account = self.identity.self_id().clone();
        let (welcome, claims) = self.parse_welcome(peeled, false)?;
        let WelcomeClaims {
            bytes: welcome_bytes,
            created_at: welcome_created_at,
            key_package_claim,
            key_package_ref_claim,
            ratchet_tree_reference,
            pq_welcome,
            welcome_digest,
            ..
        } = claims;

        // 5. Stage + land.
        //
        // Use the two-step OpenMLS welcome API so we can inspect the resumption
        // PSK (RFC 9420 §11.2 two-phase ReInit vs ordinary/rejoin), read the target
        // group id, and clear stale local OpenMLS state BEFORE the join is staged.
        // `StagedWelcome::process_resuming_welcome` consumes the KeyPackage init key
        // material and belongs inside the same transaction as every later write:
        // any rejected, deferred, or backend-failed attempt rolls back the
        // transaction, preserving KeyPackages and private keys.
        let join_config = join_config(self.max_past_epochs);
        let joined_at = self.wall_clock.now();
        let sampled_jitter_ms = self.entropy.sample_inclusive(
            0,
            cgka_traits::maintenance::POST_JOIN_CONTENTION_JITTER_MAX_MS,
        );
        let mut pending_rejoin = None;
        let mut pending_reinit_deferred: Option<PendingWelcome> = None;
        let recovering_groups = self.epoch_manager.recovering_group_ids();
        let guard_groups_cache = self.reinit_guard_groups.clone();
        let result = self.storage.with_transaction(|storage| {
            let provider = EngineOpenMlsProvider::<S>::new(&self.crypto, storage.mls_storage());
            let first_held = Self::first_held_key_package(storage, &welcome)?
                .map(|(reference, _)| reference.as_slice().to_vec());
            let AuthorizedWelcomeRoute {
                consumed_key_package_ref,
                sibling_record,
                reinit_offer_record,
            } = self.authorize_welcome_key_package_and_route(
                storage,
                &welcome_id,
                &claims,
                first_held,
                &route,
            )?;
            let reset_cutoff_welcome_time = claims.reset_time(storage, &consumed_key_package_ref)?;

            let pending = StagedWelcome::process_resuming_welcome(&provider, &join_config, welcome)
                .map_err(classify_openmls_reinit_welcome_error)?;
            let resumption_psk = pending.required_resumption_secret().cloned();

            struct PreparedWelcomeJoin {
                group_id: GroupId,
                mls_group: MlsGroup,
                group_info_app_data: Option<openmls::prelude::AppDataDictionaryExtension>,
                welcome_sender_id: MemberId,
                welcome_sender_key: Vec<u8>,
                admission_context: openmls::prelude::GroupContext,
                reset_cutoff: Option<Timestamp>,
                local_state_is_stale: bool,
                repaired_unrecoverable: bool,
                discarded: Option<Group>,
                confirmation_token: Option<Vec<u8>>,
                reinit_origin: Option<GroupReInitLineage>,
                predecessors_to_settle: Vec<GroupId>,
                is_reinit_epoch1: bool,
                verified_sibling_reinit_edge: Option<GroupReInitLineageEdge>,
            }

            let mut defer = |old_group_id: GroupId,
                             psk_epoch: Option<EpochId>,
                             key_package_not_after| -> Result<_, EngineError> {
                pending_reinit_deferred = Some(PendingWelcome {
                    message_id: welcome_id.clone(),
                    group_id: old_group_id.clone(),
                    welcome_bytes: serde_json::to_vec(&welcome_msg)
                        .map_err(|e| EngineError::Serialize(e.to_string()))?,
                    rejoin: None,
                    reinit_deferred: Some(DeferredReInitWelcome {
                        old_group_id,
                        is_reinit_welcome: psk_epoch.is_some(),
                        psk_epoch,
                        key_package_not_after,
                        unsealed_welcome_bytes: welcome_bytes.to_vec(),
                        created_at: welcome_created_at,
                        sender: peeled.sender.clone(),
                        key_package_event_id: key_package_claim.cloned(),
                        key_package_ref: key_package_ref_claim.map(|r| r.to_vec()),
                        ratchet_tree: ratchet_tree.map(|b| b.to_vec()),
                        pq_welcome: pq_welcome.cloned(),
                    }),
                });
                Err(EngineError::ReInitDeferred)
            };
            let target = |processed: &openmls::group::ProcessedWelcome| {
                let info = processed.unverified_group_info();
                let inline = info.extensions().ratchet_tree().is_some();
                if ratchet_tree_reference.is_some() && inline {
                    return Err(EngineError::InvalidWelcome);
                }
                let tree = resolve_welcome_ratchet_tree(inline, ratchet_tree)?;
                Ok((GroupId::new(info.group_id().as_slice().to_vec()), tree))
            };
            let sender = |staged: &StagedWelcome, dated_reset: bool| {
                let welcome_sender = staged
                    .welcome_sender()
                    .map_err(|_| EngineError::InvalidWelcome)?;
                let welcome_sender_id =
                    crate::identity::validated_member_id_of_leaf(welcome_sender)?;
                // A kind 442 Welcome hides its author from the transport,
                // so the sealer cannot apply the block list; check it here.
                if pq_welcome.is_some()
                    && let Some(checker) = &self.welcome_author_block_checker
                    && checker.is_welcome_author_blocked(&welcome_sender_id)?
                {
                    return Err(EngineError::WelcomeAuthorBlocked);
                }
                let welcome_sender_key = welcome_sender.signature_key().as_slice().to_vec();
                if dated_reset
                    && pq_welcome.is_none()
                    && peeled.sender.as_ref() != Some(&welcome_sender_id)
                {
                    return Err(EngineError::InvalidWelcome);
                }
                Ok((welcome_sender_id, welcome_sender_key))
            };
            let prepared_join = match resumption_psk {
                Some(_) if matches!(route, WelcomeRoute::SiblingRecovery { .. }) => {
                    return Err(EngineError::InvalidWelcome);
                }
                Some(psk) if psk.usage() == ResumptionPskUsage::Branch => {
                    return Err(EngineError::InvalidWelcome);
                }
                Some(psk) if psk.usage() == ResumptionPskUsage::Reinit => {
                    let offer = reinit_offer_record
                        .as_ref()
                        .ok_or(EngineError::ReInitPredecessorMismatch)?;
                    let psk_old_group_id = GroupId::new(psk.psk_group_id().as_slice().to_vec());
                    let psk_old_epoch = EpochId(psk.psk_epoch().as_u64());
                    let (tombstone, reinit_info) = match self.reinit_predecessor(
                        storage,
                        offer,
                        &psk_old_group_id,
                        psk_old_epoch,
                        welcome_digest,
                    ) {
                        Err(EngineError::ReInitDeferred) => {
                            return defer(psk_old_group_id, Some(psk_old_epoch), offer.not_after);
                        }
                        other => other?,
                    };

                    let join_builder = pending
                        .build_from_reinit(&provider, reinit_info)
                        .map_err(classify_openmls_reinit_welcome_error)?;
                    let (group_id, supplied_ratchet_tree) =
                        target(join_builder.processed_welcome())?;
                    if group_id != tombstone.new_group_id {
                        return Err(EngineError::ReInitPredecessorMismatch);
                    }
                    let group_info_app_data = join_builder
                        .processed_welcome()
                        .unverified_group_info()
                        .extensions()
                        .app_data_dictionary()
                        .cloned();
                    let target_exists = self.quarantined_reason(&group_id).is_some()
                        || match self.live_group_record_in(storage, &group_id) {
                            Ok(_) => true,
                            Err(EngineError::Storage(StorageError::NotFound)) => false,
                            Err(err) => return Err(err),
                        };
                    if target_exists
                        || storage.disband_tombstone(&group_id)?.is_some()
                        || storage.reinit_successor(&group_id)?.is_some()
                        || storage.is_group_forgotten(&group_id)?
                    {
                        return Err(EngineError::InvalidWelcome);
                    }
                    let reset_cutoff = storage.group_local_reset_cutoff(&group_id)?;
                    if let Some(cutoff) = reset_cutoff
                        && reset_cutoff_welcome_time
                            .is_none_or(|created_at| created_at <= cutoff)
                    {
                        return Err(EngineError::InvalidWelcome);
                    }
                    let mut jb = join_builder.skip_lifetime_validation().check_members(false);
                    if let Some(rt) = supplied_ratchet_tree {
                        jb = jb.with_ratchet_tree(rt);
                    }
                    let staged = jb.build().map_err(classify_openmls_reinit_welcome_error)?;
                    let (welcome_sender_id, welcome_sender_key) =
                        sender(&staged, reset_cutoff.is_some())?;
                    let admission_context = staged.group_context().clone();
                    let welcome_sender_index = staged.welcome_sender_index();
                    let mls_group = staged
                        .into_group(&provider)
                        .map_err(classify_openmls_reinit_welcome_error)?;
                    if mls_group.epoch().as_u64() != 1
                        || crate::reinit::protocol_version_u16(
                            mls_group.public_group().group_context().protocol_version(),
                        ) != tombstone.new_version
                        || u16::from(mls_group.ciphersuite()) != tombstone.new_ciphersuite
                        || crate::app_components::group_requires_device_roster(&mls_group)?
                    {
                        return Err(EngineError::ReInitPredecessorMismatch);
                    }
                    let actual_exts_tls = mls_group
                        .extensions()
                        .tls_serialize_detached()
                        .map_err(|_| EngineError::ReInitPredecessorMismatch)?;
                    if actual_exts_tls != tombstone.new_extensions_tls {
                        return Err(EngineError::ReInitPredecessorMismatch);
                    }
                    // Extract welcome_sender leaf node from installed tree to verify GroupInfo.signer
                    // and exact 1-to-1 leaf continuity / ReInitLeafProofV1 signatures.
                    let leaves_vec: Vec<_> =
                        crate::app_components::group_tree_leaves(&mls_group).collect();
                    let sender_leaf = leaves_vec
                        .iter()
                        .find(|(idx, leaf)| {
                            *idx == welcome_sender_index
                                && leaf.signature_key().as_slice() == welcome_sender_key.as_slice()
                        })
                        .map(|(_, l)| *l)
                        .ok_or(EngineError::ReInitPredecessorMismatch)?;
                    crate::reinit::verify_staged_reinit_welcome_tree(
                        &self.crypto,
                        &psk_old_group_id,
                        &tombstone,
                        sender_leaf,
                        leaves_vec,
                    )?;

                    PreparedWelcomeJoin {
                        group_id,
                        mls_group,
                        group_info_app_data,
                        welcome_sender_id,
                        welcome_sender_key,
                        admission_context,
                        reset_cutoff,
                        local_state_is_stale: false,
                        repaired_unrecoverable: false,
                        discarded: None,
                        confirmation_token: None,
                        reinit_origin: Some(GroupReInitLineage {
                            old_group_id: psk_old_group_id.clone(),
                            old_group_epoch: tombstone.old_group_epoch,
                            welcome_digest: Some(welcome_digest),
                            epoch1_external_ratchet_tree: None,
                            reinit_welcome_verified: true,
                        }),
                        predecessors_to_settle: vec![psk_old_group_id],
                        is_reinit_epoch1: true,
                        verified_sibling_reinit_edge: None,
                    }
                }
                _ => {
                    if reinit_offer_record.is_some() {
                        return Err(EngineError::ReInitPredecessorMismatch);
                    }
                    let processed = pending
                        .build(&provider)
                        .map_err(classify_openmls_welcome_error)?;
                    let (group_id, supplied_ratchet_tree) = target(&processed)?;
                    if let WelcomeRoute::SiblingRecovery {
                        expected_group_id, ..
                    } = &route
                        && &group_id != expected_group_id
                    {
                        return Err(EngineError::GroupRecoverySourceMismatch {
                            group_id: expected_group_id.clone(),
                        });
                    }
                    let group_info_app_data = processed
                        .unverified_group_info()
                        .extensions()
                        .app_data_dictionary()
                        .cloned();
                    let target_reinitialized = storage.reinit_successor(&group_id)?.is_some()
                        || match self.live_group_record_in(storage, &group_id) {
                            Ok(g) => g.reinitialized.is_some(),
                            Err(
                                EngineError::Storage(StorageError::NotFound)
                                | EngineError::UnknownGroup(_),
                            ) => false,
                            Err(err) => return Err(err),
                        };
                    if target_reinitialized {
                        return Err(EngineError::InvalidWelcome);
                    }
                    let (reset_cutoff, dated_reset) = self.check_pre_join_reset_and_quarantine(
                        storage,
                        &group_id,
                        &consumed_key_package_ref,
                        reset_cutoff_welcome_time,
                        sibling_record.is_some(),
                    )?;

                    let mut confirmation_token = None;
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "a re-join replaces a copy in any quarantine, so it reads the record the gate refuses"
                    )]
                    let discarded = match storage.get_group(&group_id) {
                        Ok(group) => Some(group),
                        Err(StorageError::NotFound) if consent.is_some() => {
                            return Err(rejoin_confirmation_required());
                        }
                        Err(StorageError::NotFound) => None,
                        Err(error) => return Err(EngineError::Storage(error)),
                    };
                    let (local_state_is_stale, repaired_unrecoverable) = match discarded.as_ref() {
                        Some(group) => {
                            if let WelcomeRoute::SiblingRecovery {
                                expected_local_state_token,
                                kp_not_after,
                                ratchet_tree_available_until,
                                allow_auto_install,
                                require_local_assurance,
                                ..
                            } = &route
                            {
                                let now = self.wall_clock.now().0;
                                if now >= *kp_not_after
                                    || ratchet_tree_available_until.is_some_and(|u| now >= u)
                                {
                                    return Err(EngineError::GroupRecoverySourceMismatch {
                                        group_id: group_id.clone(),
                                    });
                                }
                                let old = self
                                    .load_mls_group_in(provider.storage(), &group_id)?
                                    .ok_or_else(|| {
                                        EngineError::UnknownGroup(group_id.clone())
                                    })?;
                                if old.pending_commit().is_some() {
                                    return Err(EngineError::GroupRecoveryUnsettled {
                                        group_id: group_id.clone(),
                                    });
                                }
                                let live_tok: [u8; 32] =
                                    Sha256::digest(old.epoch_authenticator().as_slice()).into();
                                if let Some(expected_tok) = expected_local_state_token
                                    && &live_tok != expected_tok
                                {
                                    return Err(EngineError::GroupRecoverySourceMismatch {
                                        group_id: group_id.clone(),
                                    });
                                }
                                if let Some((expected_group, expected_token)) = consent {
                                    if expected_group != &group_id
                                        || expected_token != live_tok.as_slice()
                                    {
                                        return Err(rejoin_confirmation_required());
                                    }
                                } else if !*allow_auto_install
                                    || (*require_local_assurance
                                        && !crate::sibling_recovery::usable_copy_allows_sibling_recovery_auto_install(
                                            storage,
                                            &group_id,
                                        )?)
                                {
                                    confirmation_token = Some(live_tok.to_vec());
                                }
                                (true, group.unrecoverable)
                            } else {
                                let copy_is_member = crate::identity::local_copy_is_member(
                                    group,
                                    self.identity.self_id(),
                                );
                                let self_is_recorded_member = group
                                    .members
                                    .iter()
                                    .any(|member| &member.id == self.identity.self_id());
                                if self_is_recorded_member && !group.unrecoverable {
                                    let old = self
                                        .load_mls_group_in(provider.storage(), &group_id)?
                                        .ok_or_else(|| {
                                            EngineError::UnknownGroup(group_id.clone())
                                        })?;
                                    if old.pending_commit().is_some() {
                                        return Err(rejoin_confirmation_required());
                                    }
                                    let trusted_removal = group.removed && !old.is_active();
                                    if trusted_removal && consent.is_some() {
                                        return Err(rejoin_confirmation_required());
                                    }
                                    if !trusted_removal {
                                        let token =
                                            Sha256::digest(old.epoch_authenticator().as_slice())
                                                .to_vec();
                                        if let Some((expected_group, expected_token)) = consent {
                                            if expected_group != &group_id
                                                || expected_token != token
                                            {
                                                return Err(rejoin_confirmation_required());
                                            }
                                        } else {
                                            confirmation_token = Some(token);
                                        }
                                    }
                                }
                                if consent.is_some() && (!copy_is_member || group.unrecoverable) {
                                    return Err(rejoin_confirmation_required());
                                }
                                (true, group.unrecoverable)
                            }
                        }
                        None => {
                            if matches!(route, WelcomeRoute::SiblingRecovery { .. }) {
                                return Err(EngineError::GroupRecoverySourceMismatch {
                                    group_id: group_id.clone(),
                                });
                            }
                            (false, false)
                        }
                    };
                    if local_state_is_stale
                        && let Some(state) = self.epoch_manager.state(&group_id)
                        && state.is_resolving_local_publish()
                    {
                        return Err(EngineError::InvalidTransition(
                            cgka_traits::engine_state::InvalidTransition {
                                from: state.name(),
                                to: "JoinWelcome",
                                reason:
                                    "replacement Welcome requires the local publication to resolve",
                            },
                        ));
                    }
                    if local_state_is_stale {
                        self.clear_live_openmls_group_on_storage(storage, &group_id)?;
                    }

                    let mut join_builder = openmls::group::JoinBuilder::new(&provider, processed)
                        .skip_lifetime_validation();
                    if let Some(ratchet_tree) = supplied_ratchet_tree {
                        join_builder = join_builder.with_ratchet_tree(ratchet_tree);
                    }
                    let staged = join_builder
                        .build()
                        .map_err(classify_openmls_welcome_error)?;
                    let (welcome_sender_id, welcome_sender_key) =
                        sender(&staged, dated_reset.is_some())?;
                    let admission_context = staged.group_context().clone();
                    let mls_group = staged
                        .into_group(&provider)
                        .map_err(classify_openmls_welcome_error)?;

                    debug_assert_eq!(
                        group_id,
                        GroupId::new(mls_group.group_id().as_slice().to_vec())
                    );

                    // Enforce `0x8010` non-`ReInit` Welcome guards (Epoch == 1 prohibition,
                    // unjoined ReInitInfo block on external deliveries, settled tombstone
                    // erasure on trusted kind 461 sibling Welcomes).
                    let origin_opt = crate::app_components::reinit_origin_of_extensions(
                        mls_group.extensions(),
                    )
                    .map_err(|_| EngineError::InvalidWelcome)?;
                    if origin_opt.is_some() && mls_group.epoch().as_u64() == 1 {
                        return Err(EngineError::ReInitPredecessorMismatch);
                    }

                    // Gather only candidate ReInit predecessor records (`origin.old_group_id`,
                    // active/un-erased ReInit guard groups, or fallback scan only if unhydrated)
                    // instead of scanning every group record on every normal Welcome join.
                    let existing_groups = self.load_reinit_guard_records_in(
                        storage,
                        origin_opt.as_ref(),
                        guard_groups_cache.as_ref(),
                        &recovering_groups,
                    )?;
                    let mut predecessors_to_settle = Vec::new();
                    let mut verified_sibling_reinit_edge = None;
                    let is_device_group =
                        crate::app_components::group_requires_device_roster_extensions(
                            mls_group.extensions(),
                        )?;
                    match &route {
                        WelcomeRoute::Delivery => {
                            for old in &existing_groups {
                                let matches_origin = origin_opt
                                    .as_ref()
                                    .is_some_and(|o| o.old_group_id == old.id.as_slice());
                                if old.disbanded.is_some() && matches_origin {
                                    return Err(EngineError::ReInitPredecessorMismatch);
                                }
                                if let Some(tomb) = &old.reinitialized
                                    && !tomb.resumption_psk_erased
                                    && tomb.openmls_reinit_info.is_some()
                                    && (tomb.new_group_id == group_id || matches_origin)
                                {
                                    return Err(EngineError::ReInitPredecessorMismatch);
                                }
                            }
                            if let Some(maintenance) = storage.maintenance_storage() {
                                for old in &existing_groups {
                                    let matches_origin = origin_opt
                                        .as_ref()
                                        .is_some_and(|o| o.old_group_id == old.id.as_slice());
                                    if let Some(st) = maintenance.group_maintenance(&old.id)?
                                        && st.reinit_candidates.iter().any(|c| {
                                            c.new_group_id == group_id || matches_origin
                                        })
                                    {
                                        let not_after = joined_at.0.saturating_add(
                                            cgka_traits::app_components::REINIT_MAX_OFFER_LIFETIME_SECS,
                                        );
                                        return defer(old.id.clone(), None, not_after);
                                    }
                                }
                            }
                        }
                        WelcomeRoute::Sibling { .. }
                        | WelcomeRoute::SiblingRecovery { .. } => {
                            for old in &existing_groups {
                                let matches_origin = origin_opt
                                    .as_ref()
                                    .is_some_and(|o| o.old_group_id == old.id.as_slice());
                                if old.disbanded.is_some() && matches_origin {
                                    return Err(EngineError::ReInitPredecessorMismatch);
                                }
                                if let Some(tomb) = &old.reinitialized
                                    && !tomb.resumption_psk_erased
                                    && (tomb.new_group_id == group_id || matches_origin)
                                {
                                    predecessors_to_settle.push(old.id.clone());
                                }
                                if verified_sibling_reinit_edge.is_none()
                                    && !is_device_group
                                    && !old
                                        .required_capabilities
                                        .app_components
                                        .contains(DEVICE_ROSTER_COMPONENT_ID)
                                    && let (Some(origin), Some(tomb)) =
                                        (&origin_opt, &old.reinitialized)
                                    && origin.old_group_id == old.id.as_slice()
                                    && tomb.new_group_id == group_id
                                    && origin.old_group_epoch == tomb.old_group_epoch.0
                                    && u16::from(mls_group.ciphersuite()) == tomb.new_ciphersuite
                                {
                                    verified_sibling_reinit_edge = Some(GroupReInitLineageEdge {
                                        predecessor_group_id: old.id.clone(),
                                        successor_group_id: group_id.clone(),
                                        old_group_epoch: tomb.old_group_epoch,
                                        new_ciphersuite: tomb.new_ciphersuite,
                                        authenticated_at: joined_at,
                                    });
                                }
                            }
                        }
                    }

                    let reinit_origin = origin_opt.map(|o| GroupReInitLineage {
                        old_group_id: GroupId::new(o.old_group_id),
                        old_group_epoch: EpochId(o.old_group_epoch),
                        welcome_digest: Some(welcome_digest),
                        epoch1_external_ratchet_tree: None,
                        reinit_welcome_verified: verified_sibling_reinit_edge.is_some(),
                    });

                    PreparedWelcomeJoin {
                        group_id,
                        mls_group,
                        group_info_app_data,
                        welcome_sender_id,
                        welcome_sender_key,
                        admission_context,
                        reset_cutoff,
                        local_state_is_stale,
                        repaired_unrecoverable,
                        discarded,
                        confirmation_token,
                        reinit_origin,
                        predecessors_to_settle,
                        is_reinit_epoch1: false,
                        verified_sibling_reinit_edge,
                    }
                }
            };

            let PreparedWelcomeJoin {
                group_id,
                mls_group,
                group_info_app_data,
                welcome_sender_id,
                welcome_sender_key,
                admission_context,
                reset_cutoff,
                local_state_is_stale,
                repaired_unrecoverable,
                discarded,
                mut confirmation_token,
                reinit_origin,
                predecessors_to_settle,
                is_reinit_epoch1,
                verified_sibling_reinit_edge,
            } = prepared_join;

            // 5b. Reject the Welcome if any member leaf carries an invalid
            // Marmot credential identity (foundation/identity.md,
            // joining.md:65).
            let protocol_profile = validate_member_credentials_and_account_proofs(
                &mls_group,
                mls_group.ciphersuite(),
            )?;
            if self.new_protocol_profile == ProtocolProfile::Current
                && protocol_profile != ProtocolProfile::Current
            {
                return Err(EngineError::InvalidWelcome);
            }
            crate::app_components::validate_joined_group_invariants(
                &mls_group,
                group_info_app_data.as_ref(),
            )
            .map_err(|_| EngineError::InvalidWelcome)?;

            // Validate every known GroupContext component before any joined
            // state leaves this transaction. Commit ingest validates
            // AppDataUpdate payloads, but a Welcome installs a complete
            // dictionary without traversing that seam.
            crate::app_components::validate_app_component_dictionary(&mls_group).map_err(
                |error| match error {
                    storage @ EngineError::Storage(_) => storage,
                    _ => EngineError::InvalidWelcome,
                },
            )?;

            // 5c. Reject active required capabilities this client cannot apply.
            self.validate_welcome_required_capabilities(
                mls_group.extensions(),
                group_info_app_data.as_ref(),
                mls_group.ciphersuite(),
                false,
            )?;

            // 5d. The authenticated Welcome sender must be an admin, or a
            // device of this account in a state that requires
            // account-devices.
            crate::app_components::require_welcome_author_authority(
                &mls_group,
                &group_id,
                &welcome_sender_id,
                self.identity.self_id(),
            )?;

            // 5e. Every advertised admin must have a current member leaf.
            crate::app_components::reject_admins_without_member_leaf(
                &mls_group,
                &group_id,
                &crate::app_components::admins_of_group(&mls_group)?,
            )
            .map_err(|error| match error {
                storage @ EngineError::Storage(_) => storage,
                _ => EngineError::InvalidWelcome,
            })?;

            // 5f. Enforce device-group expectations and cross-group KeyPackage reservations.
            let accepted_device_group = Self::validate_welcome_device_group_expectation(
                storage,
                &group_id,
                mls_group.extensions(),
                mls_group.ciphersuite(),
                &consumed_key_package_ref,
                Some(&welcome_sender_key),
                joined_at,
            )?;
            if accepted_device_group.is_some() {
                let own_slot = own_device_slot(storage, mls_group.ciphersuite())?;
                let own_key = mls_group
                    .own_leaf_node()
                    .map(|leaf| leaf.signature_key().as_slice().to_vec());
                let bound = crate::app_components::app_component_data_of_group(
                    &mls_group,
                    DEVICE_ROSTER_COMPONENT_ID,
                )
                .and_then(|bytes| decode_device_roster_v1(&bytes).ok())
                .is_some_and(|roster| {
                    roster.devices.iter().any(|(slot, entry)| {
                        entry.announced_key_package.as_deref()
                            == Some(consumed_key_package_ref.as_slice())
                            && own_key.is_some()
                            && entry.tag_signature_key == own_key
                            && own_slot.is_none_or(|own| own == *slot)
                    })
                });
                if !bound {
                    return Err(EngineError::UnexpectedDeviceGroupWelcome);
                }
            }

            if let Some(kp_record) = &sibling_record
                && let PrivateKeyPackageKind::AccountInboxRecovery {
                    group_id: expected_group_id,
                } = &kp_record.kind
                && &group_id != expected_group_id
            {
                return Err(EngineError::GroupRecoverySourceMismatch {
                    group_id: expected_group_id.clone(),
                });
            }

            // 5f-bis. Normative `marmot#574` tentative Welcome validation for
            // `kind 479` sibling recovery (executed inside the rollbackable
            // transaction before mutating state or persisting a rejoin offer):
            // - `GroupInfo`'s signer leaf belongs to this account and hashes to
            //   `grant.coordinator_key_hash`;
            // - joined own `LeafNode` is byte-for-byte identical to the
            //   `LeafNode` in `grant.key_package`;
            // - no other active leaf in the resulting tree has
            //   `SHA-256(LeafNode.signature_key) == grant.old_device_key_hash`.
            if let WelcomeRoute::SiblingRecovery {
                expected_coordinator_key_hash,
                expected_old_device_key_hash,
                ..
            } = &route
            {
                let sender_key_hash: [u8; 32] = Sha256::digest(&welcome_sender_key).into();
                if welcome_sender_id != own_account
                    || sender_key_hash != *expected_coordinator_key_hash
                {
                    return Err(EngineError::GroupRecoverySourceMismatch {
                        group_id: group_id.clone(),
                    });
                }
                let kp_record = sibling_record.as_ref().ok_or(EngineError::InvalidWelcome)?;
                let kp_msg = openmls::prelude::MlsMessageIn::tls_deserialize_exact(
                    &kp_record.key_package,
                )
                .map_err(|_| EngineError::InvalidWelcome)?;
                let openmls::prelude::MlsMessageBodyIn::KeyPackage(kp_in) = kp_msg.extract() else {
                    return Err(EngineError::InvalidWelcome);
                };
                let granted_kp = crate::key_package::validate_key_package_for_retirement(
                    kp_in,
                    &self.crypto,
                )
                .map_err(|_| EngineError::InvalidWelcome)?;
                let expected_leaf_bytes = granted_kp
                    .leaf_node()
                    .tls_serialize_detached()
                    .map_err(|_| EngineError::InvalidWelcome)?;
                let joined_own_leaf = mls_group
                    .own_leaf_node()
                    .ok_or(EngineError::InvalidWelcome)?;
                let joined_leaf_bytes = joined_own_leaf
                    .tls_serialize_detached()
                    .map_err(|_| EngineError::InvalidWelcome)?;
                if joined_leaf_bytes != expected_leaf_bytes {
                    return Err(EngineError::GroupRecoverySourceMismatch {
                        group_id: group_id.clone(),
                    });
                }
                let own_leaf_idx = mls_group.own_leaf_index();
                let other_leaf_retains_old_signer =
                    crate::app_components::group_tree_leaves(&mls_group).any(|(idx, leaf)| {
                        idx != own_leaf_idx
                            && <[u8; 32]>::from(Sha256::digest(leaf.signature_key().as_slice()))
                                == *expected_old_device_key_hash
                    });
                if other_leaf_retains_old_signer {
                    return Err(EngineError::GroupRecoverySourceMismatch {
                        group_id: group_id.clone(),
                    });
                }
                // Automatic usable-copy sibling recovery requires
                // `GroupContext.epoch > probe.epoch`, even on Commit-first
                // delivery; otherwise require fresh explicit confirmation.
                if consent.is_none()
                    && confirmation_token.is_none()
                    && let WelcomeRoute::SiblingRecovery {
                        require_epoch_advance_above: Some(probe_epoch),
                        expected_local_state_token: Some(live_tok),
                        ..
                    } = &route
                    && EpochId(mls_group.epoch().as_u64()) <= *probe_epoch
                {
                    confirmation_token = Some(live_tok.to_vec());
                }
            }

            if let Some(local_state_token) = confirmation_token {
                // D72: ordinary `kind 461` sibling Welcomes are always held on an
                // active usable copy. Only `kind 479` `SiblingRecovery` (matching
                // a self-signed grant) or ordinary deliveries may store a rejoin offer.
                if matches!(route, WelcomeRoute::Sibling { .. }) {
                    return Err(EngineError::SiblingWelcomeHeld { group_id });
                }
                pending_rejoin = Some(PendingWelcome {
                    message_id: welcome_id.clone(),
                    group_id: group_id.clone(),
                    welcome_bytes: serde_json::to_vec(&welcome_msg)
                        .map_err(|error| EngineError::Serialize(error.to_string()))?,
                    rejoin: Some(content_id.rejoin_offer(
                        EpochId(mls_group.epoch().as_u64()),
                        welcome_sender_id.clone(),
                        local_state_token,
                    )),
                    reinit_deferred: None,
                });
                return Err(rejoin_confirmation_required());
            }

            // 6. Make the committed OpenMLS group discoverable through the
            // Marmot record and cache this device's capabilities.
            let mut group_record = Group {
                id: group_id.clone(),
                name: String::new(),
                description: String::new(),
                epoch: EpochId(mls_group.epoch().as_u64()),
                members: marmot_members(&mls_group),
                required_capabilities: crate::capability_manager::required_capabilities_from_group(
                    &mls_group,
                ),
                protocol_profile,
                removed: false,
                unrecoverable: false,
                disbanded: None,
                join_epoch: if is_reinit_epoch1 {
                    EpochId(1)
                } else if local_state_is_stale {
                    EpochId(0)
                } else {
                    EpochId(mls_group.epoch().as_u64())
                },
                local_copy_install_epoch: EpochId(mls_group.epoch().as_u64()),
                self_removed_sibling_slots: if matches!(route, WelcomeRoute::SiblingRecovery { .. })
                {
                    discarded
                        .as_ref()
                        .map(|g| g.self_removed_sibling_slots.clone())
                        .unwrap_or_default()
                } else {
                    Default::default()
                },
                // For `kind 442` PQ Welcomes, store the local wrap key's
                // creation time clamped to `joined_at` as a safe lower bound
                // for offline catch-up floors and rejoin debt retirement, while
                // flagging `local_copy_welcome_created_at_is_lower_bound = true`
                // so UI timestamps do not display the KeyPackage's age.
                local_copy_welcome_created_at: reset_cutoff_welcome_time
                    .map(|created_at| created_at.min(joined_at)),
                local_copy_welcome_created_at_is_lower_bound: pq_welcome.is_some(),
                device_roster_departures: Vec::new(),
                leaf_incarnations: crate::reinit::init_group_leaf_incarnations(
                    &mls_group,
                    EpochId(mls_group.epoch().as_u64()),
                ),
                reinit_offers: Vec::new(),
                reinitialized: None,
                reinit_origin,
            };
            mirror_app_components_into_record(&mls_group, &mut group_record);
            let admission = match &route {
                WelcomeRoute::Delivery => Some(cgka_traits::group::InvitationAdmission {
                    generation: crate::invitation_admission::invitation_generation(
                        self.identity.self_id(),
                        &admission_context,
                    )?,
                    created_locally: false,
                    via_welcome: Some(welcome_id.clone()),
                }),
                WelcomeRoute::Sibling {
                    invitation_generation,
                    ..
                } => invitation_generation.map(|generation| {
                    cgka_traits::group::InvitationAdmission {
                        generation,
                        created_locally: false,
                        via_welcome: Some(welcome_id.clone()),
                    }
                }),
                // `marmot#574`: sibling recovery preserves this device's own
                // retained admission/invitation metadata (never adopting
                // another sibling's generation).
                WelcomeRoute::SiblingRecovery { .. } => storage.invitation_admission(&group_id)?,
            };
            if reset_cutoff.is_some() {
                storage.complete_group_local_reset(&group_id)?;
            }
            storage.put_group_with_roster(&group_record, &committed_members(&mls_group))?;
            // This copy starts its own history here, also where it replaces one
            // that had moved further.
            storage
                .put_high_water_tip_epoch(&group_id, EpochId(mls_group.epoch().as_u64()))?;
            storage.put_other_account_activity_epoch(
                &group_id,
                (welcome_sender_id != own_account).then_some(EpochId(mls_group.epoch().as_u64())),
            )?;
            // Fresh initial join, `Unrecoverable` install, trusted-removal
            // rejoin, or explicit `confirm_group_rejoin` (`consent.is_some()`)
            // resets `authored_group_mutation` to `false`. Automatic usable-copy
            // replacement leaves the flag untouched (and is only reachable when
            // it is already verified `Some(false)`).
            let trusted_removal_rejoin = discarded.as_ref().is_some_and(|g| g.removed);
            if !local_state_is_stale
                || repaired_unrecoverable
                || consent.is_some()
                || trusted_removal_rejoin
            {
                storage.put_group_authored_mutation(&group_id, Some(false))?;
            }
            let mut recorded_reinit_predecessor = None;
            if is_reinit_epoch1
                && !crate::app_components::group_requires_device_roster_extensions(
                    mls_group.extensions(),
                )?
                && let Some(origin) = &group_record.reinit_origin
            {
                storage.record_group_reinit_lineage(&GroupReInitLineageEdge {
                    predecessor_group_id: origin.old_group_id.clone(),
                    successor_group_id: group_id.clone(),
                    old_group_epoch: origin.old_group_epoch,
                    new_ciphersuite: u16::from(mls_group.ciphersuite()),
                    authenticated_at: joined_at,
                })?;
                recorded_reinit_predecessor = Some(origin.old_group_id.clone());
            } else if let Some(edge) = &verified_sibling_reinit_edge {
                storage.record_group_reinit_lineage(edge)?;
                recorded_reinit_predecessor = Some(edge.predecessor_group_id.clone());
            }
            storage.put_invitation_admission(&group_id, admission.as_ref())?;
            crate::roster_tag_keys::record_roster_tag_keys(
                storage, &group_id, &mls_group, joined_at,
            )?;
            let full_branch_replacement = consent.is_some()
                || matches!(route, WelcomeRoute::SiblingRecovery { .. });
            let superseded = if local_state_is_stale {
                if full_branch_replacement {
                    for snapshot in storage.list_group_snapshots(&group_id)? {
                        storage.release_group_snapshot(&group_id, &snapshot)?;
                    }
                }
                storage.delete_convergence_pass(&group_id)?;
                storage.delete_deferred_peel_generation(&group_id)?;
                crate::openmls_projection::retire_commits_superseded_by_replacement_welcome(
                    storage,
                    &group_id,
                    mls_group.epoch().as_u64(),
                    full_branch_replacement,
                    self.wall_clock.now().0,
                )?
            } else {
                Vec::new()
            };
            crate::capability_manager::check_own_leaf(
                &mls_group,
                self.identity.self_id(),
                mls_group.ciphersuite(),
            )?;
            if let Some(expected) = accepted_device_group
                && !storage.accept_device_group_welcome(&expected, joined_at)?
            {
                return Err(EngineError::UnexpectedDeviceGroupWelcome);
            }

            crate::welcome_content::record_join(
                storage,
                welcome_msg,
                content_id,
                &group_id,
                EpochId(mls_group.epoch().as_u64()),
                consent.is_none() && !matches!(route, WelcomeRoute::SiblingRecovery { .. }),
            )?;
            let group_joined_event = cgka_traits::engine::GroupEvent::GroupJoined {
                group_id: group_id.clone(),
                via_welcome: welcome_id.clone(),
                explicitly_confirmed: consent.is_some()
                    || matches!(
                        route,
                        WelcomeRoute::SiblingRecovery {
                            allow_auto_install: true,
                            ..
                        }
                    ),
                welcomer: Some(welcome_sender_id.clone()),
                forwarded: forwarded_from(&forwarded, &welcome_sender_id, &own_account),
            };
            storage.put_pending_application_event(&group_joined_event)?;

            let mut preserved_disband_or_leave = false;
            let mut restored_leave_request: Option<cgka_traits::storage::LeaveRequest> = None;
            let mut cleared_reinit_gate = false;
            if matches!(route, WelcomeRoute::SiblingRecovery { .. }) {
                if let Some(grant_store) = storage.sibling_recovery_grant_storage() {
                    grant_store.delete_active_sibling_recovery_grant(&group_id)?;
                }
                for offer in storage.list_welcomes()? {
                    if offer.group_id == group_id
                        && offer.message_id != welcome_id
                        && let Ok(msg) =
                            serde_json::from_slice::<TransportMessage>(&offer.welcome_bytes)
                        && msg.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE
                    {
                        let _ = storage.take_welcome(&offer.message_id)?;
                    }
                }
                // Outcome (2) of post-grant `Disbanding`/`Leaving` gates:
                // preserve the gate on the repaired state, clear stale
                // prepared epochs / candidates / leave blocks, and suppress
                // post-join self-update while the gate remains active.
                if let Some(mut request) = storage.disband_request(&group_id)?
                    && request.status == cgka_traits::storage::DisbandRequestStatus::Pending
                {
                    preserved_disband_or_leave = true;
                    request.last_prepared_epoch = None;
                    storage.put_disband_request(&request)?;
                    storage.clear_disband_candidates(&group_id)?;
                }
                if let Some(mut request) = storage.leave_request(&group_id)? {
                    preserved_disband_or_leave = true;
                    request.last_proposed_epoch = None;
                    request.last_proposal = None;
                    request.blocked = None;
                    request.retry = None;
                    storage.put_leave_request(&request)?;
                    restored_leave_request = Some(request);
                }
                if preserved_disband_or_leave
                    && let Some(maintenance) = storage.maintenance_storage()
                {
                    for ob in maintenance.list_maintenance_obligations()? {
                        if ob.group_id == group_id && ob.trigger == MaintenanceTrigger::PostJoin {
                            maintenance.delete_maintenance_obligation(&ob.id)?;
                        }
                    }
                }
                // Installing a competing non-`ReInit` sibling recovery branch
                // clears any post-grant `Reinitializing` gate (`persist_new_group_maintenance`
                // below resets `reinit_request` and `reinit_candidates`).
                crate::reinit::delete_local_reinit_offers_for_group(storage, &group_id)?;
                cleared_reinit_gate = true;
            } else if consent.is_some() {
                // The user confirmed this invitation after asking to leave the
                // copy it replaces, so the leave goes with that copy, also one
                // that still waits in the queue.
                storage.clear_leave_request(&group_id)?;
                for queued in storage.list_queued_outbound_intents(&group_id)? {
                    if matches!(
                        queued.intent,
                        SendIntent::Leave { .. } | SendIntent::StepDownAndLeave { .. }
                    ) {
                        storage.delete_queued_outbound_intent(&queued.id)?;
                    }
                }
            }

            let own_leaf_baseline_hash = mls_group
                .own_leaf_node()
                .ok_or(EngineError::InvalidWelcome)?
                .tls_serialize_detached()
                .map(|leaf| Sha256::digest(leaf).to_vec())
                .map_err(|error| EngineError::Serialize(format!("{error:?}")))?;
            persist_new_group_maintenance(
                storage,
                &group_id,
                joined_at,
                if preserved_disband_or_leave {
                    None
                } else {
                    Some((&welcome_id, sampled_jitter_ms))
                },
                Some(own_leaf_baseline_hash),
            )?;
            if reinit_offer_record.is_none()
                && sibling_record.is_none()
                && let Some(maintenance) = storage.maintenance_storage()
            {
                let group_suite = u16::from(mls_group.ciphersuite());
                let mut lifecycle = maintenance
                    .key_package_lifecycle(group_suite)?
                    .unwrap_or_else(|| KeyPackageLifecycleState::slot_only(String::new()));
                lifecycle.record_consumed_key_package(&consumed_key_package_ref, joined_at);
                maintenance.put_key_package_lifecycle(group_suite, &lifecycle)?;
            }
            if let Some(record) = &sibling_record {
                crate::private_key_packages::delete_issued(storage, record)?;
            }
            let settled_predecessors = predecessors_to_settle.clone();
            for old_group_id in predecessors_to_settle {
                self.record_reinit_accepted_welcome_in(
                    storage,
                    &old_group_id,
                    &group_id,
                    welcome_digest,
                )?;
            }

            self.retain_current_epoch_snapshot_on_storage(
                storage,
                &group_id,
                EpochId(mls_group.epoch().as_u64()),
            )?;

            let reopen_refused_rows_at_or_above = discarded
                .filter(|group| group.removed)
                .map(|group| group.epoch);

            Ok::<_, EngineError>((
                group_id,
                mls_group,
                welcome_sender_id,
                group_joined_event,
                repaired_unrecoverable,
                superseded,
                reopen_refused_rows_at_or_above,
                settled_predecessors,
                recorded_reinit_predecessor,
                preserved_disband_or_leave,
                restored_leave_request,
                cleared_reinit_gate,
            ))
        });
        if let Some(deferred) = pending_reinit_deferred {
            let now_secs = self.wall_clock.now().0;
            let incoming_is_reinit = deferred
                .reinit_deferred
                .as_ref()
                .is_some_and(|d| d.is_reinit_welcome);
            let mut pruned_ids = Vec::new();
            let mut stored_id: Option<MessageId> = None;
            let mut capacity_refused = false;
            let target_old_group = deferred
                .reinit_deferred
                .as_ref()
                .map(|d| d.old_group_id.clone())
                .unwrap_or_else(|| deferred.group_id.clone());
            self.storage
                .with_transaction(|storage| -> Result<(), EngineError> {
                    let existing = storage.list_welcomes()?;
                    if existing
                        .iter()
                        .any(|old| old.message_id == deferred.message_id)
                    {
                        stored_id = Some(deferred.message_id.clone());
                        return Ok(());
                    }
                    let mut per_group_count = 0usize;
                    let mut total_count = 0usize;
                    for old in &existing {
                        let Some(d) = old.reinit_deferred.as_ref() else {
                            continue;
                        };
                        if now_secs > d.key_package_not_after {
                            let _ = storage.take_welcome(&old.message_id)?;
                            pruned_ids.push(old.message_id.clone());
                            continue;
                        }
                        if d.is_reinit_welcome != incoming_is_reinit {
                            continue;
                        }
                        total_count = total_count.saturating_add(1);
                        if d.old_group_id == target_old_group {
                            per_group_count = per_group_count.saturating_add(1);
                        }
                    }
                    // Never evict pending deferred Welcomes when at capacity: an attacker
                    // with a member's 463 offer could otherwise displace the authentic
                    // Welcome by flooding junk arrivals. Keep ReInit and non-ReInit buckets
                    // separate so external floods cannot starve genuine Epoch-1 ReInit Welcomes.
                    // The non-ReInit bucket's cursor holdback window is bounded by the
                    // predecessor's convergence horizon (`max_rewind_commits`), and refusing
                    // with `ReInitDeferredCapacity` (`ResourceRefused`, no dedup marker) avoids
                    // permanently dropping legitimate concurrent Welcomes while isolating `ReInit`.
                    if per_group_count < 8 && total_count < 64 {
                        storage.put_welcome(&deferred)?;
                        stored_id = Some(deferred.message_id.clone());
                    } else {
                        capacity_refused = true;
                    }
                    Ok(())
                })?;
            for pruned in pruned_ids {
                self.deferred_reinit_welcome_ids.remove(&pruned);
            }
            if let Some(id) = stored_id {
                self.deferred_reinit_welcome_ids.insert(id);
            }
            if capacity_refused {
                return Err(EngineError::ReInitDeferredCapacity {
                    group_id: target_old_group,
                });
            }
        }
        if let Some(candidate) = pending_rejoin {
            // Bound stored offers; retain the exact first copy/revision on duplicates.
            let existing = self.storage.list_welcomes()?;
            if existing.iter().any(|old| {
                old.rejoin
                    .as_ref()
                    .zip(candidate.rejoin.as_ref())
                    .is_some_and(|(a, b)| a.content_id == b.content_id)
            }) {
                // Keep the first offer without terminally deduplicating its
                // content: trusted removal may still make it auto-joinable.
            } else {
                // Retire the oldest unconsented offer when full. User decisions
                // must not pin the account transport cursor; a stale screen's
                // confirmation safely fails because the selected id is gone.
                self.storage
                    .with_transaction(|storage| -> Result<(), EngineError> {
                        let group_full = existing
                            .iter()
                            .filter(|old| {
                                old.group_id == candidate.group_id && old.rejoin.is_some()
                            })
                            .count()
                            >= 4;
                        let account_full =
                            existing.iter().filter(|old| old.rejoin.is_some()).count() >= 64;
                        if group_full || account_full {
                            let oldest = existing
                                .iter()
                                .find(|old| {
                                    old.rejoin.is_some()
                                        && (!group_full || old.group_id == candidate.group_id)
                                })
                                .ok_or(EngineError::InvalidWelcome)?;
                            storage.take_welcome(&oldest.message_id)?;
                            storage.put_ingress_dedup_marker(&oldest.message_id)?;
                            // Eviction is capacity management, not rejection of
                            // the authenticated Welcome. Another wrapper may
                            // offer this content again or enable trusted reentry.
                        }
                        storage.put_welcome(&candidate)?;
                        Ok(())
                    })?;
            }
        }
        let (
            group_id,
            mls_group,
            welcome_sender_id,
            group_joined_event,
            repaired_unrecoverable,
            superseded,
            reopen_refused_rows_at_or_above,
            settled_predecessors,
            recorded_reinit_predecessor,
            preserved_disband_or_leave,
            restored_leave_request,
            cleared_reinit_gate,
        ) = result?;
        if cleared_reinit_gate {
            if let Some(guards) = self.reinit_guard_groups.as_mut() {
                guards.remove(&group_id);
            }
            self.reevaluate_deferred_reinit_welcomes(&group_id);
        }
        if let Some(leave_request) = restored_leave_request {
            self.leave_requests.insert(group_id.clone(), leave_request);
            self.leaving_groups.insert(group_id.clone());
        } else if consent.is_some() {
            self.leave_requests.remove(&group_id);
            self.leaving_groups.remove(&group_id);
        }
        for old_gid in &settled_predecessors {
            if let Some(guards) = self.reinit_guard_groups.as_mut() {
                guards.remove(old_gid);
            }
            if let Some(reinitialized) = self.reinitialized_group_ids.as_mut() {
                reinitialized.insert(old_gid.clone());
            }
        }
        if let Some(old_gid) = recorded_reinit_predecessor
            && let Some(reinitialized) = self.reinitialized_group_ids.as_mut()
        {
            reinitialized.insert(old_gid);
        }

        // #740: index this joined group's transport routing id for O(1) inbound
        // resolution (see `Engine::transport_group_id_index`).
        if let Ok(transport_group_id) =
            crate::app_components::transport_group_id_of_group(&mls_group)
        {
            let joined_epoch = EpochId(mls_group.epoch().as_u64());
            self.index_transport_group_route(transport_group_id, &group_id, joined_epoch);
        }

        // The retirements are durable now. Record each one so a forensic reader
        // can tell a commit the repair superseded from one that merely aged out
        // below the retained anchor.
        for (message_id, _source_epoch) in &superseded {
            self.audit_group(
                &group_id,
                crate::audit_helpers::message_state_changed_event(
                    hex::encode(message_id.as_slice()),
                    MessageState::EpochInvalidated,
                    "superseded_by_replacement_welcome",
                ),
            );
        }

        // 7. State machine: Stable at the post-welcome epoch.
        // An authenticated Welcome is a verified repair path: if the group was
        // halted Unrecoverable, exit through `repair_to_stable` rather than a
        // blind `set_stable` overwrite (mdk#971). The group record written
        // above already clears the durable `unrecoverable` marker.
        let joined_epoch = EpochId(mls_group.epoch().as_u64());
        self.invalidate_deferred_peel_candidate_cache(&group_id);
        let join_reason = if repaired_unrecoverable {
            if !self.epoch_manager.is_unrecoverable(&group_id) {
                // Direct join callers are not required to run session-open
                // hydration first. Recreate the durable prior state so the
                // explicit repair transition remains the only exit.
                self.epoch_manager
                    .restore_unrecoverable(group_id.clone(), joined_epoch);
            }
            self.epoch_manager
                .repair_to_stable(&group_id, joined_epoch)?;
            "join_welcome_repair"
        } else {
            self.epoch_manager
                .set_stable(group_id.clone(), joined_epoch);
            if consent.is_some() {
                "recipient_confirmed_rejoin"
            } else if matches!(route, WelcomeRoute::SiblingRecovery { .. }) {
                "sibling_recovery_auto_install"
            } else {
                "join_welcome"
            }
        };
        self.audit_group(
            &group_id,
            crate::audit_helpers::epoch_state_changed_event(
                None,
                "stable",
                joined_epoch,
                join_reason,
                None,
                None,
            ),
        );
        self.audit_group_context(&group_id, join_reason);
        // The group is Stable again and its record is durable, so release any
        // work it retained while it was held. A repair Welcome is the halted
        // group's one legal exit (mdk#1106), and nothing else in a running
        // process would put it back on the drain list — without this the
        // retained intents wait for a restart. Ordinary joins take the same
        // call rather than a `repaired_unrecoverable`-only branch: the read is
        // conditional, a group with no retained work schedules nothing, and
        // that leaves no re-join shape to reason about separately.
        self.schedule_drain_for_retained_outbound_intents(&group_id);
        if preserved_disband_or_leave {
            self.schedule_pending_convergence_group(&group_id);
        }

        // 9. Emit event + register for in-process dedup.
        self.events_buf.push_back(group_joined_event);
        if let Some(new_seconds) =
            crate::app_components::message_retention_seconds_of_group(&mls_group)?
        {
            self.events_buf
                .push_back(cgka_traits::engine::GroupEvent::GroupStateChanged {
                    group_id: group_id.clone(),
                    epoch: EpochId(mls_group.epoch().as_u64()),
                    actor: Some(welcome_sender_id),
                    change: cgka_traits::engine::GroupStateChange::MessageRetentionChanged {
                        old_seconds: 0,
                        new_seconds,
                    },
                    origin_commit_id: None,
                });
        }
        self.seen_message_ids.insert(welcome_id);
        // An authenticated welcome re-validated every leaf and wrote fresh
        // group state, which supersedes any outstanding lazy hydration for
        // this id (mdk#1161): the group is fully live now, and its route was
        // indexed above.
        self.unhydrated_groups.remove(&group_id);
        self.route_backfill_pending.remove(&group_id);
        // An authenticated welcome re-validated every leaf and wrote fresh
        // group state — strictly stronger evidence of health than
        // `retry_hydrate_quarantined_group` re-reading stored state. Clear a
        // hydration quarantine for this id so the map cannot go stale against
        // the now-live group (and so an unrepairable group can always be
        // recovered by re-invite). The buffered-message replay below picks up
        // any input retained while quarantined.
        if self.leave_hydration_quarantine(&group_id) {
            let recovered_epoch = EpochId(mls_group.epoch().as_u64());
            tracing::info!(
                target: "cgka_engine::hydrate",
                method = "do_join_welcome",
                outcome = "recovered_via_rejoin",
                "authenticated re-join welcome cleared a hydration quarantine"
            );
            self.audit(AuditEventKind::GroupHydrationRecovered {
                group_digest: crate::engine::hydration_quarantine_group_digest(&group_id),
            });
            self.events_buf
                .push_back(cgka_traits::engine::GroupEvent::GroupHydrationRecovered {
                    group_id: group_id.clone(),
                    recovered_epoch,
                });
        }

        if let Some(floor) = reopen_refused_rows_at_or_above {
            // Best-effort, deliberately: the join above has already committed,
            // and this repair's failure mode is the status quo — the rows stay
            // `Failed`, exactly as they were before the re-join. Failing the
            // join here would undo a completed, authenticated repair over an
            // opportunistic sweep.
            match crate::openmls_projection::reopen_rows_refused_by_the_removed_copy(
                self.storage.as_ref(),
                &group_id,
                floor,
            ) {
                // Privacy-safe: aggregate counts only, no ids
                // (observability.md).
                Ok(repair) if repair.reopened > 0 || repair.released > 0 => tracing::info!(
                    target: "cgka_engine::group_lifecycle",
                    method = "do_join_welcome",
                    reopened = repair.reopened,
                    released = repair.released,
                    "repaired rows refused while removed: re-opened for the join's \
                     replay, released the rest for redelivery"
                ),
                Ok(_) => {}
                Err(_) => tracing::warn!(
                    target: "cgka_engine::group_lifecycle",
                    method = "do_join_welcome",
                    "could not repair rows refused while removed; the unrepaired \
                     ones stay refused"
                ),
            }
        }
        self.replay_buffered_messages(&group_id);
        Ok(group_id)
    }

    pub(crate) fn do_members(&self, group_id: &GroupId) -> Result<Vec<Member>, EngineError> {
        // Source of truth: the Marmot record's `members` list. The send
        // paths write the projected post-merge member set there; confirm
        // and publish_failed re-derive from MLS state. Reading from
        // Marmot keeps `members()` consistent with the engine's reported
        // `EpochState` even during `PendingPublish`.
        let group = self.live_group_record(group_id)?;
        Ok(group.members)
    }

    pub(crate) fn do_own_leaf_index(&self, group_id: &GroupId) -> Result<u32, EngineError> {
        self.with_mls_group(group_id, |mls_group| Ok(mls_group.own_leaf_index().u32()))
    }

    /// `constructable_capabilities` implementation.
    pub(crate) fn do_constructable_capabilities(
        &self,
        key_packages: &[cgka_traits::engine::KeyPackage],
    ) -> Result<GroupCapabilities, EngineError> {
        let mut acc = leaf_capabilities_as_marmot(
            &self.registry,
            self.ciphersuite,
            &self.supported_app_components,
            self.new_protocol_profile,
            self.identity
                .account_proof_set_for_ciphersuite(self.ciphersuite),
        );
        for kp in key_packages {
            if kp.protocol_profile != self.new_protocol_profile {
                return Err(EngineError::InvalidAccountIdentityProof(
                    "cannot compute constructable capabilities across mixed-profile founding members"
                        .into(),
                ));
            }
            let parsed = self.parse_key_package(kp)?;
            let other = capabilities_of_key_package(&parsed);
            acc = GroupCapabilities {
                proposals: acc
                    .proposals
                    .intersection(&other.proposals)
                    .copied()
                    .collect(),
                extensions: acc
                    .extensions
                    .intersection(&other.extensions)
                    .copied()
                    .collect(),
                app_components: acc.app_components.intersection(&other.app_components),
            };
        }
        Ok(acc)
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

fn member_id_of_key_package(kp: &openmls::prelude::KeyPackage) -> Result<MemberId, EngineError> {
    crate::identity::validated_member_id_of_leaf(kp.leaf_node())
}

pub(crate) fn welcome_relays_for_group(
    group: &MlsGroup,
) -> Result<Option<Vec<TransportEndpoint>>, EngineError> {
    Ok(
        crate::app_components::nostr_routing_of_group(group)?.map(|routing| {
            routing
                .relays
                .into_iter()
                .map(TransportEndpoint)
                .collect::<Vec<_>>()
        }),
    )
}

pub(crate) fn welcome_metadata_for_key_package(
    key_package: &KeyPackage,
    parsed_key_package: &openmls::prelude::KeyPackage,
    key_package_ref: &[u8],
    relays: Option<&[TransportEndpoint]>,
    allow_unpublished_key_package_ref: bool,
) -> Result<Option<WelcomeMetadata>, EngineError> {
    let pq_wrap = crate::key_package::welcome_wrap_target_for_published_key_package(
        parsed_key_package,
        key_package_ref,
    )?;
    if let Some(pq_wrap) = pq_wrap {
        return Ok(Some(WelcomeMetadata {
            key_package_event_id: key_package
                .source
                .as_ref()
                .map(|source| source.event_id.clone())
                .unwrap_or_else(|| MessageId::new(Vec::new())),
            key_package_ref: Some(key_package_ref.to_vec()),
            relays: relays
                .map(<[TransportEndpoint]>::to_vec)
                .unwrap_or_default(),
            ratchet_tree_reference: None,
            pq_wrap: Some(pq_wrap),
        }));
    }
    let Some(relays) = relays else {
        return Ok(None);
    };
    if let Some(source) = &key_package.source {
        return Ok(Some(WelcomeMetadata {
            key_package_event_id: source.event_id.clone(),
            key_package_ref: None,
            relays: relays.to_vec(),
            ratchet_tree_reference: None,
            pq_wrap: None,
        }));
    }
    if allow_unpublished_key_package_ref {
        return Ok(Some(WelcomeMetadata {
            key_package_event_id: MessageId::new(Vec::new()),
            key_package_ref: Some(key_package_ref.to_vec()),
            relays: relays.to_vec(),
            ratchet_tree_reference: None,
            pq_wrap: None,
        }));
    }
    Ok(None)
}

/// Build the projected post-merge member list: existing MLS members + each
/// invitee leaf the staged commit adds, one per KeyPackage, so an account's
/// several devices each keep their entry. Used by the send paths so
/// `members()` reflects the user's intended state during `PendingPublish`;
/// `feature_status` counts the same added leaves from the pending commit. On
/// rollback, the engine simply calls `marmot_members(&mls_group)` against the
/// still-unmerged group to discard the projection.
pub(crate) fn projected_members_with_pending(
    group: &MlsGroup,
    invitees: &[openmls::prelude::KeyPackage],
) -> Result<Vec<Member>, EngineError> {
    let mut out = marmot_members(group);
    for kp in invitees {
        let id = crate::identity::validated_member_id_of_leaf(kp.leaf_node())?;
        let credential = kp.leaf_node().signature_key().as_slice().to_vec();
        if !out.iter().any(|m| m.id == id && m.credential == credential) {
            out.push(Member { id, credential });
        }
    }
    Ok(out)
}

/// Validate the Marmot credential identity of every member leaf in `group`.
///
/// Used at join ingress (`do_join_welcome`) so a Welcome whose resulting group
/// contains any member with an invalid x-only secp256k1 credential identity is
/// rejected before the group is persisted. Returns the offending member's
/// error on the first invalid credential.
pub(crate) fn validate_member_credentials(group: &MlsGroup) -> Result<(), EngineError> {
    for member in group.members() {
        crate::identity::validated_member_id(&member.credential)?;
    }
    Ok(())
}

/// Validate every Marmot member identity and the account-key proof attached to
/// each LeafNode in the exported MLS ratchet tree.
///
/// This is the cold-path full validation: it runs one BIP-340 schnorr
/// verification per leaf. Session open ([`Engine::hydrate_one_stored_group`])
/// gates it behind [`compute_validated_tree_marker`] so an unchanged group's
/// already-validated tree is not re-verified on every open.
pub(crate) fn validate_member_credentials_and_account_proofs(
    group: &MlsGroup,
    ciphersuite: Ciphersuite,
) -> Result<ProtocolProfile, EngineError> {
    validate_member_credentials(group)?;
    for (_, leaf) in crate::app_components::group_tree_leaves(group) {
        crate::account_identity_proof::validate_leaf_satisfies_group_state_account_proofs(
            group,
            leaf,
            ciphersuite,
            crate::account_identity_proof::ProofScope::Shared,
            "group member leaf",
        )?;
    }
    crate::account_identity_proof::protocol_profile_of_group(group)
}

/// Bumped whenever the member-credential / account-identity-proof validation
/// logic changes. A bump makes every previously stored marker mismatch, so a
/// group's tree is fully re-validated under the new rules on the next open.
const VALIDATED_TREE_MARKER_VERSION: u8 = 3;

/// Derive a cheap, content-bound marker certifying a specific ratchet-tree
/// state passed [`validate_member_credentials_and_account_proofs`].
///
/// The marker is `SHA-256(version || ciphersuite || required_proofs || TLS(exported
/// ratchet tree))`. It is bound to the exact bytes the validator reads, so any
/// change to membership, a leaf node, required account-proof requirements, or an
/// account-identity-proof extension yields a different marker.
pub(crate) fn compute_validated_tree_marker(
    group: &MlsGroup,
    ciphersuite: Ciphersuite,
) -> Result<Vec<u8>, EngineError> {
    let tree = group.export_ratchet_tree();
    let tree_bytes = tree
        .tls_serialize_detached()
        .map_err(|e| EngineError::Backend(format!("serialize ratchet tree: {e}")))?;
    let (_, required_proofs) =
        crate::account_identity_proof::required_account_proofs_of_group_extensions(
            group.extensions(),
        )
        .unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update([VALIDATED_TREE_MARKER_VERSION]);
    hasher.update(u16::from(ciphersuite).to_be_bytes());
    hasher.update([u8::from(required_proofs.v2), u8::from(required_proofs.v3)]);
    hasher.update(&tree_bytes);
    Ok(hasher.finalize().to_vec())
}

/// The distinct member account ids of `group`'s merged state: OpenMLS's
/// tree without any pending commit's changes. What a committed roster holds
/// (mdk#3273 B).
pub(crate) fn committed_members(group: &MlsGroup) -> cgka_traits::storage::CommittedMembers {
    cgka_traits::storage::CommittedMembers::of_members(&marmot_members(group))
}

/// What a group's committed roster holds, given its merged OpenMLS state: the
/// merged tree's distinct ids. `None` once the group's lifecycle is Disbanded:
/// the disband's merge left its committer alone in the tree, so the roster is
/// the members the disband ended, which only its evidence holds
/// (`disband::former_members_of`, then its tombstone).
pub(crate) fn committed_membership(
    group: &MlsGroup,
) -> Option<cgka_traits::storage::CommittedMembers> {
    match crate::app_components::lifecycle_of_group(group) {
        Ok(Some(cgka_traits::app_components::GroupLifecycleV1::Disbanded)) => None,
        _ => Some(committed_members(group)),
    }
}

pub(crate) fn marmot_members(group: &MlsGroup) -> Vec<Member> {
    group
        .members()
        .filter_map(|m| {
            let basic = BasicCredential::try_from(m.credential).ok()?;
            let id = basic.identity().to_vec();
            Some(Member {
                id: MemberId::new(id),
                credential: m.signature_key.to_vec(),
            })
        })
        .collect()
}

fn leaf_capabilities_as_marmot(
    registry: &crate::feature_registry::FeatureRegistry,
    _cs: openmls_traits::types::Ciphersuite,
    supported_app_components: &cgka_traits::app_components::AppComponentSet,
    protocol_profile: ProtocolProfile,
    account_proofs: crate::account_identity_proof::AccountProofSet,
) -> GroupCapabilities {
    let mut out =
        crate::capabilities::with_implicit_default_capabilities(GroupCapabilities::default());
    for (_f, req) in registry.iter() {
        out.insert(req.requires);
    }
    out.app_components = supported_app_components.clone();
    match protocol_profile {
        ProtocolProfile::Legacy => out.insert(cgka_traits::capabilities::Capability::Extension(
            crate::account_identity_proof::ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE,
        )),
        ProtocolProfile::Current => account_proofs.apply_to(&mut out.app_components),
    }
    out
}

pub(crate) fn build_group_context_snapshot<S: StorageProvider>(
    mls_group: &MlsGroup,
    provider: &EngineOpenMlsProvider<'_, S>,
) -> Result<cgka_traits::group_context::GroupContextSnapshot, EngineError> {
    let secret = mls_group
        .export_secret(
            <EngineOpenMlsProvider<'_, S> as openmls_traits::OpenMlsProvider>::crypto(provider),
            EXPORTER_LABEL,
            EXPORTER_CONTEXT,
            32,
        )
        .map_err(|e| EngineError::Backend(format!("export_secret: {e:?}")))?
        .as_slice()
        .to_vec();
    let mut map = std::collections::HashMap::new();
    map.insert(EXPORTER_SNAPSHOT_KEY.to_string(), secret);
    Ok(cgka_traits::group_context::GroupContextSnapshot::new(
        EpochId(mls_group.epoch().as_u64()),
        map,
        Some(crate::app_components::transport_group_id_of_group(
            mls_group,
        )?),
    ))
}

/// Mirror signed app-component state into the local app-facing group record.
pub(crate) fn mirror_app_components_into_record(
    mls_group: &MlsGroup,
    record: &mut cgka_traits::group::Group,
) {
    match crate::app_components::group_profile_of_group(mls_group) {
        Ok(Some((name, description))) => {
            record.name = name;
            record.description = description;
        }
        Ok(None) => {
            record.name.clear();
            record.description.clear();
        }
        Err(_) => {}
    }
    if let Ok(components) = crate::app_components::required_app_components_of_group(mls_group) {
        record.required_capabilities.app_components = components;
    }
}

/// Durable group-record gates shared by the outbound send, queued-drain, and
/// convergence paths.
impl<S: StorageProvider> Engine<S> {
    /// The durable group record, or `None` for an unknown group — callers
    /// fail those with their own unknown-group handling.
    ///
    /// The outbound gates read this once and answer the removed,
    /// unrecoverable, and legacy-profile checks from the same record instead
    /// of paying one O(members) deserialize per check. `removed` marks a
    /// realized self-eviction (member-departure.md "Realizing removal"),
    /// terminal for outbound work; it clears through an authenticated re-join
    /// (`do_join_welcome` rebuilds the record) or when branch selection
    /// supersedes the removal that set it — the convergence reorg path
    /// re-derives membership from the selected canonical branch
    /// (`emit_convergence_events`).
    ///
    /// Refused with `UnknownGroup` for a quarantined group, like
    /// [`Self::live_group_record`]: its stored record is not live state.
    pub(crate) fn stored_group_record(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<Group>, EngineError> {
        match self.live_group_record(group_id) {
            Ok(group) => Ok(Some(group)),
            Err(EngineError::Storage(StorageError::NotFound)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Ensure a durable `Unrecoverable` halt is reflected in the in-memory
    /// epoch map (mdk#971). Returns `true` when the group is halted. Used as
    /// defense-in-depth on paths that may run before or without session-open
    /// hydration so a persisted marker cannot be skipped by a bare
    /// `set_stable` overwrite.
    pub(crate) fn sync_unrecoverable_halt_from_storage(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, EngineError> {
        if self.epoch_manager.is_unrecoverable(group_id) {
            return Ok(true);
        }
        let group = self.stored_group_record(group_id)?;
        Ok(self.sync_unrecoverable_halt_from_record(group_id, group.as_ref()))
    }

    /// [`Self::sync_unrecoverable_halt_from_storage`] for a caller that has
    /// already read the group record (`None` for an unknown group).
    pub(crate) fn sync_unrecoverable_halt_from_record(
        &mut self,
        group_id: &GroupId,
        group: Option<&Group>,
    ) -> bool {
        if self.epoch_manager.is_unrecoverable(group_id) {
            return true;
        }
        let Some(group) = group else {
            return false;
        };
        if !group.unrecoverable {
            return false;
        }
        self.epoch_manager
            .restore_unrecoverable(group_id.clone(), group.epoch);
        true
    }

    fn has_accepted_reinit_digest_in(
        &self,
        storage: &S,
        welcome_digest: &[u8; 32],
    ) -> Result<bool, EngineError> {
        Ok(self
            .non_quarantined_group_records_in(storage)?
            .iter()
            .any(|group| {
                group.reinitialized.as_ref().is_some_and(|tombstone| {
                    tombstone
                        .accepted_reinit_welcomes
                        .iter()
                        .any(|accepted| accepted.welcome_digest == *welcome_digest)
                })
            }))
    }

    fn load_reinit_guard_records_in(
        &self,
        storage: &S,
        origin: Option<&GroupReInitOriginV1>,
        guard_groups: Option<&HashSet<GroupId>>,
        recovering_groups: &[GroupId],
    ) -> Result<Vec<Group>, EngineError> {
        let Some(guards) = guard_groups else {
            return self.non_quarantined_group_records_in(storage);
        };
        let mut ids: HashSet<GroupId> = guards.iter().cloned().collect();
        if let Some(origin) = origin {
            ids.insert(GroupId::new(origin.old_group_id.clone()));
        }
        for group_id in recovering_groups {
            ids.insert(group_id.clone());
        }
        let mut out = Vec::with_capacity(ids.len());
        for group_id in ids {
            match self.live_group_record_in(storage, &group_id) {
                Ok(group) => out.push(group),
                Err(
                    EngineError::Storage(StorageError::NotFound) | EngineError::UnknownGroup(_),
                ) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(out)
    }
}

fn rejoin_confirmation_required() -> EngineError {
    EngineError::InvalidTransition(cgka_traits::engine_state::InvalidTransition {
        from: "ActiveMember",
        to: "JoinWelcome",
        reason: "replacement Welcome requires trusted removal evidence or explicit recipient confirmation",
    })
}

/// A pass over stored rejoin offers in storage order ([`Engine::rejoin_retry`]).
pub struct RejoinRetry<'a, S: StorageProvider> {
    engine: &'a mut Engine<S>,
    candidates: std::vec::IntoIter<PendingWelcome>,
}

impl<S: StorageProvider> RejoinRetry<'_, S> {
    /// Check each offer against the current group state, including any rejoin
    /// applied earlier in this pass.
    pub fn next_offer(&mut self) -> Result<Option<PreparedRejoin<'_, S>>, EngineError> {
        for candidate in self.candidates.by_ref() {
            if let Some(welcome) = self
                .engine
                .prepare_rejoin_after_trusted_removal(&candidate)?
            {
                return Ok(Some(PreparedRejoin {
                    engine: self.engine,
                    message_id: candidate.message_id,
                    welcome,
                }));
            }
        }
        Ok(None)
    }
}

/// Result of non-consuming pre-fetch Welcome inspection under Rules R1, R9,
/// and R11 (`features/ratchet-tree-reference.md`).
#[derive(Debug)]
pub enum RatchetTreeFetchInspection {
    /// Welcome passed all pre-fetch checks and yielded its decryption key.
    Ready {
        group_id: GroupId,
        tree_key: RatchetTreeBlobKey,
        consumed_key_package_ref: Vec<u8>,
        /// The group a `ReInit` Welcome succeeds; `None` for any other Welcome.
        reinit_predecessor: Option<GroupId>,
        /// Authenticated `encrypted-media.v2` `blossom-v1` `default_blob_endpoints`
        /// preserved on the `ReInit` predecessor's settled tombstone; empty for
        /// non-`ReInit` Welcomes or predecessors without `encrypted-media.v2`
        /// (`marmot-protocol/mdk#4432`).
        reinit_predecessor_blob_endpoints: Vec<String>,
        /// Unverified group name decoded from `GroupContext`'s `marmot.group.profile.v1`
        /// before the ratchet tree is fetched and MLS-authenticated.
        unverified_group_name: Option<String>,
        /// Unverified group description decoded from `GroupContext`'s `marmot.group.profile.v1`
        /// before the ratchet tree is fetched and MLS-authenticated.
        unverified_group_description: Option<String>,
    },
    /// This wrapper or Welcome content has already been settled.
    AlreadyProcessed { not_addressed_to_this_device: bool },
    /// A sibling Welcome targets an active local copy and waits locally
    /// until that copy becomes removed or unrecoverable without dialing.
    SiblingHeld { group_id: GroupId },
    /// Delivery failed a pre-fetch check and should settle only its wrapper.
    Rejected(EngineError),
}

/// The group a `ReInit` Welcome succeeds, the successor id its tombstone
/// expects, and its authenticated predecessor `encrypted-media.v2` Blossom
/// endpoints.
struct ReInitWelcomeTarget<'a> {
    predecessor: &'a GroupId,
    successor: &'a GroupId,
    predecessor_blob_endpoints: Vec<String>,
}

struct ReadOnlyWelcomeInspectProvider<'a> {
    crypto: &'a crate::provider::EngineCrypto,
    storage: &'a openmls_rust_crypto::MemoryStorage,
}

impl openmls_traits::OpenMlsProvider for ReadOnlyWelcomeInspectProvider<'_> {
    type CryptoProvider = crate::provider::EngineCrypto;
    type StorageProvider = openmls_rust_crypto::MemoryStorage;

    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }

    fn storage(&self) -> &Self::StorageProvider {
        self.storage
    }
}

/// An automatic rejoin ready for the caller to unseal.
pub struct PreparedRejoin<'a, S: StorageProvider> {
    engine: &'a mut Engine<S>,
    message_id: MessageId,
    welcome: TransportMessage,
}

impl<S: StorageProvider> PreparedRejoin<'_, S> {
    pub fn message_id(&self) -> &MessageId {
        &self.message_id
    }

    pub fn welcome(&self) -> &TransportMessage {
        &self.welcome
    }

    /// Peel this stored rejoin offer when it is a `kind 479` sibling recovery
    /// offer (`SIBLING_RECOVERY_WELCOME_SOURCE`); returns `Ok(None)` for
    /// ordinary transport-sealed offers that the session unseals via its sealer.
    pub fn peel_stored_sibling_recovery_welcome(
        &self,
    ) -> Result<Option<cgka_traits::ingest::PeeledMessage>, EngineError> {
        self.engine
            .peel_stored_sibling_recovery_welcome(&self.welcome)
    }

    /// Run non-consuming pre-fetch ratchet-tree inspection for this offer's
    /// unsealed payload while the engine reference is held.
    pub fn inspect_for_ratchet_tree_fetch(
        &self,
        peeled: &cgka_traits::ingest::PeeledMessage,
    ) -> Result<RatchetTreeFetchInspection, EngineError> {
        self.engine
            .inspect_rejoin_welcome_for_ratchet_tree_fetch(&self.welcome, peeled)
    }

    /// Retire an expired external-tree rejoin offer without recording a content
    /// or wrapper validity claim (Rules R4/R10).
    pub fn retire_expired(self) -> Result<(), EngineError> {
        self.engine.retire_expired_rejoin_offer(&self.message_id)
    }

    /// Permanently reject ONLY this delivery wrapper (leaving Welcome content
    /// and KeyPackages untouched) after a reference verification failure.
    pub fn reject_delivery_only(self) -> Result<(), EngineError> {
        self.engine
            .reject_rejoin_offer_delivery_only(&self.message_id)
    }

    /// Leave this rejoin offer pending (for example while its external ratchet
    /// tree fetch is in flight or retrying after transient unavailability).
    pub fn keep_pending(self) {}

    /// Apply the unseal result. Returns true if the offer joined.
    pub fn apply(
        self,
        unsealed: Result<cgka_traits::ingest::PeeledMessage, cgka_traits::error::PeelerError>,
    ) -> Result<bool, EngineError> {
        self.apply_with_ratchet_tree(unsealed, None)
    }

    /// Apply the unseal result with an optional caller-supplied TLS ratchet
    /// tree for tree-less Welcomes (marmot-protocol/mdk#3516). Returns true if
    /// the offer joined.
    pub fn apply_with_ratchet_tree(
        self,
        unsealed: Result<cgka_traits::ingest::PeeledMessage, cgka_traits::error::PeelerError>,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<bool, EngineError> {
        let outcome = match unsealed.map_err(EngineError::Peeler).and_then(|peeled| {
            let content_id = WelcomeContentId::of(&peeled)?;
            let route = if self.welcome.source.0 == SIBLING_RECOVERY_WELCOME_SOURCE {
                let offer = crate::sibling_recovery::StoredSiblingRecoveryOffer::decode(
                    &self.welcome.payload,
                )
                .map_err(|_| EngineError::InvalidWelcome)?;
                let group_id = self
                    .engine
                    .stored_welcome_group_id(&self.message_id)?
                    .ok_or(EngineError::InvalidWelcome)?;
                self.engine
                    .stored_sibling_recovery_route(offer, &group_id, None, Some(&peeled))?
            } else {
                WelcomeRoute::Delivery
            };
            Ok((peeled, content_id, route))
        }) {
            Ok((peeled, content_id, route)) => self.engine.join_checked_welcome(
                self.welcome,
                &peeled,
                content_id,
                route,
                ratchet_tree,
            ),
            Err(error) => Err(error),
        };
        match outcome {
            Ok(_) => Ok(true),
            Err(error) => {
                self.engine.finish_failed_rejoin(&self.message_id, &error)?;
                Ok(false)
            }
        }
    }
}

/// Re-join offers with their consent tokens ([`Engine::rejoin_offers`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejoinOffers {
    pub offers: Vec<PendingWelcome>,
    /// False when an offer was left out because its group's MLS state failed
    /// to load on something other than a fact the group's change generation
    /// holds (no MLS state, a failed rewind restore).
    pub every_offer_read: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openmls_welcome_storage_errors_remain_retryable() {
        let direct = classify_openmls_welcome_error(WelcomeError::StorageError("busy"));
        assert!(matches!(direct, EngineError::Backend(_)));
        assert!(!terminal_welcome_error(&direct));

        let nested = classify_openmls_welcome_error(WelcomeError::PublicGroupError(
            CreationFromExternalError::WriteToStorageError("busy"),
        ));
        assert!(matches!(nested, EngineError::Backend(_)));
        assert!(!terminal_welcome_error(&nested));
    }

    #[test]
    fn invalid_openmls_welcome_errors_remain_terminal() {
        let invalid = classify_openmls_welcome_error(WelcomeError::<&str>::UnableToDecrypt);
        assert!(matches!(invalid, EngineError::InvalidWelcome));
        assert!(terminal_welcome_error(&invalid));
    }

    #[test]
    fn missing_welcome_key_package() {
        let error = classify_openmls_welcome_error(WelcomeError::<&str>::NoMatchingKeyPackage);
        assert!(matches!(error, EngineError::MissingWelcomeKeyPackage));
        assert!(terminal_welcome_error(&error));
    }

    #[test]
    fn a_welcome_joins_only_through_a_key_package_this_device_published() {
        let id = |byte| MessageId::new(vec![byte; 32]);
        let mut lifecycle = KeyPackageLifecycleState::slot_only("slot".into());
        lifecycle.current_key_package_ref = Some(vec![1]);
        lifecycle.authored_event_id = Some(id(1));
        let decide = |claimed: Option<MessageId>, first_held: Option<Vec<u8>>| {
            welcome_key_package_of_this_device(Some(&lifecycle), claimed.as_ref(), first_held)
        };

        // This device's own delivery joins, or fails as it always has.
        assert_eq!(decide(Some(id(1)), Some(vec![1])).unwrap(), vec![1]);
        assert!(matches!(
            decide(Some(id(1)), None),
            Err(EngineError::MissingWelcomeKeyPackage)
        ));
        // A sibling's or unknown delivery is not this device's, even when
        // the shared Welcome also opens with this device's KeyPackage.
        for first_held in [None, Some(vec![1])] {
            assert!(matches!(
                decide(Some(id(2)), first_held),
                Err(EngineError::WelcomeNotAddressedToThisDevice)
            ));
        }
        // A bundle with no recorded publication predates the ids.
        assert_eq!(decide(Some(id(2)), Some(vec![9])).unwrap(), vec![9]);
        assert_eq!(
            welcome_key_package_of_this_device(None, Some(&id(2)), Some(vec![9])).unwrap(),
            vec![9]
        );
        // Without a claim, the MLS match decides alone.
        assert_eq!(decide(None, Some(vec![1])).unwrap(), vec![1]);
        assert!(matches!(
            decide(None, None),
            Err(EngineError::MissingWelcomeKeyPackage)
        ));
    }

    #[test]
    fn a_joined_welcome_delivered_for_another_key_package_is_not_a_duplicate() {
        let id = |byte| MessageId::new(vec![byte; 32]);
        let mut lifecycle = KeyPackageLifecycleState::slot_only("slot".into());
        lifecycle.current_key_package_ref = Some(vec![1]);
        lifecycle.authored_event_id = Some(id(1));

        // A sibling's or unknown delivery names a publication never held.
        assert!(joined_welcome_names_another_key_package(
            Some(&lifecycle),
            Some(&id(2))
        ));
        // This device's own delivery again is a duplicate.
        assert!(!joined_welcome_names_another_key_package(
            Some(&lifecycle),
            Some(&id(1))
        ));
        // So is any delivery it cannot tell apart.
        assert!(!joined_welcome_names_another_key_package(
            Some(&lifecycle),
            None
        ));
        assert!(!joined_welcome_names_another_key_package(
            None,
            Some(&id(2))
        ));
    }

    #[test]
    fn welcome_ratchet_tree_unavailable_is_non_terminal() {
        assert!(!terminal_welcome_error(
            &EngineError::WelcomeRatchetTreeUnavailable
        ));
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the test reads stored records and OpenMLS state directly"
    )]
    #[test]
    fn resolve_welcome_ratchet_tree_enforces_single_source_and_exact_decoding() {
        use cgka_traits::engine::{CgkaEngine as _, CreateGroupRequest};
        use cgka_traits::group::ProtocolProfile;
        use storage_sqlite::SqliteAccountStorage;

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let key = crate::engine::test_support::signing_key(b"unit-resolve-tree");
        let mut engine = crate::EngineBuilder::new(storage.clone())
            .identity(key.verifying_key().to_bytes().to_vec())
            .account_identity_proof_signer(std::sync::Arc::new(
                crate::engine::test_support::SeedProofSigner(key),
            ))
            .protocol_profile(ProtocolProfile::Current)
            .peeler(Box::new(crate::engine::test_support::PassthroughPeeler))
            .build()
            .unwrap();
        let (group_id, _) = engine
            .create_group(CreateGroupRequest {
                name: "unit-tree".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let mls_group = MlsGroup::load(
            storage.mls_storage(),
            &openmls::group::GroupId::from_slice(group_id.as_slice()),
        )
        .unwrap()
        .unwrap();
        let valid_bytes = mls_group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap();

        assert!(matches!(resolve_welcome_ratchet_tree(true, None), Ok(None)));
        assert!(matches!(
            resolve_welcome_ratchet_tree(true, Some(&valid_bytes)),
            Err(EngineError::InvalidWelcome)
        ));
        assert!(matches!(
            resolve_welcome_ratchet_tree(false, None),
            Err(EngineError::InvalidWelcome)
        ));
        assert!(matches!(
            resolve_welcome_ratchet_tree(false, Some(&[])),
            Err(EngineError::InvalidWelcome)
        ));
        assert!(matches!(
            resolve_welcome_ratchet_tree(false, Some(&[0x01])),
            Err(EngineError::InvalidWelcome)
        ));

        let truncated = &valid_bytes[..valid_bytes.len() - 1];
        assert!(matches!(
            resolve_welcome_ratchet_tree(false, Some(truncated)),
            Err(EngineError::InvalidWelcome)
        ));
        let mut trailing = valid_bytes.clone();
        trailing.push(0x00);
        assert!(matches!(
            resolve_welcome_ratchet_tree(false, Some(&trailing)),
            Err(EngineError::InvalidWelcome)
        ));
        assert!(matches!(
            resolve_welcome_ratchet_tree(false, Some(&valid_bytes)),
            Ok(Some(_))
        ));
    }

    #[test]
    fn finish_failed_rejoin_keeps_pending_offer_on_unavailable_tree() {
        use cgka_traits::storage::{MessageStorage as _, WelcomeStorage as _};
        use cgka_traits::welcome::{PendingWelcome, RejoinWelcome};
        use storage_sqlite::SqliteAccountStorage;

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let key = crate::engine::test_support::signing_key(b"unit-rejoin-unavail");
        let engine = crate::EngineBuilder::new(storage.clone())
            .identity(key.verifying_key().to_bytes().to_vec())
            .account_identity_proof_signer(std::sync::Arc::new(
                crate::engine::test_support::SeedProofSigner(key),
            ))
            .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
            .peeler(Box::new(crate::engine::test_support::PassthroughPeeler))
            .build()
            .unwrap();

        let welcome_id = MessageId::new(b"rejoin-offer-id".to_vec());
        let content_id = MessageId::new(b"rejoin-content-id".to_vec());
        let offer = PendingWelcome {
            message_id: welcome_id.clone(),
            group_id: GroupId::new(vec![0x11; 16]),
            welcome_bytes: b"{}".to_vec(),
            rejoin: Some(RejoinWelcome {
                epoch: EpochId(1),
                content_id: content_id.clone(),
                welcomer: MemberId::new(vec![0x22; 32]),
                local_state_token: vec![0x33; 32],
            }),
            reinit_deferred: None,
        };
        storage.put_welcome(&offer).unwrap();

        engine
            .finish_failed_rejoin(&welcome_id, &EngineError::WelcomeRatchetTreeUnavailable)
            .unwrap();
        assert_eq!(storage.list_welcomes().unwrap(), vec![offer]);
        assert!(!storage.has_ingress_dedup_marker(&welcome_id).unwrap());
        assert!(!storage.has_ingress_dedup_marker(&content_id).unwrap());

        engine
            .finish_failed_rejoin(&welcome_id, &EngineError::InvalidWelcome)
            .unwrap();
        assert!(storage.list_welcomes().unwrap().is_empty());
        assert!(!storage.has_ingress_dedup_marker(&content_id).unwrap());
    }

    #[test]
    fn finish_failed_rejoin_distinguishes_wrapper_errors_from_retired_sibling_recovery_grants() {
        use cgka_traits::app_components::DeviceSlotId;
        use cgka_traits::storage::{
            IssuedPrivateKeyPackage, PrivateKeyPackageKind, PrivateKeyPackageStorage as _,
            WelcomeStorage as _,
        };
        use cgka_traits::welcome::{PendingWelcome, RejoinWelcome};
        use storage_sqlite::SqliteAccountStorage;

        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let key = crate::engine::test_support::signing_key(b"unit-rejoin-sr-kp");
        let engine = crate::EngineBuilder::new(storage.clone())
            .identity(key.verifying_key().to_bytes().to_vec())
            .account_identity_proof_signer(std::sync::Arc::new(
                crate::engine::test_support::SeedProofSigner(key),
            ))
            .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
            .peeler(Box::new(crate::engine::test_support::PassthroughPeeler))
            .build()
            .unwrap();

        let group_id = GroupId::new(vec![0x44; 16]);
        let coord_slot: DeviceSlotId = [0x01; 32];
        let kp_ref = vec![0xab; 32];
        let seed_kp = || {
            storage
                .put_issued_private_key_package(&IssuedPrivateKeyPackage {
                    key_package_ref: kp_ref.clone(),
                    recipient_slot: coord_slot,
                    issued_at: 100,
                    not_before: 100,
                    not_after: 9_999_999_999,
                    request_id: None,
                    key_package: vec![0x01],
                    hand_off_queued: false,
                    counted: true,
                    kind: PrivateKeyPackageKind::SiblingRecovery {
                        group_id: group_id.clone(),
                        grant_expires_at: Some(9_999_999_999),
                    },
                })
                .unwrap();
        };
        let seed_offer = |welcome_id: &MessageId| {
            let stored = crate::sibling_recovery::StoredSiblingRecoveryOffer {
                version: crate::sibling_recovery::StoredSiblingRecoveryOffer::VERSION,
                group_id: group_id.clone(),
                request_id: [0x55; 32],
                coordinator_slot: coord_slot,
                coordinator_key_hash: [0x77; 32],
                old_device_key_hash: [0x88; 32],
                key_package_ref: kp_ref.clone(),
                local_state_token: [0x66; 32],
                grant_expires_at: 9_999_999_999,
                kp_not_after: 9_999_999_999,
                offer_corroborated: true,
                corroborated_by_other_account: true,
                welcome: vec![0x01],
                ratchet_tree: None,
                carrier_message_id: None,
            }
            .encode()
            .unwrap();
            let transport = TransportMessage {
                id: welcome_id.clone(),
                source: cgka_traits::transport::TransportSource(
                    SIBLING_RECOVERY_WELCOME_SOURCE.into(),
                ),
                timestamp: Timestamp(100),
                envelope: cgka_traits::transport::TransportEnvelope::Welcome {
                    recipient: engine.identity.self_id().clone(),
                },
                payload: stored,
                causal_deps: vec![],
            };
            storage
                .put_welcome(&PendingWelcome {
                    message_id: welcome_id.clone(),
                    group_id: group_id.clone(),
                    welcome_bytes: serde_json::to_vec(&transport).unwrap(),
                    rejoin: Some(RejoinWelcome {
                        epoch: EpochId(5),
                        content_id: MessageId::new(b"sr-content".to_vec()),
                        welcomer: MemberId::new(vec![0x77; 32]),
                        local_state_token: vec![0x66; 32],
                    }),
                    reinit_deferred: None,
                })
                .unwrap();
        };

        seed_kp();
        // Wrapper-only errors (`PeelerError::DecryptFailed`, `InvalidWelcome`)
        // take the broken offer row while preserving the reserved KP.
        for (idx, err) in [
            EngineError::Peeler(cgka_traits::error::PeelerError::DecryptFailed),
            EngineError::InvalidWelcome,
        ]
        .into_iter()
        .enumerate()
        {
            let wid = MessageId::new(format!("sr-wrapper-err-{idx}").into_bytes());
            seed_offer(&wid);
            engine.finish_failed_rejoin(&wid, &err).unwrap();
            assert!(storage.list_welcomes().unwrap().is_empty());
            assert!(
                storage
                    .list_issued_private_key_packages()
                    .unwrap()
                    .iter()
                    .any(|r| r.key_package_ref == kp_ref),
                "wrapper-only error {err:?} must preserve reserved sibling recovery KP"
            );
        }

        // Genuinely retired grant (`GroupRecoverySourceMismatch`) deletes KP.
        let retired_wid = MessageId::new(b"sr-retired-grant".to_vec());
        seed_offer(&retired_wid);
        engine
            .finish_failed_rejoin(
                &retired_wid,
                &EngineError::GroupRecoverySourceMismatch {
                    group_id: group_id.clone(),
                },
            )
            .unwrap();
        assert!(storage.list_welcomes().unwrap().is_empty());
        assert!(
            storage
                .list_issued_private_key_packages()
                .unwrap()
                .is_empty(),
            "genuinely retired grant error must delete reserved sibling recovery KP"
        );
    }
}

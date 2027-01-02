//! Sender-side out-of-band ratchet tree packaging, custody lifecycle (`R8`),
//! and expired-invitation completion tracking (`R12`, `#3516` PR 5).
//!
//! Keep all URLs, Blossom endpoints, and Nostr transport types out of this
//! module: `cgka-engine` manages cryptographic blob creation/destruction, leaf
//! indices, canonical join evidence, and release deadlines generically over
//! `S: StorageProvider`.

use crate::engine::Engine;
use crate::provider::EngineCrypto;
use crate::ratchet_tree_blob::{RatchetTreeBlobKey, encrypt_ratchet_tree_blob};
use cgka_traits::error::EngineError;
use cgka_traits::message::{MessageState, StoredMessagePayload};
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlob, OutboundRatchetTreeBlobMetadata, OutboundRatchetTreeBlobState,
    RATCHET_TREE_EXPORTER_CONTEXT, RATCHET_TREE_EXPORTER_LABEL, RATCHET_TREE_REFERENCE_CAPABILITY,
    RatchetTreeCustodyPolicy, RatchetTreeInviteCustodyRecord, RatchetTreeInviteCustodyState,
    RatchetTreeLocator, RatchetTreeReference,
};
use cgka_traits::storage::{OpenMlsContentFilter, StorageError, StorageProvider};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use openmls::prelude::{
    KeyPackage as MlsKeyPackage, LeafNodeIndex, MlsGroup, RatchetTreeIn, StagedCommit,
};
use openmls_traits::crypto::OpenMlsCrypto;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

const TRACE_TARGET: &str = "cgka_engine::ratchet_tree_custody";

/// Aggregate counts returned by [`RatchetTreeCustody::reconcile`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RatchetTreeCustodyReconcileSummary {
    pub blobs_condemned: usize,
    pub invites_expired: usize,
    pub invites_joined: usize,
    pub invites_removed: usize,
}

/// Metadata for one newly added MLS leaf staged alongside an external-tree Commit.
#[derive(Clone, Debug)]
pub(crate) struct StagedAddedLeafInput {
    pub(crate) invitee_identity: Vec<u8>,
    pub(crate) key_package_event_id: MessageId,
    pub(crate) leaf_signature_key: Vec<u8>,
    pub(crate) is_own_device: bool,
}

/// Whether `kp` advertises `marmot.feature.ratchet_tree_reference.v1` (`0xF2E1`).
///
/// This is a per-leaf capability check only (`R7`); `0xF2E1` never enters group
/// `RequiredCapabilities`.
pub(crate) fn mls_key_package_supports_ratchet_tree_reference(kp: &MlsKeyPackage) -> bool {
    crate::capabilities::capabilities_of_key_package(kp)
        .contains(&RATCHET_TREE_REFERENCE_CAPABILITY)
}

/// Generate a fresh secp256k1 upload/delete secret keypair per blob without
/// introducing Nostr SDK dependencies into `cgka-engine`.
pub(crate) fn generate_ephemeral_upload_secret_key(
    crypto: &EngineCrypto,
) -> Result<[u8; 32], EngineError> {
    for _ in 0..32 {
        let candidate = crypto
            .random_array::<32>()
            .map_err(|e| EngineError::Backend(format!("ephemeral upload key rng: {e:?}")))?;
        if k256::schnorr::SigningKey::from_bytes((&candidate).into()).is_ok() {
            return Ok(candidate);
        }
    }
    Err(EngineError::Backend(
        "failed to generate valid ephemeral secp256k1 upload key".into(),
    ))
}

/// Inputs identifying a staged Add Commit and its newly added leaves for
/// out-of-band ratchet-tree blob encryption and initial custody recording.
pub(crate) struct StagedRatchetTreeCustody<'a> {
    pub(crate) group_id: &'a GroupId,
    pub(crate) source_epoch: EpochId,
    pub(crate) target_epoch: EpochId,
    pub(crate) origin_commit_id: Option<MessageId>,
    pub(crate) added_leaves: &'a [StagedAddedLeafInput],
    pub(crate) created_at: u64,
}

/// Build an unreleased [`OutboundRatchetTreeBlob`] and per-invitee custody rows
/// from a staged (pre-merge) Add Commit (`MLS-Exporter` + `export_ratchet_tree`).
pub(crate) fn build_blob_and_custody_from_staged_commit(
    crypto: &EngineCrypto,
    mls_group: &MlsGroup,
    staged_commit: &StagedCommit,
    input: StagedRatchetTreeCustody<'_>,
) -> Result<(OutboundRatchetTreeBlob, Vec<RatchetTreeInviteCustodyRecord>), EngineError> {
    let exported_tree = staged_commit
        .export_ratchet_tree(crypto, mls_group.export_ratchet_tree())
        .map_err(|e| EngineError::Backend(format!("staged export_ratchet_tree: {e:?}")))?
        .ok_or_else(|| {
            EngineError::Backend(
                "staged commit produced no ratchet tree for external delivery".into(),
            )
        })?;
    let tree_tls = exported_tree
        .tls_serialize_detached()
        .map_err(|e| EngineError::Serialize(format!("serialize ratchet tree: {e:?}")))?;
    let exported_secret = staged_commit
        .export_secret(
            crypto,
            RATCHET_TREE_EXPORTER_LABEL,
            RATCHET_TREE_EXPORTER_CONTEXT,
            32,
        )
        .map_err(|e| EngineError::Backend(format!("staged ratchet_tree export_secret: {e:?}")))?;
    let StagedRatchetTreeCustody {
        group_id,
        source_epoch,
        target_epoch,
        origin_commit_id,
        added_leaves,
        created_at,
    } = input;
    let tree_key = RatchetTreeBlobKey::try_from_slice(exported_secret.as_slice())?;
    let nonce = crypto
        .random_array::<12>()
        .map_err(|e| EngineError::Backend(format!("ratchet tree nonce rng: {e:?}")))?;
    let ciphertext = encrypt_ratchet_tree_blob(&tree_tls, &tree_key, nonce)?;
    let blob_size = u32::try_from(ciphertext.len())
        .map_err(|_| EngineError::Serialize("ratchet tree ciphertext exceeds u32 size".into()))?;
    let blob_sha256: [u8; 32] = Sha256::digest(&ciphertext).into();
    let upload_secret_key = generate_ephemeral_upload_secret_key(crypto)?;

    let blob = OutboundRatchetTreeBlob {
        blob_sha256,
        blob_size,
        group_id: group_id.clone(),
        source_epoch,
        target_epoch,
        origin_commit_id: origin_commit_id.clone(),
        ciphertext,
        upload_secret_key,
        locators: Vec::new(),
        attempted_locators: Vec::new(),
        state: OutboundRatchetTreeBlobState::PendingUpload,
        created_at,
        uploaded_at: None,
        available_until: None,
        last_verified_at: None,
        repair_attempts: 0,
        delete_attempts: 0,
        next_retry_at: None,
        condemn_reason: None,
    };

    let tree_in = RatchetTreeIn::tls_deserialize_exact(&tree_tls)
        .map_err(|e| EngineError::Serialize(format!("inspect exported ratchet tree: {e:?}")))?;
    let group_hex = hex::encode(group_id.as_slice());
    let blob_hex = hex::encode(blob_sha256);
    let mut custody = Vec::with_capacity(added_leaves.len());
    let mut matched_leaf_indices = HashSet::new();

    for added in added_leaves {
        let leaf_index = tree_in
            .full_leaves()
            .find(|(idx, leaf)| {
                !matched_leaf_indices.contains(&idx.u32())
                    && leaf.signature_key().as_slice() == added.leaf_signature_key.as_slice()
            })
            .map(|(idx, _)| idx.u32())
            .ok_or_else(|| {
                EngineError::Backend(
                    "added leaf signature key missing from exported ratchet tree".into(),
                )
            })?;
        matched_leaf_indices.insert(leaf_index);
        let custody_id = format!(
            "{group_hex}:{blob_hex}:{}:{leaf_index}",
            hex::encode(added.key_package_event_id.as_slice())
        );
        custody.push(RatchetTreeInviteCustodyRecord {
            custody_id,
            group_id: group_id.clone(),
            blob_sha256,
            invitee_identity: added.invitee_identity.clone(),
            key_package_event_id: added.key_package_event_id.clone(),
            commit_id: origin_commit_id.clone(),
            target_epoch,
            leaf_index,
            leaf_signature_key: added.leaf_signature_key.clone(),
            is_own_device: added.is_own_device,
            released_at: 0,
            available_until: 0,
            state: RatchetTreeInviteCustodyState::Unreleased,
            observed_at: created_at,
        });
    }

    Ok((blob, custody))
}

/// The `available_until` of a stored sibling or recovery Welcome that was not
/// released yet. Its 30 days start when its carrier is reserved, which writes
/// the real deadline; no delivery ever leaves with this one.
pub(crate) const UNRELEASED: u64 = 0;

/// How long after its content was read a delivery may be released with the
/// deadline that content names: the host builds and hashes the carrier in
/// between. Older content is read again.
const HANDOFF_SLACK_SECS: u64 = 5;

/// The tree that the stored sibling or recovery delivery `payload` names.
pub(crate) fn sibling_delivery_tree(
    payload: &StoredMessagePayload,
) -> Option<RatchetTreeReference> {
    match payload {
        StoredMessagePayload::OutboundSiblingWelcome { welcome, .. } => {
            crate::own_account_devices::sibling_welcome_tree(welcome)
        }
        StoredMessagePayload::OutboundSiblingRecoveryWelcome {
            recovery_welcome, ..
        } => crate::sibling_recovery::recovery_welcome_tree(recovery_welcome),
        _ => None,
    }
}

/// Whether a carrier may be reserved for `content`, given the delivery's
/// `stored` content: the same bytes, or the bytes that release it now. `None`
/// refuses; `Some(Some(tree))` releases it with the deadline that tree names,
/// which is `full_deadline` or was it moments ago.
pub(crate) fn accept_handoff(
    stored: &[u8],
    content: &[u8],
    full_deadline: u64,
    tree_of: fn(&[u8]) -> Option<RatchetTreeReference>,
    with_release_deadline: fn(Vec<u8>, u64) -> Result<Vec<u8>, EngineError>,
) -> Result<Option<Option<RatchetTreeReference>>, EngineError> {
    if tree_of(stored).is_none_or(|tree| tree.available_until != UNRELEASED) {
        return Ok((content == stored).then_some(None));
    }
    let Some(tree) = tree_of(content).filter(|tree| {
        tree.available_until != UNRELEASED
            && tree.available_until <= full_deadline
            && tree.available_until.saturating_add(HANDOFF_SLACK_SECS) >= full_deadline
    }) else {
        return Ok(None);
    };
    let released = with_release_deadline(stored.to_vec(), tree.available_until)?;
    Ok((released == content).then_some(Some(tree)))
}

/// When the delivery stored as `payload` can no longer be released, if it
/// needs `blob` and was not released yet. `Some(None)` for one stored without
/// a deadline.
fn held_delivery_deadline(
    payload: &StoredMessagePayload,
    blob: &OutboundRatchetTreeBlobMetadata,
) -> Option<Option<u64>> {
    match payload {
        StoredMessagePayload::UnsealedWelcome {
            ratchet_tree_pending: Some(pending),
            deliver_until,
            ..
        } if pending.blob_sha256 == blob.blob_sha256 => Some(deliver_until.map(|until| until.0)),
        StoredMessagePayload::StagedSiblingWelcome {
            origin_commit_id,
            deliver_until,
            ..
        }
        | StoredMessagePayload::StagedSiblingRecoveryWelcome {
            origin_commit_id,
            deliver_until,
            ..
        } if blob.origin_commit_id.as_ref() == Some(origin_commit_id) => {
            Some(Some(deliver_until.0))
        }
        StoredMessagePayload::OutboundSiblingWelcome { deliver_until, .. }
        | StoredMessagePayload::OutboundSiblingRecoveryWelcome { deliver_until, .. } => {
            sibling_delivery_tree(payload)
                .filter(|tree| {
                    tree.blob_sha256 == blob.blob_sha256 && tree.available_until == UNRELEASED
                })
                .map(|_| Some(deliver_until.0))
        }
        _ => None,
    }
}

/// When custody of `blob` ends as its deliveries stand now, the one rule for
/// every path that may end it (`features/ratchet-tree-reference.md`,
/// "Availability and lifetime"): at the latest deadline of the released
/// deliveries, but not while one that may still be released is held, and at
/// once when the Commit was lost or no delivery was or will be released.
/// `None` while that is open: the Commit is not confirmed, or the blob's new
/// group is not created.
fn blob_custody_ends_at<S: StorageProvider>(
    storage: &S,
    blob: &OutboundRatchetTreeBlobMetadata,
    now: u64,
) -> Result<Option<u64>, EngineError> {
    let released_until = (blob.state == OutboundRatchetTreeBlobState::Released)
        .then_some(blob.available_until)
        .flatten();
    let commit_state = match &blob.origin_commit_id {
        Some(commit_id) => match storage.get_message(commit_id) {
            Ok(commit) => Some(commit.state),
            Err(StorageError::NotFound) => None,
            Err(error) => return Err(error.into()),
        },
        None => None,
    };
    if matches!(
        commit_state,
        Some(MessageState::EpochInvalidated | MessageState::Failed)
    ) {
        return Ok(Some(UNRELEASED));
    }
    match released_until {
        Some(until) if now < until => return Ok(Some(until)),
        Some(_) => {}
        None => {
            let open = match commit_state {
                Some(MessageState::Processed | MessageState::ConvergenceDeferred) => false,
                Some(_) => true,
                None => !storage.list_groups()?.contains(&blob.group_id),
            };
            if open {
                return Ok(None);
            }
        }
    }
    let mut ends_at = released_until.unwrap_or(UNRELEASED);
    for record in storage.list_openmls_messages_in_states(
        &blob.group_id,
        &[MessageState::Sent],
        EpochId(0),
        OpenMlsContentFilter::NoOpenMlsMessage,
    )? {
        let Ok(payload) = StoredMessagePayload::decode(&record.payload) else {
            continue;
        };
        if let Some(deadline) = held_delivery_deadline(&payload, blob) {
            // One without a deadline is held until something settles it.
            ends_at = ends_at.max(deadline.unwrap_or_else(|| {
                now.saturating_add(crate::welcome_deadline::WELCOME_DELIVERY_WINDOW_SECS)
            }));
        }
    }
    Ok(Some(ends_at))
}

/// Condemn `blob` if its custody ended by `now` ([`blob_custody_ends_at`]).
fn condemn_ended_blob<S: StorageProvider>(
    storage: &S,
    blob: &OutboundRatchetTreeBlobMetadata,
    now: u64,
) -> Result<bool, EngineError> {
    if blob.state == OutboundRatchetTreeBlobState::Condemned
        || blob_custody_ends_at(storage, blob, now)?.is_none_or(|ends_at| now < ends_at)
    {
        return Ok(false);
    }
    let reason = if blob.state == OutboundRatchetTreeBlobState::Released {
        "expired"
    } else {
        "welcome_failed_unreleased"
    };
    storage.condemn_ratchet_tree_blob(&blob.blob_sha256, reason, false, now)?;
    Ok(true)
}

/// After a delivery that needed `blob_sha256` ended, end the blob's custody
/// too if nothing keeps it. Call it once the delivery's row says so.
pub(crate) fn settle_blob<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    blob_sha256: &[u8; 32],
    now: u64,
) -> Result<(), EngineError> {
    for blob in storage.list_outbound_ratchet_tree_blob_metadata(Some(group_id), None)? {
        if blob.blob_sha256 == *blob_sha256 {
            condemn_ended_blob(storage, &blob, now)?;
        }
    }
    Ok(())
}

/// Condemn any staged/released outbound ratchet-tree blob attached to `(group_id, commit_id)`.
pub(crate) fn condemn_blob_for_commit<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    commit_id: &MessageId,
    reason: &str,
    cancel_active_custody: bool,
    now: u64,
) -> Result<(), EngineError> {
    if let Some(blob) = storage.find_outbound_ratchet_tree_blob_by_commit(group_id, commit_id)?
        && blob.state != OutboundRatchetTreeBlobState::Condemned
    {
        storage.condemn_ratchet_tree_blob(&blob.blob_sha256, reason, cancel_active_custody, now)?;
    }
    Ok(())
}

/// Condemn any `PendingUpload` or `Uploaded` blobs of `group_id` at `source_epoch`
/// whose staged commit is being aborted/cleared without commit id (e.g. hydration clear).
/// A blob whose own Commit already confirmed is held for its deliveries, so it stays.
pub(crate) fn condemn_unreleased_blobs_for_group<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    source_epoch: EpochId,
    reason: &str,
    now: u64,
) -> Result<(), EngineError> {
    for blob in storage.list_outbound_ratchet_tree_blob_metadata(Some(group_id), None)? {
        if matches!(
            blob.state,
            OutboundRatchetTreeBlobState::PendingUpload | OutboundRatchetTreeBlobState::Uploaded
        ) && blob.origin_commit_id.is_some()
            && blob.source_epoch == source_epoch
            && !confirmed_commit(storage, blob.origin_commit_id.as_ref())?
        {
            storage.condemn_ratchet_tree_blob(&blob.blob_sha256, reason, true, now)?;
        }
    }
    Ok(())
}

/// Whether the Commit `commit_id` confirmed and was not lost since.
fn confirmed_commit<S: StorageProvider>(
    storage: &S,
    commit_id: Option<&MessageId>,
) -> Result<bool, EngineError> {
    let Some(commit_id) = commit_id else {
        return Ok(false);
    };
    match storage.get_message(commit_id) {
        Ok(commit) => Ok(matches!(
            commit.state,
            MessageState::Processed | MessageState::ConvergenceDeferred
        )),
        Err(StorageError::NotFound) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Condemn any `PendingUpload` or `Uploaded` founding blob (`origin_commit_id.is_none()`)
/// whose group record does not exist in storage (startup crash recovery / abandoned create).
pub(crate) fn condemn_orphan_founding_blobs<S: StorageProvider>(
    storage: &S,
    now: u64,
) -> Result<usize, EngineError> {
    condemn_orphan_founding_blobs_with_min_age(storage, now, 0)
}

fn condemn_orphan_founding_blobs_with_min_age<S: StorageProvider>(
    storage: &S,
    now: u64,
    min_age_secs: u64,
) -> Result<usize, EngineError> {
    let mut existing_groups: Option<std::collections::HashSet<GroupId>> = None;
    let mut condemned = 0usize;
    for state_filter in [
        OutboundRatchetTreeBlobState::PendingUpload,
        OutboundRatchetTreeBlobState::Uploaded,
    ] {
        for blob in storage.list_outbound_ratchet_tree_blob_metadata(None, Some(state_filter))? {
            if blob.origin_commit_id.is_none()
                && now >= blob.created_at.saturating_add(min_age_secs)
            {
                let groups = match existing_groups.as_ref() {
                    Some(groups) => groups,
                    None => {
                        let loaded: std::collections::HashSet<GroupId> =
                            storage.list_groups()?.into_iter().collect();
                        existing_groups.insert(loaded)
                    }
                };
                if !groups.contains(&blob.group_id) {
                    storage.condemn_ratchet_tree_blob(
                        &blob.blob_sha256,
                        "abandoned_founding",
                        true,
                        now,
                    )?;
                    condemned += 1;
                }
            }
        }
    }
    Ok(condemned)
}

/// Condemn every `PendingUpload` or `Uploaded` blob for `group_id` regardless
/// of whether an `origin_commit_id` was attached (e.g., aborted or refused
/// two-phase founding creates).
pub(crate) fn condemn_all_unreleased_blobs_for_group<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    reason: &str,
    now: u64,
) -> Result<(), EngineError> {
    for blob in storage.list_outbound_ratchet_tree_blob_metadata(Some(group_id), None)? {
        if matches!(
            blob.state,
            OutboundRatchetTreeBlobState::PendingUpload | OutboundRatchetTreeBlobState::Uploaded
        ) {
            storage.condemn_ratchet_tree_blob(&blob.blob_sha256, reason, true, now)?;
        }
    }
    Ok(())
}

/// Classify how an existing non-blank leaf in the canonical group resolves a
/// persisted invite custody record whose leaf signature key was previously added.
fn resolve_present_leaf_state(
    leaf_node: &openmls::prelude::LeafNode,
    record: &RatchetTreeInviteCustodyRecord,
) -> Result<Option<RatchetTreeInviteCustodyState>, EngineError> {
    let same_identity = crate::identity::validated_member_id(leaf_node.credential())
        .ok()
        .is_some_and(|member_id| member_id.as_slice() == record.invitee_identity.as_slice());
    let replaced = leaf_node.signature_key().as_slice() != record.leaf_signature_key.as_slice();
    if same_identity
        && crate::engine::add_leaf_lifetime(leaf_node)?.is_none()
        && matches!(
            record.state,
            RatchetTreeInviteCustodyState::Active | RatchetTreeInviteCustodyState::Expired
        )
    {
        return Ok(Some(RatchetTreeInviteCustodyState::Joined));
    }
    Ok(replaced.then_some(RatchetTreeInviteCustodyState::RemovedOrReplaced))
}

/// Update `R12` custody rows after a Commit advances `mls_group` on the canonical branch.
///
/// Marks the committing leaf as `Joined` (never deleting released blobs early) and
/// marks any added leaf that is now blank or replaced by a different KeyPackage as
/// `RemovedOrReplaced`.
pub(crate) fn on_canonical_commit_applied<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    committer_leaf_index: u32,
    mls_group: &MlsGroup,
    now: u64,
) -> Result<(), EngineError> {
    let current_epoch = mls_group.epoch().as_u64();
    let committer_leaf = mls_group
        .public_group()
        .leaf(LeafNodeIndex::new(committer_leaf_index));
    let records = storage.list_ratchet_tree_invite_custody(Some(group_id), None)?;
    for record in records {
        if !matches!(
            record.state,
            RatchetTreeInviteCustodyState::Unreleased
                | RatchetTreeInviteCustodyState::Active
                | RatchetTreeInviteCustodyState::Expired
        ) || record.target_epoch.0 > current_epoch
        {
            continue;
        }
        // An authenticated Commit sent directly from an already-added leaf
        // belonging to the invited identity proves the invitee joined and holds
        // group state.
        let committer_matches_identity = committer_leaf.is_some_and(|leaf| {
            crate::identity::validated_member_id(leaf.credential())
                .ok()
                .is_some_and(|member_id| member_id.as_slice() == record.invitee_identity.as_slice())
        });
        let next = if record.target_epoch.0 < current_epoch
            && record.leaf_index == committer_leaf_index
            && committer_matches_identity
            && matches!(
                record.state,
                RatchetTreeInviteCustodyState::Active | RatchetTreeInviteCustodyState::Expired
            ) {
            Some(RatchetTreeInviteCustodyState::Joined)
        } else if let Some(leaf) = mls_group
            .public_group()
            .leaf(LeafNodeIndex::new(record.leaf_index))
        {
            resolve_present_leaf_state(leaf, &record)?
        } else {
            Some(RatchetTreeInviteCustodyState::RemovedOrReplaced)
        };
        if let Some(next) = next {
            storage.update_ratchet_tree_invite_custody_state(&record.custody_id, next, now)?;
        }
    }
    Ok(())
}

/// Record canonical MLS-authenticated application-message completion evidence from
/// `sender_leaf_index` / `sender_identity` at `msg_epoch` (`R12`), without modifying blob custody (`R8`).
pub(crate) fn record_canonical_leaf_application_completion<S: StorageProvider>(
    storage: &S,
    group_id: &GroupId,
    sender_leaf_index: u32,
    sender_identity: &MemberId,
    msg_epoch: EpochId,
    now: u64,
) -> Result<(), EngineError> {
    let records = storage.list_ratchet_tree_invite_custody(Some(group_id), None)?;
    for record in records {
        if matches!(
            record.state,
            RatchetTreeInviteCustodyState::Active | RatchetTreeInviteCustodyState::Expired
        ) && record.leaf_index == sender_leaf_index
            && record.invitee_identity.as_slice() == sender_identity.as_slice()
            && record.target_epoch.0 <= msg_epoch.0
        {
            storage.update_ratchet_tree_invite_custody_state(
                &record.custody_id,
                RatchetTreeInviteCustodyState::Joined,
                now,
            )?;
        }
    }
    Ok(())
}

/// The ratchet trees this sender uploads for its Welcomes (`R8`), and the
/// invitations that wait for them (`R12`). The account session and its runtime
/// lend this view on instead of repeating its methods.
pub struct RatchetTreeCustody<'a, S: StorageProvider> {
    engine: &'a Engine<S>,
}

impl<S: StorageProvider> Engine<S> {
    /// Lend the custody of outbound ratchet trees and their invitations.
    pub fn ratchet_tree_custody(&self) -> RatchetTreeCustody<'_, S> {
        RatchetTreeCustody { engine: self }
    }

    /// Returns true when the validated `KeyPackage` advertises `0xF2E1`
    /// (`marmot.feature.ratchet_tree_reference.v1`).
    pub fn key_package_supports_ratchet_tree_reference(
        &self,
        kp: &cgka_traits::engine::KeyPackage,
    ) -> Result<bool, EngineError> {
        let parsed = self.parse_key_package(kp)?;
        Ok(mls_key_package_supports_ratchet_tree_reference(&parsed))
    }

    /// Returns true when the validated private sibling `KeyPackage` (`kind 460`)
    /// advertises `0xF2E1` (`marmot.feature.ratchet_tree_reference.v1`). Rejects
    /// any `0x8014` wrap key in `KeyPackage.extensions` while permitting `0x8014`
    /// in `LeafNode.app_components`.
    pub fn private_key_package_supports_ratchet_tree_reference(
        &self,
        kp: &cgka_traits::engine::KeyPackage,
    ) -> Result<bool, EngineError> {
        let parsed = self.parse_sibling_key_package(kp)?;
        Ok(mls_key_package_supports_ratchet_tree_reference(&parsed))
    }
}

impl<S: StorageProvider> RatchetTreeCustody<'_, S> {
    /// Current Blossom custody policy for outbound external ratchet-tree blobs.
    pub fn policy(&self) -> RatchetTreeCustodyPolicy {
        self.engine.ratchet_tree_custody_policy
    }

    /// Record candidate Blossom locators before issuing PUT (`Codex` crash /
    /// malformed-descriptor safety) without marking the blob uploaded.
    pub fn record_attempted_locators(
        &self,
        blob_sha256: &[u8; 32],
        attempted_locators: &[RatchetTreeLocator],
    ) -> Result<(), EngineError> {
        self.engine
            .storage
            .record_ratchet_tree_blob_attempted_locators(blob_sha256, attempted_locators)?;
        Ok(())
    }

    /// Attach verified Blossom locators to a staged outbound ratchet-tree blob
    /// before its Commit is published (`R5`).
    pub fn attach_locators(
        &self,
        blob_sha256: &[u8; 32],
        locators: &[RatchetTreeLocator],
    ) -> Result<(), EngineError> {
        let now = self.engine.wall_clock.now().0;
        self.engine
            .storage
            .attach_ratchet_tree_blob_locators(blob_sha256, locators, now)?;
        tracing::info!(
            target: TRACE_TARGET,
            method = "attach_locators",
            locator_count = locators.len(),
            "attached Blossom locators to staged ratchet_tree blob"
        );
        Ok(())
    }

    /// Load one outbound ratchet-tree blob record by hash.
    pub fn outbound_blob(
        &self,
        blob_sha256: &[u8; 32],
    ) -> Result<Option<OutboundRatchetTreeBlob>, EngineError> {
        Ok(self
            .engine
            .storage
            .get_outbound_ratchet_tree_blob(blob_sha256)?)
    }

    /// Find any outbound ratchet-tree blob staged for `(group_id, commit_id)`.
    pub fn outbound_blob_for_commit(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> Result<Option<OutboundRatchetTreeBlob>, EngineError> {
        Ok(self
            .engine
            .storage
            .find_outbound_ratchet_tree_blob_by_commit(group_id, commit_id)?)
    }

    /// List outbound ratchet-tree blobs optionally filtered by group and lifecycle state.
    pub fn list_outbound_blobs(
        &self,
        group_id: Option<&GroupId>,
        state: Option<OutboundRatchetTreeBlobState>,
    ) -> Result<Vec<OutboundRatchetTreeBlob>, EngineError> {
        Ok(self
            .engine
            .storage
            .list_outbound_ratchet_tree_blobs(group_id, state)?)
    }

    /// List lightweight metadata for outbound ratchet-tree blobs (without
    /// loading stored ciphertext or upload keys).
    pub fn list_outbound_blob_metadata(
        &self,
        group_id: Option<&GroupId>,
        state: Option<OutboundRatchetTreeBlobState>,
    ) -> Result<Vec<OutboundRatchetTreeBlobMetadata>, EngineError> {
        Ok(self
            .engine
            .storage
            .list_outbound_ratchet_tree_blob_metadata(group_id, state)?)
    }

    /// Condemn an outbound blob by hash (clearing ciphertext while keeping
    /// `upload_secret_key` and `locators` for remote Blossom deletion).
    pub fn condemn_blob(
        &self,
        blob_sha256: &[u8; 32],
        reason: &str,
        cancel_active_custody: bool,
    ) -> Result<(), EngineError> {
        let now = self.engine.wall_clock.now().0;
        self.engine.storage.condemn_ratchet_tree_blob(
            blob_sha256,
            reason,
            cancel_active_custody,
            now,
        )?;
        Ok(())
    }

    /// Record a successful Blossom `HEAD`/repair verification on a released blob.
    pub fn record_blob_verification(
        &self,
        blob_sha256: &[u8; 32],
        verified_at: u64,
    ) -> Result<(), EngineError> {
        Ok(self
            .engine
            .storage
            .record_ratchet_tree_blob_verification(blob_sha256, verified_at)?)
    }

    /// Persist the incremented repair attempt counter and next retry timestamp after
    /// a failed repair check.
    pub fn schedule_blob_retry(
        &self,
        blob_sha256: &[u8; 32],
        repair_attempts: u32,
        next_retry_at: u64,
    ) -> Result<(), EngineError> {
        Ok(self.engine.storage.schedule_ratchet_tree_blob_retry(
            blob_sha256,
            repair_attempts,
            next_retry_at,
        )?)
    }

    /// Record remote DELETE progress or purge the local blob row once all
    /// Blossom endpoints returned deleted / 404.
    pub fn finish_or_retry_blob_delete(
        &self,
        blob_sha256: &[u8; 32],
        remaining_locators: &[RatchetTreeLocator],
        delete_attempts: u32,
        next_retry_at: Option<u64>,
    ) -> Result<(), EngineError> {
        if remaining_locators.is_empty() {
            self.engine
                .storage
                .delete_outbound_ratchet_tree_blob(blob_sha256)?;
        } else {
            self.engine
                .storage
                .update_ratchet_tree_blob_delete_progress(
                    blob_sha256,
                    remaining_locators,
                    delete_attempts,
                    next_retry_at,
                )?;
        }
        Ok(())
    }

    /// When custody of `blob` ends as its deliveries stand now: a host looks at
    /// it again then, and keeps it available until then. A held delivery moves
    /// it. `None` while its Commit is not confirmed or its group not created.
    pub fn custody_ends_at(
        &self,
        blob: &OutboundRatchetTreeBlobMetadata,
        now: u64,
    ) -> Result<Option<u64>, EngineError> {
        blob_custody_ends_at(self.engine.storage.as_ref(), blob, now)
    }

    /// Reconcile custody end across blobs (`R8`) and deadline expiry of unjoined
    /// per-invitee custody entries (`R12`), returning aggregate transition counts.
    pub fn reconcile(&self, now: u64) -> Result<RatchetTreeCustodyReconcileSummary, EngineError> {
        let mut summary = RatchetTreeCustodyReconcileSummary::default();
        self.engine
            .storage
            .with_transaction(|storage| -> Result<(), EngineError> {
                // Only condemn stale orphan founding blobs (> 10 min old) during background
                // reconciliation so an in-flight two-phase founding upload is never raced;
                // immediate startup recovery happens via `condemn_orphan_founding_blobs` on open.
                summary.blobs_condemned +=
                    condemn_orphan_founding_blobs_with_min_age(storage, now, 600)?;
                for blob in storage.list_outbound_ratchet_tree_blob_metadata(None, None)? {
                    if condemn_ended_blob(storage, &blob, now)? {
                        summary.blobs_condemned += 1;
                    }
                }
                for record in storage.list_ratchet_tree_invite_custody(
                    None,
                    Some(RatchetTreeInviteCustodyState::Active),
                )? {
                    if record.released_at == 0 || now < record.available_until {
                        continue;
                    }
                    let live_group =
                        match self.engine.live_group_record_in(storage, &record.group_id) {
                            Ok(group) => Some(group),
                            Err(
                                EngineError::UnknownGroup(_)
                                | EngineError::Storage(cgka_traits::StorageError::NotFound),
                            ) => None,
                            Err(err) => return Err(err),
                        };
                    let mls_group = self
                        .engine
                        .load_mls_group_in(storage.mls_storage(), &record.group_id)?;
                    let leaf = mls_group
                        .as_ref()
                        .filter(|_| {
                            live_group
                                .as_ref()
                                .is_some_and(|group| !group.is_terminal())
                        })
                        .and_then(|mls| {
                            mls.public_group()
                                .leaf(LeafNodeIndex::new(record.leaf_index))
                        });
                    let next_state = match leaf {
                        Some(leaf) => resolve_present_leaf_state(leaf, &record)?
                            .unwrap_or(RatchetTreeInviteCustodyState::Expired),
                        None => RatchetTreeInviteCustodyState::RemovedOrReplaced,
                    };
                    storage.update_ratchet_tree_invite_custody_state(
                        &record.custody_id,
                        next_state,
                        now,
                    )?;
                    match next_state {
                        RatchetTreeInviteCustodyState::Joined => summary.invites_joined += 1,
                        RatchetTreeInviteCustodyState::RemovedOrReplaced => {
                            summary.invites_removed += 1
                        }
                        RatchetTreeInviteCustodyState::Expired => summary.invites_expired += 1,
                        _ => {}
                    }
                }
                Ok(())
            })?;
        if summary != RatchetTreeCustodyReconcileSummary::default() {
            tracing::info!(
                target: TRACE_TARGET,
                method = "reconcile",
                blobs_condemned = summary.blobs_condemned,
                invites_expired = summary.invites_expired,
                invites_joined = summary.invites_joined,
                invites_removed = summary.invites_removed,
                "reconciled ratchet_tree custody obligations"
            );
        }
        Ok(summary)
    }

    /// List durable `R12` expired-invitation observations (optional group filter).
    pub fn list_expired_invitations(
        &self,
        group_id: Option<&GroupId>,
    ) -> Result<Vec<RatchetTreeInviteCustodyRecord>, EngineError> {
        Ok(self.engine.storage.list_ratchet_tree_invite_custody(
            group_id,
            Some(RatchetTreeInviteCustodyState::Expired),
        )?)
    }

    /// Load one per-invitee custody record by `custody_id`.
    pub fn invite_custody(
        &self,
        custody_id: &str,
    ) -> Result<Option<RatchetTreeInviteCustodyRecord>, EngineError> {
        Ok(self
            .engine
            .storage
            .get_ratchet_tree_invite_custody(custody_id)?)
    }

    /// List all invite custody rows (for diagnostics or host reconciliation).
    pub fn list_invite_custody(
        &self,
        group_id: Option<&GroupId>,
        state: Option<RatchetTreeInviteCustodyState>,
    ) -> Result<Vec<RatchetTreeInviteCustodyRecord>, EngineError> {
        Ok(self
            .engine
            .storage
            .list_ratchet_tree_invite_custody(group_id, state)?)
    }

    /// Dismiss or mark handled an `R12` expired-invitation observation.
    pub fn dismiss_expired_invitation(&self, custody_id: &str) -> Result<(), EngineError> {
        let now = self.engine.wall_clock.now().0;
        self.engine
            .storage
            .dismiss_expired_ratchet_tree_invite_custody(custody_id, now)?;
        Ok(())
    }
}

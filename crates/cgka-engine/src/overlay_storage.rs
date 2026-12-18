//! In-memory copy-on-write [`StorageProvider`] overlay for speculative and
//! read-only probes.
//!
//! Speculative probes (branch replay, retained-anchor verification, peel
//! context derivation, ReInit/Welcome sizing, moderation source checks) need to
//! rewind canonical group state onto retained snapshots or checkpoints and
//! step OpenMLS state forward without mutating durable storage.
//!
//! Running those probes against SQLite inside a rolled-back `SAVEPOINT` still
//! acquires a SQLite write lock, executes `DELETE + INSERT` on `openmls_values`
//! under `secure_delete = ON`, encrypts throwaway pages, and spills them to
//! `-wal` once the 2 MiB default page cache fills.
//!
//! [`OverlayStorage`] instead executes the probe inside
//! [`StorageProvider::with_read_snapshot`] (`BEGIN DEFERRED` +
//! `PRAGMA query_only = ON` on SQLite). Reads check the in-memory overlay first
//! (respecting updates and tombstones) and fall back to the backing store (or
//! an ephemeral read-only OpenMLS image loaded from a snapshot/checkpoint). All
//! writes, deletes, OpenMLS mutations, and nested savepoint rollbacks stay
//! strictly in RAM and vanish instantaneously when the overlay is dropped.

use cgka_traits::app_event::PendingAppMessageAuthority;
use cgka_traits::capabilities::{CapabilityRequirement, Feature};
use cgka_traits::convergence_pass::DurableConvergencePass;
use cgka_traits::engine::GroupEvent;
use cgka_traits::group::{DisbandTombstone, Group, GroupReInitLineageEdge, InvitationAdmission};
use cgka_traits::maintenance::{
    DurableGroupEvolution, DurableTransportFanout, GroupMaintenanceState, KeyPackageLifecycleState,
    MaintenanceObligation, PeriodicMaintenancePolicy, TransportFanoutSchedule,
};
use cgka_traits::message::{DeferredMessageMetadata, MessageRecord, MessageState};
use cgka_traits::peeler::LocalWelcomeWrapKey;
use cgka_traits::ratchet_tree_reference::{
    OutboundRatchetTreeBlob, OutboundRatchetTreeBlobMetadata, OutboundRatchetTreeBlobState,
    RatchetTreeInviteCustodyRecord, RatchetTreeInviteCustodyState, RatchetTreeLocator,
};
use cgka_traits::storage::{
    AccountDeviceHistoryKey, AccountDeviceHistoryKeyStorage, AccountDeviceSignerBinding,
    AccountDeviceSignerStorage, CapabilityStorage, ChangeNotDelivered, CommittedMembers,
    CommittedRoster, CommittedRosterStorage, CommittedRosterWrite, ConvergencePassStorage,
    ConvergencePolicyStorage, DeferredPeelGeneration, DeferredPeelGenerationStorage,
    DeviceGroupWelcomeExpectation, DeviceGroupWelcomeStorage, DisbandCandidate,
    DisbandCandidateStorage, DisbandRequest, DisbandRequestStorage, DisbandTombstoneStorage,
    GroupCheckpointImage, GroupStateCheckpointRef, GroupStateImage, GroupStorage,
    GroupWriteGeneration, HydrationMessages, IssuedPrivateKeyPackage, KeyPackageBundleStorage,
    LeaveRequest, LeaveRequestStorage, MaintenanceStorage, MemberValidationCacheStorage,
    MessageStorage, MlsStorageError, OpenMlsContentFilter, OutboundFanoutStorage,
    OutboundIntentStorage, OwnCommitIntent, PrivateKeyPackageStorage, QueuedOutboundIntent,
    RatchetTreeCustodyStorage, RosterRevision, RosterTagKey, RosterTagKeyStorage, SiblingAdd,
    SiblingAddStorage, StorageError, StorageProvider, StorageResult, StoredKeyPackageBundle,
    TransportGroupRoute, WelcomeStorage,
};
use cgka_traits::transport::Timestamp;
use cgka_traits::transport_adapter::OutboundFanout;
use cgka_traits::types::{Backend, EpochId, GroupId, MemberId, MessageId};
use cgka_traits::welcome::PendingWelcome;
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider as OpenMlsStorageProvider, traits};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

// ── Error type for OverlayMlsStorage ────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub(crate) enum OverlayMlsStorageError<E> {
    #[error("{0}")]
    Base(E),
    #[error("overlay serialization failure: {0}")]
    Serialization(String),
    #[error("overlay storage failure: {0}")]
    Storage(#[from] StorageError),
}

// ── OpenMLS COW overlay ─────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum GroupValueSlot {
    JoinConfig,
    Tree,
    InterimTranscriptHash,
    GroupContext,
    ConfirmationTag,
    GroupState,
    MessageSecrets,
    ResumptionPskStore,
    OwnLeafIndex,
    GroupEpochSecrets,
    ApplicationExportTree,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AccountValueSlot {
    SignatureKeyPair,
    EncryptionKeyPair,
    KeyPackage,
    Psk,
}

type SecretBytes = Zeroizing<Vec<u8>>;
type ProposalOverlayEntry = (Vec<u8>, Vec<u8>, SecretBytes);
type SliceEpochKeyPairMap = HashMap<(Vec<u8>, u32), Option<SecretBytes>>;
type GroupValueMap = HashMap<(GroupValueSlot, Vec<u8>), Option<SecretBytes>>;
type EpochKeyPairMap = HashMap<(Vec<u8>, Vec<u8>, u32), Option<SecretBytes>>;
type AccountValueMap = HashMap<(AccountValueSlot, Vec<u8>), Option<SecretBytes>>;

#[derive(Clone, Default)]
struct ProposalQueueOverlay {
    cleared: bool,
    removed_refs: HashSet<Vec<u8>>,
    /// `(ref_key, encoded_ref, encoded_proposal)`
    added: Vec<ProposalOverlayEntry>,
}

/// Snapshot of a single group's OpenMLS state inside the overlay, used when
/// nested `create_group_snapshot` / `create_group_state_checkpoint` runs inside
/// an overlay.
struct OverlayMlsGroupSlice<M> {
    override_store: Option<Arc<M>>,
    deleted: bool,
    group_values: HashMap<GroupValueSlot, Option<SecretBytes>>,
    own_leaf_nodes: Option<Vec<SecretBytes>>,
    proposal_queue: Option<ProposalQueueOverlay>,
    epoch_key_pairs: SliceEpochKeyPairMap,
}

impl<M> Clone for OverlayMlsGroupSlice<M> {
    fn clone(&self) -> Self {
        Self {
            override_store: self.override_store.clone(),
            deleted: self.deleted,
            group_values: self.group_values.clone(),
            own_leaf_nodes: self.own_leaf_nodes.clone(),
            proposal_queue: self.proposal_queue.clone(),
            epoch_key_pairs: self.epoch_key_pairs.clone(),
        }
    }
}

struct OverlayMlsState<M> {
    /// Ephemeral read-only OpenMLS stores installed by snapshot or checkpoint
    /// restores on `group_key`.
    group_overrides: HashMap<Vec<u8>, Arc<M>>,
    /// Groups deleted inside the overlay whose OpenMLS reads must return `None`
    /// instead of falling back to `base`.
    deleted_groups: HashSet<Vec<u8>>,
    /// Per-group single-value OpenMLS slots (`None` = tombstoned delete).
    group_values: GroupValueMap,
    /// Per-group `own_leaf_nodes` COW list (populated on first append or clear).
    own_leaf_nodes: HashMap<Vec<u8>, Vec<SecretBytes>>,
    /// Per-group proposal queue overlay.
    proposal_queues: HashMap<Vec<u8>, ProposalQueueOverlay>,
    /// Per-group `(group_key, epoch_key, leaf_index)` encryption epoch key pairs.
    epoch_key_pairs: EpochKeyPairMap,
    /// Account-scoped OpenMLS entries (`None` = tombstoned delete).
    account_values: AccountValueMap,
}

impl<M> Default for OverlayMlsState<M> {
    fn default() -> Self {
        Self {
            group_overrides: HashMap::new(),
            deleted_groups: HashSet::new(),
            group_values: HashMap::new(),
            own_leaf_nodes: HashMap::new(),
            proposal_queues: HashMap::new(),
            epoch_key_pairs: HashMap::new(),
            account_values: HashMap::new(),
        }
    }
}

impl<M> Clone for OverlayMlsState<M> {
    fn clone(&self) -> Self {
        Self {
            group_overrides: self.group_overrides.clone(),
            deleted_groups: self.deleted_groups.clone(),
            group_values: self.group_values.clone(),
            own_leaf_nodes: self.own_leaf_nodes.clone(),
            proposal_queues: self.proposal_queues.clone(),
            epoch_key_pairs: self.epoch_key_pairs.clone(),
            account_values: self.account_values.clone(),
        }
    }
}

impl<M> OverlayMlsState<M> {
    fn clear_group_deltas(&mut self, group_key: &[u8]) {
        self.group_values
            .retain(|(_, gk), _| gk.as_slice() != group_key);
        self.own_leaf_nodes.remove(group_key);
        self.proposal_queues.remove(group_key);
        self.epoch_key_pairs
            .retain(|(gk, _, _), _| gk.as_slice() != group_key);
    }

    fn install_group_override(&mut self, group_key: Vec<u8>, store: Arc<M>) {
        self.clear_group_deltas(&group_key);
        self.deleted_groups.remove(&group_key);
        self.group_overrides.insert(group_key, store);
    }

    fn mark_group_deleted(&mut self, group_key: Vec<u8>) {
        self.clear_group_deltas(&group_key);
        self.group_overrides.remove(&group_key);
        self.deleted_groups.insert(group_key);
    }

    fn capture_group_slice(&self, group_key: &[u8]) -> OverlayMlsGroupSlice<M> {
        let group_values = self
            .group_values
            .iter()
            .filter(|((_, gk), _)| gk.as_slice() == group_key)
            .map(|((slot, _), val)| (*slot, val.clone()))
            .collect();
        let epoch_key_pairs = self
            .epoch_key_pairs
            .iter()
            .filter(|((gk, _, _), _)| gk.as_slice() == group_key)
            .map(|((_, ek, leaf), val)| ((ek.clone(), *leaf), val.clone()))
            .collect();
        OverlayMlsGroupSlice {
            override_store: self.group_overrides.get(group_key).cloned(),
            deleted: self.deleted_groups.contains(group_key),
            group_values,
            own_leaf_nodes: self.own_leaf_nodes.get(group_key).cloned(),
            proposal_queue: self.proposal_queues.get(group_key).cloned(),
            epoch_key_pairs,
        }
    }

    fn restore_group_slice(&mut self, group_key: Vec<u8>, slice: &OverlayMlsGroupSlice<M>) {
        self.clear_group_deltas(&group_key);
        if let Some(store) = &slice.override_store {
            self.group_overrides
                .insert(group_key.clone(), Arc::clone(store));
        } else {
            self.group_overrides.remove(&group_key);
        }
        if slice.deleted {
            self.deleted_groups.insert(group_key.clone());
        } else {
            self.deleted_groups.remove(&group_key);
        }
        for (slot, val) in &slice.group_values {
            self.group_values
                .insert((*slot, group_key.clone()), val.clone());
        }
        if let Some(leaves) = &slice.own_leaf_nodes {
            self.own_leaf_nodes
                .insert(group_key.clone(), leaves.clone());
        }
        if let Some(queue) = &slice.proposal_queue {
            self.proposal_queues
                .insert(group_key.clone(), queue.clone());
        }
        for ((ek, leaf), val) in &slice.epoch_key_pairs {
            self.epoch_key_pairs
                .insert((group_key.clone(), ek.clone(), *leaf), val.clone());
        }
    }
}

pub(crate) struct OverlayMlsStorage<'a, M> {
    base: &'a M,
    state: Mutex<OverlayMlsState<M>>,
    write_gen: AtomicU64,
}

impl<'a, M> OverlayMlsStorage<'a, M> {
    fn new(base: &'a M, initial_gen: u64) -> Self {
        Self {
            base,
            state: Mutex::new(OverlayMlsState::default()),
            write_gen: AtomicU64::new(initial_gen),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, OverlayMlsState<M>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn bump_gen(&self) {
        self.write_gen.fetch_add(1, Ordering::Relaxed);
    }

    fn current_gen(&self) -> u64 {
        self.write_gen.load(Ordering::Relaxed)
    }

    fn encode_key<K: Serialize, E>(key: &K) -> Result<Vec<u8>, OverlayMlsStorageError<E>> {
        serde_json::to_vec(key).map_err(|e| OverlayMlsStorageError::Serialization(e.to_string()))
    }

    fn encode_val<V: Serialize + ?Sized, E>(
        value: &V,
    ) -> Result<Zeroizing<Vec<u8>>, OverlayMlsStorageError<E>> {
        let mut out = Zeroizing::new(Vec::with_capacity(256));
        rmp_serde::encode::write(&mut *out, value)
            .map_err(|e| OverlayMlsStorageError::Serialization(e.to_string()))?;
        Ok(out)
    }

    fn decode_val<V: DeserializeOwned, E>(bytes: &[u8]) -> Result<V, OverlayMlsStorageError<E>> {
        rmp_serde::from_slice(bytes)
            .map_err(|e| OverlayMlsStorageError::Serialization(e.to_string()))
    }
}

impl<M: OpenMlsStorageProvider<CURRENT_VERSION> + Send + Sync> OverlayMlsStorage<'_, M> {
    fn write_group_slot<GroupId: Serialize, V: Serialize>(
        &self,
        slot: GroupValueSlot,
        group_id: &GroupId,
        value: &V,
    ) -> Result<(), OverlayMlsStorageError<M::Error>> {
        let gk = Self::encode_key(group_id)?;
        let bytes = Self::encode_val(value)?;
        let mut state = self.lock_state();
        state.deleted_groups.remove(&gk);
        state.group_values.insert((slot, gk), Some(bytes));
        self.bump_gen();
        Ok(())
    }

    fn delete_group_slot<GroupId: Serialize>(
        &self,
        slot: GroupValueSlot,
        group_id: &GroupId,
    ) -> Result<(), OverlayMlsStorageError<M::Error>> {
        let gk = Self::encode_key(group_id)?;
        let mut state = self.lock_state();
        state.group_values.insert((slot, gk), None);
        self.bump_gen();
        Ok(())
    }

    fn read_group_slot<GroupId: Serialize, V: DeserializeOwned>(
        &self,
        slot: GroupValueSlot,
        group_id: &GroupId,
        fallback: impl FnOnce(&M) -> Result<Option<V>, M::Error>,
    ) -> Result<Option<V>, OverlayMlsStorageError<M::Error>> {
        let gk = Self::encode_key(group_id)?;
        let (overlay_hit, override_store, deleted) = {
            let state = self.lock_state();
            if let Some(entry) = state.group_values.get(&(slot, gk.clone())) {
                (Some(entry.clone()), None, false)
            } else {
                (
                    None,
                    state.group_overrides.get(&gk).cloned(),
                    state.deleted_groups.contains(&gk),
                )
            }
        };
        if let Some(entry) = overlay_hit {
            return match entry {
                Some(bytes) => Self::decode_val(&bytes).map(Some),
                None => Ok(None),
            };
        }
        if deleted {
            return Ok(None);
        }
        let store = override_store.as_deref().unwrap_or(self.base);
        fallback(store).map_err(OverlayMlsStorageError::Base)
    }

    fn write_account_slot<K: Serialize, V: Serialize>(
        &self,
        slot: AccountValueSlot,
        key: &K,
        value: &V,
    ) -> Result<(), OverlayMlsStorageError<M::Error>> {
        let key_bytes = Self::encode_key(key)?;
        let bytes = Self::encode_val(value)?;
        let mut state = self.lock_state();
        state.account_values.insert((slot, key_bytes), Some(bytes));
        self.bump_gen();
        Ok(())
    }

    fn delete_account_slot<K: Serialize>(
        &self,
        slot: AccountValueSlot,
        key: &K,
    ) -> Result<(), OverlayMlsStorageError<M::Error>> {
        let key_bytes = Self::encode_key(key)?;
        let mut state = self.lock_state();
        state.account_values.insert((slot, key_bytes), None);
        self.bump_gen();
        Ok(())
    }

    fn read_account_slot<K: Serialize, V: DeserializeOwned>(
        &self,
        slot: AccountValueSlot,
        key: &K,
        fallback: impl FnOnce(&M) -> Result<Option<V>, M::Error>,
    ) -> Result<Option<V>, OverlayMlsStorageError<M::Error>> {
        let key_bytes = Self::encode_key(key)?;
        let overlay_hit = {
            let state = self.lock_state();
            state.account_values.get(&(slot, key_bytes)).cloned()
        };
        if let Some(entry) = overlay_hit {
            return match entry {
                Some(bytes) => Self::decode_val(&bytes).map(Some),
                None => Ok(None),
            };
        }
        fallback(self.base).map_err(OverlayMlsStorageError::Base)
    }
}

impl<M: OpenMlsStorageProvider<CURRENT_VERSION> + Send + Sync>
    OpenMlsStorageProvider<CURRENT_VERSION> for OverlayMlsStorage<'_, M>
{
    type Error = OverlayMlsStorageError<M::Error>;

    fn write_mls_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(GroupValueSlot::JoinConfig, group_id, config)
    }

    fn append_own_leaf_node<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let encoded_new = Self::encode_val(leaf_node)?;
        // Copy-on-write: materialize backing list if not yet present in overlay.
        let need_seed = {
            let state = self.lock_state();
            if state.own_leaf_nodes.contains_key(&gk) || state.deleted_groups.contains(&gk) {
                None
            } else {
                Some(state.group_overrides.get(&gk).cloned())
            }
        };
        let seeded = if let Some(override_store) = need_seed {
            let store = override_store.as_deref().unwrap_or(self.base);
            let existing: Vec<LeafNode> = store
                .own_leaf_nodes(group_id)
                .map_err(OverlayMlsStorageError::Base)?;
            let mut encoded = Vec::with_capacity(existing.len() + 1);
            for leaf in &existing {
                encoded.push(Self::encode_val(leaf)?);
            }
            Some(encoded)
        } else {
            None
        };
        let mut state = self.lock_state();
        state.deleted_groups.remove(&gk);
        let list = state
            .own_leaf_nodes
            .entry(gk)
            .or_insert_with(|| seeded.unwrap_or_default());
        list.push(encoded_new);
        self.bump_gen();
        Ok(())
    }

    fn queue_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let ref_key = Self::encode_key(proposal_ref)?;
        let ref_bytes = Self::encode_val(proposal_ref)?.to_vec();
        let prop_bytes = Self::encode_val(proposal)?;
        let mut state = self.lock_state();
        state.deleted_groups.remove(&gk);
        let queue = state.proposal_queues.entry(gk).or_default();
        // Suppress any older copy of the same ref in the backing store so it
        // cannot appear twice when backing + added are merged.
        if !queue.cleared {
            queue.removed_refs.insert(ref_key.clone());
        }
        if let Some(existing) = queue.added.iter_mut().find(|(k, _, _)| k == &ref_key) {
            existing.1 = ref_bytes;
            existing.2 = prop_bytes;
        } else {
            queue.added.push((ref_key, ref_bytes, prop_bytes));
        }
        self.bump_gen();
        Ok(())
    }

    fn write_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(GroupValueSlot::Tree, group_id, tree)
    }

    fn write_interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(
            GroupValueSlot::InterimTranscriptHash,
            group_id,
            interim_transcript_hash,
        )
    }

    fn write_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(GroupValueSlot::GroupContext, group_id, group_context)
    }

    fn write_confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(GroupValueSlot::ConfirmationTag, group_id, confirmation_tag)
    }

    fn write_group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(GroupValueSlot::GroupState, group_id, group_state)
    }

    fn write_message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(GroupValueSlot::MessageSecrets, group_id, message_secrets)
    }

    fn write_resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(
            GroupValueSlot::ResumptionPskStore,
            group_id,
            resumption_psk_store,
        )
    }

    fn write_own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(GroupValueSlot::OwnLeafIndex, group_id, own_leaf_index)
    }

    fn write_group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(
            GroupValueSlot::GroupEpochSecrets,
            group_id,
            group_epoch_secrets,
        )
    }

    fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        self.write_account_slot(
            AccountValueSlot::SignatureKeyPair,
            public_key,
            signature_key_pair,
        )
    }

    fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        self.write_account_slot(AccountValueSlot::EncryptionKeyPair, public_key, key_pair)
    }

    fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let ek = Self::encode_key(epoch)?;
        let bytes = Self::encode_val(key_pairs)?;
        let mut state = self.lock_state();
        state.deleted_groups.remove(&gk);
        state
            .epoch_key_pairs
            .insert((gk, ek, leaf_index), Some(bytes));
        self.bump_gen();
        Ok(())
    }

    fn write_key_package<
        HashReference: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        kp: &KeyPackage,
    ) -> Result<(), Self::Error> {
        self.write_account_slot(AccountValueSlot::KeyPackage, hash_ref, kp)
    }

    fn write_psk<
        PskId: traits::PskId<CURRENT_VERSION>,
        PskBundle: traits::PskBundle<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        self.write_account_slot(AccountValueSlot::Psk, psk_id, psk)
    }

    fn mls_group_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        self.read_group_slot(GroupValueSlot::JoinConfig, group_id, |store| {
            store.mls_group_join_config(group_id)
        })
    }

    fn own_leaf_nodes<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let (overlay_hit, override_store, deleted) = {
            let state = self.lock_state();
            if let Some(list) = state.own_leaf_nodes.get(&gk) {
                (Some(list.clone()), None, false)
            } else {
                (
                    None,
                    state.group_overrides.get(&gk).cloned(),
                    state.deleted_groups.contains(&gk),
                )
            }
        };
        if let Some(list) = overlay_hit {
            return list.iter().map(|bytes| Self::decode_val(bytes)).collect();
        }
        if deleted {
            return Ok(Vec::new());
        }
        let store = override_store.as_deref().unwrap_or(self.base);
        store
            .own_leaf_nodes(group_id)
            .map_err(OverlayMlsStorageError::Base)
    }

    fn queued_proposal_refs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let (queue_overlay, override_store, deleted) = {
            let state = self.lock_state();
            (
                state.proposal_queues.get(&gk).cloned(),
                state.group_overrides.get(&gk).cloned(),
                state.deleted_groups.contains(&gk),
            )
        };
        if deleted && queue_overlay.is_none() {
            return Ok(Vec::new());
        }
        let store = override_store.as_deref().unwrap_or(self.base);
        let Some(overlay) = queue_overlay else {
            return store
                .queued_proposal_refs(group_id)
                .map_err(OverlayMlsStorageError::Base);
        };
        let mut out = Vec::new();
        if !overlay.cleared && !deleted {
            for pref in store
                .queued_proposal_refs::<GroupId, ProposalRef>(group_id)
                .map_err(OverlayMlsStorageError::Base)?
            {
                let rk = Self::encode_key(&pref)?;
                if !overlay.removed_refs.contains(&rk) {
                    out.push(pref);
                }
            }
        }
        for (_, ref_bytes, _) in &overlay.added {
            out.push(Self::decode_val(ref_bytes)?);
        }
        Ok(out)
    }

    fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let (queue_overlay, override_store, deleted) = {
            let state = self.lock_state();
            (
                state.proposal_queues.get(&gk).cloned(),
                state.group_overrides.get(&gk).cloned(),
                state.deleted_groups.contains(&gk),
            )
        };
        if deleted && queue_overlay.is_none() {
            return Ok(Vec::new());
        }
        let store = override_store.as_deref().unwrap_or(self.base);
        let Some(overlay) = queue_overlay else {
            return store
                .queued_proposals(group_id)
                .map_err(OverlayMlsStorageError::Base);
        };
        let mut out = Vec::new();
        if !overlay.cleared && !deleted {
            for (pref, proposal) in store
                .queued_proposals::<GroupId, ProposalRef, QueuedProposal>(group_id)
                .map_err(OverlayMlsStorageError::Base)?
            {
                let rk = Self::encode_key(&pref)?;
                if !overlay.removed_refs.contains(&rk) {
                    out.push((pref, proposal));
                }
            }
        }
        for (_, ref_bytes, prop_bytes) in &overlay.added {
            out.push((Self::decode_val(ref_bytes)?, Self::decode_val(prop_bytes)?));
        }
        Ok(out)
    }

    fn tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        self.read_group_slot(GroupValueSlot::Tree, group_id, |store| store.tree(group_id))
    }

    fn group_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        self.read_group_slot(GroupValueSlot::GroupContext, group_id, |store| {
            store.group_context(group_id)
        })
    }

    fn interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        self.read_group_slot(GroupValueSlot::InterimTranscriptHash, group_id, |store| {
            store.interim_transcript_hash(group_id)
        })
    }

    fn confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        self.read_group_slot(GroupValueSlot::ConfirmationTag, group_id, |store| {
            store.confirmation_tag(group_id)
        })
    }

    fn group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        self.read_group_slot(GroupValueSlot::GroupState, group_id, |store| {
            store.group_state(group_id)
        })
    }

    fn message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        self.read_group_slot(GroupValueSlot::MessageSecrets, group_id, |store| {
            store.message_secrets(group_id)
        })
    }

    fn resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        self.read_group_slot(GroupValueSlot::ResumptionPskStore, group_id, |store| {
            store.resumption_psk_store(group_id)
        })
    }

    fn own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        self.read_group_slot(GroupValueSlot::OwnLeafIndex, group_id, |store| {
            store.own_leaf_index(group_id)
        })
    }

    fn group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        self.read_group_slot(GroupValueSlot::GroupEpochSecrets, group_id, |store| {
            store.group_epoch_secrets(group_id)
        })
    }

    fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        self.read_account_slot(AccountValueSlot::SignatureKeyPair, public_key, |store| {
            store.signature_key_pair(public_key)
        })
    }

    fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        self.read_account_slot(AccountValueSlot::EncryptionKeyPair, public_key, |store| {
            store.encryption_key_pair(public_key)
        })
    }

    fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let ek = Self::encode_key(epoch)?;
        let (overlay_hit, override_store, deleted) = {
            let state = self.lock_state();
            if let Some(entry) = state.epoch_key_pairs.get(&(gk.clone(), ek, leaf_index)) {
                (Some(entry.clone()), None, false)
            } else {
                (
                    None,
                    state.group_overrides.get(&gk).cloned(),
                    state.deleted_groups.contains(&gk),
                )
            }
        };
        if let Some(entry) = overlay_hit {
            return match entry {
                Some(bytes) => Self::decode_val(&bytes),
                None => Ok(Vec::new()),
            };
        }
        if deleted {
            return Ok(Vec::new());
        }
        let store = override_store.as_deref().unwrap_or(self.base);
        store
            .encryption_epoch_key_pairs(group_id, epoch, leaf_index)
            .map_err(OverlayMlsStorageError::Base)
    }

    fn key_package<
        KeyPackageRef: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        self.read_account_slot(AccountValueSlot::KeyPackage, hash_ref, |store| {
            store.key_package(hash_ref)
        })
    }

    fn psk<PskBundle: traits::PskBundle<CURRENT_VERSION>, PskId: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        self.read_account_slot(AccountValueSlot::Psk, psk_id, |store| store.psk(psk_id))
    }

    fn remove_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let ref_key = Self::encode_key(proposal_ref)?;
        let mut state = self.lock_state();
        let queue = state.proposal_queues.entry(gk).or_default();
        queue.added.retain(|(k, _, _)| k != &ref_key);
        if !queue.cleared {
            queue.removed_refs.insert(ref_key);
        }
        self.bump_gen();
        Ok(())
    }

    fn delete_own_leaf_nodes<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let mut state = self.lock_state();
        state.own_leaf_nodes.insert(gk, Vec::new());
        self.bump_gen();
        Ok(())
    }

    fn delete_group_config<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::JoinConfig, group_id)
    }

    fn delete_tree<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::Tree, group_id)
    }

    fn delete_confirmation_tag<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::ConfirmationTag, group_id)
    }

    fn delete_group_state<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::GroupState, group_id)
    }

    fn delete_context<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::GroupContext, group_id)
    }

    fn delete_interim_transcript_hash<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::InterimTranscriptHash, group_id)
    }

    fn delete_message_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::MessageSecrets, group_id)
    }

    fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::ResumptionPskStore, group_id)
    }

    fn delete_own_leaf_index<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::OwnLeafIndex, group_id)
    }

    fn delete_group_epoch_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::GroupEpochSecrets, group_id)
    }

    fn clear_proposal_queue<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let mut state = self.lock_state();
        state.proposal_queues.insert(
            gk,
            ProposalQueueOverlay {
                cleared: true,
                removed_refs: HashSet::new(),
                added: Vec::new(),
            },
        );
        self.bump_gen();
        Ok(())
    }

    fn delete_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        self.delete_account_slot(AccountValueSlot::SignatureKeyPair, public_key)
    }

    fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        self.delete_account_slot(AccountValueSlot::EncryptionKeyPair, public_key)
    }

    fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        let gk = Self::encode_key(group_id)?;
        let ek = Self::encode_key(epoch)?;
        let mut state = self.lock_state();
        state.epoch_key_pairs.insert((gk, ek, leaf_index), None);
        self.bump_gen();
        Ok(())
    }

    fn delete_key_package<KeyPackageRef: traits::HashReference<CURRENT_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        self.delete_account_slot(AccountValueSlot::KeyPackage, hash_ref)
    }

    fn delete_psk<PskKey: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskKey,
    ) -> Result<(), Self::Error> {
        self.delete_account_slot(AccountValueSlot::Psk, psk_id)
    }

    fn write_application_export_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        application_export_tree: &ApplicationExportTree,
    ) -> Result<(), Self::Error> {
        self.write_group_slot(
            GroupValueSlot::ApplicationExportTree,
            group_id,
            application_export_tree,
        )
    }

    fn application_export_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ApplicationExportTree>, Self::Error> {
        self.read_group_slot(GroupValueSlot::ApplicationExportTree, group_id, |store| {
            store.application_export_tree(group_id)
        })
    }

    fn delete_application_export_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ApplicationExportTree: traits::ApplicationExportTree<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.delete_group_slot(GroupValueSlot::ApplicationExportTree, group_id)
    }
}

// ── Optional sub-store overlays ─────────────────────────────────────────────

#[derive(Clone, Default)]
struct OverlayMaintenanceState {
    key_package_lifecycles: HashMap<u16, KeyPackageLifecycleState>,
    group_maintenance: HashMap<GroupId, Option<GroupMaintenanceState>>,
    obligations: HashMap<MessageId, Option<MaintenanceObligation>>,
    evolutions: HashMap<MessageId, Option<DurableGroupEvolution>>,
    transport_fanouts: HashMap<MessageId, Option<DurableTransportFanout>>,
    periodic_policy: Option<PeriodicMaintenancePolicy>,
}

struct OverlayMaintenance<'a, S: StorageProvider> {
    base: &'a S,
    state: Mutex<OverlayMaintenanceState>,
}

impl<'a, S: StorageProvider> OverlayMaintenance<'a, S> {
    fn new(base: &'a S) -> Self {
        Self {
            base,
            state: Mutex::new(OverlayMaintenanceState::default()),
        }
    }

    fn base_store(&self) -> &dyn MaintenanceStorage {
        self.base
            .maintenance_storage()
            .expect("OverlayMaintenance constructed only when base has maintenance_storage")
    }

    fn lock_state(&self) -> MutexGuard<'_, OverlayMaintenanceState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<S: StorageProvider> MaintenanceStorage for OverlayMaintenance<'_, S> {
    fn key_package_lifecycle(
        &self,
        ciphersuite: u16,
    ) -> StorageResult<Option<KeyPackageLifecycleState>> {
        if let Some(v) = self.lock_state().key_package_lifecycles.get(&ciphersuite) {
            return Ok(Some(v.clone()));
        }
        self.base_store().key_package_lifecycle(ciphersuite)
    }

    fn list_key_package_lifecycles(&self) -> StorageResult<Vec<(u16, KeyPackageLifecycleState)>> {
        let overlay = self.lock_state().key_package_lifecycles.clone();
        if overlay.is_empty() {
            return self.base_store().list_key_package_lifecycles();
        }
        let mut merged: std::collections::BTreeMap<u16, KeyPackageLifecycleState> = self
            .base_store()
            .list_key_package_lifecycles()?
            .into_iter()
            .collect();
        merged.extend(overlay);
        Ok(merged.into_iter().collect())
    }

    fn put_key_package_lifecycle(
        &self,
        ciphersuite: u16,
        state: &KeyPackageLifecycleState,
    ) -> StorageResult<()> {
        self.lock_state()
            .key_package_lifecycles
            .insert(ciphersuite, state.clone());
        Ok(())
    }

    fn group_maintenance(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<GroupMaintenanceState>> {
        if let Some(entry) = self.lock_state().group_maintenance.get(group_id) {
            return Ok(entry.clone());
        }
        self.base_store().group_maintenance(group_id)
    }

    fn put_group_maintenance(&self, state: &GroupMaintenanceState) -> StorageResult<()> {
        self.lock_state()
            .group_maintenance
            .insert(state.group_id.clone(), Some(state.clone()));
        Ok(())
    }

    fn delete_group_maintenance(&self, group_id: &GroupId) -> StorageResult<()> {
        self.lock_state()
            .group_maintenance
            .insert(group_id.clone(), None);
        Ok(())
    }

    fn put_maintenance_obligation(&self, record: &MaintenanceObligation) -> StorageResult<()> {
        self.lock_state()
            .obligations
            .insert(record.id.clone(), Some(record.clone()));
        Ok(())
    }

    fn maintenance_obligation(
        &self,
        id: &MessageId,
    ) -> StorageResult<Option<MaintenanceObligation>> {
        if let Some(entry) = self.lock_state().obligations.get(id) {
            return Ok(entry.clone());
        }
        self.base_store().maintenance_obligation(id)
    }

    fn list_maintenance_obligations(&self) -> StorageResult<Vec<MaintenanceObligation>> {
        let overlay = self.lock_state().obligations.clone();
        if overlay.is_empty() {
            return self.base_store().list_maintenance_obligations();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in self.base_store().list_maintenance_obligations()? {
            seen.insert(item.id.clone());
            match overlay.get(&item.id) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(item),
            }
        }
        for (id, entry) in overlay {
            if !seen.contains(&id)
                && let Some(item) = entry
            {
                out.push(item);
            }
        }
        Ok(out)
    }

    fn list_maintenance_obligations_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<MaintenanceObligation>> {
        if self.lock_state().obligations.is_empty() {
            return self
                .base_store()
                .list_maintenance_obligations_for_group(group_id);
        }
        Ok(self
            .list_maintenance_obligations()?
            .into_iter()
            .filter(|o| &o.group_id == group_id)
            .collect())
    }

    fn delete_maintenance_obligation(&self, id: &MessageId) -> StorageResult<()> {
        self.lock_state().obligations.insert(id.clone(), None);
        Ok(())
    }

    fn put_group_evolution(&self, record: &DurableGroupEvolution) -> StorageResult<()> {
        self.lock_state()
            .evolutions
            .insert(record.id.clone(), Some(record.clone()));
        Ok(())
    }

    fn group_evolution(&self, id: &MessageId) -> StorageResult<Option<DurableGroupEvolution>> {
        if let Some(entry) = self.lock_state().evolutions.get(id) {
            return Ok(entry.clone());
        }
        self.base_store().group_evolution(id)
    }

    fn list_group_evolutions(&self) -> StorageResult<Vec<DurableGroupEvolution>> {
        let overlay = self.lock_state().evolutions.clone();
        if overlay.is_empty() {
            return self.base_store().list_group_evolutions();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in self.base_store().list_group_evolutions()? {
            seen.insert(item.id.clone());
            match overlay.get(&item.id) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(item),
            }
        }
        for (id, entry) in overlay {
            if !seen.contains(&id)
                && let Some(item) = entry
            {
                out.push(item);
            }
        }
        Ok(out)
    }

    fn list_group_evolutions_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<DurableGroupEvolution>> {
        if self.lock_state().evolutions.is_empty() {
            return self.base_store().list_group_evolutions_for_group(group_id);
        }
        Ok(self
            .list_group_evolutions()?
            .into_iter()
            .filter(|e| &e.group_id == group_id)
            .collect())
    }

    fn delete_group_evolution(&self, id: &MessageId) -> StorageResult<()> {
        self.lock_state().evolutions.insert(id.clone(), None);
        Ok(())
    }

    fn put_transport_fanout(&self, record: &DurableTransportFanout) -> StorageResult<()> {
        self.lock_state()
            .transport_fanouts
            .insert(record.id.clone(), Some(record.clone()));
        Ok(())
    }

    fn transport_fanout(&self, id: &MessageId) -> StorageResult<Option<DurableTransportFanout>> {
        if let Some(entry) = self.lock_state().transport_fanouts.get(id) {
            return Ok(entry.clone());
        }
        self.base_store().transport_fanout(id)
    }

    fn list_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>> {
        let overlay = self.lock_state().transport_fanouts.clone();
        if overlay.is_empty() {
            return self.base_store().list_transport_fanouts();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in self.base_store().list_transport_fanouts()? {
            seen.insert(item.id.clone());
            match overlay.get(&item.id) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(item),
            }
        }
        for (id, entry) in overlay {
            if !seen.contains(&id)
                && let Some(item) = entry
            {
                out.push(item);
            }
        }
        Ok(out)
    }

    fn list_transport_fanout_schedules(&self) -> StorageResult<Vec<TransportFanoutSchedule>> {
        if self.lock_state().transport_fanouts.is_empty() {
            return self.base_store().list_transport_fanout_schedules();
        }
        Ok(self
            .list_transport_fanouts()?
            .iter()
            .map(DurableTransportFanout::schedule)
            .collect())
    }

    fn delete_transport_fanout(&self, id: &MessageId) -> StorageResult<()> {
        self.lock_state().transport_fanouts.insert(id.clone(), None);
        Ok(())
    }

    fn periodic_maintenance_policy(&self) -> StorageResult<PeriodicMaintenancePolicy> {
        if let Some(policy) = self.lock_state().periodic_policy {
            return Ok(policy);
        }
        self.base_store().periodic_maintenance_policy()
    }

    fn put_periodic_maintenance_policy(
        &self,
        policy: PeriodicMaintenancePolicy,
    ) -> StorageResult<()> {
        self.lock_state().periodic_policy = Some(policy);
        Ok(())
    }
}

#[derive(Clone, Default)]
struct OverlayPrivateKeyPackageState {
    records: HashMap<Vec<u8>, Option<IssuedPrivateKeyPackage>>,
}

struct OverlayPrivateKeyPackage<'a, S: StorageProvider> {
    base: &'a S,
    state: Mutex<OverlayPrivateKeyPackageState>,
}

impl<'a, S: StorageProvider> OverlayPrivateKeyPackage<'a, S> {
    fn new(base: &'a S) -> Self {
        Self {
            base,
            state: Mutex::new(OverlayPrivateKeyPackageState::default()),
        }
    }

    fn base_store(&self) -> &dyn PrivateKeyPackageStorage {
        self.base.private_key_package_storage().expect(
            "OverlayPrivateKeyPackage constructed only when base has private_key_package_storage",
        )
    }

    fn lock_state(&self) -> MutexGuard<'_, OverlayPrivateKeyPackageState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<S: StorageProvider> PrivateKeyPackageStorage for OverlayPrivateKeyPackage<'_, S> {
    fn put_issued_private_key_package(
        &self,
        record: &IssuedPrivateKeyPackage,
    ) -> StorageResult<()> {
        self.lock_state()
            .records
            .insert(record.key_package_ref.clone(), Some(record.clone()));
        Ok(())
    }

    fn issued_private_key_package(
        &self,
        key_package_ref: &[u8],
    ) -> StorageResult<Option<IssuedPrivateKeyPackage>> {
        if let Some(entry) = self.lock_state().records.get(key_package_ref) {
            return Ok(entry.clone());
        }
        self.base_store()
            .issued_private_key_package(key_package_ref)
    }

    fn list_issued_private_key_packages(&self) -> StorageResult<Vec<IssuedPrivateKeyPackage>> {
        let overlay = self.lock_state().records.clone();
        if overlay.is_empty() {
            return self.base_store().list_issued_private_key_packages();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in self.base_store().list_issued_private_key_packages()? {
            seen.insert(item.key_package_ref.clone());
            match overlay.get(&item.key_package_ref) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(item),
            }
        }
        for (k, entry) in overlay {
            if !seen.contains(&k)
                && let Some(item) = entry
            {
                out.push(item);
            }
        }
        Ok(out)
    }

    fn delete_issued_private_key_package(&self, key_package_ref: &[u8]) -> StorageResult<()> {
        self.lock_state()
            .records
            .insert(key_package_ref.to_vec(), None);
        Ok(())
    }
}

#[derive(Clone, Default)]
struct OverlayRosterTagKeyState {
    recorded: HashMap<GroupId, Vec<(RosterTagKey, u64)>>,
}

struct OverlayRosterTagKey<'a, S: StorageProvider> {
    base: &'a S,
    state: Mutex<OverlayRosterTagKeyState>,
}

impl<'a, S: StorageProvider> OverlayRosterTagKey<'a, S> {
    fn new(base: &'a S) -> Self {
        Self {
            base,
            state: Mutex::new(OverlayRosterTagKeyState::default()),
        }
    }

    fn base_store(&self) -> &dyn RosterTagKeyStorage {
        self.base
            .roster_tag_key_storage()
            .expect("OverlayRosterTagKey constructed only when base has roster_tag_key_storage")
    }

    fn lock_state(&self) -> MutexGuard<'_, OverlayRosterTagKeyState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<S: StorageProvider> RosterTagKeyStorage for OverlayRosterTagKey<'_, S> {
    fn record_roster_tag_keys(
        &self,
        group_id: &GroupId,
        keys: &[RosterTagKey],
        seen_at: u64,
    ) -> StorageResult<()> {
        let mut state = self.lock_state();
        let entry = state.recorded.entry(group_id.clone()).or_default();
        for key in keys {
            entry.push((key.clone(), seen_at));
        }
        Ok(())
    }

    fn prune_roster_tag_keys(&self, _before: u64, _per_slot: usize) -> StorageResult<()> {
        Err(StorageError::Backend(
            "prune_roster_tag_keys is unsupported in read-only overlay".into(),
        ))
    }

    fn renew_roster_tag_keys(
        &self,
        _group_id: &GroupId,
        _slot: &[u8; 32],
        _since: u64,
        _seen_at: u64,
    ) -> StorageResult<()> {
        Err(StorageError::Backend(
            "renew_roster_tag_keys is unsupported in read-only overlay".into(),
        ))
    }

    fn hold_roster_tag_keys_as_removed(
        &self,
        _group_id: &GroupId,
        _slot: &[u8; 32],
        _since: u64,
    ) -> StorageResult<()> {
        Err(StorageError::Backend(
            "hold_roster_tag_keys_as_removed is unsupported in read-only overlay".into(),
        ))
    }

    fn roster_tag_keys(&self, group_id: &GroupId, since: u64) -> StorageResult<Vec<RosterTagKey>> {
        let mut out = self.base_store().roster_tag_keys(group_id, since)?;
        if let Some(extra) = self.lock_state().recorded.get(group_id) {
            for (k, seen_at) in extra {
                if *seen_at >= since && !out.contains(k) {
                    out.push(k.clone());
                }
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Default)]
struct OverlaySiblingAddState {
    added: Vec<SiblingAdd>,
    forgotten: HashSet<(GroupId, [u8; 32], u64)>,
}

struct OverlaySiblingAdd<'a, S: StorageProvider> {
    base: &'a S,
    state: Mutex<OverlaySiblingAddState>,
}

impl<'a, S: StorageProvider> OverlaySiblingAdd<'a, S> {
    fn new(base: &'a S) -> Self {
        Self {
            base,
            state: Mutex::new(OverlaySiblingAddState::default()),
        }
    }

    fn base_store(&self) -> &dyn SiblingAddStorage {
        self.base
            .sibling_add_storage()
            .expect("OverlaySiblingAdd constructed only when base has sibling_add_storage")
    }

    fn lock_state(&self) -> MutexGuard<'_, OverlaySiblingAddState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<S: StorageProvider> SiblingAddStorage for OverlaySiblingAdd<'_, S> {
    fn record_sibling_adds(
        &self,
        group_id: &GroupId,
        slots: &[[u8; 32]],
        added_at: u64,
    ) -> StorageResult<()> {
        let mut state = self.lock_state();
        for slot in slots {
            state.added.push(SiblingAdd {
                group_id: group_id.clone(),
                slot: *slot,
                added_at,
            });
        }
        Ok(())
    }

    fn sibling_adds(&self) -> StorageResult<Vec<SiblingAdd>> {
        let state = self.lock_state().clone();
        if state.added.is_empty() && state.forgotten.is_empty() {
            return self.base_store().sibling_adds();
        }
        let mut out: Vec<SiblingAdd> = self
            .base_store()
            .sibling_adds()?
            .into_iter()
            .filter(|a| {
                !state
                    .forgotten
                    .contains(&(a.group_id.clone(), a.slot, a.added_at))
            })
            .collect();
        out.extend(state.added);
        Ok(out)
    }

    fn forget_sibling_add(&self, add: &SiblingAdd) -> StorageResult<()> {
        let mut state = self.lock_state();
        state.added.retain(|a| {
            a.group_id != add.group_id || a.slot != add.slot || a.added_at > add.added_at
        });
        state
            .forgotten
            .insert((add.group_id.clone(), add.slot, add.added_at));
        Ok(())
    }
}

// ── Marmot-layer COW overlay state ──────────────────────────────────────────

struct OverlaySnapshot<M> {
    group: Group,
    convergence_policy: Option<Vec<u8>>,
    validated_tree_marker: Option<Vec<u8>>,
    mls_slice: OverlayMlsGroupSlice<M>,
}

impl<M> Clone for OverlaySnapshot<M> {
    fn clone(&self) -> Self {
        Self {
            group: self.group.clone(),
            convergence_policy: self.convergence_policy.clone(),
            validated_tree_marker: self.validated_tree_marker.clone(),
            mls_slice: self.mls_slice.clone(),
        }
    }
}

struct OverlayCheckpoint<M> {
    meta: GroupStateCheckpointRef,
    group: Group,
    validated_tree_marker: Option<Vec<u8>>,
    mls_slice: OverlayMlsGroupSlice<M>,
}

impl<M> Clone for OverlayCheckpoint<M> {
    fn clone(&self) -> Self {
        Self {
            meta: self.meta.clone(),
            group: self.group.clone(),
            validated_tree_marker: self.validated_tree_marker.clone(),
            mls_slice: self.mls_slice.clone(),
        }
    }
}

struct OverlayMarmotState<M> {
    groups: HashMap<GroupId, Option<Group>>,
    invitation_admissions: HashMap<GroupId, Option<InvitationAdmission>>,
    forgotten_groups: HashMap<GroupId, (Timestamp, bool)>,
    transport_routes: HashMap<Vec<u8>, Option<TransportGroupRoute>>,
    cleared_transport_routes_for_group: HashSet<GroupId>,
    reinit_lineage: HashMap<GroupId, GroupReInitLineageEdge>,
    committed_rosters: HashMap<GroupId, Option<CommittedRoster>>,
    next_roster_revision: u64,
    messages: HashMap<MessageId, Option<MessageRecord>>,
    inserted_message_order: Vec<MessageId>,
    pending_app_events: HashMap<MessageId, Option<GroupEvent>>,
    inserted_pending_app_event_order: Vec<MessageId>,
    ingress_dedup_markers: HashSet<MessageId>,
    processed_transport_ids: HashSet<MessageId>,
    snapshots: HashMap<(GroupId, String), Option<OverlaySnapshot<M>>>,
    checkpoints: HashMap<(GroupId, String), Option<OverlayCheckpoint<M>>>,
    queued_intents: HashMap<MessageId, Option<QueuedOutboundIntent>>,
    inserted_queued_intent_order: Vec<MessageId>,
    own_commit_intents: HashMap<MessageId, Option<OwnCommitIntent>>,
    inserted_own_commit_intent_order: Vec<MessageId>,
    changes_not_delivered: HashMap<(GroupId, MessageId), Option<ChangeNotDelivered>>,
    inserted_change_not_delivered_order: Vec<(GroupId, MessageId)>,
    outbound_fanouts: HashMap<MessageId, Option<OutboundFanout>>,
    inserted_outbound_fanout_order: Vec<MessageId>,
    leave_requests: HashMap<GroupId, Option<LeaveRequest>>,
    disband_requests: HashMap<GroupId, Option<DisbandRequest>>,
    disband_candidates: HashMap<(GroupId, MessageId), Option<DisbandCandidate>>,
    cleared_disband_candidates: HashSet<GroupId>,
    disband_tombstones: HashMap<GroupId, DisbandTombstone>,
    welcomes: HashMap<MessageId, Option<PendingWelcome>>,
    inserted_welcome_order: Vec<MessageId>,
    features: HashMap<Feature, CapabilityRequirement>,
    convergence_policies: HashMap<GroupId, Option<Vec<u8>>>,
    validated_tree_markers: HashMap<GroupId, Option<Vec<u8>>>,
    convergence_passes: HashMap<GroupId, Option<DurableConvergencePass>>,
    deferred_peel_generations: HashMap<GroupId, Option<DeferredPeelGeneration>>,
    signer_bindings: HashMap<MemberId, AccountDeviceSignerBinding>,
    history_keys: HashMap<(MemberId, u16), AccountDeviceHistoryKey>,
    device_group_welcome_expectations: HashMap<GroupId, Option<DeviceGroupWelcomeExpectation>>,
    deleted_kp_bundles: HashSet<Vec<u8>>,
    welcome_wrap_keys: HashMap<Vec<u8>, Option<LocalWelcomeWrapKey>>,
    ratchet_tree_blobs: HashMap<[u8; 32], Option<OutboundRatchetTreeBlob>>,
    ratchet_tree_custody: HashMap<String, Option<RatchetTreeInviteCustodyRecord>>,
}

impl<M> Default for OverlayMarmotState<M> {
    fn default() -> Self {
        Self {
            groups: HashMap::new(),
            invitation_admissions: HashMap::new(),
            forgotten_groups: HashMap::new(),
            transport_routes: HashMap::new(),
            cleared_transport_routes_for_group: HashSet::new(),
            reinit_lineage: HashMap::new(),
            committed_rosters: HashMap::new(),
            next_roster_revision: 1,
            messages: HashMap::new(),
            inserted_message_order: Vec::new(),
            pending_app_events: HashMap::new(),
            inserted_pending_app_event_order: Vec::new(),
            ingress_dedup_markers: HashSet::new(),
            processed_transport_ids: HashSet::new(),
            snapshots: HashMap::new(),
            checkpoints: HashMap::new(),
            queued_intents: HashMap::new(),
            inserted_queued_intent_order: Vec::new(),
            own_commit_intents: HashMap::new(),
            inserted_own_commit_intent_order: Vec::new(),
            changes_not_delivered: HashMap::new(),
            inserted_change_not_delivered_order: Vec::new(),
            outbound_fanouts: HashMap::new(),
            inserted_outbound_fanout_order: Vec::new(),
            leave_requests: HashMap::new(),
            disband_requests: HashMap::new(),
            disband_candidates: HashMap::new(),
            cleared_disband_candidates: HashSet::new(),
            disband_tombstones: HashMap::new(),
            welcomes: HashMap::new(),
            inserted_welcome_order: Vec::new(),
            features: HashMap::new(),
            convergence_policies: HashMap::new(),
            validated_tree_markers: HashMap::new(),
            convergence_passes: HashMap::new(),
            deferred_peel_generations: HashMap::new(),
            signer_bindings: HashMap::new(),
            history_keys: HashMap::new(),
            device_group_welcome_expectations: HashMap::new(),
            deleted_kp_bundles: HashSet::new(),
            welcome_wrap_keys: HashMap::new(),
            ratchet_tree_blobs: HashMap::new(),
            ratchet_tree_custody: HashMap::new(),
        }
    }
}

impl<M> Clone for OverlayMarmotState<M> {
    fn clone(&self) -> Self {
        Self {
            groups: self.groups.clone(),
            invitation_admissions: self.invitation_admissions.clone(),
            forgotten_groups: self.forgotten_groups.clone(),
            transport_routes: self.transport_routes.clone(),
            cleared_transport_routes_for_group: self.cleared_transport_routes_for_group.clone(),
            reinit_lineage: self.reinit_lineage.clone(),
            committed_rosters: self.committed_rosters.clone(),
            next_roster_revision: self.next_roster_revision,
            messages: self.messages.clone(),
            inserted_message_order: self.inserted_message_order.clone(),
            pending_app_events: self.pending_app_events.clone(),
            inserted_pending_app_event_order: self.inserted_pending_app_event_order.clone(),
            ingress_dedup_markers: self.ingress_dedup_markers.clone(),
            processed_transport_ids: self.processed_transport_ids.clone(),
            snapshots: self.snapshots.clone(),
            checkpoints: self.checkpoints.clone(),
            queued_intents: self.queued_intents.clone(),
            inserted_queued_intent_order: self.inserted_queued_intent_order.clone(),
            own_commit_intents: self.own_commit_intents.clone(),
            inserted_own_commit_intent_order: self.inserted_own_commit_intent_order.clone(),
            changes_not_delivered: self.changes_not_delivered.clone(),
            inserted_change_not_delivered_order: self.inserted_change_not_delivered_order.clone(),
            outbound_fanouts: self.outbound_fanouts.clone(),
            inserted_outbound_fanout_order: self.inserted_outbound_fanout_order.clone(),
            leave_requests: self.leave_requests.clone(),
            disband_requests: self.disband_requests.clone(),
            disband_candidates: self.disband_candidates.clone(),
            cleared_disband_candidates: self.cleared_disband_candidates.clone(),
            disband_tombstones: self.disband_tombstones.clone(),
            welcomes: self.welcomes.clone(),
            inserted_welcome_order: self.inserted_welcome_order.clone(),
            features: self.features.clone(),
            convergence_policies: self.convergence_policies.clone(),
            validated_tree_markers: self.validated_tree_markers.clone(),
            convergence_passes: self.convergence_passes.clone(),
            deferred_peel_generations: self.deferred_peel_generations.clone(),
            signer_bindings: self.signer_bindings.clone(),
            history_keys: self.history_keys.clone(),
            device_group_welcome_expectations: self.device_group_welcome_expectations.clone(),
            deleted_kp_bundles: self.deleted_kp_bundles.clone(),
            welcome_wrap_keys: self.welcome_wrap_keys.clone(),
            ratchet_tree_blobs: self.ratchet_tree_blobs.clone(),
            ratchet_tree_custody: self.ratchet_tree_custody.clone(),
        }
    }
}

struct FullOverlayCheckpoint<M> {
    marmot: OverlayMarmotState<M>,
    mls: OverlayMlsState<M>,
    maintenance: Option<OverlayMaintenanceState>,
    private_kp: Option<OverlayPrivateKeyPackageState>,
    roster_tag_keys: Option<OverlayRosterTagKeyState>,
    sibling_adds: Option<OverlaySiblingAddState>,
}

/// In-memory copy-on-write overlay over a backing [`StorageProvider`].
///
/// Never writes to `base`. When invoked through [`OverlayStorage::run_read_only`],
/// `base` is also held in [`StorageProvider::with_read_snapshot`] so SQLite
/// enforces `PRAGMA query_only = ON` as defense in depth.
pub(crate) struct OverlayStorage<'a, S: StorageProvider> {
    base: &'a S,
    marmot: Mutex<OverlayMarmotState<S::Mls>>,
    mls: OverlayMlsStorage<'a, S::Mls>,
    maintenance: Option<OverlayMaintenance<'a, S>>,
    private_kp: Option<OverlayPrivateKeyPackage<'a, S>>,
    roster_tag_keys: Option<OverlayRosterTagKey<'a, S>>,
    sibling_adds: Option<OverlaySiblingAdd<'a, S>>,
}

impl<'a, S: StorageProvider> OverlayStorage<'a, S> {
    pub(crate) fn new(base: &'a S) -> Self {
        let initial_gen = base.mls_write_generation().unwrap_or(0);
        Self {
            base,
            marmot: Mutex::new(OverlayMarmotState::default()),
            mls: OverlayMlsStorage::new(base.mls_storage(), initial_gen),
            maintenance: base
                .maintenance_storage()
                .map(|_| OverlayMaintenance::new(base)),
            private_kp: base
                .private_key_package_storage()
                .map(|_| OverlayPrivateKeyPackage::new(base)),
            roster_tag_keys: base
                .roster_tag_key_storage()
                .map(|_| OverlayRosterTagKey::new(base)),
            sibling_adds: base
                .sibling_add_storage()
                .map(|_| OverlaySiblingAdd::new(base)),
        }
    }

    /// Execute `f` against an in-memory COW overlay over `base`, pinned inside
    /// `base.with_read_snapshot(...)` so the backing store sees a consistent
    /// read-only snapshot and zero SQLite writes.
    ///
    /// Note: `f`'s own `Result<T, E>` is returned inside `Ok(...)` to
    /// `with_read_snapshot` so a rejected speculative probe (returning `Err`)
    /// cleanly closes the read-only `BEGIN DEFERRED` transaction instead of
    /// triggering a `ROLLBACK` boundary that would spuriously invalidate
    /// `mls_write_generation` and evict hot `MlsGroupCache` entries.
    pub(crate) fn run_read_only<T, E>(
        base: &'a S,
        f: impl FnOnce(&OverlayStorage<'_, S>) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        base.with_read_snapshot(|pinned| -> Result<Result<T, E>, StorageError> {
            let overlay = OverlayStorage::new(pinned);
            Ok(f(&overlay))
        })
        .map_err(E::from)?
    }

    fn lock_marmot(&self) -> MutexGuard<'_, OverlayMarmotState<S::Mls>> {
        self.marmot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn mls_group_key_from_marmot(group_id: &GroupId) -> StorageResult<Vec<u8>> {
        let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
        serde_json::to_vec(&mls_gid).map_err(|e| StorageError::Serialization(e.to_string()))
    }

    fn checkpoint_all(&self) -> FullOverlayCheckpoint<S::Mls> {
        FullOverlayCheckpoint {
            marmot: self.lock_marmot().clone(),
            mls: self.mls.lock_state().clone(),
            maintenance: self.maintenance.as_ref().map(|m| m.lock_state().clone()),
            private_kp: self.private_kp.as_ref().map(|p| p.lock_state().clone()),
            roster_tag_keys: self
                .roster_tag_keys
                .as_ref()
                .map(|r| r.lock_state().clone()),
            sibling_adds: self.sibling_adds.as_ref().map(|s| s.lock_state().clone()),
        }
    }

    fn restore_all(&self, checkpoint: FullOverlayCheckpoint<S::Mls>) {
        *self.lock_marmot() = checkpoint.marmot;
        *self.mls.lock_state() = checkpoint.mls;
        self.mls.bump_gen();
        if let (Some(m), Some(saved)) = (&self.maintenance, checkpoint.maintenance) {
            *m.lock_state() = saved;
        }
        if let (Some(p), Some(saved)) = (&self.private_kp, checkpoint.private_kp) {
            *p.lock_state() = saved;
        }
        if let (Some(r), Some(saved)) = (&self.roster_tag_keys, checkpoint.roster_tag_keys) {
            *r.lock_state() = saved;
        }
        if let (Some(s), Some(saved)) = (&self.sibling_adds, checkpoint.sibling_adds) {
            *s.lock_state() = saved;
        }
    }

    fn run_in_memory_savepoint<T, E, F>(&self, f: F) -> Result<T, E>
    where
        F: FnOnce(&Self) -> Result<T, E>,
    {
        struct RollbackGuard<'g, 'a, S: StorageProvider> {
            overlay: &'g OverlayStorage<'a, S>,
            saved: Option<FullOverlayCheckpoint<S::Mls>>,
        }
        impl<S: StorageProvider> Drop for RollbackGuard<'_, '_, S> {
            fn drop(&mut self) {
                if let Some(saved) = self.saved.take() {
                    self.overlay.restore_all(saved);
                }
            }
        }

        let mut guard = RollbackGuard {
            overlay: self,
            saved: Some(self.checkpoint_all()),
        };
        let result = f(self);
        if result.is_ok() {
            guard.saved = None;
        }
        result
    }

    fn install_snapshot_image(
        &self,
        group_id: &GroupId,
        image: GroupStateImage<S::Mls>,
    ) -> StorageResult<()> {
        let gk = Self::mls_group_key_from_marmot(group_id)?;
        {
            let mut marmot = self.lock_marmot();
            marmot.groups.insert(group_id.clone(), Some(image.group));
            marmot
                .convergence_policies
                .insert(group_id.clone(), image.convergence_policy);
            marmot
                .validated_tree_markers
                .insert(group_id.clone(), image.validated_tree_marker);
        }
        {
            let mut mls = self.mls.lock_state();
            mls.install_group_override(gk, Arc::new(image.openmls));
        }
        self.mls.bump_gen();
        Ok(())
    }

    fn install_checkpoint_image(
        &self,
        group_id: &GroupId,
        image: GroupCheckpointImage<S::Mls>,
    ) -> StorageResult<()> {
        let gk = Self::mls_group_key_from_marmot(group_id)?;
        {
            let mut marmot = self.lock_marmot();
            marmot.groups.insert(group_id.clone(), Some(image.group));
            marmot
                .validated_tree_markers
                .insert(group_id.clone(), image.validated_tree_marker);
        }
        {
            let mut mls = self.mls.lock_state();
            mls.install_group_override(gk, Arc::new(image.openmls));
        }
        self.mls.bump_gen();
        Ok(())
    }
}

fn pending_event_key(event: &GroupEvent) -> StorageResult<MessageId> {
    match event {
        GroupEvent::MessageReceived { message_id, .. } => Ok(message_id.clone()),
        GroupEvent::GroupJoined { via_welcome, .. } => Ok(via_welcome.clone()),
        _ => Err(StorageError::Backend(
            "pending application event must be MessageReceived or GroupJoined".into(),
        )),
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "in-memory read-only COW storage overlay forwards GroupStorage reads to its backing store"
)]
impl<S: StorageProvider> OverlayStorage<'_, S> {
    /// Read `id`'s group record through the overlay, forwarding misses to the
    /// backing store. Single choke point for `GroupStorage::get_group`.
    fn read_group_raw(&self, id: &GroupId) -> StorageResult<Group> {
        if let Some(entry) = self.lock_marmot().groups.get(id) {
            return entry.clone().ok_or(StorageError::NotFound);
        }
        self.base.get_group(id)
    }

    fn list_group_records_raw(&self) -> StorageResult<Vec<Group>> {
        let overlay = self.lock_marmot().groups.clone();
        if overlay.is_empty() {
            return self.base.list_group_records();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for group in self.base.list_group_records()? {
            seen.insert(group.id.clone());
            match overlay.get(&group.id) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(group),
            }
        }
        for (id, entry) in overlay {
            if !seen.contains(&id)
                && let Some(group) = entry
            {
                out.push(group);
            }
        }
        Ok(out)
    }
}

// ── GroupStorage ────────────────────────────────────────────────────────────

impl<S: StorageProvider> GroupStorage for OverlayStorage<'_, S> {
    fn invitation_admission(&self, id: &GroupId) -> StorageResult<Option<InvitationAdmission>> {
        if let Some(entry) = self.lock_marmot().invitation_admissions.get(id) {
            return Ok(entry.clone());
        }
        self.base.invitation_admission(id)
    }

    fn put_invitation_admission(
        &self,
        id: &GroupId,
        admission: Option<&InvitationAdmission>,
    ) -> StorageResult<()> {
        self.lock_marmot()
            .invitation_admissions
            .insert(id.clone(), admission.cloned());
        Ok(())
    }

    fn put_group_with_roster(
        &self,
        group: &Group,
        committed: &CommittedMembers,
    ) -> StorageResult<()> {
        let mut marmot = self.lock_marmot();
        marmot.groups.insert(group.id.clone(), Some(group.clone()));
        let unchanged = marmot
            .committed_rosters
            .get(&group.id)
            .and_then(|r| r.as_ref())
            .is_some_and(|r| &r.members == committed);
        if !unchanged {
            let rev = RosterRevision(marmot.next_roster_revision);
            marmot.next_roster_revision = marmot.next_roster_revision.saturating_add(1);
            marmot.committed_rosters.insert(
                group.id.clone(),
                Some(CommittedRoster {
                    revision: rev,
                    members: committed.clone(),
                }),
            );
        }
        Ok(())
    }

    fn put_group_keeping_roster(&self, group: &Group) -> StorageResult<()> {
        self.lock_marmot()
            .groups
            .insert(group.id.clone(), Some(group.clone()));
        Ok(())
    }

    fn get_group(&self, id: &GroupId) -> StorageResult<Group> {
        self.read_group_raw(id)
    }

    fn delete_group(&self, id: &GroupId) -> StorageResult<()> {
        let gk = Self::mls_group_key_from_marmot(id)?;
        {
            let mut marmot = self.lock_marmot();
            marmot.groups.insert(id.clone(), None);
            marmot.invitation_admissions.insert(id.clone(), None);
            marmot.committed_rosters.insert(id.clone(), None);
            marmot.convergence_policies.insert(id.clone(), None);
            marmot.validated_tree_markers.insert(id.clone(), None);
            marmot.convergence_passes.insert(id.clone(), None);
            marmot.deferred_peel_generations.insert(id.clone(), None);
            marmot.leave_requests.insert(id.clone(), None);
            marmot.disband_requests.insert(id.clone(), None);
            marmot.cleared_disband_candidates.insert(id.clone());
            marmot.cleared_transport_routes_for_group.insert(id.clone());
        }
        self.mls.lock_state().mark_group_deleted(gk);
        self.mls.bump_gen();
        Ok(())
    }

    fn forget_group_local(&self, id: &GroupId, at: Timestamp) -> StorageResult<bool> {
        let already = self.is_group_forgotten(id)?;
        self.delete_group(id)?;
        let mut marmot = self.lock_marmot();
        if !already {
            marmot.forgotten_groups.insert(id.clone(), (at, true));
        }
        Ok(!already)
    }

    fn is_group_forgotten(&self, id: &GroupId) -> StorageResult<bool> {
        if let Some((_, forgotten)) = self.lock_marmot().forgotten_groups.get(id) {
            return Ok(*forgotten);
        }
        self.base.is_group_forgotten(id)
    }

    fn group_local_reset_cutoff(&self, id: &GroupId) -> StorageResult<Option<Timestamp>> {
        if let Some((cutoff, _)) = self.lock_marmot().forgotten_groups.get(id) {
            return Ok(Some(*cutoff));
        }
        self.base.group_local_reset_cutoff(id)
    }

    fn max_group_local_reset_cutoff(&self) -> StorageResult<Option<Timestamp>> {
        let base_max = self.base.max_group_local_reset_cutoff()?;
        let overlay_max = self
            .lock_marmot()
            .forgotten_groups
            .values()
            .map(|(ts, _)| *ts)
            .max();
        Ok(base_max.into_iter().chain(overlay_max).max())
    }

    fn complete_group_local_reset(&self, id: &GroupId) -> StorageResult<()> {
        let cutoff = self.group_local_reset_cutoff(id)?.unwrap_or(Timestamp(0));
        self.lock_marmot()
            .forgotten_groups
            .insert(id.clone(), (cutoff, false));
        Ok(())
    }

    fn list_groups(&self) -> StorageResult<Vec<GroupId>> {
        let overlay = self.lock_marmot().groups.clone();
        if overlay.is_empty() {
            return self.base.list_groups();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for id in self.base.list_groups()? {
            seen.insert(id.clone());
            match overlay.get(&id) {
                Some(Some(_)) | None => out.push(id),
                Some(None) => {}
            }
        }
        for (id, entry) in overlay {
            if !seen.contains(&id) && entry.is_some() {
                out.push(id);
            }
        }
        Ok(out)
    }

    fn list_group_records(&self) -> StorageResult<Vec<Group>> {
        self.list_group_records_raw()
    }

    fn put_transport_group_route(
        &self,
        transport_group_id: &[u8],
        group_id: &GroupId,
        source_epoch: EpochId,
    ) -> StorageResult<()> {
        self.lock_marmot().transport_routes.insert(
            transport_group_id.to_vec(),
            Some(TransportGroupRoute {
                transport_group_id: transport_group_id.to_vec(),
                group_id: group_id.clone(),
                source_epoch,
            }),
        );
        Ok(())
    }

    fn list_transport_group_routes(&self) -> StorageResult<Vec<TransportGroupRoute>> {
        let (overlay, cleared) = {
            let marmot = self.lock_marmot();
            (
                marmot.transport_routes.clone(),
                marmot.cleared_transport_routes_for_group.clone(),
            )
        };
        if overlay.is_empty() && cleared.is_empty() {
            return self.base.list_transport_group_routes();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for route in self.base.list_transport_group_routes()? {
            seen.insert(route.transport_group_id.clone());
            match overlay.get(&route.transport_group_id) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None if cleared.contains(&route.group_id) => {}
                None => out.push(route),
            }
        }
        for (k, entry) in overlay {
            if !seen.contains(&k)
                && let Some(route) = entry
            {
                out.push(route);
            }
        }
        Ok(out)
    }

    fn delete_transport_group_route(&self, transport_group_id: &[u8]) -> StorageResult<()> {
        self.lock_marmot()
            .transport_routes
            .insert(transport_group_id.to_vec(), None);
        Ok(())
    }

    fn delete_transport_group_routes_below_epoch(
        &self,
        group_id: &GroupId,
        cutoff: EpochId,
    ) -> StorageResult<()> {
        let existing = self.list_transport_group_routes()?;
        let mut marmot = self.lock_marmot();
        for route in existing {
            if &route.group_id == group_id && route.source_epoch < cutoff {
                marmot
                    .transport_routes
                    .insert(route.transport_group_id, None);
            }
        }
        Ok(())
    }

    fn delete_transport_group_routes_for_group(&self, group_id: &GroupId) -> StorageResult<()> {
        let mut marmot = self.lock_marmot();
        marmot
            .cleared_transport_routes_for_group
            .insert(group_id.clone());
        for val in marmot.transport_routes.values_mut() {
            if val.as_ref().is_some_and(|r| &r.group_id == group_id) {
                *val = None;
            }
        }
        Ok(())
    }

    fn record_group_reinit_lineage(&self, edge: &GroupReInitLineageEdge) -> StorageResult<()> {
        self.lock_marmot()
            .reinit_lineage
            .insert(edge.predecessor_group_id.clone(), edge.clone());
        Ok(())
    }

    fn reinit_successor(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<GroupReInitLineageEdge>> {
        if let Some(edge) = self.lock_marmot().reinit_lineage.get(group_id) {
            return Ok(Some(edge.clone()));
        }
        self.base.reinit_successor(group_id)
    }

    fn list_group_reinit_lineage(&self) -> StorageResult<Vec<GroupReInitLineageEdge>> {
        let overlay = self.lock_marmot().reinit_lineage.clone();
        if overlay.is_empty() {
            return self.base.list_group_reinit_lineage();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for edge in self.base.list_group_reinit_lineage()? {
            seen.insert(edge.predecessor_group_id.clone());
            if let Some(updated) = overlay.get(&edge.predecessor_group_id) {
                out.push(updated.clone());
            } else {
                out.push(edge);
            }
        }
        for (gid, edge) in overlay {
            if !seen.contains(&gid) {
                out.push(edge);
            }
        }
        Ok(out)
    }
}

// ── CommittedRosterStorage ──────────────────────────────────────────────────

impl<S: StorageProvider> CommittedRosterStorage for OverlayStorage<'_, S> {
    fn committed_roster(&self, group_id: &GroupId) -> StorageResult<Option<CommittedRoster>> {
        if let Some(entry) = self.lock_marmot().committed_rosters.get(group_id) {
            return Ok(entry.clone());
        }
        self.base.committed_roster(group_id)
    }

    fn committed_roster_revision(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<RosterRevision>> {
        if let Some(entry) = self.lock_marmot().committed_rosters.get(group_id) {
            return Ok(entry.as_ref().map(|r| r.revision));
        }
        self.base.committed_roster_revision(group_id)
    }

    fn put_committed_roster(
        &self,
        group_id: &GroupId,
        members: &CommittedMembers,
    ) -> StorageResult<CommittedRosterWrite> {
        let existing = self.committed_roster(group_id)?;
        if let Some(current) = &existing
            && &current.members == members
        {
            return Ok(CommittedRosterWrite::Unchanged(current.revision));
        }
        let mut marmot = self.lock_marmot();
        let rev = RosterRevision(
            marmot
                .next_roster_revision
                .max(existing.as_ref().map_or(0, |r| r.revision.0) + 1),
        );
        marmot.next_roster_revision = rev.0.saturating_add(1);
        marmot.committed_rosters.insert(
            group_id.clone(),
            Some(CommittedRoster {
                revision: rev,
                members: members.clone(),
            }),
        );
        if existing.is_some() {
            Ok(CommittedRosterWrite::Replaced(rev))
        } else {
            Ok(CommittedRosterWrite::Recorded(rev))
        }
    }
}

// ── MessageStorage ──────────────────────────────────────────────────────────

impl<S: StorageProvider> MessageStorage for OverlayStorage<'_, S> {
    fn put_message(&self, record: &MessageRecord) -> StorageResult<()> {
        let mut marmot = self.lock_marmot();
        if !marmot.messages.contains_key(&record.id) {
            marmot.inserted_message_order.push(record.id.clone());
        }
        marmot
            .messages
            .insert(record.id.clone(), Some(record.clone()));
        Ok(())
    }

    fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord> {
        if let Some(entry) = self.lock_marmot().messages.get(id) {
            return entry.clone().ok_or(StorageError::NotFound);
        }
        self.base.get_message(id)
    }

    fn get_messages(&self, ids: &[MessageId]) -> StorageResult<HashMap<MessageId, MessageRecord>> {
        if self.lock_marmot().messages.is_empty() {
            return self.base.get_messages(ids);
        }
        let mut out = HashMap::with_capacity(ids.len());
        let mut missing_in_overlay = Vec::new();
        {
            let marmot = self.lock_marmot();
            for id in ids {
                match marmot.messages.get(id) {
                    Some(Some(rec)) => {
                        out.insert(id.clone(), rec.clone());
                    }
                    Some(None) => {}
                    None => missing_in_overlay.push(id.clone()),
                }
            }
        }
        if !missing_in_overlay.is_empty() {
            out.extend(self.base.get_messages(&missing_in_overlay)?);
        }
        Ok(out)
    }

    fn delete_message(&self, id: &MessageId) -> StorageResult<()> {
        self.lock_marmot().messages.insert(id.clone(), None);
        Ok(())
    }

    fn update_message_state(&self, id: &MessageId, new_state: MessageState) -> StorageResult<()> {
        let mut record = self.get_message(id)?;
        record.state = new_state;
        self.put_message(&record)
    }

    fn list_messages(
        &self,
        group_id: &GroupId,
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        let (overlay, order) = {
            let marmot = self.lock_marmot();
            if marmot.messages.is_empty() {
                return self.base.list_messages(group_id, at_or_after_epoch);
            }
            (
                marmot.messages.clone(),
                marmot.inserted_message_order.clone(),
            )
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for record in self.base.list_messages(group_id, at_or_after_epoch)? {
            seen.insert(record.id.clone());
            match overlay.get(&record.id) {
                Some(Some(updated))
                    if &updated.group_id == group_id && updated.epoch >= at_or_after_epoch =>
                {
                    out.push(updated.clone());
                }
                Some(_) => {}
                None => out.push(record),
            }
        }
        for id in order {
            if !seen.contains(&id)
                && let Some(Some(record)) = overlay.get(&id)
                && &record.group_id == group_id
                && record.epoch >= at_or_after_epoch
            {
                out.push(record.clone());
            }
        }
        Ok(out)
    }

    fn has_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<bool> {
        if self.lock_marmot().messages.is_empty() {
            return self
                .base
                .has_messages_in_states(group_id, states, at_or_after_epoch);
        }
        Ok(self
            .list_messages(group_id, at_or_after_epoch)?
            .iter()
            .any(|r| states.contains(&r.state)))
    }

    fn list_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        if self.lock_marmot().messages.is_empty() {
            return self
                .base
                .list_messages_in_states(group_id, states, at_or_after_epoch);
        }
        Ok(self
            .list_messages(group_id, at_or_after_epoch)?
            .into_iter()
            .filter(|r| states.contains(&r.state))
            .collect())
    }

    fn list_openmls_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
        filter: OpenMlsContentFilter,
    ) -> StorageResult<Vec<MessageRecord>> {
        if self.lock_marmot().messages.is_empty() {
            return self.base.list_openmls_messages_in_states(
                group_id,
                states,
                at_or_after_epoch,
                filter,
            );
        }
        let messages = self.list_messages_in_states(group_id, states, at_or_after_epoch)?;
        Ok(messages
            .into_iter()
            .filter(|record| matches_openmls_content_filter(record, filter))
            .collect())
    }

    fn load_group_hydration_messages(
        &self,
        group_id: &GroupId,
        scan_floor: EpochId,
        ceiling: EpochId,
    ) -> StorageResult<HydrationMessages> {
        if self.lock_marmot().messages.is_empty() {
            return self
                .base
                .load_group_hydration_messages(group_id, scan_floor, ceiling);
        }
        let records = self.list_messages(group_id, EpochId(0))?;
        let has_deferred_peels = records
            .iter()
            .any(|record| record.state == MessageState::PeelDeferred);
        Ok(HydrationMessages {
            records,
            has_deferred_peels,
        })
    }

    fn visit_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
        visitor: &mut dyn FnMut(MessageRecord) -> bool,
    ) -> StorageResult<()> {
        if self.lock_marmot().messages.is_empty() {
            return self.base.visit_messages_in_states(
                group_id,
                states,
                at_or_after_epoch,
                visitor,
            );
        }
        for record in self.list_messages_in_states(group_id, states, at_or_after_epoch)? {
            if !visitor(record) {
                break;
            }
        }
        Ok(())
    }

    fn list_deferred_message_metadata(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<DeferredMessageMetadata>> {
        if self.lock_marmot().messages.is_empty() {
            return self.base.list_deferred_message_metadata(group_id);
        }
        Ok(self
            .list_messages_in_states(group_id, &[MessageState::PeelDeferred], EpochId(0))?
            .into_iter()
            .map(DeferredMessageMetadata::from)
            .collect())
    }

    fn put_pending_application_event(&self, event: &GroupEvent) -> StorageResult<()> {
        let key = pending_event_key(event)?;
        let mut marmot = self.lock_marmot();
        if !marmot.pending_app_events.contains_key(&key) {
            marmot.inserted_pending_app_event_order.push(key.clone());
        }
        marmot.pending_app_events.insert(key, Some(event.clone()));
        Ok(())
    }

    fn list_pending_application_events(&self) -> StorageResult<Vec<GroupEvent>> {
        let (overlay, order) = {
            let marmot = self.lock_marmot();
            if marmot.pending_app_events.is_empty() {
                return self.base.list_pending_application_events();
            }
            (
                marmot.pending_app_events.clone(),
                marmot.inserted_pending_app_event_order.clone(),
            )
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for event in self.base.list_pending_application_events()? {
            if let Ok(key) = pending_event_key(&event) {
                seen.insert(key.clone());
                match overlay.get(&key) {
                    Some(Some(updated)) => out.push(updated.clone()),
                    Some(None) => {}
                    None => out.push(event),
                }
            } else {
                out.push(event);
            }
        }
        for key in order {
            if !seen.contains(&key)
                && let Some(Some(event)) = overlay.get(&key)
            {
                out.push(event.clone());
            }
        }
        Ok(out)
    }

    fn pending_application_authority_batch(
        &self,
        after: Option<&MessageId>,
        limit: usize,
    ) -> StorageResult<Vec<PendingAppMessageAuthority>> {
        self.base.pending_application_authority_batch(after, limit)
    }

    fn delete_pending_application_events(&self, ids: &[MessageId]) -> StorageResult<()> {
        let mut marmot = self.lock_marmot();
        for id in ids {
            marmot.pending_app_events.insert(id.clone(), None);
        }
        Ok(())
    }

    fn put_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<()> {
        self.lock_marmot().ingress_dedup_markers.insert(id.clone());
        Ok(())
    }

    fn has_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<bool> {
        if self.lock_marmot().ingress_dedup_markers.contains(id) {
            return Ok(true);
        }
        self.base.has_ingress_dedup_marker(id)
    }

    fn put_processed_transport_id(
        &self,
        _group_id: &GroupId,
        transport_id: &MessageId,
    ) -> StorageResult<()> {
        self.lock_marmot()
            .processed_transport_ids
            .insert(transport_id.clone());
        Ok(())
    }

    fn has_processed_transport_id(&self, transport_id: &MessageId) -> StorageResult<bool> {
        if self
            .lock_marmot()
            .processed_transport_ids
            .contains(transport_id)
        {
            return Ok(true);
        }
        self.base.has_processed_transport_id(transport_id)
    }

    fn create_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.create_group_state_snapshot(group_id, name)
    }

    fn create_group_state_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        let group = self.read_group_raw(group_id)?;
        let convergence_policy = self.convergence_policy(group_id)?;
        let validated_tree_marker = self.validated_tree_marker(group_id)?;
        let gk = Self::mls_group_key_from_marmot(group_id)?;
        let mls_slice = self.mls.lock_state().capture_group_slice(&gk);
        self.lock_marmot().snapshots.insert(
            (group_id.clone(), name.to_string()),
            Some(OverlaySnapshot {
                group,
                convergence_policy,
                validated_tree_marker,
                mls_slice,
            }),
        );
        Ok(())
    }

    fn list_group_snapshots(&self, group_id: &GroupId) -> StorageResult<Vec<String>> {
        let overlay = self.lock_marmot().snapshots.clone();
        if overlay.is_empty() {
            return self.base.list_group_snapshots(group_id);
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for name in self.base.list_group_snapshots(group_id)? {
            seen.insert(name.clone());
            match overlay.get(&(group_id.clone(), name.clone())) {
                Some(Some(_)) | None => out.push(name),
                Some(None) => {}
            }
        }
        for ((gid, name), entry) in overlay {
            if &gid == group_id && !seen.contains(&name) && entry.is_some() {
                out.push(name);
            }
        }
        Ok(out)
    }

    fn group_snapshot_fingerprint(
        &self,
        group_id: &GroupId,
        name: &str,
    ) -> StorageResult<Option<[u8; 32]>> {
        if self
            .lock_marmot()
            .snapshots
            .contains_key(&(group_id.clone(), name.to_string()))
        {
            return Ok(None);
        }
        self.base.group_snapshot_fingerprint(group_id, name)
    }

    fn rollback_group_to_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.rollback_group_state_to_snapshot(group_id, name)
    }

    fn rollback_group_state_to_snapshot(
        &self,
        group_id: &GroupId,
        name: &str,
    ) -> StorageResult<()> {
        let overlay_entry = self
            .lock_marmot()
            .snapshots
            .get(&(group_id.clone(), name.to_string()))
            .cloned();
        if let Some(entry) = overlay_entry {
            let Some(snap) = entry else {
                return Err(StorageError::SnapshotMissing(name.to_string()));
            };
            let gk = Self::mls_group_key_from_marmot(group_id)?;
            {
                let mut marmot = self.lock_marmot();
                marmot.groups.insert(group_id.clone(), Some(snap.group));
                marmot
                    .convergence_policies
                    .insert(group_id.clone(), snap.convergence_policy);
                marmot
                    .validated_tree_markers
                    .insert(group_id.clone(), snap.validated_tree_marker);
            }
            self.mls
                .lock_state()
                .restore_group_slice(gk, &snap.mls_slice);
            self.mls.bump_gen();
            return Ok(());
        }
        let image = self
            .base
            .load_group_state_snapshot_readonly(group_id, name)?
            .ok_or_else(|| {
                StorageError::Backend(
                    "backing store does not support read-only snapshot loading".into(),
                )
            })?;
        self.install_snapshot_image(group_id, image)
    }

    fn release_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.lock_marmot()
            .snapshots
            .insert((group_id.clone(), name.to_string()), None);
        Ok(())
    }

    fn create_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint: &GroupStateCheckpointRef,
    ) -> StorageResult<()> {
        let group = self.read_group_raw(group_id)?;
        let validated_tree_marker = self.validated_tree_marker(group_id)?;
        let gk = Self::mls_group_key_from_marmot(group_id)?;
        let mls_slice = self.mls.lock_state().capture_group_slice(&gk);
        self.lock_marmot().checkpoints.insert(
            (group_id.clone(), checkpoint.id.clone()),
            Some(OverlayCheckpoint {
                meta: checkpoint.clone(),
                group,
                validated_tree_marker,
                mls_slice,
            }),
        );
        Ok(())
    }

    fn restore_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint_id: &str,
    ) -> StorageResult<()> {
        let overlay_entry = self
            .lock_marmot()
            .checkpoints
            .get(&(group_id.clone(), checkpoint_id.to_string()))
            .cloned();
        if let Some(entry) = overlay_entry {
            let Some(cp) = entry else {
                return Err(StorageError::SnapshotMissing(checkpoint_id.to_string()));
            };
            let gk = Self::mls_group_key_from_marmot(group_id)?;
            {
                let mut marmot = self.lock_marmot();
                marmot.groups.insert(group_id.clone(), Some(cp.group));
                marmot
                    .validated_tree_markers
                    .insert(group_id.clone(), cp.validated_tree_marker);
            }
            self.mls.lock_state().restore_group_slice(gk, &cp.mls_slice);
            self.mls.bump_gen();
            return Ok(());
        }
        let image = self
            .base
            .load_group_state_checkpoint_readonly(group_id, checkpoint_id)?
            .ok_or_else(|| {
                StorageError::Backend(
                    "backing store does not support read-only checkpoint loading".into(),
                )
            })?;
        self.install_checkpoint_image(group_id, image)
    }

    fn list_group_state_checkpoints(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<GroupStateCheckpointRef>> {
        let overlay = self.lock_marmot().checkpoints.clone();
        if overlay.is_empty() {
            return self.base.list_group_state_checkpoints(group_id);
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for cp in self.base.list_group_state_checkpoints(group_id)? {
            seen.insert(cp.id.clone());
            match overlay.get(&(group_id.clone(), cp.id.clone())) {
                Some(Some(updated)) => out.push(updated.meta.clone()),
                Some(None) => {}
                None => out.push(cp),
            }
        }
        for ((gid, id), entry) in overlay {
            if &gid == group_id
                && !seen.contains(&id)
                && let Some(cp) = entry
            {
                out.push(cp.meta);
            }
        }
        Ok(out)
    }

    fn release_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint_id: &str,
    ) -> StorageResult<()> {
        self.lock_marmot()
            .checkpoints
            .insert((group_id.clone(), checkpoint_id.to_string()), None);
        Ok(())
    }
}

// ── OutboundIntentStorage ───────────────────────────────────────────────────

impl<S: StorageProvider> OutboundIntentStorage for OverlayStorage<'_, S> {
    fn put_queued_outbound_intent(&self, record: &QueuedOutboundIntent) -> StorageResult<()> {
        let mut marmot = self.lock_marmot();
        if !marmot.queued_intents.contains_key(&record.id) {
            marmot.inserted_queued_intent_order.push(record.id.clone());
        }
        marmot
            .queued_intents
            .insert(record.id.clone(), Some(record.clone()));
        Ok(())
    }

    fn list_queued_outbound_intents(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<QueuedOutboundIntent>> {
        let (overlay, order) = {
            let marmot = self.lock_marmot();
            if marmot.queued_intents.is_empty() {
                return self.base.list_queued_outbound_intents(group_id);
            }
            (
                marmot.queued_intents.clone(),
                marmot.inserted_queued_intent_order.clone(),
            )
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in self.base.list_queued_outbound_intents(group_id)? {
            seen.insert(item.id.clone());
            match overlay.get(&item.id) {
                Some(Some(updated)) if &updated.group_id == group_id => out.push(updated.clone()),
                Some(_) => {}
                None => out.push(item),
            }
        }
        for id in order {
            if !seen.contains(&id)
                && let Some(Some(item)) = overlay.get(&id)
                && &item.group_id == group_id
            {
                out.push(item.clone());
            }
        }
        Ok(out)
    }

    fn delete_queued_outbound_intent(&self, id: &MessageId) -> StorageResult<()> {
        self.lock_marmot().queued_intents.insert(id.clone(), None);
        Ok(())
    }

    fn put_own_commit_intent(&self, record: &OwnCommitIntent) -> StorageResult<()> {
        let mut marmot = self.lock_marmot();
        if !marmot.own_commit_intents.contains_key(&record.commit_id) {
            marmot
                .inserted_own_commit_intent_order
                .push(record.commit_id.clone());
        }
        marmot
            .own_commit_intents
            .insert(record.commit_id.clone(), Some(record.clone()));
        Ok(())
    }

    fn own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<Option<OwnCommitIntent>> {
        if let Some(entry) = self.lock_marmot().own_commit_intents.get(commit_id) {
            return Ok(entry.clone());
        }
        self.base.own_commit_intent(commit_id)
    }

    fn list_own_commit_intents(
        &self,
        group_id: Option<&GroupId>,
    ) -> StorageResult<Vec<OwnCommitIntent>> {
        let (overlay, order) = {
            let marmot = self.lock_marmot();
            if marmot.own_commit_intents.is_empty() {
                return self.base.list_own_commit_intents(group_id);
            }
            (
                marmot.own_commit_intents.clone(),
                marmot.inserted_own_commit_intent_order.clone(),
            )
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in self.base.list_own_commit_intents(group_id)? {
            seen.insert(item.commit_id.clone());
            match overlay.get(&item.commit_id) {
                Some(Some(updated)) if group_id.is_none_or(|gid| &updated.group_id == gid) => {
                    out.push(updated.clone());
                }
                Some(_) => {}
                None => out.push(item),
            }
        }
        for id in order {
            if !seen.contains(&id)
                && let Some(Some(item)) = overlay.get(&id)
                && group_id.is_none_or(|gid| &item.group_id == gid)
            {
                out.push(item.clone());
            }
        }
        Ok(out)
    }

    fn delete_own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<()> {
        self.lock_marmot()
            .own_commit_intents
            .insert(commit_id.clone(), None);
        Ok(())
    }

    fn put_change_not_delivered(&self, record: &ChangeNotDelivered) -> StorageResult<()> {
        let key = (record.group_id.clone(), record.commit_id.clone());
        let mut marmot = self.lock_marmot();
        if !marmot.changes_not_delivered.contains_key(&key) {
            marmot.inserted_change_not_delivered_order.push(key.clone());
        }
        marmot
            .changes_not_delivered
            .entry(key)
            .or_insert_with(|| Some(record.clone()));
        Ok(())
    }

    fn changes_not_delivered(&self, group_id: &GroupId) -> StorageResult<Vec<ChangeNotDelivered>> {
        let (overlay, order) = {
            let marmot = self.lock_marmot();
            if marmot.changes_not_delivered.is_empty() {
                return self.base.changes_not_delivered(group_id);
            }
            (
                marmot.changes_not_delivered.clone(),
                marmot.inserted_change_not_delivered_order.clone(),
            )
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in self.base.changes_not_delivered(group_id)? {
            let key = (item.group_id.clone(), item.commit_id.clone());
            seen.insert(key.clone());
            match overlay.get(&key) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(item),
            }
        }
        for key in order {
            if &key.0 == group_id
                && !seen.contains(&key)
                && let Some(Some(item)) = overlay.get(&key)
            {
                out.push(item.clone());
            }
        }
        Ok(out)
    }

    fn delete_change_not_delivered(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<bool> {
        let existed = self
            .changes_not_delivered(group_id)?
            .iter()
            .any(|c| &c.commit_id == commit_id);
        self.lock_marmot()
            .changes_not_delivered
            .insert((group_id.clone(), commit_id.clone()), None);
        Ok(existed)
    }
}

// ── OutboundFanoutStorage ───────────────────────────────────────────────────

impl<S: StorageProvider> OutboundFanoutStorage for OverlayStorage<'_, S> {
    fn put_outbound_fanout(&self, fanout: &OutboundFanout) -> StorageResult<()> {
        let id = fanout.message_id().clone();
        let mut marmot = self.lock_marmot();
        if !marmot.outbound_fanouts.contains_key(&id) {
            marmot.inserted_outbound_fanout_order.push(id.clone());
        }
        marmot.outbound_fanouts.insert(id, Some(fanout.clone()));
        Ok(())
    }

    fn outbound_fanout(&self, message_id: &MessageId) -> StorageResult<Option<OutboundFanout>> {
        if let Some(entry) = self.lock_marmot().outbound_fanouts.get(message_id) {
            return Ok(entry.clone());
        }
        self.base.outbound_fanout(message_id)
    }

    fn list_outbound_fanouts(&self) -> StorageResult<Vec<OutboundFanout>> {
        let (overlay, order) = {
            let marmot = self.lock_marmot();
            if marmot.outbound_fanouts.is_empty() {
                return self.base.list_outbound_fanouts();
            }
            (
                marmot.outbound_fanouts.clone(),
                marmot.inserted_outbound_fanout_order.clone(),
            )
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in self.base.list_outbound_fanouts()? {
            let id = item.message_id().clone();
            seen.insert(id.clone());
            match overlay.get(&id) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(item),
            }
        }
        for id in order {
            if !seen.contains(&id)
                && let Some(Some(item)) = overlay.get(&id)
            {
                out.push(item.clone());
            }
        }
        Ok(out)
    }

    fn list_outbound_fanouts_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<OutboundFanout>> {
        if self.lock_marmot().outbound_fanouts.is_empty() {
            return self.base.list_outbound_fanouts_for_group(group_id);
        }
        Ok(self
            .list_outbound_fanouts()?
            .into_iter()
            .filter(|f| f.group_id() == Some(group_id))
            .collect())
    }

    fn delete_outbound_fanout(&self, message_id: &MessageId) -> StorageResult<()> {
        self.lock_marmot()
            .outbound_fanouts
            .insert(message_id.clone(), None);
        Ok(())
    }
}

// ── Remaining Marmot storage traits ─────────────────────────────────────────

impl<S: StorageProvider> LeaveRequestStorage for OverlayStorage<'_, S> {
    fn put_leave_request(&self, request: &LeaveRequest) -> StorageResult<()> {
        self.lock_marmot()
            .leave_requests
            .insert(request.group_id.clone(), Some(request.clone()));
        Ok(())
    }

    fn leave_request(&self, group_id: &GroupId) -> StorageResult<Option<LeaveRequest>> {
        if let Some(entry) = self.lock_marmot().leave_requests.get(group_id) {
            return Ok(entry.clone());
        }
        self.base.leave_request(group_id)
    }

    fn clear_leave_request(&self, group_id: &GroupId) -> StorageResult<()> {
        self.lock_marmot()
            .leave_requests
            .insert(group_id.clone(), None);
        Ok(())
    }
}

impl<S: StorageProvider> DisbandRequestStorage for OverlayStorage<'_, S> {
    fn put_disband_request(&self, request: &DisbandRequest) -> StorageResult<()> {
        self.lock_marmot()
            .disband_requests
            .insert(request.group_id.clone(), Some(request.clone()));
        Ok(())
    }

    fn disband_request(&self, group_id: &GroupId) -> StorageResult<Option<DisbandRequest>> {
        if let Some(entry) = self.lock_marmot().disband_requests.get(group_id) {
            return Ok(entry.clone());
        }
        self.base.disband_request(group_id)
    }

    fn clear_disband_request(&self, group_id: &GroupId) -> StorageResult<()> {
        self.lock_marmot()
            .disband_requests
            .insert(group_id.clone(), None);
        Ok(())
    }
}

impl<S: StorageProvider> DisbandCandidateStorage for OverlayStorage<'_, S> {
    fn put_disband_candidate(&self, candidate: &DisbandCandidate) -> StorageResult<()> {
        self.lock_marmot().disband_candidates.insert(
            (candidate.group_id.clone(), candidate.commit_id.clone()),
            Some(candidate.clone()),
        );
        Ok(())
    }

    fn disband_candidate(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<Option<DisbandCandidate>> {
        let marmot = self.lock_marmot();
        if let Some(entry) = marmot
            .disband_candidates
            .get(&(group_id.clone(), commit_id.clone()))
        {
            return Ok(entry.clone());
        }
        if marmot.cleared_disband_candidates.contains(group_id) {
            return Ok(None);
        }
        drop(marmot);
        self.base.disband_candidate(group_id, commit_id)
    }

    fn list_disband_candidates(&self, group_id: &GroupId) -> StorageResult<Vec<DisbandCandidate>> {
        let (overlay, cleared) = {
            let marmot = self.lock_marmot();
            (
                marmot.disband_candidates.clone(),
                marmot.cleared_disband_candidates.contains(group_id),
            )
        };
        if overlay.is_empty() && !cleared {
            return self.base.list_disband_candidates(group_id);
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        if !cleared {
            for item in self.base.list_disband_candidates(group_id)? {
                let key = (item.group_id.clone(), item.commit_id.clone());
                seen.insert(key.clone());
                match overlay.get(&key) {
                    Some(Some(updated)) => out.push(updated.clone()),
                    Some(None) => {}
                    None => out.push(item),
                }
            }
        }
        for (key, entry) in overlay {
            if &key.0 == group_id
                && !seen.contains(&key)
                && let Some(item) = entry
            {
                out.push(item);
            }
        }
        Ok(out)
    }

    fn clear_disband_candidates(&self, group_id: &GroupId) -> StorageResult<()> {
        let mut marmot = self.lock_marmot();
        marmot.cleared_disband_candidates.insert(group_id.clone());
        marmot
            .disband_candidates
            .retain(|(gid, _), _| gid != group_id);
        Ok(())
    }
}

impl<S: StorageProvider> DisbandTombstoneStorage for OverlayStorage<'_, S> {
    fn put_disband_tombstone(
        &self,
        group_id: &GroupId,
        tombstone: &DisbandTombstone,
    ) -> StorageResult<()> {
        let existing_announced = self
            .disband_tombstone(group_id)?
            .is_some_and(|t| t.announced);
        let mut next = tombstone.clone();
        if existing_announced {
            next.announced = true;
        }
        self.lock_marmot()
            .disband_tombstones
            .insert(group_id.clone(), next);
        Ok(())
    }

    fn disband_tombstone(&self, group_id: &GroupId) -> StorageResult<Option<DisbandTombstone>> {
        if let Some(t) = self.lock_marmot().disband_tombstones.get(group_id) {
            return Ok(Some(t.clone()));
        }
        self.base.disband_tombstone(group_id)
    }

    fn list_disband_tombstones(&self) -> StorageResult<Vec<(GroupId, DisbandTombstone)>> {
        let overlay = self.lock_marmot().disband_tombstones.clone();
        if overlay.is_empty() {
            return self.base.list_disband_tombstones();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for (gid, t) in self.base.list_disband_tombstones()? {
            seen.insert(gid.clone());
            if let Some(updated) = overlay.get(&gid) {
                out.push((gid, updated.clone()));
            } else {
                out.push((gid, t));
            }
        }
        for (gid, t) in overlay {
            if !seen.contains(&gid) {
                out.push((gid, t));
            }
        }
        Ok(out)
    }

    fn mark_disband_tombstone_announced(&self, group_id: &GroupId) -> StorageResult<()> {
        if let Some(mut t) = self.disband_tombstone(group_id)? {
            t.announced = true;
            self.lock_marmot()
                .disband_tombstones
                .insert(group_id.clone(), t);
        }
        Ok(())
    }
}

impl<S: StorageProvider> WelcomeStorage for OverlayStorage<'_, S> {
    fn put_welcome(&self, welcome: &PendingWelcome) -> StorageResult<()> {
        let mut marmot = self.lock_marmot();
        if !marmot.welcomes.contains_key(&welcome.message_id) {
            marmot
                .inserted_welcome_order
                .push(welcome.message_id.clone());
        }
        marmot
            .welcomes
            .insert(welcome.message_id.clone(), Some(welcome.clone()));
        Ok(())
    }

    fn take_welcome(&self, id: &MessageId) -> StorageResult<PendingWelcome> {
        let found = {
            let overlay = self.lock_marmot().welcomes.get(id).cloned();
            match overlay {
                Some(Some(w)) => w,
                Some(None) => return Err(StorageError::NotFound),
                None => self
                    .base
                    .list_welcomes()?
                    .into_iter()
                    .find(|w| &w.message_id == id)
                    .ok_or(StorageError::NotFound)?,
            }
        };
        self.lock_marmot().welcomes.insert(id.clone(), None);
        Ok(found)
    }

    fn list_welcomes(&self) -> StorageResult<Vec<PendingWelcome>> {
        let (overlay, order) = {
            let marmot = self.lock_marmot();
            if marmot.welcomes.is_empty() {
                return self.base.list_welcomes();
            }
            (
                marmot.welcomes.clone(),
                marmot.inserted_welcome_order.clone(),
            )
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for w in self.base.list_welcomes()? {
            seen.insert(w.message_id.clone());
            match overlay.get(&w.message_id) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(w),
            }
        }
        for id in order {
            if !seen.contains(&id)
                && let Some(Some(w)) = overlay.get(&id)
            {
                out.push(w.clone());
            }
        }
        Ok(out)
    }
}

impl<S: StorageProvider> CapabilityStorage for OverlayStorage<'_, S> {
    fn register_feature(&self, feature: Feature, req: CapabilityRequirement) -> StorageResult<()> {
        self.lock_marmot().features.insert(feature, req);
        Ok(())
    }

    fn feature_requirement(
        &self,
        feature: &Feature,
    ) -> StorageResult<Option<CapabilityRequirement>> {
        if let Some(req) = self.lock_marmot().features.get(feature) {
            return Ok(Some(req.clone()));
        }
        self.base.feature_requirement(feature)
    }
}

impl<S: StorageProvider> ConvergencePolicyStorage for OverlayStorage<'_, S> {
    fn put_convergence_policy(&self, group_id: &GroupId, policy: &[u8]) -> StorageResult<()> {
        self.lock_marmot()
            .convergence_policies
            .insert(group_id.clone(), Some(policy.to_vec()));
        Ok(())
    }

    fn convergence_policy(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        if let Some(entry) = self.lock_marmot().convergence_policies.get(group_id) {
            return Ok(entry.clone());
        }
        self.base.convergence_policy(group_id)
    }
}

impl<S: StorageProvider> ConvergencePassStorage for OverlayStorage<'_, S> {
    fn convergence_pass(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<DurableConvergencePass>> {
        if let Some(entry) = self.lock_marmot().convergence_passes.get(group_id) {
            return Ok(entry.clone());
        }
        self.base.convergence_pass(group_id)
    }

    fn put_convergence_pass(&self, pass: &DurableConvergencePass) -> StorageResult<()> {
        self.lock_marmot()
            .convergence_passes
            .insert(pass.group_id.clone(), Some(pass.clone()));
        Ok(())
    }

    fn list_convergence_passes(&self) -> StorageResult<Vec<DurableConvergencePass>> {
        let overlay = self.lock_marmot().convergence_passes.clone();
        if overlay.is_empty() {
            return self.base.list_convergence_passes();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for pass in self.base.list_convergence_passes()? {
            seen.insert(pass.group_id.clone());
            match overlay.get(&pass.group_id) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(pass),
            }
        }
        for (gid, entry) in overlay {
            if !seen.contains(&gid)
                && let Some(pass) = entry
            {
                out.push(pass);
            }
        }
        Ok(out)
    }

    fn delete_convergence_pass(&self, group_id: &GroupId) -> StorageResult<()> {
        self.lock_marmot()
            .convergence_passes
            .insert(group_id.clone(), None);
        Ok(())
    }
}

impl<S: StorageProvider> DeferredPeelGenerationStorage for OverlayStorage<'_, S> {
    fn deferred_peel_generation(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<DeferredPeelGeneration>> {
        if let Some(entry) = self.lock_marmot().deferred_peel_generations.get(group_id) {
            return Ok(entry.clone());
        }
        self.base.deferred_peel_generation(group_id)
    }

    fn put_deferred_peel_generation(
        &self,
        generation: &DeferredPeelGeneration,
    ) -> StorageResult<()> {
        self.lock_marmot()
            .deferred_peel_generations
            .insert(generation.group_id.clone(), Some(generation.clone()));
        Ok(())
    }

    fn delete_deferred_peel_generation(&self, group_id: &GroupId) -> StorageResult<()> {
        self.lock_marmot()
            .deferred_peel_generations
            .insert(group_id.clone(), None);
        Ok(())
    }
}

impl<S: StorageProvider> MemberValidationCacheStorage for OverlayStorage<'_, S> {
    fn put_validated_tree_marker(&self, group_id: &GroupId, marker: &[u8]) -> StorageResult<()> {
        self.lock_marmot()
            .validated_tree_markers
            .insert(group_id.clone(), Some(marker.to_vec()));
        Ok(())
    }

    fn validated_tree_marker(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        if let Some(entry) = self.lock_marmot().validated_tree_markers.get(group_id) {
            return Ok(entry.clone());
        }
        self.base.validated_tree_marker(group_id)
    }
}

impl<S: StorageProvider> AccountDeviceSignerStorage for OverlayStorage<'_, S> {
    fn put_account_device_signer(&self, binding: &AccountDeviceSignerBinding) -> StorageResult<()> {
        self.lock_marmot()
            .signer_bindings
            .insert(binding.marmot_identity.clone(), binding.clone());
        Ok(())
    }

    fn account_device_signer(
        &self,
        marmot_identity: &MemberId,
    ) -> StorageResult<Option<AccountDeviceSignerBinding>> {
        if let Some(binding) = self.lock_marmot().signer_bindings.get(marmot_identity) {
            return Ok(Some(binding.clone()));
        }
        self.base.account_device_signer(marmot_identity)
    }
}

impl<S: StorageProvider> AccountDeviceHistoryKeyStorage for OverlayStorage<'_, S> {
    fn put_account_device_history_key_if_absent(
        &self,
        key: &AccountDeviceHistoryKey,
    ) -> StorageResult<AccountDeviceHistoryKey> {
        if let Some(existing) =
            self.account_device_history_key(&key.marmot_identity, key.ciphersuite)?
        {
            return Ok(existing);
        }
        self.lock_marmot()
            .history_keys
            .insert((key.marmot_identity.clone(), key.ciphersuite), key.clone());
        Ok(key.clone())
    }

    fn account_device_history_key(
        &self,
        marmot_identity: &MemberId,
        ciphersuite: u16,
    ) -> StorageResult<Option<AccountDeviceHistoryKey>> {
        if let Some(key) = self
            .lock_marmot()
            .history_keys
            .get(&(marmot_identity.clone(), ciphersuite))
        {
            return Ok(Some(key.clone()));
        }
        self.base
            .account_device_history_key(marmot_identity, ciphersuite)
    }
}

impl<S: StorageProvider> DeviceGroupWelcomeStorage for OverlayStorage<'_, S> {
    fn put_device_group_welcome_expectation(
        &self,
        expectation: &DeviceGroupWelcomeExpectation,
    ) -> StorageResult<()> {
        self.lock_marmot()
            .device_group_welcome_expectations
            .insert(expectation.group_id.clone(), Some(expectation.clone()));
        Ok(())
    }

    fn device_group_welcome_expectation(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<DeviceGroupWelcomeExpectation>> {
        if let Some(entry) = self
            .lock_marmot()
            .device_group_welcome_expectations
            .get(group_id)
        {
            return Ok(entry.clone());
        }
        self.base.device_group_welcome_expectation(group_id)
    }

    fn device_group_welcome_expectations(
        &self,
    ) -> StorageResult<Vec<DeviceGroupWelcomeExpectation>> {
        let overlay = self.lock_marmot().device_group_welcome_expectations.clone();
        if overlay.is_empty() {
            return self.base.device_group_welcome_expectations();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in self.base.device_group_welcome_expectations()? {
            seen.insert(item.group_id.clone());
            match overlay.get(&item.group_id) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(item),
            }
        }
        for (gid, entry) in overlay {
            if !seen.contains(&gid)
                && let Some(item) = entry
            {
                out.push(item);
            }
        }
        Ok(out)
    }

    fn delete_device_group_welcome_expectation(&self, group_id: &GroupId) -> StorageResult<bool> {
        let existed = self.device_group_welcome_expectation(group_id)?.is_some();
        self.lock_marmot()
            .device_group_welcome_expectations
            .insert(group_id.clone(), None);
        Ok(existed)
    }
}

impl<S: StorageProvider> KeyPackageBundleStorage for OverlayStorage<'_, S> {
    fn stored_key_package_bundles(&self) -> StorageResult<Vec<StoredKeyPackageBundle>> {
        let deleted = self.lock_marmot().deleted_kp_bundles.clone();
        let mut out = self.base.stored_key_package_bundles()?;
        if !deleted.is_empty() {
            out.retain(|b| !deleted.contains(&b.storage_key));
        }
        Ok(out)
    }

    fn delete_stored_key_package_bundle(&self, storage_key: &[u8]) -> StorageResult<()> {
        self.lock_marmot()
            .deleted_kp_bundles
            .insert(storage_key.to_vec());
        Ok(())
    }

    fn put_welcome_wrap_key(&self, key: &LocalWelcomeWrapKey) -> StorageResult<()> {
        self.lock_marmot()
            .welcome_wrap_keys
            .insert(key.key_package_ref.clone(), Some(key.clone()));
        Ok(())
    }

    fn welcome_wrap_key(
        &self,
        key_package_ref: &[u8],
    ) -> StorageResult<Option<LocalWelcomeWrapKey>> {
        if let Some(entry) = self.lock_marmot().welcome_wrap_keys.get(key_package_ref) {
            return Ok(entry.clone());
        }
        self.base.welcome_wrap_key(key_package_ref)
    }

    fn list_welcome_wrap_keys(&self) -> StorageResult<Vec<LocalWelcomeWrapKey>> {
        let overlay = self.lock_marmot().welcome_wrap_keys.clone();
        if overlay.is_empty() {
            return self.base.list_welcome_wrap_keys();
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in self.base.list_welcome_wrap_keys()? {
            seen.insert(item.key_package_ref.clone());
            match overlay.get(&item.key_package_ref) {
                Some(Some(updated)) => out.push(updated.clone()),
                Some(None) => {}
                None => out.push(item),
            }
        }
        for (k, entry) in overlay {
            if !seen.contains(&k)
                && let Some(item) = entry
            {
                out.push(item);
            }
        }
        Ok(out)
    }

    fn delete_welcome_wrap_key(&self, key_package_ref: &[u8]) -> StorageResult<()> {
        self.lock_marmot()
            .welcome_wrap_keys
            .insert(key_package_ref.to_vec(), None);
        Ok(())
    }
}

impl<S: StorageProvider> RatchetTreeCustodyStorage for OverlayStorage<'_, S> {
    fn put_outbound_ratchet_tree_blob(&self, blob: &OutboundRatchetTreeBlob) -> StorageResult<()> {
        self.lock_marmot()
            .ratchet_tree_blobs
            .insert(blob.blob_sha256, Some(blob.clone()));
        Ok(())
    }

    fn get_outbound_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
    ) -> StorageResult<Option<OutboundRatchetTreeBlob>> {
        if let Some(entry) = self.lock_marmot().ratchet_tree_blobs.get(blob_sha256) {
            return Ok(entry.clone());
        }
        self.base.get_outbound_ratchet_tree_blob(blob_sha256)
    }

    fn find_outbound_ratchet_tree_blob_by_commit(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<Option<OutboundRatchetTreeBlob>> {
        if self.lock_marmot().ratchet_tree_blobs.is_empty() {
            return self
                .base
                .find_outbound_ratchet_tree_blob_by_commit(group_id, commit_id);
        }
        Ok(self
            .list_outbound_ratchet_tree_blobs(Some(group_id), None)?
            .into_iter()
            .find(|b| b.origin_commit_id.as_ref() == Some(commit_id)))
    }

    fn list_outbound_ratchet_tree_blobs(
        &self,
        group_id: Option<&GroupId>,
        state: Option<OutboundRatchetTreeBlobState>,
    ) -> StorageResult<Vec<OutboundRatchetTreeBlob>> {
        let overlay = self.lock_marmot().ratchet_tree_blobs.clone();
        if overlay.is_empty() {
            return self.base.list_outbound_ratchet_tree_blobs(group_id, state);
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for blob in self.base.list_outbound_ratchet_tree_blobs(group_id, None)? {
            seen.insert(blob.blob_sha256);
            match overlay.get(&blob.blob_sha256) {
                Some(Some(updated))
                    if group_id.is_none_or(|g| &updated.group_id == g)
                        && state.is_none_or(|s| updated.state == s) =>
                {
                    out.push(updated.clone());
                }
                Some(_) => {}
                None if state.is_none_or(|s| blob.state == s) => out.push(blob),
                None => {}
            }
        }
        for (hash, entry) in overlay {
            if !seen.contains(&hash)
                && let Some(blob) = entry
                && group_id.is_none_or(|g| &blob.group_id == g)
                && state.is_none_or(|s| blob.state == s)
            {
                out.push(blob);
            }
        }
        Ok(out)
    }

    fn list_outbound_ratchet_tree_blob_metadata(
        &self,
        group_id: Option<&GroupId>,
        state: Option<OutboundRatchetTreeBlobState>,
    ) -> StorageResult<Vec<OutboundRatchetTreeBlobMetadata>> {
        if self.lock_marmot().ratchet_tree_blobs.is_empty() {
            return self
                .base
                .list_outbound_ratchet_tree_blob_metadata(group_id, state);
        }
        Ok(self
            .list_outbound_ratchet_tree_blobs(group_id, state)?
            .into_iter()
            .map(|b| OutboundRatchetTreeBlobMetadata {
                blob_sha256: b.blob_sha256,
                blob_size: b.blob_size,
                group_id: b.group_id.clone(),
                source_epoch: b.source_epoch,
                target_epoch: b.target_epoch,
                origin_commit_id: b.origin_commit_id.clone(),
                locators: b.locators.clone(),
                attempted_locators: b.attempted_locators.clone(),
                state: b.state,
                created_at: b.created_at,
                uploaded_at: b.uploaded_at,
                available_until: b.available_until,
                last_verified_at: b.last_verified_at,
                repair_attempts: b.repair_attempts,
                delete_attempts: b.delete_attempts,
                next_retry_at: b.next_retry_at,
                condemn_reason: b.condemn_reason.clone(),
            })
            .collect())
    }

    fn record_ratchet_tree_blob_attempted_locators(
        &self,
        blob_sha256: &[u8; 32],
        attempted_locators: &[RatchetTreeLocator],
    ) -> StorageResult<()> {
        if let Some(mut blob) = self.get_outbound_ratchet_tree_blob(blob_sha256)? {
            for loc in attempted_locators {
                if !blob.attempted_locators.contains(loc) {
                    blob.attempted_locators.push(loc.clone());
                }
            }
            self.put_outbound_ratchet_tree_blob(&blob)?;
        }
        Ok(())
    }

    fn attach_ratchet_tree_blob_locators(
        &self,
        blob_sha256: &[u8; 32],
        locators: &[RatchetTreeLocator],
        uploaded_at: u64,
    ) -> StorageResult<()> {
        if let Some(mut blob) = self.get_outbound_ratchet_tree_blob(blob_sha256)? {
            blob.locators = locators.to_vec();
            blob.uploaded_at = Some(uploaded_at);
            blob.state = OutboundRatchetTreeBlobState::Uploaded;
            self.put_outbound_ratchet_tree_blob(&blob)?;
        }
        Ok(())
    }

    fn release_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
        _released_at: u64,
        available_until: u64,
    ) -> StorageResult<()> {
        if let Some(mut blob) = self.get_outbound_ratchet_tree_blob(blob_sha256)? {
            blob.state = OutboundRatchetTreeBlobState::Released;
            blob.available_until = Some(
                blob.available_until
                    .map_or(available_until, |cur| cur.max(available_until)),
            );
            self.put_outbound_ratchet_tree_blob(&blob)?;
        }
        Ok(())
    }

    fn record_ratchet_tree_blob_verification(
        &self,
        blob_sha256: &[u8; 32],
        verified_at: u64,
    ) -> StorageResult<()> {
        if let Some(mut blob) = self.get_outbound_ratchet_tree_blob(blob_sha256)? {
            blob.last_verified_at = Some(verified_at);
            blob.repair_attempts = 0;
            blob.next_retry_at = None;
            self.put_outbound_ratchet_tree_blob(&blob)?;
        }
        Ok(())
    }

    fn schedule_ratchet_tree_blob_retry(
        &self,
        blob_sha256: &[u8; 32],
        repair_attempts: u32,
        next_retry_at: u64,
    ) -> StorageResult<()> {
        if let Some(mut blob) = self.get_outbound_ratchet_tree_blob(blob_sha256)? {
            blob.repair_attempts = repair_attempts;
            blob.next_retry_at = Some(next_retry_at);
            self.put_outbound_ratchet_tree_blob(&blob)?;
        }
        Ok(())
    }

    fn condemn_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
        reason: &str,
        _cancel_active_custody: bool,
        _now: u64,
    ) -> StorageResult<()> {
        if let Some(mut blob) = self.get_outbound_ratchet_tree_blob(blob_sha256)? {
            blob.state = OutboundRatchetTreeBlobState::Condemned;
            blob.ciphertext.clear();
            blob.condemn_reason = Some(reason.to_string());
            self.put_outbound_ratchet_tree_blob(&blob)?;
        }
        Ok(())
    }

    fn update_ratchet_tree_blob_delete_progress(
        &self,
        blob_sha256: &[u8; 32],
        remaining_locators: &[RatchetTreeLocator],
        delete_attempts: u32,
        next_retry_at: Option<u64>,
    ) -> StorageResult<()> {
        if let Some(mut blob) = self.get_outbound_ratchet_tree_blob(blob_sha256)? {
            blob.locators = remaining_locators.to_vec();
            blob.delete_attempts = delete_attempts;
            blob.next_retry_at = next_retry_at;
            self.put_outbound_ratchet_tree_blob(&blob)?;
        }
        Ok(())
    }

    fn delete_outbound_ratchet_tree_blob(&self, blob_sha256: &[u8; 32]) -> StorageResult<()> {
        self.lock_marmot()
            .ratchet_tree_blobs
            .insert(*blob_sha256, None);
        Ok(())
    }

    fn put_ratchet_tree_invite_custody(
        &self,
        records: &[RatchetTreeInviteCustodyRecord],
    ) -> StorageResult<()> {
        let mut marmot = self.lock_marmot();
        for rec in records {
            marmot
                .ratchet_tree_custody
                .insert(rec.custody_id.clone(), Some(rec.clone()));
        }
        Ok(())
    }

    fn get_ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
    ) -> StorageResult<Option<RatchetTreeInviteCustodyRecord>> {
        if let Some(entry) = self.lock_marmot().ratchet_tree_custody.get(custody_id) {
            return Ok(entry.clone());
        }
        self.base.get_ratchet_tree_invite_custody(custody_id)
    }

    fn list_ratchet_tree_invite_custody(
        &self,
        group_id: Option<&GroupId>,
        state: Option<RatchetTreeInviteCustodyState>,
    ) -> StorageResult<Vec<RatchetTreeInviteCustodyRecord>> {
        let overlay = self.lock_marmot().ratchet_tree_custody.clone();
        if overlay.is_empty() {
            return self.base.list_ratchet_tree_invite_custody(group_id, state);
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for rec in self.base.list_ratchet_tree_invite_custody(group_id, None)? {
            seen.insert(rec.custody_id.clone());
            match overlay.get(&rec.custody_id) {
                Some(Some(updated))
                    if group_id.is_none_or(|g| &updated.group_id == g)
                        && state.is_none_or(|s| updated.state == s) =>
                {
                    out.push(updated.clone());
                }
                Some(_) => {}
                None if state.is_none_or(|s| rec.state == s) => out.push(rec),
                None => {}
            }
        }
        for (id, entry) in overlay {
            if !seen.contains(&id)
                && let Some(rec) = entry
                && group_id.is_none_or(|g| &rec.group_id == g)
                && state.is_none_or(|s| rec.state == s)
            {
                out.push(rec);
            }
        }
        Ok(out)
    }

    fn update_ratchet_tree_invite_custody_state(
        &self,
        custody_id: &str,
        state: RatchetTreeInviteCustodyState,
        observed_at: u64,
    ) -> StorageResult<()> {
        if let Some(mut rec) = self.get_ratchet_tree_invite_custody(custody_id)? {
            rec.state = state;
            rec.observed_at = observed_at;
            self.put_ratchet_tree_invite_custody(&[rec])?;
        }
        Ok(())
    }

    fn dismiss_expired_ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
        observed_at: u64,
    ) -> StorageResult<()> {
        let Some(mut rec) = self.get_ratchet_tree_invite_custody(custody_id)? else {
            return Err(StorageError::NotFound);
        };
        if rec.state != RatchetTreeInviteCustodyState::Expired {
            return Err(StorageError::NotFound);
        }
        rec.state = RatchetTreeInviteCustodyState::Dismissed;
        rec.observed_at = observed_at;
        self.put_ratchet_tree_invite_custody(&[rec])
    }

    fn condemn_group_ratchet_tree_blobs(
        &self,
        group_id: &GroupId,
        reason: &str,
        now: u64,
    ) -> StorageResult<()> {
        for blob in self.list_outbound_ratchet_tree_blobs(Some(group_id), None)? {
            if matches!(
                blob.state,
                OutboundRatchetTreeBlobState::PendingUpload
                    | OutboundRatchetTreeBlobState::Uploaded
            ) {
                self.condemn_ratchet_tree_blob(&blob.blob_sha256, reason, false, now)?;
            }
        }
        for rec in self.list_ratchet_tree_invite_custody(Some(group_id), None)? {
            self.lock_marmot()
                .ratchet_tree_custody
                .insert(rec.custody_id, None);
        }
        Ok(())
    }
}

// ── StorageProvider aggregate ───────────────────────────────────────────────

impl<'a, S: StorageProvider> StorageProvider for OverlayStorage<'a, S> {
    type Mls = OverlayMlsStorage<'a, S::Mls>;

    fn mls_storage(&self) -> &Self::Mls {
        &self.mls
    }

    fn mls_storage_failure(&self, error: &MlsStorageError<Self>) -> Option<StorageError> {
        match error {
            OverlayMlsStorageError::Base(base_err) => self.base.mls_storage_failure(base_err),
            OverlayMlsStorageError::Serialization(_) => None,
            OverlayMlsStorageError::Storage(err) => Some(err.clone()),
        }
    }

    fn pending_ref_high_water(&self) -> StorageResult<u64> {
        self.base.pending_ref_high_water()
    }

    fn mls_write_generation(&self) -> Option<u64> {
        Some(self.mls.current_gen())
    }

    fn mls_group_write_generation(&self, _group_id: &GroupId) -> Option<u64> {
        Some(self.mls.current_gen())
    }

    fn group_write_generation(&self, _group_id: &GroupId) -> Option<GroupWriteGeneration> {
        None
    }

    fn past_peel_context_generation(&self) -> Option<u64> {
        None
    }

    fn with_read_snapshot<T, E, F>(&self, f: F) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        f(self)
    }

    fn maintenance_storage(&self) -> Option<&dyn MaintenanceStorage> {
        self.maintenance
            .as_ref()
            .map(|m| m as &dyn MaintenanceStorage)
    }

    fn private_key_package_storage(&self) -> Option<&dyn PrivateKeyPackageStorage> {
        self.private_kp
            .as_ref()
            .map(|p| p as &dyn PrivateKeyPackageStorage)
    }

    fn roster_tag_key_storage(&self) -> Option<&dyn RosterTagKeyStorage> {
        self.roster_tag_keys
            .as_ref()
            .map(|r| r as &dyn RosterTagKeyStorage)
    }

    fn sibling_add_storage(&self) -> Option<&dyn SiblingAddStorage> {
        self.sibling_adds
            .as_ref()
            .map(|s| s as &dyn SiblingAddStorage)
    }

    fn with_transaction<T, E, F>(&self, f: F) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        self.run_in_memory_savepoint(f)
    }

    fn with_group_savepoint<T, E, F>(
        &self,
        _group_id: &GroupId,
        _fallback_snapshot: &str,
        f: F,
    ) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        self.run_in_memory_savepoint(f)
    }

    fn has_atomic_group_savepoints(&self) -> bool {
        true
    }

    fn supports_readonly_overlay(&self) -> bool {
        false
    }

    fn is_memory_overlay(&self) -> bool {
        true
    }

    fn rollback_group_state_keeping_live_records(
        &self,
        group_id: &GroupId,
        name: &str,
    ) -> StorageResult<()> {
        self.rollback_group_state_to_snapshot(group_id, name)
    }

    fn backend(&self) -> Backend {
        self.base.backend()
    }
}

fn matches_openmls_content_filter(record: &MessageRecord, filter: OpenMlsContentFilter) -> bool {
    let Ok(payload) = cgka_traits::message::StoredMessagePayload::decode(&record.payload) else {
        return true;
    };
    let Some(message) = payload.as_openmls_wire() else {
        return filter == OpenMlsContentFilter::NoOpenMlsMessage;
    };
    let Ok(projection) = crate::openmls_projection::project_mls_message(&message.payload) else {
        return true;
    };
    let Some(epoch) = projection.source_epoch else {
        return true;
    };
    let delivered_application = record.state == MessageState::Processed
        && projection.kind == crate::openmls_projection::OpenMlsContentKind::Application;
    match filter {
        OpenMlsContentFilter::Commits => {
            projection.kind == crate::openmls_projection::OpenMlsContentKind::Commit
        }
        OpenMlsContentFilter::WithoutProcessedApplicationsThrough(through) => {
            !(delivered_application && epoch <= through.0)
        }
        OpenMlsContentFilter::WithoutProcessedApplications => !delivered_application,
        OpenMlsContentFilter::ApplicationsAt(at) => {
            projection.kind == crate::openmls_projection::OpenMlsContentKind::Application
                && epoch == at.0
        }
        OpenMlsContentFilter::CommitsAndProposalsBetween { from, through } => {
            matches!(
                projection.kind,
                crate::openmls_projection::OpenMlsContentKind::Commit
                    | crate::openmls_projection::OpenMlsContentKind::Proposal
            ) && (from.0..=through.0).contains(&epoch)
        }
        OpenMlsContentFilter::NoOpenMlsMessage => false,
    }
}

//! The in-memory copy on which the engine tries things out.
//!
//! Branch replay, retained-anchor verification, ReInit/Welcome sizing,
//! moderation source checks and the check of a stored SelfRemove all have to put
//! a group back onto a retained snapshot or checkpoint, or step its OpenMLS
//! state forward, without changing what is stored.
//! [`OverlayStorage::run_read_only`] is the only way to do that: it holds the
//! backing store in [`StorageProvider::with_read_snapshot`] (`BEGIN DEFERRED` +
//! `PRAGMA query_only = ON` on SQLite) and hands out a [`StorageProvider`]
//! whose writes stay in memory.
//!
//! Reads look at the overlay first (updates and tombstones), then at the
//! backing store, or at an ephemeral read-only OpenMLS image once a snapshot or
//! checkpoint is restored. Nothing has to be put back afterwards, so a crash,
//! an error or a panic leaves live state as it was. [`OverlayStorage::probe`]
//! tries something out within such a copy and takes it back.

use cgka_traits::app_event::PendingAppMessageAuthority;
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
    AccountDeviceSignerStorage, ChangeNotDelivered, CommittedMembers, CommittedRoster,
    CommittedRosterStorage, CommittedRosterWrite, ConvergencePassStorage, DeferredPeelGeneration,
    DeferredPeelGenerationStorage, DeviceGroupWelcomeExpectation, DeviceGroupWelcomeStorage,
    DisbandCandidate, DisbandCandidateStorage, DisbandRequest, DisbandRequestStorage,
    DisbandTombstoneStorage, GroupCheckpointImage, GroupStateCheckpointRef, GroupStateImage,
    GroupStorage, GroupWriteGeneration, HydrationMessages, IssuedPrivateKeyPackage,
    KeyPackageBundleStorage, LeaveRequest, LeaveRequestStorage, MaintenanceStorage,
    MemberValidationCacheStorage, MessageStorage, MlsStorageError, OpenMlsContentFilter,
    OutboundFanoutStorage, OutboundIntentStorage, OwnCommitIntent, PrivateKeyPackageStorage,
    QueuedOutboundIntent, RatchetTreeCustodyStorage, RosterRevision, RosterTagKey,
    RosterTagKeyStorage, SiblingAdd, SiblingAddStorage, SiblingRecoveryGrantStorage, StorageError,
    StorageProvider, StorageResult, StoredKeyPackageBundle, TransportGroupRoute, WelcomeStorage,
};
use cgka_traits::transport::Timestamp;
use cgka_traits::transport_adapter::OutboundFanout;
use cgka_traits::types::{Backend, EpochId, GroupId, MemberId, MessageId};
use cgka_traits::welcome::PendingWelcome;
use openmls_traits::storage::{CURRENT_VERSION, StorageProvider as OpenMlsStorageProvider, traits};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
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

type SecretBytes = Arc<Zeroizing<Vec<u8>>>;
type ProposalOverlayEntry = (Vec<u8>, SecretBytes, SecretBytes);
type GroupSlotMap = HashMap<GroupValueSlot, Option<SecretBytes>>;
type SliceEpochKeyPairMap = HashMap<(Vec<u8>, u32), Option<SecretBytes>>;
type GroupValueMap = HashMap<Vec<u8>, GroupSlotMap>;
type EpochKeyPairMap = HashMap<Vec<u8>, SliceEpochKeyPairMap>;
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
#[derive(Clone)]
struct OverlayMlsGroupSlice<Store> {
    override_store: Option<Store>,
    deleted: bool,
    group_values: GroupSlotMap,
    own_leaf_nodes: Option<Vec<SecretBytes>>,
    proposal_queue: Option<ProposalQueueOverlay>,
    epoch_key_pairs: SliceEpochKeyPairMap,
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
    fn proposal_queue_snapshot(
        &self,
        key: &[u8],
    ) -> (Option<ProposalQueueOverlay>, Option<Arc<M>>, bool) {
        (
            self.proposal_queues.get(key).cloned(),
            self.group_overrides.get(key).cloned(),
            self.deleted_groups.contains(key),
        )
    }

    fn clear_group_deltas(&mut self, group_key: &[u8]) {
        self.group_values.remove(group_key);
        self.own_leaf_nodes.remove(group_key);
        self.proposal_queues.remove(group_key);
        self.epoch_key_pairs.remove(group_key);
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

    fn capture_group_slice(&self, group_key: &[u8]) -> OverlayMlsGroupSlice<Arc<M>> {
        OverlayMlsGroupSlice {
            override_store: self.group_overrides.get(group_key).cloned(),
            deleted: self.deleted_groups.contains(group_key),
            group_values: self
                .group_values
                .get(group_key)
                .cloned()
                .unwrap_or_default(),
            own_leaf_nodes: self.own_leaf_nodes.get(group_key).cloned(),
            proposal_queue: self.proposal_queues.get(group_key).cloned(),
            epoch_key_pairs: self
                .epoch_key_pairs
                .get(group_key)
                .cloned()
                .unwrap_or_default(),
        }
    }

    fn restore_group_slice(&mut self, group_key: Vec<u8>, slice: &OverlayMlsGroupSlice<Arc<M>>) {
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
        if !slice.group_values.is_empty() {
            self.group_values
                .insert(group_key.clone(), slice.group_values.clone());
        }
        if let Some(leaves) = &slice.own_leaf_nodes {
            self.own_leaf_nodes
                .insert(group_key.clone(), leaves.clone());
        }
        if let Some(queue) = &slice.proposal_queue {
            self.proposal_queues
                .insert(group_key.clone(), queue.clone());
        }
        if !slice.epoch_key_pairs.is_empty() {
            self.epoch_key_pairs
                .insert(group_key, slice.epoch_key_pairs.clone());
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
    ) -> Result<SecretBytes, OverlayMlsStorageError<E>> {
        let mut out = Zeroizing::new(Vec::with_capacity(256));
        rmp_serde::encode::write(&mut *out, value)
            .map_err(|e| OverlayMlsStorageError::Serialization(e.to_string()))?;
        Ok(Arc::new(out))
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
        state
            .group_values
            .entry(gk)
            .or_default()
            .insert(slot, Some(bytes));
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
        state.group_values.entry(gk).or_default().insert(slot, None);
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
            if let Some(entry) = state
                .group_values
                .get(&gk)
                .and_then(|slots| slots.get(&slot))
            {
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
            return entry
                .as_deref()
                .map(|bytes| Self::decode_val(bytes.as_slice()))
                .transpose();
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
            return entry
                .as_deref()
                .map(|bytes| Self::decode_val(bytes.as_slice()))
                .transpose();
        }
        fallback(self.base).map_err(OverlayMlsStorageError::Base)
    }

    fn read_proposals<R: Serialize, T>(
        &self,
        group_key: &[u8],
        load: impl FnOnce(&M) -> Result<Vec<T>, M::Error>,
        reference: impl Fn(&T) -> &R,
        decode: impl Fn(&ProposalOverlayEntry) -> Result<T, OverlayMlsStorageError<M::Error>>,
    ) -> Result<Vec<T>, OverlayMlsStorageError<M::Error>> {
        let (queue, override_store, deleted) = self.lock_state().proposal_queue_snapshot(group_key);
        let store = override_store.as_deref().unwrap_or(self.base);
        let Some(queue) = queue else {
            return if deleted {
                Ok(Vec::new())
            } else {
                load(store).map_err(OverlayMlsStorageError::Base)
            };
        };
        let mut rows = Vec::new();
        if !deleted && !queue.cleared {
            for row in load(store).map_err(OverlayMlsStorageError::Base)? {
                let key = Self::encode_key(reference(&row))?;
                if !queue.removed_refs.contains(&key) {
                    rows.push(row);
                }
            }
        }
        for entry in &queue.added {
            rows.push(decode(entry)?);
        }
        Ok(rows)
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
        let ref_bytes = Self::encode_val(proposal_ref)?;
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
            .entry(gk)
            .or_default()
            .insert((ek, leaf_index), Some(bytes));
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
            return list
                .iter()
                .map(|bytes| Self::decode_val(bytes.as_slice()))
                .collect();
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
        self.read_proposals(
            &Self::encode_key(group_id)?,
            |store| store.queued_proposal_refs(group_id),
            |reference| reference,
            |(_, bytes, _)| Self::decode_val(bytes.as_slice()),
        )
    }

    fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        self.read_proposals(
            &Self::encode_key(group_id)?,
            |store| store.queued_proposals(group_id),
            |(reference, _)| reference,
            |(_, reference, proposal)| {
                Ok((
                    Self::decode_val(reference.as_slice())?,
                    Self::decode_val(proposal.as_slice())?,
                ))
            },
        )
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
            if let Some(entry) = state
                .epoch_key_pairs
                .get(&gk)
                .and_then(|pairs| pairs.get(&(ek, leaf_index)))
            {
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
                Some(bytes) => Self::decode_val(bytes.as_slice()),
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
        state
            .epoch_key_pairs
            .entry(gk)
            .or_default()
            .insert((ek, leaf_index), None);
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

fn apply_updates<K: Eq + Hash, V: Clone>(
    base: &mut Vec<V>,
    overlay: &HashMap<K, Option<V>>,
    key: impl Fn(&V) -> Option<K>,
    include: impl Fn(&V) -> bool,
) -> HashSet<K> {
    let mut seen = HashSet::new();
    base.retain_mut(|record| {
        let Some(id) = key(record) else { return true };
        let Some(entry) = overlay.get(&id) else {
            return true;
        };
        seen.insert(id);
        if let Some(updated) = entry
            && include(updated)
        {
            record.clone_from(updated);
            true
        } else {
            false
        }
    });
    seen
}

fn merge_records<K: Eq + Hash, V: Clone>(
    mut base: Vec<V>,
    overlay: HashMap<K, Option<V>>,
    key: impl Fn(&V) -> K,
    include: impl Fn(&V) -> bool,
) -> Vec<V> {
    if overlay.is_empty() {
        return base;
    }
    let seen = apply_updates(&mut base, &overlay, |item| Some(key(item)), &include);
    for (id, entry) in overlay {
        if !seen.contains(&id)
            && let Some(record) = entry
            && include(&record)
        {
            base.push(record);
        }
    }
    base
}

#[derive(Clone)]
struct OrderedOverlay<K, V> {
    entries: HashMap<K, Option<V>>,
    /// Append-only slot list preserving deterministic insertion order and
    /// monotonic synthetic cursor slots. Deletions clear their slot to `None`
    /// so later entries never shift backward and reinserts append a fresh slot
    /// without duplicating keys.
    order: Vec<Option<K>>,
    order_slots: HashMap<K, usize>,
}

impl<K, V> Default for OrderedOverlay<K, V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            order: Vec::new(),
            order_slots: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Clone, V: Clone> OrderedOverlay<K, V> {
    fn put(&mut self, id: K, record: &V) {
        if !self.order_slots.contains_key(&id) {
            let slot = self.order.len();
            self.order.push(Some(id.clone()));
            self.order_slots.insert(id.clone(), slot);
        }
        self.entries.insert(id, Some(record.clone()));
    }

    fn delete(&mut self, id: K) {
        if let Some(slot) = self.order_slots.remove(&id) {
            self.order[slot] = None;
        }
        self.entries.insert(id, None);
    }

    fn merge(
        self,
        mut base: Vec<V>,
        key: impl Fn(&V) -> Option<K>,
        include: impl Fn(&V) -> bool,
    ) -> Vec<V> {
        if self.entries.is_empty() {
            return base;
        }
        let seen = apply_updates(&mut base, &self.entries, key, &include);
        for id in self.order.into_iter().flatten() {
            if !seen.contains(&id)
                && let Some(Some(record)) = self.entries.get(&id)
                && include(record)
            {
                base.push(record.clone());
            }
        }
        base
    }
}

struct SubstoreOverlay<'a, S, State> {
    base: &'a S,
    state: Mutex<State>,
}

impl<'a, S, State: Default> SubstoreOverlay<'a, S, State> {
    fn new(base: &'a S) -> Self {
        Self {
            base,
            state: Mutex::default(),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[derive(Clone, Default)]
struct OverlayMaintenanceState {
    key_package_lifecycles: HashMap<u16, KeyPackageLifecycleState>,
    group_maintenance: HashMap<GroupId, Option<GroupMaintenanceState>>,
    obligations: HashMap<MessageId, Option<MaintenanceObligation>>,
    evolutions: HashMap<MessageId, Option<DurableGroupEvolution>>,
    transport_fanouts: HashMap<MessageId, Option<DurableTransportFanout>>,
    periodic_policy: Option<PeriodicMaintenancePolicy>,
}

type OverlayMaintenance<'a, S> = SubstoreOverlay<'a, S, OverlayMaintenanceState>;

impl<S: StorageProvider> OverlayMaintenance<'_, S> {
    fn base_store(&self) -> &dyn MaintenanceStorage {
        self.base
            .maintenance_storage()
            .expect("OverlayMaintenance constructed only when base has maintenance_storage")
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
        Ok(merge_records(
            self.base_store().list_maintenance_obligations()?,
            overlay,
            |record| record.id.clone(),
            |_| true,
        ))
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
        Ok(merge_records(
            self.base_store().list_group_evolutions()?,
            overlay,
            |record| record.id.clone(),
            |_| true,
        ))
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
        Ok(merge_records(
            self.base_store().list_transport_fanouts()?,
            overlay,
            |record| record.id.clone(),
            |_| true,
        ))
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

type OverlayPrivateKeyPackage<'a, S> = SubstoreOverlay<'a, S, OverlayPrivateKeyPackageState>;

impl<S: StorageProvider> OverlayPrivateKeyPackage<'_, S> {
    fn base_store(&self) -> &dyn PrivateKeyPackageStorage {
        self.base.private_key_package_storage().expect(
            "OverlayPrivateKeyPackage constructed only when base has private_key_package_storage",
        )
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
        Ok(merge_records(
            self.base_store().list_issued_private_key_packages()?,
            overlay,
            |record| record.key_package_ref.clone(),
            |_| true,
        ))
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

type OverlayRosterTagKey<'a, S> = SubstoreOverlay<'a, S, OverlayRosterTagKeyState>;

impl<S: StorageProvider> OverlayRosterTagKey<'_, S> {
    fn base_store(&self) -> &dyn RosterTagKeyStorage {
        self.base
            .roster_tag_key_storage()
            .expect("OverlayRosterTagKey constructed only when base has roster_tag_key_storage")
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
        Err(unsupported("prune_roster_tag_keys"))
    }

    fn renew_roster_tag_keys(
        &self,
        _group_id: &GroupId,
        _slot: &[u8; 32],
        _since: u64,
        _seen_at: u64,
    ) -> StorageResult<()> {
        Err(unsupported("renew_roster_tag_keys"))
    }

    fn hold_roster_tag_keys_as_removed(
        &self,
        _group_id: &GroupId,
        _slot: &[u8; 32],
        _since: u64,
    ) -> StorageResult<()> {
        Err(unsupported("hold_roster_tag_keys_as_removed"))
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

type OverlaySiblingAdd<'a, S> = SubstoreOverlay<'a, S, OverlaySiblingAddState>;

#[derive(Clone, Default)]
struct OverlaySiblingRecoveryGrantState {
    grants: HashMap<GroupId, Option<cgka_traits::sibling_recovery::ActiveSiblingRecoveryGrant>>,
}

type OverlaySiblingRecoveryGrant<'a, S> = SubstoreOverlay<'a, S, OverlaySiblingRecoveryGrantState>;

impl<S: StorageProvider> OverlaySiblingRecoveryGrant<'_, S> {
    fn base_store(&self) -> &dyn SiblingRecoveryGrantStorage {
        self.base
            .sibling_recovery_grant_storage()
            .expect("OverlaySiblingRecoveryGrant constructed only when base has sibling_recovery_grant_storage")
    }
}

impl<S: StorageProvider> SiblingRecoveryGrantStorage for OverlaySiblingRecoveryGrant<'_, S> {
    fn put_active_sibling_recovery_grant(
        &self,
        grant: &cgka_traits::sibling_recovery::ActiveSiblingRecoveryGrant,
    ) -> StorageResult<()> {
        self.lock_state()
            .grants
            .insert(grant.group_id.clone(), Some(grant.clone()));
        Ok(())
    }

    fn active_sibling_recovery_grant(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::sibling_recovery::ActiveSiblingRecoveryGrant>> {
        if let Some(entry) = self.lock_state().grants.get(group_id) {
            return Ok(entry.clone());
        }
        self.base_store().active_sibling_recovery_grant(group_id)
    }

    fn list_active_sibling_recovery_grants(
        &self,
    ) -> StorageResult<Vec<cgka_traits::sibling_recovery::ActiveSiblingRecoveryGrant>> {
        let overrides = self.lock_state().grants.clone();
        if overrides.is_empty() {
            return self.base_store().list_active_sibling_recovery_grants();
        }
        let mut by_group: HashMap<
            GroupId,
            cgka_traits::sibling_recovery::ActiveSiblingRecoveryGrant,
        > = self
            .base_store()
            .list_active_sibling_recovery_grants()?
            .into_iter()
            .map(|g| (g.group_id.clone(), g))
            .collect();
        for (gid, val) in overrides {
            match val {
                Some(grant) => {
                    by_group.insert(gid, grant);
                }
                None => {
                    by_group.remove(&gid);
                }
            }
        }
        Ok(by_group.into_values().collect())
    }

    fn delete_active_sibling_recovery_grant(&self, group_id: &GroupId) -> StorageResult<()> {
        self.lock_state().grants.insert(group_id.clone(), None);
        Ok(())
    }
}

impl<S: StorageProvider> OverlaySiblingAdd<'_, S> {
    fn base_store(&self) -> &dyn SiblingAddStorage {
        self.base
            .sibling_add_storage()
            .expect("OverlaySiblingAdd constructed only when base has sibling_add_storage")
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

#[derive(Clone)]
struct OverlaySnapshot<Store> {
    group: Group,
    validated_tree_marker: Option<Vec<u8>>,
    mls_slice: OverlayMlsGroupSlice<Store>,
}

#[derive(Clone)]
struct OverlayCheckpoint<Store> {
    meta: GroupStateCheckpointRef,
    group: Group,
    validated_tree_marker: Option<Vec<u8>>,
    mls_slice: OverlayMlsGroupSlice<Store>,
}

type OverlayMarmotState<M> = MarmotState<
    HashMap<(GroupId, String), Option<OverlaySnapshot<Arc<M>>>>,
    HashMap<(GroupId, String), Option<OverlayCheckpoint<Arc<M>>>>,
>;

#[derive(Clone, Default)]
struct MarmotState<Snapshots, Checkpoints> {
    groups: HashMap<GroupId, Option<Group>>,
    invitation_admissions: HashMap<GroupId, Option<InvitationAdmission>>,
    forgotten_groups: HashMap<GroupId, (Timestamp, bool)>,
    transport_routes: HashMap<Vec<u8>, Option<TransportGroupRoute>>,
    cleared_transport_routes_for_group: HashSet<GroupId>,
    reinit_lineage: HashMap<GroupId, GroupReInitLineageEdge>,
    high_water_tip_epochs: HashMap<GroupId, Option<EpochId>>,
    other_account_activity_epochs: HashMap<GroupId, Option<EpochId>>,
    authored_group_mutations: HashMap<GroupId, Option<bool>>,
    committed_rosters: HashMap<GroupId, Option<CommittedRoster>>,
    last_roster_revision: u64,
    messages: OrderedOverlay<MessageId, MessageRecord>,
    pending_app_events: OrderedOverlay<MessageId, GroupEvent>,
    ingress_dedup_markers: HashSet<MessageId>,
    processed_transport_ids: HashSet<MessageId>,
    snapshots: Snapshots,
    checkpoints: Checkpoints,
    queued_intents: OrderedOverlay<MessageId, QueuedOutboundIntent>,
    own_commit_intents: OrderedOverlay<MessageId, OwnCommitIntent>,
    changes_not_delivered: OrderedOverlay<(GroupId, MessageId), ChangeNotDelivered>,
    outbound_fanouts: OrderedOverlay<MessageId, OutboundFanout>,
    leave_requests: HashMap<GroupId, Option<LeaveRequest>>,
    disband_requests: HashMap<GroupId, Option<DisbandRequest>>,
    disband_candidates: HashMap<(GroupId, MessageId), Option<DisbandCandidate>>,
    cleared_disband_candidates: HashSet<GroupId>,
    disband_tombstones: HashMap<GroupId, DisbandTombstone>,
    welcomes: OrderedOverlay<MessageId, PendingWelcome>,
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

impl<Snapshots, Checkpoints> MarmotState<Snapshots, Checkpoints> {
    fn record_roster(
        &mut self,
        group_id: &GroupId,
        members: &CommittedMembers,
        minimum_revision: u64,
    ) -> RosterRevision {
        self.last_roster_revision = self
            .last_roster_revision
            .saturating_add(1)
            .max(minimum_revision);
        let revision = RosterRevision(self.last_roster_revision);
        self.committed_rosters.insert(
            group_id.clone(),
            Some(CommittedRoster {
                revision,
                members: members.clone(),
            }),
        );
        revision
    }
}

struct FullOverlayCheckpoint<M> {
    marmot: OverlayMarmotState<M>,
    mls: OverlayMlsState<M>,
    maintenance: Option<OverlayMaintenanceState>,
    private_kp: Option<OverlayPrivateKeyPackageState>,
    roster_tag_keys: Option<OverlayRosterTagKeyState>,
    sibling_adds: Option<OverlaySiblingAddState>,
    sibling_recovery_grants: Option<OverlaySiblingRecoveryGrantState>,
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
    sibling_recovery_grants: Option<OverlaySiblingRecoveryGrant<'a, S>>,
}

/// Puts an overlay back to where it was, unless `saved` is taken out.
struct UndoOnDrop<'g, 'a, S: StorageProvider> {
    overlay: &'g OverlayStorage<'a, S>,
    saved: Option<FullOverlayCheckpoint<S::Mls>>,
}

impl<'g, 'a, S: StorageProvider> UndoOnDrop<'g, 'a, S> {
    fn new(overlay: &'g OverlayStorage<'a, S>) -> Self {
        Self {
            overlay,
            saved: Some(overlay.checkpoint_all()),
        }
    }
}

impl<S: StorageProvider> Drop for UndoOnDrop<'_, '_, S> {
    fn drop(&mut self) {
        if let Some(saved) = self.saved.take() {
            self.overlay.restore_all(saved);
        }
    }
}

impl<'a, S: StorageProvider> OverlayStorage<'a, S> {
    fn new(base: &'a S) -> Self {
        let initial_gen = base.mls_write_generation().unwrap_or(0);
        Self {
            base,
            marmot: Mutex::default(),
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
            sibling_recovery_grants: base
                .sibling_recovery_grant_storage()
                .map(|_| OverlaySiblingRecoveryGrant::new(base)),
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
            sibling_recovery_grants: self
                .sibling_recovery_grants
                .as_ref()
                .map(|g| g.lock_state().clone()),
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
        if let (Some(g), Some(saved)) = (
            &self.sibling_recovery_grants,
            checkpoint.sibling_recovery_grants,
        ) {
            *g.lock_state() = saved;
        }
    }

    /// The stored state behind the copy.
    pub(crate) fn stored(&self) -> &S {
        self.base
    }

    /// Run `f` and take back everything it did, whatever it returns.
    pub(crate) fn probe<T>(&self, f: impl FnOnce(&Self) -> T) -> T {
        let _undo = UndoOnDrop::new(self);
        f(self)
    }

    /// Run `f` and take back what it did if it fails or panics.
    fn run_in_memory_savepoint<T, E>(&self, f: impl FnOnce(&Self) -> Result<T, E>) -> Result<T, E> {
        let mut undo = UndoOnDrop::new(self);
        let result = f(self);
        if result.is_ok() {
            undo.saved = None;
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

/// The error of a storage operation that only makes sense on stored state.
fn unsupported(operation: &str) -> StorageError {
    StorageError::Backend(format!("{operation} is unsupported in read-only overlay"))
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
        Ok(merge_records(
            self.base.list_group_records()?,
            overlay,
            |record| record.id.clone(),
            |_| true,
        ))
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
            marmot.record_roster(&group.id, committed, 1);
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
            marmot.high_water_tip_epochs.insert(id.clone(), None);
            marmot
                .other_account_activity_epochs
                .insert(id.clone(), None);
            marmot.authored_group_mutations.insert(id.clone(), None);
            marmot.invitation_admissions.insert(id.clone(), None);
            marmot.committed_rosters.insert(id.clone(), None);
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

    fn high_water_tip_epoch(&self, group_id: &GroupId) -> StorageResult<Option<EpochId>> {
        if let Some(entry) = self.lock_marmot().high_water_tip_epochs.get(group_id) {
            return Ok(*entry);
        }
        self.base.high_water_tip_epoch(group_id)
    }

    fn put_high_water_tip_epoch(&self, group_id: &GroupId, epoch: EpochId) -> StorageResult<()> {
        self.lock_marmot()
            .high_water_tip_epochs
            .insert(group_id.clone(), Some(epoch));
        Ok(())
    }

    fn other_account_activity_epoch(&self, group_id: &GroupId) -> StorageResult<Option<EpochId>> {
        if let Some(entry) = self
            .lock_marmot()
            .other_account_activity_epochs
            .get(group_id)
        {
            return Ok(*entry);
        }
        self.base.other_account_activity_epoch(group_id)
    }

    fn put_other_account_activity_epoch(
        &self,
        group_id: &GroupId,
        epoch: Option<EpochId>,
    ) -> StorageResult<()> {
        self.lock_marmot()
            .other_account_activity_epochs
            .insert(group_id.clone(), epoch);
        Ok(())
    }

    fn group_authored_mutation(&self, group_id: &GroupId) -> StorageResult<Option<bool>> {
        if let Some(entry) = self.lock_marmot().authored_group_mutations.get(group_id) {
            return Ok(*entry);
        }
        self.base.group_authored_mutation(group_id)
    }

    fn put_group_authored_mutation(
        &self,
        group_id: &GroupId,
        authored: Option<bool>,
    ) -> StorageResult<()> {
        self.lock_marmot()
            .authored_group_mutations
            .insert(group_id.clone(), authored);
        Ok(())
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
        let rev = marmot.record_roster(
            group_id,
            members,
            existing.as_ref().map_or(0, |r| r.revision.0) + 1,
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
        self.lock_marmot().messages.put(record.id.clone(), record);
        Ok(())
    }

    fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord> {
        if let Some(entry) = self.lock_marmot().messages.entries.get(id) {
            return entry.clone().ok_or(StorageError::NotFound);
        }
        self.base.get_message(id)
    }

    fn get_messages(&self, ids: &[MessageId]) -> StorageResult<HashMap<MessageId, MessageRecord>> {
        if self.lock_marmot().messages.entries.is_empty() {
            return self.base.get_messages(ids);
        }
        let mut out = HashMap::with_capacity(ids.len());
        let mut missing_in_overlay = Vec::new();
        {
            let marmot = self.lock_marmot();
            for id in ids {
                match marmot.messages.entries.get(id) {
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
        self.lock_marmot().messages.delete(id.clone());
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
        let overlay = self.lock_marmot().messages.clone();
        Ok(overlay.merge(
            self.base.list_messages(group_id, at_or_after_epoch)?,
            |record| Some(record.id.clone()),
            |record| &record.group_id == group_id && record.epoch >= at_or_after_epoch,
        ))
    }

    fn has_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<bool> {
        if self.lock_marmot().messages.entries.is_empty() {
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
        if self.lock_marmot().messages.entries.is_empty() {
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
        if self.lock_marmot().messages.entries.is_empty() {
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
        if self.lock_marmot().messages.entries.is_empty() {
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
        if self.lock_marmot().messages.entries.is_empty() {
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
        if self.lock_marmot().messages.entries.is_empty() {
            return self.base.list_deferred_message_metadata(group_id);
        }
        Ok(self
            .list_messages_in_states(group_id, &[MessageState::PeelDeferred], EpochId(0))?
            .into_iter()
            .map(DeferredMessageMetadata::from)
            .collect())
    }

    fn count_deferred_messages(&self, group_id: &GroupId) -> StorageResult<usize> {
        if self.lock_marmot().messages.entries.is_empty() {
            return self.base.count_deferred_messages(group_id);
        }
        Ok(self.list_deferred_message_metadata(group_id)?.len())
    }

    fn list_deferred_message_metadata_page(
        &self,
        group_id: &GroupId,
        after_cursor: Option<(u64, u64)>,
        limit: usize,
    ) -> StorageResult<Vec<((u64, u64), DeferredMessageMetadata)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let overlay = self.lock_marmot().messages.clone();
        if overlay.entries.is_empty() {
            return self
                .base
                .list_deferred_message_metadata_page(group_id, after_cursor, limit);
        }

        // Preserve the backing store's `(epoch, insert_order)` cursor domain
        // across overlay mutations so a mid-sweep write never flips cursors
        // from SQLite rowids to synthetic indices and silently skips pages.
        // Assign overlay-only rows stable synthetic orders from their
        // append-only `overlay.order` slot index above `i64::MAX`, so deleting
        // an overlay-added row never shifts later overlay rows backward across
        // an already-returned cursor. Merge bounded base pages with the sorted
        // overlay-only tail and stop as soon as `limit` items are collected.
        const OVERLAY_ORDER_BASE: u64 = (i64::MAX as u64) + 1;
        let mut overlay_only: Vec<((u64, u64), DeferredMessageMetadata)> = Vec::new();
        for (slot_idx, slot) in overlay.order.iter().enumerate() {
            let Some(id) = slot else {
                continue;
            };
            let Some(Some(record)) = overlay.entries.get(id) else {
                continue;
            };
            if record.group_id != *group_id || record.state != MessageState::PeelDeferred {
                continue;
            }
            let kept_at_base_position = match self.base.get_message(id) {
                Ok(base_rec) => {
                    base_rec.group_id == *group_id
                        && base_rec.state == MessageState::PeelDeferred
                        && base_rec.epoch == record.epoch
                }
                Err(StorageError::NotFound) => false,
                Err(error) => return Err(error),
            };
            if kept_at_base_position {
                continue;
            }
            let cursor = (
                record.epoch.0,
                OVERLAY_ORDER_BASE.saturating_add(slot_idx as u64),
            );
            if after_cursor.is_none_or(|after| cursor > after) {
                overlay_only.push((cursor, DeferredMessageMetadata::from(record.clone())));
            }
        }
        overlay_only.sort_by_key(|(cursor, _)| *cursor);

        let page_size = limit.clamp(16, 256);
        let mut base_cursor = after_cursor.map(|(epoch, order)| {
            if order >= OVERLAY_ORDER_BASE {
                (epoch, i64::MAX as u64)
            } else {
                (epoch, order)
            }
        });
        let mut base_buf = std::collections::VecDeque::new();
        let mut base_exhausted = false;
        let mut overlay_idx = 0usize;
        let mut result = Vec::with_capacity(limit);

        while result.len() < limit {
            while base_buf.is_empty() && !base_exhausted {
                let raw = self.base.list_deferred_message_metadata_page(
                    group_id,
                    base_cursor,
                    page_size,
                )?;
                if raw.is_empty() {
                    base_exhausted = true;
                    break;
                }
                let raw_len = raw.len();
                base_cursor = raw.last().map(|(cursor, _)| *cursor);
                for (cursor, meta) in raw {
                    if after_cursor.is_some_and(|after| cursor <= after) {
                        continue;
                    }
                    match overlay.entries.get(&meta.id) {
                        None => base_buf.push_back((cursor, meta)),
                        Some(None) => {}
                        Some(Some(record)) => {
                            if record.group_id == *group_id
                                && record.state == MessageState::PeelDeferred
                                && record.epoch.0 == cursor.0
                            {
                                base_buf.push_back((
                                    cursor,
                                    DeferredMessageMetadata::from(record.clone()),
                                ));
                            }
                        }
                    }
                }
                if raw_len < page_size {
                    base_exhausted = true;
                }
            }

            match (base_buf.front(), overlay_only.get(overlay_idx)) {
                (Some((base_c, _)), Some((ov_c, _))) => {
                    if base_c <= ov_c {
                        result.push(base_buf.pop_front().unwrap());
                    } else {
                        result.push(overlay_only[overlay_idx].clone());
                        overlay_idx += 1;
                    }
                }
                (Some(_), None) => result.push(base_buf.pop_front().unwrap()),
                (None, Some(_)) => {
                    result.push(overlay_only[overlay_idx].clone());
                    overlay_idx += 1;
                }
                (None, None) => break,
            }
        }

        Ok(result)
    }

    fn deferred_peel_metadata_generation(&self) -> StorageResult<Option<(u64, u64)>> {
        // Overlay mutations do not advance `base`'s overwrite generation, so
        // return `None` consistently rather than flipping from `Some` to
        // `None` on the first overlay write.
        Ok(None)
    }

    fn update_deferred_peel_lifecycle(
        &self,
        id: &MessageId,
        group_id: &GroupId,
        expected_epoch: EpochId,
        expected_payload: Option<&[u8]>,
        expected_previous: Option<&cgka_traits::message::DeferredPeelLifecycle>,
        lifecycle: &cgka_traits::message::DeferredPeelLifecycle,
    ) -> StorageResult<bool> {
        match self.get_message(id) {
            Ok(mut record)
                if record.group_id == *group_id
                    && record.state == MessageState::PeelDeferred
                    && record.epoch == expected_epoch
                    && expected_payload.is_none_or(|p| record.payload.as_slice() == p)
                    && record.deferred_peel.as_ref() == expected_previous =>
            {
                record.deferred_peel = Some(lifecycle.clone());
                self.put_message(&record)?;
                Ok(true)
            }
            Ok(_) | Err(StorageError::NotFound) => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn delete_deferred_peel_message_if_matches(
        &self,
        id: &MessageId,
        group_id: &GroupId,
        expected_epoch: EpochId,
        expected_payload: &[u8],
        expected_previous: Option<&cgka_traits::message::DeferredPeelLifecycle>,
    ) -> StorageResult<bool> {
        match self.get_message(id) {
            Ok(record)
                if record.group_id == *group_id
                    && record.state == MessageState::PeelDeferred
                    && record.epoch == expected_epoch
                    && record.payload.as_slice() == expected_payload
                    && record.deferred_peel.as_ref() == expected_previous =>
            {
                self.delete_message(id)?;
                Ok(true)
            }
            Ok(_) | Err(StorageError::NotFound) => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn put_pending_application_event(&self, event: &GroupEvent) -> StorageResult<()> {
        let key = pending_event_key(event)?;
        self.lock_marmot().pending_app_events.put(key, event);
        Ok(())
    }

    fn list_pending_application_events(&self) -> StorageResult<Vec<GroupEvent>> {
        let overlay = self.lock_marmot().pending_app_events.clone();
        Ok(overlay.merge(
            self.base.list_pending_application_events()?,
            |event| pending_event_key(event).ok(),
            |_| true,
        ))
    }

    fn pending_application_authority_batch(
        &self,
        after: Option<&MessageId>,
        limit: usize,
    ) -> StorageResult<Vec<PendingAppMessageAuthority>> {
        self.base.pending_application_authority_batch(after, limit)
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
        let validated_tree_marker = self.validated_tree_marker(group_id)?;
        let gk = Self::mls_group_key_from_marmot(group_id)?;
        let mls_slice = self.mls.lock_state().capture_group_slice(&gk);
        self.lock_marmot().snapshots.insert(
            (group_id.clone(), name.to_string()),
            Some(OverlaySnapshot {
                group,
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
            .load_group_state_snapshot_readonly(group_id, name)?;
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
            .load_group_state_checkpoint_readonly(group_id, checkpoint_id)?;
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
        self.lock_marmot()
            .queued_intents
            .put(record.id.clone(), record);
        Ok(())
    }

    fn list_queued_outbound_intents(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<QueuedOutboundIntent>> {
        let overlay = self.lock_marmot().queued_intents.clone();
        Ok(overlay.merge(
            self.base.list_queued_outbound_intents(group_id)?,
            |item| Some(item.id.clone()),
            |item| &item.group_id == group_id,
        ))
    }

    fn delete_queued_outbound_intent(&self, id: &MessageId) -> StorageResult<()> {
        self.lock_marmot().queued_intents.delete(id.clone());
        Ok(())
    }

    fn put_own_commit_intent(&self, record: &OwnCommitIntent) -> StorageResult<()> {
        self.lock_marmot()
            .own_commit_intents
            .put(record.commit_id.clone(), record);
        Ok(())
    }

    fn own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<Option<OwnCommitIntent>> {
        if let Some(entry) = self.lock_marmot().own_commit_intents.entries.get(commit_id) {
            return Ok(entry.clone());
        }
        self.base.own_commit_intent(commit_id)
    }

    fn list_own_commit_intents(
        &self,
        group_id: Option<&GroupId>,
    ) -> StorageResult<Vec<OwnCommitIntent>> {
        let overlay = self.lock_marmot().own_commit_intents.clone();
        Ok(overlay.merge(
            self.base.list_own_commit_intents(group_id)?,
            |item| Some(item.commit_id.clone()),
            |item| group_id.is_none_or(|gid| &item.group_id == gid),
        ))
    }

    fn delete_own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<()> {
        self.lock_marmot()
            .own_commit_intents
            .delete(commit_id.clone());
        Ok(())
    }

    fn put_change_not_delivered(&self, record: &ChangeNotDelivered) -> StorageResult<()> {
        let key = (record.group_id.clone(), record.commit_id.clone());
        let mut marmot = self.lock_marmot();
        if !marmot.changes_not_delivered.entries.contains_key(&key) {
            marmot.changes_not_delivered.put(key, record);
        }
        Ok(())
    }

    fn changes_not_delivered(&self, group_id: &GroupId) -> StorageResult<Vec<ChangeNotDelivered>> {
        let overlay = self.lock_marmot().changes_not_delivered.clone();
        Ok(overlay.merge(
            self.base.changes_not_delivered(group_id)?,
            |item| Some((item.group_id.clone(), item.commit_id.clone())),
            |item| &item.group_id == group_id,
        ))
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
            .delete((group_id.clone(), commit_id.clone()));
        Ok(existed)
    }
}

// ── OutboundFanoutStorage ───────────────────────────────────────────────────

impl<S: StorageProvider> OutboundFanoutStorage for OverlayStorage<'_, S> {
    fn put_outbound_fanout(&self, fanout: &OutboundFanout) -> StorageResult<()> {
        self.lock_marmot()
            .outbound_fanouts
            .put(fanout.message_id().clone(), fanout);
        Ok(())
    }

    fn outbound_fanout(&self, message_id: &MessageId) -> StorageResult<Option<OutboundFanout>> {
        if let Some(entry) = self.lock_marmot().outbound_fanouts.entries.get(message_id) {
            return Ok(entry.clone());
        }
        self.base.outbound_fanout(message_id)
    }

    fn list_outbound_fanouts(&self) -> StorageResult<Vec<OutboundFanout>> {
        let overlay = self.lock_marmot().outbound_fanouts.clone();
        Ok(overlay.merge(
            self.base.list_outbound_fanouts()?,
            |item| Some(item.message_id().clone()),
            |_| true,
        ))
    }

    fn list_outbound_fanouts_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<OutboundFanout>> {
        if self.lock_marmot().outbound_fanouts.entries.is_empty() {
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
            .delete(message_id.clone());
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
        self.lock_marmot()
            .welcomes
            .put(welcome.message_id.clone(), welcome);
        Ok(())
    }

    fn take_welcome(&self, id: &MessageId) -> StorageResult<PendingWelcome> {
        let found = {
            let overlay = self.lock_marmot().welcomes.entries.get(id).cloned();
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
        self.lock_marmot().welcomes.delete(id.clone());
        Ok(found)
    }

    fn list_welcomes(&self) -> StorageResult<Vec<PendingWelcome>> {
        let overlay = self.lock_marmot().welcomes.clone();
        Ok(overlay.merge(
            self.base.list_welcomes()?,
            |welcome| Some(welcome.message_id.clone()),
            |_| true,
        ))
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

    fn delete_deferred_peel_generation_if_tail_empty(
        &self,
        group_id: &GroupId,
        _expected_generation: Option<(u64, u64)>,
        after_cursor: Option<(u64, u64)>,
    ) -> StorageResult<bool> {
        if !self
            .list_deferred_message_metadata_page(group_id, after_cursor, 1)?
            .is_empty()
        {
            return Ok(false);
        }
        self.delete_deferred_peel_generation(group_id)?;
        Ok(true)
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
        Ok(merge_records(
            self.base.device_group_welcome_expectations()?,
            overlay,
            |record| record.group_id.clone(),
            |_| true,
        ))
    }

    fn delete_device_group_welcome_expectation(&self, group_id: &GroupId) -> StorageResult<bool> {
        let existed = self.device_group_welcome_expectation(group_id)?.is_some();
        self.lock_marmot()
            .device_group_welcome_expectations
            .insert(group_id.clone(), None);
        Ok(existed)
    }
}

const OVERLAY_KP_STORAGE_KEY_PREFIX: &[u8] = b"mdk.overlay.kp.v1:";

fn overlay_kp_storage_key(key_json: &[u8]) -> Vec<u8> {
    let mut storage_key = Vec::with_capacity(OVERLAY_KP_STORAGE_KEY_PREFIX.len() + key_json.len());
    storage_key.extend_from_slice(OVERLAY_KP_STORAGE_KEY_PREFIX);
    storage_key.extend_from_slice(key_json);
    storage_key
}

fn canonical_overlay_kp_ref(key_json: &[u8]) -> Option<Vec<u8>> {
    let hash_ref = serde_json::from_slice::<openmls::prelude::KeyPackageRef>(key_json).ok()?;
    let canonical = serde_json::to_vec(&hash_ref).ok()?;
    (canonical.as_slice() == key_json).then(|| hash_ref.as_slice().to_vec())
}

/// Zero-allocation KeyPackage entity probe used by
/// `OverlayStorage::has_stored_key_package_bundles` when checking remaining
/// base rows after overlay deletes/tombstones without constructing a
/// `KeyPackageBundle`.
#[derive(Serialize)]
struct KeyPackagePresenceProbe;

impl<'de> serde::Deserialize<'de> for KeyPackagePresenceProbe {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
        Ok(Self)
    }
}

impl openmls_traits::storage::Entity<CURRENT_VERSION> for KeyPackagePresenceProbe {}
impl openmls_traits::storage::traits::KeyPackage<CURRENT_VERSION> for KeyPackagePresenceProbe {}

impl<S: StorageProvider> KeyPackageBundleStorage for OverlayStorage<'_, S> {
    fn stored_key_package_bundles<
        B: openmls_traits::storage::traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
    ) -> StorageResult<Vec<StoredKeyPackageBundle<B>>> {
        let deleted = self.lock_marmot().deleted_kp_bundles.clone();
        let mut overlay_kps: Vec<(Vec<u8>, Option<SecretBytes>)> = self
            .mls
            .lock_state()
            .account_values
            .iter()
            .filter(|((slot, _), _)| *slot == AccountValueSlot::KeyPackage)
            .map(|((_, key_json), val)| (key_json.clone(), val.clone()))
            .collect();
        overlay_kps.sort_by(|a, b| a.0.cmp(&b.0));

        let mut out = self.base.stored_key_package_bundles::<B>()?;
        if !deleted.is_empty() {
            out.retain(|b| !deleted.contains(&b.storage_key));
        }
        for (key_json, opt_bytes) in overlay_kps {
            let raw_ref = canonical_overlay_kp_ref(&key_json);
            if let Some(ref raw) = raw_ref {
                out.retain(|b| b.lookup_key_package_ref.as_deref() != Some(raw.as_slice()));
            }
            if let Some(bytes) = opt_bytes {
                let bundle = OverlayMlsStorage::<S::Mls>::decode_val::<
                    B,
                    <S::Mls as OpenMlsStorageProvider<CURRENT_VERSION>>::Error,
                >(bytes.as_slice())
                .ok();
                out.push(StoredKeyPackageBundle {
                    storage_key: overlay_kp_storage_key(&key_json),
                    bundle,
                    lookup_key_package_ref: raw_ref,
                });
            }
        }
        Ok(out)
    }

    fn has_stored_key_package_bundles(&self) -> StorageResult<bool> {
        let has_deletes = !self.lock_marmot().deleted_kp_bundles.is_empty();
        let mut has_overlay_entries = false;
        let mut has_live_overlay_entry = false;
        for ((slot, _), val) in &self.mls.lock_state().account_values {
            if *slot == AccountValueSlot::KeyPackage {
                has_overlay_entries = true;
                if val.is_some() {
                    has_live_overlay_entry = true;
                    break;
                }
            }
        }
        if has_live_overlay_entry {
            return Ok(true);
        }
        if !has_deletes && !has_overlay_entries {
            return self.base.has_stored_key_package_bundles();
        }
        Ok(!self
            .stored_key_package_bundles::<KeyPackagePresenceProbe>()?
            .is_empty())
    }

    fn delete_stored_key_package_bundle(&self, storage_key: &[u8]) -> StorageResult<()> {
        if let Some(key_json) = storage_key.strip_prefix(OVERLAY_KP_STORAGE_KEY_PREFIX) {
            self.mls
                .lock_state()
                .account_values
                .insert((AccountValueSlot::KeyPackage, key_json.to_vec()), None);
            self.mls.bump_gen();
            return Ok(());
        }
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
        Ok(merge_records(
            self.base.list_welcome_wrap_keys()?,
            overlay,
            |record| record.key_package_ref.clone(),
            |_| true,
        ))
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
        let base = self.base.list_outbound_ratchet_tree_blobs(group_id, None)?;
        let mut merged = merge_records(
            base,
            overlay,
            |item| item.blob_sha256,
            |item| group_id.is_none_or(|g| &item.group_id == g),
        );
        merged.retain(|item| state.is_none_or(|s| item.state == s));
        Ok(merged)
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

    fn release_ratchet_tree_delivery(
        &self,
        blob_sha256: &[u8; 32],
        _key_package_event_id: &MessageId,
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
        let base = self.base.list_ratchet_tree_invite_custody(group_id, None)?;
        let mut merged = merge_records(
            base,
            overlay,
            |item| item.custody_id.clone(),
            |item| group_id.is_none_or(|g| &item.group_id == g),
        );
        merged.retain(|item| state.is_none_or(|s| item.state == s));
        Ok(merged)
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

    fn past_peel_context_generation(&self) -> StorageResult<u64> {
        Err(unsupported("past_peel_context_generation"))
    }

    fn group_replay_state_fingerprint(&self, _group_id: &GroupId) -> StorageResult<[u8; 32]> {
        Err(unsupported("group_replay_state_fingerprint"))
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

    fn sibling_recovery_grant_storage(&self) -> Option<&dyn SiblingRecoveryGrantStorage> {
        self.sibling_recovery_grants
            .as_ref()
            .map(|g| g as &dyn SiblingRecoveryGrantStorage)
    }

    fn with_transaction<T, E, F>(&self, f: F) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        self.run_in_memory_savepoint(f)
    }

    /// Nothing written here ever commits, so there is nothing to observe.
    fn after_commit(&self, _callback: Box<dyn FnOnce() + Send + 'static>) {}

    fn with_savepoint<T, E, F>(&self, f: F) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        self.run_in_memory_savepoint(f)
    }

    fn load_group_state_snapshot_readonly(
        &self,
        _group_id: &GroupId,
        _name: &str,
    ) -> StorageResult<GroupStateImage<Self::Mls>> {
        Err(unsupported("load_group_state_snapshot_readonly"))
    }

    fn load_group_state_checkpoint_readonly(
        &self,
        _group_id: &GroupId,
        _checkpoint_id: &str,
    ) -> StorageResult<GroupCheckpointImage<Self::Mls>> {
        Err(unsupported("load_group_state_checkpoint_readonly"))
    }

    fn list_snapshots_with_prefixes(
        &self,
        _prefixes: &[&str],
    ) -> StorageResult<Vec<(GroupId, String)>> {
        Err(unsupported("list_snapshots_with_prefixes"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_mls_state_shares_secret_blobs_across_slices_and_isolates_groups() {
        let mut state: OverlayMlsState<()> = OverlayMlsState::default();
        let group_a = b"group-a".to_vec();
        let group_b = b"group-b".to_vec();
        let tree_a: SecretBytes = Arc::new(Zeroizing::new(vec![0xaa; 4096]));
        let tree_b: SecretBytes = Arc::new(Zeroizing::new(vec![0xbb; 4096]));
        let pair_a: SecretBytes = Arc::new(Zeroizing::new(vec![0xcc; 256]));
        let epoch_key = b"epoch-1".to_vec();

        state
            .group_values
            .entry(group_a.clone())
            .or_default()
            .insert(GroupValueSlot::Tree, Some(Arc::clone(&tree_a)));
        state
            .group_values
            .entry(group_b.clone())
            .or_default()
            .insert(GroupValueSlot::Tree, Some(Arc::clone(&tree_b)));
        state
            .epoch_key_pairs
            .entry(group_a.clone())
            .or_default()
            .insert((epoch_key.clone(), 0), Some(Arc::clone(&pair_a)));

        let slice = state.capture_group_slice(&group_a);
        let cloned = state.clone();

        // Capturing a slice and cloning the full overlay state share the exact
        // underlying secret buffer allocation rather than deep-copying it.
        assert!(Arc::ptr_eq(
            slice.group_values[&GroupValueSlot::Tree].as_ref().unwrap(),
            &tree_a
        ));
        assert!(Arc::ptr_eq(
            slice.epoch_key_pairs[&(epoch_key.clone(), 0)]
                .as_ref()
                .unwrap(),
            &pair_a
        ));
        assert!(Arc::ptr_eq(
            cloned.group_values[&group_a][&GroupValueSlot::Tree]
                .as_ref()
                .unwrap(),
            &tree_a
        ));

        // Mutating and tombstoning group A must not disturb group B or the
        // captured slice, and restoring group A reinstates the shared blobs.
        let replacement_a: SecretBytes = Arc::new(Zeroizing::new(vec![0xdd; 4096]));
        state
            .group_values
            .entry(group_a.clone())
            .or_default()
            .insert(GroupValueSlot::Tree, Some(Arc::clone(&replacement_a)));
        state
            .epoch_key_pairs
            .entry(group_a.clone())
            .or_default()
            .insert((epoch_key.clone(), 0), None);
        assert!(Arc::ptr_eq(
            state.group_values[&group_b][&GroupValueSlot::Tree]
                .as_ref()
                .unwrap(),
            &tree_b
        ));

        state.restore_group_slice(group_a.clone(), &slice);
        assert!(Arc::ptr_eq(
            state.group_values[&group_a][&GroupValueSlot::Tree]
                .as_ref()
                .unwrap(),
            &tree_a
        ));
        assert!(Arc::ptr_eq(
            state.epoch_key_pairs[&group_a][&(epoch_key, 0)]
                .as_ref()
                .unwrap(),
            &pair_a
        ));
        assert!(Arc::ptr_eq(
            state.group_values[&group_b][&GroupValueSlot::Tree]
                .as_ref()
                .unwrap(),
            &tree_b
        ));
    }

    #[test]
    fn overlay_storage_key_package_bundles_reflect_overlay_writes_tombstones_and_deletes() {
        use openmls::prelude::KeyPackageBundle;

        let base = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let engine = crate::distributed_convergence::tests::test_engine_with_storage(base.clone());
        let kp_base = engine
            .build_fresh_key_package_for_ciphersuite(&base, crate::DEFAULT_CIPHERSUITE)
            .unwrap();
        let kp_overlay = engine
            .build_fresh_key_package_for_ciphersuite(&base, crate::DEFAULT_CIPHERSUITE)
            .unwrap();
        let base_ref_bytes = hex::decode(
            crate::key_package::key_package_metadata(&kp_base)
                .unwrap()
                .key_package_ref_hex,
        )
        .unwrap();
        let overlay_ref_bytes = hex::decode(
            crate::key_package::key_package_metadata(&kp_overlay)
                .unwrap()
                .key_package_ref_hex,
        )
        .unwrap();
        let base_ref = crate::reinit::key_package_ref_from_slice(&base_ref_bytes).unwrap();
        let overlay_ref = crate::reinit::key_package_ref_from_slice(&overlay_ref_bytes).unwrap();
        let overlay_bundle: KeyPackageBundle =
            OpenMlsStorageProvider::key_package(base.mls_storage(), &overlay_ref)
                .unwrap()
                .unwrap();
        OpenMlsStorageProvider::delete_key_package(base.mls_storage(), &overlay_ref).unwrap();

        let overlay = OverlayStorage::new(&base);
        assert!(overlay.has_stored_key_package_bundles().unwrap());
        let initial = overlay
            .stored_key_package_bundles::<KeyPackageBundle>()
            .unwrap();
        assert_eq!(initial.len(), 1);
        assert_eq!(
            initial[0].lookup_key_package_ref.as_deref(),
            Some(base_ref.as_slice())
        );

        // Writing a KeyPackage through OverlayMlsStorage makes it visible in
        // `stored_key_package_bundles` with a verified `lookup_key_package_ref`
        // without touching the base database.
        OpenMlsStorageProvider::write_key_package(
            overlay.mls_storage(),
            &overlay_ref,
            &overlay_bundle,
        )
        .unwrap();
        let after_write = overlay
            .stored_key_package_bundles::<KeyPackageBundle>()
            .unwrap();
        assert_eq!(after_write.len(), 2);
        let overlay_row = after_write
            .iter()
            .find(|row| row.lookup_key_package_ref.as_deref() == Some(overlay_ref.as_slice()))
            .expect("overlay write must be enumerated");
        assert!(overlay_row.bundle.is_some());
        assert_eq!(
            base.stored_key_package_bundles::<KeyPackageBundle>()
                .unwrap()
                .len(),
            1
        );

        // Deleting the overlay bundle by storage key removes it from both
        // enumeration and OpenMLS point lookup.
        overlay
            .delete_stored_key_package_bundle(&overlay_row.storage_key)
            .unwrap();
        assert_eq!(
            overlay
                .stored_key_package_bundles::<KeyPackageBundle>()
                .unwrap()
                .len(),
            1
        );
        assert!(
            OpenMlsStorageProvider::key_package::<_, KeyPackageBundle>(
                overlay.mls_storage(),
                &overlay_ref,
            )
            .unwrap()
            .is_none()
        );

        // Tombstoning the base bundle through OverlayMlsStorage::delete_key_package
        // hides it from enumeration and `has_stored_key_package_bundles` while
        // keeping the base database untouched.
        OpenMlsStorageProvider::delete_key_package(overlay.mls_storage(), &base_ref).unwrap();
        assert!(!overlay.has_stored_key_package_bundles().unwrap());
        assert!(
            overlay
                .stored_key_package_bundles::<KeyPackageBundle>()
                .unwrap()
                .is_empty()
        );
        assert!(base.has_stored_key_package_bundles().unwrap());

        // Deleting a base bundle directly by its storage key on a fresh overlay
        // hides it from enumeration and `has_stored_key_package_bundles` without
        // mutating the base database.
        let fresh_overlay = OverlayStorage::new(&base);
        fresh_overlay
            .delete_stored_key_package_bundle(&initial[0].storage_key)
            .unwrap();
        assert!(!fresh_overlay.has_stored_key_package_bundles().unwrap());
        assert!(
            fresh_overlay
                .stored_key_package_bundles::<KeyPackageBundle>()
                .unwrap()
                .is_empty()
        );
        assert!(base.has_stored_key_package_bundles().unwrap());
    }

    #[test]
    fn overlay_delete_deferred_peel_message_if_matches_never_mutates_base() {
        let base = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let group_id = GroupId::new(vec![0xAB; 32]);
        let msg_id = MessageId::new(vec![0xCD; 32]);
        base.put_group_keeping_roster(&cgka_traits::group::Group {
            id: group_id.clone(),
            name: "overlay-test".into(),
            description: String::new(),
            epoch: EpochId(2),
            members: Vec::new(),
            required_capabilities: cgka_traits::capabilities::GroupCapabilities::default(),
            protocol_profile: cgka_traits::group::ProtocolProfile::Legacy,
            removed: false,
            unrecoverable: false,
            disbanded: None,
            join_epoch: EpochId(0),
            local_copy_install_epoch: EpochId(0),
            self_removed_sibling_slots: Default::default(),
            local_copy_welcome_created_at: None,
            local_copy_welcome_created_at_is_lower_bound: false,
            device_roster_departures: Vec::new(),
            leaf_incarnations: Default::default(),
            reinit_offers: Vec::new(),
            reinitialized: None,
            reinit_origin: None,
        })
        .unwrap();
        let lifecycle = cgka_traits::message::DeferredPeelLifecycle {
            first_observed_wall_ms: 1_000,
            wall_high_water_ms: 1_000,
            clock_instance_id: 1,
            residence_deadline_monotonic_ms: 10_000,
            residence_deadline_wall_ms: 11_000,
            distinct_context_attempts: 0,
            live_context_attempts: 0,
            last_context_fingerprint: None,
            last_live_context_fingerprint: None,
        };
        let record = cgka_traits::message::MessageRecord {
            id: msg_id.clone(),
            group_id: group_id.clone(),
            epoch: EpochId(2),
            payload: b"deferred-wire-body".to_vec(),
            state: MessageState::PeelDeferred,
            deferred_peel: Some(lifecycle.clone()),
        };
        base.put_message(&record).unwrap();
        base.put_deferred_peel_generation(&cgka_traits::storage::DeferredPeelGeneration {
            group_id: group_id.clone(),
            context_fingerprint: [0x11; 32],
        })
        .unwrap();

        // Empty overlay + read-only SQLite base must still succeed by staging
        // an in-memory tombstone rather than mutating `base`.
        let deleted = OverlayStorage::run_read_only(&base, |overlay| -> StorageResult<bool> {
            assert!(
                !overlay.delete_deferred_peel_generation_if_tail_empty(&group_id, None, None)?,
                "generation barrier must stay armed while a PeelDeferred row remains"
            );
            let deleted = overlay.delete_deferred_peel_message_if_matches(
                &msg_id,
                &group_id,
                EpochId(2),
                b"deferred-wire-body",
                Some(&lifecycle),
            )?;
            assert!(deleted, "matching base row must delete into overlay");
            assert!(
                matches!(overlay.get_message(&msg_id), Err(StorageError::NotFound)),
                "overlay must hide tombstoned deferred row"
            );
            assert_eq!(
                overlay.count_deferred_messages(&group_id)?,
                0,
                "overlay deferred count must reflect tombstoned row"
            );
            assert!(
                overlay.delete_deferred_peel_generation_if_tail_empty(&group_id, None, None)?,
                "generation barrier must clear in overlay once the last deferred row is tombstoned"
            );
            assert!(overlay.deferred_peel_generation(&group_id)?.is_none());
            Ok(deleted)
        })
        .unwrap();
        assert!(deleted);
        assert_eq!(
            base.get_message(&msg_id).unwrap().state,
            MessageState::PeelDeferred,
            "base storage must remain completely untouched"
        );
        assert_eq!(base.count_deferred_messages(&group_id).unwrap(), 1);
        assert!(
            base.deferred_peel_generation(&group_id).unwrap().is_some(),
            "base generation barrier must remain untouched"
        );
    }

    #[test]
    fn overlay_deferred_metadata_page_preserves_sqlite_cursor_domain_across_mutations() {
        let base = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let group_id = GroupId::new(vec![0xBC; 32]);
        base.put_group_keeping_roster(&cgka_traits::group::Group {
            id: group_id.clone(),
            name: "overlay-paging-test".into(),
            description: String::new(),
            epoch: EpochId(2),
            members: Vec::new(),
            required_capabilities: cgka_traits::capabilities::GroupCapabilities::default(),
            protocol_profile: cgka_traits::group::ProtocolProfile::Legacy,
            removed: false,
            unrecoverable: false,
            disbanded: None,
            join_epoch: EpochId(0),
            local_copy_install_epoch: EpochId(0),
            self_removed_sibling_slots: Default::default(),
            local_copy_welcome_created_at: None,
            local_copy_welcome_created_at_is_lower_bound: false,
            device_roster_departures: Vec::new(),
            leaf_incarnations: Default::default(),
            reinit_offers: Vec::new(),
            reinitialized: None,
            reinit_origin: None,
        })
        .unwrap();

        // Advance SQLite `insert_order` past the page size (`4`) before
        // inserting the `PeelDeferred` rows so base cursors far exceed `1..=N`.
        for idx in 0..80u8 {
            let dummy_id = MessageId::new(vec![0x01, idx]);
            base.put_message(&MessageRecord {
                id: dummy_id.clone(),
                group_id: group_id.clone(),
                epoch: EpochId(1),
                payload: b"prior-row".to_vec(),
                state: MessageState::Processed,
                deferred_peel: None,
            })
            .unwrap();
            base.delete_message(&dummy_id).unwrap();
        }

        let lifecycle = |attempts| cgka_traits::message::DeferredPeelLifecycle {
            first_observed_wall_ms: 1_000,
            wall_high_water_ms: 1_000,
            clock_instance_id: 1,
            residence_deadline_monotonic_ms: 10_000,
            residence_deadline_wall_ms: 11_000,
            distinct_context_attempts: attempts,
            live_context_attempts: attempts,
            last_context_fingerprint: None,
            last_live_context_fingerprint: None,
        };
        let base_ids: Vec<MessageId> = (0..10u8)
            .map(|idx| {
                let id = MessageId::new(vec![0xEE, idx]);
                base.put_message(&MessageRecord {
                    id: id.clone(),
                    group_id: group_id.clone(),
                    epoch: EpochId(2),
                    payload: format!("deferred-{idx}").into_bytes(),
                    state: MessageState::PeelDeferred,
                    deferred_peel: Some(lifecycle(0)),
                })
                .unwrap();
                id
            })
            .collect();
        base.put_deferred_peel_generation(&DeferredPeelGeneration {
            group_id: group_id.clone(),
            context_fingerprint: [0x22; 32],
        })
        .unwrap();

        OverlayStorage::run_read_only(&base, |overlay| -> StorageResult<()> {
            assert_eq!(overlay.deferred_peel_metadata_generation()?, None);

            // Page 1 reads directly from SQLite base while overlay is clean.
            let page1 = overlay.list_deferred_message_metadata_page(&group_id, None, 4)?;
            assert_eq!(page1.len(), 4);
            assert!(
                page1[0].0.1 > 80,
                "base SQLite insert_order must exceed page size and synthetic 1..=N"
            );
            let page1_ids: Vec<_> = page1.iter().map(|(_, m)| m.id.clone()).collect();
            assert_eq!(page1_ids, base_ids[0..4]);
            let page1_tail = page1.last().unwrap().0;

            // Mutate page 1 in the overlay: update row 0, delete row 1, and
            // add a new deferred row in epoch 2.
            let updated_lc = lifecycle(1);
            assert!(overlay.update_deferred_peel_lifecycle(
                &base_ids[0],
                &group_id,
                EpochId(2),
                Some(b"deferred-0"),
                Some(&lifecycle(0)),
                &updated_lc,
            )?);
            assert!(overlay.delete_deferred_peel_message_if_matches(
                &base_ids[1],
                &group_id,
                EpochId(2),
                b"deferred-1",
                Some(&lifecycle(0)),
            )?);
            let added_id = MessageId::new(vec![0xFF, 0x01]);
            let added_id_b = MessageId::new(vec![0xFF, 0x02]);
            overlay.put_message(&MessageRecord {
                id: added_id.clone(),
                group_id: group_id.clone(),
                epoch: EpochId(2),
                payload: b"overlay-added-a".to_vec(),
                state: MessageState::PeelDeferred,
                deferred_peel: Some(lifecycle(0)),
            })?;
            overlay.put_message(&MessageRecord {
                id: added_id_b.clone(),
                group_id: group_id.clone(),
                epoch: EpochId(2),
                payload: b"overlay-added-b".to_vec(),
                state: MessageState::PeelDeferred,
                deferred_peel: Some(lifecycle(0)),
            })?;
            assert_eq!(overlay.deferred_peel_metadata_generation()?, None);

            // Barrier must NOT falsely clear after page 1 when pages 2..3 remain.
            assert!(!overlay.delete_deferred_peel_generation_if_tail_empty(
                &group_id,
                None,
                Some(page1_tail),
            )?);

            // Page 2 and page 3 must resume seamlessly from `page1_tail`
            // without skipping any remaining base rows or the overlay rows.
            let page2 =
                overlay.list_deferred_message_metadata_page(&group_id, Some(page1_tail), 4)?;
            assert_eq!(
                page2.iter().map(|(_, m)| m.id.clone()).collect::<Vec<_>>(),
                base_ids[4..8]
            );
            let page2_tail = page2.last().unwrap().0;

            // Read 3 rows so `added_id` is returned while `added_id_b` remains
            // past the cursor, then delete `added_id` and verify `added_id_b`
            // keeps its synthetic slot cursor and keeps the barrier armed.
            let page3 =
                overlay.list_deferred_message_metadata_page(&group_id, Some(page2_tail), 3)?;
            assert_eq!(
                page3.iter().map(|(_, m)| m.id.clone()).collect::<Vec<_>>(),
                vec![base_ids[8].clone(), base_ids[9].clone(), added_id.clone()]
            );
            let page3_tail = page3.last().unwrap().0;

            overlay.delete_message(&added_id)?;
            assert!(!overlay.delete_deferred_peel_generation_if_tail_empty(
                &group_id,
                None,
                Some(page3_tail),
            )?);
            let page4 =
                overlay.list_deferred_message_metadata_page(&group_id, Some(page3_tail), 4)?;
            assert_eq!(
                page4.iter().map(|(_, m)| m.id.clone()).collect::<Vec<_>>(),
                vec![added_id_b.clone()]
            );
            let page4_tail = page4.last().unwrap().0;

            // Barrier clears only once the true tail is empty.
            assert!(overlay.delete_deferred_peel_generation_if_tail_empty(
                &group_id,
                None,
                Some(page4_tail),
            )?);
            assert!(overlay.deferred_peel_generation(&group_id)?.is_none());

            // Re-scanning from the beginning reflects the overlay update and
            // deletion while preserving base cursors for surviving rows.
            let updated_page1 = overlay.list_deferred_message_metadata_page(&group_id, None, 4)?;
            assert_eq!(
                updated_page1
                    .iter()
                    .map(|(_, m)| m.id.clone())
                    .collect::<Vec<_>>(),
                vec![
                    base_ids[0].clone(),
                    base_ids[2].clone(),
                    base_ids[3].clone(),
                    base_ids[4].clone(),
                ]
            );
            assert_eq!(updated_page1[0].0, page1[0].0);
            assert_eq!(
                updated_page1[0]
                    .1
                    .deferred_peel
                    .as_ref()
                    .unwrap()
                    .distinct_context_attempts,
                1
            );
            Ok(())
        })
        .unwrap();

        assert_eq!(base.count_deferred_messages(&group_id).unwrap(), 10);
        assert!(base.deferred_peel_generation(&group_id).unwrap().is_some());
    }

    #[test]
    fn overlay_deferred_page_matches_list_messages_after_delete_and_reinsert() {
        let base = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
        let group_id = GroupId::new(vec![0xBD; 32]);
        let other_group_id = GroupId::new(vec![0xBE; 32]);
        for gid in [&group_id, &other_group_id] {
            base.put_group_keeping_roster(&cgka_traits::group::Group {
                id: gid.clone(),
                name: "overlay-tombstone-reinsert-test".into(),
                description: String::new(),
                epoch: EpochId(2),
                members: Vec::new(),
                required_capabilities: cgka_traits::capabilities::GroupCapabilities::default(),
                protocol_profile: cgka_traits::group::ProtocolProfile::Legacy,
                removed: false,
                unrecoverable: false,
                disbanded: None,
                join_epoch: EpochId(0),
                local_copy_install_epoch: EpochId(0),
                self_removed_sibling_slots: Default::default(),
                local_copy_welcome_created_at: None,
                local_copy_welcome_created_at_is_lower_bound: false,
                device_roster_departures: Vec::new(),
                leaf_incarnations: Default::default(),
                reinit_offers: Vec::new(),
                reinitialized: None,
                reinit_origin: None,
            })
            .unwrap();
        }

        let lifecycle = |attempts| cgka_traits::message::DeferredPeelLifecycle {
            first_observed_wall_ms: 1_000,
            wall_high_water_ms: 1_000,
            clock_instance_id: 1,
            residence_deadline_monotonic_ms: 10_000,
            residence_deadline_wall_ms: 11_000,
            distinct_context_attempts: attempts,
            live_context_attempts: attempts,
            last_context_fingerprint: None,
            last_live_context_fingerprint: None,
        };

        // Base has a same-group non-deferred row, a same-group deferred row,
        // and a different-group non-deferred row.
        let base_processed_id = MessageId::new(vec![0xAA, 0x01]);
        base.put_message(&MessageRecord {
            id: base_processed_id.clone(),
            group_id: group_id.clone(),
            epoch: EpochId(2),
            payload: b"base-processed".to_vec(),
            state: MessageState::Processed,
            deferred_peel: None,
        })
        .unwrap();
        let base_deferred_id = MessageId::new(vec![0xAA, 0x02]);
        base.put_message(&MessageRecord {
            id: base_deferred_id.clone(),
            group_id: group_id.clone(),
            epoch: EpochId(2),
            payload: b"base-deferred".to_vec(),
            state: MessageState::PeelDeferred,
            deferred_peel: Some(lifecycle(0)),
        })
        .unwrap();
        let cross_group_id = MessageId::new(vec![0xAA, 0x03]);
        base.put_message(&MessageRecord {
            id: cross_group_id.clone(),
            group_id: other_group_id,
            epoch: EpochId(2),
            payload: b"other-group".to_vec(),
            state: MessageState::Processed,
            deferred_peel: None,
        })
        .unwrap();

        OverlayStorage::run_read_only(&base, |overlay| -> StorageResult<()> {
            // 1. Delete same-group non-deferred base row, then reinsert under
            //    the same ID in `PeelDeferred`.
            overlay.delete_message(&base_processed_id)?;
            overlay.put_message(&MessageRecord {
                id: base_processed_id.clone(),
                group_id: group_id.clone(),
                epoch: EpochId(2),
                payload: b"reborn-from-processed".to_vec(),
                state: MessageState::PeelDeferred,
                deferred_peel: Some(lifecycle(1)),
            })?;

            // 2. Delete cross-group base row, then reinsert in `group_id` as
            //    `PeelDeferred`.
            overlay.delete_message(&cross_group_id)?;
            overlay.put_message(&MessageRecord {
                id: cross_group_id.clone(),
                group_id: group_id.clone(),
                epoch: EpochId(2),
                payload: b"reborn-from-other-group".to_vec(),
                state: MessageState::PeelDeferred,
                deferred_peel: Some(lifecycle(2)),
            })?;

            // 3. Delete same-group deferred base row, then reinsert at the
            //    same epoch as `PeelDeferred` (must appear once, not twice).
            overlay.delete_message(&base_deferred_id)?;
            overlay.put_message(&MessageRecord {
                id: base_deferred_id.clone(),
                group_id: group_id.clone(),
                epoch: EpochId(2),
                payload: b"base-deferred-replaced".to_vec(),
                state: MessageState::PeelDeferred,
                deferred_peel: Some(lifecycle(3)),
            })?;

            // 4. Insert two overlay-only deferred rows, delete the first, then
            //    reinsert it so it moves after the second without duplicating.
            let overlay_a = MessageId::new(vec![0xBB, 0x01]);
            let overlay_b = MessageId::new(vec![0xBB, 0x02]);
            overlay.put_message(&MessageRecord {
                id: overlay_a.clone(),
                group_id: group_id.clone(),
                epoch: EpochId(2),
                payload: b"overlay-a-v1".to_vec(),
                state: MessageState::PeelDeferred,
                deferred_peel: Some(lifecycle(0)),
            })?;
            overlay.put_message(&MessageRecord {
                id: overlay_b.clone(),
                group_id: group_id.clone(),
                epoch: EpochId(2),
                payload: b"overlay-b".to_vec(),
                state: MessageState::PeelDeferred,
                deferred_peel: Some(lifecycle(4)),
            })?;
            overlay.delete_message(&overlay_a)?;
            overlay.put_message(&MessageRecord {
                id: overlay_a.clone(),
                group_id: group_id.clone(),
                epoch: EpochId(2),
                payload: b"overlay-a-v2".to_vec(),
                state: MessageState::PeelDeferred,
                deferred_peel: Some(lifecycle(5)),
            })?;

            // Drain bounded pages (`limit = 2`) to EOF and compare against
            // `list_messages` filtered to `PeelDeferred` and `count_deferred_messages`.
            let mut paged = Vec::new();
            let mut cursor = None;
            loop {
                let page = overlay.list_deferred_message_metadata_page(&group_id, cursor, 2)?;
                if page.is_empty() {
                    break;
                }
                for (c, meta) in page {
                    if let Some(prev) = cursor {
                        assert!(
                            c > prev,
                            "cursors must strictly increase: {c:?} <= {prev:?}"
                        );
                    }
                    cursor = Some(c);
                    paged.push(meta);
                }
            }

            let full_list: Vec<DeferredMessageMetadata> = overlay
                .list_messages(&group_id, EpochId(0))?
                .into_iter()
                .filter(|r| r.state == MessageState::PeelDeferred)
                .map(DeferredMessageMetadata::from)
                .collect();
            assert_eq!(overlay.count_deferred_messages(&group_id)?, full_list.len());
            assert_eq!(paged.len(), full_list.len());

            // Exact 1-to-1 metadata match with zero drops and zero duplicates.
            let paged_by_id: HashMap<MessageId, DeferredMessageMetadata> =
                paged.iter().cloned().map(|m| (m.id.clone(), m)).collect();
            let full_by_id: HashMap<MessageId, DeferredMessageMetadata> = full_list
                .iter()
                .cloned()
                .map(|m| (m.id.clone(), m))
                .collect();
            assert_eq!(
                paged_by_id.len(),
                paged.len(),
                "paged result must have no duplicate IDs"
            );
            assert_eq!(paged_by_id, full_by_id);

            // Overlay-only reinsert preserves deterministic post-tombstone order
            // (`overlay_b` before reinserted `overlay_a`) in both readers.
            let paged_pos_b = paged.iter().position(|m| m.id == overlay_b).unwrap();
            let paged_pos_a = paged.iter().position(|m| m.id == overlay_a).unwrap();
            assert!(paged_pos_b < paged_pos_a);
            let full_pos_b = full_list.iter().position(|m| m.id == overlay_b).unwrap();
            let full_pos_a = full_list.iter().position(|m| m.id == overlay_a).unwrap();
            assert!(full_pos_b < full_pos_a);
            Ok(())
        })
        .unwrap();

        // Base storage must remain completely untouched.
        assert_eq!(
            base.get_message(&base_processed_id).unwrap().state,
            MessageState::Processed
        );
        assert_eq!(base.count_deferred_messages(&group_id).unwrap(), 1);
    }
}

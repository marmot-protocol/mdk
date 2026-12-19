use cgka_traits::OutboundFanout;
use cgka_traits::capabilities::{CapabilityRequirement, Feature};
use cgka_traits::storage::{
    AccountDeviceHistoryKey, AccountDeviceHistoryKeyStorage, AccountDeviceSignerBinding,
    AccountDeviceSignerStorage, CapabilityStorage, CommittedMembers, CommittedRoster,
    CommittedRosterStorage, CommittedRosterWrite, ConvergencePassStorage, ConvergencePolicyStorage,
    DeviceGroupWelcomeExpectation, DeviceGroupWelcomeStorage, MemberValidationCacheStorage,
    OutboundFanoutStorage, RosterRevision, StorageResult, WelcomeStorage,
};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use cgka_traits::welcome::PendingWelcome;
use rusqlite::{Connection, types::Value};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use storage_sqlite::{
    SqlCipherHardening, SqlCipherKey, SqliteAccountStorage, open_hardened_sqlcipher,
};

pub(super) fn open_observer(path: &std::path::Path, key: &SqlCipherKey) -> Connection {
    let connection = Connection::open(path).unwrap();
    open_hardened_sqlcipher(&connection, key, SqlCipherHardening::live_cache()).unwrap();
    connection
}

pub(super) fn query_rows(connection: &Connection, sql: &str) -> Vec<Vec<Value>> {
    let mut query = connection.prepare(sql).unwrap();
    let columns = query.column_count();
    query
        .query_map([], |row| {
            (0..columns).map(|column| row.get(column)).collect()
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[derive(Clone)]
pub(super) struct SqliteWithFaults<F> {
    pub(super) inner: SqliteAccountStorage,
    pub(super) faults: F,
}

#[derive(Clone, Default)]
pub(super) struct FailNext(Arc<AtomicUsize>);

impl FailNext {
    pub(super) fn arm(&self, times: usize) {
        self.0.store(times, Ordering::SeqCst);
    }

    /// True (consuming one armed count) if this call should fail.
    pub(super) fn should_fail(&self) -> bool {
        self.0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
    }

    pub(super) fn remaining(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl<F> CommittedRosterStorage for SqliteWithFaults<F> {
    fn committed_roster(&self, group_id: &GroupId) -> StorageResult<Option<CommittedRoster>> {
        self.inner.committed_roster(group_id)
    }
    fn committed_roster_revision(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<RosterRevision>> {
        self.inner.committed_roster_revision(group_id)
    }
    fn put_committed_roster(
        &self,
        group_id: &GroupId,
        members: &CommittedMembers,
    ) -> StorageResult<CommittedRosterWrite> {
        self.inner.put_committed_roster(group_id, members)
    }
}

impl<F> OutboundFanoutStorage for SqliteWithFaults<F> {
    fn put_outbound_fanout(&self, fanout: &OutboundFanout) -> StorageResult<()> {
        self.inner.put_outbound_fanout(fanout)
    }
    fn outbound_fanout(&self, id: &MessageId) -> StorageResult<Option<OutboundFanout>> {
        self.inner.outbound_fanout(id)
    }
    fn list_outbound_fanouts(&self) -> StorageResult<Vec<OutboundFanout>> {
        self.inner.list_outbound_fanouts()
    }
    fn list_outbound_fanouts_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<OutboundFanout>> {
        self.inner.list_outbound_fanouts_for_group(group_id)
    }
    fn delete_outbound_fanout(&self, id: &MessageId) -> StorageResult<()> {
        self.inner.delete_outbound_fanout(id)
    }
}

impl<F> WelcomeStorage for SqliteWithFaults<F> {
    fn put_welcome(&self, welcome: &PendingWelcome) -> StorageResult<()> {
        self.inner.put_welcome(welcome)
    }
    fn take_welcome(&self, id: &MessageId) -> StorageResult<PendingWelcome> {
        self.inner.take_welcome(id)
    }
    fn list_welcomes(&self) -> StorageResult<Vec<PendingWelcome>> {
        self.inner.list_welcomes()
    }
}

impl<F> CapabilityStorage for SqliteWithFaults<F> {
    fn register_feature(&self, feature: Feature, req: CapabilityRequirement) -> StorageResult<()> {
        self.inner.register_feature(feature, req)
    }
    fn feature_requirement(
        &self,
        feature: &Feature,
    ) -> StorageResult<Option<CapabilityRequirement>> {
        self.inner.feature_requirement(feature)
    }
}

impl<F> ConvergencePolicyStorage for SqliteWithFaults<F> {
    fn put_convergence_policy(&self, group_id: &GroupId, policy: &[u8]) -> StorageResult<()> {
        self.inner.put_convergence_policy(group_id, policy)
    }
    fn convergence_policy(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        self.inner.convergence_policy(group_id)
    }
}

impl<F> MemberValidationCacheStorage for SqliteWithFaults<F> {
    fn put_validated_tree_marker(&self, group_id: &GroupId, marker: &[u8]) -> StorageResult<()> {
        self.inner.put_validated_tree_marker(group_id, marker)
    }
    fn validated_tree_marker(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        self.inner.validated_tree_marker(group_id)
    }
}

impl<F> AccountDeviceSignerStorage for SqliteWithFaults<F> {
    fn put_account_device_signer(&self, binding: &AccountDeviceSignerBinding) -> StorageResult<()> {
        self.inner.put_account_device_signer(binding)
    }
    fn account_device_signer(
        &self,
        marmot_identity: &MemberId,
    ) -> StorageResult<Option<AccountDeviceSignerBinding>> {
        self.inner.account_device_signer(marmot_identity)
    }
}

impl<F> AccountDeviceHistoryKeyStorage for SqliteWithFaults<F> {
    fn put_account_device_history_key_if_absent(
        &self,
        key: &AccountDeviceHistoryKey,
    ) -> StorageResult<AccountDeviceHistoryKey> {
        self.inner.put_account_device_history_key_if_absent(key)
    }
    fn account_device_history_key(
        &self,
        marmot_identity: &MemberId,
        ciphersuite: u16,
    ) -> StorageResult<Option<AccountDeviceHistoryKey>> {
        self.inner
            .account_device_history_key(marmot_identity, ciphersuite)
    }
}

impl<F> DeviceGroupWelcomeStorage for SqliteWithFaults<F> {
    fn put_device_group_welcome_expectation(
        &self,
        expectation: &DeviceGroupWelcomeExpectation,
    ) -> StorageResult<()> {
        self.inner.put_device_group_welcome_expectation(expectation)
    }
    fn device_group_welcome_expectation(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<DeviceGroupWelcomeExpectation>> {
        self.inner.device_group_welcome_expectation(group_id)
    }
    fn device_group_welcome_expectations(
        &self,
    ) -> StorageResult<Vec<DeviceGroupWelcomeExpectation>> {
        self.inner.device_group_welcome_expectations()
    }
    fn delete_device_group_welcome_expectation(&self, group_id: &GroupId) -> StorageResult<bool> {
        self.inner.delete_device_group_welcome_expectation(group_id)
    }
}

impl<F> ConvergencePassStorage for SqliteWithFaults<F> {
    fn convergence_pass(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::DurableConvergencePass>> {
        self.inner.convergence_pass(group_id)
    }

    fn put_convergence_pass(
        &self,
        pass: &cgka_traits::DurableConvergencePass,
    ) -> StorageResult<()> {
        self.inner.put_convergence_pass(pass)
    }

    fn list_convergence_passes(&self) -> StorageResult<Vec<cgka_traits::DurableConvergencePass>> {
        self.inner.list_convergence_passes()
    }

    fn delete_convergence_pass(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.delete_convergence_pass(group_id)
    }
}

impl<F> cgka_traits::storage::DeferredPeelGenerationStorage for SqliteWithFaults<F> {
    fn deferred_peel_generation(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::storage::DeferredPeelGeneration>> {
        self.inner.deferred_peel_generation(group_id)
    }

    fn put_deferred_peel_generation(
        &self,
        generation: &cgka_traits::storage::DeferredPeelGeneration,
    ) -> StorageResult<()> {
        self.inner.put_deferred_peel_generation(generation)
    }

    fn delete_deferred_peel_generation(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.delete_deferred_peel_generation(group_id)
    }
}

impl<F> cgka_traits::storage::RatchetTreeCustodyStorage for SqliteWithFaults<F> {
    fn put_outbound_ratchet_tree_blob(
        &self,
        blob: &cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob,
    ) -> StorageResult<()> {
        self.inner.put_outbound_ratchet_tree_blob(blob)
    }
    fn get_outbound_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
    ) -> StorageResult<Option<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob>> {
        self.inner.get_outbound_ratchet_tree_blob(blob_sha256)
    }
    fn find_outbound_ratchet_tree_blob_by_commit(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<Option<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob>> {
        self.inner
            .find_outbound_ratchet_tree_blob_by_commit(group_id, commit_id)
    }
    fn list_outbound_ratchet_tree_blobs(
        &self,
        group_id: Option<&GroupId>,
        state: Option<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState>,
    ) -> StorageResult<Vec<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob>> {
        self.inner.list_outbound_ratchet_tree_blobs(group_id, state)
    }
    fn list_outbound_ratchet_tree_blob_metadata(
        &self,
        group_id: Option<&GroupId>,
        state: Option<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState>,
    ) -> StorageResult<Vec<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobMetadata>>
    {
        self.inner
            .list_outbound_ratchet_tree_blob_metadata(group_id, state)
    }
    fn record_ratchet_tree_blob_attempted_locators(
        &self,
        blob_sha256: &[u8; 32],
        attempted_locators: &[cgka_traits::ratchet_tree_reference::RatchetTreeLocator],
    ) -> StorageResult<()> {
        self.inner
            .record_ratchet_tree_blob_attempted_locators(blob_sha256, attempted_locators)
    }
    fn attach_ratchet_tree_blob_locators(
        &self,
        blob_sha256: &[u8; 32],
        locators: &[cgka_traits::ratchet_tree_reference::RatchetTreeLocator],
        uploaded_at: u64,
    ) -> StorageResult<()> {
        self.inner
            .attach_ratchet_tree_blob_locators(blob_sha256, locators, uploaded_at)
    }
    fn release_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
        released_at: u64,
        available_until: u64,
    ) -> StorageResult<()> {
        self.inner
            .release_ratchet_tree_blob(blob_sha256, released_at, available_until)
    }
    fn record_ratchet_tree_blob_verification(
        &self,
        blob_sha256: &[u8; 32],
        verified_at: u64,
    ) -> StorageResult<()> {
        self.inner
            .record_ratchet_tree_blob_verification(blob_sha256, verified_at)
    }
    fn schedule_ratchet_tree_blob_retry(
        &self,
        blob_sha256: &[u8; 32],
        repair_attempts: u32,
        next_retry_at: u64,
    ) -> StorageResult<()> {
        self.inner
            .schedule_ratchet_tree_blob_retry(blob_sha256, repair_attempts, next_retry_at)
    }
    fn condemn_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
        reason: &str,
        cancel_active_custody: bool,
        now: u64,
    ) -> StorageResult<()> {
        self.inner
            .condemn_ratchet_tree_blob(blob_sha256, reason, cancel_active_custody, now)
    }
    fn update_ratchet_tree_blob_delete_progress(
        &self,
        blob_sha256: &[u8; 32],
        remaining_locators: &[cgka_traits::ratchet_tree_reference::RatchetTreeLocator],
        delete_attempts: u32,
        next_retry_at: Option<u64>,
    ) -> StorageResult<()> {
        self.inner.update_ratchet_tree_blob_delete_progress(
            blob_sha256,
            remaining_locators,
            delete_attempts,
            next_retry_at,
        )
    }
    fn delete_outbound_ratchet_tree_blob(&self, blob_sha256: &[u8; 32]) -> StorageResult<()> {
        self.inner.delete_outbound_ratchet_tree_blob(blob_sha256)
    }
    fn put_ratchet_tree_invite_custody(
        &self,
        records: &[cgka_traits::ratchet_tree_reference::RatchetTreeInviteCustodyRecord],
    ) -> StorageResult<()> {
        self.inner.put_ratchet_tree_invite_custody(records)
    }
    fn get_ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
    ) -> StorageResult<Option<cgka_traits::ratchet_tree_reference::RatchetTreeInviteCustodyRecord>>
    {
        self.inner.get_ratchet_tree_invite_custody(custody_id)
    }
    fn list_ratchet_tree_invite_custody(
        &self,
        group_id: Option<&GroupId>,
        state: Option<cgka_traits::ratchet_tree_reference::RatchetTreeInviteCustodyState>,
    ) -> StorageResult<Vec<cgka_traits::ratchet_tree_reference::RatchetTreeInviteCustodyRecord>>
    {
        self.inner.list_ratchet_tree_invite_custody(group_id, state)
    }
    fn update_ratchet_tree_invite_custody_state(
        &self,
        custody_id: &str,
        state: cgka_traits::ratchet_tree_reference::RatchetTreeInviteCustodyState,
        observed_at: u64,
    ) -> StorageResult<()> {
        self.inner
            .update_ratchet_tree_invite_custody_state(custody_id, state, observed_at)
    }
    fn dismiss_expired_ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
        observed_at: u64,
    ) -> StorageResult<()> {
        self.inner
            .dismiss_expired_ratchet_tree_invite_custody(custody_id, observed_at)
    }
    fn condemn_group_ratchet_tree_blobs(
        &self,
        group_id: &GroupId,
        reason: &str,
        now: u64,
    ) -> StorageResult<()> {
        self.inner
            .condemn_group_ratchet_tree_blobs(group_id, reason, now)
    }
}

macro_rules! sqlite_methods {
    (GroupStorage) => {
        fn invitation_admission(
            &self,
            id: &GroupId,
        ) -> StorageResult<Option<cgka_traits::group::InvitationAdmission>> {
            self.inner.invitation_admission(id)
        }
        fn put_invitation_admission(
            &self,
            id: &GroupId,
            admission: Option<&cgka_traits::group::InvitationAdmission>,
        ) -> StorageResult<()> {
            self.inner.put_invitation_admission(id, admission)
        }
        fn delete_group(&self, id: &GroupId) -> StorageResult<()> {
            self.inner.delete_group(id)
        }
        fn list_groups(&self) -> StorageResult<Vec<GroupId>> {
            self.inner.list_groups()
        }
        fn record_group_reinit_lineage(
            &self,
            edge: &cgka_traits::group::GroupReInitLineageEdge,
        ) -> StorageResult<()> {
            self.inner.record_group_reinit_lineage(edge)
        }
        fn reinit_successor(
            &self,
            predecessor_group_id: &GroupId,
        ) -> StorageResult<Option<cgka_traits::group::GroupReInitLineageEdge>> {
            self.inner.reinit_successor(predecessor_group_id)
        }
        fn list_group_reinit_lineage(
            &self,
        ) -> StorageResult<Vec<cgka_traits::group::GroupReInitLineageEdge>> {
            self.inner.list_group_reinit_lineage()
        }
    };
    (MessageStorage) => {
        fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord> {
            self.inner.get_message(id)
        }
        fn put_pending_application_event(
            &self,
            event: &cgka_traits::engine::GroupEvent,
        ) -> StorageResult<()> {
            self.inner.put_pending_application_event(event)
        }
        fn list_pending_application_events(
            &self,
        ) -> StorageResult<Vec<cgka_traits::engine::GroupEvent>> {
            self.inner.list_pending_application_events()
        }
        fn pending_application_authority_batch(
            &self,
            after: Option<&MessageId>,
            limit: usize,
        ) -> StorageResult<Vec<cgka_traits::app_event::PendingAppMessageAuthority>> {
            self.inner.pending_application_authority_batch(after, limit)
        }
        fn delete_pending_application_events(&self, ids: &[MessageId]) -> StorageResult<()> {
            self.inner.delete_pending_application_events(ids)
        }
        fn put_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<()> {
            self.inner.put_ingress_dedup_marker(id)
        }
        fn has_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<bool> {
            self.inner.has_ingress_dedup_marker(id)
        }
        fn put_processed_transport_id(
            &self,
            group_id: &GroupId,
            transport_id: &MessageId,
        ) -> StorageResult<()> {
            self.inner
                .put_processed_transport_id(group_id, transport_id)
        }
        fn has_processed_transport_id(&self, transport_id: &MessageId) -> StorageResult<bool> {
            self.inner.has_processed_transport_id(transport_id)
        }
        fn list_group_snapshots(&self, group_id: &GroupId) -> StorageResult<Vec<String>> {
            self.inner.list_group_snapshots(group_id)
        }
        fn create_group_state_checkpoint(
            &self,
            group_id: &GroupId,
            checkpoint: &GroupStateCheckpointRef,
        ) -> StorageResult<()> {
            self.inner
                .create_group_state_checkpoint(group_id, checkpoint)
        }
        fn restore_group_state_checkpoint(
            &self,
            group_id: &GroupId,
            checkpoint_id: &str,
        ) -> StorageResult<()> {
            self.inner
                .restore_group_state_checkpoint(group_id, checkpoint_id)
        }
        fn list_group_state_checkpoints(
            &self,
            group_id: &GroupId,
        ) -> StorageResult<Vec<GroupStateCheckpointRef>> {
            self.inner.list_group_state_checkpoints(group_id)
        }
        fn release_group_state_checkpoint(
            &self,
            group_id: &GroupId,
            checkpoint_id: &str,
        ) -> StorageResult<()> {
            self.inner
                .release_group_state_checkpoint(group_id, checkpoint_id)
        }
    };
    (OutboundIntentStorage) => {
        fn own_commit_intent(
            &self,
            commit_id: &MessageId,
        ) -> StorageResult<Option<cgka_traits::storage::OwnCommitIntent>> {
            self.inner.own_commit_intent(commit_id)
        }
        fn list_own_commit_intents(
            &self,
            group_id: Option<&GroupId>,
        ) -> StorageResult<Vec<cgka_traits::storage::OwnCommitIntent>> {
            self.inner.list_own_commit_intents(group_id)
        }
        fn changes_not_delivered(
            &self,
            group_id: &GroupId,
        ) -> StorageResult<Vec<cgka_traits::storage::ChangeNotDelivered>> {
            self.inner.changes_not_delivered(group_id)
        }
        fn delete_change_not_delivered(
            &self,
            group_id: &GroupId,
            commit_id: &MessageId,
        ) -> StorageResult<bool> {
            self.inner.delete_change_not_delivered(group_id, commit_id)
        }
    };
    (DisbandCandidateStorage) => {
        fn put_disband_candidate(&self, candidate: &DisbandCandidate) -> StorageResult<()> {
            self.inner.put_disband_candidate(candidate)
        }
        fn disband_candidate(
            &self,
            group_id: &GroupId,
            commit_id: &MessageId,
        ) -> StorageResult<Option<DisbandCandidate>> {
            self.inner.disband_candidate(group_id, commit_id)
        }
        fn clear_disband_candidates(&self, group_id: &GroupId) -> StorageResult<()> {
            self.inner.clear_disband_candidates(group_id)
        }
    };
    (DisbandTombstoneStorage) => {
        fn put_disband_tombstone(
            &self,
            group_id: &GroupId,
            tombstone: &cgka_traits::DisbandTombstone,
        ) -> StorageResult<()> {
            self.inner.put_disband_tombstone(group_id, tombstone)
        }
        fn list_disband_tombstones(
            &self,
        ) -> StorageResult<Vec<(GroupId, cgka_traits::DisbandTombstone)>> {
            self.inner.list_disband_tombstones()
        }
    };
    (KeyPackageBundleStorage) => {
        fn delete_stored_key_package_bundle(&self, storage_key: &[u8]) -> StorageResult<()> {
            self.inner.delete_stored_key_package_bundle(storage_key)
        }
        fn put_welcome_wrap_key(
            &self,
            key: &cgka_traits::peeler::LocalWelcomeWrapKey,
        ) -> StorageResult<()> {
            self.inner.put_welcome_wrap_key(key)
        }
        fn welcome_wrap_key(
            &self,
            key_package_ref: &[u8],
        ) -> StorageResult<Option<cgka_traits::peeler::LocalWelcomeWrapKey>> {
            self.inner.welcome_wrap_key(key_package_ref)
        }
        fn list_welcome_wrap_keys(
            &self,
        ) -> StorageResult<Vec<cgka_traits::peeler::LocalWelcomeWrapKey>> {
            self.inner.list_welcome_wrap_keys()
        }
        fn delete_welcome_wrap_key(&self, key_package_ref: &[u8]) -> StorageResult<()> {
            self.inner.delete_welcome_wrap_key(key_package_ref)
        }
    };
    (transactions) => {
        fn with_transaction<T, E, F>(&self, f: F) -> Result<T, E>
        where
            Self: Sized,
            E: From<StorageError>,
            F: FnOnce(&Self) -> Result<T, E>,
        {
            // Drive the real SQLite BEGIN/COMMIT on the inner connection, but run
            // the closure against the wrapper so its (delegating, fault-injecting)
            // writes join the same transaction and roll back together.
            self.inner.with_transaction(|_inner| f(self))
        }

        fn with_group_savepoint<T, E, F>(
            &self,
            group_id: &GroupId,
            fallback_snapshot: &str,
            f: F,
        ) -> Result<T, E>
        where
            Self: Sized,
            E: From<StorageError>,
            F: FnOnce(&Self) -> Result<T, E>,
        {
            // Same delegation as `with_transaction`: the real savepoint, with the
            // wrapper's fault-injecting writes inside it.
            self.inner
                .with_group_savepoint(group_id, fallback_snapshot, |_inner| f(self))
        }

        fn has_atomic_group_savepoints(&self) -> bool {
            self.inner.has_atomic_group_savepoints()
        }
    };
    (StorageProvider) => {
        type Mls = <SqliteAccountStorage as StorageProvider>::Mls;

        fn mls_storage(&self) -> &Self::Mls {
            self.inner.mls_storage()
        }

        fn pending_ref_high_water(&self) -> StorageResult<u64> {
            self.inner.pending_ref_high_water()
        }

        fn backend(&self) -> Backend {
            self.inner.backend()
        }
    };
}

pub(super) use sqlite_methods;

// Each test module supplies its own FaultStorage. Only direct calls to the
// inner SQLite connection belong here. Keep intercepted methods in the tests.
macro_rules! forward_sqlite {
    ($(fn $method:ident(&self $(, $arg:ident: $ty:ty)* $(,)?) -> $result:ty;)+) => {
        $(fn $method(&self, $($arg: $ty),*) -> $result {
            self.inner.$method($($arg),*)
        })+
    };
}

mod sqlite_delegates {
    use super::FaultStorage;
    use cgka_traits::ratchet_tree_reference::{
        OutboundRatchetTreeBlob, OutboundRatchetTreeBlobMetadata, OutboundRatchetTreeBlobState,
        RatchetTreeInviteCustodyRecord, RatchetTreeInviteCustodyState, RatchetTreeLocator,
    };
    use cgka_traits::storage::{
        AccountDeviceHistoryKey, AccountDeviceHistoryKeyStorage, AccountDeviceSignerBinding,
        AccountDeviceSignerStorage, CommittedMembers, CommittedRoster,
        CommittedRosterStorage, CommittedRosterWrite, ConvergencePassStorage,
        DeferredPeelGeneration, DeferredPeelGenerationStorage,
        DeviceGroupWelcomeExpectation, DeviceGroupWelcomeStorage, MemberValidationCacheStorage,
        OutboundFanoutStorage, RatchetTreeCustodyStorage, RosterRevision, StorageResult,
        WelcomeStorage,
    };
    use cgka_traits::types::{GroupId, MemberId, MessageId};
    use cgka_traits::welcome::PendingWelcome;
    use cgka_traits::{DurableConvergencePass, OutboundFanout};

    impl CommittedRosterStorage for FaultStorage {
        forward_sqlite! {
            fn committed_roster(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Option<CommittedRoster>>;
            fn committed_roster_revision(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Option<RosterRevision>>;
            fn put_committed_roster(
                &self,
                group_id: &GroupId,
                members: &CommittedMembers,
            ) -> StorageResult<CommittedRosterWrite>;
        }
    }

    impl OutboundFanoutStorage for FaultStorage {
        forward_sqlite! {
            fn put_outbound_fanout(&self, fanout: &OutboundFanout) -> StorageResult<()>;
            fn outbound_fanout(&self, id: &MessageId) -> StorageResult<Option<OutboundFanout>>;
            fn list_outbound_fanouts(&self) -> StorageResult<Vec<OutboundFanout>>;
            fn list_outbound_fanouts_for_group(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<OutboundFanout>>;
            fn delete_outbound_fanout(&self, id: &MessageId) -> StorageResult<()>;
            fn outbound_fanouts_for_app_event(
                &self,
                app_event_id: &str,
            ) -> StorageResult<Vec<OutboundFanout>>;
        }
    }

    impl WelcomeStorage for FaultStorage {
        forward_sqlite! {
            fn put_welcome(&self, welcome: &PendingWelcome) -> StorageResult<()>;
            fn take_welcome(&self, id: &MessageId) -> StorageResult<PendingWelcome>;
            fn list_welcomes(&self) -> StorageResult<Vec<PendingWelcome>>;
        }
    }

    impl MemberValidationCacheStorage for FaultStorage {
        fn try_put_validated_tree_markers(&self, markers: &[(GroupId, u64, Vec<u8>)]) {
            self.inner.try_put_validated_tree_markers(markers);
        }

        forward_sqlite! {
            fn put_validated_tree_marker(
                &self,
                group_id: &GroupId,
                marker: &[u8],
            ) -> StorageResult<()>;
            fn validated_tree_marker(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>>;
        }
    }

    impl AccountDeviceSignerStorage for FaultStorage {
        forward_sqlite! {
            fn put_account_device_signer(
                &self,
                binding: &AccountDeviceSignerBinding,
            ) -> StorageResult<()>;
            fn account_device_signer(
                &self,
                marmot_identity: &MemberId,
            ) -> StorageResult<Option<AccountDeviceSignerBinding>>;
        }
    }

    impl AccountDeviceHistoryKeyStorage for FaultStorage {
        forward_sqlite! {
            fn put_account_device_history_key_if_absent(
                &self,
                key: &AccountDeviceHistoryKey,
            ) -> StorageResult<AccountDeviceHistoryKey>;
            fn account_device_history_key(
                &self,
                marmot_identity: &MemberId,
                ciphersuite: u16,
            ) -> StorageResult<Option<AccountDeviceHistoryKey>>;
        }
    }

    impl DeviceGroupWelcomeStorage for FaultStorage {
        forward_sqlite! {
            fn put_device_group_welcome_expectation(
                &self,
                expectation: &DeviceGroupWelcomeExpectation,
            ) -> StorageResult<()>;
            fn device_group_welcome_expectation(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Option<DeviceGroupWelcomeExpectation>>;
            fn device_group_welcome_expectations(
                &self,
            ) -> StorageResult<Vec<DeviceGroupWelcomeExpectation>>;
            fn delete_device_group_welcome_expectation(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<bool>;
            fn accept_device_group_welcome(
                &self,
                expected: &DeviceGroupWelcomeExpectation,
                joined_at: cgka_traits::Timestamp,
            ) -> StorageResult<bool>;
        }
    }

    impl ConvergencePassStorage for FaultStorage {
        forward_sqlite! {
            fn convergence_pass(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Option<DurableConvergencePass>>;
            fn put_convergence_pass(&self, pass: &DurableConvergencePass) -> StorageResult<()>;
            fn delete_convergence_pass(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    }

    impl DeferredPeelGenerationStorage for FaultStorage {
        forward_sqlite! {
            fn deferred_peel_generation(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Option<DeferredPeelGeneration>>;
            fn put_deferred_peel_generation(
                &self,
                generation: &DeferredPeelGeneration,
            ) -> StorageResult<()>;
            fn delete_deferred_peel_generation(&self, group_id: &GroupId) -> StorageResult<()>;
            fn delete_deferred_peel_generation_if_tail_empty(
                &self,
                group_id: &GroupId,
                expected_generation: Option<(u64, u64)>,
                after_cursor: Option<(u64, u64)>,
            ) -> StorageResult<bool>;
        }
    }

    impl RatchetTreeCustodyStorage for FaultStorage {
        forward_sqlite! {
            fn put_outbound_ratchet_tree_blob(
                &self,
                blob: &OutboundRatchetTreeBlob,
            ) -> StorageResult<()>;
            fn get_outbound_ratchet_tree_blob(
                &self,
                blob_sha256: &[u8; 32],
            ) -> StorageResult<Option<OutboundRatchetTreeBlob>>;
            fn find_outbound_ratchet_tree_blob_by_commit(
                &self,
                group_id: &GroupId,
                commit_id: &MessageId,
            ) -> StorageResult<Option<OutboundRatchetTreeBlob>>;
            fn list_outbound_ratchet_tree_blobs(
                &self,
                group_id: Option<&GroupId>,
                state: Option<OutboundRatchetTreeBlobState>,
            ) -> StorageResult<Vec<OutboundRatchetTreeBlob>>;
            fn list_outbound_ratchet_tree_blob_metadata(
                &self,
                group_id: Option<&GroupId>,
                state: Option<OutboundRatchetTreeBlobState>,
            ) -> StorageResult<Vec<OutboundRatchetTreeBlobMetadata>>;
            fn record_ratchet_tree_blob_attempted_locators(
                &self,
                blob_sha256: &[u8; 32],
                attempted_locators: &[RatchetTreeLocator],
            ) -> StorageResult<()>;
            fn attach_ratchet_tree_blob_locators(
                &self,
                blob_sha256: &[u8; 32],
                locators: &[RatchetTreeLocator],
                uploaded_at: u64,
            ) -> StorageResult<()>;
            fn release_ratchet_tree_delivery(
                &self,
                blob_sha256: &[u8; 32],
                key_package_event_id: &MessageId,
                released_at: u64,
                available_until: u64,
            ) -> StorageResult<()>;
            fn record_ratchet_tree_blob_verification(
                &self,
                blob_sha256: &[u8; 32],
                verified_at: u64,
            ) -> StorageResult<()>;
            fn schedule_ratchet_tree_blob_retry(
                &self,
                blob_sha256: &[u8; 32],
                repair_attempts: u32,
                next_retry_at: u64,
            ) -> StorageResult<()>;
            fn condemn_ratchet_tree_blob(
                &self,
                blob_sha256: &[u8; 32],
                reason: &str,
                cancel_active_custody: bool,
                now: u64,
            ) -> StorageResult<()>;
            fn update_ratchet_tree_blob_delete_progress(
                &self,
                blob_sha256: &[u8; 32],
                remaining_locators: &[RatchetTreeLocator],
                delete_attempts: u32,
                next_retry_at: Option<u64>,
            ) -> StorageResult<()>;
            fn delete_outbound_ratchet_tree_blob(
                &self,
                blob_sha256: &[u8; 32],
            ) -> StorageResult<()>;
            fn put_ratchet_tree_invite_custody(
                &self,
                records: &[RatchetTreeInviteCustodyRecord],
            ) -> StorageResult<()>;
            fn get_ratchet_tree_invite_custody(
                &self,
                custody_id: &str,
            ) -> StorageResult<Option<RatchetTreeInviteCustodyRecord>>;
            fn list_ratchet_tree_invite_custody(
                &self,
                group_id: Option<&GroupId>,
                state: Option<RatchetTreeInviteCustodyState>,
            ) -> StorageResult<Vec<RatchetTreeInviteCustodyRecord>>;
            fn update_ratchet_tree_invite_custody_state(
                &self,
                custody_id: &str,
                state: RatchetTreeInviteCustodyState,
                observed_at: u64,
            ) -> StorageResult<()>;
            fn dismiss_expired_ratchet_tree_invite_custody(
                &self,
                custody_id: &str,
                observed_at: u64,
            ) -> StorageResult<()>;
        }
    }
}

macro_rules! forward_group_records {
    () => {
        forward_sqlite! {
            fn invitation_admission(
                &self,
                id: &GroupId,
            ) -> StorageResult<Option<cgka_traits::group::InvitationAdmission>>;
            fn put_invitation_admission(
                &self,
                id: &GroupId,
                admission: Option<&cgka_traits::group::InvitationAdmission>,
            ) -> StorageResult<()>;
            fn delete_group(&self, id: &GroupId) -> StorageResult<()>;
            fn list_groups(&self) -> StorageResult<Vec<GroupId>>;
            fn record_group_reinit_lineage(
                &self,
                edge: &cgka_traits::group::GroupReInitLineageEdge,
            ) -> StorageResult<()>;
            fn reinit_successor(
                &self,
                predecessor_group_id: &GroupId,
            ) -> StorageResult<Option<cgka_traits::group::GroupReInitLineageEdge>>;
            fn list_group_reinit_lineage(
                &self,
            ) -> StorageResult<Vec<cgka_traits::group::GroupReInitLineageEdge>>;
            fn high_water_tip_epoch(&self, group_id: &GroupId) -> StorageResult<Option<EpochId>>;
            fn put_high_water_tip_epoch(
                &self,
                group_id: &GroupId,
                epoch: EpochId,
            ) -> StorageResult<()>;
            fn put_transport_group_route(
                &self,
                transport_group_id: &[u8],
                group_id: &GroupId,
                source_epoch: EpochId,
            ) -> StorageResult<()>;
            fn delete_transport_group_routes_below_epoch(
                &self,
                group_id: &GroupId,
                cutoff: EpochId,
            ) -> StorageResult<()>;
            fn delete_transport_group_routes_for_group(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<()>;
            fn list_transport_group_routes(
                &self,
            ) -> StorageResult<Vec<cgka_traits::storage::TransportGroupRoute>>;
            fn forget_group_local(
                &self,
                id: &GroupId,
                at: cgka_traits::Timestamp,
            ) -> StorageResult<bool>;
            fn is_group_forgotten(&self, id: &GroupId) -> StorageResult<bool>;
            fn group_local_reset_cutoff(
                &self,
                id: &GroupId,
            ) -> StorageResult<Option<cgka_traits::Timestamp>>;
            fn max_group_local_reset_cutoff(
                &self,
            ) -> StorageResult<Option<cgka_traits::Timestamp>>;
            fn complete_group_local_reset(&self, id: &GroupId) -> StorageResult<()>;
        }
    };
}

macro_rules! forward_message_records {
    () => {
        forward_sqlite! {
            fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord>;
            fn get_messages(
                &self,
                ids: &[MessageId],
            ) -> StorageResult<std::collections::HashMap<MessageId, MessageRecord>>;
            fn has_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
            ) -> StorageResult<bool>;
            fn visit_messages_in_states(
                &self,
                group_id: &GroupId,
                states: &[MessageState],
                at_or_after_epoch: EpochId,
                visitor: &mut dyn FnMut(MessageRecord) -> bool,
            ) -> StorageResult<()>;
            fn load_group_hydration_messages(
                &self,
                group_id: &GroupId,
                scan_floor: EpochId,
                ceiling: EpochId,
            ) -> StorageResult<cgka_traits::storage::HydrationMessages>;
            fn count_deferred_messages(&self, group_id: &GroupId) -> StorageResult<usize>;
            fn deferred_peel_metadata_generation(&self) -> StorageResult<Option<(u64, u64)>>;
            fn update_deferred_peel_lifecycle(
                &self,
                id: &MessageId,
                group_id: &GroupId,
                expected_epoch: EpochId,
                expected_payload: Option<&[u8]>,
                expected_previous: Option<&cgka_traits::message::DeferredPeelLifecycle>,
                lifecycle: &cgka_traits::message::DeferredPeelLifecycle,
            ) -> StorageResult<bool>;
            fn delete_deferred_peel_message_if_matches(
                &self,
                id: &MessageId,
                group_id: &GroupId,
                expected_epoch: EpochId,
                expected_payload: &[u8],
                expected_previous: Option<&cgka_traits::message::DeferredPeelLifecycle>,
            ) -> StorageResult<bool>;
            fn list_pending_application_events(
                &self,
            ) -> StorageResult<Vec<cgka_traits::engine::GroupEvent>>;
            fn pending_application_authority_batch(
                &self,
                after: Option<&MessageId>,
                limit: usize,
            ) -> StorageResult<Vec<cgka_traits::app_event::PendingAppMessageAuthority>>;
            fn put_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<()>;
            fn has_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<bool>;
            fn put_processed_transport_id(
                &self,
                group_id: &GroupId,
                transport_id: &MessageId,
            ) -> StorageResult<()>;
            fn has_processed_transport_id(&self, transport_id: &MessageId) -> StorageResult<bool>;
            fn list_group_snapshots(&self, group_id: &GroupId) -> StorageResult<Vec<String>>;
            fn group_snapshot_fingerprint(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<Option<[u8; 32]>>;
            fn create_group_state_checkpoint(
                &self,
                group_id: &GroupId,
                checkpoint: &GroupStateCheckpointRef,
            ) -> StorageResult<()>;
            fn restore_group_state_checkpoint(
                &self,
                group_id: &GroupId,
                checkpoint_id: &str,
            ) -> StorageResult<()>;
            fn list_group_state_checkpoints(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<GroupStateCheckpointRef>>;
            fn release_group_state_checkpoint(
                &self,
                group_id: &GroupId,
                checkpoint_id: &str,
            ) -> StorageResult<()>;
        }
    };
    (deferred_metadata) => {
        forward_sqlite! {
            fn list_deferred_message_metadata(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<cgka_traits::message::DeferredMessageMetadata>>;
            fn list_deferred_message_metadata_page(
                &self,
                group_id: &GroupId,
                after_cursor: Option<(u64, u64)>,
                limit: usize,
            ) -> StorageResult<Vec<((u64, u64), cgka_traits::message::DeferredMessageMetadata)>>;
        }
    };
    (deferred_metadata_unpaged) => {
        forward_sqlite! {
            fn list_deferred_message_metadata(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<cgka_traits::message::DeferredMessageMetadata>>;
        }
    };
}

macro_rules! forward_intent_records {
    () => {
        forward_sqlite! {
            fn own_commit_intent(
                &self,
                commit_id: &MessageId,
            ) -> StorageResult<Option<cgka_traits::storage::OwnCommitIntent>>;
            fn list_own_commit_intents(
                &self,
                group_id: Option<&GroupId>,
            ) -> StorageResult<Vec<cgka_traits::storage::OwnCommitIntent>>;
            fn changes_not_delivered(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<Vec<cgka_traits::storage::ChangeNotDelivered>>;
            fn delete_change_not_delivered(
                &self,
                group_id: &GroupId,
                commit_id: &MessageId,
            ) -> StorageResult<bool>;
        }
    };
    (writes) => {
        forward_sqlite! {
            fn put_queued_outbound_intent(&self, record: &QueuedOutboundIntent) -> StorageResult<()>;
            fn delete_queued_outbound_intent(&self, id: &MessageId) -> StorageResult<()>;
            fn retire_refused_queued_outbound_intent(
                &self,
                record: &QueuedOutboundIntent,
                error_kind: &str,
            ) -> StorageResult<()>;
            fn put_own_commit_intent(
                &self,
                record: &cgka_traits::storage::OwnCommitIntent,
            ) -> StorageResult<()>;
            fn delete_own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<()>;
            fn put_change_not_delivered(
                &self,
                record: &cgka_traits::storage::ChangeNotDelivered,
            ) -> StorageResult<()>;
        }
    };
}

macro_rules! forward_disband_candidates {
    () => {
        forward_sqlite! {
            fn put_disband_candidate(&self, candidate: &DisbandCandidate) -> StorageResult<()>;
            fn clear_disband_candidates(&self, group_id: &GroupId) -> StorageResult<()>;
        }
    };
}

macro_rules! forward_disband_tombstones {
    () => {
        forward_sqlite! {
            fn put_disband_tombstone(
                &self,
                group_id: &GroupId,
                tombstone: &cgka_traits::DisbandTombstone,
            ) -> StorageResult<()>;
            fn list_disband_tombstones(
                &self,
            ) -> StorageResult<Vec<(GroupId, cgka_traits::DisbandTombstone)>>;
        }
    };
}

macro_rules! forward_key_package_keys {
    () => {
        forward_sqlite! {
            fn has_stored_key_package_bundles(&self) -> StorageResult<bool>;
            fn delete_stored_key_package_bundle(&self, storage_key: &[u8]) -> StorageResult<()>;
            fn put_welcome_wrap_key(
                &self,
                key: &cgka_traits::peeler::LocalWelcomeWrapKey,
            ) -> StorageResult<()>;
            fn welcome_wrap_key(
                &self,
                key_package_ref: &[u8],
            ) -> StorageResult<Option<cgka_traits::peeler::LocalWelcomeWrapKey>>;
            fn list_welcome_wrap_keys(
                &self,
            ) -> StorageResult<Vec<cgka_traits::peeler::LocalWelcomeWrapKey>>;
            fn delete_welcome_wrap_key(&self, key_package_ref: &[u8]) -> StorageResult<()>;
        }
    };
}

macro_rules! forward_provider {
    () => {
        forward_sqlite! {
            fn mls_storage(&self) -> &Self::Mls;
            fn pending_ref_high_water(&self) -> StorageResult<u64>;
            fn backend(&self) -> Backend;
            fn mls_storage_failure(
                &self,
                error: &cgka_traits::storage::MlsStorageError<Self>,
            ) -> Option<StorageError>;
            fn mls_write_generation(&self) -> Option<u64>;
            fn mls_group_write_generation(&self, group_id: &GroupId) -> Option<u64>;
            fn group_write_generation(
                &self,
                group_id: &GroupId,
            ) -> Option<cgka_traits::storage::GroupWriteGeneration>;
            fn group_replay_state_fingerprint(
                &self,
                group_id: &GroupId,
            ) -> StorageResult<[u8; 32]>;
            fn roster_tag_key_storage(
                &self,
            ) -> Option<&dyn cgka_traits::storage::RosterTagKeyStorage>;
            fn sibling_add_storage(&self) -> Option<&dyn cgka_traits::storage::SiblingAddStorage>;
            fn list_snapshots_with_prefixes(
                &self,
                prefixes: &[&str],
            ) -> StorageResult<Vec<(GroupId, String)>>;
            fn load_group_state_checkpoint_readonly(
                &self,
                group_id: &GroupId,
                checkpoint_id: &str,
            ) -> StorageResult<cgka_traits::storage::GroupCheckpointImage<Self::Mls>>;
        }
    };
    (snapshot_loader) => {
        forward_sqlite! {
            fn load_group_state_snapshot_readonly(
                &self,
                group_id: &GroupId,
                name: &str,
            ) -> StorageResult<cgka_traits::storage::GroupStateImage<Self::Mls>>;
        }
    };
    (transactions) => {
        fn with_read_snapshot<T, E, F>(&self, f: F) -> Result<T, E>
        where
            Self: Sized,
            E: From<StorageError>,
            F: FnOnce(&Self) -> Result<T, E>,
        {
            self.inner.with_read_snapshot(|_inner| f(self))
        }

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

        fn with_savepoint<T, E, F>(&self, f: F) -> Result<T, E>
        where
            Self: Sized,
            E: From<StorageError>,
            F: FnOnce(&Self) -> Result<T, E>,
        {
            // Same delegation as `with_transaction`: the real savepoint, with the
            // wrapper's fault-injecting writes inside it.
            self.inner.with_savepoint(|_inner| f(self))
        }

        fn after_commit(&self, callback: Box<dyn FnOnce() + Send + 'static>) {
            self.inner.after_commit(callback);
        }

        forward_sqlite! {
            fn past_peel_context_generation(&self) -> StorageResult<u64>;
        }
    };
}

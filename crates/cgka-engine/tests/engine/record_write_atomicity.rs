//! Storage transaction atomicity under injected faults (mdk#333, mdk#1354).
//!
//! Group-projection tests prove that every seam advancing durable group state
//! projects the Marmot record as part of the same logical step. Leave-proposal
//! tests prove that the sent message, pending leave request, and distinct
//! content marker commit together. In either case, an injected storage failure
//! must not leave durable or in-memory state torn across a session restart.
//!
//! Tests arm one-shot `put_group`, `put_message`, or `put_leave_request`
//! failures at the relevant write seam and assert that nothing is torn, retries
//! remain possible, and the group stays usable.

#![expect(
    clippy::disallowed_methods,
    reason = "tests read stored records directly to assert what the engine persisted"
)]

use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::openmls_projection::OpenMlsProjectionError;
use cgka_engine::{EngineBuilder, RollbackPass};
use cgka_traits::OutboundFanout;
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{
    CgkaEngine, CommitOrderingKey, CommitOrderingPriority, CreateGroupRequest, GroupEvent,
    SendIntent, SendResult,
};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::group::{Group, Member};
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{IngestOutcome, InputRejectionCategory, PeeledContent, PeeledMessage};
use cgka_traits::message::{MessageRecord, MessageState};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::{
    AccountDeviceHistoryKey, AccountDeviceHistoryKeyStorage, AccountDeviceSignerBinding,
    AccountDeviceSignerStorage, CapabilityStorage, ChangeNotDelivered, ChangeOrigin,
    CommittedMembers, CommittedRoster, CommittedRosterStorage, CommittedRosterWrite,
    ConvergencePassStorage, ConvergencePolicyStorage, DeviceGroupWelcomeExpectation,
    DeviceGroupWelcomeStorage, DisbandCandidate, DisbandCandidateStorage, DisbandRequest,
    DisbandRequestStorage, DisbandTombstoneStorage, GroupStateCheckpointRef, GroupStorage,
    KeyPackageBundleStorage, LeaveRequest, LeaveRequestStorage, MemberValidationCacheStorage,
    MessageStorage, OpenMlsContentFilter, OutboundFanoutStorage, OutboundIntentStorage,
    QueuedOutboundIntent, RosterRevision, StorageError, StorageProvider, StorageResult,
    StoredKeyPackageBundle, WelcomeStorage,
};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{Backend, EpochId, GroupId, MemberId, MessageId};
use cgka_traits::welcome::PendingWelcome;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use storage_sqlite::SqliteAccountStorage;

#[path = "record_write_atomicity/application_receive_retry.rs"]
mod application_receive_retry;
#[path = "record_write_atomicity/convergence_pass_retry.rs"]
mod convergence_pass_retry;
use crate::support;
use support::proof_signer;
use support::raw_inbox::{join_raw, seal_and_bind};

fn pad32(name: &[u8]) -> Vec<u8> {
    use k256::schnorr::SigningKey;
    use sha2::{Digest, Sha256};
    let mut counter = 0u64;
    loop {
        let mut material = [0u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-test-identity-v1");
        hasher.update(name);
        hasher.update(counter.to_be_bytes());
        material.copy_from_slice(&hasher.finalize());
        if let Ok(sk) = SigningKey::from_slice(&material) {
            return sk.verifying_key().to_bytes().to_vec();
        }
        counter += 1;
    }
}

/// Hex form of a group message's content-derived dedup id, for comparing
/// against canonicalization-result message ids. Under the pass-through
/// `MockPeeler` the recovered MLS bytes are exactly `msg.payload`.
fn content_hex(msg: &TransportMessage) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(&msg.payload))
}

fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
}

struct MockPeeler;

impl TransportPeeler for MockPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        _ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        Ok(PeeledMessage {
            id: msg.message.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::MlsMessage {
                bytes: msg.message.payload.clone(),
            },
            origin: msg.message.clone(),
        })
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        _ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(TransportMessage {
            id: hash_id(&payload.ciphertext),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("record-write-atomicity".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        })
    }
}

/// Outbound peeler whose transport id is already the content-derived id.
/// This exercises the single-row idempotency path in sent-message persistence.
struct ContentIdPeeler;

impl TransportPeeler for ContentIdPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        MockPeeler.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        _ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        use sha2::{Digest, Sha256};

        Ok(TransportMessage {
            id: MessageId::new(Sha256::digest(&payload.ciphertext).to_vec()),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("leave-content-id".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        })
    }
}

/// Feature registry advertising MIP-03 SelfRemove so the auto-committer fires
/// on a peer's leave proposal.
fn selfremove_registry() -> FeatureRegistry {
    let mut r = FeatureRegistry::new();
    r.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03",
        },
    );
    r
}

/// Shared, arm-able fault switch: while armed, the next `put_group` fails
/// with `StorageError::Busy` once per armed count, then disarms.
#[derive(Clone, Default)]
struct PutGroupFault(Arc<AtomicUsize>);

impl PutGroupFault {
    fn arm(&self, times: usize) {
        self.0.store(times, Ordering::SeqCst);
    }

    /// True (consuming one armed count) if this call should fail.
    fn should_fail(&self) -> bool {
        self.0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
    }
}

/// One-shot fault that fails the Nth leave-persistence write after arming.
/// The counter is shared by proposal rows, leave requests, and content-marker
/// rows so tests can target every write in their required transaction order.
#[derive(Clone, Default)]
struct LeaveWriteFault(Arc<AtomicUsize>);

impl LeaveWriteFault {
    fn arm_on_write(&self, write: usize) {
        assert!(write > 0);
        self.0.store(write, Ordering::SeqCst);
    }

    fn should_fail(&self) -> bool {
        matches!(
            self.0
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    (remaining > 0).then(|| remaining - 1)
                }),
            Ok(1)
        )
    }

    fn remaining(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// Nth-write arm like [`LeaveWriteFault`], scoped to one state transition.
/// Existing terminal-retirement cases arm `Failed`; the retry case arms
/// `Retryable` without consuming the fault on unrelated transitions.
#[derive(Clone, Default)]
struct FailedStateWriteFault {
    remaining: Arc<AtomicUsize>,
    target_state: Arc<Mutex<Option<MessageState>>>,
}

impl FailedStateWriteFault {
    #[cfg(feature = "test-policy-overrides")]
    fn arm_on_write(&self, write: usize) {
        self.arm_on_state_write(MessageState::Failed, write);
    }

    #[cfg(feature = "test-policy-overrides")]
    fn arm_on_state_write(&self, state: MessageState, write: usize) {
        assert!(write > 0);
        *self.target_state.lock().unwrap() = Some(state);
        self.remaining.store(write, Ordering::SeqCst);
    }

    #[cfg(feature = "test-policy-overrides")]
    fn disarm(&self) {
        self.remaining.store(0, Ordering::SeqCst);
    }

    fn should_fail(&self, new_state: MessageState) -> bool {
        if new_state
            != self
                .target_state
                .lock()
                .unwrap()
                .unwrap_or(MessageState::Failed)
        {
            return false;
        }
        matches!(
            self.remaining
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                    (remaining > 0).then(|| remaining - 1)
                }),
            Ok(1)
        )
    }
}

/// A release predicate read can fail after metadata admission succeeded.
/// Arm at that real provider boundary rather than counting unrelated reads.
#[derive(Clone, Default)]
struct DeferredReleaseReadFault {
    arm_after_metadata: Arc<AtomicBool>,
    fail_next_group_read: Arc<AtomicBool>,
}

impl DeferredReleaseReadFault {
    #[cfg(feature = "test-policy-overrides")]
    fn arm(&self) {
        self.arm_after_metadata.store(true, Ordering::SeqCst);
    }

    fn metadata_read(&self) {
        if self.arm_after_metadata.swap(false, Ordering::SeqCst) {
            self.fail_next_group_read.store(true, Ordering::SeqCst);
        }
    }

    fn should_fail(&self) -> bool {
        self.fail_next_group_read.swap(false, Ordering::SeqCst)
    }
}

/// Counts rollbacks onto a retained epoch anchor. One per anchor per candidate
/// generation is the cached shape; one per anchor per bounded slice is not.
#[derive(Clone, Default)]
struct RetainedAnchorRewindCounter(Arc<AtomicUsize>);

impl RetainedAnchorRewindCounter {
    fn note(&self, name: &str) {
        if name.starts_with("openmls-retained-anchor-") {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// Counts full pre-apply group snapshots: the canonical apply's rollback copy
/// of the group's whole message ledger (mdk#2326).
#[derive(Clone, Default)]
struct ApplySnapshotCounter(Arc<AtomicUsize>);

impl ApplySnapshotCounter {
    fn note(&self, name: &str) {
        if name.starts_with("openmls-apply-") {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// A one-shot deferred-usage scan fault, placed after a real nonempty prefix.
#[derive(Clone, Default)]
struct DeferredUsageReadFault(Arc<Mutex<Option<(GroupId, bool)>>>);

impl DeferredUsageReadFault {
    #[cfg(feature = "test-policy-overrides")]
    fn arm_after_other_group(&self, group_id: GroupId) {
        *self.0.lock().unwrap() = Some((group_id, false));
    }

    fn read(
        &self,
        storage: &SqliteAccountStorage,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        if states == [MessageState::PeelDeferred] {
            let mut armed = self.0.lock().unwrap();
            if armed
                .as_ref()
                .is_some_and(|(target, completed_prefix)| target == group_id && *completed_prefix)
            {
                *armed = None;
                return Err(StorageError::Busy(
                    "injected deferred account scan after completed prefix".into(),
                ));
            }
        }
        let records = storage.list_messages_in_states(group_id, states, at_or_after_epoch)?;
        if states == [MessageState::PeelDeferred]
            && !records.is_empty()
            && let Some((target, completed_prefix)) = self.0.lock().unwrap().as_mut()
            && target != group_id
        {
            *completed_prefix = true;
        }
        Ok(records)
    }
}

/// `SqliteAccountStorage` wrapper that injects a transient `Busy` on
/// selected record/cache writes and an armed deferred-account scan.
/// Every other call delegates unchanged.
struct FaultStorage {
    inner: SqliteAccountStorage,
    fault: PutGroupFault,
    leave_write_fault: LeaveWriteFault,
    intent_write_fault: LeaveWriteFault,
    failed_state_fault: FailedStateWriteFault,
    /// Faults `delete_message`, which is how the `MessageStorage` default
    /// `release_message_for_replay` drops retained bytes.
    release_fault: LeaveWriteFault,
    preparation_delay: PreparationDelay,
    deferred_usage_read_fault: DeferredUsageReadFault,
    retained_anchor_rewinds: RetainedAnchorRewindCounter,
    apply_snapshots: ApplySnapshotCounter,
    termination_fault: LeaveWriteFault,
    post_commit_disband_read_fault: LeaveWriteFault,
    deferred_release_read_fault: DeferredReleaseReadFault,
    /// Faults `list_messages`, the scan a Cancel of a blocked leave reads
    /// before its one durable step.
    message_list_fault: LeaveWriteFault,
}

impl CommittedRosterStorage for FaultStorage {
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

impl GroupStorage for FaultStorage {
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
    fn put_group_with_roster(
        &self,
        group: &Group,
        committed: &CommittedMembers,
    ) -> StorageResult<()> {
        if self.fault.should_fail() {
            return Err(StorageError::Busy("injected put_group failure".into()));
        }
        self.inner.put_group_with_roster(group, committed)
    }
    fn put_group_keeping_roster(&self, group: &Group) -> StorageResult<()> {
        if self.fault.should_fail() {
            return Err(StorageError::Busy("injected put_group failure".into()));
        }
        self.inner.put_group_keeping_roster(group)
    }
    fn get_group(&self, id: &GroupId) -> StorageResult<Group> {
        if self.deferred_release_read_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected deferred-release group lookup failure".into(),
            ));
        }
        self.inner.get_group(id)
    }
    fn delete_group(&self, id: &GroupId) -> StorageResult<()> {
        self.inner.delete_group(id)
    }
    fn list_groups(&self) -> StorageResult<Vec<GroupId>> {
        self.inner.list_groups()
    }
    fn list_group_records(&self) -> StorageResult<Vec<Group>> {
        self.inner.list_group_records()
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
}

#[derive(Clone, Default)]
struct PreparationDelay {
    metadata_ms: Arc<AtomicUsize>,
    graph_ms: Arc<AtomicUsize>,
    metadata_calls: Arc<AtomicUsize>,
    graph_calls: Arc<AtomicUsize>,
    /// `list_disband_candidates` calls, the first read of every reseed.
    disband_candidate_reads: Arc<AtomicUsize>,
}

impl MessageStorage for FaultStorage {
    fn list_deferred_message_metadata(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<cgka_traits::message::DeferredMessageMetadata>> {
        self.preparation_delay
            .metadata_calls
            .fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(
            self.preparation_delay.metadata_ms.load(Ordering::SeqCst) as u64,
        ));
        let metadata = self.inner.list_deferred_message_metadata(group_id)?;
        self.deferred_release_read_fault.metadata_read();
        Ok(metadata)
    }

    fn list_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        if states.contains(&MessageState::Processed) {
            self.preparation_delay
                .graph_calls
                .fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(
                self.preparation_delay.graph_ms.load(Ordering::SeqCst) as u64,
            ));
        }
        self.deferred_usage_read_fault
            .read(&self.inner, group_id, states, at_or_after_epoch)
    }
    /// A failed batch's input check reads through the backend's filter. Every
    /// other listing keeps the trait default, so `graph_calls` still counts
    /// each reseed's graph listing.
    fn list_openmls_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
        filter: OpenMlsContentFilter,
    ) -> StorageResult<Vec<MessageRecord>> {
        if matches!(
            filter,
            OpenMlsContentFilter::CommitsAndProposalsBetween { .. }
        ) {
            return self.inner.list_openmls_messages_in_states(
                group_id,
                states,
                at_or_after_epoch,
                filter,
            );
        }
        self.list_messages_in_states(group_id, states, at_or_after_epoch)
    }
    fn put_message(&self, record: &MessageRecord) -> StorageResult<()> {
        if self.leave_write_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected leave-persistence write failure".into(),
            ));
        }
        self.inner.put_message(record)
    }
    fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord> {
        self.inner.get_message(id)
    }
    fn delete_message(&self, id: &MessageId) -> StorageResult<()> {
        if self.release_fault.should_fail() {
            return Err(StorageError::Busy("injected release/delete failure".into()));
        }
        self.inner.delete_message(id)
    }
    fn update_message_state(&self, id: &MessageId, new_state: MessageState) -> StorageResult<()> {
        if self.failed_state_fault.should_fail(new_state) {
            return Err(StorageError::Busy(
                "injected message-state write failure".into(),
            ));
        }
        self.inner.update_message_state(id, new_state)
    }
    fn list_messages(
        &self,
        group_id: &GroupId,
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        if self.message_list_fault.should_fail() {
            return Err(StorageError::Busy("injected message list failure".into()));
        }
        self.inner.list_messages(group_id, at_or_after_epoch)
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
    fn create_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.apply_snapshots.note(name);
        self.inner.create_group_snapshot(group_id, name)
    }
    fn list_group_snapshots(&self, group_id: &GroupId) -> StorageResult<Vec<String>> {
        self.inner.list_group_snapshots(group_id)
    }
    fn rollback_group_to_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.retained_anchor_rewinds.note(name);
        self.inner.rollback_group_to_snapshot(group_id, name)
    }
    fn release_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.inner.release_group_snapshot(group_id, name)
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
}

impl OutboundIntentStorage for FaultStorage {
    fn put_queued_outbound_intent(&self, record: &QueuedOutboundIntent) -> StorageResult<()> {
        if self.intent_write_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected queued intent write failure".into(),
            ));
        }
        self.inner.put_queued_outbound_intent(record)
    }
    fn list_queued_outbound_intents(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<QueuedOutboundIntent>> {
        self.inner.list_queued_outbound_intents(group_id)
    }
    fn delete_queued_outbound_intent(&self, id: &MessageId) -> StorageResult<()> {
        if self.termination_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected termination cleanup failure".into(),
            ));
        }
        self.inner.delete_queued_outbound_intent(id)
    }
    fn put_own_commit_intent(
        &self,
        record: &cgka_traits::storage::OwnCommitIntent,
    ) -> StorageResult<()> {
        if self.intent_write_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected own intent write failure".into(),
            ));
        }
        self.inner.put_own_commit_intent(record)
    }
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
    fn delete_own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<()> {
        if self.intent_write_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected own intent delete failure".into(),
            ));
        }
        self.inner.delete_own_commit_intent(commit_id)
    }
    fn put_change_not_delivered(
        &self,
        record: &cgka_traits::storage::ChangeNotDelivered,
    ) -> StorageResult<()> {
        if self.termination_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected change-not-delivered write failure".into(),
            ));
        }
        self.inner.put_change_not_delivered(record)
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
}

impl OutboundFanoutStorage for FaultStorage {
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

impl LeaveRequestStorage for FaultStorage {
    fn put_leave_request(&self, request: &LeaveRequest) -> StorageResult<()> {
        if self.leave_write_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected leave-persistence write failure".into(),
            ));
        }
        self.inner.put_leave_request(request)
    }
    fn leave_request(&self, group_id: &GroupId) -> StorageResult<Option<LeaveRequest>> {
        self.inner.leave_request(group_id)
    }
    fn clear_leave_request(&self, group_id: &GroupId) -> StorageResult<()> {
        if self.termination_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected termination cleanup failure".into(),
            ));
        }
        self.inner.clear_leave_request(group_id)
    }
}

impl DisbandRequestStorage for FaultStorage {
    fn put_disband_request(&self, request: &DisbandRequest) -> StorageResult<()> {
        self.inner.put_disband_request(request)
    }
    fn disband_request(&self, group_id: &GroupId) -> StorageResult<Option<DisbandRequest>> {
        self.inner.disband_request(group_id)
    }
    fn clear_disband_request(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.clear_disband_request(group_id)
    }
}

impl DisbandCandidateStorage for FaultStorage {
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
    fn list_disband_candidates(&self, group_id: &GroupId) -> StorageResult<Vec<DisbandCandidate>> {
        self.preparation_delay
            .disband_candidate_reads
            .fetch_add(1, Ordering::SeqCst);
        if self.post_commit_disband_read_fault.remaining() > 0
            && self.inner.get_group(group_id)?.removed
            && self.post_commit_disband_read_fault.should_fail()
        {
            return Err(StorageError::Busy(
                "injected post-commit disband read failure".into(),
            ));
        }
        self.inner.list_disband_candidates(group_id)
    }
    fn clear_disband_candidates(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.clear_disband_candidates(group_id)
    }
}

impl DisbandTombstoneStorage for FaultStorage {
    fn put_disband_tombstone(
        &self,
        group_id: &GroupId,
        tombstone: &cgka_traits::DisbandTombstone,
    ) -> StorageResult<()> {
        self.inner.put_disband_tombstone(group_id, tombstone)
    }
    fn disband_tombstone(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::DisbandTombstone>> {
        self.inner.disband_tombstone(group_id)
    }
    fn list_disband_tombstones(
        &self,
    ) -> StorageResult<Vec<(GroupId, cgka_traits::DisbandTombstone)>> {
        self.inner.list_disband_tombstones()
    }

    fn mark_disband_tombstone_announced(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.mark_disband_tombstone_announced(group_id)
    }
}

impl WelcomeStorage for FaultStorage {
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

impl CapabilityStorage for FaultStorage {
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

impl ConvergencePolicyStorage for FaultStorage {
    fn put_convergence_policy(&self, group_id: &GroupId, policy: &[u8]) -> StorageResult<()> {
        self.inner.put_convergence_policy(group_id, policy)
    }
    fn convergence_policy(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        self.inner.convergence_policy(group_id)
    }
}

impl MemberValidationCacheStorage for FaultStorage {
    fn put_validated_tree_marker(&self, group_id: &GroupId, marker: &[u8]) -> StorageResult<()> {
        self.inner.put_validated_tree_marker(group_id, marker)
    }
    fn validated_tree_marker(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        self.inner.validated_tree_marker(group_id)
    }
}

impl AccountDeviceSignerStorage for FaultStorage {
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

impl AccountDeviceHistoryKeyStorage for FaultStorage {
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

impl DeviceGroupWelcomeStorage for FaultStorage {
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

impl KeyPackageBundleStorage for FaultStorage {
    fn stored_key_package_bundles(&self) -> StorageResult<Vec<StoredKeyPackageBundle>> {
        self.inner.stored_key_package_bundles()
    }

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
}

impl ConvergencePassStorage for FaultStorage {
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

impl cgka_traits::storage::DeferredPeelGenerationStorage for FaultStorage {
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

impl cgka_traits::storage::RatchetTreeCustodyStorage for FaultStorage {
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

impl StorageProvider for FaultStorage {
    type Mls = <SqliteAccountStorage as StorageProvider>::Mls;

    fn mls_storage(&self) -> &Self::Mls {
        self.inner.mls_storage()
    }

    fn past_peel_context_generation(&self) -> Option<u64> {
        self.inner.past_peel_context_generation()
    }

    fn pending_ref_high_water(&self) -> StorageResult<u64> {
        self.inner.pending_ref_high_water()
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

    fn backend(&self) -> Backend {
        self.inner.backend()
    }
}

/// Returns the engine plus a storage handle sharing the same underlying
/// connection, so the test can read durable state out-of-band.
fn build_fault_selfremove_client(
    id: &[u8],
    fault: PutGroupFault,
) -> (cgka_engine::Engine<FaultStorage>, SqliteAccountStorage) {
    build_counted_fault_selfremove_client(id, fault, ApplySnapshotCounter::default(), None)
}

/// [`build_fault_selfremove_client`] that also reports full pre-apply
/// snapshots to `apply_snapshots`.
fn build_counted_fault_selfremove_client(
    id: &[u8],
    fault: PutGroupFault,
    apply_snapshots: ApplySnapshotCounter,
    clock: Option<Arc<dyn cgka_engine::ConvergenceClock>>,
) -> (cgka_engine::Engine<FaultStorage>, SqliteAccountStorage) {
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let handle = inner.clone();
    let builder = EngineBuilder::new(FaultStorage {
        inner,
        fault,
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots,
        termination_fault: LeaveWriteFault::default(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(id))
    .account_identity_proof_signer(proof_signer(id))
    .feature_registry(selfremove_registry())
    .peeler(Box::new(MockPeeler));
    let engine = match clock {
        Some(clock) => builder.convergence_clock(clock),
        None => builder,
    }
    .build()
    .unwrap();
    (engine, handle)
}

/// Mirrors `message_processor::MAX_RETAINED_ROWS_PER_REMOVED_GROUP`.
const REMOVED_RING_BOUND: usize = 256;

/// Raw `Retryable` rows of `group_id` — what the removed copy's ring bounds.
fn ring_raw_rows(handle: &SqliteAccountStorage, group_id: &GroupId) -> usize {
    handle
        .list_messages_in_states(group_id, &[MessageState::Retryable], EpochId(0))
        .unwrap()
        .into_iter()
        .filter(|record| {
            cgka_traits::message::StoredMessagePayload::decode(&record.payload)
                .is_ok_and(|payload| payload.as_raw_transport().is_some())
        })
        .count()
}

/// The ring's eviction candidate: the oldest raw row in insert order.
fn ring_oldest_raw_id(handle: &SqliteAccountStorage, group_id: &GroupId) -> MessageId {
    handle
        .list_messages_in_states(group_id, &[MessageState::Retryable], EpochId(0))
        .unwrap()
        .into_iter()
        .find(|record| {
            cgka_traits::message::StoredMessagePayload::decode(&record.payload)
                .is_ok_and(|payload| payload.as_raw_transport().is_some())
        })
        .expect("a raw row")
        .id
}

/// One more commit from `alice`, routed for group ingestion.
fn next_routed_commit(
    alice: &mut cgka_engine::Engine<SqliteAccountStorage>,
    group_id: &GroupId,
) -> TransportMessage {
    let msg = match alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg
    }
}

/// Making room and inserting are one durable unit.
///
/// The ring releases its oldest raw row to make room, then writes the new one.
/// Those are two storage writes toward one state change, so a failure of the
/// second must compensate the first (multi-step-state-changes.md): otherwise a
/// crash or a failing insert leaves the device having DELETED a raced commit to
/// make room for a message it never kept — a net loss of exactly the evidence
/// the ring exists to hold.
#[test]
fn a_failed_ring_insert_rolls_back_the_room_it_made() {
    let insert_fault = LeaveWriteFault::default();
    let mut alice = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(pad32(b"ring-insert-alice"))
        .account_identity_proof_signer(proof_signer(b"ring-insert-alice"))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let (mut bob, bob_handle) = build_release_fault_client(
        b"ring-insert-bob",
        LeaveWriteFault::default(),
        insert_fault.clone(),
    );

    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "ring-insert".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcome).unwrap();

    let removal = match alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        })
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.drain_events();
    bob.ingest(TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..removal
    })
    .unwrap();
    bob.converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap();
    bob.drain_events();
    assert!(bob_handle.get_group(&group_id).unwrap().removed);

    while ring_raw_rows(&bob_handle, &group_id) < REMOVED_RING_BOUND {
        let routed = next_routed_commit(&mut alice, &group_id);
        bob.ingest(routed).unwrap();
    }
    let oldest = ring_oldest_raw_id(&bob_handle, &group_id);

    // The ring is full, so this delivery owes an eviction before its insert.
    // The insert fails.
    let overflow = next_routed_commit(&mut alice, &group_id);
    let overflow_id = overflow.id.clone();
    insert_fault.arm_on_write(1);
    let result = bob.ingest(overflow);
    assert!(
        matches!(
            &result,
            Err(EngineError::Storage(StorageError::Busy(detail)))
                if detail == "injected leave-persistence write failure"
        ),
        "a storage failure is an ingest error, as everywhere else; got {result:?}"
    );
    assert_eq!(
        insert_fault.remaining(),
        0,
        "the armed insert was actually attempted"
    );

    // Reopen over the same storage: durable state is the only witness left.
    drop(bob);
    let mut reopened = EngineBuilder::new(bob_handle.clone())
        .legacy_compatibility_profile()
        .identity(pad32(b"ring-insert-bob"))
        .account_identity_proof_signer(proof_signer(b"ring-insert-bob"))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    reopened.hydrate_all_stored_groups().unwrap();
    reopened.drain_events();

    assert_eq!(
        bob_handle.get_message(&oldest).unwrap().state,
        MessageState::Retryable,
        "the room the failed insert made must be given back: a released raced \
         commit traded for a message that was never kept is a net loss"
    );
    assert_eq!(
        ring_raw_rows(&bob_handle, &group_id),
        REMOVED_RING_BOUND,
        "the ring is exactly where it was before the failed delivery"
    );
    assert!(
        matches!(
            bob_handle.get_message(&overflow_id),
            Err(StorageError::NotFound)
        ),
        "and the message whose insert failed is not half-written"
    );
}

/// A failed eviction must not turn a refusal into an ingest error.
///
/// The removed copy's retention ring releases its oldest raw row through
/// `MessageStorage::release_message_for_replay`, whose receipt journal is
/// capacity-bounded and fails before it deletes bytes. Propagating that would
/// make every later delivery for a group this device LEFT a hard error the app
/// retries forever. Instead the ring makes room BEFORE it writes: when the
/// oldest row cannot be released, the new message is not retained, so the bound
/// is hard even under a persistently failing journal, and the refusal is still
/// `Removed`. Once the journal accepts again, eviction and retention resume.
#[test]
fn a_failed_ring_eviction_drops_the_new_message_and_keeps_the_bound() {
    let release_fault = LeaveWriteFault::default();
    let mut alice = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(pad32(b"ring-evict-alice"))
        .account_identity_proof_signer(proof_signer(b"ring-evict-alice"))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let (mut bob, bob_handle) = build_release_fault_client(
        b"ring-evict-bob",
        release_fault.clone(),
        LeaveWriteFault::default(),
    );

    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "ring-evict".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcome).unwrap();

    let removal = match alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        })
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.drain_events();
    bob.ingest(TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..removal
    })
    .unwrap();
    bob.converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap();
    bob.drain_events();
    assert!(bob_handle.get_group(&group_id).unwrap().removed);

    let raw_rows = |handle: &SqliteAccountStorage| {
        handle
            .list_messages_in_states(&group_id, &[MessageState::Retryable], EpochId(0))
            .unwrap()
            .into_iter()
            .filter(|record| {
                cgka_traits::message::StoredMessagePayload::decode(&record.payload)
                    .is_ok_and(|payload| payload.as_raw_transport().is_some())
            })
            .count()
    };

    let oldest_raw_id = || {
        bob_handle
            .list_messages_in_states(&group_id, &[MessageState::Retryable], EpochId(0))
            .unwrap()
            .into_iter()
            .find(|record| {
                cgka_traits::message::StoredMessagePayload::decode(&record.payload)
                    .is_ok_and(|payload| payload.as_raw_transport().is_some())
            })
            .expect("a raw row")
            .id
    };

    // Fill the ring exactly to the bound: still no eviction owed.
    while raw_rows(&bob_handle) < REMOVED_RING_BOUND {
        let commit = match alice
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .unwrap()
        {
            SendResult::GroupEvolution { msg, pending, .. } => {
                alice.confirm_published(pending).unwrap();
                msg
            }
            other => panic!("expected GroupEvolution, got {other:?}"),
        };
        let routed = TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..commit
        };
        bob.ingest(routed).unwrap();
    }
    assert_eq!(raw_rows(&bob_handle), REMOVED_RING_BOUND);
    let oldest = oldest_raw_id();

    // One more, with the release armed to fail. The refusal must still be a
    // refusal, not an error.
    let overflow = match alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    let overflow_id = overflow.id.clone();
    release_fault.arm_on_write(1);
    let outcome = bob
        .ingest(TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..overflow
        })
        .expect("a failed eviction must not fail the ingest");
    assert!(
        matches!(
            outcome,
            IngestOutcome::LocalState {
                state: cgka_traits::ingest::LocalIngestState::Removed
            }
        ),
        "the refusal is unchanged by the failed eviction; got {outcome:?}"
    );
    assert_eq!(
        release_fault.remaining(),
        0,
        "the armed release was actually attempted"
    );
    assert_eq!(
        bob_handle.get_message(&oldest).unwrap().state,
        MessageState::Retryable,
        "the row the release could not drop stays retained"
    );
    assert!(
        matches!(
            bob_handle.get_message(&overflow_id),
            Err(StorageError::NotFound)
        ),
        "when no room can be made the new message is not retained: the bound is hard"
    );
    assert_eq!(raw_rows(&bob_handle), REMOVED_RING_BOUND);

    // A persistently failing journal: every further refusal is dropped and the
    // ring does not grow.
    for _ in 0..3 {
        let dropped = match alice
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .unwrap()
        {
            SendResult::GroupEvolution { msg, pending, .. } => {
                alice.confirm_published(pending).unwrap();
                msg
            }
            other => panic!("expected GroupEvolution, got {other:?}"),
        };
        release_fault.arm_on_write(1);
        bob.ingest(TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..dropped
        })
        .unwrap();
    }
    assert_eq!(
        raw_rows(&bob_handle),
        REMOVED_RING_BOUND,
        "repeated release failures must not grow the ring"
    );

    // The journal recovers: the next refusal evicts the oldest and is retained.
    let retry = match alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    let retry_id = retry.id.clone();
    bob.ingest(TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..retry
    })
    .unwrap();
    assert!(
        matches!(bob_handle.get_message(&oldest), Err(StorageError::NotFound)),
        "the oldest row is released once the journal accepts it again"
    );
    assert_eq!(
        bob_handle.get_message(&retry_id).unwrap().state,
        MessageState::Retryable,
        "and the message that made room is retained"
    );
    assert_eq!(raw_rows(&bob_handle), REMOVED_RING_BOUND);
}

/// Engine whose retained-row RELEASE (the `delete_message` the `MessageStorage`
/// default `release_message_for_replay` calls) can be faulted.
fn build_release_fault_client(
    id: &[u8],
    release_fault: LeaveWriteFault,
    insert_fault: LeaveWriteFault,
) -> (cgka_engine::Engine<FaultStorage>, SqliteAccountStorage) {
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let handle = inner.clone();
    let engine = EngineBuilder::new(FaultStorage {
        inner,
        fault: PutGroupFault::default(),
        leave_write_fault: insert_fault,
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault,
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: LeaveWriteFault::default(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(id))
    .account_identity_proof_signer(proof_signer(id))
    .feature_registry(selfremove_registry())
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    (engine, handle)
}

fn build_leave_write_fault_client(
    identity: &[u8],
    leave_write_fault: LeaveWriteFault,
    peeler: Box<dyn TransportPeeler>,
) -> (cgka_engine::Engine<FaultStorage>, SqliteAccountStorage) {
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let handle = inner.clone();
    let engine = EngineBuilder::new(FaultStorage {
        inner,
        fault: PutGroupFault::default(),
        leave_write_fault,
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: LeaveWriteFault::default(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(identity))
    .account_identity_proof_signer(proof_signer(identity))
    .feature_registry(selfremove_registry())
    .peeler(peeler)
    .build()
    .expect("build fault-injecting engine");
    (engine, handle)
}

fn build_selfremove_client_on_storage(
    identity: &[u8],
    storage: SqliteAccountStorage,
) -> cgka_engine::Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(pad32(identity))
        .account_identity_proof_signer(proof_signer(identity))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
        .expect("build engine")
}

fn build_selfremove_client(identity: &[u8]) -> cgka_engine::Engine<SqliteAccountStorage> {
    build_selfremove_client_on_storage(
        identity,
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    )
}

fn setup_leave_fault_case(
    identity: &[u8],
    fault: LeaveWriteFault,
    peeler: Box<dyn TransportPeeler>,
) -> (
    cgka_engine::Engine<FaultStorage>,
    SqliteAccountStorage,
    GroupId,
) {
    let mut alice = build_selfremove_client(b"alice-leave-write-atomic");
    let (mut bob, bob_storage) = build_leave_write_fault_client(identity, fault, peeler);
    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "leave write atomicity".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcome).unwrap();
    (bob, bob_storage, group_id)
}

/// The proposal row, durable leave request, and distinct content marker are one
/// transaction. A fault at any write leaves both durable and hot leave state
/// untouched, and the same epoch remains retryable after reopening.
#[test]
fn leave_persistence_failure_rolls_back_every_transactional_write() {
    for fail_on_write in 1..=3 {
        let identity = format!("bob-leave-write-{fail_on_write}");
        let fault = LeaveWriteFault::default();
        let (mut bob, bob_storage, group_id) =
            setup_leave_fault_case(identity.as_bytes(), fault.clone(), Box::new(MockPeeler));
        let epoch = bob.epoch(&group_id).unwrap();
        let rows_before = bob_storage.list_messages(&group_id, EpochId(0)).unwrap();

        fault.arm_on_write(fail_on_write);
        let failed = bob.send(SendIntent::Leave {
            group_id: group_id.clone(),
        });
        assert!(
            matches!(failed, Err(EngineError::Storage(StorageError::Busy(_)))),
            "write {fail_on_write} must surface its storage fault, got {failed:?}"
        );
        assert_eq!(
            bob_storage.list_messages(&group_id, EpochId(0)).unwrap(),
            rows_before,
            "write {fail_on_write} must not leave a proposal or content marker"
        );
        assert!(
            bob_storage.leave_request(&group_id).unwrap().is_none(),
            "write {fail_on_write} must not leave last_proposed_epoch"
        );

        // The hot leave gate is seeded only after the complete transaction.
        // Reopening from the same storage must therefore see no leave state and
        // accept a same-epoch retry.
        drop(bob);
        let mut reopened =
            build_selfremove_client_on_storage(identity.as_bytes(), bob_storage.clone());
        reopened.hydrate_all_stored_groups().unwrap();
        assert_eq!(reopened.epoch(&group_id).unwrap(), epoch);
        let retry = reopened.send(SendIntent::Leave {
            group_id: group_id.clone(),
        });
        assert!(
            matches!(retry, Ok(SendResult::Proposal { .. })),
            "write {fail_on_write} must leave the same epoch retryable, got {retry:?}"
        );
    }
}

/// When the transport id already equals the content-derived id, persistence
/// writes one proposal row rather than trying to insert a duplicate marker.
#[test]
fn leave_persistence_skips_duplicate_content_marker_write() {
    let fault = LeaveWriteFault::default();
    let (mut bob, bob_storage, group_id) = setup_leave_fault_case(
        b"bob-leave-content-id",
        fault.clone(),
        Box::new(ContentIdPeeler),
    );
    let rows_before = bob_storage.list_messages(&group_id, EpochId(0)).unwrap();

    fault.arm_on_write(3);
    let proposal = match bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .unwrap()
    {
        SendResult::Proposal { msg } => msg,
        other => panic!("expected Proposal, got {other:?}"),
    };
    assert_eq!(
        proposal.id,
        MessageId::new(<sha2::Sha256 as sha2::Digest>::digest(&proposal.payload).to_vec())
    );
    assert_eq!(
        fault.remaining(),
        1,
        "equal transport/content ids must skip the third marker write"
    );
    assert_eq!(
        bob_storage
            .list_messages(&group_id, EpochId(0))
            .unwrap()
            .len(),
        rows_before.len() + 1,
        "successful leave should add one canonical proposal row"
    );
}

/// A backend failure after OpenMLS consumes the joining KeyPackage must roll
/// the complete Welcome attempt back. The identical transport object remains
/// retryable and no terminal ingress marker may escape the failed attempt.
#[test]
fn welcome_record_failure_restores_key_package_for_retry() {
    let mut alice = build_selfremove_client(b"alice-welcome-atomic");
    let fault = PutGroupFault::default();
    let (mut bob, bob_storage) =
        build_fault_selfremove_client(b"bob-welcome-atomic", fault.clone());

    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "welcome atomicity".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let (pending, welcome) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes).remove(0))
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    alice.confirm_published(pending).unwrap();

    fault.arm(1);
    let failed = join_raw(&mut bob, welcome.clone())
        .expect_err("injected group-record write must fail the join");
    assert!(
        matches!(failed, EngineError::Storage(StorageError::Busy(_))),
        "storage fault must stay retryable, got {failed:?}"
    );
    assert!(
        !bob_storage.has_ingress_dedup_marker(&welcome.id).unwrap(),
        "failed attempt must not leave a terminal transport marker"
    );
    assert!(
        matches!(
            bob_storage.get_group(&group_id),
            Err(StorageError::NotFound)
        ),
        "failed attempt must not leave a discoverable group"
    );

    let joined = join_raw(&mut bob, welcome.clone())
        .expect("the identical Welcome must succeed after the transient fault");
    assert_eq!(joined, group_id);
    assert!(
        bob_storage.has_ingress_dedup_marker(&welcome.id).unwrap(),
        "successful attempt must commit its transport marker"
    );
}

/// A `put_group` failure during auto-commit staging must leave no torn group
/// record (mdk#333): the record stays at the pre-stage epoch with all members,
/// no orphaned pending publish or leaked snapshot survives, and the group
/// keeps the original departure scheduled for an automatic retry (#3185).
#[test]
fn auto_commit_record_write_failure_leaves_no_torn_group_record() {
    let fault = PutGroupFault::default();
    let clock = cgka_engine::ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let (mut alice, handle) = build_counted_fault_selfremove_client(
        b"alice-aca",
        fault.clone(),
        ApplySnapshotCounter::default(),
        Some(Arc::new(clock.clone())),
    );
    let mut bob = build_selfremove_client(b"bob-aca");
    let mut carol = build_selfremove_client(b"carol-aca");
    let bob_member_id = bob.self_id();

    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "aca".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let welcome_for_bob = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcome_for_bob).unwrap();
    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(1));
    assert_eq!(alice.members(&group_id).unwrap().len(), 3);

    // Bob (non-admin) leaves → SelfRemove proposal; alice (remaining
    // non-target member) schedules the delayed auto-commit on ingest.
    let proposal = match bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .unwrap()
    {
        SendResult::Proposal { msg } => msg,
        other => panic!("expected Proposal, got {other:?}"),
    };
    let routed = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..proposal
    };
    let outcome = alice.ingest(routed).unwrap();
    assert!(matches!(outcome, IngestOutcome::Processed));
    assert!(alice.drain_auto_publish().is_empty());
    let delay = alice
        .scheduled_self_remove_auto_commit_delay_ms(&group_id)
        .unwrap()
        .expect("the authenticated leave must schedule an automatic commit");
    assert!(alice.drain_pending_convergence_groups().contains(&group_id));
    clock.advance_ms(delay);

    let snapshot_baseline = handle.list_group_snapshots(&group_id).unwrap().len();

    let messages_before = handle.list_messages(&group_id, EpochId(0)).unwrap();

    // The due auto-commit stages on the convergence tick; fail exactly the
    // record projection's `put_group` after its sent artifacts are written
    // in the same transaction, before `begin_pending`.
    fault.arm(1);
    let staged = alice.advance_convergence(&group_id);
    assert!(
        matches!(
            &staged,
            Err(EngineError::Storage(StorageError::Busy(detail)))
                if detail == "injected put_group failure"
        ),
        "injected put_group failure must surface, got {staged:?}"
    );

    // No torn record: epoch and membership are unchanged...
    let record = handle.get_group(&group_id).unwrap();
    assert_eq!(record.epoch, EpochId(1), "record epoch must not advance");
    assert_eq!(record.members.len(), 3, "no member may be dropped");
    assert!(
        record.members.iter().any(|m| m.id == bob_member_id),
        "bob must survive the failed staging"
    );

    // ...no orphaned pending publish escaped, and the cleanup guard released
    // the pre-commit recovery snapshot (fault is one-shot, so the guard's own
    // cleanup writes succeed).
    assert!(alice.drain_auto_publish().is_empty());
    assert_eq!(
        handle.list_group_snapshots(&group_id).unwrap().len(),
        snapshot_baseline,
        "recovery snapshot must be released on the failed staging"
    );

    assert!(
        handle.list_messages(&group_id, EpochId(0)).unwrap() == messages_before,
        "failed automatic staging left unowned signed Commit or content marker"
    );

    // The same retained proposal must remain scheduled after the transient
    // failure. No new send, proposal or restart should be needed to wake it.
    assert_eq!(
        alice
            .scheduled_self_remove_auto_commit_delay_ms(&group_id)
            .unwrap(),
        Some(0),
        "a transient staging error must retain the due SelfRemove wakeup"
    );
    assert!(
        alice.drain_pending_convergence_groups().contains(&group_id),
        "the host must be notified that the original departure still needs work"
    );
    assert!(alice.advance_convergence(&group_id).unwrap().is_empty());
    let mut publications = alice.drain_auto_publish();
    assert_eq!(
        publications.len(),
        1,
        "retry must stage the original departure"
    );
    let publication = publications.remove(0);
    alice.confirm_published(publication.pending).unwrap();
    assert_eq!(
        alice
            .scheduled_self_remove_auto_commit_delay_ms(&group_id)
            .unwrap(),
        None
    );
    assert!(alice.drain_auto_publish().is_empty());
    let record = handle.get_group(&group_id).unwrap();
    assert_eq!(record.epoch, EpochId(2));
    assert_eq!(record.members.len(), 2);
    assert!(!record.members.iter().any(|m| m.id == bob_member_id));
}

/// The losing side of a same-epoch fork: Alice and Bob, co-admins at epoch 1,
/// each publish an invite commit without seeing the other's. Both sides are
/// fault-injectable and count full pre-apply snapshots, so callers never depend
/// on which one the authenticated ordering key makes the loser.
struct ConcurrentInviteFork {
    loser: cgka_engine::Engine<FaultStorage>,
    loser_handle: SqliteAccountStorage,
    loser_fault: PutGroupFault,
    loser_apply_snapshots: ApplySnapshotCounter,
    routed_winner: TransportMessage,
    group_id: GroupId,
}

fn concurrent_invite_fork(label: &str) -> ConcurrentInviteFork {
    let alice_fault = PutGroupFault::default();
    let bob_fault = PutGroupFault::default();
    let alice_snapshots = ApplySnapshotCounter::default();
    let bob_snapshots = ApplySnapshotCounter::default();
    let (mut alice, alice_handle) = build_counted_fault_selfremove_client(
        format!("alice-{label}").as_bytes(),
        alice_fault.clone(),
        alice_snapshots.clone(),
        None,
    );
    let (mut bob, bob_handle) = build_counted_fault_selfremove_client(
        format!("bob-{label}").as_bytes(),
        bob_fault.clone(),
        bob_snapshots.clone(),
        None,
    );
    let mut david = build_selfremove_client(format!("david-{label}").as_bytes());
    let mut eve = build_selfremove_client(format!("eve-{label}").as_bytes());

    // Alice and bob are co-admins at epoch 1, so both can publish a privileged
    // invite commit from the same epoch.
    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: label.into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .unwrap();
    let welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcome).unwrap();

    // Concurrent invites at epoch 1: neither admin has seen the other's commit.
    let david_kp = david.fresh_key_package().unwrap();
    let eve_kp = eve.fresh_key_package().unwrap();
    let alice_invite = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![david_kp],
            initial_admins: vec![],
        })
        .unwrap();
    let bob_invite = bob
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![eve_kp],
            initial_admins: vec![],
        })
        .unwrap();
    let alice_commit = match alice_invite {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    let bob_commit = match bob_invite {
        SendResult::GroupEvolution { msg, pending, .. } => {
            bob.confirm_published(pending).unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };

    // The authenticated ordering key decides which side rolls back; both sides
    // are fault-injectable so the test never depends on which one that is.
    let ordering_key = |committer: MemberId, commit: &TransportMessage| {
        CommitOrderingKey::from_commit_bytes(
            EpochId(1),
            CommitOrderingPriority::Privileged,
            committer,
            &commit.payload,
        )
    };
    let bob_wins =
        ordering_key(bob.self_id(), &bob_commit) < ordering_key(alice.self_id(), &alice_commit);
    let (loser, loser_handle, loser_fault, loser_apply_snapshots, winning_commit) = if bob_wins {
        (
            alice,
            alice_handle,
            alice_fault,
            alice_snapshots,
            bob_commit,
        )
    } else {
        (bob, bob_handle, bob_fault, bob_snapshots, alice_commit)
    };
    assert_eq!(loser.epoch(&group_id).unwrap(), EpochId(2));

    // The winning rival routes into distributed convergence like any other
    // same-epoch fork commit.
    let routed_winner = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..winning_commit
    };
    ConcurrentInviteFork {
        loser,
        loser_handle,
        loser_fault,
        loser_apply_snapshots,
        routed_winner,
        group_id,
    }
}

/// A same-epoch rival that wins branch selection is applied by the
/// convergence pass, which mirrors the selected epoch into the durable group
/// record. A storage fault at that mirror must not leave the engine reporting
/// one epoch while the record holds another: hydration seeds the in-memory
/// epoch FROM that record, so an in-process split becomes a wrong epoch on
/// the next session open.
///
/// The winning commit stays durably retained across the failure, so a later
/// pass (the fault is transient) must still reorg the loser onto the winning
/// branch, after which redelivery is a plain duplicate — never a `Buffered`
/// promise of a replay that would never come.
#[test]
fn inbound_apply_record_mirror_failure_does_not_split_epoch_state() {
    let ConcurrentInviteFork {
        mut loser,
        loser_handle,
        loser_fault,
        routed_winner,
        group_id,
        ..
    } = concurrent_invite_fork("mirror");
    let ingested = loser.ingest(routed_winner.clone()).unwrap();
    assert!(
        matches!(ingested, IngestOutcome::Buffered { .. }),
        "the winning rival must enter convergence, got {ingested:?}"
    );

    // Fail exactly the epoch mirror's record write inside the settling pass's
    // apply of the selected branch.
    loser_fault.arm(1);
    let faulted = loser.converge_stored_openmls_messages_at(&group_id, u64::MAX);
    assert!(
        matches!(
            &faulted,
            Err(OpenMlsProjectionError::Storage(detail))
                if detail.contains("injected put_group failure")
        ),
        "the storage fault must surface from the settling pass, got {faulted:?}"
    );

    // Both stores stay consistent across the failed apply: engine and durable
    // record agree on epoch and roster (the loser keeps its own branch until
    // a pass actually lands the winner).
    let record = loser_handle.get_group(&group_id).unwrap();
    assert_eq!(
        loser.epoch(&group_id).unwrap(),
        record.epoch,
        "the engine's epoch and the durable record must never split"
    );
    assert_eq!(
        loser
            .members(&group_id)
            .expect("group must stay live")
            .len(),
        record.members.len(),
        "the engine's roster and the durable record must never split"
    );

    // The fault is transient and one-shot: the retained winner must still
    // land on the next pass.
    let recovered = loser
        .converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .expect("the retry pass settles after the transient fault");
    assert!(
        recovered
            .accepted_commits
            .contains(&content_hex(&routed_winner)),
        "convergence must accept the retained winning commit, got {:?}",
        recovered.accepted_commits
    );
    assert_eq!(
        loser.epoch(&group_id).unwrap(),
        EpochId(2),
        "the convergence pass must eventually apply the winner"
    );
    let record = loser_handle.get_group(&group_id).unwrap();
    assert_eq!(record.epoch, EpochId(2));
    assert_eq!(
        loser.members(&group_id).expect("group stays live").len(),
        3,
        "the winner's invitee joins the roster"
    );
    assert_eq!(record.members.len(), 3);

    // With the winner applied, redelivery is a plain duplicate — not a
    // `Buffered` promise of a replay that would never come.
    let redelivered = loser.ingest(routed_winner);
    assert!(
        matches!(
            redelivered,
            Ok(IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate
            })
        ),
        "redelivery after recovery must be a duplicate, got {redelivered:?}"
    );
}

/// mdk#2326: a canonical apply used to copy the group's whole message ledger
/// into a pre-apply snapshot, so its cost grew with stored history. It must
/// still roll a failed apply back and leave the caller's enclosing transaction
/// usable: the caller commits its own work, the abandoned apply's writes stay
/// undone, and the engine reloads the restored MLS state instead of reusing a
/// group object cached during the apply.
#[test]
fn failed_canonical_apply_rolls_back_inside_a_committing_caller_without_a_full_snapshot() {
    let ConcurrentInviteFork {
        mut loser,
        loser_handle,
        loser_fault,
        loser_apply_snapshots,
        routed_winner,
        group_id,
    } = concurrent_invite_fork("savepoint");
    let ingested = loser.ingest(routed_winner.clone()).unwrap();
    assert!(
        matches!(ingested, IngestOutcome::Buffered { .. }),
        "the winning rival must enter convergence, got {ingested:?}"
    );
    let record_before = loser_handle.get_group(&group_id).unwrap();
    let winner_row = MessageId::new(hex::decode(content_hex(&routed_winner)).unwrap());
    let winner_state_before = loser_handle.get_message(&winner_row).unwrap().state;

    // Fail the selected branch's record write mid-apply, inside a caller
    // transaction that commits its own write regardless.
    let caller_write = MessageId::new(b"caller-write-after-failed-apply".to_vec());
    loser_fault.arm(1);
    loser_handle
        .with_transaction(|storage| {
            let faulted = loser.converge_stored_openmls_messages_at(&group_id, u64::MAX);
            assert!(
                matches!(
                    &faulted,
                    Err(OpenMlsProjectionError::Storage(detail))
                        if detail.contains("injected put_group failure")
                ),
                "the storage fault must surface from the settling pass, got {faulted:?}"
            );
            storage.put_ingress_dedup_marker(&caller_write)
        })
        .unwrap();

    assert!(
        loser_handle
            .has_ingress_dedup_marker(&caller_write)
            .unwrap()
    );
    let record = loser_handle.get_group(&group_id).unwrap();
    assert_eq!(record.epoch, record_before.epoch);
    assert_eq!(record.members, record_before.members);
    assert_eq!(
        loser_handle.get_message(&winner_row).unwrap().state,
        winner_state_before,
        "the abandoned apply's disposition must not commit with the caller"
    );
    assert_eq!(loser.epoch(&group_id).unwrap(), record.epoch);
    assert_eq!(
        loser.members(&group_id).unwrap().len(),
        record.members.len(),
        "the engine must read the restored MLS state, not the abandoned apply's"
    );

    let recovered = loser
        .converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .expect("the retry pass settles after the transient fault");
    assert!(
        recovered
            .accepted_commits
            .contains(&content_hex(&routed_winner)),
        "convergence must accept the retained winning commit, got {:?}",
        recovered.accepted_commits
    );
    assert_eq!(loser.members(&group_id).unwrap().len(), 3);
    assert_eq!(
        loser_apply_snapshots.count(),
        0,
        "neither the failed nor the successful apply may copy the whole group ledger"
    );
}

/// One co-admin of [`reorg_onto_a_legacy_full_anchor`] on SQLite.
fn sqlite_reorg_side(
    id: &[u8],
) -> (
    cgka_engine::Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    (
        build_selfremove_client_on_storage(id, storage.clone()),
        storage,
    )
}

/// `FaultStorage` keeps the generic rewind: it does not delegate
/// `rollback_group_state_keeping_live_records`, so its retained anchor rolls
/// back as a full image.
fn generic_reorg_side(id: &[u8]) -> (cgka_engine::Engine<FaultStorage>, SqliteAccountStorage) {
    build_fault_selfremove_client(id, PutGroupFault::default())
}

/// Replace the retained anchor of `epoch` with a full snapshot, the shape
/// anchors had before state-scoped capture: the group state of `epoch`, and
/// the message ledger and outbound queue as they are now.
fn plant_legacy_full_anchor(handle: &SqliteAccountStorage, group_id: &GroupId, epoch: u64) {
    let anchor = format!("openmls-retained-anchor-{epoch}");
    let live = "test-legacy-anchor-live-state";
    handle.create_group_state_snapshot(group_id, live).unwrap();
    handle
        .rollback_group_state_to_snapshot(group_id, &anchor)
        .unwrap();
    handle.create_group_snapshot(group_id, &anchor).unwrap();
    handle
        .rollback_group_state_to_snapshot(group_id, live)
        .unwrap();
    handle.release_group_snapshot(group_id, live).unwrap();
}

fn send_chat<S: StorageProvider + 'static>(
    engine: &mut cgka_engine::Engine<S>,
    group_id: &GroupId,
    text: &str,
) -> TransportMessage {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
    let payload = MarmotAppEvent::new(
        hex::encode(engine.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        text,
    )
    .encode()
    .unwrap();
    match engine
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
        other => panic!("expected an application message, got {other:?}"),
    }
}

fn published_invite<S: StorageProvider + 'static>(
    engine: &mut cgka_engine::Engine<S>,
    group_id: &GroupId,
    invitee: cgka_traits::engine::KeyPackage,
) -> TransportMessage {
    match engine
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![invitee],
            initial_admins: vec![],
        })
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            engine.confirm_published(pending).unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    }
}

fn pending_message_ids(handle: &SqliteAccountStorage) -> Vec<MessageId> {
    handle
        .list_pending_application_events()
        .unwrap()
        .into_iter()
        .filter_map(|event| match event {
            cgka_traits::engine::GroupEvent::MessageReceived { message_id, .. } => Some(message_id),
            _ => None,
        })
        .collect()
}

/// mdk#2330: a reorg's probes read the fork's retained anchor, and its apply
/// rewinds to it and replays the selected branch over the live message
/// ledger and outbound queue. Anchors captured before state-scoped capture
/// also hold an older image of those rows, and no rewind may restore it: an
/// application delivered after the capture keeps its pending app-visible
/// output (its only durable copy until the app projects it), and a row or
/// queued intent removed after the capture stays removed. Both the SQLite
/// rewind and the generic one that puts the live rows back must hold this.
#[test]
fn reorg_onto_a_legacy_full_anchor_keeps_live_records() {
    reorg_onto_a_legacy_full_anchor("sqlite", sqlite_reorg_side, None);
    reorg_onto_a_legacy_full_anchor("generic", generic_reorg_side, None);
}

/// A probe that reads the anchor holds only its snapshot guard, which puts
/// rows back but not pending app-visible output. When a write fails part way
/// through the generic rewind, after its full rollback has deleted the late
/// application's pending output, the rewind must undo itself as one unit:
/// the output stays durable for a restart, and the retried pass reorgs.
#[test]
fn a_failed_generic_rewind_keeps_pending_app_output() {
    let fault = LeaveWriteFault::default();
    let sides = fault.clone();
    reorg_onto_a_legacy_full_anchor(
        "generic-faulted",
        move |id: &[u8]| build_leave_write_fault_client(id, sides.clone(), Box::new(MockPeeler)),
        Some(&fault),
    );
}

/// The generic rewind must put back the complete pending app output when a
/// legacy full snapshot removes its source row. Native SQLite produces the
/// output before the delegating provider exists, and this call has no outer
/// probe or transaction that could undo or conceal its committed result.
#[test]
fn generic_rewind_puts_back_complete_pending_application_output() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};

    let (mut alice, _) = sqlite_reorg_side(b"alice-generic-pending-output");
    let (mut bob, handle) = sqlite_reorg_side(b"bob-generic-pending-output");
    let sender = alice.self_id();
    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "generic pending output".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("expected GroupCreated");
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    bob.drain_events();

    let snapshot = "test-generic-pending-output-anchor";
    handle.create_group_snapshot(&group_id, snapshot).unwrap();
    let payload = MarmotAppEvent::new(
        hex::encode(sender.as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "after the full snapshot",
    )
    .encode()
    .unwrap();
    let chat = send_chat(&mut alice, &group_id, "after the full snapshot");
    let message_id = MessageId::new(hex::decode(content_hex(&chat)).unwrap());
    assert!(matches!(
        bob.ingest(chat).unwrap(),
        IngestOutcome::Processed
    ));
    let expected_output = bob
        .drain_events()
        .into_iter()
        .find(|event| {
            matches!(event, GroupEvent::MessageReceived { message_id: id, .. } if id == &message_id)
        })
        .expect("the public native producer emits the application output");
    assert!(matches!(
        &expected_output,
        GroupEvent::MessageReceived {
            group_id: id,
            message_id: received,
            sender: author,
            epoch: EpochId(1),
            payload: received_payload,
            ..
        } if id == &group_id && received == &message_id && author == &sender && received_payload == &payload
    ));
    let sorted_records = || {
        let mut records = handle.list_messages(&group_id, EpochId(0)).unwrap();
        records.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
        records
    };
    let records_before = sorted_records();
    let pending_key = |event: &GroupEvent| match event {
        GroupEvent::MessageReceived { message_id, .. } => message_id.as_slice().to_vec(),
        GroupEvent::GroupJoined { via_welcome, .. } => via_welcome.as_slice().to_vec(),
        _ => panic!("pending output must be MessageReceived or GroupJoined"),
    };
    let mut pending_before = handle.list_pending_application_events().unwrap();
    pending_before.sort_by_key(pending_key);
    assert!(pending_before.iter().any(|event| event == &expected_output));
    drop(bob);

    let generic = FaultStorage {
        inner: handle.clone(),
        fault: PutGroupFault::default(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: LeaveWriteFault::default(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    };
    generic
        .rollback_group_state_keeping_live_records(&group_id, snapshot)
        .unwrap();

    let mut pending_after = handle.list_pending_application_events().unwrap();
    pending_after.sort_by_key(pending_key);
    assert!(pending_after.iter().any(|event| {
        matches!(event, GroupEvent::MessageReceived { message_id: id, .. } if id == &message_id)
    }));
    assert!(
        pending_after.iter().any(|event| event == &expected_output),
        "the generic rewind must restore the complete pending output from the public native producer"
    );
    assert!(pending_after == pending_before);
    assert!(sorted_records() == records_before);
}

/// Fork two co-admins at epoch 1 and reorg the loser onto a legacy full
/// anchor of epoch 1. With `fault_first_put`, the loser's first convergence
/// attempt fails at its first `put_message` and the retry settles.
fn reorg_onto_a_legacy_full_anchor<S: StorageProvider + 'static>(
    label: &str,
    build: impl Fn(&[u8]) -> (cgka_engine::Engine<S>, SqliteAccountStorage),
    fault_first_put: Option<&LeaveWriteFault>,
) {
    let alice_id = format!("alice-{label}");
    let bob_id = format!("bob-{label}");
    let (mut alice, alice_handle) = build(alice_id.as_bytes());
    let (mut bob, bob_handle) = build(bob_id.as_bytes());
    let mut david = build_selfremove_client(format!("david-{label}").as_bytes());
    let mut eve = build_selfremove_client(format!("eve-{label}").as_bytes());

    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: label.into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .unwrap();
    let welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcome).unwrap();

    // Each co-admin sends an application at epoch 1, then commits an invite
    // from epoch 1 without seeing the other's commit.
    let alice_app = send_chat(&mut alice, &group_id, "alice at epoch 1");
    let bob_app = send_chat(&mut bob, &group_id, "bob at epoch 1");
    let david_kp = david.fresh_key_package().unwrap();
    let eve_kp = eve.fresh_key_package().unwrap();
    let alice_commit = published_invite(&mut alice, &group_id, david_kp);
    let bob_commit = published_invite(&mut bob, &group_id, eve_kp);
    let ordering_key = |committer: MemberId, commit: &TransportMessage| {
        CommitOrderingKey::from_commit_bytes(
            EpochId(1),
            CommitOrderingPriority::Privileged,
            committer,
            &commit.payload,
        )
    };
    let bob_wins =
        ordering_key(bob.self_id(), &bob_commit) < ordering_key(alice.self_id(), &alice_commit);
    let (mut loser, handle, loser_id, winner_app, winner_commit) = if bob_wins {
        (alice, alice_handle, alice_id, bob_app, bob_commit)
    } else {
        (bob, bob_handle, bob_id, alice_app, alice_commit)
    };
    assert_eq!(loser.epoch(&group_id).unwrap(), EpochId(2));

    // A message row and a queued intent that exist when the legacy anchor is
    // captured and are removed afterwards.
    let template = handle
        .list_messages(&group_id, EpochId(0))
        .unwrap()
        .into_iter()
        .next()
        .expect("the loser stores its own messages");
    let removed_row = MessageId::new(format!("removed-after-capture-{label}").into_bytes());
    handle
        .put_message(&MessageRecord {
            id: removed_row.clone(),
            state: MessageState::Failed,
            ..template
        })
        .unwrap();
    let removed_intent = MessageId::new(format!("dequeued-after-capture-{label}").into_bytes());
    handle
        .put_queued_outbound_intent(&QueuedOutboundIntent {
            id: removed_intent.clone(),
            group_id: group_id.clone(),
            intent: SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            },
            created_at_ms: 0,
            reissue_attempts: 0,
        })
        .unwrap();
    plant_legacy_full_anchor(&handle, &group_id, 1);
    handle.delete_message(&removed_row).unwrap();
    handle
        .delete_queued_outbound_intent(&removed_intent)
        .unwrap();

    // The rival's epoch-1 application arrives after the capture. It is valid
    // on both branches, so the reorg keeps it delivered.
    let late_app = MessageId::new(hex::decode(content_hex(&winner_app)).unwrap());
    assert!(matches!(
        loser.ingest(winner_app).unwrap(),
        IngestOutcome::Processed
    ));
    assert!(pending_message_ids(&handle).contains(&late_app));

    let routed_winner = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..winner_commit
    };
    assert!(matches!(
        loser.ingest(routed_winner.clone()).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    let mut rows_before = handle
        .list_messages(&group_id, EpochId(0))
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect::<Vec<_>>();
    rows_before.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    let pending_before = pending_message_ids(&handle);
    let queued_before = handle.list_queued_outbound_intents(&group_id).unwrap();
    let sorted_rows = || {
        let mut rows = handle
            .list_messages(&group_id, EpochId(0))
            .unwrap()
            .into_iter()
            .map(|row| row.id)
            .collect::<Vec<_>>();
        rows.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
        rows
    };
    let sorted_records = || {
        let mut records = handle.list_messages(&group_id, EpochId(0)).unwrap();
        records.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
        records
    };
    let sorted_pending_events = || {
        let mut events = handle
            .list_pending_application_events()
            .unwrap()
            .into_iter()
            .map(|event| {
                let id = match &event {
                    GroupEvent::MessageReceived { message_id, .. } => message_id,
                    GroupEvent::GroupJoined { via_welcome, .. } => via_welcome,
                    _ => panic!("pending output must be MessageReceived or GroupJoined"),
                };
                (id.as_slice().to_vec(), event)
            })
            .collect::<Vec<_>>();
        events.sort_by(|a, b| a.0.cmp(&b.0));
        events
    };
    let records_before = sorted_records();
    let pending_events_before = sorted_pending_events();
    let late_record_before = handle.get_message(&late_app).unwrap();
    let late_event_before = pending_events_before
        .iter()
        .find(|(_, event)| {
            matches!(event, GroupEvent::MessageReceived { message_id, .. } if message_id == &late_app)
        })
        .expect("the late application has a complete pending output")
        .1
        .clone();
    let winning_message_id = MessageId::new(hex::decode(content_hex(&routed_winner)).unwrap());
    let winning_record_before = handle.get_message(&winning_message_id).unwrap();

    if let Some(fault) = fault_first_put {
        fault.arm_on_write(1);
        let failed = loser.converge_stored_openmls_messages_at(&group_id, u64::MAX);
        assert!(
            matches!(
                &failed,
                Err(OpenMlsProjectionError::Snapshot(detail))
                    if detail.contains("injected leave-persistence write failure")
            ),
            "{label}: the injected write failure must surface, got {failed:?}"
        );
        assert_eq!(fault.remaining(), 0, "{label}: the fault never fired");
        assert_eq!(
            pending_message_ids(&handle),
            pending_before,
            "{label}: a failed rewind dropped pending app output"
        );
        assert_eq!(sorted_rows(), rows_before, "{label}");
        assert!(
            sorted_records() == records_before,
            "{label}: a failed rewind changed complete message records"
        );
        assert!(
            sorted_pending_events() == pending_events_before,
            "{label}: a failed rewind changed complete pending output"
        );
        assert_eq!(
            handle.list_queued_outbound_intents(&group_id).unwrap(),
            queued_before,
            "{label}"
        );
        // A restart seeds app output from the durable pending events.
        let mut reopened = build_selfremove_client_on_storage(loser_id.as_bytes(), handle.clone());
        let rebuilt_events = reopened.drain_events();
        assert!(
            rebuilt_events.iter().any(|event| matches!(
                event,
                cgka_traits::engine::GroupEvent::MessageReceived { message_id, .. }
                    if *message_id == late_app
            )),
            "{label}: a reopened engine must still surface the late application"
        );
        assert!(
            rebuilt_events
                .iter()
                .any(|event| event == &late_event_before),
            "{label}: the rebuilt engine must surface the complete original application output"
        );
    }

    let result = loser
        .converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .unwrap();
    assert!(
        result
            .accepted_commits
            .contains(&content_hex(&routed_winner)),
        "{label}: the rival must win and rewind the loser to the epoch-1 anchor"
    );
    assert_eq!(loser.members(&group_id).unwrap().len(), 3, "{label}");

    assert_eq!(
        handle.get_message(&late_app).unwrap().state,
        MessageState::Processed,
        "{label}"
    );
    let pending_after = pending_message_ids(&handle);
    assert!(
        pending_before.iter().all(|id| pending_after.contains(id)),
        "{label}: the rewind dropped pending app output: before {pending_before:?}, after {pending_after:?}"
    );
    assert_eq!(
        sorted_rows(),
        rows_before,
        "{label}: the rewind must neither drop live rows nor restore removed ones"
    );
    assert_eq!(
        handle.list_queued_outbound_intents(&group_id).unwrap(),
        queued_before,
        "{label}: the rewind must not restore a dequeued intent"
    );
    assert!(
        sorted_pending_events() == pending_events_before,
        "{label}: the reorg must preserve complete pending application outputs"
    );
    assert!(
        handle.get_message(&late_app).unwrap() == late_record_before,
        "{label}: the already-processed application must retain its complete record"
    );
    let mut expected_winning_record = winning_record_before;
    expected_winning_record.state = MessageState::Processed;
    assert!(
        handle.get_message(&winning_message_id).unwrap() == expected_winning_record,
        "{label}: the selected commit must become Processed without changing its record data"
    );
    // A reorg changes commit dispositions. Independently of those transitions,
    // every retained row must keep all of its original non-disposition data.
    for before in &records_before {
        let after = handle.get_message(&before.id).unwrap();
        assert!(
            after.id == before.id
                && after.group_id == before.group_id
                && after.epoch == before.epoch
                && after.payload == before.payload
                && after.deferred_peel == before.deferred_peel,
            "{label}: the reorg changed retained message data"
        );
    }
}

/// A profile projection failure occurs after the MLS commit is staged. It must
/// leave pending state clear rather than retain an unowned sent Commit or
/// a projected record that no caller can confirm or roll back (mdk#824).
#[test]
fn update_group_data_record_write_failure_leaves_group_stable() {
    let fault = PutGroupFault::default();
    let (mut alice, handle) = build_fault_selfremove_client(b"alice-ugd", fault.clone());

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "original".into(),
            description: "preserve me".into(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let pending = match create {
        SendResult::GroupCreated { pending, .. } => pending,
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    alice.confirm_published(pending).unwrap();
    let snapshot_baseline = handle.list_group_snapshots(&group_id).unwrap().len();

    let messages_before = handle.list_messages(&group_id, EpochId(0)).unwrap();
    fault.arm(1);
    let failed = alice.send(SendIntent::UpdateGroupData {
        group_id: group_id.clone(),
        name: Some("failed rename".into()),
        description: None,
    });
    assert!(
        matches!(
            &failed,
            Err(EngineError::Storage(StorageError::Busy(detail)))
                if detail == "injected put_group failure"
        ),
        "injected projection failure must surface, got {failed:?}"
    );

    let record = handle.get_group(&group_id).unwrap();
    assert_eq!(record.name, "original");
    assert_eq!(record.description, "preserve me");
    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(0));
    assert_eq!(
        handle.list_group_snapshots(&group_id).unwrap().len(),
        snapshot_baseline,
        "failed staging must release its recovery snapshot"
    );

    assert!(
        handle.list_messages(&group_id, EpochId(0)).unwrap() == messages_before,
        "failed group-data projection left unowned signed Commit or content marker"
    );

    let retry = alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("successful rename".into()),
            description: None,
        })
        .expect("group must remain usable after compensation");
    let pending = match retry {
        SendResult::GroupEvolution { pending, .. } => pending,
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(pending).unwrap();

    let record = handle.get_group(&group_id).unwrap();
    assert_eq!(record.name, "successful rename");
    assert_eq!(record.description, "preserve me");
}

/// Opaque input remains retryable; it lets this test distinguish a completed
/// failed peel (durable attempt) from a slice that never reaches the peeler.
struct OpaquePeeler;

impl TransportPeeler for OpaquePeeler {
    fn peel_group_message(
        &self,
        _msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        _ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        Err(PeelerError::DecryptFailed)
    }
    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        MockPeeler.wrap_group_message(payload, ctx)
    }
}

fn slow_preparation_case(
    backlog: usize,
) -> (
    cgka_engine::Engine<FaultStorage>,
    SqliteAccountStorage,
    GroupId,
    Vec<MessageId>,
    PreparationDelay,
) {
    let delay = PreparationDelay::default();
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob = EngineBuilder::new(FaultStorage {
        inner: storage.clone(),
        fault: PutGroupFault::default(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: delay.clone(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: LeaveWriteFault::default(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(b"slow-preparation"))
    .account_identity_proof_signer(proof_signer(b"slow-preparation"))
    .peeler(Box::new(OpaquePeeler))
    .build()
    .unwrap();
    let (group_id, created) = bob
        .create_group(CreateGroupRequest {
            name: "slow preparation".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, .. } = created else {
        panic!("group creation");
    };
    bob.confirm_published(pending).unwrap();
    let message = TransportMessage {
        id: MessageId::new(b"slow-preparation-opaque".to_vec()),
        payload: vec![42; 32],
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("test".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    };
    let mut ids = Vec::new();
    for index in 0..backlog {
        let message = TransportMessage {
            id: MessageId::new(format!("slow-preparation-{index}").into_bytes()),
            ..message.clone()
        };
        assert!(matches!(
            bob.ingest(message.clone()).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ));
        ids.push(message.id);
    }
    (bob, storage, group_id, ids, delay)
}

/// A backlog of opaque rows over a group that has left `anchors` epochs
/// behind, so every swept row is offered each retained anchor's peel context.
fn past_peel_backlog_case(
    anchors: usize,
    backlog: usize,
) -> (
    cgka_engine::Engine<FaultStorage>,
    SqliteAccountStorage,
    GroupId,
    Vec<MessageId>,
    RetainedAnchorRewindCounter,
) {
    let rewinds = RetainedAnchorRewindCounter::default();
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let handle = storage.clone();
    let mut bob = EngineBuilder::new(FaultStorage {
        inner: storage,
        fault: PutGroupFault::default(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: rewinds.clone(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: LeaveWriteFault::default(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(b"past-peel-backlog"))
    .account_identity_proof_signer(proof_signer(b"past-peel-backlog"))
    .peeler(Box::new(OpaquePeeler))
    .build()
    .unwrap();
    let (group_id, created) = bob
        .create_group(CreateGroupRequest {
            name: "past peel backlog".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, .. } = created else {
        panic!("group creation");
    };
    bob.confirm_published(pending).unwrap();

    // Each advance retains the epoch it leaves behind, so the sweep has
    // `anchors` historical peel contexts to offer every row.
    for epoch in 0..anchors {
        let SendResult::GroupEvolution { pending, .. } = bob
            .send(SendIntent::UpdateGroupData {
                group_id: group_id.clone(),
                name: Some(format!("past peel backlog {epoch}")),
                description: None,
            })
            .unwrap()
        else {
            panic!("group data update");
        };
        bob.confirm_published(pending).unwrap();
    }

    let mut ids = Vec::new();
    for index in 0..backlog {
        let message = TransportMessage {
            id: MessageId::new(format!("past-peel-{index}").into_bytes()),
            payload: vec![42; 32],
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("test".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
        };
        assert!(matches!(
            bob.ingest(message.clone()).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ));
        ids.push(message.id);
    }
    (bob, handle, group_id, ids, rewinds)
}

/// A historical peel context is derived from an immutable retained anchor, so
/// it stays valid for the whole candidate generation. Re-deriving it per
/// bounded slice made a long backlog pay one rewind of live state per anchor
/// per slice.
#[test]
fn a_past_peel_context_is_derived_once_per_generation_not_once_per_slice() {
    const ANCHORS: usize = 3;
    // Deeper than two explicit-time row slices, so the generation is still
    // open after the second one and no completion convergence rewinds on its
    // own account.
    let (mut bob, storage, group_id, ids, rewinds) = past_peel_backlog_case(ANCHORS, 200);
    let before_sweeps = rewinds.count();
    assert_eq!(
        before_sweeps, ANCHORS,
        "live ingest derives each anchor once"
    );

    bob.converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    let first_slice_rewinds = rewinds.count() - before_sweeps;
    let attempts_after_first_slice = deferred_attempts(&storage, &ids);
    assert_eq!(
        first_slice_rewinds, 0,
        "the first slice must reuse the contexts warmed by live ingest"
    );

    bob.converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
        .unwrap();
    assert!(
        deferred_attempts(&storage, &ids) > attempts_after_first_slice,
        "the second slice must offer those contexts to further rows"
    );
    assert_eq!(
        rewinds.count() - before_sweeps,
        first_slice_rewinds,
        "a later slice of the same generation must reuse those contexts"
    );
}

fn deferred_attempts(storage: &SqliteAccountStorage, ids: &[MessageId]) -> u32 {
    ids.iter()
        .map(|id| {
            storage
                .get_message(id)
                .unwrap()
                .deferred_peel
                .unwrap()
                .distinct_context_attempts
        })
        .sum()
}

fn assert_slow_preparation_makes_durable_progress(metadata: bool) {
    let (mut bob, storage, group_id, ids, delay) = slow_preparation_case(4);
    let before = deferred_attempts(&storage, &ids);
    delay.metadata_calls.store(0, Ordering::SeqCst);
    delay.graph_calls.store(0, Ordering::SeqCst);
    let selected = if metadata {
        &delay.metadata_ms
    } else {
        &delay.graph_ms
    };
    selected.store(600, Ordering::SeqCst);
    for _ in 0..3 {
        bob.advance_convergence(&group_id).unwrap();
    }
    let attempts = deferred_attempts(&storage, &ids);
    eprintln!(
        "slow preparation: metadata={metadata}, attempts_before={before}, attempts_after={attempts}, metadata_calls={}, graph_calls={}",
        delay.metadata_calls.load(Ordering::SeqCst),
        delay.graph_calls.load(Ordering::SeqCst)
    );
    // Positive control: identical durable work succeeds through the explicit-time
    // API. Its deterministic row allowance still applies, but it has no deadline.
    bob.advance_convergence_inputs_until_settled(&group_id, 1_000_000)
        .unwrap();
    let control = deferred_attempts(&storage, &ids);
    assert!(
        control > before,
        "control must perform real decryption work"
    );
    assert_eq!(
        attempts, 3,
        "each expired slice must finish exactly one row"
    );
}

#[test]
fn slow_metadata_preparation_does_not_starve_background_retries() {
    assert_slow_preparation_makes_durable_progress(true);
}

#[test]
fn slow_fingerprint_preparation_does_not_starve_background_retries() {
    assert_slow_preparation_makes_durable_progress(false);
}

/// Restart/legacy normalization is a durable work unit, so a slow read must
/// neither prevent it nor cause the same call to exceed its 64-row allowance.
#[test]
fn slow_preparation_normalizes_bounded_slices_before_peeling() {
    let (mut bob, storage, group_id, ids, delay) = slow_preparation_case(96);
    for id in &ids {
        let mut row = storage.get_message(id).unwrap();
        row.deferred_peel = None;
        storage.put_message(&row).unwrap();
    }
    delay.metadata_ms.store(600, Ordering::SeqCst);
    bob.advance_convergence(&group_id).unwrap();
    let normalized = ids
        .iter()
        .filter(|id| storage.get_message(id).unwrap().deferred_peel.is_some())
        .count();
    assert_eq!(normalized, 64, "normalization must obey the row allowance");
    bob.advance_convergence(&group_id).unwrap();
    assert_eq!(
        deferred_attempts(&storage, &ids),
        0,
        "normalization consumes the expired slice"
    );
    bob.advance_convergence(&group_id).unwrap();
    assert_eq!(
        deferred_attempts(&storage, &ids),
        1,
        "the next slice must reach a peel"
    );
}

/// A late group read must not publish partially reconstructed account capacity.
#[cfg(feature = "test-policy-overrides")]
#[test]
fn deferred_account_reconstruction_retries_after_partial_scan_failure() {
    use cgka_traits::ingest::InboundResourceLimit;
    use cgka_traits::message::StoredMessagePayload;

    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let scan_fault = DeferredUsageReadFault::default();
    let build = || {
        EngineBuilder::new(FaultStorage {
            inner: storage.clone(),
            fault: PutGroupFault::default(),
            leave_write_fault: LeaveWriteFault::default(),
            intent_write_fault: LeaveWriteFault::default(),
            failed_state_fault: FailedStateWriteFault::default(),
            release_fault: LeaveWriteFault::default(),
            preparation_delay: PreparationDelay::default(),
            deferred_usage_read_fault: scan_fault.clone(),
            retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
            apply_snapshots: ApplySnapshotCounter::default(),
            termination_fault: LeaveWriteFault::default(),
            post_commit_disband_read_fault: LeaveWriteFault::default(),
            deferred_release_read_fault: DeferredReleaseReadFault::default(),
            message_list_fault: LeaveWriteFault::default(),
        })
        .legacy_compatibility_profile()
        .identity(pad32(b"partial-account-scan"))
        .account_identity_proof_signer(proof_signer(b"partial-account-scan"))
        .peeler(Box::new(OpaquePeeler))
        .build()
        .unwrap()
    };
    let mut engine = build();
    let mut retained = Vec::new();
    for index in 0..2 {
        let (group_id, created) = engine
            .create_group(CreateGroupRequest {
                name: format!("partial account scan {index}"),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::GroupCreated { pending, .. } = created else {
            panic!("expected genuine group creation");
        };
        engine.confirm_published(pending).unwrap();
        let message = TransportMessage {
            id: MessageId::new(format!("partial-account-{index}").into_bytes()),
            payload: vec![42 + index; 32],
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("test".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
        };
        assert!(matches!(
            engine.ingest(message.clone()).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ));
        retained.push(storage.get_message(&message.id).unwrap());
    }
    drop(engine);
    let mut rebuilt = build();
    rebuilt.hydrate_all_stored_groups().unwrap();
    // The backend's returned order only places the fault; its arm requires a
    // completed nonempty read first and makes no generic listing-order promise.
    let groups = storage.list_groups().unwrap();
    assert_eq!(groups.len(), 2);
    scan_fault.arm_after_other_group(groups[1].clone());
    let incoming = TransportMessage {
        id: MessageId::new(b"partial-account-overflow".to_vec()),
        payload: vec![44; 32],
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("test".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: groups[0].as_slice().to_vec(),
        },
    };
    let encoded_incoming = StoredMessagePayload::raw_transport(incoming.clone())
        .encode()
        .unwrap();
    let retained_bytes: usize = retained.iter().map(|row| row.payload.len()).sum();
    let required_bytes = retained_bytes + encoded_incoming.len();
    rebuilt.set_deferred_peel_limits_for_tests(512, usize::MAX, required_bytes - 1);
    let failed = rebuilt.ingest(incoming.clone());
    assert!(
        matches!(
            &failed,
            Err(EngineError::Storage(StorageError::Busy(detail)))
                if detail == "injected deferred account scan after completed prefix"
        ),
        "a real account scan after its completed prefix must fail, got {failed:?}"
    );
    for row in &retained {
        assert_eq!(&storage.get_message(&row.id).unwrap(), row);
    }
    assert!(matches!(
        storage.get_message(&incoming.id),
        Err(StorageError::NotFound)
    ));
    assert!(
        matches!(
            rebuilt.ingest(incoming.clone()).unwrap(),
            IngestOutcome::ResourceRefused {
                resource: InboundResourceLimit::TransportDeferredCapacity,
                ..
            }
        ),
        "the healed same-engine retry must enforce the complete account byte budget"
    );
    assert!(matches!(
        storage.get_message(&incoming.id),
        Err(StorageError::NotFound)
    ));
    for row in &retained {
        assert_eq!(&storage.get_message(&row.id).unwrap(), row);
    }
    assert_eq!(
        rebuilt
            .engine_metrics()
            .deferred_peel_account_byte_capacity_refusals,
        1
    );

    // Raising the limit does not rebuild or clear the usage cache. The same
    // object now fits exactly, so both under-counting and over-counting fail.
    rebuilt.set_deferred_peel_limits_for_tests(512, usize::MAX, required_bytes);
    assert!(
        matches!(
            rebuilt.ingest(incoming.clone()).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ),
        "the same input must fit at the exact complete-account byte boundary"
    );
    let admitted = storage.get_message(&incoming.id).unwrap();
    assert_eq!(admitted.state, MessageState::PeelDeferred);
    assert_eq!(admitted.group_id, groups[0]);
    assert_eq!(admitted.payload, encoded_incoming);
    for row in &retained {
        assert_eq!(&storage.get_message(&row.id).unwrap(), row);
    }
}

/// Due rows spend the one progress allowance on release, rather than being
/// retried after expiry or all released in a single already-expired quantum.
#[test]
fn slow_preparation_releases_exactly_one_expired_row() {
    let (mut bob, storage, group_id, ids, delay) = slow_preparation_case(4);
    for id in &ids {
        let mut row = storage.get_message(id).unwrap();
        row.deferred_peel
            .as_mut()
            .unwrap()
            .residence_deadline_monotonic_ms = 0;
        storage.put_message(&row).unwrap();
    }
    delay.metadata_ms.store(600, Ordering::SeqCst);
    bob.advance_convergence(&group_id).unwrap();
    let remaining = storage.list_deferred_message_metadata(&group_id).unwrap();
    assert_eq!(remaining.len(), 3);
    assert!(remaining.iter().all(|row| {
        row.deferred_peel
            .as_ref()
            .unwrap()
            .distinct_context_attempts
            == 0
    }));
}

/// Queued output must not turn background recovery into a four-row foreground
/// send attempt. The frozen raw generation still completes before output drains.
#[test]
#[cfg(feature = "test-policy-overrides")]
fn queued_output_preserves_background_recovery_allowance() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
    use cgka_traits::storage::DeferredPeelGenerationStorage;

    for explicit_time in [false, true] {
        let (mut engine, storage, group_id, ids, _delay) = slow_preparation_case(96);
        // Keep the production four-row foreground limit. Its independent time
        // budget is enlarged only to make this row-accounting test deterministic.
        engine.set_foreground_deferred_peel_budget(5_000, 4);
        let payload = MarmotAppEvent::new(
            hex::encode(engine.self_id().as_slice()),
            1_700_000_000,
            MARMOT_APP_EVENT_KIND_CHAT,
            vec![],
            "queued during opaque recovery",
        )
        .encode()
        .unwrap();
        let result = engine
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap();
        let SendResult::Queued { intent_id, .. } = result else {
            panic!("foreground send must queue behind a partial generation");
        };
        assert_eq!(
            deferred_attempts(&storage, &ids),
            4,
            "actual foreground send retains its four-row allowance"
        );
        let advanced = if explicit_time {
            engine
                .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
                .unwrap()
        } else {
            engine.advance_convergence(&group_id).unwrap()
        };
        let background_attempts = deferred_attempts(&storage, &ids) - 4;
        eprintln!(
            "queued background recovery: explicit_time={explicit_time}, attempts={background_attempts}"
        );
        assert!(
            (1..=64).contains(&background_attempts),
            "wall-clock recovery must make progress within its row allowance: {background_attempts}"
        );
        if explicit_time {
            assert_eq!(
                background_attempts, 64,
                "explicit-time recovery keeps its deterministic row slice"
            );
        }
        assert!(
            advanced.is_empty(),
            "queued output must wait for the whole frozen generation"
        );
        assert!(
            storage
                .deferred_peel_generation(&group_id)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            storage
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .len(),
            1
        );

        // Complete with deterministic row slices. Wall-clock throughput is
        // host-dependent; the public entry point was exercised above.
        let mut drained = Vec::new();
        for pass in 0..8 {
            drained.extend(
                engine
                    .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001 + pass)
                    .unwrap(),
            );
            if !drained.is_empty() {
                break;
            }
        }
        assert!(matches!(
            drained.as_slice(),
            [SendResult::ApplicationMessage { .. }]
        ));
        assert_eq!(
            deferred_attempts(&storage, &ids),
            96,
            "every opaque row gets one definitive attempt before output"
        );
        assert!(
            storage
                .deferred_peel_generation(&group_id)
                .unwrap()
                .is_none()
        );
        assert!(
            engine.advance_convergence(&group_id).unwrap().is_empty(),
            "an in-flight queued result must not regenerate twice"
        );
        engine.confirm_queued_outbound_intent(&intent_id).unwrap();
        assert!(
            storage
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .is_empty()
        );
    }
}

fn setup_own_intent_fault_case(
    fault: LeaveWriteFault,
) -> (
    cgka_engine::Engine<FaultStorage>,
    SqliteAccountStorage,
    GroupId,
) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine = EngineBuilder::new(FaultStorage {
        inner: storage.clone(),
        fault: PutGroupFault::default(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: fault,
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: LeaveWriteFault::default(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(b"own-intent-fault"))
    .account_identity_proof_signer(proof_signer(b"own-intent-fault"))
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let (group_id, result) = engine
        .create_group(CreateGroupRequest {
            name: "intent retention".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, .. } = result else {
        panic!("create")
    };
    engine.confirm_published(pending).unwrap();
    (engine, storage, group_id)
}

#[test]
fn own_intent_record_failure_releases_the_unreturned_pending_commit() {
    let fault = LeaveWriteFault::default();
    let (mut engine, storage, group_id) = setup_own_intent_fault_case(fault.clone());
    let epoch = engine.epoch(&group_id).unwrap();
    let intent = SendIntent::UpdateGroupData {
        group_id: group_id.clone(),
        name: Some("retained edit".into()),
        description: None,
    };
    fault.arm_on_write(1);
    assert!(matches!(
        engine.send(intent.clone()),
        Err(EngineError::Storage(StorageError::Busy(_)))
    ));
    assert!(
        storage
            .list_own_commit_intents(Some(&group_id))
            .unwrap()
            .is_empty()
    );
    assert_eq!(engine.epoch(&group_id).unwrap(), epoch);
    let result = engine
        .send(intent)
        .expect("the failed staging must remain retryable");
    let SendResult::GroupEvolution { pending, .. } = result else {
        panic!("retry stages immediately: {result:?}")
    };
    engine.confirm_published(pending).unwrap();
    assert!(engine.epoch(&group_id).unwrap() > epoch);
}

/// A queued intent whose preparation fails on storage is held, not refused
/// (mdk#2694): the drain reports the failure, the record stays queued with no
/// refusal announced, and the next drain prepares it.
#[test]
fn a_queued_intent_held_by_a_storage_failure_stays_queued() {
    let fault = LeaveWriteFault::default();
    let (mut engine, storage, group_id) = setup_own_intent_fault_case(fault.clone());
    storage
        .put_queued_outbound_intent(&QueuedOutboundIntent {
            id: MessageId::new(b"queued-held-edit".to_vec()),
            group_id: group_id.clone(),
            intent: SendIntent::UpdateGroupData {
                group_id: group_id.clone(),
                name: Some("held edit".into()),
                description: None,
            },
            created_at_ms: 0,
            reissue_attempts: 0,
        })
        .unwrap();
    engine.drain_events();

    // The first intent-store write during preparation is the edit's own
    // commit intent, recorded after staging.
    fault.arm_on_write(1);
    assert!(matches!(
        engine.converge_and_drain_queued_outbound_intents(&group_id, 1_000_000),
        Err(EngineError::Storage(StorageError::Busy(_)))
    ));
    assert_eq!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .len(),
        1,
        "a storage failure keeps the intent queued"
    );
    assert!(
        !engine
            .drain_events()
            .iter()
            .any(|event| matches!(event, GroupEvent::QueuedIntentRefused { .. }))
    );

    let drained = engine
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
        .expect("the held intent prepares once storage recovers");
    let [SendResult::GroupEvolution { pending, .. }] = drained.as_slice() else {
        panic!("the held edit stages on the next drain: {drained:?}")
    };
    engine.confirm_published(*pending).unwrap();
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty()
    );
    assert_eq!(engine.group_record(&group_id).unwrap().name, "held edit");
}

/// A queued intent whose drained commit fits none of its relays is retired in
/// the rollback's own transaction (mdk#2334), which records the change as not
/// delivered (mdk#2332). A failed delete or record write undoes the rollback
/// too: the commit stays pending, the intent queued and nothing is recorded or
/// announced, so the refusal can run again. It never leaves a rolled-back
/// commit whose intent the next drain prepares again.
#[test]
fn a_too_large_queued_intent_is_retired_with_its_rollback() {
    use cgka_traits::{EpochState, EventSizeClass, OversizedArtifact};

    let termination_fault = LeaveWriteFault::default();
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine = EngineBuilder::new(FaultStorage {
        inner: storage.clone(),
        fault: PutGroupFault::default(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: termination_fault.clone(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(b"too-large-retirement"))
    .account_identity_proof_signer(proof_signer(b"too-large-retirement"))
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let (group_id, created) = engine
        .create_group(CreateGroupRequest {
            name: "too large".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, .. } = created else {
        panic!("create")
    };
    engine.confirm_published(pending).unwrap();
    let intent_id = MessageId::new(b"queued-too-large-edit".to_vec());
    storage
        .put_queued_outbound_intent(&QueuedOutboundIntent {
            id: intent_id.clone(),
            group_id: group_id.clone(),
            intent: SendIntent::UpdateGroupData {
                group_id: group_id.clone(),
                name: Some("too large edit".into()),
                description: None,
            },
            created_at_ms: 0,
            reissue_attempts: 0,
        })
        .unwrap();
    let drained = engine
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    let [SendResult::GroupEvolution { msg, pending, .. }] = drained.as_slice() else {
        panic!("the queued edit stages: {drained:?}")
    };
    let pending = *pending;
    let commit_id = msg.id.clone();
    engine.drain_events();

    // The retirement's delete fails, then its not-delivered record's write.
    for write in [1, 2] {
        termination_fault.arm_on_write(write);
        assert!(matches!(
            engine.publish_refused_as_too_large(
                pending,
                None,
                OversizedArtifact::Commit,
                EventSizeClass::Under64Kib,
                RollbackPass::Later,
            ),
            Err(EngineError::Storage(StorageError::Busy(_)))
        ));
        assert_eq!(termination_fault.remaining(), 0);
        assert!(
            matches!(
                engine.epoch_state(&group_id),
                Some(EpochState::PendingPublish { .. })
            ),
            "a failed retirement leaves the commit pending: {:?}",
            engine.epoch_state(&group_id)
        );
        assert_eq!(
            storage
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .len(),
            1,
            "a failed retirement leaves the intent queued"
        );
        assert!(
            storage.changes_not_delivered(&group_id).unwrap().is_empty(),
            "a failed retirement records nothing"
        );
        assert!(!engine.drain_events().iter().any(|event| matches!(
            event,
            GroupEvent::QueuedIntentRefused { .. } | GroupEvent::GroupChangeNotDelivered { .. }
        )));
    }

    engine
        .publish_refused_as_too_large(
            pending,
            None,
            OversizedArtifact::Commit,
            EventSizeClass::Under64Kib,
            RollbackPass::Later,
        )
        .expect("the refusal runs again once storage recovers");
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty()
    );
    let events = engine.drain_events();
    let refusals: Vec<_> = events
        .iter()
        .filter(|event| matches!(event, GroupEvent::QueuedIntentRefused { .. }))
        .collect();
    assert!(
        matches!(
            refusals.as_slice(),
            [GroupEvent::QueuedIntentRefused {
                intent_id: refused,
                reason,
                artifact: Some(OversizedArtifact::Commit),
                size_class: Some(EventSizeClass::Under64Kib),
                ..
            }] if *refused == intent_id && reason == "event_too_large"
        ),
        "{refusals:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, GroupEvent::GroupChangeNotDelivered { .. })),
        "a queued intent is announced as refused only"
    );
    let records = storage.changes_not_delivered(&group_id).unwrap();
    assert!(
        matches!(
            records.as_slice(),
            [ChangeNotDelivered {
                commit_id: recorded,
                origin: ChangeOrigin::QueuedIntent { intent_id: retired },
                intent_kind,
                reason,
                ..
            }] if *recorded == commit_id
                && *retired == intent_id
                && intent_kind == "update_group_data"
                && reason == "event_too_large"
        ),
        "the retirement records the change not delivered: {records:?}"
    );
    assert!(matches!(
        engine.epoch_state(&group_id),
        Some(EpochState::Stable { .. })
    ));
    assert!(
        engine
            .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
            .unwrap()
            .is_empty(),
        "the next drain prepares nothing"
    );
    assert_ne!(
        engine.group_record(&group_id).unwrap().name,
        "too large edit"
    );
}

/// A queued intent whose drained commit reached no relay is retired with the
/// rollback that gives the commit up (mdk#2332), named `not_delivered`. The
/// rollback carries each unsent target's `Abandoned` edge, which storage
/// checks against the stored row in the rollback's transaction: one computed
/// before a pass marked the target is refused, and the MLS rewind and the
/// retirement fail with it. A storage failure inside that transaction leaves
/// the commit, the intent and the fanout as they were. A fanout a relay may
/// hold is never rolled back, whoever asks (mdk#1577).
#[test]
fn a_queued_intent_whose_commit_reached_no_relay_is_retired_with_its_rollback() {
    use cgka_traits::{
        EpochState, TransportEndpoint, TransportEndpointFailure, TransportEndpointFailureKind,
        TransportPublishRequest, TransportPublishTarget,
    };

    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let group_write_fault = PutGroupFault::default();
    let termination_fault = LeaveWriteFault::default();
    let mut engine = EngineBuilder::new(FaultStorage {
        inner: storage.clone(),
        fault: group_write_fault.clone(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: termination_fault.clone(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(b"undelivered-retirement"))
    .account_identity_proof_signer(proof_signer(b"undelivered-retirement"))
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let (group_id, created) = engine
        .create_group(CreateGroupRequest {
            name: "undelivered".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, .. } = created else {
        panic!("create")
    };
    engine.confirm_published(pending).unwrap();
    let intent_id = MessageId::new(b"queued-undelivered-edit".to_vec());
    storage
        .put_queued_outbound_intent(&QueuedOutboundIntent {
            id: intent_id.clone(),
            group_id: group_id.clone(),
            intent: SendIntent::UpdateGroupData {
                group_id: group_id.clone(),
                name: Some("undelivered edit".into()),
                description: None,
            },
            created_at_ms: 0,
            reissue_attempts: 0,
        })
        .unwrap();
    let drained = engine
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    let [SendResult::GroupEvolution { msg, pending, .. }] = drained.as_slice() else {
        panic!("the queued edit stages: {drained:?}")
    };
    let pending = *pending;
    engine.drain_events();
    let TransportEnvelope::GroupMessage { transport_group_id } = &msg.envelope else {
        panic!("a group commit: {:?}", msg.envelope)
    };
    let refusing = TransportEndpoint("wss://undelivered-refusing.example".into());
    let dead = TransportEndpoint("wss://undelivered-dead.example".into());
    let mut fanout = OutboundFanout::stage(
        TransportPublishRequest {
            account_id: engine.self_id(),
            message: msg.clone(),
            target: TransportPublishTarget::Group {
                group_id: group_id.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![refusing.clone(), dead.clone()],
            },
            required_acks: 1,
        },
        Some(pending),
        Some(group_id.clone()),
        0,
    )
    .unwrap();
    let failure = |endpoint: &TransportEndpoint, kind, pre_send| TransportEndpointFailure {
        endpoint: endpoint.clone(),
        reason: "scripted answer".into(),
        kind,
        rejection_category: None,
        size_class: None,
        required_pow_difficulty: None,
        pre_send,
    };
    engine.put_outbound_fanout(&fanout).unwrap();
    for index in [0, 1] {
        fanout.mark_attempt_started_at(index, 100).unwrap();
    }
    engine.put_outbound_fanout(&fanout).unwrap();
    fanout
        .record_target_failure(
            0,
            failure(
                &refusing,
                TransportEndpointFailureKind::TerminalRejected,
                false,
            ),
        )
        .unwrap();
    fanout
        .record_target_failure(
            1,
            failure(
                &dead,
                TransportEndpointFailureKind::RetryableUnavailable,
                true,
            ),
        )
        .unwrap();
    engine.put_outbound_fanout(&fanout).unwrap();
    let still_pending = |engine: &cgka_engine::Engine<FaultStorage>| {
        matches!(
            engine.epoch_state(&group_id),
            Some(EpochState::PendingPublish { .. })
        )
    };
    let queued = |storage: &SqliteAccountStorage| {
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .len()
    };
    // The stored MLS group, which the rollback clears inside its transaction;
    // `still_pending` reads only the engine's memory.
    let mls_commit_staged = |storage: &SqliteAccountStorage| {
        openmls::group::MlsGroup::load(
            storage.mls_storage(),
            &openmls::group::GroupId::from_slice(group_id.as_slice()),
        )
        .unwrap()
        .unwrap()
        .pending_commit()
        .is_some()
    };

    // A relay that may hold the commit: no rollback, by either path.
    let mut exposed = fanout.clone();
    exposed.mark_attempt_started_at(1, 200).unwrap();
    exposed.mark_target_failed(1).unwrap();
    assert!(exposed.outcome().fanout_complete && exposed.possible_exposure());
    assert!(
        engine
            .publish_failed_fanout(pending, &mut exposed.clone(), RollbackPass::Later)
            .is_err()
    );
    assert!(
        engine
            .publish_not_delivered(pending, &mut exposed, RollbackPass::Later)
            .is_err()
    );
    assert!(still_pending(&engine));

    // Abandoned, then a pass marks the unsent target before the rollback.
    let mut stale = fanout.clone();
    assert_eq!(stale.abandon_unsent_targets().unwrap(), 1);
    fanout.mark_attempt_started_at(1, 300).unwrap();
    engine.put_outbound_fanout(&fanout).unwrap();
    assert!(
        engine
            .publish_not_delivered(pending, &mut stale, RollbackPass::Later)
            .is_err()
    );
    assert!(
        still_pending(&engine),
        "the stale abandonment rewinds nothing"
    );
    assert_eq!(queued(&storage), 1, "the stale abandonment retires nothing");
    assert!(
        storage.changes_not_delivered(&group_id).unwrap().is_empty(),
        "the stale abandonment records nothing"
    );
    assert_eq!(
        engine.outbound_fanouts().unwrap(),
        vec![fanout.clone()],
        "the stale abandonment stores nothing"
    );
    assert!(
        !engine
            .drain_events()
            .iter()
            .any(|event| matches!(event, GroupEvent::QueuedIntentRefused { .. }))
    );

    // That attempt sends nothing either; abandoned from the row it marked.
    fanout
        .record_target_failure(
            1,
            failure(
                &dead,
                TransportEndpointFailureKind::RetryableUnavailable,
                true,
            ),
        )
        .unwrap();
    engine.put_outbound_fanout(&fanout).unwrap();
    fanout.abandon_unsent_targets().unwrap();

    // A failure anywhere in the rollback's transaction keeps all of it
    // (proof 8): the intent's delete, the record's write, or the group write
    // after the MLS rewind. The commit stays pending, the intent queued, the
    // stored fanout as it was and the caller's copy unrolled.
    let stored = engine.outbound_fanouts().unwrap();
    assert!(mls_commit_staged(&storage));
    for (arm, case) in [
        (Some(1), "the intent's delete"),
        (Some(2), "the record's write"),
        (None, "the group write"),
    ] {
        match arm {
            Some(write) => termination_fault.arm_on_write(write),
            None => group_write_fault.arm(1),
        }
        let mut attempt = fanout.clone();
        assert!(
            matches!(
                engine.publish_not_delivered(pending, &mut attempt, RollbackPass::Later),
                Err(EngineError::Storage(StorageError::Busy(_)))
            ),
            "{case}"
        );
        assert_eq!(termination_fault.remaining(), 0, "{case}");
        assert!(!group_write_fault.should_fail(), "{case}: the fault fired");
        assert!(still_pending(&engine), "{case}");
        assert!(
            mls_commit_staged(&storage),
            "{case}: the MLS clear rolled back"
        );
        assert_eq!(queued(&storage), 1, "{case}");
        assert!(
            storage.changes_not_delivered(&group_id).unwrap().is_empty(),
            "{case}"
        );
        assert_eq!(engine.outbound_fanouts().unwrap(), stored, "{case}");
        assert_eq!(attempt, fanout, "{case}: the caller's fanout is untouched");
        assert!(
            !engine.drain_events().iter().any(|event| matches!(
                event,
                GroupEvent::QueuedIntentRefused { .. } | GroupEvent::GroupChangeNotDelivered { .. }
            )),
            "{case}"
        );
    }

    engine
        .publish_not_delivered(pending, &mut fanout, RollbackPass::Later)
        .expect("a commit that reached no relay rolls back");
    assert!(!mls_commit_staged(&storage));
    assert_eq!(fanout.mls_state(), cgka_traits::FanoutMlsState::RolledBack);
    assert_eq!(engine.outbound_fanouts().unwrap(), vec![fanout.clone()]);
    assert!(matches!(
        engine.epoch_state(&group_id),
        Some(EpochState::Stable { .. })
    ));
    assert_eq!(queued(&storage), 0);
    let refusals: Vec<_> = engine
        .drain_events()
        .into_iter()
        .filter(|event| matches!(event, GroupEvent::QueuedIntentRefused { .. }))
        .collect();
    assert!(
        matches!(
            refusals.as_slice(),
            [GroupEvent::QueuedIntentRefused {
                intent_id: refused,
                intent_kind,
                reason,
                artifact: None,
                size_class: None,
                ..
            }] if *refused == intent_id
                && intent_kind == "update_group_data"
                && reason == "not_delivered"
        ),
        "{refusals:?}"
    );
    let records = storage.changes_not_delivered(&group_id).unwrap();
    assert!(
        matches!(
            records.as_slice(),
            [ChangeNotDelivered {
                commit_id,
                origin: ChangeOrigin::QueuedIntent { intent_id: retired },
                intent_kind,
                reason,
                ..
            }] if commit_id == fanout.message_id()
                && *retired == intent_id
                && intent_kind == "update_group_data"
                && reason == "not_delivered"
        ),
        "{records:?}"
    );
    assert!(
        engine
            .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
            .unwrap()
            .is_empty(),
        "the next drain prepares nothing"
    );
    assert_ne!(
        engine.group_record(&group_id).unwrap().name,
        "undelivered edit"
    );
}

/// mdk#2332: a drained commit's frozen fanout names the queued intent it was
/// drained from, so after a restart the commit's resolution still retires that
/// intent: given up as `not_delivered`, confirmed, or refused for size. The
/// next drain then stages nothing. A fanout staged before the name existed
/// cannot say which intent it carries: its rollback keeps the intent, which
/// the drain stages once more, named this time. A fanout naming an intent that
/// is no longer queued still confirms: deleting the missing row would fail.
#[test]
fn a_drained_commit_retires_its_queued_intent_after_a_restart() {
    use cgka_traits::{
        EpochState, EventSizeClass, OversizedArtifact, TransportEndpoint, TransportEndpointFailure,
        TransportEndpointFailureKind, TransportPublishRequest, TransportPublishTarget,
    };

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Resolution {
        NotDelivered,
        Confirmed,
        TooLarge,
        StagedBeforeTheName,
        ConfirmedAfterTheIntentWent,
    }
    for resolution in [
        Resolution::NotDelivered,
        Resolution::Confirmed,
        Resolution::TooLarge,
        Resolution::StagedBeforeTheName,
        Resolution::ConfirmedAfterTheIntentWent,
    ] {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let build = || {
            EngineBuilder::new(storage.clone())
                .legacy_compatibility_profile()
                .identity(pad32(b"queued-name-restart"))
                .account_identity_proof_signer(proof_signer(b"queued-name-restart"))
                .peeler(Box::new(MockPeeler))
                .build()
                .unwrap()
        };
        let mut engine = build();
        let (group_id, created) = engine
            .create_group(CreateGroupRequest {
                name: "before".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::GroupCreated { pending, .. } = created else {
            panic!("create")
        };
        engine.confirm_published(pending).unwrap();
        let intent_id = MessageId::new(b"queued-named-edit".to_vec());
        storage
            .put_queued_outbound_intent(&QueuedOutboundIntent {
                id: intent_id.clone(),
                group_id: group_id.clone(),
                intent: SendIntent::UpdateGroupData {
                    group_id: group_id.clone(),
                    name: Some("queued edit".into()),
                    description: None,
                },
                created_at_ms: 0,
                reissue_attempts: 0,
            })
            .unwrap();
        let drained = engine
            .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
            .unwrap();
        let [SendResult::GroupEvolution { msg, pending, .. }] = drained.as_slice() else {
            panic!("{resolution:?}: the queued edit stages: {drained:?}")
        };
        let pending = *pending;
        assert_eq!(
            engine.drained_queued_intent_id(pending),
            Some(intent_id.clone())
        );
        let TransportEnvelope::GroupMessage { transport_group_id } = &msg.envelope else {
            panic!("a group commit: {:?}", msg.envelope)
        };
        let refusing = TransportEndpoint("wss://queued-name-refusing.example".into());
        let dead = TransportEndpoint("wss://queued-name-dead.example".into());
        let mut fanout = OutboundFanout::stage(
            TransportPublishRequest {
                account_id: engine.self_id(),
                message: msg.clone(),
                target: TransportPublishTarget::Group {
                    group_id: group_id.clone(),
                    transport_group_id: transport_group_id.clone(),
                    endpoints: vec![refusing.clone(), dead.clone()],
                },
                required_acks: 1,
            },
            Some(pending),
            Some(group_id.clone()),
            0,
        )
        .unwrap();
        if resolution != Resolution::StagedBeforeTheName {
            fanout.set_queued_intent(intent_id.clone()).unwrap();
        }
        engine.put_outbound_fanout(&fanout).unwrap();
        if resolution == Resolution::ConfirmedAfterTheIntentWent {
            storage.delete_queued_outbound_intent(&intent_id).unwrap();
        }
        drop(engine);

        let mut engine = build();
        engine.hydrate_all_stored_groups().unwrap();
        engine.drain_events();
        assert!(
            matches!(
                engine.epoch_state(&group_id),
                Some(EpochState::PendingPublish { .. })
            ),
            "{resolution:?}"
        );
        let mut fanout = engine.outbound_fanouts().unwrap().remove(0);
        let failure = |endpoint: &TransportEndpoint, kind, pre_send| TransportEndpointFailure {
            endpoint: endpoint.clone(),
            reason: "scripted answer".into(),
            kind,
            rejection_category: None,
            size_class: None,
            required_pow_difficulty: None,
            pre_send,
        };
        match resolution {
            Resolution::NotDelivered | Resolution::StagedBeforeTheName => {
                for index in [0, 1] {
                    fanout.mark_attempt_started_at(index, 100).unwrap();
                }
                engine.put_outbound_fanout(&fanout).unwrap();
                fanout
                    .record_target_failure(
                        0,
                        failure(
                            &refusing,
                            TransportEndpointFailureKind::TerminalRejected,
                            false,
                        ),
                    )
                    .unwrap();
                fanout
                    .record_target_failure(
                        1,
                        failure(
                            &dead,
                            TransportEndpointFailureKind::RetryableUnavailable,
                            true,
                        ),
                    )
                    .unwrap();
                engine.put_outbound_fanout(&fanout).unwrap();
                fanout.abandon_unsent_targets().unwrap();
                engine
                    .publish_not_delivered(pending, &mut fanout, RollbackPass::Later)
                    .unwrap();
            }
            Resolution::Confirmed | Resolution::ConfirmedAfterTheIntentWent => {
                fanout.mark_attempt_started_at(0, 100).unwrap();
                engine.put_outbound_fanout(&fanout).unwrap();
                fanout.mark_target_accepted(0).unwrap();
                engine
                    .confirm_published_fanout(pending, &mut fanout)
                    .unwrap();
            }
            Resolution::TooLarge => {
                for (index, endpoint) in [(0, &refusing), (1, &dead)] {
                    fanout
                        .record_target_failure(
                            index,
                            TransportEndpointFailure::over_known_limit(endpoint.clone(), 70_000),
                        )
                        .unwrap();
                }
                engine
                    .publish_refused_as_too_large(
                        pending,
                        Some(&mut fanout),
                        OversizedArtifact::Commit,
                        EventSizeClass::Under64Kib,
                        RollbackPass::Later,
                    )
                    .unwrap();
            }
        }

        let refusals = engine
            .drain_events()
            .into_iter()
            .filter_map(|event| match event {
                GroupEvent::QueuedIntentRefused {
                    intent_id: refused,
                    reason,
                    ..
                } => Some((refused, reason)),
                _ => None,
            })
            .collect::<Vec<_>>();
        let queued = storage.list_queued_outbound_intents(&group_id).unwrap();
        let next = engine
            .converge_and_drain_queued_outbound_intents(&group_id, 2_000_000)
            .unwrap();
        match resolution {
            Resolution::NotDelivered | Resolution::TooLarge => {
                let reason = if resolution == Resolution::TooLarge {
                    "event_too_large"
                } else {
                    "not_delivered"
                };
                assert_eq!(refusals, vec![(intent_id.clone(), reason.to_owned())]);
                assert!(queued.is_empty(), "{resolution:?}");
                assert!(next.is_empty(), "{resolution:?}: {next:?}");
            }
            Resolution::Confirmed | Resolution::ConfirmedAfterTheIntentWent => {
                assert!(refusals.is_empty(), "{refusals:?}");
                assert!(queued.is_empty(), "the confirmed intent is retired");
                assert!(next.is_empty(), "{next:?}");
                assert_eq!(storage.get_group(&group_id).unwrap().name, "queued edit");
            }
            Resolution::StagedBeforeTheName => {
                assert!(refusals.is_empty(), "{refusals:?}");
                assert_eq!(
                    queued.len(),
                    1,
                    "an unnamed fanout cannot retire the intent"
                );
                let [SendResult::GroupEvolution { pending: again, .. }] = next.as_slice() else {
                    panic!("the kept intent is staged once more: {next:?}")
                };
                assert_eq!(
                    engine.drained_queued_intent_id(*again),
                    Some(intent_id.clone())
                );
            }
        }
    }
}

/// A queued change the settled state already holds drains to `NoChange` and
/// is retired then (mdk#2842). A failed retirement leaves it for the next
/// drain, and the pass still returns the message it prepared before it: had
/// the drain failed, that message would stay marked in flight, unpublished.
#[test]
fn a_queued_no_change_whose_retirement_fails_keeps_the_pass() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
    use cgka_traits::group::ProtocolProfile;

    let termination_fault = LeaveWriteFault::default();
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine = EngineBuilder::new(FaultStorage {
        inner: storage.clone(),
        fault: PutGroupFault::default(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: termination_fault.clone(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .identity(pad32(b"no-change-retirement"))
    .account_identity_proof_signer(proof_signer(b"no-change-retirement"))
    .protocol_profile(ProtocolProfile::Current)
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let (group_id, _) = engine
        .create_group(CreateGroupRequest {
            name: "no change".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let payload = MarmotAppEvent::new(
        hex::encode(engine.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "queued first",
    )
    .encode()
    .unwrap();
    let queued = engine.queue_app_message(group_id.clone(), payload).unwrap();
    assert!(matches!(queued, SendResult::Queued { .. }), "{queued:?}");
    let enable = engine
        .send(SendIntent::EnableDisbanding {
            group_id: group_id.clone(),
        })
        .unwrap();
    assert!(matches!(enable, SendResult::Queued { .. }), "{enable:?}");

    termination_fault.arm_on_write(1);
    let drained = engine
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .expect("a failed retirement does not fail the drain");
    let [
        SendResult::ApplicationMessage { msg, .. },
        SendResult::NoChange { .. },
    ] = drained.as_slice()
    else {
        panic!("the queued message, then the change already made: {drained:?}");
    };
    assert_eq!(termination_fault.remaining(), 0);
    let (_, intent_id) = engine
        .regenerated_queued_intent_for_message(&msg.id)
        .unwrap();
    engine.confirm_queued_outbound_intent(&intent_id).unwrap();
    assert_eq!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .len(),
        1,
        "the change already made waits for the next drain"
    );

    let drained = engine
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
        .unwrap();
    assert!(
        matches!(drained.as_slice(), [SendResult::NoChange { .. }]),
        "{drained:?}"
    );
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn superseded_own_intent_transfer_is_atomic_on_each_storage_failure() {
    for fail_on_write in 1..=2 {
        let fault = LeaveWriteFault::default();
        let (mut engine, storage, group_id) = setup_own_intent_fault_case(fault.clone());
        // Persist an independently evidenced superseded edit against the current
        // baseline. This targets the recovery transfer, not branch selection.
        let commit_id = MessageId::new(vec![42; 32]);
        storage
            .put_own_commit_intent(&cgka_traits::storage::OwnCommitIntent {
                commit_id: commit_id.clone(),
                group_id: group_id.clone(),
                source_epoch: engine.epoch(&group_id).unwrap(),
                intent: SendIntent::UpdateGroupData {
                    group_id: group_id.clone(),
                    name: Some("retry edit".into()),
                    description: None,
                },
                baseline: cgka_traits::storage::OwnCommitBaseline::GroupProfile {
                    name: "intent retention".into(),
                    description: String::new(),
                },
                reinvite: None,
                reissue_attempts: 0,
                created_at_ms: 0,
            })
            .unwrap();
        fault.arm_on_write(fail_on_write);
        assert!(matches!(
            engine.reissue_superseded_own_commit(&commit_id),
            Err(EngineError::Storage(StorageError::Busy(_)))
        ));
        assert!(
            storage.own_commit_intent(&commit_id).unwrap().is_some(),
            "failed transfer must retain the source"
        );
        assert!(
            storage
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .is_empty(),
            "failed source deletion must roll back the queue write"
        );
        let report = engine
            .reissue_superseded_own_commit(&commit_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            report.outcome,
            cgka_traits::engine::SupersededIntentOutcome::Reissued
        );
        assert!(storage.own_commit_intent(&commit_id).unwrap().is_none());
        let queued = storage.list_queued_outbound_intents(&group_id).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].reissue_attempts, 1);
        assert!(
            engine
                .reissue_superseded_own_commit(&commit_id)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            storage
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .len(),
            1
        );
    }
}

/// Marker prefix for synthetic transport objects [`MarkerOpaquePeeler`]
/// refuses to peel, so a test can retain `PeelDeferred` rows while real MLS
/// traffic for the same group still peels and applies.
#[cfg(feature = "test-policy-overrides")]
const OPAQUE_MARKER: &[u8] = b"opaque-marker::";

#[cfg(feature = "test-policy-overrides")]
struct MarkerOpaquePeeler {
    backend_unavailable: Arc<AtomicBool>,
}

#[cfg(feature = "test-policy-overrides")]
impl TransportPeeler for MarkerOpaquePeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        if msg.message.payload.starts_with(OPAQUE_MARKER) {
            if self.backend_unavailable.load(Ordering::SeqCst) {
                return Err(PeelerError::Backend(
                    "injected marker peeler unavailable".into(),
                ));
            }
            return Err(PeelerError::DecryptFailed);
        }
        MockPeeler.peel_group_message(msg, ctx)
    }
    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        MockPeeler.wrap_group_message(payload, ctx)
    }
}

#[cfg(feature = "test-policy-overrides")]
fn opaque_row(label: &[u8], group_id: &GroupId) -> TransportMessage {
    let mut payload = OPAQUE_MARKER.to_vec();
    payload.extend_from_slice(label);
    payload.resize(OPAQUE_MARKER.len() + 32, 7);
    TransportMessage {
        id: MessageId::new(label.to_vec()),
        payload,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("test".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    }
}

/// Retiring a terminal group's deferred-peel backlog is one durable unit.
/// A storage failure part-way through must leave every row `PeelDeferred` —
/// a row flipped `Failed` without its in-memory slot returned and without a
/// transition audit row would be invisible to the retry, which enumerates
/// `PeelDeferred` only, so it would hold its share of the account budget for
/// the rest of the engine incarnation.
#[test]
#[cfg(feature = "test-policy-overrides")]
fn a_failed_terminal_retirement_leaves_every_row_deferred_for_the_next_pass() {
    assert_deferred_retirement(DeferredRetirementCase::Terminal);
}

#[test]
#[cfg(feature = "test-policy-overrides")]
fn a_failed_retryable_transition_keeps_the_row_and_its_account_capacity() {
    assert_deferred_retirement(DeferredRetirementCase::RetryableWrite);
}

#[test]
#[cfg(feature = "test-policy-overrides")]
fn deferred_release_keeps_refusal_when_group_lookup_is_unavailable() {
    for fail_group_read in [false, true] {
        assert_deferred_retirement(DeferredRetirementCase::ExpiredRelease { fail_group_read });
    }
}

#[cfg(feature = "test-policy-overrides")]
#[derive(Clone, Copy)]
enum DeferredRetirementCase {
    Terminal,
    RetryableWrite,
    ExpiredRelease { fail_group_read: bool },
}

#[cfg(feature = "test-policy-overrides")]
fn unseal_retirement_welcome(message: &TransportMessage, carrier_time: bool) -> PeeledMessage {
    let mut unsealed = support::raw_inbox::raw_unseal(message);
    let PeeledContent::Welcome { created_at, .. } = &mut unsealed.content else {
        panic!("raw inbox produces a Welcome");
    };
    *created_at = carrier_time.then_some(message.timestamp);
    unsealed
}

#[cfg(feature = "test-policy-overrides")]
fn assert_deferred_retirement(case: DeferredRetirementCase) {
    let retryable_write_failure = matches!(case, DeferredRetirementCase::RetryableWrite);
    let expiring = matches!(case, DeferredRetirementCase::ExpiredRelease { .. });
    let deferred_release_read_fault = DeferredReleaseReadFault::default();
    let failed_state_fault = FailedStateWriteFault::default();
    let backend_unavailable = Arc::new(AtomicBool::new(false));
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let handle = inner.clone();
    let mut carol = EngineBuilder::new(FaultStorage {
        inner,
        fault: PutGroupFault::default(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: failed_state_fault.clone(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: LeaveWriteFault::default(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: deferred_release_read_fault.clone(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(b"carol-retire-atomic"))
    .account_identity_proof_signer(proof_signer(b"carol-retire-atomic"))
    .feature_registry(selfremove_registry())
    .convergence_clock(Arc::new(clock.clone()))
    .peeler(Box::new(MarkerOpaquePeeler {
        backend_unavailable: backend_unavailable.clone(),
    }))
    .build()
    .unwrap();
    carol
        .set_convergence_policy(cgka_engine::canonicalization::CanonicalizationPolicy {
            settlement_quiescence_ms: 0,
            ..cgka_engine::canonicalization::CanonicalizationPolicy::default()
        })
        .expect("convergence policy accepted");
    let mut alice = build_selfremove_client(b"alice-retire-atomic");

    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_a, created) = alice
        .create_group(CreateGroupRequest {
            name: "retire atomically".into(),
            description: String::new(),
            members: vec![carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![alice.self_id()],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("group creation");
    };
    let welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    let mut welcome = welcomes
        .iter()
        .find(|welcome| {
            matches!(&welcome.envelope, TransportEnvelope::Welcome { recipient }
            if recipient == &MemberId::new(pad32(b"carol-retire-atomic")))
        })
        .cloned()
        .expect("welcome for carol");
    if expiring {
        welcome.timestamp = Timestamp(1_000_000_000);
    }
    let unsealed = unseal_retirement_welcome(&welcome, expiring);
    carol.join_welcome(welcome, unsealed).unwrap();
    carol.drain_events();
    if expiring {
        assert_eq!(
            handle
                .get_group(&group_a)
                .unwrap()
                .local_copy_welcome_created_at,
            Some(Timestamp(1_000_000_000))
        );
        carol.set_deferred_peel_residence_ms(1_000);
    }

    // Two retained rows in group A.
    let rows = [
        opaque_row(b"retire-atomic-0001", &group_a),
        opaque_row(b"retire-atomic-0002", &group_a),
    ];
    for row in &rows {
        assert!(matches!(
            carol.ingest(row.clone()).unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ));
    }
    let row_bytes = handle.get_message(&rows[0].id).unwrap().payload.len();

    // A live group of carol's own, so the shared account budget is observable
    // after group A goes terminal.
    let (group_b, created_b) = carol
        .create_group(CreateGroupRequest {
            name: "carol's own".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, .. } = created_b else {
        panic!("group creation");
    };
    carol.confirm_published(pending).unwrap();
    // Exactly the two group-A rows' worth of account budget.
    carol.set_deferred_peel_limits_for_tests(512, usize::MAX, row_bytes.saturating_mul(2));

    if let DeferredRetirementCase::ExpiredRelease { fail_group_read } = case {
        // Attempt the rows once before residence expiry so they record
        // `last_context_fingerprint` and then take the immediate due-release path.
        assert_eq!(carol.retry_deferred_peels(&group_a).unwrap(), 0);
        clock.advance_ms(1_500);
        let before_group = handle.get_group(&group_a).unwrap();
        let before_mls = handle.group_replay_state_fingerprint(&group_a).unwrap();
        assert!(before_mls.is_some());
        let metadata = handle.list_deferred_message_metadata(&group_a).unwrap();
        assert_eq!(
            metadata
                .iter()
                .map(|row| row.id.clone())
                .collect::<Vec<_>>(),
            vec![rows[0].id.clone(), rows[1].id.clone()],
            "durable insertion order supplies the first released id"
        );
        carol.drain_events();
        if fail_group_read {
            deferred_release_read_fault.arm();
        }
        assert_eq!(carol.retry_deferred_peels(&group_a).unwrap(), 2);
        for row in &rows {
            assert!(matches!(
                handle.get_message(&row.id),
                Err(StorageError::NotFound)
            ));
            assert!(!handle.has_processed_transport_id(&row.id).unwrap());
        }
        assert_eq!(handle.get_group(&group_a).unwrap(), before_group);
        assert_eq!(
            handle.group_replay_state_fingerprint(&group_a).unwrap(),
            before_mls
        );
        let refusals: Vec<_> = carol
            .drain_events()
            .into_iter()
            .filter_map(|event| match event {
                GroupEvent::TransportObjectResourceRefused {
                    group_id,
                    message_id,
                    resource,
                } => Some((group_id, message_id, resource)),
                _ => None,
            })
            .collect();
        let expected = if fail_group_read {
            vec![(
                group_a.clone(),
                rows[0].id.clone(),
                cgka_traits::ingest::InboundResourceLimit::TransportDeferredResidenceBudget,
            )]
        } else {
            Vec::new()
        };
        assert_eq!(
            refusals, expected,
            "only unavailable old-copy evidence keeps the recovery signal"
        );
        let probe = opaque_row(b"released-probe-001", &group_b);
        assert!(
            cgka_traits::message::StoredMessagePayload::raw_transport(probe.clone())
                .encode()
                .unwrap()
                .len()
                <= row_bytes
        );
        assert!(
            matches!(
                carol.ingest(probe).unwrap(),
                IngestOutcome::TransportDeferred { .. }
            ),
            "both release paths return the account bytes"
        );
        assert!(
            matches!(
                carol.ingest(rows[0].clone()).unwrap(),
                IngestOutcome::TransportDeferred { .. }
            ),
            "a released exact id remains eligible for redelivery"
        );
        return;
    }

    if retryable_write_failure {
        let original = handle.get_message(&rows[0].id).unwrap();
        assert!(
            original
                .deferred_peel
                .as_ref()
                .unwrap()
                .last_context_fingerprint
                .is_none()
        );
        let before_group = handle.get_group(&group_a).unwrap();
        let before_mls = handle.group_replay_state_fingerprint(&group_a).unwrap();
        assert!(before_mls.is_some());
        backend_unavailable.store(true, Ordering::SeqCst);
        failed_state_fault.arm_on_state_write(MessageState::Retryable, 1);
        assert!(matches!(carol.retry_deferred_peels(&group_a),
            Err(EngineError::Storage(StorageError::Busy(detail)))
                if detail == "injected message-state write failure"
        ));
        assert_eq!(handle.get_message(&rows[0].id).unwrap(), original);
        assert_eq!(handle.get_group(&group_a).unwrap(), before_group);
        assert_eq!(
            handle.group_replay_state_fingerprint(&group_a).unwrap(),
            before_mls
        );
        assert!(!handle.has_processed_transport_id(&rows[0].id).unwrap());

        // The other group's refusal observes that the failed transition did
        // not return a slot, without reading the engine's private counters.
        backend_unavailable.store(false, Ordering::SeqCst);
        let probe = opaque_row(b"retryable-probe-01", &group_b);
        assert!(
            cgka_traits::message::StoredMessagePayload::raw_transport(probe.clone())
                .encode()
                .unwrap()
                .len()
                <= row_bytes,
            "the capacity probe must fit the one row whose transition is retried"
        );
        assert!(matches!(
            carol.ingest(probe.clone()).unwrap(),
            IngestOutcome::ResourceRefused { .. }
        ));
        failed_state_fault.disarm();
        backend_unavailable.store(true, Ordering::SeqCst);
        assert!(matches!(carol.retry_deferred_peels(&group_a),
            Err(EngineError::Peeler(PeelerError::Backend(detail)))
                if detail == "injected marker peeler unavailable"
        ));
        let mut retryable = original;
        retryable.state = MessageState::Retryable;
        retryable.deferred_peel = None;
        assert_eq!(handle.get_message(&rows[0].id).unwrap(), retryable);
        assert_eq!(
            handle.get_message(&rows[1].id).unwrap().state,
            MessageState::PeelDeferred
        );
        assert_eq!(handle.get_group(&group_a).unwrap(), before_group);
        assert_eq!(
            handle.group_replay_state_fingerprint(&group_a).unwrap(),
            before_mls
        );
        assert!(!handle.has_processed_transport_id(&rows[0].id).unwrap());
        backend_unavailable.store(false, Ordering::SeqCst);
        assert!(
            matches!(
                carol.ingest(probe).unwrap(),
                IngestOutcome::TransportDeferred { .. }
            ),
            "only the committed Retryable transition returns account capacity"
        );
        return;
    }

    // Alice removes carol. The second row's `Failed` write fails mid-retire.
    let removal = match alice
        .send(SendIntent::RemoveMembers {
            group_id: group_a.clone(),
            members: vec![MemberId::new(pad32(b"carol-retire-atomic"))],
        })
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).unwrap();
            TransportMessage {
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: group_a.as_slice().to_vec(),
                },
                ..msg
            }
        }
        other => panic!("expected group evolution, got {other:?}"),
    };
    failed_state_fault.arm_on_write(2);
    // The removing commit may realize the removal on the direct apply or
    // through a convergence pass; drive both so the retirement runs wherever
    // this delivery happens to own it.
    let mut error = carol.ingest(removal).err();
    for _ in 0..4 {
        if error.is_some()
            || carol
                .group_record(&group_a)
                .is_ok_and(|group| group.removed)
        {
            break;
        }
        error = carol.advance_convergence(&group_a).err();
    }
    let error = error.expect("the injected mid-retire write failure must surface");
    assert!(
        format!("{error:?}").contains("injected message-state write failure"),
        "unexpected retire error: {error:?}"
    );

    for row in &rows {
        assert_eq!(
            handle.get_message(&row.id).unwrap().state,
            MessageState::PeelDeferred,
            "a failed retirement must leave every row deferred for the next \
             pass, never a mix the retry cannot see"
        );
    }
    assert!(
        matches!(
            carol
                .ingest(opaque_row(b"budget-probe-0001", &group_b))
                .unwrap(),
            IngestOutcome::ResourceRefused { .. }
        ),
        "nothing was released, so the account budget is still fully charged"
    );

    // The terminal gate retries on the next attempt and completes. A removal a
    // convergence pass realized failed in that pass's apply, which now backs
    // off before its next attempt (mdk#2684), so grant it that attempt now.
    failed_state_fault.disarm();
    carol.retry_failed_convergence_pass(&group_a).unwrap();
    carol.advance_convergence(&group_a).unwrap();
    for row in &rows {
        assert_eq!(
            handle.get_message(&row.id).unwrap().state,
            MessageState::Failed,
            "the retry retires the whole backlog"
        );
    }
    assert!(
        matches!(
            carol
                .ingest(opaque_row(b"budget-probe-0002", &group_b))
                .unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ),
        "the completed retirement released the account bytes"
    );
}

/// A copy that discovers its previously silent eviction must not commit its
/// removed marker until every terminal cleanup write succeeds. Both a queued
/// send and an empty queue must yield exactly one native termination on retry.
#[test]
fn eviction_realization_retries_all_cleanup_before_announcing_termination() {
    for (queued_count, fault_write) in [(1, 1), (1, 2), (0, 1)] {
        let termination_fault = LeaveWriteFault::default();
        let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
        let handle = inner.clone();
        let mut bob = EngineBuilder::new(FaultStorage {
            inner,
            fault: PutGroupFault::default(),
            leave_write_fault: LeaveWriteFault::default(),
            intent_write_fault: LeaveWriteFault::default(),
            failed_state_fault: FailedStateWriteFault::default(),
            release_fault: LeaveWriteFault::default(),
            preparation_delay: PreparationDelay::default(),
            deferred_usage_read_fault: DeferredUsageReadFault::default(),
            retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
            apply_snapshots: ApplySnapshotCounter::default(),
            termination_fault: termination_fault.clone(),
            post_commit_disband_read_fault: LeaveWriteFault::default(),
            deferred_release_read_fault: DeferredReleaseReadFault::default(),
            message_list_fault: LeaveWriteFault::default(),
        })
        .legacy_compatibility_profile()
        .identity(pad32(b"eviction-atomic-bob"))
        .account_identity_proof_signer(proof_signer(b"eviction-atomic-bob"))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
        let mut alice = build_selfremove_client(b"eviction-atomic-alice");
        let bob_kp = bob.fresh_key_package().unwrap();
        let (group_id, created) = alice
            .create_group(CreateGroupRequest {
                name: "atomic eviction".into(),
                description: String::new(),
                members: vec![bob_kp],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::GroupCreated { pending, welcomes } = created else {
            panic!("group creation");
        };
        let mut welcomes = seal_and_bind(&mut alice, &welcomes);
        alice.confirm_published(pending).unwrap();
        join_raw(&mut bob, welcomes.remove(0)).unwrap();
        let SendResult::GroupEvolution { msg, pending, .. } = alice
            .send(SendIntent::RemoveMembers {
                group_id: group_id.clone(),
                members: vec![bob.self_id()],
            })
            .unwrap()
        else {
            panic!("removal commit");
        };
        alice.confirm_published(pending).unwrap();
        bob.ingest(TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        })
        .unwrap();
        bob.converge_stored_openmls_messages_at(&group_id, 1_000_000)
            .unwrap();
        assert!(handle.get_group(&group_id).unwrap().removed);
        bob.drain_events();

        // Reproduce a pre-fix stored copy: MLS proves removal, but its record
        // and queued work have not yet been reconciled.
        let mut record = handle.get_group(&group_id).unwrap();
        record.removed = false;
        record.members = vec![Member {
            id: bob.self_id(),
            credential: bob.self_id().as_slice().to_vec(),
        }];
        handle.put_group(&record).unwrap();
        handle
            .put_leave_request(&LeaveRequest {
                group_id: group_id.clone(),
                requested_at_ms: 1,
                last_proposed_epoch: None,
                blocked: None,
            })
            .unwrap();
        for tag in 0..queued_count {
            handle
                .put_queued_outbound_intent(&QueuedOutboundIntent {
                    id: MessageId::new(vec![tag as u8; 32]),
                    group_id: group_id.clone(),
                    intent: SendIntent::SelfUpdate {
                        group_id: group_id.clone(),
                    },
                    created_at_ms: 1,
                    reissue_attempts: 0,
                })
                .unwrap();
        }
        let input = next_routed_commit(&mut alice, &group_id);
        termination_fault.arm_on_write(fault_write);
        let error = bob.ingest(input.clone()).unwrap_err();
        assert!(format!("{error:?}").contains("injected termination cleanup failure"));
        assert!(
            !handle.get_group(&group_id).unwrap().removed,
            "failed cleanup must not suppress retry"
        );
        assert_eq!(handle.get_group(&group_id).unwrap().members, record.members);
        assert_eq!(
            handle
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .len(),
            queued_count
        );
        assert!(handle.leave_request(&group_id).unwrap().is_some());
        assert!(
            bob.drain_events().is_empty(),
            "failed transaction cannot announce removal"
        );

        bob.ingest(input.clone()).unwrap();
        assert!(handle.get_group(&group_id).unwrap().removed);
        assert!(
            handle
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .is_empty()
        );
        assert!(handle.leave_request(&group_id).unwrap().is_none());
        let events = bob.drain_events();
        assert_eq!(events.iter().filter(|event| matches!(event,
            cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated { group_id: id, voluntary: true }
            if id == &group_id)).count(), 1);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event,
                    cgka_traits::engine::GroupEvent::GroupStateChanged {
                        change: cgka_traits::engine::GroupStateChange::MemberLeft { .. },
                        ..
                    }
                ))
                .count(),
            1
        );
        bob.ingest(input).unwrap();
        assert!(
            bob.drain_events().is_empty(),
            "completed realization stays idempotent"
        );
    }
}

/// Canonical removal and its terminal cleanup commit together, including the pass.
#[test]
fn convergence_membership_cleanup_rolls_back_canonical_apply_on_failure() {
    for (queued_count, fault_write) in [(1, 1), (1, 2), (0, 1)] {
        assert_convergence_membership_fault(queued_count, fault_write, false);
    }
}

#[test]
fn convergence_membership_events_survive_post_commit_disband_read_failure() {
    assert_convergence_membership_fault(1, 0, true);
}

fn assert_convergence_membership_fault(queued_count: usize, fault_write: usize, post_commit: bool) {
    let termination_fault = LeaveWriteFault::default();
    let post_commit_disband_read_fault = LeaveWriteFault::default();
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let handle = inner.clone();
    let mut bob = EngineBuilder::new(FaultStorage {
        inner,
        fault: PutGroupFault::default(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: termination_fault.clone(),
        post_commit_disband_read_fault: post_commit_disband_read_fault.clone(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(b"eviction-atomic-bob"))
    .account_identity_proof_signer(proof_signer(b"eviction-atomic-bob"))
    .feature_registry(selfremove_registry())
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let mut alice = build_selfremove_client(b"eviction-atomic-alice");
    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "atomic eviction".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("group creation");
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    let SendResult::GroupEvolution { msg, pending, .. } = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        })
        .unwrap()
    else {
        panic!("removal commit");
    };
    alice.confirm_published(pending).unwrap();
    bob.ingest(TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg
    })
    .unwrap();
    bob.drain_events();
    let before = handle.get_group(&group_id).unwrap();
    handle
        .put_leave_request(&LeaveRequest {
            group_id: group_id.clone(),
            requested_at_ms: 1,
            last_proposed_epoch: None,
            blocked: None,
        })
        .unwrap();
    for tag in 0..queued_count {
        handle
            .put_queued_outbound_intent(&QueuedOutboundIntent {
                id: MessageId::new(vec![tag as u8; 32]),
                group_id: group_id.clone(),
                intent: SendIntent::SelfUpdate {
                    group_id: group_id.clone(),
                },
                created_at_ms: 1,
                reissue_attempts: 0,
            })
            .unwrap();
    }
    if post_commit {
        post_commit_disband_read_fault.arm_on_write(1);
        let error = bob
            .converge_stored_openmls_messages_at(&group_id, 1_000_000)
            .unwrap_err();
        assert!(format!("{error:?}").contains("injected post-commit disband read failure"));
        assert!(handle.get_group(&group_id).unwrap().removed);
        assert!(
            handle
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .is_empty()
        );
        assert!(handle.leave_request(&group_id).unwrap().is_none());
        let events = bob.drain_events();
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event,
                    cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated { .. }
                ))
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event,
                    cgka_traits::engine::GroupEvent::GroupMemberLeavesRemoved { .. }
                ))
                .count(),
            1
        );
        bob.advance_convergence(&group_id).unwrap();
        assert!(!bob.drain_events().iter().any(|event| matches!(
            event,
            cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated { .. }
                | cgka_traits::engine::GroupEvent::GroupMemberLeavesRemoved { .. }
        )));
        return;
    }
    termination_fault.arm_on_write(fault_write);
    let error = bob
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap_err();
    assert!(format!("{error:?}").contains("injected termination cleanup failure"));
    assert_eq!(handle.get_group(&group_id).unwrap(), before);
    assert_eq!(bob.epoch(&group_id).unwrap(), before.epoch);
    assert_eq!(
        handle
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .len(),
        queued_count
    );
    assert!(handle.leave_request(&group_id).unwrap().is_some());
    assert!(
        !handle
            .convergence_pass(&group_id)
            .unwrap()
            .unwrap()
            .fairness_slot_available
    );
    assert!(bob.drain_events().is_empty());
    bob.converge_stored_openmls_messages_at(&group_id, 2_000_000)
        .unwrap();
    assert!(handle.get_group(&group_id).unwrap().removed);
    assert!(
        handle
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty()
    );
    assert!(handle.leave_request(&group_id).unwrap().is_none());
    let events = bob.drain_events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event,
            cgka_traits::engine::GroupEvent::LocalGroupCopyTerminated { group_id: id, .. }
            if id == &group_id))
            .count(),
        1
    );
}

/// A terminal cleanup fault cannot erase activity from earlier canonical commits.
#[test]
fn disband_cleanup_failure_preserves_earlier_canonical_activity_once() {
    use cgka_engine::ManualConvergenceClock;
    use cgka_traits::engine::{GroupEvent, GroupStateChange};
    use cgka_traits::group::ProtocolProfile;

    let clock = ManualConvergenceClock::new(0, 10_000);
    let mut alice = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .identity(pad32(b"alice-disband-cleanup"))
        .account_identity_proof_signer(proof_signer(b"alice-disband-cleanup"))
        .protocol_profile(ProtocolProfile::Current)
        .convergence_clock(Arc::new(clock.clone()))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let termination_fault = LeaveWriteFault::default();
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let handle = inner.clone();
    let mut bob = EngineBuilder::new(FaultStorage {
        inner,
        fault: PutGroupFault::default(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: termination_fault.clone(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .identity(pad32(b"bob-disband-cleanup"))
    .account_identity_proof_signer(proof_signer(b"bob-disband-cleanup"))
    .protocol_profile(ProtocolProfile::Current)
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "before rename".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("current-profile founding group");
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    bob.drain_events();
    let joined = handle.committed_roster(&group_id).unwrap().unwrap();
    assert_eq!(joined.members.ids().len(), 2);
    let SendResult::GroupEvolution {
        msg: mut rename,
        pending,
        ..
    } = alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("committed before disband".into()),
            description: None,
        })
        .unwrap()
    else {
        panic!("rename commit");
    };
    alice.confirm_published(pending).unwrap();
    alice
        .send(SendIntent::Disband {
            group_id: group_id.clone(),
        })
        .unwrap();
    let mut prepared = None;
    for _ in 0..8 {
        let sends = alice.advance_convergence(&group_id).unwrap();
        if let [SendResult::GroupEvolution { msg, pending, .. }] = sends.as_slice() {
            prepared = Some((msg.clone(), *pending));
            break;
        }
        assert!(sends.is_empty());
        clock.advance_ms(1_000);
    }
    let (mut disband, pending) = prepared.expect("scheduled disband");
    alice.confirm_published(pending).unwrap();
    for message in [&mut rename, &mut disband] {
        message.envelope = TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        };
    }
    let rename_id = content_hex(&rename);
    bob.buffer_openmls_convergence_message_at(&group_id, disband, 1_000)
        .unwrap();
    bob.buffer_openmls_convergence_message_at(&group_id, rename, 1_000)
        .unwrap();
    // clear_leave_request runs after writing the terminal tombstone and group
    // record, but all terminal cleanup rolls back together on this fault.
    termination_fault.arm_on_write(1);
    let error = bob
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap_err();
    assert!(format!("{error:?}").contains("injected termination cleanup failure"));
    assert!(handle.disband_tombstone(&group_id).unwrap().is_none());
    assert!(handle.get_group(&group_id).unwrap().disbanded.is_none());
    // The apply committed before the settle failed: the roster holds the
    // members the disband ended, as the disbander's own confirmation keeps
    // them, never the committer alone.
    assert_eq!(
        handle.committed_roster(&group_id).unwrap().as_ref(),
        Some(&joined)
    );
    let prefix = bob.drain_events();
    let activity: Vec<_> = prefix
        .iter()
        .filter_map(|event| match event {
            GroupEvent::GroupStateChanged {
                change,
                actor,
                origin_commit_id,
                ..
            } => Some((change, actor, origin_commit_id)),
            _ => None,
        })
        .collect();
    assert_eq!(
        activity.len(),
        1,
        "only the committed rename may be announced"
    );
    assert!(
        matches!(activity[0].0, GroupStateChange::GroupRenamed { name, .. }
        if name == "committed before disband")
    );
    assert_eq!(activity[0].1.as_ref(), Some(&alice.self_id()));
    assert_eq!(
        activity[0].2.as_ref().map(|id| hex::encode(id.as_slice())),
        Some(rename_id),
    );
    bob.converge_stored_openmls_messages_at(&group_id, 2_000_000)
        .unwrap();
    // The completed pass has to reopen and cross its own collection cutoff.
    bob.converge_stored_openmls_messages_at(&group_id, 3_000_000)
        .unwrap();
    assert!(handle.disband_tombstone(&group_id).unwrap().is_some());
    assert_eq!(
        handle.committed_roster(&group_id).unwrap().as_ref(),
        Some(&joined)
    );
    let suffix = bob.drain_events();
    let changes: Vec<_> = suffix
        .iter()
        .filter_map(|event| match event {
            GroupEvent::GroupStateChanged { change, .. } => Some(change),
            _ => None,
        })
        .collect();
    assert!(matches!(&changes[..], [GroupStateChange::GroupDisbanded]));
    bob.advance_convergence(&group_id).unwrap();
    assert!(
        !bob.drain_events()
            .iter()
            .any(|event| matches!(event, GroupEvent::GroupStateChanged { .. }))
    );
}

/// The final joined-anchor write shares the native join's consumed keys,
/// disposition, dedup, application output and maintenance transaction.
#[test]
fn late_welcome_anchor_failure_restores_complete_join_across_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("late-welcome-anchor.sqlite");
    let key = storage_sqlite::SqlCipherKey::raw([0x97; 32]);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let build = |identity: &[u8], storage| {
        EngineBuilder::new(storage)
            .identity(pad32(identity))
            .account_identity_proof_signer(proof_signer(identity))
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap()
    };
    let mut alice = build(
        b"late-anchor-alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    );
    let mut bob = build(b"late-anchor-bob", storage.clone());
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "late anchor join".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected Current founding")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    let welcome = welcomes.remove(0);
    let read_rows = || {
        let observer = rusqlite::Connection::open(&database).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &observer,
            &key,
            storage_sqlite::SqlCipherHardening::live_cache(),
        )
        .unwrap();
        let tables = observer.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap()
            .query_map([], |row| row.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
        tables
            .into_iter()
            .map(|table| {
                let mut statement = observer
                    .prepare(&format!("SELECT * FROM \"{table}\""))
                    .unwrap();
                let columns = statement.column_count();
                let mut rows = statement
                    .query_map([], |row| {
                        (0..columns)
                            .map(|column| row.get::<_, rusqlite::types::Value>(column))
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                rows.sort_by_cached_key(|row| format!("{row:?}"));
                (table, rows)
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let before = read_rows();
    let observer = rusqlite::Connection::open(&database).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &observer,
        &key,
        storage_sqlite::SqlCipherHardening::live_cache(),
    )
    .unwrap();
    observer
        .execute_batch(
            "CREATE TRIGGER fail_joined_anchor BEFORE INSERT ON cgka_group_snapshots
         WHEN NEW.name = 'openmls-retained-anchor-1'
          AND EXISTS(SELECT 1 FROM cgka_groups WHERE id = NEW.group_id AND epoch = 1)
          AND EXISTS(SELECT 1 FROM cgka_messages WHERE group_id = NEW.group_id AND state = 2)
          AND EXISTS(SELECT 1 FROM cgka_ingress_dedup)
          AND EXISTS(SELECT 1 FROM pending_application_events WHERE group_id = NEW.group_id)
         BEGIN SELECT RAISE(ABORT, 'late-welcome-anchor-fault'); END;",
        )
        .unwrap();
    let failed = join_raw(&mut bob, welcome.clone());
    assert!(
        matches!(&failed, Err(EngineError::Storage(StorageError::Backend(detail))) if detail.contains("late-welcome-anchor-fault")),
        "final joined-anchor write must be the failing step: {failed:?}"
    );
    assert_eq!(
        read_rows(),
        before,
        "late anchor failure left a partial native join"
    );
    assert!(bob.live_group_ids().unwrap().is_empty());
    assert!(bob.drain_events().is_empty());
    assert!(!storage.has_ingress_dedup_marker(&welcome.id).unwrap());
    assert!(
        storage
            .list_pending_application_events()
            .unwrap()
            .is_empty()
    );
    drop(bob);
    drop(observer);
    storage.close().unwrap();
    drop(storage);
    assert_eq!(
        read_rows(),
        before,
        "failed join changed after encrypted reopen"
    );
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let observer = rusqlite::Connection::open(&database).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &observer,
        &key,
        storage_sqlite::SqlCipherHardening::live_cache(),
    )
    .unwrap();
    observer
        .execute_batch("DROP TRIGGER fail_joined_anchor")
        .unwrap();
    let mut reopened = build(b"late-anchor-bob", storage.clone());
    assert_eq!(join_raw(&mut reopened, welcome.clone()).unwrap(), group_id);
    assert_eq!(
        reopened.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap()
    );
    assert_eq!(reopened.members(&group_id).unwrap().len(), 2);
    assert_eq!(
        storage.get_message(&welcome.id).unwrap().state,
        MessageState::Processed
    );
    assert!(storage.has_ingress_dedup_marker(&welcome.id).unwrap());
    assert_eq!(reopened.drain_events().iter().filter(|event| matches!(event, GroupEvent::GroupJoined {group_id: joined, via_welcome, ..} if joined == &group_id && via_welcome == &welcome.id)).count(),1);
    assert_eq!(storage.list_pending_application_events().unwrap().iter().filter(|event| matches!(event, GroupEvent::GroupJoined {group_id: joined, via_welcome, ..} if joined == &group_id && via_welcome == &welcome.id)).count(),1);
    drop(reopened);
    drop(observer);
    storage.close().unwrap();
    drop(storage);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut restarted = build(b"late-anchor-bob", storage.clone());
    restarted.hydrate_all_stored_groups().unwrap();
    assert_eq!(restarted.live_group_ids().unwrap(), vec![group_id.clone()]);
    assert_eq!(
        restarted.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap()
    );
    assert_eq!(storage.list_pending_application_events().unwrap().len(), 1);
    assert!(matches!(
        join_raw(&mut restarted, welcome),
        Err(EngineError::WelcomeAlreadyProcessed)
    ));
}

/// Ordinary Invite has no native-recovery descriptor to compensate its
/// unreturned Commit and Welcomes. A late projection fault must leave no
/// publication work owned by a handle the caller never received (mdk#3071).
#[test]
fn ordinary_invite_late_projection_failure_rewinds_staged_artifacts() {
    late_member_projection_failure(true);
}

#[test]
fn ordinary_removal_late_projection_failure_rewinds_sent_artifacts() {
    late_member_projection_failure(false);
}

fn late_member_projection_failure(invite: bool) {
    use storage_sqlite::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};

    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("ordinary-invite-rollback.sqlite");
    let key = SqlCipherKey::raw([0x71; 32]);
    let open_observer = || {
        let connection = rusqlite::Connection::open(&database).unwrap();
        open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
        connection
    };
    let build = |identity: &[u8], storage| {
        EngineBuilder::new(storage)
            .identity(pad32(identity))
            .account_identity_proof_signer(proof_signer(identity))
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap()
    };
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut alice = build(b"ordinary-invite-rollback-alice", storage.clone());
    let mut bob = build(
        b"ordinary-invite-rollback-bob",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    );
    let mut carol = invite.then(|| {
        build(
            b"ordinary-invite-rollback-carol",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
        )
    });
    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "ordinary invite rollback".into(),
            description: String::new(),
            members: if invite {
                vec![]
            } else {
                vec![bob.fresh_key_package().unwrap()]
            },
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = result else {
        panic!("Current founding result")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    if !invite {
        join_raw(&mut bob, welcomes.remove(0)).unwrap();
    }
    let intent = if invite {
        SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![
                bob.fresh_key_package().unwrap(),
                carol.as_mut().unwrap().fresh_key_package().unwrap(),
            ],
            initial_admins: vec![],
        }
    } else {
        SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        }
    };
    let record_before = storage.get_group(&group_id).unwrap();
    let outstanding_before = alice.outstanding_sent_welcomes().unwrap();
    let messages_before = storage.list_messages(&group_id, EpochId(0)).unwrap();
    if invite {
        assert!(messages_before.is_empty());
    }
    let observer = open_observer();
    let mls_rows = |connection: &rusqlite::Connection| {
        connection
            .prepare("SELECT storage_key, value FROM openmls_values ORDER BY storage_key")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let mls_before = mls_rows(&observer);
    alice.drain_events();
    observer
        .execute_batch(&format!(
            "CREATE TRIGGER fail_ordinary_invite_projection BEFORE UPDATE ON cgka_groups
         WHEN NEW.id = X'{}' AND NEW.record != OLD.record
          AND (SELECT COUNT(*) FROM cgka_messages WHERE group_id = NEW.id) = {}
         BEGIN SELECT RAISE(ABORT, 'ordinary-invite-projection-fault'); END;",
            hex::encode(group_id.as_slice()),
            messages_before.len() + if invite { 4 } else { 2 },
        ))
        .unwrap();
    let failed = alice.send(intent.clone());
    assert!(
        matches!(&failed, Err(EngineError::Storage(StorageError::Backend(detail)))
            if detail.contains("ordinary-invite-projection-fault")),
        "the group projection must fail after every staged artifact: {failed:?}"
    );
    assert_eq!(storage.get_group(&group_id).unwrap(), record_before);
    assert_eq!(alice.epoch(&group_id).unwrap(), record_before.epoch);
    assert!(alice.drain_events().is_empty());
    assert!(
        mls_rows(&observer) == mls_before,
        "failed staging changed the live MLS state"
    );
    assert!(
        storage.list_messages(&group_id, EpochId(0)).unwrap() == messages_before,
        "failed ordinary member staging left unowned Commit, marker or Welcome artifacts"
    );
    assert_eq!(
        alice.outstanding_sent_welcomes().unwrap(),
        outstanding_before
    );

    drop(alice);
    drop(observer);
    storage.close().unwrap();
    drop(storage);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let observer = open_observer();
    assert!(mls_rows(&observer) == mls_before);
    assert_eq!(storage.get_group(&group_id).unwrap(), record_before);
    assert!(storage.list_messages(&group_id, EpochId(0)).unwrap() == messages_before);
    observer
        .execute_batch("DROP TRIGGER fail_ordinary_invite_projection")
        .unwrap();
    let mut alice = build(b"ordinary-invite-rollback-alice", storage);
    alice.hydrate_all_stored_groups().unwrap();
    let retry = alice.send(intent).unwrap();
    let SendResult::GroupEvolution {
        pending,
        welcomes,
        msg,
    } = retry
    else {
        panic!("retry must acquire a publication handle: {retry:?}")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    assert_eq!(welcomes.len(), if invite { 2 } else { 0 });
    alice.confirm_published(pending).unwrap();
    if invite {
        assert_eq!(join_raw(&mut bob, welcomes.remove(0)).unwrap(), group_id);
        assert_eq!(
            join_raw(carol.as_mut().unwrap(), welcomes.remove(0)).unwrap(),
            group_id
        );
    } else {
        let routed = TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        };
        assert!(matches!(
            bob.ingest(routed).unwrap(),
            IngestOutcome::Buffered { .. }
        ));
        bob.converge_stored_openmls_messages_at(&group_id, 1_000_000)
            .unwrap();
        assert!(bob.group_record(&group_id).unwrap().removed);
    }
    assert_eq!(
        alice.epoch(&group_id).unwrap(),
        EpochId(record_before.epoch.0 + 1)
    );
    assert_eq!(
        alice.members(&group_id).unwrap().len(),
        if invite { 3 } else { 1 }
    );
}

/// Backend failure while materializing an authentic branch must retain that
/// branch, rather than use the Replay verdict for invalid peer input (mdk#3081).
#[test]
fn native_replay_storage_failure_retains_the_authenticated_commit_for_retry() {
    use cgka_engine::{ConvergenceClock, ManualConvergenceClock};
    use cgka_traits::message::StoredMessagePayload;
    use storage_sqlite::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};

    let directory = tempfile::tempdir().unwrap();
    let database = directory
        .path()
        .join("native-replay-storage-failure.sqlite");
    let key = SqlCipherKey::raw([0x81; 32]);
    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let build = |identity: &[u8], storage| {
        EngineBuilder::new(storage)
            .identity(pad32(identity))
            .account_identity_proof_signer(proof_signer(identity))
            .feature_registry(selfremove_registry())
            .peeler(Box::new(MockPeeler))
            .convergence_clock(Arc::new(clock.clone()))
            .build()
            .unwrap()
    };
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut carol = build(b"native-replay-carol", storage.clone());
    let mut alice = build(
        b"native-replay-alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    );
    let mut bob = build(
        b"native-replay-bob",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    );
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "native replay backend".into(),
            description: String::new(),
            members: vec![carol.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("current founding result")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut carol, welcomes.remove(0)).unwrap();
    let added = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob.fresh_key_package().unwrap()],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupEvolution {
        msg: commit,
        pending,
        welcomes,
    } = added
    else {
        panic!("actual peer invite")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    let commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    let content_id = MessageId::new(hex::decode(content_hex(&commit)).unwrap());
    let open_observer = || {
        let connection = rusqlite::Connection::open(&database).unwrap();
        open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
        connection
    };
    let observer = open_observer();
    let original_context: Vec<u8> = observer
        .query_row(
            "SELECT value FROM openmls_values WHERE CAST(label AS TEXT) = 'GroupContext'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    // Public context rows use the current binary storage encoding. Compare
    // exact baseline bytes so restoration of epoch 1 remains fault-free.
    observer
        .execute_batch(&format!(
            "CREATE TRIGGER fail_native_replay_context BEFORE INSERT ON openmls_values
         WHEN CAST(NEW.label AS TEXT) = 'GroupContext' AND NEW.value <> X'{}'
         BEGIN SELECT RAISE(ABORT, 'native-replay-context-fault'); END;",
            hex::encode(original_context)
        ))
        .unwrap();
    // Speculative probes execute inside the in-memory COW overlay and must not
    // touch SQLite's `openmls_values` table (leaving the trigger unfired); the
    // real committing convergence pass below writes `GroupContext` and must
    // hit the fault and retain the authenticated commit for retry.
    let direct_probe = cgka_engine::openmls_projection::replay_openmls_messages(
        &storage,
        &group_id,
        std::slice::from_ref(&commit),
    );
    assert!(
        direct_probe.is_ok(),
        "read-only COW probe must not write openmls_values: {direct_probe:?}"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(1));
    assert!(matches!(
        carol.ingest(commit.clone()).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    let retained = storage.get_message(&content_id).unwrap();
    assert_eq!(retained.state, MessageState::Created);
    assert_eq!(
        StoredMessagePayload::decode(&retained.payload)
            .unwrap()
            .as_openmls_wire()
            .unwrap()
            .payload,
        commit.payload
    );
    carol.drain_events();
    clock.advance_ms(10_000);
    let failed = carol.converge_stored_openmls_messages_at(&group_id, clock.now().monotonic_ms);
    assert!(
        matches!(&failed, Err(OpenMlsProjectionError::Storage(detail)) if detail.starts_with("merge_staged_commit:") && detail.contains("native-replay-context-fault")),
        "native storage failure must reach the caller without rejecting the real branch: {failed:?}"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(1));
    assert_eq!(storage.get_message(&content_id).unwrap(), retained);
    assert!(carol.drain_events().is_empty());
    let pass = storage.convergence_pass(&group_id).unwrap().unwrap();
    assert_eq!(
        pass.retry.as_ref().unwrap().failed_step,
        cgka_traits::ConvergencePassStep::Apply
    );
    assert_eq!(pass.retry.as_ref().unwrap().failed_attempts, 1);

    drop(carol);
    drop(observer);
    storage.close().unwrap();
    drop(storage);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    assert_eq!(storage.get_message(&content_id).unwrap(), retained);
    assert_eq!(storage.get_group(&group_id).unwrap().epoch, EpochId(1));
    let observer = open_observer();
    observer
        .execute_batch("DROP TRIGGER fail_native_replay_context")
        .unwrap();
    let mut carol = build(b"native-replay-carol", storage.clone());
    carol.hydrate_all_stored_groups().unwrap();
    clock.advance_ms(10_000);
    carol
        .converge_stored_openmls_messages_at(&group_id, clock.now().monotonic_ms)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    assert_eq!(carol.members(&group_id).unwrap().len(), 3);
    assert_eq!(
        storage.get_message(&content_id).unwrap().state,
        MessageState::Processed
    );
    let application = send_chat(
        &mut alice,
        &group_id,
        "after native replay storage recovery",
    );
    assert!(matches!(
        carol.ingest(application).unwrap(),
        IngestOutcome::Processed
    ));
}

/// Real native proposal persistence is infrastructure, not a verdict on its
/// authenticated sender or the peer commit replaying that source epoch.
#[test]
fn native_proposal_store_failure_retains_the_authenticated_branch_for_retry() {
    use cgka_engine::{ConvergenceClock, ManualConvergenceClock};
    use storage_sqlite::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};

    let directory = tempfile::tempdir().unwrap();
    let database = directory
        .path()
        .join("native-proposal-storage-failure.sqlite");
    let key = SqlCipherKey::raw([0x82; 32]);
    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let build = |identity: &[u8], storage| {
        EngineBuilder::new(storage)
            .identity(pad32(identity))
            .account_identity_proof_signer(proof_signer(identity))
            .feature_registry(selfremove_registry())
            .peeler(Box::new(MockPeeler))
            .convergence_clock(Arc::new(clock.clone()))
            .build()
            .unwrap()
    };
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut carol = build(b"native-proposal-carol", storage.clone());
    let mut alice = build(
        b"native-proposal-alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    );
    let mut bob = build(
        b"native-proposal-bob",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    );
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "native proposal storage".into(),
            description: String::new(),
            members: vec![carol.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("current founding result")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut carol, welcomes.remove(0)).unwrap();
    let SendResult::GroupEvolution {
        msg: add_commit,
        pending,
        welcomes,
    } = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob.fresh_key_package().unwrap()],
            initial_admins: vec![],
        })
        .unwrap()
    else {
        panic!("real peer invite")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    let add_commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..add_commit
    };
    carol.ingest(add_commit).unwrap();
    clock.advance_ms(10_000);
    carol
        .converge_stored_openmls_messages_at(&group_id, clock.now().monotonic_ms)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    let SendResult::Proposal { msg: proposal } = bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("actual SelfRemove proposal")
    };
    let proposal = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..proposal
    };
    assert!(matches!(
        carol.ingest(proposal.clone()).unwrap(),
        IngestOutcome::Processed
    ));
    let proposal_id = MessageId::new(hex::decode(content_hex(&proposal)).unwrap());
    let retained_proposal = storage.get_message(&proposal_id).unwrap();
    // Alice ingests Bob's SelfRemove proposal and commits it by reference so
    // Carol's committing Apply pass must call `store_pending_proposal` before
    // processing Alice's commit.
    assert!(matches!(
        alice.ingest(proposal.clone()).unwrap(),
        IngestOutcome::Processed
    ));
    clock.advance_ms(10_000);
    let _ = alice.advance_convergence(&group_id).unwrap();
    let mut publications = alice.drain_auto_publish();
    assert_eq!(publications.len(), 1, "expected SelfRemove auto-commit");
    let publication = publications.remove(0);
    alice.confirm_published(publication.pending).unwrap();
    let commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..publication.msg
    };
    let content_id = MessageId::new(hex::decode(content_hex(&commit)).unwrap());
    let observer = rusqlite::Connection::open(&database).unwrap();
    open_hardened_sqlcipher(&observer, &key, SqlCipherHardening::live_cache()).unwrap();
    let native_rows = |connection: &rusqlite::Connection| {
        let mut query = connection
            .prepare("SELECT * FROM openmls_values ORDER BY provider_version, storage_key")
            .unwrap();
        let columns = query.column_count();
        query
            .query_map([], |row| {
                (0..columns)
                    .map(|column| row.get::<_, rusqlite::types::Value>(column))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let native_before = native_rows(&observer);
    observer.execute_batch("CREATE TRIGGER fail_native_proposal_store BEFORE INSERT ON openmls_values WHEN CAST(NEW.label AS TEXT) = 'QueuedProposal' BEGIN SELECT RAISE(ABORT, 'native-proposal-store-fault'); END;").unwrap();
    // Speculative probes run in the in-memory COW overlay without writing to
    // SQLite's `openmls_values`; the real committing convergence pass below
    // writes `QueuedProposal` and must hit the fault and retain the branch.
    let direct = cgka_engine::openmls_projection::replay_openmls_messages(
        &storage,
        &group_id,
        &[proposal.clone(), commit.clone()],
    );
    assert!(
        direct.is_ok(),
        "read-only COW proposal probe must not write openmls_values: {direct:?}"
    );
    assert_eq!(
        native_rows(&observer),
        native_before,
        "native proposal probe failed to restore all columns"
    );
    assert!(matches!(
        carol.ingest(commit.clone()).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    let retained_commit = storage.get_message(&content_id).unwrap();
    assert_eq!(retained_commit.state, MessageState::Created);
    carol.drain_events();
    clock.advance_ms(10_000);
    let failure = carol.converge_stored_openmls_messages_at(&group_id, clock.now().monotonic_ms);
    assert!(
        matches!(&failure, Err(OpenMlsProjectionError::Storage(detail)) if detail.starts_with("store_pending_proposal:") && detail.contains("native-proposal-store-fault")),
        "native proposal storage failure must retain the real branch: {failure:?}"
    );
    assert_eq!(native_rows(&observer), native_before);
    assert_eq!(storage.get_message(&content_id).unwrap(), retained_commit);
    assert_eq!(
        storage.get_message(&proposal_id).unwrap(),
        retained_proposal
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    assert!(carol.drain_events().is_empty());
    let pass = storage.convergence_pass(&group_id).unwrap().unwrap();
    assert_eq!(
        pass.retry.as_ref().unwrap().failed_step,
        cgka_traits::ConvergencePassStep::Apply
    );
    assert_eq!(pass.retry.as_ref().unwrap().failed_attempts, 1);
    drop(carol);
    drop(observer);
    storage.close().unwrap();
    drop(storage);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    assert_eq!(storage.get_message(&content_id).unwrap(), retained_commit);
    assert_eq!(
        storage.get_message(&proposal_id).unwrap(),
        retained_proposal
    );
    let observer = rusqlite::Connection::open(&database).unwrap();
    open_hardened_sqlcipher(&observer, &key, SqlCipherHardening::live_cache()).unwrap();
    assert_eq!(native_rows(&observer), native_before);
    observer
        .execute_batch("DROP TRIGGER fail_native_proposal_store")
        .unwrap();
    let mut carol = build(b"native-proposal-carol", storage.clone());
    carol.hydrate_all_stored_groups().unwrap();
    clock.advance_ms(10_000);
    carol
        .converge_stored_openmls_messages_at(&group_id, clock.now().monotonic_ms)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(3));
    assert_eq!(
        storage.get_message(&content_id).unwrap().state,
        MessageState::Processed
    );
    let application = send_chat(&mut alice, &group_id, "after native proposal retry");
    assert!(matches!(
        carol.ingest(application).unwrap(),
        IngestOutcome::Processed
    ));
}

/// Native private-message persistence must preserve its infrastructure error
/// class, retained bytes, and actual application delivery after retry.
#[test]
fn native_private_message_storage_failure_retains_the_authenticated_branch_for_retry() {
    use cgka_engine::{ConvergenceClock, ManualConvergenceClock};
    use cgka_traits::message::StoredMessagePayload;
    use storage_sqlite::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};

    let directory = tempfile::tempdir().unwrap();
    let database = directory
        .path()
        .join("native-private-storage-failure.sqlite");
    let key = SqlCipherKey::raw([0x83; 32]);
    let clock = ManualConvergenceClock::new(1_000_000, 1_700_000_000_000);
    let build = |identity: &[u8], storage| {
        EngineBuilder::new(storage)
            .identity(pad32(identity))
            .account_identity_proof_signer(proof_signer(identity))
            .feature_registry(selfremove_registry())
            .peeler(Box::new(MockPeeler))
            .convergence_clock(Arc::new(clock.clone()))
            .build()
            .unwrap()
    };
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut carol = build(b"native-private-carol", storage.clone());
    let mut alice = build(
        b"native-private-alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    );
    let mut bob = build(
        b"native-private-bob",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    );
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "native replay backend".into(),
            description: String::new(),
            members: vec![carol.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("current founding result")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut carol, welcomes.remove(0)).unwrap();
    let added = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob.fresh_key_package().unwrap()],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupEvolution {
        msg: commit,
        pending,
        welcomes,
    } = added
    else {
        panic!("actual peer invite")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    let expected_private_payload = cgka_traits::app_event::MarmotAppEvent::new(
        hex::encode(alice.self_id().as_slice()),
        1_700_000_000,
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "private ratchet replay",
    )
    .encode()
    .unwrap();
    let private_application = send_chat(&mut alice, &group_id, "private ratchet replay");
    let application_id = MessageId::new(hex::decode(content_hex(&private_application)).unwrap());
    let commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    let content_id = MessageId::new(hex::decode(content_hex(&commit)).unwrap());
    let open_observer = || {
        let connection = rusqlite::Connection::open(&database).unwrap();
        open_hardened_sqlcipher(&connection, &key, SqlCipherHardening::live_cache()).unwrap();
        connection
    };
    let observer = open_observer();
    let native_rows = |connection: &rusqlite::Connection| {
        let mut query = connection
            .prepare("SELECT * FROM openmls_values ORDER BY provider_version, storage_key")
            .unwrap();
        let columns = query.column_count();
        query
            .query_map([], |row| {
                (0..columns)
                    .map(|column| row.get::<_, rusqlite::types::Value>(column))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let native_before = native_rows(&observer);
    assert!(matches!(
        carol.ingest(commit.clone()).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    assert!(matches!(
        carol.ingest(private_application.clone()).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    let retained_application = storage.get_message(&application_id).unwrap();
    let pending_before = storage.list_pending_application_events().unwrap();
    let original_epoch_key: Vec<u8> = observer
        .query_row(
            "SELECT storage_key FROM openmls_values WHERE CAST(label AS TEXT) = 'EpochKeyPairs'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    // Merge persists MessageSecrets before installing the next epoch key row.
    // Fail only the later private-message ratchet write, after that real handoff;
    // restoring the original epoch-key row remains fault-free.
    observer
        .execute_batch(&format!(
            "CREATE TRIGGER fail_native_private_secrets BEFORE INSERT ON openmls_values
         WHEN CAST(NEW.label AS TEXT) = 'MessageSecrets' AND EXISTS (SELECT 1 FROM openmls_values WHERE CAST(label AS TEXT) = 'EpochKeyPairs' AND storage_key <> X'{}')
         BEGIN SELECT RAISE(ABORT, 'native-private-secrets-fault'); END;",
            hex::encode(original_epoch_key)
        ))
        .unwrap();
    // Speculative probes run in the in-memory COW overlay without writing to
    // SQLite's `openmls_values`; the real committing convergence pass below
    // writes `MessageSecrets` and must hit the fault and retain the branch.
    let direct_probe = cgka_engine::openmls_projection::replay_openmls_messages(
        &storage,
        &group_id,
        &[commit.clone(), private_application.clone()],
    );
    assert!(
        direct_probe.is_ok(),
        "read-only COW private-message probe must not write openmls_values: {direct_probe:?}"
    );
    assert_eq!(native_rows(&observer), native_before);
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(1));
    let retained = storage.get_message(&content_id).unwrap();
    assert_eq!(retained.state, MessageState::Created);
    assert_eq!(
        StoredMessagePayload::decode(&retained.payload)
            .unwrap()
            .as_openmls_wire()
            .unwrap()
            .payload,
        commit.payload
    );
    carol.drain_events();
    clock.advance_ms(10_000);
    let failed = carol.converge_stored_openmls_messages_at(&group_id, clock.now().monotonic_ms);
    assert!(
        matches!(&failed, Err(OpenMlsProjectionError::Storage(detail)) if detail.starts_with("process_message") && detail.contains("native-private-secrets-fault")),
        "native storage failure must reach the caller without rejecting the real branch: {failed:?}"
    );
    assert_eq!(native_rows(&observer), native_before);
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(1));
    assert_eq!(storage.get_message(&content_id).unwrap(), retained);
    assert_eq!(
        storage.get_message(&application_id).unwrap(),
        retained_application
    );
    assert!(carol.drain_events().is_empty());
    assert_eq!(
        storage.list_pending_application_events().unwrap(),
        pending_before
    );
    let pass = storage.convergence_pass(&group_id).unwrap().unwrap();
    assert_eq!(
        pass.retry.as_ref().unwrap().failed_step,
        cgka_traits::ConvergencePassStep::Apply
    );
    assert_eq!(pass.retry.as_ref().unwrap().failed_attempts, 1);

    drop(carol);
    drop(observer);
    storage.close().unwrap();
    drop(storage);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    assert_eq!(storage.get_message(&content_id).unwrap(), retained);
    assert_eq!(
        storage.get_message(&application_id).unwrap(),
        retained_application
    );
    assert_eq!(storage.get_group(&group_id).unwrap().epoch, EpochId(1));
    assert_eq!(
        storage.list_pending_application_events().unwrap(),
        pending_before
    );
    let observer = open_observer();
    assert_eq!(native_rows(&observer), native_before);
    observer
        .execute_batch("DROP TRIGGER fail_native_private_secrets")
        .unwrap();
    let mut carol = build(b"native-private-carol", storage.clone());
    carol.hydrate_all_stored_groups().unwrap();
    clock.advance_ms(10_000);
    carol
        .converge_stored_openmls_messages_at(&group_id, clock.now().monotonic_ms)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    assert_eq!(
        storage.get_message(&application_id).unwrap().state,
        MessageState::Processed
    );
    assert_eq!(carol.members(&group_id).unwrap().len(), 3);
    assert_eq!(
        storage.get_message(&content_id).unwrap().state,
        MessageState::Processed
    );
    let events = carol.drain_events();
    let pending_outputs = storage.list_pending_application_events().unwrap();
    for observed in [&events, &pending_outputs] {
        let delivered: Vec<_> = observed
            .iter()
            .filter(|event| {
                matches!(event,
                    GroupEvent::MessageReceived { message_id, .. } if message_id == &application_id
                )
            })
            .collect();
        assert_eq!(
            delivered.len(),
            1,
            "the retained private application must recover once"
        );
        let GroupEvent::MessageReceived {
            group_id: id,
            sender,
            payload,
            ..
        } = delivered[0]
        else {
            unreachable!()
        };
        assert_eq!(id, &group_id);
        assert_eq!(sender, &alice.self_id());
        assert_eq!(payload, &expected_private_payload);
    }
    assert!(matches!(
        carol.ingest(private_application).unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    ));
    assert!(carol.drain_events().is_empty());
    assert_eq!(
        storage.list_pending_application_events().unwrap(),
        pending_outputs
    );
    let application = send_chat(
        &mut alice,
        &group_id,
        "after native replay storage recovery",
    );
    assert!(matches!(
        carol.ingest(application).unwrap(),
        IngestOutcome::Processed
    ));
}

/// A blocked leave (mdk#3014) survives storage faults on both of its steps.
/// When the re-drive's write of the blocked marker fails, the group still
/// owes a wake, so the next drain records it rather than leaving the host
/// without its Cancel. A Cancel whose read fails changes nothing: the
/// request and its marker stay, and the same Cancel succeeds once storage
/// recovers.
#[test]
fn a_blocked_leave_retries_its_marker_and_cancel_after_storage_faults() {
    use cgka_traits::group::ProtocolProfile;
    use cgka_traits::storage::LeaveBlockReason;

    let leave_write_fault = LeaveWriteFault::default();
    let message_list_fault = LeaveWriteFault::default();
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine = EngineBuilder::new(FaultStorage {
        inner: storage.clone(),
        fault: PutGroupFault::default(),
        leave_write_fault: leave_write_fault.clone(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: LeaveWriteFault::default(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: message_list_fault.clone(),
    })
    .identity(pad32(b"blocked-leave-faults"))
    .account_identity_proof_signer(proof_signer(b"blocked-leave-faults"))
    .protocol_profile(ProtocolProfile::Current)
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let (group_id, _) = engine
        .create_group(CreateGroupRequest {
            name: "last admin".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    storage
        .put_leave_request(&LeaveRequest {
            group_id: group_id.clone(),
            requested_at_ms: 0,
            last_proposed_epoch: None,
            blocked: None,
        })
        .unwrap();
    let stored_marker = || {
        storage
            .leave_request(&group_id)
            .unwrap()
            .expect("the leave request stays")
            .blocked
    };

    leave_write_fault.arm_on_write(1);
    engine
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .unwrap();
    assert_eq!(leave_write_fault.remaining(), 0, "the marker write failed");
    assert_eq!(stored_marker(), None);
    assert!(
        engine.leave_redrive_owed(&group_id).unwrap(),
        "the unrecorded marker keeps a wake owed"
    );
    engine
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_001)
        .unwrap();
    assert_eq!(stored_marker(), Some(LeaveBlockReason::LastActiveAdmin));
    assert!(!engine.leave_redrive_owed(&group_id).unwrap());

    // The second scan: the first is Cancel's settled check, the second the
    // read of the schedules it restores.
    message_list_fault.arm_on_write(2);
    assert!(matches!(
        engine.cancel_leave(&group_id),
        Err(EngineError::Storage(_))
    ));
    assert_eq!(
        message_list_fault.remaining(),
        0,
        "the Cancel's read failed"
    );
    assert!(engine.leave_in_progress(&group_id).unwrap());
    assert_eq!(stored_marker(), Some(LeaveBlockReason::LastActiveAdmin));

    engine
        .cancel_leave(&group_id)
        .expect("the same Cancel succeeds once storage recovers");
    assert_eq!(storage.leave_request(&group_id).unwrap(), None);
    assert!(!engine.leave_in_progress(&group_id).unwrap());
}

/// An admin's queued leave (mdk#3014) becomes its leave request and leaves
/// the queue in one storage transaction. When the queued row's delete fails,
/// the request is not recorded either, and the next drain records it. Once
/// that leave is blocked and cancelled, no queued row is left behind to
/// record it again.
#[test]
fn a_queued_admin_leave_hands_off_to_its_request_in_one_transaction() {
    use cgka_traits::group::ProtocolProfile;
    use cgka_traits::storage::LeaveBlockReason;

    let queue_delete_fault = LeaveWriteFault::default();
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine = EngineBuilder::new(FaultStorage {
        inner: storage.clone(),
        fault: PutGroupFault::default(),
        leave_write_fault: LeaveWriteFault::default(),
        intent_write_fault: LeaveWriteFault::default(),
        failed_state_fault: FailedStateWriteFault::default(),
        release_fault: LeaveWriteFault::default(),
        preparation_delay: PreparationDelay::default(),
        deferred_usage_read_fault: DeferredUsageReadFault::default(),
        retained_anchor_rewinds: RetainedAnchorRewindCounter::default(),
        apply_snapshots: ApplySnapshotCounter::default(),
        termination_fault: queue_delete_fault.clone(),
        post_commit_disband_read_fault: LeaveWriteFault::default(),
        deferred_release_read_fault: DeferredReleaseReadFault::default(),
        message_list_fault: LeaveWriteFault::default(),
    })
    .identity(pad32(b"queued-admin-leave"))
    .account_identity_proof_signer(proof_signer(b"queued-admin-leave"))
    .protocol_profile(ProtocolProfile::Current)
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let (group_id, _) = engine
        .create_group(CreateGroupRequest {
            name: "last admin".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    // The leave was queued while another admin remained, and the account is
    // the last admin by the time the drain reaches it.
    storage
        .put_queued_outbound_intent(&QueuedOutboundIntent {
            id: MessageId::new(b"queued-admin-leave".to_vec()),
            group_id: group_id.clone(),
            intent: SendIntent::StepDownAndLeave {
                group_id: group_id.clone(),
            },
            created_at_ms: 0,
            reissue_attempts: 0,
        })
        .unwrap();
    let queued_leaves = || {
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .into_iter()
            .filter(|record| matches!(record.intent, SendIntent::StepDownAndLeave { .. }))
            .count()
    };

    queue_delete_fault.arm_on_write(1);
    assert!(matches!(
        engine.converge_and_drain_queued_outbound_intents(&group_id, 1_000_000),
        Err(EngineError::Storage(_))
    ));
    assert_eq!(queue_delete_fault.remaining(), 0, "the row's delete failed");
    assert_eq!(
        storage.leave_request(&group_id).unwrap(),
        None,
        "no request beside the row"
    );
    assert!(!engine.leave_in_progress(&group_id).unwrap());
    assert_eq!(
        queued_leaves(),
        1,
        "the leave stays queued for the next drain"
    );

    for now_ms in [1_000_001, 1_000_002] {
        engine
            .converge_and_drain_queued_outbound_intents(&group_id, now_ms)
            .unwrap();
    }
    assert_eq!(queued_leaves(), 0, "the request replaced the queued leave");
    assert_eq!(
        storage
            .leave_request(&group_id)
            .unwrap()
            .and_then(|request| request.blocked),
        Some(LeaveBlockReason::LastActiveAdmin)
    );

    engine.cancel_leave(&group_id).unwrap();
    engine
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_003)
        .unwrap();
    assert_eq!(
        storage.leave_request(&group_id).unwrap(),
        None,
        "the Cancel holds"
    );
    assert!(!engine.leave_in_progress(&group_id).unwrap());
}

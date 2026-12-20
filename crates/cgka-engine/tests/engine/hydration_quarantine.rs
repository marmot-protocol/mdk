#![expect(
    clippy::disallowed_methods,
    reason = "tests read stored records and OpenMLS state directly to assert what the engine persisted"
)]

use cgka_engine::{Engine, EngineBuilder, RollbackPass};
use cgka_traits::capabilities::{CapabilityRequirement, Feature, GroupCapabilities};
use cgka_traits::engine::{
    CgkaEngine, CreateGroupRequest, GroupEvent, GroupHydrationQuarantineReason, SendIntent,
    SendResult,
};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::group::Group;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::message::{MessageRecord, MessageState};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::{
    AccountDeviceHistoryKey, AccountDeviceHistoryKeyStorage, AccountDeviceSignerBinding,
    AccountDeviceSignerStorage, CapabilityStorage, CommittedMembers, CommittedRoster,
    CommittedRosterStorage, CommittedRosterWrite, ConvergencePassStorage, ConvergencePolicyStorage,
    DeviceGroupWelcomeExpectation, DeviceGroupWelcomeStorage, DisbandCandidate,
    DisbandCandidateStorage, DisbandRequest, DisbandRequestStorage, DisbandTombstoneStorage,
    GroupStateCheckpointRef, GroupStorage, KeyPackageBundleStorage, LeaveRequest,
    LeaveRequestStorage, MaintenanceStorage, MemberValidationCacheStorage, MessageStorage,
    OutboundFanoutStorage, OutboundIntentStorage, PrivateKeyPackageStorage, QueuedOutboundIntent,
    RosterRevision, StorageError, StorageProvider, StorageResult, StoredKeyPackageBundle,
    WelcomeStorage,
};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use cgka_traits::welcome::PendingWelcome;
use cgka_traits::{
    Backend, OutboundFanout, TransportEndpoint, TransportPublishRequest, TransportPublishTarget,
};
use marmot_forensics::AuditEventKind;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use storage_sqlite::SqliteAccountStorage;

#[path = "hydration_quarantine/rewind_restore_fault.rs"]
mod rewind_restore_fault;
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

fn group_digest(group_id: &GroupId) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"marmot-hydration-quarantine-group/v1");
    hasher.update(group_id.as_slice());
    hex::encode(hasher.finalize())
}

struct MockPeeler;

fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
}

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
            source: TransportSource("mock".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        })
    }
}

fn build_engine(storage: SqliteAccountStorage) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(pad32(b"alice-hydration"))
        .account_identity_proof_signer(proof_signer(b"alice-hydration"))
        .peeler(Box::new(MockPeeler))
        .build()
        .expect("build engine")
}

fn create_confirmed_group(engine: &mut Engine<SqliteAccountStorage>) -> GroupId {
    let (group_id, send_result) = engine
        .create_group(CreateGroupRequest {
            name: "healthy".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .expect("create group");
    let SendResult::GroupCreated { pending, .. } = send_result else {
        panic!("expected group-created send result");
    };
    engine.confirm_published(pending).expect("confirm");
    group_id
}

fn freeze_group_update(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    name: &str,
) -> OutboundFanout {
    let result = engine
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some(name.into()),
            description: None,
        })
        .expect("stage update");
    let SendResult::GroupEvolution { msg, pending, .. } = result else {
        panic!("expected pending group evolution");
    };
    let TransportEnvelope::GroupMessage { transport_group_id } = &msg.envelope else {
        panic!("expected group message");
    };
    let fanout = OutboundFanout::stage(
        TransportPublishRequest {
            account_id: engine.self_id(),
            target: TransportPublishTarget::Group {
                group_id: group_id.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![TransportEndpoint("wss://watermark.example".into())],
            },
            message: msg,
            required_acks: 1,
        },
        Some(pending),
        Some(group_id.clone()),
        0,
    )
    .expect("freeze update");
    engine.put_outbound_fanout(&fanout).expect("persist fanout");
    fanout
}

enum PendingArtifact {
    Fanout,
    Evolution,
}

fn corrupt_pending_isolated(artifact: PendingArtifact) {
    use cgka_traits::maintenance::{
        DurableGroupEvolution, GroupEvolutionPhase, GroupEvolutionSemantic,
    };
    use storage_sqlite::SqlCipherKey;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pending-watermark.sqlite");
    let key = SqlCipherKey::raw([0x69; 32]);
    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let mut initial = build_engine(storage.clone());
    let healthy = create_confirmed_group(&mut initial);
    let deferred = create_confirmed_group(&mut initial);
    let broken = create_confirmed_group(&mut initial);
    let deferred_fanout = freeze_group_update(&mut initial, &deferred, "deferred update");
    let broken_fanout = freeze_group_update(&mut initial, &broken, "broken update");
    let saved_high = broken_fanout.pending_ref().unwrap();
    if matches!(artifact, PendingArtifact::Evolution) {
        storage
            .put_group_evolution(&DurableGroupEvolution {
                id: broken_fanout.message_id().clone(),
                group_id: broken.clone(),
                source_epoch: EpochId(0),
                target_epoch: EpochId(1),
                phase: GroupEvolutionPhase::Prepared,
                semantic: GroupEvolutionSemantic::SelfUpdate {
                    trigger: cgka_traits::maintenance::MaintenanceTrigger::Manual,
                    obligation_id: None,
                },
                own_leaf_before_hash: None,
                removal_members: vec![],
                signed_message_id: Some(broken_fanout.message_id().clone()),
                pending_ref: Some(saved_high),
            })
            .unwrap();
    }
    drop(initial);
    drop(storage);

    let corrupt = rusqlite::Connection::open(&path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &corrupt,
        &key,
        storage_sqlite::SqlCipherHardening::live_cache(),
    )
    .unwrap();
    let update = match artifact {
        PendingArtifact::Fanout => {
            "UPDATE cgka_outbound_fanout SET record = X'ff' WHERE group_id = ?1"
        }
        PendingArtifact::Evolution => {
            "UPDATE cgka_group_evolutions SET record = X'ff' WHERE group_id = ?1"
        }
    };
    corrupt
        .execute(update, rusqlite::params![broken.as_slice()])
        .unwrap();
    drop(corrupt);

    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let mut reopened = build_engine(storage.clone());
    reopened.hydrate_stable_groups_from_storage().unwrap();
    // Allocate before either saved publication has been hydrated. A skipped
    // corrupt row must not let another group's ref alias retained recovery.
    let fresh = freeze_group_update(&mut reopened, &healthy, "fresh update");
    assert!(fresh.pending_ref().unwrap().as_u64() > saved_high.as_u64());
    reopened
        .confirm_published(fresh.pending_ref().unwrap())
        .unwrap();
    reopened.ensure_hydrated(&deferred).unwrap();
    reopened
        .confirm_published(deferred_fanout.pending_ref().unwrap())
        .unwrap();
    reopened.hydrate_all_stored_groups().unwrap();
    let reason = match artifact {
        PendingArtifact::Evolution => GroupHydrationQuarantineReason::PendingCommitRecoveryFailed,
        PendingArtifact::Fanout => GroupHydrationQuarantineReason::GroupRecordLoadFailed,
    };
    assert_eq!(
        reopened.quarantined_groups(),
        vec![(broken.clone(), reason)]
    );
    assert!(reopened.epoch(&healthy).is_ok());
    assert!(reopened.epoch(&deferred).is_ok());

    for fanout in [&fresh, &deferred_fanout, &broken_fanout] {
        storage.delete_outbound_fanout(fanout.message_id()).unwrap();
    }
    storage
        .delete_group_evolution(broken_fanout.message_id())
        .unwrap();
    drop(reopened);
    drop(storage);
    let mut reopened = build_engine(SqliteAccountStorage::open_encrypted(&path, &key).unwrap());
    reopened.hydrate_stable_groups_from_storage().unwrap();
    let later = freeze_group_update(&mut reopened, &healthy, "later update");
    assert!(later.pending_ref().unwrap().as_u64() > fresh.pending_ref().unwrap().as_u64());
    reopened
        .confirm_published(later.pending_ref().unwrap())
        .unwrap();
}

#[test]
fn corrupt_fanout_is_isolated() {
    corrupt_pending_isolated(PendingArtifact::Fanout);
}

#[test]
fn corrupt_evolution_is_isolated() {
    corrupt_pending_isolated(PendingArtifact::Evolution);
}

#[test]
fn exhausted_refs_do_not_stage() {
    use storage_sqlite::SqlCipherKey;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("exhausted-pending.sqlite");
    let key = SqlCipherKey::raw([0x68; 32]);
    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let mut initial = build_engine(storage.clone());
    let group_id = create_confirmed_group(&mut initial);
    let before = storage.get_group(&group_id).unwrap();
    let messages = storage.list_messages(&group_id, EpochId(0)).unwrap();
    let (mut invitee, _) = build_named_client(b"exhaustion-invitee");
    let package = invitee.fresh_key_package().unwrap();
    drop(initial);
    drop(storage);
    let connection = rusqlite::Connection::open(&path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::live_cache(),
    )
    .unwrap();
    connection
        .execute(
            "UPDATE cgka_pending_ref_watermark SET high_water = ?1",
            rusqlite::params![u64::MAX.to_be_bytes().as_slice()],
        )
        .unwrap();
    drop(connection);

    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let mut engine = build_engine(storage.clone());
    engine.hydrate_all_stored_groups().unwrap();
    for intent in [
        SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("must not stage".into()),
            description: None,
        },
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
        SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![package.clone()],
            initial_admins: vec![],
        },
    ] {
        assert!(matches!(engine.send(intent),
            Err(EngineError::Backend(message)) if message == "pending reference space exhausted"));
    }
    assert!(matches!(engine.create_group(CreateGroupRequest {
        name: "must not create".into(), description: String::new(), members: vec![package],
        required_features: vec![], app_components: vec![], initial_admins: vec![],
    }), Err(EngineError::Backend(message)) if message == "pending reference space exhausted"));
    assert_eq!(storage.list_groups().unwrap(), vec![group_id.clone()]);
    assert_eq!(storage.get_group(&group_id).unwrap(), before);
    assert_eq!(
        storage.list_messages(&group_id, EpochId(0)).unwrap(),
        messages
    );
    assert!(storage.list_welcomes().unwrap().is_empty());
    assert!(storage.list_group_evolutions().unwrap().is_empty());
    assert!(storage.list_outbound_fanouts().unwrap().is_empty());
    drop(engine);
    drop(storage);
    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let mut engine = build_engine(storage.clone());
    engine.hydrate_all_stored_groups().unwrap();
    assert_eq!(engine.epoch(&group_id).unwrap(), before.epoch);
    assert_eq!(storage.get_group(&group_id).unwrap(), before);
    assert!(
        !engine
            .drain_events()
            .iter()
            .any(|event| matches!(event, GroupEvent::PendingCommitRecovered { .. }))
    );
}

fn insert_marmot_group_without_openmls_state(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    name: &str,
    epoch: u64,
) {
    storage
        .put_group(&Group {
            id: group_id.clone(),
            name: name.into(),
            description: String::new(),
            members: Vec::new(),
            epoch: EpochId(epoch),
            required_capabilities: GroupCapabilities::default(),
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
        .expect("insert marmot group record without openmls state");
}

fn seed_probe_work_rows(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    suffix: u8,
) -> (MessageRecord, QueuedOutboundIntent) {
    let message = MessageRecord {
        id: MessageId::new(vec![0x70, suffix]),
        group_id: group_id.clone(),
        epoch: storage.get_group(group_id).expect("group").epoch,
        state: MessageState::Processed,
        payload: vec![0x71, suffix],
        deferred_peel: None,
    };
    storage.put_message(&message).expect("put probe message");
    let queued = QueuedOutboundIntent {
        id: MessageId::new(vec![0x72, suffix]),
        group_id: group_id.clone(),
        intent: SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: vec![0x73, suffix],
            expected_epoch: None,
            only_to_members: None,
        },
        created_at_ms: u64::from(suffix),
        reissue_attempts: 0,
    };
    storage
        .put_queued_outbound_intent(&queued)
        .expect("put probe queued intent");
    (message, queued)
}

fn assert_probe_work_rows(
    storage: &SqliteAccountStorage,
    message: &MessageRecord,
    queued: &QueuedOutboundIntent,
) {
    assert_eq!(
        storage.get_message(&message.id).expect("probe message"),
        *message,
        "interrupted canonical-state probe recovery must preserve the live message ledger"
    );
    assert!(
        storage
            .list_queued_outbound_intents(&queued.group_id)
            .expect("queued intents")
            .contains(queued),
        "interrupted canonical-state probe recovery must preserve the live outbound queue"
    );
}

#[test]
fn hydration_quarantines_bad_group_and_keeps_healthy_groups_available() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let healthy_group = create_confirmed_group(&mut initial);
    let healthy_epoch = storage.get_group(&healthy_group).unwrap().epoch;
    initial.drain_events();

    let broken_group = GroupId::new(b"missing-openmls-state".to_vec());
    insert_marmot_group_without_openmls_state(&storage, &broken_group, "broken", 9);
    drop(initial);

    let dir = tempfile::TempDir::new().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let recorder = crate::support::open_test_audit_recorder(&audit_path, "hydration-test-engine");
    let mut reopened = EngineBuilder::new(storage.clone())
        .legacy_compatibility_profile()
        .identity(pad32(b"alice-hydration"))
        .account_identity_proof_signer(proof_signer(b"alice-hydration"))
        .peeler(Box::new(MockPeeler))
        .recorder(Box::new(recorder))
        .build()
        .expect("build reopened engine");

    reopened
        .hydrate_all_stored_groups()
        .expect("hydration skips bad group instead of aborting account open");

    assert_eq!(reopened.epoch(&healthy_group).unwrap(), healthy_epoch);
    assert!(matches!(
        reopened.epoch(&broken_group),
        Err(EngineError::UnknownGroup(id)) if id == broken_group
    ));

    let events = reopened.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupHydrationQuarantined {
                group_id,
                reason: GroupHydrationQuarantineReason::OpenMlsGroupMissing,
            } if group_id == &broken_group
        )),
        "quarantine event missing: {events:?}"
    );
    drop(reopened);

    let audit_events = crate::support::read_operational_audit_rows(&audit_path);
    assert!(
        audit_events.iter().any(|event| matches!(
            &event.kind,
            AuditEventKind::GroupHydrationQuarantined { group_digest: digest, reason }
                if digest == &group_digest(&broken_group)
                    && reason == "openmls_group_missing"
                    && event.group_ref.is_none()
        )),
        "quarantine audit event missing: {audit_events:?}"
    );
}

#[test]
fn hydration_classifies_stored_wire_profile_mismatch_as_member_validation_failure() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let group_id = create_confirmed_group(&mut initial);
    drop(initial);

    let mut stored_group = storage.get_group(&group_id).expect("stored group");
    assert_eq!(
        stored_group.protocol_profile,
        cgka_traits::group::ProtocolProfile::Legacy,
        "test setup expects the legacy builder default"
    );
    stored_group.protocol_profile = cgka_traits::group::ProtocolProfile::Current;
    storage
        .put_group(&stored_group)
        .expect("corrupt stored profile");

    let mut reopened = build_engine(storage);
    reopened
        .hydrate_all_stored_groups()
        .expect("profile mismatch quarantines instead of aborting account open");

    assert_eq!(
        reopened.quarantined_groups(),
        vec![(
            group_id,
            GroupHydrationQuarantineReason::MemberValidationFailed
        )]
    );
}

#[test]
fn hydration_quarantines_first_bad_group_and_continues_to_later_healthy_group() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let broken_group = GroupId::new(vec![0]);
    insert_marmot_group_without_openmls_state(&storage, &broken_group, "broken-first", 3);

    let mut initial = build_engine(storage.clone());
    let healthy_group = create_confirmed_group(&mut initial);
    let healthy_epoch = storage.get_group(&healthy_group).unwrap().epoch;
    initial.drain_events();

    let listed_groups = storage.list_groups().expect("list groups");
    assert_eq!(
        listed_groups.first(),
        Some(&broken_group),
        "test setup must put the broken group before the healthy group: {listed_groups:?}"
    );
    drop(initial);

    let mut reopened = build_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydration skips the first bad group and continues");

    assert_eq!(reopened.epoch(&healthy_group).unwrap(), healthy_epoch);
    assert!(matches!(
        reopened.epoch(&broken_group),
        Err(EngineError::UnknownGroup(id)) if id == broken_group
    ));

    let events = reopened.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupHydrationQuarantined {
                group_id,
                reason: GroupHydrationQuarantineReason::OpenMlsGroupMissing,
            } if group_id == &broken_group
        )),
        "quarantine event missing: {events:?}"
    );
}

// ── Re-hydration retry (mdk#426) ─────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum SnapshotOperation {
    Restore,
    Release,
}

struct SnapshotRefusal {
    operation: SnapshotOperation,
    name: String,
    observed: bool,
}

/// Storage wrapper that delegates everything to an inner
/// [`SqliteAccountStorage`] but can be told to fail `get_group` once, to
/// simulate a transiently-unreadable Marmot record at session open that later
/// becomes readable. OpenMLS state is left intact, so once `get_group`
/// succeeds the group is fully recoverable — exactly the partial-restore case
/// the retry path targets.
///
/// It keeps the trait's default transaction and group savepoint, so every
/// write commits when it is made and a group savepoint is the snapshot
/// fallback: a backend without either. Its read snapshot is the default too,
/// unless [`Self::with_sqlite_reads`] hands it to SQLite.
#[derive(Clone)]
struct FlakyGroupRecordStorage {
    inner: SqliteAccountStorage,
    fail_get_group: Arc<AtomicBool>,
    fail_welcome_read: Arc<AtomicBool>,
    fail_disband_tombstone: Arc<AtomicBool>,
    fail_mark_disband_tombstone_announced: Arc<AtomicBool>,
    fail_list_queued_outbound_intents: Arc<AtomicBool>,
    fail_disband_request: Arc<AtomicBool>,
    close_after_key_package_scan: Arc<AtomicBool>,
    fail_private_key_package_list: Arc<AtomicBool>,
    before_key_package_scan: Arc<Mutex<Option<ForeignWrite>>>,
    sqlite_reads: Arc<AtomicBool>,
    snapshot_refusal: Arc<Mutex<Option<SnapshotRefusal>>>,
    crash_at_restore: Arc<Mutex<Option<&'static str>>>,
    list_messages_calls: Arc<AtomicUsize>,
}

/// A write made on another connection while a read is under way.
type ForeignWrite = Box<dyn FnOnce() + Send>;

impl FlakyGroupRecordStorage {
    fn new(inner: SqliteAccountStorage) -> Self {
        Self {
            inner,
            fail_get_group: Arc::new(AtomicBool::new(false)),
            fail_welcome_read: Arc::new(AtomicBool::new(false)),
            fail_disband_tombstone: Arc::new(AtomicBool::new(false)),
            fail_mark_disband_tombstone_announced: Arc::new(AtomicBool::new(false)),
            fail_list_queued_outbound_intents: Arc::new(AtomicBool::new(false)),
            fail_disband_request: Arc::new(AtomicBool::new(false)),
            close_after_key_package_scan: Arc::new(AtomicBool::new(false)),
            fail_private_key_package_list: Arc::new(AtomicBool::new(false)),
            before_key_package_scan: Arc::new(Mutex::new(None)),
            sqlite_reads: Arc::new(AtomicBool::new(false)),
            snapshot_refusal: Arc::new(Mutex::new(None)),
            crash_at_restore: Arc::new(Mutex::new(None)),
            list_messages_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Serve read snapshots and the private KeyPackage records from the inner
    /// storage, as the SQLite provider does, instead of the provider
    /// defaults (no snapshot, no private records).
    fn with_sqlite_reads(self) -> Self {
        self.sqlite_reads.store(true, Ordering::SeqCst);
        self
    }

    /// Run `write` once, just before the next KeyPackage scan reads its rows.
    fn before_next_key_package_scan(&self, write: impl FnOnce() + Send + 'static) {
        *self.before_key_package_scan.lock().unwrap() = Some(Box::new(write));
    }

    /// The process dies when it starts restoring a snapshot whose name starts
    /// with `prefix`: the database closes there, so nothing written after it
    /// reaches disk. Every earlier write has already committed, so the file is
    /// what a kill at that point leaves.
    fn crash_at_restore_of(&self, prefix: &'static str) {
        *self.crash_at_restore.lock().unwrap() = Some(prefix);
    }

    /// Whether the selected crash point was reached.
    fn crashed(&self) -> bool {
        self.inner.is_closed()
    }

    /// Fail every listing of the private KeyPackage records.
    fn set_fail_private_key_package_list(&self, fail: bool) {
        self.fail_private_key_package_list
            .store(fail, Ordering::SeqCst);
    }

    /// Close the database once the next KeyPackage scan has read its rows,
    /// so the lookups that follow it fail.
    fn close_after_next_key_package_scan(&self) {
        self.close_after_key_package_scan
            .store(true, Ordering::SeqCst);
    }

    fn set_fail_get_group(&self, fail: bool) {
        self.fail_get_group.store(fail, Ordering::SeqCst);
    }

    fn fail_next_welcome_read(&self) {
        self.fail_welcome_read.store(true, Ordering::SeqCst);
    }

    fn set_fail_disband_tombstone(&self, fail: bool) {
        self.fail_disband_tombstone.store(fail, Ordering::SeqCst);
    }

    fn set_fail_mark_disband_tombstone_announced(&self, fail: bool) {
        self.fail_mark_disband_tombstone_announced
            .store(fail, Ordering::SeqCst);
    }

    /// Faults the last fallible read in `hydrate_one_stored_group`, which
    /// runs *after* the epoch entry is written.
    fn set_fail_disband_request(&self, fail: bool) {
        self.fail_disband_request.store(fail, Ordering::SeqCst);
    }

    fn set_fail_list_queued_outbound_intents(&self, fail: bool) {
        self.fail_list_queued_outbound_intents
            .store(fail, Ordering::SeqCst);
    }

    fn refuse_snapshot(&self, operation: SnapshotOperation, name: &str) {
        *self.snapshot_refusal.lock().unwrap() = Some(SnapshotRefusal {
            operation,
            name: name.to_owned(),
            observed: false,
        });
    }

    fn clear_snapshot_refusal(&self) {
        *self.snapshot_refusal.lock().unwrap() = None;
    }

    fn snapshot_refusal_observed(&self) -> bool {
        self.snapshot_refusal
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|refusal| refusal.observed)
    }

    fn check_snapshot_operation(
        &self,
        operation: SnapshotOperation,
        name: &str,
    ) -> StorageResult<()> {
        let mut selected = self.snapshot_refusal.lock().unwrap();
        if let Some(refusal) = selected.as_mut()
            && refusal.operation == operation
            && refusal.name == name
        {
            refusal.observed = true;
            return Err(StorageError::Backend(
                match operation {
                    SnapshotOperation::Restore => "test provider refused snapshot restoration",
                    SnapshotOperation::Release => "test provider refused snapshot release",
                }
                .into(),
            ));
        }
        Ok(())
    }
}

impl PrivateKeyPackageStorage for FlakyGroupRecordStorage {
    fn put_issued_private_key_package(
        &self,
        record: &cgka_traits::storage::IssuedPrivateKeyPackage,
    ) -> StorageResult<()> {
        self.inner.put_issued_private_key_package(record)
    }

    fn issued_private_key_package(
        &self,
        key_package_ref: &[u8],
    ) -> StorageResult<Option<cgka_traits::storage::IssuedPrivateKeyPackage>> {
        self.inner.issued_private_key_package(key_package_ref)
    }

    fn list_issued_private_key_packages(
        &self,
    ) -> StorageResult<Vec<cgka_traits::storage::IssuedPrivateKeyPackage>> {
        if self.fail_private_key_package_list.load(Ordering::SeqCst) {
            return Err(StorageError::Busy("private key package list".into()));
        }
        self.inner.list_issued_private_key_packages()
    }

    fn delete_issued_private_key_package(&self, key_package_ref: &[u8]) -> StorageResult<()> {
        self.inner
            .delete_issued_private_key_package(key_package_ref)
    }
}

impl CommittedRosterStorage for FlakyGroupRecordStorage {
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

impl GroupStorage for FlakyGroupRecordStorage {
    fn forget_group_local(&self, id: &GroupId, at: cgka_traits::Timestamp) -> StorageResult<bool> {
        self.inner.forget_group_local(id, at)
    }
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
        self.inner.put_group_with_roster(group, committed)
    }
    fn put_group_keeping_roster(&self, group: &Group) -> StorageResult<()> {
        self.inner.put_group_keeping_roster(group)
    }
    fn get_group(&self, id: &GroupId) -> StorageResult<Group> {
        if self.fail_get_group.load(Ordering::SeqCst) {
            return Err(StorageError::Backend("injected get_group failure".into()));
        }
        self.inner.get_group(id)
    }
    fn delete_group(&self, id: &GroupId) -> StorageResult<()> {
        self.inner.delete_group(id)
    }
    fn list_groups(&self) -> StorageResult<Vec<GroupId>> {
        self.inner.list_groups()
    }
    // Forwarded, not inherited — but under the same fault as `get_group`. The
    // inherited default builds records one `get_group` at a time, so the bulk
    // read has to fail wherever the per-group read would; hydration falls back
    // to `get_group` only when this call fails.
    fn list_group_records(&self) -> StorageResult<Vec<Group>> {
        if self.fail_get_group.load(Ordering::SeqCst) {
            return Err(StorageError::Backend(
                "injected list_group_records failure".into(),
            ));
        }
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

impl MessageStorage for FlakyGroupRecordStorage {
    fn put_message(&self, record: &MessageRecord) -> StorageResult<()> {
        self.inner.put_message(record)
    }
    fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord> {
        self.inner.get_message(id)
    }
    fn delete_message(&self, id: &MessageId) -> StorageResult<()> {
        self.inner.delete_message(id)
    }
    fn update_message_state(&self, id: &MessageId, new_state: MessageState) -> StorageResult<()> {
        self.inner.update_message_state(id, new_state)
    }
    fn list_messages(
        &self,
        group_id: &GroupId,
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        self.list_messages_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list_messages(group_id, at_or_after_epoch)
    }
    fn list_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        if states == [MessageState::Sent] && self.fail_welcome_read.swap(false, Ordering::SeqCst) {
            return Err(StorageError::Backend(
                "injected staged Welcome read failure".into(),
            ));
        }
        self.inner
            .list_messages_in_states(group_id, states, at_or_after_epoch)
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
        self.inner.create_group_snapshot(group_id, name)
    }
    fn create_group_state_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.inner.create_group_state_snapshot(group_id, name)
    }
    fn list_group_snapshots(&self, group_id: &GroupId) -> StorageResult<Vec<String>> {
        self.inner.list_group_snapshots(group_id)
    }
    fn rollback_group_to_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        let crash = self
            .crash_at_restore
            .lock()
            .unwrap()
            .take_if(|prefix| name.starts_with(*prefix));
        if crash.is_some() {
            self.inner.close()?;
            return Err(StorageError::Backend("the test process died here".into()));
        }
        self.check_snapshot_operation(SnapshotOperation::Restore, name)?;
        self.inner.rollback_group_to_snapshot(group_id, name)
    }
    fn rollback_group_state_to_snapshot(
        &self,
        group_id: &GroupId,
        name: &str,
    ) -> StorageResult<()> {
        let crash = self
            .crash_at_restore
            .lock()
            .unwrap()
            .take_if(|prefix| name.starts_with(*prefix));
        if crash.is_some() {
            self.inner.close()?;
            return Err(StorageError::Backend("the test process died here".into()));
        }
        self.check_snapshot_operation(SnapshotOperation::Restore, name)?;
        self.inner.rollback_group_state_to_snapshot(group_id, name)
    }
    fn release_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.check_snapshot_operation(SnapshotOperation::Release, name)?;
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

impl OutboundIntentStorage for FlakyGroupRecordStorage {
    fn put_queued_outbound_intent(&self, record: &QueuedOutboundIntent) -> StorageResult<()> {
        self.inner.put_queued_outbound_intent(record)
    }
    fn list_queued_outbound_intents(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<QueuedOutboundIntent>> {
        if self
            .fail_list_queued_outbound_intents
            .load(Ordering::SeqCst)
        {
            return Err(StorageError::Backend(
                "injected queued-outbound-intent list failure".into(),
            ));
        }
        self.inner.list_queued_outbound_intents(group_id)
    }
    fn delete_queued_outbound_intent(&self, id: &MessageId) -> StorageResult<()> {
        self.inner.delete_queued_outbound_intent(id)
    }
    fn put_own_commit_intent(
        &self,
        record: &cgka_traits::storage::OwnCommitIntent,
    ) -> StorageResult<()> {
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
        self.inner.delete_own_commit_intent(commit_id)
    }
    fn put_change_not_delivered(
        &self,
        record: &cgka_traits::storage::ChangeNotDelivered,
    ) -> StorageResult<()> {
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

impl OutboundFanoutStorage for FlakyGroupRecordStorage {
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

impl LeaveRequestStorage for FlakyGroupRecordStorage {
    fn put_leave_request(&self, request: &LeaveRequest) -> StorageResult<()> {
        self.inner.put_leave_request(request)
    }
    fn leave_request(&self, group_id: &GroupId) -> StorageResult<Option<LeaveRequest>> {
        self.inner.leave_request(group_id)
    }
    fn clear_leave_request(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.clear_leave_request(group_id)
    }
}

impl DisbandRequestStorage for FlakyGroupRecordStorage {
    fn put_disband_request(&self, request: &DisbandRequest) -> StorageResult<()> {
        self.inner.put_disband_request(request)
    }
    fn disband_request(&self, group_id: &GroupId) -> StorageResult<Option<DisbandRequest>> {
        if self.fail_disband_request.load(Ordering::SeqCst) {
            return Err(StorageError::Backend(
                "injected disband_request failure".into(),
            ));
        }
        self.inner.disband_request(group_id)
    }
    fn clear_disband_request(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.clear_disband_request(group_id)
    }
}

impl DisbandCandidateStorage for FlakyGroupRecordStorage {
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
        self.inner.list_disband_candidates(group_id)
    }
    fn clear_disband_candidates(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.clear_disband_candidates(group_id)
    }
}

impl DisbandTombstoneStorage for FlakyGroupRecordStorage {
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
        if self.fail_disband_tombstone.load(Ordering::SeqCst) {
            return Err(StorageError::Backend(
                "injected disband_tombstone failure".into(),
            ));
        }
        self.inner.disband_tombstone(group_id)
    }
    fn list_disband_tombstones(
        &self,
    ) -> StorageResult<Vec<(GroupId, cgka_traits::DisbandTombstone)>> {
        self.inner.list_disband_tombstones()
    }
    fn mark_disband_tombstone_announced(&self, group_id: &GroupId) -> StorageResult<()> {
        if self
            .fail_mark_disband_tombstone_announced
            .load(Ordering::SeqCst)
        {
            return Err(StorageError::Backend(
                "injected mark_disband_tombstone_announced failure".into(),
            ));
        }
        self.inner.mark_disband_tombstone_announced(group_id)
    }
}

impl WelcomeStorage for FlakyGroupRecordStorage {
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

impl CapabilityStorage for FlakyGroupRecordStorage {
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

impl ConvergencePolicyStorage for FlakyGroupRecordStorage {
    fn put_convergence_policy(&self, group_id: &GroupId, policy: &[u8]) -> StorageResult<()> {
        self.inner.put_convergence_policy(group_id, policy)
    }
    fn convergence_policy(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        self.inner.convergence_policy(group_id)
    }
}

impl MemberValidationCacheStorage for FlakyGroupRecordStorage {
    fn put_validated_tree_marker(&self, group_id: &GroupId, marker: &[u8]) -> StorageResult<()> {
        self.inner.put_validated_tree_marker(group_id, marker)
    }
    fn validated_tree_marker(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        self.inner.validated_tree_marker(group_id)
    }
}

impl AccountDeviceSignerStorage for FlakyGroupRecordStorage {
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

impl AccountDeviceHistoryKeyStorage for FlakyGroupRecordStorage {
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

impl DeviceGroupWelcomeStorage for FlakyGroupRecordStorage {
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

impl KeyPackageBundleStorage for FlakyGroupRecordStorage {
    fn stored_key_package_bundles(&self) -> StorageResult<Vec<StoredKeyPackageBundle>> {
        let write = self.before_key_package_scan.lock().unwrap().take();
        if let Some(write) = write {
            write();
        }
        let bundles = self.inner.stored_key_package_bundles()?;
        if self
            .close_after_key_package_scan
            .swap(false, Ordering::SeqCst)
        {
            self.inner.close()?;
        }
        Ok(bundles)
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

impl ConvergencePassStorage for FlakyGroupRecordStorage {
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

impl cgka_traits::storage::DeferredPeelGenerationStorage for FlakyGroupRecordStorage {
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

impl cgka_traits::storage::RatchetTreeCustodyStorage for FlakyGroupRecordStorage {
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

impl StorageProvider for FlakyGroupRecordStorage {
    type Mls = <SqliteAccountStorage as StorageProvider>::Mls;

    fn pending_ref_high_water(&self) -> StorageResult<u64> {
        self.inner.pending_ref_high_water()
    }

    fn mls_storage(&self) -> &Self::Mls {
        self.inner.mls_storage()
    }

    fn mls_storage_failure(
        &self,
        error: &cgka_traits::storage::MlsStorageError<Self>,
    ) -> Option<StorageError> {
        self.inner.mls_storage_failure(error)
    }

    // Forwarded so hydration's durable group-evolution restore runs under this
    // fault harness; without it that path short-circuits on missing storage.
    fn maintenance_storage(&self) -> Option<&dyn MaintenanceStorage> {
        self.inner.maintenance_storage()
    }

    fn with_read_snapshot<T, E, F>(&self, f: F) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        if self.sqlite_reads.load(Ordering::SeqCst) {
            self.inner.with_read_snapshot(|_| f(self))
        } else {
            f(self)
        }
    }

    fn private_key_package_storage(&self) -> Option<&dyn PrivateKeyPackageStorage> {
        if self.sqlite_reads.load(Ordering::SeqCst) {
            Some(self)
        } else {
            None
        }
    }

    fn backend(&self) -> Backend {
        self.inner.backend()
    }
}

fn build_flaky_engine(storage: FlakyGroupRecordStorage) -> Engine<FlakyGroupRecordStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(pad32(b"alice-hydration"))
        .account_identity_proof_signer(proof_signer(b"alice-hydration"))
        .peeler(Box::new(MockPeeler))
        .build()
        .expect("build flaky engine")
}

#[derive(PartialEq, Eq)]
struct RecoveryObservation {
    group: Group,
    native_epoch: u64,
    native_authenticator: Vec<u8>,
    native_members: usize,
    messages: Vec<MessageRecord>,
    queued: Vec<QueuedOutboundIntent>,
    pending: Vec<GroupEvent>,
}

fn recovery_observation(storage: &SqliteAccountStorage, group_id: &GroupId) -> RecoveryObservation {
    let native = openmls::group::MlsGroup::load(
        storage.mls_storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .expect("load actual native group")
    .expect("native group exists");
    let mut messages = storage.list_messages(group_id, EpochId(0)).unwrap();
    messages.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
    let mut queued = storage.list_queued_outbound_intents(group_id).unwrap();
    queued.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
    RecoveryObservation {
        group: storage.get_group(group_id).unwrap(),
        native_epoch: native.epoch().as_u64(),
        native_authenticator: native.epoch_authenticator().as_slice().to_vec(),
        native_members: native.members().count(),
        messages,
        queued,
        pending: storage.list_pending_application_events().unwrap(),
    }
}

fn assert_reader_recovers_after_refusal(operation: SnapshotOperation) {
    const HISTORICAL: &str = "test-reader-historical-anchor";
    const OUTER: &str = "openmls-branch-probe-reader-refusal";
    const INNER: &str = "openmls-probe-reader-refusal";

    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut initial = build_engine(storage.clone());
    let group_id = create_confirmed_group(&mut initial);
    let historical = recovery_observation(&storage, &group_id);
    storage
        .create_group_snapshot(&group_id, HISTORICAL)
        .unwrap();

    let changed = initial
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("live reader state".into()),
            description: None,
        })
        .expect("prepare a real native epoch advance");
    let SendResult::GroupEvolution { pending, .. } = changed else {
        panic!("expected group evolution")
    };
    initial.confirm_published(pending).unwrap();
    let (message, queued) = seed_probe_work_rows(&storage, &group_id, 8);
    let live = recovery_observation(&storage, &group_id);
    assert_eq!(live.group.name, "live reader state");
    assert_ne!(live.group.name, historical.group.name);
    assert!(live.native_epoch > historical.native_epoch);
    assert!(live.native_authenticator != historical.native_authenticator);

    if operation == SnapshotOperation::Restore {
        storage.create_group_snapshot(&group_id, OUTER).unwrap();
    } else {
        storage
            .create_group_state_snapshot(&group_id, OUTER)
            .unwrap();
    }
    storage
        .rollback_group_state_to_snapshot(&group_id, HISTORICAL)
        .unwrap();
    let refused_name = if operation == SnapshotOperation::Release {
        storage
            .create_group_state_snapshot(&group_id, INNER)
            .unwrap();
        INNER
    } else {
        OUTER
    };
    let names = if operation == SnapshotOperation::Release {
        vec![OUTER, INNER]
    } else {
        vec![OUTER]
    };
    let images = names
        .iter()
        .map(|name| {
            let fingerprint = storage.group_snapshot_fingerprint(&group_id, name).unwrap();
            assert!(fingerprint.is_some(), "the recovery image must exist");
            (*name, fingerprint)
        })
        .collect::<Vec<_>>();
    let snapshots_before = storage.list_group_snapshots(&group_id).unwrap();
    let stranded = recovery_observation(&storage, &group_id);
    assert_eq!(stranded.native_epoch, historical.native_epoch);
    assert!(stranded.native_authenticator == historical.native_authenticator);
    assert!(stranded.messages == live.messages && stranded.queued == live.queued);
    assert!(!stranded.messages.is_empty() && !stranded.queued.is_empty());
    drop(initial);

    let flaky = FlakyGroupRecordStorage::new(storage.clone());
    flaky.refuse_snapshot(operation, refused_name);
    let mut reopened = build_flaky_engine(flaky.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("account hydration quarantines only the refused group");
    assert!(flaky.snapshot_refusal_observed());
    assert!(
        recovery_observation(&storage, &group_id) == stranded,
        "a refused recovery must preserve complete canonical and live work state"
    );
    assert!(
        images.iter().all(|(name, fingerprint)| {
            storage.group_snapshot_fingerprint(&group_id, name).unwrap() == *fingerprint
        }),
        "a refused recovery must retain each complete recovery image"
    );
    assert_eq!(
        storage.list_group_snapshots(&group_id).unwrap(),
        snapshots_before
    );
    // Open-time recovery failed, so the group is refused as when a restore
    // fails in session, until the next open (mdk#3272).
    assert!(matches!(
        reopened.quarantined_groups().as_slice(),
        [(id, GroupHydrationQuarantineReason::RewindRestoreFailed)] if id == &group_id
    ));
    assert!(
        matches!(reopened.epoch(&group_id), Err(EngineError::UnknownGroup(id)) if id == group_id)
    );
    assert!(
        matches!(reopened.group_context(&group_id), Err(EngineError::UnknownGroup(id)) if id == group_id)
    );

    flaky.clear_snapshot_refusal();
    assert!(!reopened.retry_hydrate_quarantined_group(&group_id).unwrap());
    assert!(
        recovery_observation(&storage, &group_id) == stranded,
        "a refused retry must leave the stranded state and its images alone"
    );
    assert_eq!(
        storage.list_group_snapshots(&group_id).unwrap(),
        snapshots_before
    );

    // This is a same-storage engine rebuild, not an encrypted-file reopen.
    drop(reopened);
    let mut rebuilt = build_engine(storage.clone());
    rebuilt.hydrate_all_stored_groups().unwrap();
    assert!(rebuilt.quarantined_groups().is_empty());
    assert_eq!(
        rebuilt.epoch(&group_id).unwrap(),
        EpochId(live.native_epoch)
    );
    assert!(
        recovery_observation(&storage, &group_id) == live,
        "the next open must recover the captured live native state and complete work"
    );
    assert_probe_work_rows(&storage, &message, &queued);
    assert!(names.iter().all(|name| {
        !storage
            .list_group_snapshots(&group_id)
            .unwrap()
            .iter()
            .any(|stored| stored == name)
    }));
}

fn build_current_flaky_engine(
    storage: FlakyGroupRecordStorage,
    name: &[u8],
) -> Engine<FlakyGroupRecordStorage> {
    EngineBuilder::new(storage)
        .identity(pad32(name))
        .account_identity_proof_signer(proof_signer(name))
        .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
        .peeler(Box::new(MockPeeler))
        .build()
        .expect("build current-profile flaky engine")
}

fn build_current_named_client(name: &[u8]) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().expect("storage"))
        .identity(pad32(name))
        .account_identity_proof_signer(proof_signer(name))
        .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
        .peeler(Box::new(MockPeeler))
        .build()
        .expect("build current-profile client")
}

/// The ownership read proves each stored bundle by looking it up by its
/// reference. When that lookup fails (here the database closes between the
/// scan and the lookup, as a terminal close can), the read fails with the
/// storage error: an empty answer would report this device's own KeyPackage
/// as not owned (mdk#3273).
#[test]
fn a_failed_key_package_lookup_fails_the_ownership_read() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut engine = build_current_flaky_engine(storage.clone(), b"alice-owned-key-packages");
    engine.fresh_key_package().expect("key package");
    assert_eq!(engine.durably_owned_key_packages().unwrap().len(), 1);

    storage.close_after_next_key_package_scan();
    let failed = engine.durably_owned_key_packages();
    assert!(
        matches!(failed, Err(EngineError::Storage(StorageError::Closed(_)))),
        "{failed:?}"
    );
}

/// The ownership read sees one snapshot (mdk#3273). A private KeyPackage
/// issued on another connection after the read listed the private records,
/// and before it scanned the bundles, is in neither, so it is never listed as
/// a KeyPackage this device publishes.
#[test]
fn a_private_key_package_issued_during_the_ownership_read_is_never_listed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("owned.sqlite");
    let key = storage_sqlite::SqlCipherKey::raw([0x42; 32]);
    let open = || SqliteAccountStorage::open_encrypted(&path, &key).expect("storage");
    let storage = FlakyGroupRecordStorage::new(open()).with_sqlite_reads();
    let name = b"alice-owned-snapshot";
    let mut engine = build_current_flaky_engine(storage.clone(), name);
    engine.fresh_key_package().expect("key package");
    let owned = engine.durably_owned_key_packages().unwrap();
    assert_eq!(owned.len(), 1);
    let mut issuer = EngineBuilder::new(open())
        .identity(pad32(name))
        .account_identity_proof_signer(proof_signer(name))
        .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
        .peeler(Box::new(MockPeeler))
        .build()
        .expect("build the issuing engine");

    storage.before_next_key_package_scan(move || {
        let issued = issuer.issue_private_key_packages(&[7; 32], 1, None, 1_000);
        assert_eq!(issued.unwrap(), 1);
    });
    assert_eq!(engine.durably_owned_key_packages().unwrap(), owned);

    assert_eq!(storage.stored_key_package_bundles().unwrap().len(), 2);
    assert_eq!(engine.durably_owned_key_packages().unwrap(), owned);
}

/// mdk#4181: the ReInit offer sweep that follows a forget is cleanup after
/// the committed wipe. When it fails, the forget still reports what happened
/// (the group is gone) instead of an error for a wipe already on disk.
#[test]
fn a_forget_whose_offer_sweep_fails_still_reports_the_wipe() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"))
            .with_sqlite_reads();
    let mut alice = build_current_flaky_engine(storage.clone(), b"alice-forget-sweep");
    let (group_id, _) = alice
        .create_group(CreateGroupRequest {
            name: "forget sweep".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .expect("create current-profile group");

    storage.set_fail_private_key_package_list(true);
    assert!(
        alice
            .forget_group_local(&group_id)
            .expect("forget reports the wipe")
    );
    storage.set_fail_private_key_package_list(false);

    assert!(alice.group_record(&group_id).is_err());
    assert!(storage.inner.get_group(&group_id).is_err());
}

#[test]
fn welcome_delivery_accessors_hide_quarantined_groups() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut alice = build_current_flaky_engine(storage.clone(), b"alice-quarantined-welcome");
    let mut bob = build_current_named_client(b"bob-quarantined-welcome");
    let bob_key_package = bob.fresh_key_package().expect("bob key package");
    let (group_id, result) = alice
        .create_group(CreateGroupRequest {
            name: "quarantined welcome".into(),
            description: String::new(),
            members: vec![bob_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .expect("create current-profile group");
    let welcome_id = match result {
        SendResult::FoundingGroupCreated { welcomes } => {
            seal_and_bind(&mut alice, &welcomes)
                .into_iter()
                .next()
                .expect("founding Welcome")
                .id
        }
        other => panic!("expected founding group creation, got {other:?}"),
    };
    assert_eq!(alice.outstanding_sent_welcomes().unwrap().len(), 1);
    drop(alice);

    storage.set_fail_get_group(true);
    let mut engine = build_current_flaky_engine(storage.clone(), b"alice-quarantined-welcome");
    engine
        .hydrate_all_stored_groups()
        .expect("unreadable group is quarantined");
    assert_eq!(
        engine.quarantined_groups(),
        vec![(
            group_id.clone(),
            GroupHydrationQuarantineReason::GroupRecordLoadFailed
        )]
    );

    // Make the underlying record readable again without retrying hydration.
    // The quarantine gate, rather than the transient storage failure, must
    // continue to hide every delivery accessor until explicit recovery.
    storage.set_fail_get_group(false);
    assert!(matches!(
        engine.stored_sent_welcome(&welcome_id),
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));
    assert!(matches!(
        engine.mark_sent_welcome_delivered(&welcome_id),
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));
    assert!(
        engine.outstanding_sent_welcomes().unwrap().is_empty(),
        "quarantined groups must not contribute outstanding Welcome work"
    );
    assert!(
        engine.tracked_outbound_welcome_ids().unwrap().is_empty(),
        "quarantined groups must not contribute tracked Welcome ids"
    );
    let index = engine.welcome_delivery_index().unwrap();
    assert!(index.outstanding.is_empty());
    assert!(index.tracked_ids.is_empty());
}

fn create_confirmed_group_flaky(engine: &mut Engine<FlakyGroupRecordStorage>) -> GroupId {
    let (group_id, send_result) = engine
        .create_group(CreateGroupRequest {
            name: "healthy".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .expect("create group");
    let SendResult::GroupCreated { pending, .. } = send_result else {
        panic!("expected group-created send result");
    };
    engine.confirm_published(pending).expect("confirm");
    group_id
}

#[test]
fn retry_recovers_a_transiently_quarantined_group() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut initial = build_flaky_engine(storage.clone());
    let group_id = create_confirmed_group_flaky(&mut initial);
    let group_epoch = initial.group_record(&group_id).unwrap().epoch;
    drop(initial);

    // Reopen with the Marmot record transiently unreadable: the group is
    // quarantined (GroupRecordLoadFailed) instead of aborting account open.
    storage.set_fail_get_group(true);
    let mut reopened = build_flaky_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydration quarantines the unreadable group, does not abort");

    assert!(matches!(
        reopened.epoch(&group_id),
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));
    let quarantined = reopened.quarantined_groups();
    assert_eq!(quarantined.len(), 1);
    assert_eq!(quarantined[0].0, group_id);
    assert_eq!(
        quarantined[0].1,
        GroupHydrationQuarantineReason::GroupRecordLoadFailed
    );
    reopened.drain_events();

    // The record becomes readable again (e.g. a completed DB restore). Retry
    // recovers the group: it is now live and leaves the quarantine list.
    storage.set_fail_get_group(false);
    let recovered = reopened
        .retry_hydrate_quarantined_group(&group_id)
        .expect("retry must not error for a quarantined id");
    assert!(recovered, "retry should report recovery");
    assert!(reopened.quarantined_groups().is_empty());
    assert_eq!(reopened.epoch(&group_id).unwrap(), group_epoch);

    let events = reopened.drain_events();
    // The recovery event must carry the real recovered epoch — not 0. Finding 3
    // (mdk#441): the engine previously re-read storage.get_group() and
    // unwrap_or_default()'d the epoch on error, which could silently emit
    // epoch 0. It now uses the epoch hydration established.
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupHydrationRecovered { group_id: gid, recovered_epoch }
                if gid == &group_id && *recovered_epoch == group_epoch
        )),
        "recovery event missing or carried the wrong epoch (expected {group_epoch:?}): {events:?}"
    );
}

#[test]
fn tombstone_read_failure_quarantines_instead_of_hydrating_live_state() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut initial = build_flaky_engine(storage.clone());
    let group_id = create_confirmed_group_flaky(&mut initial);
    drop(initial);

    storage.set_fail_disband_tombstone(true);
    let mut reopened = build_flaky_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("per-group tombstone failure is quarantined");

    assert_eq!(
        reopened.quarantined_groups(),
        vec![(
            group_id.clone(),
            GroupHydrationQuarantineReason::GroupRecordLoadFailed,
        )]
    );
    assert!(reopened.epoch_state(&group_id).is_none());

    storage.set_fail_disband_tombstone(false);
    assert!(
        reopened
            .retry_hydrate_quarantined_group(&group_id)
            .expect("retry succeeds")
    );
}

/// The announce-once marker fails safe. If the mark cannot be written the
/// terminal guard stays unannounced, so the next open replays `GroupDisbanded`
/// again — the pre-marker behavior — and the group is never quarantined over a
/// deduplication write. The opposite failure (a mark that sticks while the
/// replay is lost) is the one the design forbids.
#[test]
fn a_failed_announce_mark_replays_again_instead_of_quarantining() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut initial = build_flaky_engine(storage.clone());
    let group_id = create_confirmed_group_flaky(&mut initial);
    let epoch = initial.group_record(&group_id).unwrap().epoch;
    // The durable terminal guard a settled disband commits, born unannounced.
    storage
        .put_disband_tombstone(
            &group_id,
            &cgka_traits::DisbandTombstone {
                epoch,
                actor: MemberId::new(pad32(b"alice-hydration")),
                origin_commit_id: None,
                commit_digest: [0x7a; 32],
                local_was_committer_leaf: true,
                former_members: Vec::new(),
                announced: false,
            },
        )
        .expect("write terminal guard");
    drop(initial);

    let disband_replays = |engine: &mut Engine<FlakyGroupRecordStorage>| {
        engine
            .drain_events()
            .into_iter()
            .filter(|event| {
                matches!(
                    event,
                    GroupEvent::GroupStateChanged {
                        change: cgka_traits::engine::GroupStateChange::GroupDisbanded,
                        ..
                    }
                )
            })
            .count()
    };

    storage.set_fail_mark_disband_tombstone_announced(true);
    for open in 1..=2 {
        let mut reopened = build_flaky_engine(storage.clone());
        reopened
            .hydrate_all_stored_groups()
            .expect("an unmarkable guard must not fail account open");
        assert!(
            reopened.quarantined_groups().is_empty(),
            "open {open} quarantined a terminal group over a deduplication write"
        );
        assert_eq!(
            disband_replays(&mut reopened),
            1,
            "open {open} must keep replaying while the marker cannot be written"
        );
    }

    storage.set_fail_mark_disband_tombstone_announced(false);
    let mut recovering = build_flaky_engine(storage.clone());
    recovering.hydrate_all_stored_groups().expect("open");
    assert_eq!(disband_replays(&mut recovering), 1);
    drop(recovering);

    let mut settled = build_flaky_engine(storage.clone());
    settled.hydrate_all_stored_groups().expect("open");
    assert_eq!(
        disband_replays(&mut settled),
        0,
        "once the mark lands the guard must go silent"
    );
}

/// `retry_hydrate_quarantined_group` goes through `hydrate_one_stored_group`,
/// which is the call site where the guard row must be read *before* the group
/// record's `disbanded` mirror.
///
/// The mirror is written once, at settle, and never updated again — marking a
/// guard announced does not touch it. So a mirror-first read would re-announce
/// on every single retry, forever, for any group that keeps failing and
/// recovering. This pins the ordering: both copies start unannounced, the first
/// retry announces and marks the guard row, and the second retry is silent even
/// though the mirror still says otherwise.
#[test]
fn retrying_a_quarantined_terminal_group_announces_once_despite_a_stale_mirror() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut initial = build_flaky_engine(storage.clone());
    let group_id = create_confirmed_group_flaky(&mut initial);
    let mut record = initial.group_record(&group_id).unwrap();
    let guard = cgka_traits::DisbandTombstone {
        epoch: record.epoch,
        actor: MemberId::new(pad32(b"alice-hydration")),
        origin_commit_id: None,
        commit_digest: [0x3c; 32],
        local_was_committer_leaf: true,
        former_members: Vec::new(),
        announced: false,
    };
    // Both copies a settle writes, both unannounced — exactly what the durable
    // transaction in `settle_disband_after_convergence` leaves behind.
    storage
        .put_disband_tombstone(&group_id, &guard)
        .expect("write terminal guard");
    record.disbanded = Some(guard);
    storage
        .put_group_with_roster(&record, &CommittedMembers::of_members(&record.members))
        .expect("write mirror");
    drop(initial);

    let disband_replays = |engine: &mut Engine<FlakyGroupRecordStorage>| {
        engine
            .drain_events()
            .into_iter()
            .filter(|event| {
                matches!(
                    event,
                    GroupEvent::GroupStateChanged {
                        change: cgka_traits::engine::GroupStateChange::GroupDisbanded,
                        ..
                    }
                )
            })
            .count()
    };

    let mut replays_per_retry = Vec::new();
    for _ in 0..2 {
        // A transiently unreadable record quarantines the group at open.
        storage.set_fail_get_group(true);
        let mut engine = build_flaky_engine(storage.clone());
        engine.hydrate_all_stored_groups().expect("open");
        assert_eq!(
            engine.quarantined_groups(),
            vec![(
                group_id.clone(),
                GroupHydrationQuarantineReason::GroupRecordLoadFailed,
            )]
        );
        engine.drain_events();

        storage.set_fail_get_group(false);
        assert!(
            engine
                .retry_hydrate_quarantined_group(&group_id)
                .expect("retry succeeds")
        );
        replays_per_retry.push(disband_replays(&mut engine));
    }

    assert_eq!(
        replays_per_retry,
        vec![1, 0],
        "the retry path must read the guard row, not the never-updated mirror"
    );
    assert!(
        storage
            .disband_tombstone(&group_id)
            .unwrap()
            .expect("guard survives")
            .announced
    );
}

#[test]
fn pending_fanout_is_not_exposed_until_hydration_fully_succeeds() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut initial = build_flaky_engine(storage.clone());
    let group_id = create_confirmed_group_flaky(&mut initial);
    let baseline_epoch = initial.epoch(&group_id).unwrap();
    let staged = initial
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("pending fanout".into()),
            description: None,
        })
        .expect("stage update");
    let (message, pending) = match staged {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected group evolution, got {other:?}"),
    };
    let transport_group_id = match &message.envelope {
        TransportEnvelope::GroupMessage { transport_group_id } => transport_group_id.clone(),
        other => panic!("expected group message, got {other:?}"),
    };
    let fanout = OutboundFanout::stage(
        TransportPublishRequest {
            account_id: initial.self_id(),
            message,
            target: TransportPublishTarget::Group {
                group_id: group_id.clone(),
                transport_group_id,
                endpoints: vec![TransportEndpoint("wss://hydrate.example".into())],
            },
            required_acks: 1,
        },
        Some(pending),
        Some(group_id.clone()),
        0,
    )
    .expect("stage frozen fanout");
    initial
        .put_outbound_fanout(&fanout)
        .expect("persist frozen fanout");
    drop(initial);

    // Fail after the durable pending candidate has been fully validated. The
    // group is quarantined, but no pending lifecycle may escape into memory.
    storage.set_fail_list_queued_outbound_intents(true);
    let mut reopened = build_flaky_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("per-group failure is quarantined");
    assert!(matches!(
        reopened.quarantined_groups().as_slice(),
        [(id, GroupHydrationQuarantineReason::GroupRecordLoadFailed)] if id == &group_id
    ));
    assert!(
        reopened.outbound_fanouts().unwrap().is_empty(),
        "runtime fanout resumption must hide quarantined groups"
    );
    assert_eq!(
        storage.list_outbound_fanouts().unwrap().len(),
        1,
        "quarantine must retain the durable fanout for a later retry"
    );
    assert!(matches!(
        reopened.put_outbound_fanout(&fanout),
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));
    assert!(matches!(
        reopened.delete_outbound_fanout(fanout.message_id()),
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));
    let mut confirm_candidate = fanout.clone();
    assert!(matches!(
        reopened
            .confirm_published_fanout(pending, &mut confirm_candidate)
            ,
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));
    let mut rollback_candidate = fanout.clone();
    assert!(matches!(
        reopened
            .publish_failed_fanout(pending, &mut rollback_candidate, RollbackPass::Later)
            ,
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));

    // A clean retry restores the pending lifecycle exactly once. This would
    // fail if the first hydration had already registered it before the later
    // storage read failed.
    storage.set_fail_list_queued_outbound_intents(false);
    assert!(
        reopened
            .retry_hydrate_quarantined_group(&group_id)
            .expect("retry hydration"),
        "healthy retry must recover the quarantined group"
    );
    assert_eq!(reopened.pending_group_id(pending).unwrap(), group_id);
    let mut recovered_fanout = reopened
        .outbound_fanouts()
        .unwrap()
        .into_iter()
        .next()
        .expect("recovered durable fanout");
    recovered_fanout
        .mark_attempt_started(0)
        .expect("start recovered attempt");
    reopened
        .put_outbound_fanout(&recovered_fanout)
        .expect("persist recovered attempt");
    // A definitive refusal of the recovered attempt: a commit a relay may hold
    // never rolls back (mdk#1577).
    recovered_fanout
        .record_target_failure(
            0,
            cgka_traits::TransportEndpointFailure {
                endpoint: TransportEndpoint("wss://hydrate.example".into()),
                reason: "invalid: refused".into(),
                kind: cgka_traits::TransportEndpointFailureKind::TerminalRejected,
                rejection_category: None,
                size_class: None,
                required_pow_difficulty: None,
                pre_send: false,
            },
        )
        .expect("refuse recovered attempt");
    reopened
        .put_outbound_fanout(&recovered_fanout)
        .expect("persist recovered failure");
    reopened
        .publish_failed_fanout(pending, &mut recovered_fanout, RollbackPass::Later)
        .expect("recovered pending can roll back");
    assert_eq!(reopened.epoch(&group_id).unwrap(), baseline_epoch);
}

#[test]
fn retry_keeps_group_quarantined_when_still_unhealthy() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut initial = build_flaky_engine(storage.clone());
    let group_id = create_confirmed_group_flaky(&mut initial);
    drop(initial);

    storage.set_fail_get_group(true);
    let mut reopened = build_flaky_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydration quarantines the unreadable group");
    reopened.drain_events();

    // Still unhealthy at retry time: stays quarantined, returns Ok(false), and
    // emits no recovery event.
    let recovered = reopened
        .retry_hydrate_quarantined_group(&group_id)
        .expect("retry on a still-broken group is Ok(false), not Err");
    assert!(!recovered);
    assert_eq!(reopened.quarantined_groups().len(), 1);
    assert!(matches!(
        reopened.epoch(&group_id),
        Err(EngineError::UnknownGroup(_))
    ));
    let events = reopened.drain_events();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, GroupEvent::GroupHydrationRecovered { .. })),
        "no recovery event should be emitted on a failed retry: {events:?}"
    );
}

/// A retry that fails *after* hydration wrote the epoch entry must leave none
/// behind. `live_group_ids` filters on entry presence, so a surviving entry
/// projects a still-quarantined group as healthy and the account maintenance
/// sweep reaches it. The open-time path clears the entry inside
/// `quarantine_stored_group_on_hydrate`; the retry arm has to clear it itself,
/// because it deliberately skips that path's quarantine event.
#[test]
fn failed_retry_clears_the_epoch_entry_hydration_already_wrote() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut initial = build_flaky_engine(storage.clone());
    let group_id = create_confirmed_group_flaky(&mut initial);
    drop(initial);

    storage.set_fail_get_group(true);
    let mut reopened = build_flaky_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydration quarantines the unreadable group");
    reopened.drain_events();

    // The record reads fine now, so hydration gets as far as writing the epoch
    // entry before failing on the disband-request probe that follows it.
    storage.set_fail_get_group(false);
    assert!(reopened.live_group_ids().unwrap().is_empty());
    storage.set_fail_disband_request(true);
    assert!(
        !reopened
            .retry_hydrate_quarantined_group(&group_id)
            .expect("a late per-group failure re-quarantines, it does not error")
    );
    storage.set_fail_disband_request(false);

    assert_eq!(reopened.quarantined_groups().len(), 1);
    assert!(
        reopened.live_group_ids().unwrap().is_empty(),
        "a group that stayed quarantined must hold no epoch entry"
    );
}

#[test]
fn a_failed_retry_republishes_a_restored_evolution_exactly_once() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut initial = build_flaky_engine(storage.clone());
    let group_id = create_confirmed_group_flaky(&mut initial);
    // Stage a self-update and lose the process before resolving it: the
    // durable evolution stays `Prepared` with its exact signed commit row and
    // the OpenMLS pending commit survives, so hydration restores it.
    let staged = match initial
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .expect("stage self-update")
    {
        SendResult::GroupEvolution { msg, .. } => msg,
        other => panic!("expected group evolution, got {other:?}"),
    };
    drop(initial);

    storage.set_fail_get_group(true);
    let mut reopened = build_flaky_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydration quarantines the unreadable group");
    reopened.drain_events();
    assert!(
        reopened.drain_auto_publish().is_empty(),
        "a quarantined group must not restore publish work"
    );
    storage.set_fail_get_group(false);

    // The first retry restores the evolution and then fails on the last read.
    storage.set_fail_disband_request(true);
    assert!(
        !reopened
            .retry_hydrate_quarantined_group(&group_id)
            .expect("a late per-group failure re-quarantines, it does not error"),
    );
    storage.set_fail_disband_request(false);
    assert!(
        reopened.drain_auto_publish().is_empty(),
        "a group that stayed quarantined owes no publish work"
    );
    assert_eq!(
        storage
            .inner
            .list_group_evolutions_for_group(&group_id)
            .expect("evolutions")[0]
            .pending_ref,
        None,
        "a pending ref that can no longer resolve must not stay on the durable evolution"
    );

    assert!(
        reopened
            .retry_hydrate_quarantined_group(&group_id)
            .expect("retry"),
        "the second retry recovers the group"
    );

    let republished = reopened.drain_auto_publish();
    assert_eq!(
        republished.len(),
        1,
        "one evolution owes exactly one publish, however many retries it took"
    );
    assert_eq!(republished[0].msg.id, staged.id);
    let evolutions = storage
        .inner
        .list_group_evolutions_for_group(&group_id)
        .expect("evolutions");
    assert_eq!(evolutions.len(), 1);
    assert_eq!(
        evolutions[0].pending_ref,
        Some(republished[0].pending),
        "the durable evolution must point at the pending ref that was handed out"
    );
    reopened
        .confirm_published(republished[0].pending)
        .expect("confirm the republished evolution");
    assert_eq!(reopened.epoch(&group_id).unwrap(), EpochId(1));
}

/// A hydration that restored a pending commit's queued-intent link and then
/// failed drops the link with the rest of what it restored (mdk#2332). Kept,
/// it would mark the intent in flight under a pending ref nothing resolves any
/// more, and the drain would pass the intent over.
#[test]
fn a_discarded_hydration_drops_the_queued_intent_link_it_restored() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut initial = build_flaky_engine(storage.clone());
    let group_id = create_confirmed_group_flaky(&mut initial);
    let (message, pending) = match initial
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("linked".into()),
            description: None,
        })
        .expect("stage update")
    {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected group evolution, got {other:?}"),
    };
    let TransportEnvelope::GroupMessage { transport_group_id } = &message.envelope else {
        panic!("expected group message, got {:?}", message.envelope)
    };
    let intent_id = MessageId::new(b"discarded-hydration-link".to_vec());
    storage
        .inner
        .put_queued_outbound_intent(&QueuedOutboundIntent {
            id: intent_id.clone(),
            group_id: group_id.clone(),
            intent: SendIntent::UpdateGroupData {
                group_id: group_id.clone(),
                name: Some("linked".into()),
                description: None,
            },
            created_at_ms: 0,
            reissue_attempts: 0,
        })
        .expect("queue the intent");
    let mut fanout = OutboundFanout::stage(
        TransportPublishRequest {
            account_id: initial.self_id(),
            message: message.clone(),
            target: TransportPublishTarget::Group {
                group_id: group_id.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: vec![TransportEndpoint("wss://hydrate.example".into())],
            },
            required_acks: 1,
        },
        Some(pending),
        Some(group_id.clone()),
        0,
    )
    .expect("stage frozen fanout");
    fanout
        .set_queued_intent(intent_id.clone())
        .expect("name the intent");
    initial
        .put_outbound_fanout(&fanout)
        .expect("persist frozen fanout");
    drop(initial);

    // Hydration restores the pending commit and its link, then fails on the
    // last read.
    storage.set_fail_disband_request(true);
    let mut reopened = build_flaky_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("a late per-group failure is quarantined");
    assert_eq!(reopened.quarantined_groups().len(), 1);
    assert_eq!(reopened.drained_queued_intent_id(pending), None);

    storage.set_fail_disband_request(false);
    assert!(
        reopened
            .retry_hydrate_quarantined_group(&group_id)
            .expect("retry"),
        "a healthy retry recovers the group"
    );
    assert_eq!(reopened.drained_queued_intent_id(pending), Some(intent_id));
}

#[test]
fn retry_for_unknown_group_errors() {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut engine = build_flaky_engine(storage);
    let unknown = GroupId::new(b"never-quarantined".to_vec());
    assert!(matches!(
        engine.retry_hydrate_quarantined_group(&unknown),
        Err(EngineError::UnknownGroup(id)) if id == unknown
    ));
}

// ── Quarantine enforcement on the live data path (mdk#364 / #365) ──

fn build_named_client(name: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let engine = EngineBuilder::new(storage.clone())
        .legacy_compatibility_profile()
        .identity(pad32(name))
        .account_identity_proof_signer(proof_signer(name))
        .peeler(Box::new(MockPeeler))
        .build()
        .expect("build client");
    (engine, storage)
}

fn route(msg: TransportMessage, group_id: &GroupId) -> TransportMessage {
    match msg.envelope {
        TransportEnvelope::Welcome { .. } => msg,
        TransportEnvelope::GroupMessage { .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
    }
}

fn welcome_for(welcomes: &[TransportMessage], name: &[u8]) -> TransportMessage {
    let recipient = MemberId::new(pad32(name));
    welcomes
        .iter()
        .find(|welcome| {
            matches!(&welcome.envelope, TransportEnvelope::Welcome { recipient: r } if *r == recipient)
        })
        .cloned()
        .expect("welcome for recipient")
}

fn evolution(result: SendResult) -> (TransportMessage, cgka_traits::engine_state::PendingStateRef) {
    match result {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected group evolution, got {other:?}"),
    }
}

/// Shared setup: alice (flaky storage) creates a group with bob as
/// member+admin; bob joins; alice reopens with `get_group` failing so the
/// group is quarantined (`GroupRecordLoadFailed`) while its OpenMLS state
/// stays fully intact; then storage is un-failed again. What blocks activity
/// afterwards is the quarantine gate, not broken storage. Returns
/// (quarantined alice, alice storage handle, bob, group id).
fn quarantined_alice_with_live_bob() -> (
    Engine<FlakyGroupRecordStorage>,
    FlakyGroupRecordStorage,
    Engine<SqliteAccountStorage>,
    GroupId,
) {
    let storage =
        FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory_for_test().expect("storage"));
    let mut alice = build_flaky_engine(storage.clone());
    let (mut bob, _bob_storage) = build_named_client(b"bob-quarantine");

    let bob_kp = bob.fresh_key_package().expect("bob key package");
    let (group_id, send_result) = alice
        .create_group(CreateGroupRequest {
            name: "quarantine-enforcement".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .expect("create group");
    let SendResult::GroupCreated { pending, welcomes } = send_result else {
        panic!("expected group-created send result");
    };
    let welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).expect("confirm");
    join_raw(&mut bob, welcome_for(&welcomes, b"bob-quarantine")).expect("bob joins");
    bob.drain_events();
    drop(alice);

    storage.set_fail_get_group(true);
    let mut reopened = build_flaky_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydration quarantines the unreadable group");
    assert_eq!(
        reopened.quarantined_groups(),
        vec![(
            group_id.clone(),
            GroupHydrationQuarantineReason::GroupRecordLoadFailed
        )]
    );
    reopened.drain_events();
    storage.set_fail_get_group(false);

    (reopened, storage, bob, group_id)
}

/// A valid inbound commit authored by bob (admin) inviting carol; advances
/// the group from epoch 1 to epoch 2.
fn bob_invites_carol(
    bob: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
) -> TransportMessage {
    let (mut carol, _carol_storage) = build_named_client(b"carol-quarantine");
    let carol_kp = carol.fresh_key_package().expect("carol key package");
    let invite = bob
        .send(cgka_traits::engine::SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .expect("bob invites carol");
    let (commit, pending) = evolution(invite);
    bob.confirm_published(pending).expect("bob confirms");
    route(commit, group_id)
}

/// The #707 acceptance-criterion test: a quarantined group rejects a valid
/// inbound commit on `ingest`, retains the input durably for post-repair
/// replay, stays quarantined, and both `epoch()` and `members()` report it
/// vanished — no `set_stable` resurrection out of band.
#[test]
fn quarantined_group_rejects_valid_inbound_commit_on_do_ingest() {
    let (mut alice, storage, mut bob, group_id) = quarantined_alice_with_live_bob();
    let commit = bob_invites_carol(&mut bob, &group_id);

    let outcome = alice.ingest(commit.clone()).expect("ingest classifies");
    assert!(
        matches!(
            outcome,
            cgka_traits::ingest::IngestOutcome::LocalState {
                state: cgka_traits::ingest::LocalIngestState::Quarantined
            }
        ),
        "expected Stale::Quarantined, got {outcome:?}"
    );

    // Still quarantined, still vanished on every accessor.
    assert_eq!(alice.quarantined_groups().len(), 1);
    assert!(matches!(
        alice.epoch(&group_id),
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));
    assert!(matches!(
        alice.members(&group_id),
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));

    // The commit is retained durably as the post-repair replay buffer.
    let record = storage.get_message(&commit.id).expect("commit retained");
    assert_eq!(record.state, MessageState::PeelDeferred);

    // No epoch_manager resurrection happened as a side effect.
    assert!(matches!(
        alice.epoch(&group_id),
        Err(EngineError::UnknownGroup(_))
    ));
}

#[test]
fn quarantined_group_blocks_convergence_and_send() {
    let (mut alice, _storage, _bob, group_id) = quarantined_alice_with_live_bob();

    assert!(matches!(
        alice
            .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
            ,
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));
    assert!(matches!(
        alice.advance_convergence_inputs(&group_id),
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));

    let result = alice
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("quarantined convergence reports a blocked no-op run");
    assert_eq!(
        result.convergence_status,
        cgka_engine::canonicalization::ConvergenceStatus::Blocked
    );
    assert!(result.errors.is_empty());
    assert!(result.accepted_commits.is_empty());

    assert!(matches!(
        alice
            .send(cgka_traits::engine::SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: b"blocked".to_vec(),
                expected_epoch: None,
                only_to_members: None,
            })
            ,
        Err(EngineError::UnknownGroup(id)) if id == group_id
    ));

    // Nothing above re-activated the group.
    assert!(matches!(
        alice.epoch(&group_id),
        Err(EngineError::UnknownGroup(_))
    ));
    assert_eq!(alice.quarantined_groups().len(), 1);
}

#[test]
fn quarantined_group_accessors_all_report_unknown_group() {
    let (mut alice, storage, mut bob, group_id) = quarantined_alice_with_live_bob();
    let component = cgka_traits::app_components::GROUP_ADMIN_POLICY_COMPONENT_ID;
    let package = bob.fresh_key_package().expect("healthy candidate");
    let state_before = storage
        .inner
        .group_replay_state_fingerprint(&group_id)
        .expect("state before admission query")
        .expect("SQLite tracks group state");
    let requirements = alice.invite_key_package_requirements(&group_id);
    assert!(
        storage
            .inner
            .group_replay_state_fingerprint(&group_id)
            .expect("state after admission query")
            == Some(state_before),
        "admission query must not change durable group state"
    );

    let unknown = |result: Result<(), EngineError>, name: &str| {
        assert!(
            matches!(&result, Err(EngineError::UnknownGroup(id)) if *id == group_id),
            "{name} must report UnknownGroup for a quarantined group, got {result:?}"
        );
    };

    unknown(
        alice.app_components(&group_id, &[component]).map(drop),
        "app_components",
    );
    unknown(alice.epoch_pin(&group_id).map(drop), "epoch_pin");
    unknown(alice.own_leaf_hash(&group_id).map(drop), "own_leaf_hash");
    unknown(alice.check_group_live(&group_id), "check_group_live");

    let roster = cgka_traits::app_components::DeviceRosterV1::default();
    unknown(
        alice
            .member_device_tag_claim(&group_id, EpochId(0), 0, &roster)
            .map(drop),
        "member_device_tag_claim",
    );
    unknown(
        alice
            .member_device_tag_claim_at(&group_id, EpochId(0), 0, &roster)
            .map(drop),
        "member_device_tag_claim_at",
    );
    unknown(
        alice.own_account_leaf_claims(&group_id, &roster).map(drop),
        "own_account_leaf_claims",
    );
    unknown(
        alice
            .own_account_leaves_tagged_by(&group_id, &[0; 32], &[])
            .map(drop),
        "own_account_leaves_tagged_by",
    );

    unknown(alice.members(&group_id).map(drop), "members");
    unknown(alice.epoch(&group_id).map(drop), "epoch");
    assert!(
        alice.epoch_state(&group_id).is_none(),
        "epoch_state must hide quarantined groups"
    );
    unknown(alice.group_record(&group_id).map(drop), "group_record");
    unknown(alice.admin_pubkeys(&group_id).map(drop), "admin_pubkeys");
    unknown(alice.group_context(&group_id).map(drop), "group_context");
    unknown(
        alice.app_component(&group_id, component).map(drop),
        "app_component",
    );
    unknown(
        alice
            .feature_status(&group_id, &Feature("self-remove"))
            .map(drop),
        "feature_status",
    );
    unknown(
        alice.upgradeable_capabilities(&group_id).map(drop),
        "upgradeable_capabilities",
    );
    unknown(
        alice.disbanding_support_blockers(&group_id).map(drop),
        "disbanding_support_blockers",
    );
    unknown(
        alice.upgrade_group_capabilities(&group_id).map(drop),
        "upgrade_group_capabilities",
    );
    unknown(alice.own_leaf_index(&group_id).map(drop), "own_leaf_index");
    unknown(alice.leave_blocked(&group_id).map(drop), "leave_blocked");
    unknown(
        alice
            .safe_export_secret_with_epoch(&group_id, component)
            .map(drop),
        "safe_export_secret_with_epoch",
    );
    unknown(
        alice
            .current_safe_export_epoch(&group_id, component)
            .map(drop),
        "current_safe_export_epoch",
    );
    unknown(
        alice.safe_export_secret(&group_id, component).map(drop),
        "safe_export_secret",
    );

    // Healing storage alone did not promote the group. Explicit recovery
    // makes the same query serve a usable admission snapshot again.
    assert_eq!(
        alice.quarantined_groups(),
        vec![(
            group_id.clone(),
            GroupHydrationQuarantineReason::GroupRecordLoadFailed
        )]
    );
    assert!(alice.retry_hydrate_quarantined_group(&group_id).unwrap());
    alice
        .invite_key_package_requirements(&group_id)
        .expect("requirements after recovery")
        .validate(&package)
        .expect("recovered group's candidate is admissible");
    unknown(requirements.map(drop), "invite_key_package_requirements");
}

/// After repair, input retained while quarantined replays through the
/// existing deferred-peel machinery and the group catches up to the commit.
#[test]
fn repair_replays_buffered_commit_and_group_catches_up() {
    let (mut alice, storage, mut bob, group_id) = quarantined_alice_with_live_bob();
    let commit = bob_invites_carol(&mut bob, &group_id);

    let outcome = alice.ingest(commit.clone()).expect("ingest classifies");
    assert!(matches!(
        outcome,
        cgka_traits::ingest::IngestOutcome::LocalState {
            state: cgka_traits::ingest::LocalIngestState::Quarantined
        }
    ));

    let recovered = alice
        .retry_hydrate_quarantined_group(&group_id)
        .expect("retry runs");
    assert!(recovered, "storage is healthy again; retry must recover");
    assert!(alice.quarantined_groups().is_empty());

    // Repair scheduled the group for the app's convergence drain.
    let scheduled = alice.drain_pending_convergence_groups();
    assert!(
        scheduled.contains(&group_id),
        "repair must schedule the recovered group for convergence, got {scheduled:?}"
    );

    alice
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .expect("post-repair drain replays retained input");

    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(2));
    assert_eq!(alice.members(&group_id).unwrap().len(), 3);
    let record = storage.get_message(&commit.id).expect("replayed row");
    assert_eq!(record.state, MessageState::Processed);
}

/// An authenticated re-join welcome for a quarantined id clears the
/// quarantine: the welcome re-validated every leaf and wrote fresh state —
/// strictly stronger than `retry_hydrate_quarantined_group`. Blocking it
/// would permanently strand a group whose stored state is unrecoverable.
#[test]
fn rejoin_welcome_clears_quarantine() {
    // Bob owns the real group; alice has a corrupted partial copy (Marmot
    // record without OpenMLS state) that quarantines as OpenMlsGroupMissing.
    let (mut bob, _bob_storage) = build_named_client(b"bob-rejoin");
    let (group_id, send_result) = bob
        .create_group(CreateGroupRequest {
            name: "rejoin-clears-quarantine".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .expect("bob creates group");
    let SendResult::GroupCreated { pending, .. } = send_result else {
        panic!("expected group-created send result");
    };
    bob.confirm_published(pending).expect("bob confirms");

    let alice_storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut alice = EngineBuilder::new(alice_storage.clone())
        .legacy_compatibility_profile()
        .identity(pad32(b"alice-rejoin"))
        .account_identity_proof_signer(proof_signer(b"alice-rejoin"))
        .peeler(Box::new(MockPeeler))
        .build()
        .expect("build alice");
    insert_marmot_group_without_openmls_state(&alice_storage, &group_id, "corrupted-copy", 1);
    alice
        .hydrate_all_stored_groups()
        .expect("hydration quarantines the corrupted copy");
    assert_eq!(
        alice.quarantined_groups(),
        vec![(
            group_id.clone(),
            GroupHydrationQuarantineReason::OpenMlsGroupMissing
        )]
    );
    alice.drain_events();

    // Bob invites alice into the real group; the welcome carries the same id.
    let alice_kp = alice.fresh_key_package().expect("alice key package");
    let invite = bob
        .send(cgka_traits::engine::SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![alice_kp],
            initial_admins: vec![],
        })
        .expect("bob invites alice");
    let SendResult::GroupEvolution {
        pending, welcomes, ..
    } = invite
    else {
        panic!("expected group evolution with welcomes");
    };
    let welcomes = seal_and_bind(&mut bob, &welcomes);
    bob.confirm_published(pending).expect("bob confirms");
    let joined = join_raw(&mut alice, welcome_for(&welcomes, b"alice-rejoin"))
        .expect("authenticated re-join succeeds for a quarantined id");
    assert_eq!(joined, group_id);

    assert!(alice.quarantined_groups().is_empty());
    assert!(alice.epoch(&group_id).is_ok());
    assert!(alice.members(&group_id).is_ok());
    let events = alice.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupHydrationRecovered { group_id: gid, .. } if gid == &group_id
        )),
        "re-join must emit GroupHydrationRecovered: {events:?}"
    );
}

/// Regression for mdk#707 review finding 1: input retained while
/// quarantined and replayed by `do_join_welcome`'s `replay_buffered_messages`
/// must be retired from the deferred queue on a successful or terminal
/// outcome — not left durably `PeelDeferred` holding a per-group cap slot.
#[test]
fn rejoin_welcome_replays_and_retires_quarantine_retained_input() {
    // Bob owns the real group; alice has a corrupted partial copy that
    // quarantines as OpenMlsGroupMissing.
    let (mut bob, _bob_storage) = build_named_client(b"bob-replay");
    let (group_id, send_result) = bob
        .create_group(CreateGroupRequest {
            name: "rejoin-replays-retained".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .expect("bob creates group");
    let SendResult::GroupCreated { pending, .. } = send_result else {
        panic!("expected group-created send result");
    };
    bob.confirm_published(pending).expect("bob confirms");

    let alice_storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut alice = EngineBuilder::new(alice_storage.clone())
        .legacy_compatibility_profile()
        .identity(pad32(b"alice-replay"))
        .account_identity_proof_signer(proof_signer(b"alice-replay"))
        .peeler(Box::new(MockPeeler))
        .build()
        .expect("build alice");
    insert_marmot_group_without_openmls_state(&alice_storage, &group_id, "corrupted-copy", 1);
    alice
        .hydrate_all_stored_groups()
        .expect("hydration quarantines the corrupted copy");
    assert_eq!(alice.quarantined_groups().len(), 1);
    alice.drain_events();

    // A group message arrives while alice is quarantined: it is retained as a
    // PeelDeferred replay-buffer row.
    let retained_commit = bob_invites_carol(&mut bob, &group_id);
    let outcome = alice
        .ingest(retained_commit.clone())
        .expect("quarantine gate classifies");
    assert!(matches!(
        outcome,
        cgka_traits::ingest::IngestOutcome::LocalState {
            state: cgka_traits::ingest::LocalIngestState::Quarantined
        }
    ));
    let deferred_before = alice_storage
        .list_messages(&group_id, EpochId(0))
        .unwrap()
        .into_iter()
        .filter(|record| record.state == MessageState::PeelDeferred)
        .count();
    assert_eq!(
        deferred_before, 1,
        "retained input must be a PeelDeferred row"
    );

    // Bob re-invites alice; the authenticated welcome clears the quarantine
    // and do_join_welcome replays the retained input.
    let alice_kp = alice.fresh_key_package().expect("alice key package");
    let invite = bob
        .send(cgka_traits::engine::SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![alice_kp],
            initial_admins: vec![],
        })
        .expect("bob invites alice");
    let SendResult::GroupEvolution {
        pending, welcomes, ..
    } = invite
    else {
        panic!("expected group evolution with welcomes");
    };
    let welcomes = seal_and_bind(&mut bob, &welcomes);
    bob.confirm_published(pending).expect("bob confirms");
    join_raw(&mut alice, welcome_for(&welcomes, b"alice-replay")).expect("re-join succeeds");

    assert!(alice.quarantined_groups().is_empty());
    let deferred_after = alice_storage
        .list_messages(&group_id, EpochId(0))
        .unwrap()
        .into_iter()
        .filter(|record| record.state == MessageState::PeelDeferred)
        .count();
    assert_eq!(
        deferred_after, 0,
        "replay must retire the retained deferred row, not leave it holding a cap slot"
    );
}

// mdk#152: session open must not re-verify an unchanged group's
// account-identity proofs on every open. After a successful hydration the
// engine persists a content-bound validation marker; reopening an unchanged
// group finds the marker already set so the per-leaf schnorr re-verification is
// skipped, and the group still hydrates to the same epoch.
#[test]
fn hydration_persists_validation_marker_and_unchanged_group_reopens() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let group = create_confirmed_group(&mut initial);
    let epoch = storage.get_group(&group).unwrap().epoch;
    drop(initial);

    // No marker before the first hydration.
    assert_eq!(
        storage.validated_tree_marker(&group).expect("read marker"),
        None,
        "marker should not exist before any hydration"
    );

    let mut first = build_engine(storage.clone());
    first.hydrate_all_stored_groups().expect("first hydration");
    assert_eq!(first.epoch(&group).unwrap(), epoch);

    // First open validated the tree and persisted a marker.
    let marker = storage
        .validated_tree_marker(&group)
        .expect("read marker")
        .expect("marker should be persisted after a validating hydration");
    drop(first);

    // Reopening an unchanged group hydrates fine; the marker is unchanged
    // because the tree bytes are identical.
    let mut second = build_engine(storage.clone());
    second
        .hydrate_all_stored_groups()
        .expect("second hydration of unchanged group");
    assert_eq!(second.epoch(&group).unwrap(), epoch);
    assert_eq!(
        storage.validated_tree_marker(&group).expect("read marker"),
        Some(marker),
        "marker for an unchanged group must be stable across opens"
    );
}

// mdk#969: a crash after the retained-anchor probe durably rewinds the live
// group leaves its pre-probe snapshot behind. Hydration must restore that
// snapshot before it reads either the Marmot record or the OpenMLS group.
#[test]
fn hydration_recovers_interrupted_retained_anchor_probe() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let group_id = create_confirmed_group(&mut initial);
    let live_group = storage.get_group(&group_id).expect("live group");
    let (live_message, live_queued) = seed_probe_work_rows(&storage, &group_id, 1);

    let mut historical_group = live_group.clone();
    historical_group.name = "historical anchor".into();
    historical_group.epoch = EpochId(live_group.epoch.0.saturating_sub(1));
    storage
        .put_group(&historical_group)
        .expect("plant historical group record");
    storage
        .create_group_state_snapshot(&group_id, "test-historical-anchor")
        .expect("capture historical anchor");

    storage.put_group(&live_group).expect("restore live record");
    storage
        .create_group_state_snapshot(&group_id, "openmls-retained-probe-test-crash")
        .expect("capture pre-probe live state");
    storage
        .rollback_group_state_to_snapshot(&group_id, "test-historical-anchor")
        .expect("simulate committed probe rewind");
    drop(initial);

    assert_eq!(
        storage.get_group(&group_id).expect("rewound group"),
        historical_group,
        "fixture must start in the crash-stranded historical state"
    );

    let mut reopened = build_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydrate recovers orphaned probe");

    assert_eq!(
        storage.get_group(&group_id).expect("recovered group"),
        live_group,
        "hydrate must restore the pre-probe live state"
    );
    assert_eq!(
        reopened.epoch(&group_id).expect("hydrated epoch"),
        live_group.epoch
    );
    assert_probe_work_rows(&storage, &live_message, &live_queued);
    assert!(
        !storage
            .list_group_snapshots(&group_id)
            .expect("list snapshots")
            .iter()
            .any(|name| name.starts_with("openmls-retained-probe-")),
        "recovered probe snapshot must be released"
    );
}

// The deferred-peel sweep rewinds the live group exactly as the pass does, to
// enumerate the candidate branches whose state reads a rival branch's traffic.
// A crash mid-rewind must be recovered on the same rail.
#[test]
fn hydration_recovers_interrupted_candidate_branch_probe() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let group_id = create_confirmed_group(&mut initial);
    let live_group = storage.get_group(&group_id).expect("live group");

    let mut historical_group = live_group.clone();
    historical_group.name = "historical anchor".into();
    historical_group.epoch = EpochId(live_group.epoch.0.saturating_sub(1));
    storage
        .put_group(&historical_group)
        .expect("plant historical group record");
    storage
        .create_group_snapshot(&group_id, "test-historical-anchor")
        .expect("capture legacy full historical anchor");

    storage.put_group(&live_group).expect("restore live record");
    let (live_message, live_queued) = seed_probe_work_rows(&storage, &group_id, 2);
    storage
        .create_group_snapshot(&group_id, "openmls-branch-probe-test-crash")
        .expect("capture legacy full pre-probe live state");
    storage
        .rollback_group_to_snapshot(&group_id, "test-historical-anchor")
        .expect("simulate legacy full probe rewind");
    drop(initial);

    assert!(
        matches!(
            storage.get_message(&live_message.id),
            Err(StorageError::NotFound)
        ),
        "legacy full rewind must strand the historical message image before recovery"
    );
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .expect("stranded queued intents")
            .is_empty(),
        "legacy full rewind must strand the historical queue image before recovery"
    );

    let mut reopened = build_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydrate recovers orphaned probe");

    assert_eq!(
        storage.get_group(&group_id).expect("recovered group"),
        live_group,
        "hydrate must restore the pre-probe live state"
    );
    assert_probe_work_rows(&storage, &live_message, &live_queued);
    assert!(
        !storage
            .list_group_snapshots(&group_id)
            .expect("list snapshots")
            .iter()
            .any(|name| name.starts_with("openmls-branch-probe-")),
        "recovered probe snapshot must be released"
    );
    assert_reader_recovers_after_refusal(SnapshotOperation::Restore);
}

// The past-peel rewind is the third shape: the deferred-peel sweep rewinds the
// live group onto a retained anchor to derive the exporter context that reads a
// late message. A crash inside that window strands the anchor image as live
// state, so hydration must restore the pre-rewind tip instead of adopting the
// rewound epoch as this device's own.
#[test]
fn hydration_recovers_interrupted_past_peel_rewind() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let group_id = create_confirmed_group(&mut initial);
    let live_group = storage.get_group(&group_id).expect("live group");
    let (live_message, live_queued) = seed_probe_work_rows(&storage, &group_id, 3);

    let mut historical_group = live_group.clone();
    historical_group.name = "historical anchor".into();
    historical_group.epoch = EpochId(live_group.epoch.0.saturating_sub(1));
    storage
        .put_group(&historical_group)
        .expect("plant historical group record");
    storage
        .create_group_state_snapshot(&group_id, "test-historical-anchor")
        .expect("capture historical anchor");

    storage.put_group(&live_group).expect("restore live record");
    storage
        .create_group_state_snapshot(&group_id, "peel-restore-test-crash")
        .expect("capture pre-rewind live state");
    storage
        .rollback_group_state_to_snapshot(&group_id, "test-historical-anchor")
        .expect("simulate committed past-peel rewind");
    drop(initial);

    let mut reopened = build_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydrate recovers orphaned past-peel rewind");

    assert_eq!(
        storage.get_group(&group_id).expect("recovered group"),
        live_group,
        "hydrate must restore the pre-rewind live state"
    );
    assert_eq!(
        reopened.epoch(&group_id).expect("hydrated epoch"),
        live_group.epoch
    );
    let events = reopened.drain_events();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, GroupEvent::PendingCommitRecovered { .. })),
        "a recovered rewind must not be mistaken for a crashed publish; got {events:?}"
    );
    assert_probe_work_rows(&storage, &live_message, &live_queued);
    assert!(
        !storage
            .list_group_snapshots(&group_id)
            .expect("list snapshots")
            .iter()
            .any(|name| name.starts_with("peel-restore-")),
        "recovered rewind snapshot must be released"
    );
}

// Two interrupted rewind probes mean two candidate live states and no way to
// tell which is newer, so the open must refuse the group rather than guess.
// The two rewinds must therefore be distinguishable on disk: were they to share
// a snapshot name, `create_group_snapshot`'s INSERT OR REPLACE would collapse
// them into one row and silently disarm this check.
#[test]
fn hydration_fails_closed_on_two_interrupted_rewind_probes_of_different_kinds() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let group_id = create_confirmed_group(&mut initial);
    drop(initial);

    for name in [
        "openmls-retained-probe-test-crash",
        "openmls-branch-probe-test-crash",
    ] {
        storage
            .create_group_snapshot(&group_id, name)
            .expect("capture pre-probe live state");
    }

    let mut reopened = build_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("per-group failure is quarantined");

    assert!(
        matches!(
            reopened.quarantined_groups().as_slice(),
            [(id, GroupHydrationQuarantineReason::RewindRestoreFailed)] if id == &group_id
        ),
        "an ambiguous pair of interrupted probes must quarantine the group"
    );
    assert!(!reopened.retry_hydrate_quarantined_group(&group_id).unwrap());
}

// A replay guard's window lives entirely inside the sweep guard's, so the pair
// is not ambiguous: the outer snapshot is the only one holding live state, and
// the inner one is an image of state the outer already captured. Recovery must
// restore the outer and drop the inner rather than refuse the group.
#[test]
fn hydration_recovers_the_outermost_of_two_nested_interrupted_guards() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let group_id = create_confirmed_group(&mut initial);
    let live_group = storage.get_group(&group_id).expect("live group");

    let mut historical_group = live_group.clone();
    historical_group.name = "historical anchor".into();
    storage
        .put_group(&historical_group)
        .expect("plant historical group record");
    storage
        .create_group_state_snapshot(&group_id, "test-historical-anchor")
        .expect("capture historical anchor");

    storage.put_group(&live_group).expect("restore live record");
    storage
        .create_group_state_snapshot(&group_id, "openmls-branch-probe-test-crash")
        .expect("capture pre-sweep live state");
    storage
        .rollback_group_state_to_snapshot(&group_id, "test-historical-anchor")
        .expect("simulate committed sweep rewind");
    storage
        .create_group_state_snapshot(&group_id, "openmls-probe-test-crash")
        .expect("capture pre-replay state inside the sweep window");
    drop(initial);

    let mut reopened = build_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydrate recovers nested guards");

    assert!(
        reopened.quarantined_groups().is_empty(),
        "nested guard windows are not an ambiguous pair"
    );
    assert_eq!(
        storage.get_group(&group_id).expect("recovered group"),
        live_group,
        "hydrate must restore the outermost guard's live state"
    );
    assert!(
        storage
            .list_group_snapshots(&group_id)
            .expect("list snapshots")
            .iter()
            .all(|name| !name.starts_with("openmls-branch-probe-")
                && !name.starts_with("openmls-probe-")),
        "both interrupted guard snapshots must be released"
    );
    assert_reader_recovers_after_refusal(SnapshotOperation::Release);
}

// Candidate replay also runs on its own, outside any pass or sweep window. A
// lone replay snapshot is therefore the outermost window that was interrupted,
// and holds the only copy of the pre-replay live state.
#[test]
fn hydration_recovers_a_standalone_interrupted_replay() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let group_id = create_confirmed_group(&mut initial);
    let live_group = storage.get_group(&group_id).expect("live group");
    let (live_message, live_queued) = seed_probe_work_rows(&storage, &group_id, 4);

    let mut replayed_group = live_group.clone();
    replayed_group.name = "mid-replay".into();
    storage
        .put_group(&replayed_group)
        .expect("plant mid-replay group record");
    storage
        .create_group_state_snapshot(&group_id, "test-mid-replay")
        .expect("capture mid-replay state");

    storage.put_group(&live_group).expect("restore live record");
    storage
        .create_group_state_snapshot(&group_id, "openmls-probe-test-crash")
        .expect("capture pre-replay live state");
    storage
        .rollback_group_state_to_snapshot(&group_id, "test-mid-replay")
        .expect("simulate a replay that mutated live state");
    drop(initial);

    let mut reopened = build_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydrate recovers a standalone replay");

    assert!(
        reopened.quarantined_groups().is_empty(),
        "a lone replay snapshot is not an ambiguous pair"
    );
    assert_eq!(
        storage.get_group(&group_id).expect("recovered group"),
        live_group,
        "hydrate must restore the pre-replay live state"
    );
    assert_probe_work_rows(&storage, &live_message, &live_queued);
    assert!(
        !storage
            .list_group_snapshots(&group_id)
            .expect("list snapshots")
            .iter()
            .any(|name| name.starts_with("openmls-probe-")),
        "recovered replay snapshot must be released"
    );
}

// mdk#968: the apply snapshot is released transactionally with a completed
// branch apply. If one survives a crash, hydration must restore the captured
// pre-apply live state rather than accepting a partially rewound projection.
#[test]
fn hydration_recovers_interrupted_convergence_apply() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let group_id = create_confirmed_group(&mut initial);
    let live_group = storage.get_group(&group_id).expect("live group");

    storage
        .create_group_snapshot(&group_id, "openmls-apply-test-crash")
        .expect("capture pre-apply live state");
    let mut partial_group = live_group.clone();
    partial_group.name = "partial historical apply".into();
    partial_group.epoch = EpochId(live_group.epoch.0.saturating_sub(1));
    storage
        .put_group(&partial_group)
        .expect("simulate partial rewind");
    drop(initial);

    let mut reopened = build_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydrate recovers interrupted apply");

    assert_eq!(
        storage.get_group(&group_id).expect("recovered group"),
        live_group,
        "hydrate must restore the pre-apply live state"
    );
    assert_eq!(
        reopened.epoch(&group_id).expect("hydrated epoch"),
        live_group.epoch
    );
    assert!(
        !storage
            .list_group_snapshots(&group_id)
            .expect("list snapshots")
            .iter()
            .any(|name| name.starts_with("openmls-apply-")),
        "recovered apply snapshot must be released"
    );
}

// A stale/garbage marker must never let a tampered group through: marker
// mismatch forces full validation. A healthy group with a mismatched marker
// still hydrates (full validation passes) and the marker is refreshed.
#[test]
fn stale_validation_marker_forces_revalidation_and_refresh() {
    let storage = SqliteAccountStorage::in_memory_for_test().expect("storage");
    let mut initial = build_engine(storage.clone());
    let group = create_confirmed_group(&mut initial);
    let epoch = storage.get_group(&group).unwrap().epoch;
    let invalid_group = create_confirmed_group(&mut initial);
    drop(initial);

    // Plant a bogus marker that cannot match the real tree.
    storage
        .put_validated_tree_marker(&group, b"stale-marker-does-not-match")
        .expect("plant stale marker");

    let mut reopened = build_engine(storage.clone());
    reopened
        .hydrate_all_stored_groups()
        .expect("hydration revalidates and accepts the healthy group");
    assert_eq!(reopened.epoch(&group).unwrap(), epoch);

    // Full validation ran and refreshed the marker to the real value.
    let refreshed = storage
        .validated_tree_marker(&group)
        .expect("read marker")
        .expect("marker should be refreshed after revalidation");
    assert_ne!(
        refreshed, b"stale-marker-does-not-match",
        "stale marker must be overwritten with the real content-bound marker"
    );
    drop(reopened);

    // Corrupt the actual public MLS tree through its existing storage boundary.
    // The tree remains loadable, so only member validation can reject it.
    fn shorten_bytes(value: &mut serde_json::Value) -> bool {
        match value {
            serde_json::Value::Array(bytes)
                if !bytes.is_empty() && bytes.iter().all(serde_json::Value::is_u64) =>
            {
                *value = serde_json::json!([1, 2, 3]);
                true
            }
            serde_json::Value::Array(values) => values.iter_mut().any(shorten_bytes),
            serde_json::Value::Object(fields) => fields.values_mut().any(shorten_bytes),
            _ => false,
        }
    }
    fn invalidate_leaf(value: &mut serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(fields) => {
                if let Some(identity) = fields.get_mut("serialized_credential_content") {
                    return shorten_bytes(identity);
                }
                fields.values_mut().any(invalidate_leaf)
            }
            serde_json::Value::Array(values) => values.iter_mut().any(invalidate_leaf),
            _ => false,
        }
    }
    use openmls_traits::storage::StorageProvider as MlsStorage;
    let mls_id = openmls::group::GroupId::from_slice(invalid_group.as_slice());
    let tree: openmls::treesync::TreeSync = MlsStorage::tree(storage.mls_storage(), &mls_id)
        .unwrap()
        .expect("stored public tree");
    let mut encoded = serde_json::to_value(tree).unwrap();
    assert!(
        invalidate_leaf(&mut encoded),
        "fixture must corrupt an actual leaf"
    );
    let invalid_tree: openmls::treesync::TreeSync =
        serde_json::from_slice(&serde_json::to_vec(&encoded).unwrap()).unwrap();
    MlsStorage::write_tree(storage.mls_storage(), &mls_id, &invalid_tree).unwrap();
    storage
        .put_validated_tree_marker(&invalid_group, b"stale-invalid-tree")
        .unwrap();
    let loaded = openmls::group::MlsGroup::load(storage.mls_storage(), &mls_id)
        .unwrap()
        .expect("the invalid tree still loads");
    assert_eq!(
        loaded
            .own_leaf_node()
            .unwrap()
            .credential()
            .serialized_content(),
        [1, 2, 3]
    );
    drop(loaded);

    let mut rejected = build_engine(storage);
    rejected.hydrate_all_stored_groups().unwrap();
    assert_eq!(rejected.epoch(&group).unwrap(), epoch);
    assert_eq!(
        rejected.quarantined_groups(),
        vec![(
            invalid_group.clone(),
            GroupHydrationQuarantineReason::MemberValidationFailed
        )]
    );
    assert!(matches!(rejected.group_context(&invalid_group),
        Err(EngineError::UnknownGroup(id)) if id == invalid_group));
}

#[test]
fn self_update_reopens_exactly() {
    let storage = FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory().unwrap());
    let mut initial = build_flaky_engine(storage.clone());
    let group = create_confirmed_group_flaky(&mut initial);
    let before = initial.epoch(&group).unwrap();
    let SendResult::GroupEvolution { msg, .. } = initial
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .unwrap()
    else {
        panic!("prepared self-update")
    };
    drop(initial);

    // Only frozen Welcome discovery fails; the original commit and the
    // compatibility recovery inputs remain readable.
    storage.fail_next_welcome_read();
    let mut reopened = build_flaky_engine(storage.clone());
    reopened.hydrate_all_stored_groups().unwrap();
    let retained = reopened.drain_auto_publish().into_iter().find(|work| work.msg == msg)
        .expect("ordinary restart must retain its exact publication rather than discard it for an unrelated Welcome read");

    // Restore the backend before acknowledging the retained publication.
    storage.fail_welcome_read.store(false, Ordering::SeqCst);
    reopened.confirm_published(retained.pending).unwrap();
    assert_eq!(reopened.epoch(&group).unwrap(), EpochId(before.0 + 1));
}

#[test]
fn hydrate_stored_group_uses_horizon_filtered_scan_and_preserves_pending_work() {
    // mdk#4517: startup hydration must call `MessageStorage::load_group_hydration_messages`
    // instead of unfiltered `list_messages(group, EpochId(0))` that loads every
    // historical Sent/Processed application message and PQ Welcome into RAM.
    // On SQLite, `load_group_hydration_messages` runs the single covering-index
    // `UNION ALL ... ORDER BY insert_order` snapshot query (excluding both Sent
    // and Processed OpenMlsWire applications) plus an indexed `PeelDeferred` probe;
    // on backends keeping the trait default, it pays one `list_messages` scan.
    // Both paths still detect below-anchor pending canonical OpenMlsWire
    // applications and `PeelDeferred` rows.
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
    use cgka_traits::message::StoredMessagePayload;

    let storage = FlakyGroupRecordStorage::new(SqliteAccountStorage::in_memory().unwrap());
    let mut initial = build_flaky_engine(storage.clone());
    let sender_hex = hex::encode(initial.self_id().as_slice());
    let app_payload = |text: &str| {
        MarmotAppEvent::new(
            sender_hex.clone(),
            1_700_000_000,
            MARMOT_APP_EVENT_KIND_CHAT,
            vec![],
            text,
        )
        .encode()
        .unwrap()
    };
    let group = create_confirmed_group_flaky(&mut initial);
    // Produce a real OpenMlsWire application message at epoch 1 (will fall below anchor).
    let SendResult::ApplicationMessage {
        msg: mut below_anchor_app_wire,
        ..
    } = initial
        .send(SendIntent::AppMessage {
            group_id: group.clone(),
            payload: app_payload("below-anchor-app"),
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap()
    else {
        panic!("expected ApplicationMessage");
    };
    // Advance past the default convergence rewind horizon so anchor > 1.
    for _ in 0..8 {
        let SendResult::GroupEvolution { pending, .. } = initial
            .send(SendIntent::SelfUpdate {
                group_id: group.clone(),
            })
            .unwrap()
        else {
            panic!("expected self-update evolution");
        };
        initial.confirm_published(pending).unwrap();
    }
    let live_epoch = initial.epoch(&group).unwrap();
    assert!(live_epoch.0 >= 8);
    // Produce and store a real OpenMlsWire Processed application message at the live
    // epoch (>= anchor) to verify `load_group_hydration_messages` excludes it from the scan.
    let SendResult::ApplicationMessage {
        msg: live_app_wire, ..
    } = initial
        .send(SendIntent::AppMessage {
            group_id: group.clone(),
            payload: app_payload("live-epoch-processed-app"),
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap()
    else {
        panic!("expected ApplicationMessage");
    };
    let live_processed_app_id = MessageId::new(b"live-processed-app".to_vec());
    storage
        .put_message(&MessageRecord {
            id: live_processed_app_id.clone(),
            group_id: group.clone(),
            epoch: live_epoch,
            payload: StoredMessagePayload::openmls_wire(live_app_wire.clone())
                .encode()
                .unwrap(),
            state: MessageState::Processed,
            deferred_peel: None,
        })
        .unwrap();
    // Also store a locally-authored Sent OpenMlsWire application message at the
    // live epoch (>= anchor) to verify `load_group_hydration_messages` skips Sent
    // applications as well.
    let live_sent_app_id = MessageId::new(b"live-sent-app".to_vec());
    storage
        .put_message(&MessageRecord {
            id: live_sent_app_id.clone(),
            group_id: group.clone(),
            epoch: live_epoch,
            payload: StoredMessagePayload::openmls_wire(live_app_wire)
                .encode()
                .unwrap(),
            state: MessageState::Sent,
            deferred_peel: None,
        })
        .unwrap();
    drop(initial);

    let build_sqlite_engine = || {
        EngineBuilder::new(storage.inner.clone())
            .legacy_compatibility_profile()
            .identity(pad32(b"alice-hydration"))
            .account_identity_proof_signer(proof_signer(b"alice-hydration"))
            .peeler(Box::new(MockPeeler))
            .build()
            .expect("build sqlite engine")
    };

    // 1. Clean restart on the SQLite override: trace the actual SQLite statements
    //    executed by `Engine::hydrate_all_stored_groups` to prove the engine
    //    routes through `SqliteAccountStorage::load_group_hydration_messages`
    //    (combined `UNION ALL` query) and issues ZERO unfiltered `list_messages`
    //    table scans, while excluding both Sent and Processed applications and
    //    scheduling no convergence work.
    let sqlite_hydration = storage
        .inner
        .load_group_hydration_messages(&group, EpochId(2), live_epoch)
        .unwrap();
    assert!(!sqlite_hydration.has_deferred_peels);
    assert!(
        sqlite_hydration
            .records
            .iter()
            .all(|r| r.id != live_processed_app_id && r.id != live_sent_app_id),
        "SQLite load_group_hydration_messages must exclude both Processed and Sent application rows"
    );
    static HYDRATION_UNION_QUERIES: AtomicUsize = AtomicUsize::new(0);
    static UNFILTERED_LIST_QUERIES: AtomicUsize = AtomicUsize::new(0);
    fn record_hydration_sql(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Stmt(stmt, _) = event {
            let normalized = stmt.sql().split_whitespace().collect::<Vec<_>>().join(" ");
            if normalized.contains("FROM cgka_messages") && normalized.contains("UNION ALL") {
                HYDRATION_UNION_QUERIES.fetch_add(1, Ordering::SeqCst);
            } else if normalized.contains(
                "FROM cgka_messages WHERE group_id = ?1 AND epoch >= ?2 ORDER BY insert_order",
            ) {
                UNFILTERED_LIST_QUERIES.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
    storage
        .inner
        .trace_queries_for_test(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(record_hydration_sql),
        )
        .unwrap();
    // Positive control: prove the tracer catches a real `list_messages` scan
    // before asserting that hydration executes zero of them.
    HYDRATION_UNION_QUERIES.store(0, Ordering::SeqCst);
    UNFILTERED_LIST_QUERIES.store(0, Ordering::SeqCst);
    let _ = storage.inner.list_messages(&group, EpochId(0)).unwrap();
    assert_eq!(
        UNFILTERED_LIST_QUERIES.load(Ordering::SeqCst),
        1,
        "positive control: direct list_messages must increment UNFILTERED_LIST_QUERIES"
    );
    HYDRATION_UNION_QUERIES.store(0, Ordering::SeqCst);
    UNFILTERED_LIST_QUERIES.store(0, Ordering::SeqCst);
    let mut reopened_sqlite = build_sqlite_engine();
    reopened_sqlite.hydrate_all_stored_groups().unwrap();
    storage
        .inner
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
        .unwrap();
    assert_eq!(
        HYDRATION_UNION_QUERIES.load(Ordering::SeqCst),
        1,
        "Engine::hydrate_all_stored_groups must execute the combined SQLite hydration query once"
    );
    assert_eq!(
        UNFILTERED_LIST_QUERIES.load(Ordering::SeqCst),
        0,
        "Engine::hydrate_all_stored_groups must not fall back to unfiltered list_messages on SQLite"
    );
    assert!(
        reopened_sqlite
            .drain_pending_convergence_groups()
            .is_empty(),
        "processed application must not schedule convergence work"
    );
    drop(reopened_sqlite);

    // 1b. Clean restart on a default-trait counting backend (`FlakyGroupRecordStorage`
    //     keeps `MessageStorage::load_group_hydration_messages` at its single-scan
    //     trait default): both an epoch-0 (`scan_floor == 0`) clean group and the
    //     epoch-8 group perform exactly ONE `list_messages` scan per group, not 3.
    let epoch_zero_storage = FlakyGroupRecordStorage::new(
        SqliteAccountStorage::in_memory_for_test().expect("epoch-0 storage"),
    );
    let mut epoch_zero_engine = build_flaky_engine(epoch_zero_storage.clone());
    let epoch_zero_group = create_confirmed_group_flaky(&mut epoch_zero_engine);
    assert_eq!(
        epoch_zero_engine.epoch(&epoch_zero_group).unwrap(),
        EpochId(0)
    );
    drop(epoch_zero_engine);
    epoch_zero_storage
        .list_messages_calls
        .store(0, Ordering::SeqCst);
    let mut reopened_epoch_zero = build_flaky_engine(epoch_zero_storage.clone());
    reopened_epoch_zero.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        epoch_zero_storage
            .list_messages_calls
            .load(Ordering::SeqCst),
        1,
        "default-trait backend must pay exactly one list_messages scan on a clean epoch-0 group"
    );
    assert!(
        reopened_epoch_zero
            .drain_pending_convergence_groups()
            .is_empty()
    );
    drop(reopened_epoch_zero);

    storage.list_messages_calls.store(0, Ordering::SeqCst);
    let mut reopened_default = build_flaky_engine(storage.clone());
    reopened_default.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        storage.list_messages_calls.load(Ordering::SeqCst),
        1,
        "default-trait backend must pay exactly one list_messages scan on a clean group"
    );
    assert!(
        reopened_default
            .drain_pending_convergence_groups()
            .is_empty()
    );
    drop(reopened_default);

    // 2. A real pending OpenMlsWire application message below the anchor (with no
    //    PeelDeferred row) must schedule convergence work on BOTH SQLite and the
    //    single-scan default backend (still 1 `list_messages` call), and receive
    //    its terminal disposition when convergence advances.
    let pending_below_id = MessageId::new(b"pending-below-anchor-app".to_vec());
    below_anchor_app_wire.id = pending_below_id.clone();
    storage
        .put_message(&MessageRecord {
            id: pending_below_id.clone(),
            group_id: group.clone(),
            epoch: EpochId(1),
            payload: StoredMessagePayload::openmls_wire(below_anchor_app_wire)
                .encode()
                .unwrap(),
            state: MessageState::Created,
            deferred_peel: None,
        })
        .unwrap();
    storage.list_messages_calls.store(0, Ordering::SeqCst);
    let mut reopened_default_app = build_flaky_engine(storage.clone());
    reopened_default_app.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        storage.list_messages_calls.load(Ordering::SeqCst),
        1,
        "default-trait backend must still pay exactly one list_messages scan when pending rows exist"
    );
    assert!(
        reopened_default_app
            .drain_pending_convergence_groups()
            .contains(&group)
    );
    drop(reopened_default_app);

    let mut reopened_app = build_sqlite_engine();
    reopened_app.hydrate_all_stored_groups().unwrap();
    assert!(
        reopened_app
            .drain_pending_convergence_groups()
            .contains(&group),
        "pending canonical application below anchor must schedule convergence work on hydration"
    );
    reopened_app
        .advance_convergence_inputs_until_settled(&group, 0)
        .unwrap();
    assert_eq!(
        storage.get_message(&pending_below_id).unwrap().state,
        MessageState::EpochInvalidated,
        "advancing convergence must give the below-anchor pending application a terminal EpochInvalidated disposition"
    );
    drop(reopened_app);

    // Confirm a clean reopen before inserting PeelDeferred schedules no work.
    let mut reopened_clean = build_sqlite_engine();
    reopened_clean.hydrate_all_stored_groups().unwrap();
    assert!(
        reopened_clean.drain_pending_convergence_groups().is_empty(),
        "settled below-anchor application must leave scheduling queue clean before PeelDeferred test"
    );
    drop(reopened_clean);

    // 3. A PeelDeferred row at epoch 0 (below anchor) must also schedule convergence
    //    work on both SQLite and the single-scan default backend (1 `list_messages` call).
    let deferred_peel = MessageRecord {
        id: MessageId::new(b"deferred-peel-epoch-0".to_vec()),
        group_id: group.clone(),
        epoch: EpochId(0),
        payload: vec![0xCD; 64],
        state: MessageState::PeelDeferred,
        deferred_peel: None,
    };
    storage.put_message(&deferred_peel).unwrap();
    storage.list_messages_calls.store(0, Ordering::SeqCst);
    let mut reopened_default_peel = build_flaky_engine(storage.clone());
    reopened_default_peel.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        storage.list_messages_calls.load(Ordering::SeqCst),
        1,
        "default-trait backend must pay exactly one list_messages scan when PeelDeferred exists"
    );
    assert!(
        reopened_default_peel
            .drain_pending_convergence_groups()
            .contains(&group)
    );
    drop(reopened_default_peel);

    let mut reopened_peel = build_sqlite_engine();
    reopened_peel.hydrate_all_stored_groups().unwrap();
    assert!(
        reopened_peel
            .drain_pending_convergence_groups()
            .contains(&group),
        "PeelDeferred below anchor must still recreate the convergence scheduling edge"
    );
    drop(reopened_peel);

    // 4. Policy load failure:
    //    (a) Without pending non-record convergence state, hydration still
    //        quarantines with `GroupRecordLoadFailed` (matching pre-PR).
    storage
        .put_convergence_policy(&group, b"corrupt-policy-bytes")
        .unwrap();
    let mut reopened_policy_quarantined = build_sqlite_engine();
    reopened_policy_quarantined
        .hydrate_all_stored_groups()
        .unwrap();
    assert!(
        matches!(
            reopened_policy_quarantined.quarantined_groups().as_slice(),
            [(gid, GroupHydrationQuarantineReason::GroupRecordLoadFailed)] if gid == &group
        ),
        "corrupt policy without pending non-record convergence state must quarantine with GroupRecordLoadFailed, got: {:?}",
        reopened_policy_quarantined.quarantined_groups()
    );
    drop(reopened_policy_quarantined);

    //    (b) With pending non-record convergence state (an active gating
    //        convergence pass), hydration falls back to the full message scan
    //        and short-circuits via non-record state instead of quarantining
    //        (preserving pre-PR hydration semantics).
    let active_pass = cgka_traits::DurableConvergencePass {
        group_id: group.clone(),
        generation: 1,
        phase: cgka_traits::ConvergencePassPhase::Frozen,
        base_epoch: EpochId(1),
        clock_instance_id: 1,
        opened_monotonic_ms: 10,
        quiescence_deadline_monotonic_ms: 100,
        absolute_deadline_monotonic_ms: 200,
        opened_wall_ms: 10,
        quiescence_deadline_wall_ms: 100,
        absolute_deadline_wall_ms: 200,
        members: vec![cgka_traits::ConvergencePassMember {
            message_id: MessageId::new(b"gating-commit-edge".to_vec()),
            payload_digest: [0xAB; 32],
            role: cgka_traits::ConvergencePassMemberRole::CommitEdge,
            source_epoch: 1,
        }],
        frozen_at_wall_ms: Some(100),
        cutoff_cause: Some(cgka_traits::ConvergenceCutoffCause::Quiescence),
        fairness_slot_available: false,
        retry: None,
    };
    storage.put_convergence_pass(&active_pass).unwrap();
    let mut reopened_policy_err = build_sqlite_engine();
    reopened_policy_err.hydrate_all_stored_groups().unwrap();
    assert!(
        reopened_policy_err.quarantined_groups().is_empty(),
        "corrupt policy with pending non-record convergence state must not quarantine on hydration"
    );
    assert!(
        reopened_policy_err
            .drain_pending_convergence_groups()
            .contains(&group),
        "pending non-record convergence state must schedule convergence even when policy load fails"
    );
}

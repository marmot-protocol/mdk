//! Phase 1 regression tests for SQLite write amplification (#4414).
//!
//! Pins the three zero-migration behavioral guarantees on `SqliteAccountStorage`:
//! 1. Read-only/speculative probes (`candidate_branch_peel`,
//!    `replay_openmls_messages`, `past_peel_context`, retained-anchor passes)
//!    write zero rows to `cgka_group_snapshots` and perform zero commits.
//! 2. Clean commits (both authored and received) do not rewrite an already
//!    persisted `openmls-retained-anchor-(E-1)` and write
//!    `openmls-retained-anchor-E` exactly once, while still refreshing `E-1`
//!    when pending proposals must be captured.
//! 3. Commit staging, commit confirmation, and application message sends batch
//!    their engine writes into minimal SQLite transactions.

use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::{Engine, EngineBuilder};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::error::PeelerError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{PeeledContent, PeeledMessage};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::{DeferredPeelGeneration, DeferredPeelGenerationStorage, MessageStorage};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use storage_sqlite::{
    SqlCipherHardening, SqlCipherKey, SqliteAccountStorage, SqliteTimingOperation,
    open_hardened_sqlcipher,
};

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

fn hash_id(bytes: &[u8]) -> MessageId {
    use sha2::{Digest, Sha256};
    MessageId::new(Sha256::digest(bytes)[..16].to_vec())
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
            source: TransportSource("write-amp-test".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        })
    }
}

struct UnreadablePeeler;

impl TransportPeeler for UnreadablePeeler {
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

fn self_remove_registry() -> FeatureRegistry {
    let mut registry = FeatureRegistry::new();
    registry.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03",
        },
    );
    registry
}

fn build_client(
    name: &[u8],
    storage: SqliteAccountStorage,
    peeler: Box<dyn TransportPeeler>,
) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(pad32(name))
        .account_identity_proof_signer(proof_signer(name))
        .feature_registry(self_remove_registry())
        .peeler(peeler)
        .build()
        .expect("build engine")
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

fn evolution(result: SendResult) -> (TransportMessage, cgka_traits::engine_state::PendingStateRef) {
    match result {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    }
}

fn welcome_for(welcomes: &[TransportMessage], name: &[u8]) -> TransportMessage {
    let recipient = MemberId::new(pad32(name));
    welcomes
        .iter()
        .find(|message| {
            matches!(
                &message.envelope,
                TransportEnvelope::Welcome { recipient: actual } if *actual == recipient
            )
        })
        .expect("welcome exists")
        .clone()
}

fn install_snapshot_audit_log(conn: &rusqlite::Connection) {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _test_snapshot_audit (
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             op TEXT NOT NULL,
             name TEXT NOT NULL
         );
         CREATE TRIGGER _test_snapshot_audit_ins AFTER INSERT ON cgka_group_snapshots
         BEGIN INSERT INTO _test_snapshot_audit(op, name) VALUES ('INSERT', NEW.name); END;
         CREATE TRIGGER _test_snapshot_audit_upd AFTER UPDATE ON cgka_group_snapshots
         BEGIN INSERT INTO _test_snapshot_audit(op, name) VALUES ('UPDATE', NEW.name); END;
         CREATE TRIGGER _test_snapshot_audit_del AFTER DELETE ON cgka_group_snapshots
         BEGIN INSERT INTO _test_snapshot_audit(op, name) VALUES ('DELETE', OLD.name); END;",
    )
    .expect("install snapshot audit triggers");
}

fn drain_snapshot_audit_log(conn: &rusqlite::Connection) -> Vec<(String, String)> {
    let mut stmt = conn
        .prepare("SELECT op, name FROM _test_snapshot_audit ORDER BY seq")
        .expect("prepare audit select");
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("query audit")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect audit");
    conn.execute("DELETE FROM _test_snapshot_audit", [])
        .expect("clear audit");
    rows
}

struct TxCounter {
    write_begins: Arc<AtomicUsize>,
}

impl TxCounter {
    fn attach(storage: &SqliteAccountStorage) -> Self {
        let write_begins = Arc::new(AtomicUsize::new(0));
        let w = write_begins.clone();
        storage.set_timing_observer(Some(Arc::new(move |op, _, success| {
            if op == SqliteTimingOperation::WriteBegin && success {
                w.fetch_add(1, Ordering::SeqCst);
            }
        })));
        Self { write_begins }
    }

    fn take(&self) -> usize {
        self.write_begins.swap(0, Ordering::SeqCst)
    }
}

#[test]
fn phase1_clean_commit_and_app_send_minimize_snapshots_and_transactions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let alice_path = dir.path().join("alice.sqlite3");
    let bob_path = dir.path().join("bob.sqlite3");
    let key = SqlCipherKey::new("phase1-write-amp-key").expect("key");

    let alice_storage = SqliteAccountStorage::open_encrypted(&alice_path, &key).expect("alice db");
    let bob_storage = SqliteAccountStorage::open_encrypted(&bob_path, &key).expect("bob db");
    let mut alice = build_client(b"alice-p1", alice_storage.clone(), Box::new(MockPeeler));
    let mut bob = build_client(b"bob-p1", bob_storage.clone(), Box::new(MockPeeler));
    let (mut carol, _) = (
        build_client(
            b"carol-p1",
            SqliteAccountStorage::in_memory_for_test().unwrap(),
            Box::new(MockPeeler),
        ),
        (),
    );

    let bob_kp = bob.fresh_key_package().expect("bob kp");
    let carol_kp = carol.fresh_key_package().expect("carol kp");
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "phase1".into(),
            description: String::new(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .expect("create group");
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("expected GroupCreated");
    };
    let welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).expect("confirm create");
    join_raw(&mut bob, welcome_for(&welcomes, b"bob-p1")).expect("bob joins");
    join_raw(&mut carol, welcome_for(&welcomes, b"carol-p1")).expect("carol joins");

    // Epoch 1 anchor must already exist on both Alice and Bob after join/create.
    assert!(
        alice_storage
            .list_group_snapshots(&group_id)
            .unwrap()
            .contains(&"openmls-retained-anchor-1".to_string())
    );
    assert!(
        bob_storage
            .list_group_snapshots(&group_id)
            .unwrap()
            .contains(&"openmls-retained-anchor-1".to_string())
    );

    let alice_obs = rusqlite::Connection::open(&alice_path).unwrap();
    open_hardened_sqlcipher(&alice_obs, &key, SqlCipherHardening::live_cache()).unwrap();
    install_snapshot_audit_log(&alice_obs);

    let bob_obs = rusqlite::Connection::open(&bob_path).unwrap();
    open_hardened_sqlcipher(&bob_obs, &key, SqlCipherHardening::live_cache()).unwrap();
    install_snapshot_audit_log(&bob_obs);

    let alice_tx = TxCounter::attach(&alice_storage);
    let bob_tx = TxCounter::attach(&bob_storage);

    // 1. Alice authors a clean SelfUpdate commit (epoch 1 -> 2).
    alice_tx.take();
    let (commit_e2, pending_e2) = evolution(
        alice
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .expect("stage self-update"),
    );
    let stage_commits = alice_tx.take();
    assert_eq!(
        stage_commits, 2,
        "staging a clean SelfUpdate commit must use 2 SQLite write transactions (Preparing intent + batched stage/persist)"
    );
    assert!(
        drain_snapshot_audit_log(&alice_obs).is_empty(),
        "staging a commit must not write any cgka_group_snapshots rows"
    );

    alice
        .confirm_published(pending_e2)
        .expect("confirm self-update");
    let confirm_commits = alice_tx.take();
    assert_eq!(
        confirm_commits, 1,
        "confirming a clean commit must batch merge, anchor retention, and route indexing into 1 SQLite write transaction"
    );
    let alice_confirm_snaps = drain_snapshot_audit_log(&alice_obs);
    assert_eq!(
        alice_confirm_snaps,
        vec![("INSERT".into(), "openmls-retained-anchor-2".into())],
        "confirming a clean commit must not rewrite existing epoch-1 anchor and must write epoch-2 anchor once"
    );

    let commit_e2_for_carol = commit_e2.clone();
    // 2. Bob receives and applies Alice's clean commit (epoch 1 -> 2).
    bob_tx.take();
    bob.buffer_openmls_convergence_message_at(&group_id, route(commit_e2, &group_id), 1_000)
        .expect("buffer commit");
    bob.converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("apply commit");
    let bob_apply_commits = bob_tx.take();
    assert_eq!(bob.epoch(&group_id).unwrap(), EpochId(2));
    assert!(
        bob_apply_commits <= 5,
        "clean commit ingest + convergence pass must stay within 5 SQLite write transactions (buffer, freeze, resolve, probe savepoint rollback, apply), got {bob_apply_commits}"
    );
    let bob_apply_snaps = drain_snapshot_audit_log(&bob_obs);
    assert_eq!(
        bob_apply_snaps,
        vec![("INSERT".into(), "openmls-retained-anchor-2".into())],
        "applying a clean commit must write zero guard snapshots, must not rewrite existing epoch-1 anchor, and must write epoch-2 anchor once"
    );

    // 3. Alice sends a plain application message in a single SQLite transaction.
    let payload = MarmotAppEvent::new(
        hex::encode(alice.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "hello phase 1",
    )
    .encode()
    .unwrap();
    alice_tx.take();
    let sent = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .expect("send app message");
    assert!(matches!(sent, SendResult::ApplicationMessage { .. }));
    let app_send_commits = alice_tx.take();
    assert_eq!(
        app_send_commits, 1,
        "sending an application message must batch MLS encryption and message persistence into 1 SQLite write transaction"
    );
    assert!(
        drain_snapshot_audit_log(&alice_obs).is_empty(),
        "sending an application message must not write any snapshots"
    );

    // 4. Pending proposal before commit (Carol leaves via SelfRemove) STILL
    // refreshes the pre-commit retained anchor so rival commits can resolve it.
    // Advance Carol to epoch 2 first so her SelfRemove targets epoch 2.
    carol
        .buffer_openmls_convergence_message_at(
            &group_id,
            route(commit_e2_for_carol, &group_id),
            1_000,
        )
        .expect("carol buffers commit");
    carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("carol converges to epoch 2");
    let self_remove = match carol
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .expect("carol self-remove")
    {
        SendResult::Proposal { msg } => route(msg, &group_id),
        other => panic!("expected Proposal, got {other:?}"),
    };
    drain_snapshot_audit_log(&alice_obs);
    alice
        .ingest(self_remove.clone())
        .expect("alice ingests self-remove");
    // Advance past the self-remove auto-commit delay so Alice stages an
    // auto-commit with Carol's pending SelfRemove proposal in OpenMLS.
    alice
        .converge_and_drain_queued_outbound_intents(&group_id, 5_000_000)
        .expect("alice stages self-remove auto-commit");
    let mut auto_pubs = alice.drain_auto_publish();
    assert_eq!(
        auto_pubs.len(),
        1,
        "alice must stage one auto-commit for Carol's SelfRemove proposal"
    );
    let pub_item = auto_pubs.remove(0);
    alice
        .confirm_published(pub_item.pending)
        .expect("confirm auto-commit");
    let commit_e3 = pub_item.msg;
    let proposal_commit_snaps = drain_snapshot_audit_log(&alice_obs);
    assert!(
        proposal_commit_snaps
            .iter()
            .any(|(_, name)| name == "openmls-retained-anchor-2"),
        "a commit with pending proposals must still refresh the pre-commit anchor (epoch 2): {proposal_commit_snaps:?}"
    );
    assert_eq!(
        proposal_commit_snaps
            .iter()
            .filter(|(_, name)| name == "openmls-retained-anchor-3")
            .count(),
        1,
        "the post-commit anchor (epoch 3) must be written exactly once: {proposal_commit_snaps:?}"
    );

    // And Bob applying both the proposal and the commit in one convergence pass
    // refreshes epoch-2's anchor (for the proposal) and writes epoch-3's once.
    drain_snapshot_audit_log(&bob_obs);
    bob.buffer_openmls_convergence_message_at(&group_id, self_remove, 2_000)
        .expect("bob buffers proposal");
    bob.buffer_openmls_convergence_message_at(&group_id, route(commit_e3, &group_id), 2_100)
        .expect("bob buffers commit e3");
    bob.converge_stored_openmls_messages_at(&group_id, 3_000_000)
        .expect("bob converges epoch 3");
    assert_eq!(bob.epoch(&group_id).unwrap(), EpochId(3));
    let bob_proposal_snaps = drain_snapshot_audit_log(&bob_obs);
    assert!(
        bob_proposal_snaps
            .iter()
            .any(|(_, name)| name == "openmls-retained-anchor-2"),
        "convergence pass with a proposal must refresh epoch-2 anchor: {bob_proposal_snaps:?}"
    );
    assert_eq!(
        bob_proposal_snaps
            .iter()
            .filter(|(_, name)| name == "openmls-retained-anchor-3")
            .count(),
        1,
        "convergence pass must write epoch-3 anchor exactly once: {bob_proposal_snaps:?}"
    );

    alice_storage.set_timing_observer(None);
    bob_storage.set_timing_observer(None);
}

#[test]
fn phase1_read_only_branch_probes_write_zero_snapshots_and_zero_commits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let carol_path = dir.path().join("carol.sqlite3");
    let key = SqlCipherKey::new("phase1-probe-key").expect("key");

    let mut alice = build_client(
        b"alice-probe",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        Box::new(MockPeeler),
    );
    let mut bob = build_client(
        b"bob-probe",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        Box::new(MockPeeler),
    );
    let carol_storage = SqliteAccountStorage::open_encrypted(&carol_path, &key).expect("carol db");
    let mut carol = build_client(b"carol-probe", carol_storage.clone(), Box::new(MockPeeler));

    let bob_kp = bob.fresh_key_package().unwrap();
    let carol_kp = carol.fresh_key_package().unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "probe-zero".into(),
            description: String::new(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("expected GroupCreated");
    };
    let welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    join_raw(&mut bob, welcome_for(&welcomes, b"bob-probe")).unwrap();
    join_raw(&mut carol, welcome_for(&welcomes, b"carol-probe")).unwrap();

    // Create rival commits from epoch 1; Carol applies Alice's and buffers Bob's.
    let (alice_commit, _) = evolution(
        alice
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .unwrap(),
    );
    let (bob_commit, _) = evolution(
        bob.send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap(),
    );
    carol
        .buffer_openmls_convergence_message_at(&group_id, route(alice_commit, &group_id), 1_000)
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    carol
        .buffer_openmls_convergence_message_at(&group_id, route(bob_commit, &group_id), 2_000)
        .unwrap();

    // Add an unreadable deferred row so `retry_deferred_peels` exercises both
    // `candidate_branch_peel` and `past_peel_context`.
    let deferred = TransportMessage {
        id: MessageId::new(b"phase1-probe-deferred".to_vec()),
        payload: b"opaque historical payload".to_vec(),
        timestamp: Timestamp(2_200),
        causal_deps: vec![],
        source: TransportSource("write-amp-test".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    };
    carol_storage
        .put_message(&cgka_traits::message::MessageRecord {
            id: deferred.id.clone(),
            group_id: group_id.clone(),
            epoch: EpochId(2),
            state: cgka_traits::message::MessageState::PeelDeferred,
            payload: cgka_traits::message::StoredMessagePayload::raw_transport(deferred)
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();
    carol_storage
        .put_deferred_peel_generation(&DeferredPeelGeneration {
            group_id: group_id.clone(),
            context_fingerprint: [0; 32],
        })
        .unwrap();

    let mut carol = build_client(
        b"carol-probe",
        carol_storage.clone(),
        Box::new(UnreadablePeeler),
    );
    carol.hydrate_all_stored_groups().unwrap();

    // First sweep normalizes the row's deferred metadata; second runs full
    // branch-probe + past-peel derivation. Forbid ANY write to
    // `cgka_group_snapshots` across both.
    let observer = rusqlite::Connection::open(&carol_path).unwrap();
    open_hardened_sqlcipher(&observer, &key, SqlCipherHardening::live_cache()).unwrap();
    observer
        .execute_batch(
            "CREATE TRIGGER forbid_probe_snap_ins BEFORE INSERT ON cgka_group_snapshots
             BEGIN SELECT RAISE(ABORT, 'probe inserted into cgka_group_snapshots'); END;
             CREATE TRIGGER forbid_probe_snap_upd BEFORE UPDATE ON cgka_group_snapshots
             BEGIN SELECT RAISE(ABORT, 'probe updated cgka_group_snapshots'); END;
             CREATE TRIGGER forbid_probe_snap_del BEFORE DELETE ON cgka_group_snapshots
             BEGIN SELECT RAISE(ABORT, 'probe deleted from cgka_group_snapshots'); END;",
        )
        .unwrap();

    carol
        .retry_deferred_peels(&group_id)
        .expect("normalize deferred row without snapshot writes");
    carol
        .retry_deferred_peels(&group_id)
        .expect("branch probe + past-peel sweep must perform zero cgka_group_snapshots writes");

    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    assert!(carol.quarantined_groups().is_empty());
}

//! Forensic audit log — recorder wiring + JSONL round-trip integration tests.
//!
//! Verifies that:
//!   1. An engine built with a `JsonlRecorder` emits ordered, parseable
//!      v5 audit records to disk.
//!   2. The minimum set of event kinds for a single inbound ingest fire
//!      (`IngestEntry` + `IngestOutcome`).
//!   3. Default engine construction (no recorder) is a no-op — the audit
//!      paths cost nothing when forensics is off.
//!   4. A group creation's operation context ends when it returns, leaving
//!      none behind for later rows that carry none of their own.

use cgka_engine::{Engine, EngineBuilder};
use cgka_traits::CgkaEngine;
use cgka_traits::engine::{CreateGroupOptions, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::ingest::IngestOutcome;
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use marmot_forensics::{
    AuditEventContext, AuditEventKind, AuditHumanActionContext, AuditRecord, AuditTransportContext,
    AuditTransportWire, ForensicRecorder, JsonlRecorder, PeelerOutcomeKind, SharedRecorder,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use storage_sqlite::{SqliteAccountStorage, SqliteTimingOperation};

use crate::support;
use support::raw_inbox::{join_raw, raw_unseal, seal_and_bind};
use support::{MockPeeler, StubPeeler, in_suite, pad32, proof_signer, signed_builder};

fn current_profile_engine(
    seed: &[u8],
    peeler: Box<dyn TransportPeeler>,
    audit: Option<&SharedRecorder>,
) -> Engine<SqliteAccountStorage> {
    let builder = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .identity(pad32(seed))
        .account_identity_proof_signer(proof_signer(seed))
        .peeler(peeler);
    let builder = match audit {
        Some(audit) => builder.recorder(Box::new(audit.clone())),
        None => builder,
    };
    builder.build().expect("build current-profile engine")
}

fn human_action_context(action: &str) -> AuditEventContext {
    AuditEventContext {
        human_action: Some(AuditHumanActionContext {
            action: action.into(),
            origin: "local_user".into(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn group_request(members: Vec<cgka_traits::engine::KeyPackage>) -> CreateGroupRequest {
    CreateGroupRequest {
        name: "audit scope".into(),
        description: String::new(),
        members,
        required_features: vec![],
        app_components: vec![],
        initial_admins: vec![],
    }
}

/// Record the two kinds of row that carry no context of their own: an engine
/// row, which falls back to the in-flight operation's context, and an app row
/// recorded straight into the shared recorder without a context.
fn record_context_free_rows(engine: &Engine<SqliteAccountStorage>, audit: &SharedRecorder) {
    engine.audit_engine_context();
    audit.record(AuditRecord::new(
        None,
        AuditEventKind::SyncDrain {
            duration_ms: 0,
            deliveries: 0,
            skipped: None,
            refused: None,
            cursor_before_secs: None,
            cursor_after_secs: None,
        },
    ));
}

fn jsonl_audit(path: &std::path::Path, engine_id: &str) -> SharedRecorder {
    SharedRecorder::new(Box::new(support::open_test_audit_recorder(path, engine_id)))
}

fn read_events(path: &std::path::Path) -> Vec<support::OperationalAuditRow> {
    support::read_operational_audit_rows(path)
}

fn human_action(event: &support::OperationalAuditRow) -> Option<&str> {
    event
        .context
        .as_ref()
        .and_then(|context| context.human_action.as_ref())
        .map(|human_action| human_action.action.as_str())
}

/// The operation's entry row carries its context, and the two rows recorded
/// after the operation ended carry no operation context: only the `system`
/// human action the recorder stamps on a row that arrives without one.
fn assert_operation_context_ends_with_operation(
    events: &[support::OperationalAuditRow],
    is_entry: impl Fn(&AuditEventKind) -> bool,
    action: &str,
) {
    let entry = events
        .iter()
        .find(|event| is_entry(&event.kind))
        .expect("operation entry row recorded");
    assert_eq!(human_action(entry), Some(action));
    assert!(
        entry
            .context
            .as_ref()
            .is_some_and(|context| context.operation_id.is_some()),
        "the entry row carries the operation id"
    );

    let [.., engine_row, app_row] = events else {
        panic!("expected the two context-free rows at the end of the log");
    };
    assert!(matches!(
        engine_row.kind,
        AuditEventKind::EngineContext { .. }
    ));
    assert!(matches!(app_row.kind, AuditEventKind::SyncDrain { .. }));
    for row in [engine_row, app_row] {
        let system_stamp = AuditEventContext {
            human_action: Some(AuditHumanActionContext {
                action: row.kind.type_tag().into(),
                origin: "system".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            row.context,
            Some(system_stamp),
            "a row without its own context must not inherit the ended operation's"
        );
    }
}

fn synthetic_welcome_for(recipient: MemberId, msg_id_byte: u8) -> TransportMessage {
    TransportMessage {
        id: MessageId::new(vec![msg_id_byte; 16]),
        payload: vec![1, 2, 3, 4],
        timestamp: Timestamp(0),
        causal_deps: Vec::new(),
        source: TransportSource("test".into()),
        envelope: TransportEnvelope::Welcome { recipient },
    }
}

#[test]
fn audit_log_records_ingest_entry_and_outcome_via_jsonl() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("audit.jsonl");
    let recorder = support::open_test_audit_recorder(&path, "test-engine-abc");

    let identity = pad32(b"self");
    let mut engine = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(identity)
        .account_identity_proof_signer(proof_signer(b"self"))
        .peeler(Box::new(StubPeeler))
        .recorder(Box::new(recorder))
        .build()
        .expect("build engine with recorder");

    // Welcome addressed to someone else → engine takes the `NotForThisClient`
    // path without invoking the peeler. Two audit events expected:
    //   - IngestEntry (msg shape captured)
    //   - IngestOutcome (Stale / NotForThisClient)
    let foreign = MemberId::new(vec![0x33; 32]);
    let msg = synthetic_welcome_for(foreign, 0xaa);
    let expected_id = support::v5_msg_ref(&msg.id);
    let outcome = engine.ingest(msg).expect("ingest");
    assert!(
        matches!(
            outcome,
            IngestOutcome::Ignored {
                category: cgka_traits::ingest::InputRejectionCategory::WrongRecipient
            }
        ),
        "expected NotForThisClient stale, got {outcome:?}"
    );

    // Drop the engine so the JsonlRecorder flushes on Drop.
    drop(engine);

    let records = support::read_v5_audit_records(&path);
    assert!(
        !records.is_empty(),
        "audit log should contain at least one event"
    );
    let expected_source = support::test_audit_source_ref("test-engine-abc");
    for (i, record) in records.iter().enumerate() {
        assert_eq!(
            record.fields().schema_version,
            marmot_forensics::v5::SchemaVersion::V5,
            "record {i} schema mismatch"
        );
        assert_eq!(
            record.fields().source_ref.as_str(),
            expected_source,
            "record {i} source_ref"
        );
        assert_eq!(
            record.fields().seq.get(),
            (i + 1) as u64,
            "record {i} seq mismatch"
        );
    }
    let events = read_events(&path);

    // The first two events should be IngestEntry + IngestOutcome for the
    // welcome we sent in.
    let entry = events
        .iter()
        .find(|e| matches!(e.kind, AuditEventKind::IngestEntry { .. }))
        .expect("IngestEntry not recorded");
    match &entry.kind {
        AuditEventKind::IngestEntry {
            msg_id,
            envelope_kind,
            payload_len,
            payload_digest,
            ..
        } => {
            assert_eq!(envelope_kind, "welcome");
            assert_eq!(*payload_len, 4);
            assert_eq!(msg_id, &expected_id);
            assert_eq!(
                payload_digest,
                "9f64a747e1b97f131fabb6b447296c9b6f0201e79fb3c5356e6c77e89b6a806a"
            );
        }
        _ => unreachable!(),
    }

    let outcome_event = events
        .iter()
        .find(|e| matches!(e.kind, AuditEventKind::IngestOutcome { .. }))
        .expect("IngestOutcome not recorded");
    match &outcome_event.kind {
        AuditEventKind::IngestOutcome {
            msg_id,
            outcome_kind,
            stale_reason,
            ..
        } => {
            assert_eq!(msg_id, &expected_id);
            assert_eq!(outcome_kind, "ignored");
            assert_eq!(stale_reason.as_deref(), Some("wrong_recipient"));
        }
        _ => unreachable!(),
    }
    assert!(
        entry.seq < outcome_event.seq,
        "entry must precede its correlated outcome"
    );
}

#[test]
fn epoch_confirmed_inherits_operation_human_action() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("audit.jsonl");
    let recorder = support::open_test_audit_recorder(&path, "test-engine-epoch");

    let identity = pad32(b"self");
    let mut engine = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(identity)
        .account_identity_proof_signer(proof_signer(b"self"))
        .peeler(Box::new(StubPeeler))
        .recorder(Box::new(recorder))
        .build()
        .expect("build engine with recorder");

    // `epoch_confirmed` is emitted on the later confirm call, after the engine's
    // ambient context clears, so it must inherit the staging operation's action.
    let audit_context = AuditEventContext {
        human_action: Some(AuditHumanActionContext {
            action: "create_group".into(),
            origin: "local_user".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let (_group_id, send_result) = engine
        .create_group_with_options(
            CreateGroupRequest {
                name: "g".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            },
            CreateGroupOptions::default(),
            None,
            Some(audit_context),
        )
        .expect("create group");
    let SendResult::GroupCreated { pending, .. } = send_result else {
        panic!("expected GroupCreated send result");
    };
    engine.confirm_published(pending).expect("confirm");
    drop(engine);

    let events = read_events(&path);

    let epoch_confirmed = events
        .iter()
        .find(|event| matches!(event.kind, AuditEventKind::EpochConfirmed { .. }))
        .expect("epoch_confirmed should be recorded");
    let human_action = epoch_confirmed
        .context
        .as_ref()
        .and_then(|ctx| ctx.human_action.as_ref())
        .expect("epoch_confirmed should inherit the operation's human_action");
    assert_eq!(human_action.action, "create_group");
    assert_eq!(human_action.origin, "local_user");

    let state_rows = events
        .iter()
        .filter(|event| matches!(event.kind, AuditEventKind::EpochStateChanged { .. }))
        .collect::<Vec<_>>();
    assert!(
        state_rows.iter().any(|event| {
            matches!(
                &event.kind,
                AuditEventKind::EpochStateChanged {
                    new_state,
                    reason,
                    ..
                } if new_state == "pending_publish" && reason == "begin_pending"
            )
        }),
        "begin_pending state transition should be recorded"
    );
    let confirmed_state = state_rows
        .iter()
        .find(|event| {
            matches!(
                &event.kind,
                AuditEventKind::EpochStateChanged {
                    new_state,
                    reason,
                    ..
                } if new_state == "stable" && reason == "publish_confirmed"
            )
        })
        .expect("publish_confirmed state transition should be recorded");
    let state_human_action = confirmed_state
        .context
        .as_ref()
        .and_then(|ctx| ctx.human_action.as_ref())
        .expect("epoch_state_changed should inherit the operation's human_action");
    assert_eq!(state_human_action.action, "create_group");
    assert_eq!(state_human_action.origin, "local_user");
}

#[test]
fn audit_log_records_transport_received_before_ingest_entry() {
    // Requirement #8: when the transport layer supplies a wire envelope, the
    // engine records a `transport_received` row carrying it before `ingest_entry`
    // for the same message.
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("audit.jsonl");
    let recorder = support::open_test_audit_recorder(&path, "test-engine-wire");

    let identity = pad32(b"self");
    let mut engine = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(identity)
        .account_identity_proof_signer(proof_signer(b"self"))
        .peeler(Box::new(StubPeeler))
        .recorder(Box::new(recorder))
        .build()
        .expect("build engine with recorder");

    let foreign = MemberId::new(vec![0x44; 32]);
    let msg = synthetic_welcome_for(foreign, 0xbb);
    let wire = AuditTransportWire {
        transport: Some("nostr".into()),
        delivery_plane: Some("account_inbox".into()),
        wire_id: Some("a".repeat(64)),
        wire_kind: Some("1059".into()),
        wire_pubkey_hex: Some("b".repeat(64)),
        relay_url: Some("wss://relay.example".into()),
        subscription_id: Some("sub-xyz".into()),
        nostr_event_id: Some("a".repeat(64)),
        nostr_kind: Some(1059),
        nostr_pubkey_hex: Some("b".repeat(64)),
        gift_wrap_event_id: Some("a".repeat(64)),
        ..Default::default()
    };
    let transport_context = AuditTransportContext {
        transport_source: "nostr".into(),
        delivery_plane: Some("account_inbox".into()),
        relay_url: Some("wss://relay.example".into()),
        subscription_id: Some("sub-xyz".into()),
        wire: Some(wire),
    };
    engine
        .ingest_with_audit_context(&msg, Some(transport_context))
        .expect("ingest");
    drop(engine);

    let events = read_events(&path);

    let received_idx = events
        .iter()
        .position(|e| matches!(e.kind, AuditEventKind::TransportReceived { .. }))
        .expect("transport_received not recorded");
    let entry_idx = events
        .iter()
        .position(|e| matches!(e.kind, AuditEventKind::IngestEntry { .. }))
        .expect("ingest_entry not recorded");
    assert!(
        received_idx < entry_idx,
        "transport_received must precede ingest_entry"
    );

    let expected_id = support::v5_msg_ref(&msg.id);
    let digest = "9f64a747e1b97f131fabb6b447296c9b6f0201e79fb3c5356e6c77e89b6a806a";
    match &events[received_idx].kind {
        AuditEventKind::TransportReceived {
            msg_id,
            transport,
            payload_len,
            payload_digest,
        } => {
            assert_eq!(msg_id.as_ref(), Some(&expected_id));
            assert_eq!(transport.wire_kind.as_deref(), Some("1059"));
            assert_eq!(transport.nostr_kind, Some(1059));
            assert!(transport.nostr_event_id.is_some());
            assert!(transport.gift_wrap_event_id.is_some());
            assert_ne!(
                transport.nostr_event_id.as_deref(),
                Some("a".repeat(64).as_str())
            );
            assert_eq!(*payload_len, 4);
            assert_eq!(payload_digest, digest);
        }
        _ => unreachable!(),
    }
    assert!(matches!(
        &events[entry_idx].kind,
        AuditEventKind::IngestEntry { msg_id, payload_digest, payload_len: 4, .. }
            if msg_id == &expected_id && payload_digest == digest
    ));
}

#[test]
fn overlapping_inbox_ingests_keep_each_deliveries_audit_context() {
    use cgka_engine::engine::AuditedIngest;
    use cgka_traits::ingest::InputRejectionCategory;

    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = jsonl_audit(&path, "overlapping-inbox");
    let mut sender = current_profile_engine(b"inbox-sender", Box::new(StubPeeler), None);
    let mut receiver =
        current_profile_engine(b"inbox-receiver", Box::new(StubPeeler), Some(&audit));
    let mut messages = Vec::new();
    for _ in 0..2 {
        let key_package = receiver.fresh_key_package().unwrap();
        let (_, SendResult::FoundingGroupCreated { welcomes }) = sender
            .create_group(group_request(vec![key_package]))
            .unwrap()
        else {
            panic!("expected a founding Welcome");
        };
        messages.extend(seal_and_bind(&mut sender, &welcomes));
    }
    let [first, second] = messages.as_slice() else {
        panic!("expected two inbox messages");
    };
    assert_ne!(first.id, second.id);

    let provenance = |msg: &TransportMessage, relay: &str| AuditTransportContext {
        transport_source: "nostr".into(),
        delivery_plane: Some("account_inbox".into()),
        relay_url: Some(relay.into()),
        wire: Some(AuditTransportWire {
            wire_id: Some(hex::encode(msg.id.as_slice())),
            relay_url: Some(relay.into()),
            nostr_kind: Some(1059),
            ..Default::default()
        }),
        ..Default::default()
    };
    let duplicate = IngestOutcome::Ignored {
        category: InputRejectionCategory::Duplicate,
    };
    let deliveries = [
        (
            first,
            provenance(first, "wss://one.example"),
            IngestOutcome::Processed,
        ),
        (
            second,
            provenance(second, "wss://two.example"),
            IngestOutcome::Processed,
        ),
        (
            first,
            provenance(first, "wss://three.example"),
            duplicate.clone(),
        ),
    ];
    let mut pending = Vec::new();
    for (msg, transport, _) in &deliveries {
        let AuditedIngest::InboxSealed(continuation) = receiver
            .begin_ingest_with_audit_context(msg, Some(transport.clone()))
            .unwrap()
        else {
            panic!("expected the delivery to wait for unseal");
        };
        pending.push(continuation);
    }
    for (continuation, (msg, _, expected)) in pending.into_iter().zip(&deliveries) {
        let outcome = receiver
            .ingest_unsealed_with_audit_context(continuation, Ok(raw_unseal(msg)))
            .unwrap();
        assert_eq!(&outcome, expected);
    }
    let replay = provenance(first, "wss://four.example");
    assert!(matches!(
        receiver.begin_ingest_with_audit_context(first, Some(replay.clone())).unwrap(),
        AuditedIngest::Complete(outcome) if outcome == duplicate
    ));
    drop(receiver);
    drop(audit);

    let events = read_events(&path);
    let rows: Vec<_> = events
        .iter()
        .filter(|row| {
            matches!(
                row.kind,
                AuditEventKind::TransportReceived { .. }
                    | AuditEventKind::IngestEntry { .. }
                    | AuditEventKind::IngestOutcome { .. }
                    | AuditEventKind::IngestError { .. }
            )
        })
        .collect();
    let mut operation_ids = std::collections::HashSet::new();
    let [
        wire_a,
        entry_a,
        wire_b,
        entry_b,
        wire_c,
        entry_c,
        done_a,
        done_b,
        done_c,
        replay_row,
    ] = rows.as_slice()
    else {
        panic!("expected one wire and entry row for each pending delivery, then four outcomes");
    };
    for ((msg, transport, expected), (wire, entry, done)) in deliveries.iter().zip([
        (wire_a, entry_a, done_a),
        (wire_b, entry_b, done_b),
        (wire_c, entry_c, done_c),
    ]) {
        let id = support::v5_msg_ref(&msg.id);
        let protected_transport = support::v5_protect_transport(transport);
        assert!(matches!(&wire.kind, AuditEventKind::TransportReceived {
            msg_id: Some(msg_id), transport: actual, ..
        } if msg_id == &id && Some(actual) == protected_transport.wire.as_ref()));
        assert!(matches!(&entry.kind, AuditEventKind::IngestEntry { msg_id, .. } if msg_id == &id));
        let (kind, reason) = if expected == &duplicate {
            ("ignored", Some("duplicate"))
        } else {
            ("processed", None)
        };
        assert!(
            matches!(&done.kind, AuditEventKind::IngestOutcome { msg_id, outcome_kind, stale_reason, .. }
            if msg_id == &id && outcome_kind == kind && stale_reason.as_deref() == reason)
        );
        let entry_context = entry.context.as_ref().unwrap();
        let operation_id = entry_context.operation_id.as_deref().unwrap();
        assert!(operation_ids.insert(operation_id));
        for row in [wire, entry, done] {
            let context = row.context.as_ref().unwrap();
            assert_eq!(context.operation_id.as_deref(), Some(operation_id));
            assert_eq!(context.transport.as_ref(), Some(&protected_transport));
        }
    }
    assert!(
        matches!(&replay_row.kind, AuditEventKind::IngestOutcome { stale_reason, .. }
        if stale_reason.as_deref() == Some("duplicate"))
    );
    let replay_context = replay_row.context.as_ref().unwrap();
    assert_eq!(
        replay_context.transport.as_ref(),
        Some(&support::v5_protect_transport(&replay))
    );
    assert!(operation_ids.insert(replay_context.operation_id.as_deref().unwrap()));
}

/// The wire context the session supplies for a Nostr group delivery.
fn group_delivery_context(msg: &TransportMessage, group_id: &GroupId) -> AuditTransportContext {
    let event_id = hex::encode(msg.id.as_slice());
    AuditTransportContext {
        transport_source: "nostr".into(),
        delivery_plane: Some("group".into()),
        relay_url: Some("wss://relay.example".into()),
        subscription_id: Some("group-sub".into()),
        wire: Some(AuditTransportWire {
            transport: Some("nostr".into()),
            delivery_plane: Some("group".into()),
            relay_url: Some("wss://relay.example".into()),
            subscription_id: Some("group-sub".into()),
            wire_id: Some(event_id.clone()),
            wire_kind: Some("445".into()),
            wire_pubkey_hex: Some("dd".repeat(32)),
            transport_group_id: Some(hex::encode(group_id.as_slice())),
            nostr_event_id: Some(event_id),
            nostr_kind: Some(445),
            nostr_pubkey_hex: Some("dd".repeat(32)),
            ..Default::default()
        }),
    }
}

/// A relay replay of a message the engine already processed or sent records
/// only its outcome row, which keeps the delivery's transport context. A
/// message ingest works on keeps its full evidence, entry first (mdk#3300).
#[test]
fn ignored_replays_record_only_their_outcome() {
    use cgka_traits::SendIntent;
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
    use cgka_traits::ingest::InputRejectionCategory;
    use marmot_forensics::v5::{BuildProfile, EngineMessageRef, Platform, Producer, Record};
    use support::epoch_sealed_peeler::EpochSealedPeeler;

    let dir = tempfile::TempDir::new().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let build = |seed: &[u8], recorder: Option<JsonlRecorder>| {
        let builder = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
            .legacy_compatibility_profile()
            .identity(pad32(seed))
            .account_identity_proof_signer(proof_signer(seed))
            .peeler(Box::new(EpochSealedPeeler));
        match recorder {
            Some(recorder) => builder.recorder(Box::new(recorder)),
            None => builder,
        }
        .build()
        .unwrap()
    };
    let recorder = JsonlRecorder::open_v5_with_account_ref(
        &audit_path,
        "11".repeat(16),
        Some("22".repeat(16)),
        Producer {
            mdk_revision: None,
            build_profile: BuildProfile::Debug,
            platform: Platform::Other,
            host_build: None,
        },
    )
    .unwrap();
    let mut alice = build(b"replay-alice", None);
    let mut bob = build(b"replay-bob", Some(recorder));
    let bob_key_package = bob.fresh_key_package().unwrap();
    let (group_id, created) = alice
        .create_group(group_request(vec![bob_key_package]))
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("expected group creation");
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    let send = |engine: &mut Engine<SqliteAccountStorage>, body: &str| {
        let payload = MarmotAppEvent::new(
            hex::encode(engine.self_id().as_slice()),
            1_700_000_000,
            MARMOT_APP_EVENT_KIND_CHAT,
            vec![],
            body.to_owned(),
        )
        .encode()
        .unwrap();
        let SendResult::ApplicationMessage { msg, .. } = engine
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("expected application message");
        };
        TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        }
    };
    let peer = send(&mut alice, "from alice");
    let own = send(&mut bob, "from bob");
    for (msg, expected) in [
        (&peer, None),
        (&peer, Some(InputRejectionCategory::Duplicate)),
        (&own, Some(InputRejectionCategory::OwnEcho)),
    ] {
        let outcome = bob
            .ingest_with_audit_context(msg, Some(group_delivery_context(msg, &group_id)))
            .unwrap();
        match expected {
            None => assert!(matches!(outcome, IngestOutcome::Processed), "{outcome:?}"),
            Some(category) => assert_eq!(outcome, IngestOutcome::Ignored { category }),
        }
    }
    drop(bob);

    let lines = std::fs::read_to_string(&audit_path).unwrap();
    let rows = lines
        .lines()
        .map(|line| {
            Record::from_json(line.as_bytes()).expect("strict v5 record");
            serde_json::from_str::<serde_json::Value>(line).unwrap()
        })
        .collect::<Vec<_>>();
    let ingest_rows = |msg: &TransportMessage| {
        let reference = EngineMessageRef::from_message_id(msg.id.as_slice()).unwrap();
        rows.iter()
            .filter(|row| row["event"]["message_ref"] == reference.as_str())
            .filter(|row| {
                ["transport_received", "ingest_entry", "ingest_outcome"]
                    .contains(&row["event"]["type"].as_str().unwrap())
            })
            .map(|row| {
                let event = &row["event"];
                let label = format!(
                    "{}{}",
                    event["type"].as_str().unwrap(),
                    event["stale_reason"]
                        .as_str()
                        .map(|reason| format!("/{reason}"))
                        .unwrap_or_default()
                );
                (label, event.clone())
            })
            .collect::<Vec<_>>()
    };
    fn labels(rows: &[(String, serde_json::Value)]) -> Vec<&str> {
        rows.iter().map(|(label, ..)| label.as_str()).collect()
    }
    let peer_rows = ingest_rows(&peer);
    assert_eq!(
        labels(&peer_rows),
        [
            "transport_received",
            "ingest_entry",
            "ingest_outcome",
            "ingest_outcome/duplicate"
        ],
        "the first delivery keeps its full evidence; its replay records only the outcome"
    );
    assert_eq!(
        labels(&ingest_rows(&own)),
        ["ingest_outcome/own_echo"],
        "an own echo records only its outcome"
    );
    // The reader finds a replay's group through the transport context the
    // kept outcome still carries.
    let replay_transport = &peer_rows[3].1["record_context"]["transport"];
    for field in ["endpoint_ref", "subscription_ref"] {
        assert!(replay_transport[field].is_string(), "{replay_transport}");
    }
    assert_eq!(
        replay_transport["wire"], peer_rows[0].1["transport"],
        "the outcome keeps the wire evidence transport_received carried"
    );
    assert!(replay_transport["wire"]["transport_group_ref"].is_string());
}

/// A message that only an earlier epoch's state opens counts as read, and its
/// row still says what the first attempt failed with.
#[test]
fn a_recovered_message_keeps_its_first_failure_in_the_audit_row() {
    use support::epoch_sealed_peeler::EpochSealedPeeler;

    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = jsonl_audit(&path, "recovered-message");
    let mut alice = current_profile_engine(b"late-alice", Box::new(EpochSealedPeeler), None);
    let mut bob = current_profile_engine(b"late-bob", Box::new(EpochSealedPeeler), Some(&audit));
    let key_package = bob.fresh_key_package().unwrap();
    let (group_id, SendResult::FoundingGroupCreated { welcomes }) = alice
        .create_group(group_request(vec![key_package]))
        .unwrap()
    else {
        panic!("expected a founding Welcome");
    };
    let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
    join_raw(&mut bob, welcome).unwrap();

    let payload = support::app_payload_for(&alice, "sent before the commit");
    let SendResult::ApplicationMessage { msg: late, .. } = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap()
    else {
        panic!("expected an application message");
    };
    let commit = support::self_update(&mut alice, &group_id);
    bob.ingest(support::route(commit, &group_id)).unwrap();
    support::converge_at(&mut bob, &group_id, u64::MAX);
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap()
    );

    let outcome = bob.ingest(support::route(late.clone(), &group_id)).unwrap();
    assert!(matches!(outcome, IngestOutcome::Processed), "{outcome:?}");
    drop(bob);

    let late_ref = support::v5_msg_ref(&late.id);
    let recovered = read_events(&path)
        .into_iter()
        .find_map(|event| match event.kind {
            AuditEventKind::PeelerOutcome {
                msg_id,
                outcome,
                fallback_snapshot_used: true,
                error_kind,
                ..
            } if msg_id == late_ref => Some((outcome, error_kind)),
            _ => None,
        });
    assert_eq!(
        recovered,
        Some((PeelerOutcomeKind::Success, Some("decrypt_failed".into())))
    );
}

/// Queued logical sends retain their audit identity when a fresh engine prepares
/// their wire artifacts, without representing queue IDs as published messages.
#[test]
fn queued_application_audit_correlates_preparation_after_restart() {
    use cgka_traits::{MarmotAppEvent, SendIntent};
    use marmot_forensics::v5::{BuildProfile, Platform, Producer, Record};
    use storage_sqlite::SqlCipherKey;
    use support::epoch_sealed_peeler::EpochSealedPeeler;

    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("account.sqlite");
    let audit_path = dir.path().join("audit.jsonl");
    let key = SqlCipherKey::raw([0x42; 32]);
    let identity = pad32(b"queued-audit");
    let build = || {
        let recorder = JsonlRecorder::open_v5_with_account_ref(
            &audit_path,
            "11".repeat(16),
            Some("22".repeat(16)),
            Producer {
                mdk_revision: None,
                build_profile: BuildProfile::Debug,
                platform: Platform::Other,
                host_build: None,
            },
        )
        .unwrap();
        EngineBuilder::new(SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap())
            .legacy_compatibility_profile()
            .identity(identity.clone())
            .account_identity_proof_signer(proof_signer(b"queued-audit"))
            .peeler(Box::new(EpochSealedPeeler))
            .recorder(Box::new(recorder))
            .build()
            .unwrap()
    };
    let mut engine = build();
    let (group_id, created) = engine
        .create_group(CreateGroupRequest {
            name: "audit fixture".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, .. } = created else {
        panic!("expected legacy group creation");
    };
    engine.confirm_published(pending).unwrap();
    let first = MarmotAppEvent::new(hex::encode(&identity), 1, 9, vec![], "private-first");
    let second = MarmotAppEvent::new(hex::encode(&identity), 2, 9, vec![], "private-second");
    for event in [&first, &second] {
        assert!(matches!(
            engine
                .queue_app_message(group_id.clone(), event.encode().unwrap())
                .unwrap(),
            SendResult::Queued { .. }
        ));
    }
    drop(engine);
    let mut engine = build();
    engine.hydrate_all_stored_groups().unwrap();
    let prepared = engine
        .converge_and_drain_queued_outbound_intents(&group_id, u64::MAX / 2)
        .unwrap();
    assert_eq!(prepared.len(), 2, "both retained sends must prepare");
    let wire_ids: Vec<_> = prepared
        .iter()
        .map(|result| match result {
            SendResult::ApplicationMessage { msg, .. } => hex::encode(msg.id.as_slice()),
            _ => panic!("expected application message"),
        })
        .collect();
    // A separate direct send in the fresh engine cannot alias the earlier
    // process's first send, even though its operation counter starts over.
    let third = MarmotAppEvent::new(hex::encode(&identity), 3, 9, vec![], "private-third");
    engine
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: third.encode().unwrap(),
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap();
    assert!(matches!(
        engine.send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: b"malformed-private-fixture".to_vec(),
            expected_epoch: None,
            only_to_members: None,
        }),
        Err(cgka_traits::EngineError::InvalidAppMessagePayload(_))
    ));
    drop(engine);

    let contents = std::fs::read_to_string(&audit_path).unwrap();
    for sensitive in [
        first.id.as_str(),
        second.id.as_str(),
        third.id.as_str(),
        "private-first",
        "private-second",
        "private-third",
        "malformed-private-fixture",
        &hex::encode(&identity),
        &hex::encode(group_id.as_slice()),
    ] {
        assert!(
            !contents.contains(sensitive),
            "audit must redact fixture identities/content"
        );
    }
    let rows: Vec<serde_json::Value> = contents
        .lines()
        .map(|line| {
            Record::from_json(line.as_bytes()).expect("strict v5 record");
            serde_json::from_str(line).unwrap()
        })
        .collect();
    let outcomes: Vec<_> = rows
        .iter()
        .filter(|row| row["event"]["type"] == "send_outcome")
        .collect();
    let queued: Vec<_> = outcomes
        .iter()
        .filter(|row| row["event"]["result_kind"] == "queued")
        .collect();
    let application: Vec<_> = outcomes
        .iter()
        .filter(|row| row["event"]["result_kind"] == "application_message")
        .collect();
    assert_eq!(queued.len(), 2);
    assert_eq!(
        application.len(),
        3,
        "queued regeneration must emit a preparation outcome"
    );
    let operation = |row: &serde_json::Value| {
        row["event"]["record_context"]["operation_ref"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_ne!(operation(queued[0]), operation(queued[1]));
    let entries: Vec<_> = rows
        .iter()
        .filter(|row| row["event"]["type"] == "send_entry")
        .collect();
    assert_eq!(operation(entries[0]), operation(queued[0]));
    assert_eq!(operation(entries[1]), operation(queued[1]));
    for index in 0..2 {
        assert_eq!(operation(queued[index]), operation(application[index]));
        assert!(
            queued[index]["event"]["outbound_messages"]
                .as_array()
                .is_none_or(Vec::is_empty)
        );
        assert_eq!(
            application[index]["event"]["outbound_messages"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let expected_ref = marmot_forensics::v5::EngineMessageRef::from_message_id(
            &hex::decode(&wire_ids[index]).unwrap(),
        )
        .unwrap();
        assert_eq!(
            application[index]["event"]["outbound_messages"][0]["message_ref"],
            expected_ref.as_str()
        );
        assert!(
            !contents.contains(&wire_ids[index]),
            "wire IDs must remain opaque"
        );
    }
    assert_ne!(operation(queued[0]), operation(application[2]));
    assert_ne!(operation(queued[1]), operation(application[2]));
}

/// On a completed creation the operation context still covers every row up to
/// and including the trailing `group_context` row, which is recorded without a
/// context of its own after the outcome, and nothing after the call returns.
#[test]
fn completed_group_creation_keeps_its_context_until_it_returns() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("audit.jsonl");
    let audit = jsonl_audit(&path, "test-engine-completed-create");
    let mut engine =
        current_profile_engine(b"completed-create", Box::new(StubPeeler), Some(&audit));
    engine
        .create_group_with_options(
            group_request(vec![]),
            CreateGroupOptions::default(),
            None,
            Some(human_action_context("create_group")),
        )
        .expect("create group");
    record_context_free_rows(&engine, &audit);
    drop((engine, audit));

    let events = read_events(&path);
    let trailing_group_context = events
        .iter()
        .rfind(|event| {
            matches!(
                &event.kind,
                AuditEventKind::GroupContext { reason, .. } if reason == "create_group"
            )
        })
        .expect("create_group group_context row recorded");
    assert_eq!(human_action(trailing_group_context), Some("create_group"));
    assert_operation_context_ends_with_operation(
        &events,
        |kind| matches!(kind, AuditEventKind::CreateGroupEntry { .. }),
        "create_group",
    );
}

/// A group's audit context names the group's own ciphersuite, so records can
/// tell post-quantum groups apart, while the engine context keeps naming the
/// engine's primary suite (mdk#4239). Both rows decode as strict v5 records.
#[test]
fn group_context_names_the_groups_own_ciphersuite() {
    use cgka_engine::{Ciphersuite, DEFAULT_CIPHERSUITE};
    use marmot_forensics::v5::{BuildProfile, Platform, Producer, Record};

    const PQ_SUITE: Ciphersuite =
        Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("audit-v5.jsonl");
    let recorder = JsonlRecorder::open_v5_with_account_ref(
        &path,
        "11".repeat(16),
        None,
        Producer {
            mdk_revision: None,
            build_profile: BuildProfile::Debug,
            platform: Platform::Other,
            host_build: None,
        },
    )
    .unwrap();
    let mut engine = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .identity(pad32(b"group-suite"))
        .account_identity_proof_signer(proof_signer(b"group-suite"))
        .peeler(Box::new(StubPeeler))
        .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
        .recorder(Box::new(recorder))
        .build()
        .unwrap();
    assert_eq!(engine.ciphersuite(), DEFAULT_CIPHERSUITE);
    engine.audit_engine_context();
    for suite in [DEFAULT_CIPHERSUITE, PQ_SUITE] {
        engine
            .create_group_with_options(group_request(vec![]), in_suite(suite), None, None)
            .unwrap();
    }
    drop(engine);

    let rows: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| {
            Record::from_json(line.as_bytes()).expect("strict v5 record");
            serde_json::from_str(line).unwrap()
        })
        .collect();
    let suites = |pick: &dyn Fn(&serde_json::Value) -> Option<serde_json::Value>| {
        rows.iter().filter_map(pick).collect::<Vec<_>>()
    };
    assert_eq!(
        suites(&|row| (row["event"]["type"] == "engine_context")
            .then(|| row["event"]["context"]["ciphersuite"].clone())),
        [u16::from(DEFAULT_CIPHERSUITE)],
        "the engine context names the engine's primary suite"
    );
    let expected = [u16::from(DEFAULT_CIPHERSUITE), u16::from(PQ_SUITE)];
    assert_eq!(
        suites(&|row| (row["event"]["type"] == "group_context")
            .then(|| row["event"]["context"]["ciphersuite"].clone())),
        expected,
        "each group_context row names its group's suite"
    );
    assert_eq!(
        suites(&|row| (row["event"]["type"] == "create_group_outcome")
            .then(|| row["event"]["record_context"]["group"]["ciphersuite"].clone())),
        expected,
        "a row's group record context names its group's suite"
    );
}

/// Counts storage calls. As a recorder it also keeps the count at which a
/// send's outcome row arrives; the recipient rows and their reads follow it.
#[derive(Clone, Default)]
struct StorageCalls {
    made: Arc<AtomicUsize>,
    before_recipient_rows: Arc<AtomicUsize>,
}

impl ForensicRecorder for StorageCalls {
    fn record(&self, record: AuditRecord) {
        if matches!(record.kind, AuditEventKind::SendOutcome { .. }) {
            self.before_recipient_rows
                .store(self.made.load(Ordering::SeqCst), Ordering::SeqCst);
        }
    }
}

/// An audit log that is off costs no storage calls: a join takes fewer than
/// with the log on, and a send only those that a logged send makes before its
/// recipient rows.
#[test]
fn an_audit_log_that_is_off_costs_no_storage_calls() {
    let join_and_send = |logged: bool| {
        let calls = StorageCalls::default();
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let made = calls.made.clone();
        storage.set_timing_observer(Some(Arc::new(move |operation, _, _| {
            if operation == SqliteTimingOperation::ConnectionWait {
                made.fetch_add(1, Ordering::SeqCst);
            }
        })));
        let mut joiner =
            signed_builder(storage, b"log-off-joiner").peeler(Box::new(MockPeeler::DEFAULT));
        if logged {
            joiner = joiner.recorder(Box::new(calls.clone()));
        }
        let mut joiner = joiner.build().unwrap();
        let mut creator =
            current_profile_engine(b"log-off-creator", Box::new(MockPeeler::DEFAULT), None);
        let (_, SendResult::FoundingGroupCreated { welcomes }) = creator
            .create_group(group_request(vec![joiner.fresh_key_package().unwrap()]))
            .unwrap()
        else {
            panic!("expected a founding Welcome");
        };
        let welcome = seal_and_bind(&mut creator, &welcomes).remove(0);

        calls.made.store(0, Ordering::SeqCst);
        let group_id = join_raw(&mut joiner, welcome).unwrap();
        let join = calls.made.load(Ordering::SeqCst);
        // The first send may still have to load the group, so the second counts.
        for text in ["first", "second"] {
            calls.made.store(0, Ordering::SeqCst);
            let payload = support::app_payload_for(&joiner, text);
            joiner
                .send(SendIntent::AppMessage {
                    group_id: group_id.clone(),
                    payload,
                    expected_epoch: None,
                    only_to_members: None,
                })
                .unwrap();
        }
        (join, calls)
    };

    let (join, off) = join_and_send(false);
    let (logged_join, on) = join_and_send(true);
    assert!(
        join < logged_join,
        "{join} calls, {logged_join} with the log"
    );
    assert_eq!(
        off.made.load(Ordering::SeqCst),
        on.before_recipient_rows.load(Ordering::SeqCst)
    );
}

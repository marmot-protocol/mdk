// Exercise the runtime owner: reservations precede lookup and survive request TTLs.
#[tokio::test]
async fn rejoin_retry_keeps_handshake() {
    for challenged in [false, true] {
        let mut peers = recovery_peers(0).await;
        let challenge = issue_recovery_challenge(&mut peers).await;
        let recipient = peers.recipient.self_id();
        if challenged {
            deliver_recovery(&mut peers.recipient, recipient.clone(), challenge.clone()).await;
        }
        peers.recipient.retry_group_rejoin(&peers.group).unwrap();
        let accepted = deliver_recovery(&mut peers.recipient, recipient, challenge).await;
        assert!(
            !accepted.left_object_unpersisted,
            "retry must retain the nonce of the coordinator's live Challenge"
        );
        recovery_turn(&mut peers.recipient).await;
        let grant = last_recovery_message(&peers.bob_adapter);
        let accepted = peers
            .coordinator
            .ingest_delivery(&recovery_inbox_delivery(peers.coordinator.self_id(), grant))
            .await
            .unwrap();
        assert!(!accepted.left_object_unpersisted);
    }
}

#[tokio::test]
async fn recovery_batch_keeps_effects() {
    let mut peers = recovery_peers(0).await;
    exchange_recovery(&mut peers).await;
    let before = peers.coordinator.session().epoch(&peers.group).unwrap();
    let connection = rusqlite::Connection::open(peers._dir.path().join("alice.sqlite")).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &raw_test_key("live recovery cancellation key"),
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER fail_recovery_completion BEFORE UPDATE ON cgka_group_rejoin
         WHEN NEW.role = 1 AND json_extract(CAST(NEW.record AS TEXT), '$.record.phase') = 'complete'
         BEGIN SELECT RAISE(ABORT, 'injected recovery completion failure'); END;",
        )
        .unwrap();
    let mut effects = AccountDeviceEffects::default();
    let error = peers
        .coordinator
        .advance_group_recovery(&[], &mut effects)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.as_engine_error(),
            Some(cgka_traits::EngineError::Storage(cgka_traits::StorageError::Backend(reason)))
                if reason.contains("injected recovery completion failure")
        ),
        "{error:?}"
    );
    let after = peers.coordinator.session().epoch(&peers.group).unwrap();
    assert_eq!(after, EpochId(before.0 + 1));
    assert!(
        effects.events.iter().any(|event| matches!(
            event, GroupEvent::EpochChanged { group_id, from, to }
                if group_id == &peers.group && from == &before && to == &after
        )),
        "a confirmed recovery Commit's effects must survive its later journal failure"
    );
}

#[tokio::test]
async fn recovery_welcome_live_retry() {
    let mut peers = recovery_peers(0).await;
    peers.coordinator.run_due_maintenance().await.unwrap();
    exchange_recovery(&mut peers).await;
    let recipient = peers.recipient.self_id();
    peers.adapter.error_for_endpoints(vec![TransportEndpoint(
        "wss://recovery-inbox.example".into(),
    )]);
    advance_recovery(&mut peers.coordinator).await;
    let welcome = peers
        .coordinator
        .outstanding_welcome_deliveries()
        .unwrap()
        .into_iter()
        .find(|(_, message)| {
            matches!(
                &message.envelope, TransportEnvelope::Welcome { recipient: target }
                    if target == &recipient
            )
        })
        .unwrap()
        .1;
    let mut fanout = peers
        .coordinator
        .session()
        .transport_fanout(&welcome.id)
        .unwrap()
        .expect("failed Welcome publication retains its retry attempt");
    let deliver_until = peers
        .coordinator
        .session()
        .sent_welcome_deliver_until(&welcome.id)
        .unwrap()
        .expect("recovery Welcome has a delivery deadline");
    assert_eq!(
        fanout.bounded_until,
        Some(deliver_until),
        "unmet recovery Welcome fanout stays aligned to deliver_until instead of expiring at 24h"
    );
    // Simulate a legacy 24h-bounded retry record expiring before deliver_until:
    // maintenance must extend it rather than stranding the owed Welcome.
    let legacy_expiry = fanout.created_at.0 + 24 * 60 * 60;
    fanout.bounded_until = Some(Timestamp(legacy_expiry));
    peers
        .coordinator
        .session()
        .put_transport_fanout(&fanout)
        .unwrap();
    peers.adapter.error_for_endpoints(Vec::new());
    peers.wall.set(legacy_expiry);
    peers.coordinator.run_due_maintenance().await.unwrap();
    let attempts = peers
        .adapter
        .publishes()
        .into_iter()
        .filter(|request| request.message.id == welcome.id)
        .collect::<Vec<_>>();
    assert_eq!(
        attempts.len(),
        2,
        "an expired attempt cannot strand an owed recovery Welcome until reopen"
    );
    assert!(attempts.iter().all(|request| request.message == welcome));
    deliver_recovery(&mut peers.recipient, recipient, welcome).await;
    assert!(
        !peers
            .recipient
            .group_record(&peers.group)
            .unwrap()
            .unrecoverable
    );
    peers.assert_chat().await;
}

async fn advance_held_challenge(
    runtime: &mut RecoveryRuntime,
    device_group: &GroupId,
    message: &str,
) {
    let held = std::slice::from_ref(device_group);
    let prepared = runtime.prepare_group_recovery_holding(held).unwrap();
    assert!(prepared.is_empty(), "{message}");
    runtime
        .advance_group_recovery(held, &mut AccountDeviceEffects::default())
        .await
        .unwrap();
}

#[tokio::test]
async fn recovery_announced_key() {
    use cgka_traits::app_components::{
        DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1, DeviceRosterV1, DeviceSlotId,
        NOSTR_ROUTING_COMPONENT_ID, decode_device_roster_v1,
    };

    let mut peers = recovery_peers(0).await;
    let key = raw_test_key("live recovery cancellation key");
    let lifecycle = slot_lifecycle(&peers.recipient);
    drop(peers.recipient);
    let mut components = default_group_components();
    components.extend([DEVICE_ROSTER_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID]);
    let mut session = AccountDeviceSession::open(
        SessionConfig::new(
            peers._dir.path().join("bob.sqlite"),
            key,
            pad32(b"cancel-bob"),
            Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
            Arc::new(nostr_sealer(b"cancel-bob")),
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
            keys: deterministic_nostr_keys(b"cancel-bob"),
        }))
        .protocol_profile(ProtocolProfile::Current)
        .supported_app_components(components),
    )
    .unwrap();
    let slot = DeviceSlotId::try_from(hex::decode(&lifecycle.stable_slot_id).unwrap()).unwrap();
    let mut roster = DeviceRosterV1 {
        leaf_tag_key: [0x31; 32].into(),
        ..DeviceRosterV1::default()
    };
    roster.devices.insert(
        slot,
        // The entry carries the device's key, as the Add that linked it
        // bound it ("Key binding"), and names another device as its
        // approver, so its link is made only by its own first Commit.
        DeviceEntryV1 {
            linked_at: peers.wall.now().0,
            linked_by: Some([0x77; 32]),
            announced_key_package: lifecycle.current_key_package_ref,
            tag_signature_key: Some(session.own_signature_key()),
            ..DeviceEntryV1::default()
        },
    );
    let device_group = create_device_group(
        &mut session,
        "recovery device group",
        &roster,
        [0x6b; 32],
        "wss://recovery-group.example",
    )
    .await;
    let routing = StaticTransportRouting::new(vec![TransportEndpoint(
        "wss://recovery-inbox.example".into(),
    )])
    .key_package_endpoints(vec![TransportEndpoint(
        "wss://recovery-inbox.example".into(),
    )])
    .with_group_route(
        peers.group.clone(),
        vec![0x5a; 32],
        vec![TransportEndpoint("wss://recovery-group.example".into())],
    )
    .with_group_route(
        device_group.clone(),
        vec![0x6b; 32],
        vec![TransportEndpoint("wss://recovery-group.example".into())],
    )
    .with_inbox_route(
        peers.coordinator.self_id(),
        vec![TransportEndpoint("wss://recovery-inbox.example".into())],
    );
    peers.recipient = timed_runtime(
        recording_runtime(session, peers.bob_adapter.clone(), routing),
        peers.wall.clone(),
        0,
    );
    peers
        .recipient
        .set_key_package_announcement_group(Some(device_group.clone()));
    peers
        .recipient
        .set_device_tag_group(Some(device_group.clone()))
        .unwrap();

    let challenge = issue_recovery_challenge(&mut peers).await;
    peers
        .recipient
        .ingest_delivery(&recovery_inbox_delivery(
            peers.recipient.self_id(),
            challenge,
        ))
        .await
        .unwrap();
    let (store, initial_challenge) = peers.recipient_record();
    assert_eq!(
        initial_challenge.phase,
        storage_sqlite::GroupRecoveryPhase::Challenge
    );
    drop(store);

    // Repeating recovery turns while the device group is held must never burn
    // `attempts` / `total_attempts` or park the recipient, even past
    // `MAX_RECIPIENT_ATTEMPTS` (32) iterations.
    let hold_until = Timestamp(peers.wall.now().0 + 120);
    for _ in 0..40 {
        advance_held_challenge(
            &mut peers.recipient,
            &device_group,
            "held device group must defer Challenge reservation without burning attempts",
        )
        .await;
    }
    let due = peers
        .recipient
        .maintenance_due(&[(device_group.clone(), hold_until)])
        .unwrap();
    assert!(
        due.at.is_none_or(|at| at >= hold_until),
        "held Challenge must wait until the device-group hold ends: {due:?}"
    );
    let waiting = slot_lifecycle(&peers.recipient);
    assert!(
        waiting.pending_replacement.is_none(),
        "a link not made yet must prevent staging"
    );
    let (store, waiting) = peers.recipient_record();
    assert_eq!(waiting.phase, storage_sqlite::GroupRecoveryPhase::Challenge);
    assert_eq!(
        waiting.attempts, initial_challenge.attempts,
        "held Challenge ticks must not increment attempts"
    );
    assert_eq!(
        waiting.total_attempts, initial_challenge.total_attempts,
        "held Challenge ticks must not burn total_attempts"
    );
    drop(store);

    // Even when a long device-group hold outlasts `initial_challenge.expires_at`,
    // the held Challenge must neither expire into a Request nor consume attempts
    // until the hold releases.
    let expired_at = initial_challenge.expires_at + 60;
    let long_hold_until = Timestamp(expired_at + 120);
    peers.wall.set(expired_at);
    let due = peers
        .recipient
        .maintenance_due(&[(device_group.clone(), long_hold_until)])
        .unwrap();
    assert!(
        due.at.is_none_or(|at| at >= long_hold_until),
        "expired held Challenge must wait until the device-group hold ends instead of spinning: {due:?}"
    );
    for _ in 0..5 {
        advance_held_challenge(
            &mut peers.recipient,
            &device_group,
            "expired held Challenge must stay deferred while the device group is held",
        )
        .await;
    }
    let (store, still_held) = peers.recipient_record();
    assert_eq!(
        still_held.phase,
        storage_sqlite::GroupRecoveryPhase::Challenge,
        "expired held Challenge must not turn into a Request while held"
    );
    assert_eq!(still_held.request_id, initial_challenge.request_id);
    assert_eq!(still_held.attempts, initial_challenge.attempts);
    assert_eq!(still_held.total_attempts, initial_challenge.total_attempts);
    // Rewind clock back to `waiting.retry_at` so the rest of the test exercises
    // immediate Challenge completion on release; also verify renewal on release
    // when expired in a dedicated test below.
    peers.wall.set(waiting.retry_at);
    drop(store);
    // Released, the device makes its first Commit in its device group, as
    // maintenance does, which makes its link.
    let first = peers
        .recipient
        .set_device_tag_key_holding(&[])
        .await
        .unwrap();
    assert!(first.failures.is_empty(), "{:?}", first.failures);
    peers.recipient.prepare_group_recovery_holding(&[]).unwrap();
    peers
        .bob_adapter
        .error_for_endpoints(vec![TransportEndpoint(
            "wss://recovery-inbox.example".into(),
        )]);
    let mut effects = AccountDeviceEffects::default();
    let advanced = peers
        .recipient
        .advance_group_recovery(&[], &mut effects)
        .await;
    assert!(
        matches!(
            advanced,
            Err(AccountError::Transport(TransportAdapterError::Publish(_)))
        ),
        "{advanced:?}"
    );
    let (store, retained) = peers.recipient_record();
    assert_eq!(retained.phase, storage_sqlite::GroupRecoveryPhase::Grant);
    let retry_at = retained.retry_at;
    let artifact = retained.outbound.unwrap();
    drop(store);
    let grant = recovery_control(b"cancel-alice", &artifact).await;
    let cgka_traits::GroupRecoveryBody::Grant { key_package, .. } = grant.message.body else {
        panic!("the authenticated recipient must advance from Challenge to Grant");
    };
    let metadata = marmot_session::key_package_metadata(&key_package).unwrap();
    let roster = peers
        .recipient
        .session_mut()
        .app_component(&device_group, DEVICE_ROSTER_COMPONENT_ID)
        .unwrap()
        .unwrap();
    let roster = decode_device_roster_v1(&roster).unwrap();
    let entry = roster.devices.get(&slot).unwrap();
    assert_eq!(
        entry.announced_key_package,
        Some(hex::decode(metadata.key_package_ref_hex).unwrap())
    );
    assert_eq!(
        entry.tag_signature_key,
        Some(peers.recipient.own_signature_key())
    );
    assert!(effects.events.iter().any(|event| matches!(event,
        GroupEvent::EpochChanged { group_id, .. } if group_id == &device_group)));
    assert!(
        effects
            .fanout
            .iter()
            .any(|outcome| outcome.mls_confirmed && outcome.fanout_complete)
    );
    peers.bob_adapter.error_for_endpoints(Vec::new());
    peers.wall.set(retry_at);
    assert_grant_resent(&mut peers, &artifact).await;
    assert_eq!(
        peers.recipient_record().1.phase,
        storage_sqlite::GroupRecoveryPhase::AwaitWelcome
    );
}

async fn assert_grant_resent(peers: &mut RecoveryPeers, original: &TransportMessage) {
    let before = peers.bob_adapter.publishes().len();
    assert_eq!(
        peers.recipient.prepare_group_recovery().unwrap(),
        vec![peers.coordinator.self_id()]
    );
    advance_recovery(&mut peers.recipient).await;
    let publishes = peers.bob_adapter.publishes();
    assert_eq!(publishes.len(), before + 1);
    assert_eq!(&publishes[before].message, original);
}

#[tokio::test]
async fn rejoin_lower_winning_epoch() {
    let mut peers = recovery_peers(3).await;
    let frozen = peers.recipient.session().epoch(&peers.group).unwrap();
    assert!(frozen > EpochId(peers.before.0 + 1));
    exchange_recovery(&mut peers).await;
    advance_recovery(&mut peers.coordinator).await;
    peers.deliver_recovery_welcome().await;
    let installed = peers.recipient.group_record(&peers.group).unwrap();
    assert!(!installed.unrecoverable);
    assert!(installed.epoch < frozen);
    assert_eq!(
        installed.epoch,
        peers.coordinator.session().epoch(&peers.group).unwrap()
    );
    peers.assert_chat().await;
}

#[tokio::test]
async fn rejoin_live_grant_budget() {
    let mut peers = recovery_peers(0).await;
    exchange_recovery(&mut peers).await;
    let original = last_recovery_message(&peers.bob_adapter);
    assert!(matches!(
        recovery_control(b"cancel-alice", &original)
            .await
            .message
            .body,
        cgka_traits::GroupRecoveryBody::Grant { .. }
    ));
    let path = peers._dir.path().join("bob.sqlite");
    let key = raw_test_key("live recovery cancellation key");
    drop(peers.recipient);
    {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let mut row = storage.list_group_recoveries().unwrap().remove(0);
        row.total_attempts = 32;
        storage.put_group_recovery(&row).unwrap();
    }
    peers.recipient = eligibility_runtime(
        nostr_device_session(path, &key, b"cancel-bob"),
        peers.coordinator.self_id(),
        peers.wall.clone(),
        peers.bob_adapter.clone(),
        RecordingKeyPackages::default(),
    );
    assert!(peers.recipient.prepare_group_recovery().unwrap().is_empty());
    assert_eq!(
        peers.recipient.group_rejoin_status(&peers.group).unwrap(),
        marmot_session::GroupRejoinStatus::Pending { attempts: 32 }
    );
    peers.recipient.retry_group_rejoin(&peers.group).unwrap();
    assert_eq!(
        peers.recipient.group_rejoin_status(&peers.group).unwrap(),
        marmot_session::GroupRejoinStatus::Pending { attempts: 0 }
    );
    assert_grant_resent(&mut peers, &original).await;
    assert_eq!(
        peers.recipient.group_rejoin_status(&peers.group).unwrap(),
        marmot_session::GroupRejoinStatus::Pending { attempts: 1 }
    );
    advance_recovery(&mut peers.coordinator).await;
    peers.deliver_recovery_welcome().await;
    assert!(
        !peers
            .recipient
            .group_record(&peers.group)
            .unwrap()
            .unrecoverable
    );
}

#[tokio::test]
async fn rejoin_withdrawn_expiry() {
    use cgka_traits::storage::MessageStorage;
    let mut peers = recovery_peers(0).await;
    let started = peers.wall.now().0;
    exchange_recovery(&mut peers).await;
    peers.wall.set(started + 100);
    advance_recovery(&mut peers.coordinator).await;
    let path = peers._dir.path().join("alice.sqlite");
    let key = raw_test_key("live recovery cancellation key");
    drop(peers.coordinator);
    {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let row = storage.list_group_recoveries().unwrap().remove(0);
        storage
            .update_message_state(
                row.commit_id.as_ref().unwrap(),
                cgka_traits::MessageState::ConvergenceDeferred,
            )
            .unwrap();
    }
    peers.coordinator = eligibility_runtime(
        nostr_device_session(path, &key, b"cancel-alice"),
        peers.recipient.self_id(),
        peers.wall.clone(),
        peers.adapter.clone(),
        RecordingKeyPackages::default(),
    );
    peers.wall.set(started + 601);
    assert_eq!(
        peers.coordinator.prepare_group_recovery().unwrap(),
        vec![peers.recipient.self_id()]
    );
    advance_recovery(&mut peers.coordinator).await;
    assert!(
        peers
            .coordinator
            .prepare_group_recovery()
            .unwrap()
            .is_empty(),
        "an expired withdrawn publication must become quiescent during its cooldown"
    );
}

#[tokio::test]
async fn rejoin_retry_epoch_poison() {
    let mut peers = recovery_peers(0).await;
    let alice_id = peers.coordinator.self_id();
    let bob_id = peers.recipient.self_id();
    recovery_turn(&mut peers.recipient).await;
    let request = last_recovery_message(&peers.bob_adapter);
    let old_nonce = recovery_control(b"cancel-alice", &request)
        .await
        .message
        .request_id;
    deliver_recovery(&mut peers.coordinator, alice_id.clone(), request).await;
    recovery_turn(&mut peers.coordinator).await;
    let mut poisoned = recovery_control(
        b"cancel-bob",
        &peers.adapter.publishes().last().unwrap().message,
    )
    .await
    .message;
    let cgka_traits::GroupRecoveryBody::Challenge { source } = &mut poisoned.body else {
        panic!("expected selected coordinator Challenge")
    };
    source.epoch = EpochId(u64::MAX);
    // The selected account can authenticate an invented source epoch. The
    // recipient cannot independently attest its remote MLS state.
    let wrapped = nostr_sealer(b"cancel-alice")
        .seal_group_recovery(&poisoned, &bob_id)
        .await
        .unwrap();
    let accepted = deliver_recovery(&mut peers.recipient, bob_id.clone(), wrapped).await;
    assert_recovery_accepted(accepted);

    // Retry while the poisoned grant is live. Preserve its authorization, but
    // do not carry the unverifiable epoch into the next nonce after expiry.
    recovery_turn(&mut peers.recipient).await;
    peers.recipient.retry_group_rejoin(&peers.group).unwrap();
    let honest = last_recovery_message(&peers.adapter);
    let accepted = deliver_recovery(&mut peers.recipient, bob_id.clone(), honest).await;
    assert!(
        matches!(
            accepted.outcome,
            cgka_traits::IngestOutcome::GroupRecovery { .. }
        ) && !accepted.left_object_unpersisted,
        "explicit live-grant retry must immediately release the poisoned epoch floor"
    );
    peers.wall.set(peers.wall.now().0 + 601);
    peers.coordinator.prepare_group_recovery().unwrap();
    exchange_recovery(&mut peers).await;
    let grant = last_recovery_message(&peers.bob_adapter);
    let authenticated = recovery_control(b"cancel-alice", &grant).await.message;
    assert_ne!(authenticated.request_id, old_nonce);
    assert!(
        matches!(authenticated.body, cgka_traits::GroupRecoveryBody::Grant { source, .. } if source.epoch == peers.before)
    );
    advance_recovery(&mut peers.coordinator).await;
    assert!(
        peers.coordinator.group_record(&peers.group).unwrap().epoch > peers.before,
        "the fresh grant must authorize real replacement Commit progress"
    );
}

#[tokio::test]
async fn rejoin_remote_epoch_budget() {
    let mut peers = recovery_peers(0).await;
    let alice_id = peers.coordinator.self_id();
    let bob_id = peers.recipient.self_id();
    exchange_recovery(&mut peers).await;
    let mut challenge = recovery_control(
        b"cancel-bob",
        &peers.adapter.publishes().last().unwrap().message,
    )
    .await
    .message;
    let path = peers._dir.path().join("bob.sqlite");
    let key = raw_test_key("live recovery cancellation key");
    for turn in 1..=64 {
        let cgka_traits::GroupRecoveryBody::Challenge { source } = &mut challenge.body else {
            panic!("expected selected coordinator Challenge")
        };
        source.epoch = EpochId(peers.before.0 + turn);
        let wrapped = nostr_sealer(b"cancel-alice")
            .seal_group_recovery(&challenge, &bob_id)
            .await
            .unwrap();
        deliver_recovery(&mut peers.recipient, bob_id.clone(), wrapped).await;
        recovery_turn(&mut peers.recipient).await;
        if turn == 16 {
            drop(peers.recipient);
            peers.recipient = eligibility_runtime(
                nostr_device_session(path.clone(), &key, b"cancel-bob"),
                alice_id.clone(),
                peers.wall.clone(),
                peers.bob_adapter.clone(),
                RecordingKeyPackages::default(),
            );
            // Expiry and own-account fallback must not replenish the one-shot
            // remote-evidence permission when this selects Alice again.
            for _ in 0..2 {
                peers.wall.set(peers.wall.now().0 + 601);
                let selected = peers.recipient.prepare_group_recovery().unwrap();
                advance_recovery(&mut peers.recipient).await;
                if selected == vec![alice_id.clone()] {
                    let carrier = last_recovery_message(&peers.bob_adapter);
                    let request = recovery_control(b"cancel-alice", &carrier).await.message;
                    challenge.request_id = request.request_id;
                    challenge.expires_at = request.expires_at;
                    deliver_recovery(&mut peers.coordinator, alice_id.clone(), carrier).await;
                    recovery_turn(&mut peers.coordinator).await;
                    let honest = last_recovery_message(&peers.adapter);
                    let accepted =
                        deliver_recovery(&mut peers.recipient, bob_id.clone(), honest).await;
                    assert!(
                        matches!(
                            accepted.outcome,
                            cgka_traits::IngestOutcome::GroupRecovery { .. }
                        ) && !accepted.left_object_unpersisted,
                        "a new nonce must accept the coordinator's lower real source without refilling its budget"
                    );
                    break;
                }
            }
        }
    }
    assert_eq!(
        peers.recipient.group_rejoin_status(&peers.group).unwrap(),
        marmot_session::GroupRejoinStatus::Pending { attempts: 32 }
    );
    assert!(
        peers.bob_adapter.publishes().len() <= 64,
        "successive authenticated epoch claims must not renew the budget indefinitely"
    );
    peers.wall.set(peers.wall.now().0 + 601);
    assert!(peers.recipient.prepare_group_recovery().unwrap().is_empty());
    assert_eq!(
        peers.recipient.group_rejoin_status(&peers.group).unwrap(),
        marmot_session::GroupRejoinStatus::Parked { attempts: 32 }
    );
}

#[tokio::test]
async fn rejoin_commit_cooldown() {
    use sha2::{Digest, Sha256};
    let mut peers = recovery_peers(0).await;
    exchange_recovery(&mut peers).await;
    let grant = recovery_control(
        b"cancel-alice",
        &peers.bob_adapter.publishes().last().unwrap().message,
    )
    .await
    .message;
    let cgka_traits::GroupRecoveryBody::Grant { key_package, .. } = grant.body else {
        panic!("expected grant")
    };
    let metadata = peers.recipient.key_package_metadata(&key_package).unwrap();
    let device_key_hash = Sha256::digest(&metadata.leaf_signature_key).into();
    peers.wall.set(peers.wall.now().0 + 590);
    advance_recovery(&mut peers.coordinator).await;
    let now = peers.wall.now().0;
    // A hostile but authenticated account can immediately claim its freshly
    // installed signer is unusable; native recovery must not mint another Commit.
    let request = cgka_traits::GroupRecoveryMessage {
        group_id: peers.group.clone(),
        request_id: [0xd4; 32],
        expires_at: now + 600,
        body: cgka_traits::GroupRecoveryBody::Request { device_key_hash },
    };
    let alice_id = peers.coordinator.self_id();
    let wrapped = nostr_sealer(b"cancel-bob")
        .seal_group_recovery(&request, &alice_id)
        .await
        .unwrap();
    let result = deliver_recovery(&mut peers.coordinator, alice_id.clone(), wrapped).await;
    assert!(
        matches!(
            result.outcome,
            cgka_traits::IngestOutcome::GroupRecovery { .. }
        ) && result.left_object_unpersisted,
        "a different nonce and fresh device leaf must not bypass per-member Commit cooldown"
    );
    peers.wall.set(now + 11);
    peers.coordinator.prepare_group_recovery().unwrap();
    let key = raw_test_key("live recovery cancellation key");
    let path = peers._dir.path().join("alice.sqlite");
    let bob_id = peers.recipient.self_id();
    drop(peers.coordinator);
    peers.coordinator = eligibility_runtime(
        nostr_device_session(path, &key, b"cancel-alice"),
        bob_id,
        peers.wall.clone(),
        peers.adapter.clone(),
        RecordingKeyPackages::default(),
    );
    let wrapped = nostr_sealer(b"cancel-bob")
        .seal_group_recovery(&request, &alice_id)
        .await
        .unwrap();
    let retained = deliver_recovery(&mut peers.coordinator, alice_id.clone(), wrapped).await;
    assert!(
        matches!(
            retained.outcome,
            cgka_traits::IngestOutcome::GroupRecovery { .. }
        ) && retained.left_object_unpersisted,
        "completed cooldown must survive request expiry and coordinator reopen"
    );
    peers.wall.set(now + 601);
    peers.coordinator.prepare_group_recovery().unwrap();
    let request = cgka_traits::GroupRecoveryMessage {
        expires_at: now + 1_201,
        ..request
    };
    let wrapped = nostr_sealer(b"cancel-bob")
        .seal_group_recovery(&request, &alice_id)
        .await
        .unwrap();
    let result = deliver_recovery(&mut peers.coordinator, alice_id, wrapped).await;
    assert_recovery_accepted(result);
}

#[tokio::test]
async fn rejoin_two_admin_accounts() {
    use cgka_traits::storage::GroupStorage;
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("two admin rejoin key");
    let bob_path = dir.path().join("bob.sqlite");
    let carol_path = dir.path().join("carol.sqlite");
    let mut bob = Device::open(bob_path.clone(), &key, b"two-bob").await;
    let mut carol = Device::open(carol_path.clone(), &key, b"two-carol").await;
    let mut alice = nostr_device_session(dir.path().join("alice.sqlite"), &key, b"two-alice");
    let alice_id = alice.self_id();
    let carol_id = carol.runtime.self_id();
    let bob_id = bob.runtime.self_id();
    let created = alice
        .create_group(CreateGroupRequest {
            app_components: vec![nostr_routing()],
            initial_admins: vec![alice_id.clone(), carol_id.clone()],
            ..group_request(
                "two admin recovery",
                vec![bob.key_package.clone(), carol.key_package.clone()],
            )
        })
        .await
        .unwrap();
    let group = created.group_id;
    let welcomes = match created.effects.publish.as_slice() {
        [PublishWork::FoundingGroupCreated { welcomes }] => welcomes.clone(),
        [PublishWork::GroupCreated { welcomes, pending }] => {
            let welcomes = seal_and_bind(&mut alice, welcomes).await;
            alice.confirm_published(*pending).await.unwrap();
            welcomes
        }
        _ => panic!("expected founding publication"),
    };
    for welcome in &welcomes {
        if matches!(&welcome.envelope, TransportEnvelope::Welcome { recipient } if recipient == &bob_id)
        {
            bob.ingest(welcome).await;
        }
        if matches!(&welcome.envelope, TransportEnvelope::Welcome { recipient } if recipient == &carol_id)
        {
            carol.ingest(welcome).await;
        }
    }
    drop(bob);
    drop(carol);
    {
        let storage = SqliteAccountStorage::open_encrypted(&bob_path, &key).unwrap();
        let mut frozen = storage.get_group(&group).unwrap();
        frozen.unrecoverable = true;
        storage.put_group(&frozen).unwrap();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let wall = Arc::new(TestWallClock::new(now));
    let alice_adapter = RecordingAdapter::default();
    let carol_adapter = RecordingAdapter::default();
    let bob_adapter = RecordingAdapter::default();
    let mut alice = eligibility_runtime(
        alice,
        bob_id.clone(),
        wall.clone(),
        alice_adapter.clone(),
        RecordingKeyPackages::default(),
    );
    let mut carol = eligibility_runtime(
        nostr_device_session(carol_path, &key, b"two-carol"),
        bob_id.clone(),
        wall.clone(),
        carol_adapter.clone(),
        RecordingKeyPackages::default(),
    );
    let mut routing = key_package_routing(&["wss://two-keys.example"]);
    for peer in [&alice_id, &carol_id, &bob_id] {
        routing = routing.with_inbox_route(
            peer.clone(),
            vec![TransportEndpoint("wss://two-inbox.example".into())],
        );
    }
    let mut bob = timed_runtime(
        recording_runtime(
            nostr_device_session(bob_path, &key, b"two-bob"),
            bob_adapter.clone(),
            routing,
        ),
        wall.clone(),
        0,
    );
    let selected = bob.prepare_group_recovery().unwrap().remove(0);
    advance_recovery(&mut bob).await;
    let request = recovery_control(
        if selected == alice_id {
            b"two-alice"
        } else {
            b"two-carol"
        },
        &bob_adapter.publishes().last().unwrap().message,
    )
    .await
    .message;
    for admin in [&mut alice, &mut carol] {
        let carrier = nostr_sealer(b"two-bob")
            .seal_group_recovery(&request, &admin.self_id())
            .await
            .unwrap();
        admin
            .ingest_delivery(&recovery_inbox_delivery(admin.self_id(), carrier))
            .await
            .unwrap();
        recovery_turn(admin).await;
    }
    let (chosen, other) = if selected == alice_id {
        (&alice_adapter, &carol_adapter)
    } else {
        (&carol_adapter, &alice_adapter)
    };
    let rejected = deliver_recovery(&mut bob, bob_id.clone(), last_recovery_message(other)).await;
    assert!(matches!(
        rejected.outcome,
        cgka_traits::IngestOutcome::GroupRecovery { .. }
    ));
    assert!(rejected.left_object_unpersisted);
    let accepted = deliver_recovery(&mut bob, bob_id, last_recovery_message(chosen)).await;
    assert_recovery_accepted(accepted);
    let mut tried = std::collections::HashSet::from([selected]);
    for turn in 1..32 {
        wall.set(now + turn * 601);
        tried.extend(bob.prepare_group_recovery().unwrap());
    }
    assert!(tried.contains(&alice_id) && tried.contains(&carol_id));
    wall.set(now + 32 * 601);
    assert!(
        bob.prepare_group_recovery().unwrap().is_empty(),
        "rotating between distinct admin accounts must not mint new budget"
    );
}

#[tokio::test]
async fn rejoin_unreachable_budget() {
    let mut peers = recovery_peers(0).await;
    assert_eq!(
        peers.coordinator.group_rejoin_status(&peers.group).unwrap(),
        marmot_session::GroupRejoinStatus::Inactive
    );
    let started = peers.wall.now().0;
    for turn in 0..32 {
        peers.wall.set(started + turn * 601);
        assert_eq!(peers.recipient.prepare_group_recovery().unwrap().len(), 1);
        // No directory/network continuation: dropping this reservation still spends it.
    }
    peers.wall.set(started + 32 * 601);
    assert!(
        peers.recipient.prepare_group_recovery().unwrap().is_empty(),
        "unreachable coordinators must exhaust a finite episode across nonce rotation"
    );
    assert_eq!(
        peers.recipient.group_rejoin_status(&peers.group).unwrap(),
        marmot_session::GroupRejoinStatus::Parked { attempts: 32 }
    );
    let bob_path = peers._dir.path().join("bob.sqlite");
    let key = raw_test_key("live recovery cancellation key");
    let alice_id = peers.coordinator.self_id();
    drop(peers.recipient);
    peers.recipient = eligibility_runtime(
        nostr_device_session(bob_path, &key, b"cancel-bob"),
        alice_id,
        peers.wall.clone(),
        peers.bob_adapter.clone(),
        RecordingKeyPackages::default(),
    );
    peers.wall.set(started + 86_400);
    assert!(
        peers.recipient.prepare_group_recovery().unwrap().is_empty(),
        "reopening or waiting cannot silently recreate a parked episode"
    );
    assert_eq!(
        peers.recipient.group_rejoin_status(&peers.group).unwrap(),
        marmot_session::GroupRejoinStatus::Parked { attempts: 32 }
    );
    assert_eq!(
        peers.recipient.retry_group_rejoin(&peers.group).unwrap(),
        marmot_session::GroupRejoinStatus::Pending { attempts: 0 }
    );
    assert_eq!(peers.recipient.prepare_group_recovery().unwrap().len(), 1);
    assert_eq!(
        peers.recipient.group_rejoin_status(&peers.group).unwrap(),
        marmot_session::GroupRejoinStatus::Pending { attempts: 1 }
    );
}

#[tokio::test]
async fn rejoin_removed_budget() {
    let mut peers = recovery_peers(0).await;
    let bob_id = peers.recipient.self_id();
    let alice_id = peers.coordinator.self_id();
    evolve(
        peers.coordinator.session_mut(),
        SendIntent::RemoveMembers {
            group_id: peers.group.clone(),
            members: vec![bob_id.clone()],
        },
    )
    .await;
    let started = peers.wall.now().0;
    for turn in 0..32 {
        peers.wall.set(started + turn * 601);
        let selected = peers.recipient.prepare_group_recovery().unwrap();
        assert_eq!(selected.len(), 1);
        advance_recovery(&mut peers.recipient).await;
        if selected[0] == alice_id {
            let request = last_recovery_message(&peers.bob_adapter);
            let refused = deliver_recovery(&mut peers.coordinator, alice_id.clone(), request).await;
            assert!(matches!(
                refused.outcome,
                cgka_traits::IngestOutcome::GroupRecovery { .. }
            ));
            assert!(refused.left_object_unpersisted);
            assert!(
                peers
                    .coordinator
                    .prepare_group_recovery()
                    .unwrap()
                    .is_empty()
            );
        }
    }
    peers.wall.set(started + 32 * 601);
    assert!(
        peers.recipient.prepare_group_recovery().unwrap().is_empty(),
        "silently refusing current admins cannot keep a removed copy retrying forever"
    );
    assert!(peers.adapter.publishes().is_empty());
    assert!(
        peers
            .recipient
            .group_record(&peers.group)
            .unwrap()
            .unrecoverable
    );
}

#[tokio::test]
async fn rejoin_phase_budget() {
    use marmot_session::GroupRejoinStatus::{Parked, Pending};

    // Only a newer coordinator epoch can refund the first Request.
    for (local_updates, spent) in [(0, 0), (1, 1)] {
        let mut peers = recovery_peers(local_updates).await;
        let bob_id = peers.recipient.self_id();
        let challenge = issue_recovery_challenge(&mut peers).await;
        assert_eq!(
            peers.recipient.group_rejoin_status(&peers.group).unwrap(),
            Pending { attempts: 1 }
        );
        let accepted =
            deliver_recovery(&mut peers.recipient, bob_id.clone(), challenge.clone()).await;
        assert_recovery_accepted(accepted);
        assert_eq!(
            peers.recipient.group_rejoin_status(&peers.group).unwrap(),
            Pending { attempts: spent }
        );
        assert_eq!(
            peers.recipient.prepare_group_recovery().unwrap(),
            vec![peers.coordinator.self_id()]
        );
        let replay =
            deliver_recovery(&mut peers.recipient, bob_id.clone(), challenge.clone()).await;
        assert_recovery_accepted(replay);
        assert_eq!(
            peers.recipient.group_rejoin_status(&peers.group).unwrap(),
            Pending {
                attempts: spent + 1
            }
        );

        // Drop each reservation without sending. Neither expiry nor replay refunds it.
        for attempts in spent + 2..=32 {
            peers.wall.set(peers.wall.now().0 + 601);
            let expired =
                deliver_recovery(&mut peers.recipient, bob_id.clone(), challenge.clone()).await;
            assert!(expired.left_object_unpersisted);
            assert_eq!(peers.recipient.prepare_group_recovery().unwrap().len(), 1);
            assert_eq!(
                peers.recipient.group_rejoin_status(&peers.group).unwrap(),
                Pending { attempts }
            );
        }
        peers.wall.set(peers.wall.now().0 + 601);
        assert!(peers.recipient.prepare_group_recovery().unwrap().is_empty());
        assert_eq!(
            peers.recipient.group_rejoin_status(&peers.group).unwrap(),
            Parked { attempts: 32 }
        );
    }
}

#[tokio::test]
async fn rejoin_deferred_coordinator() {
    use cgka_traits::error::EngineError;

    let mut peers = recovery_peers(0).await;
    let challenge = issue_recovery_challenge(&mut peers).await;
    let expires_at = recovery_control(b"cancel-bob", &challenge)
        .await
        .message
        .expires_at;
    let alice_id = peers.coordinator.self_id();
    let bob_id = peers.recipient.self_id();
    let key = raw_test_key("live recovery cancellation key");
    let path = peers._dir.path().join("alice.sqlite");
    // The live lease has retry authority regardless of the first backoff delay.
    peers.wall.set(expires_at - 1);
    drop(peers.coordinator);

    let session = AccountDeviceSession::open(
        nostr_device_config(
            path,
            &key,
            b"cancel-alice",
            Arc::new(nostr_sealer(b"cancel-alice")),
        )
        .defer_group_hydration(),
    )
    .unwrap();
    assert!(matches!(
        session.epoch(&peers.group),
        Err(EngineError::GroupNotHydrated(_))
    ));
    peers.coordinator = eligibility_runtime(
        session,
        bob_id.clone(),
        peers.wall.clone(),
        peers.adapter.clone(),
        RecordingKeyPackages::default(),
    );

    assert_eq!(
        peers.coordinator.prepare_group_recovery().unwrap(),
        vec![bob_id.clone()]
    );
    advance_recovery(&mut peers.coordinator).await;

    let challenged = deliver_recovery(&mut peers.recipient, bob_id, challenge).await;
    assert_recovery_accepted(challenged);
    recovery_turn(&mut peers.recipient).await;
    let grant = last_recovery_message(&peers.bob_adapter);
    let accepted = deliver_recovery(&mut peers.coordinator, alice_id, grant).await;
    assert_recovery_accepted(accepted);
}

/// mdk#3265: the run renews a recipient request once it expires, so a request
/// whose last retry falls after its expiry is due at its expiry, before and
/// after that passes, not at the late retry and not never.
#[tokio::test]
async fn rejoin_expiry_is_due_before_a_later_retry() {
    let mut peers = recovery_peers(0).await;
    peers.recipient.prepare_group_recovery().unwrap();
    let path = peers._dir.path().join("bob.sqlite");
    let key = raw_test_key("live recovery cancellation key");
    drop(peers.recipient);
    let expires_at = {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let mut row = storage.list_group_recoveries().unwrap().remove(0);
        assert_eq!(row.role, storage_sqlite::GroupRecoveryRole::Recipient);
        row.retry_at = row.expires_at + 60;
        storage.put_group_recovery(&row).unwrap();
        row.expires_at
    };
    let recipient = eligibility_runtime(
        nostr_device_session(path, &key, b"cancel-bob"),
        peers.coordinator.self_id(),
        peers.wall.clone(),
        peers.bob_adapter.clone(),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_timing(marmot_session::MaintenanceTiming::immediate());
    assert!(peers.wall.now().0 < expires_at);
    let due = recipient.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, Some(cgka_traits::Timestamp(expires_at)), "{due:?}");

    peers.wall.set(expires_at + 1);
    let due = recipient.maintenance_due(&[]).unwrap();
    assert_eq!(due.at, Some(cgka_traits::Timestamp(expires_at)), "{due:?}");

    // The run at that time renews the request.
    let mut recipient = recipient;
    recipient.prepare_group_recovery().unwrap();
    let storage =
        SqliteAccountStorage::open_encrypted(peers._dir.path().join("bob.sqlite"), &key).unwrap();
    let renewed = storage.list_group_recoveries().unwrap().remove(0);
    assert!(renewed.expires_at > expires_at + 1, "{renewed:?}");
}

/// Newly unrecoverable groups owe immediate preparation, active recipient
/// recoveries wake at their stored retry/expiry time, and parked recipient
/// recoveries stay completely quiescent until fresh evidence arrives.
#[tokio::test]
async fn parked_recipient_rejoin_quiesces_maintenance_until_fresh_evidence() {
    let mut peers = recovery_peers(0).await;
    // Before prepare_group_recovery creates the Recipient row, the newly
    // unrecoverable group must keep maintenance owed so preparation runs.
    let before_prepare = peers.recipient.maintenance_due(&[]).unwrap();
    assert!(
        before_prepare.retry_while_owed,
        "newly unrecoverable group without a recovery row must wake maintenance: {before_prepare:?}"
    );

    peers.recipient.prepare_group_recovery().unwrap();
    let path = peers._dir.path().join("bob.sqlite");
    let key = raw_test_key("live recovery cancellation key");
    {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let mut row = storage.list_group_recoveries().unwrap().remove(0);
        assert_eq!(row.role, storage_sqlite::GroupRecoveryRole::Recipient);
        // Move retry_at into the future and park the recipient recovery.
        row.retry_at = row.expires_at;
        row.phase = storage_sqlite::GroupRecoveryPhase::Parked;
        storage.put_group_recovery(&row).unwrap();
    }
    // Disable periodic rotation / component migration recheck by running one
    // maintenance pass so only the parked recovery could keep maintenance owed.
    if let Some(mut state) = peers
        .recipient
        .session()
        .group_maintenance(&peers.group)
        .unwrap()
    {
        state.periodic_enrolled = false;
        state.next_periodic_rotation_at = None;
        peers
            .recipient
            .session()
            .put_group_maintenance(&state)
            .unwrap();
    }
    peers.recipient.run_due_maintenance().await.unwrap();
    let parked_due = peers.recipient.maintenance_due(&[]).unwrap();
    assert!(
        !parked_due.retry_while_owed,
        "parked recipient recovery must not keep maintenance owed: {parked_due:?}"
    );

    // Fresh evidence (changed candidate_set_hash) must wake maintenance again
    // so prepare_group_recovery unparks the episode.
    {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let mut row = storage.list_group_recoveries().unwrap().remove(0);
        row.candidate_set_hash = Some([0xAB; 32]);
        storage.put_group_recovery(&row).unwrap();
    }
    let fresh_due = peers.recipient.maintenance_due(&[]).unwrap();
    assert!(
        fresh_due.retry_while_owed,
        "fresh evidence on a parked recipient recovery must wake maintenance: {fresh_due:?}"
    );

    // Deleting the recovery row on a still-unrecoverable group simulates a
    // newly unrecoverable group with no recovery row yet: maintenance must wake.
    {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let row = storage.list_group_recoveries().unwrap().remove(0);
        storage
            .delete_group_recovery(&row.group_id, row.role, &row.request_id)
            .unwrap();
    }
    let newly_unrecoverable_due = peers.recipient.maintenance_due(&[]).unwrap();
    assert!(
        newly_unrecoverable_due.retry_while_owed,
        "unrecoverable group with no recovery row yet must wake maintenance: {newly_unrecoverable_due:?}"
    );
}

#[tokio::test]
async fn recovery_batch_skips_expired_and_unroutable_records_without_poisoning_siblings() {
    use storage_sqlite::{GroupRecoveryPhase, GroupRecoveryRole};

    let key = raw_test_key("live recovery cancellation key");

    let due_grant = |peers: &RecoveryPeers| {
        let path = peers._dir.path().join("alice.sqlite");
        let now = peers.wall.now().0;
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let mut bob_row = storage
            .list_group_recoveries()
            .unwrap()
            .into_iter()
            .find(|r| r.role == GroupRecoveryRole::Coordinator)
            .expect("coordinator grant row");
        bob_row.retry_at = now;
        storage.put_group_recovery(&bob_row).unwrap();
        (storage, bob_row, now)
    };

    for expired in [true, false] {
        let mut peers = recovery_peers(0).await;
        exchange_recovery(&mut peers).await;
        let (storage, bob_row, now) = due_grant(&peers);

        let mut sibling = bob_row;
        sibling.phase = GroupRecoveryPhase::Grant;
        if expired {
            // Case A: an expired sibling Grant in the same prepared batch must not abort Bob's recovery.
            sibling.request_id = [0x91; 32];
            sibling.leaf_index = sibling.leaf_index.saturating_add(10);
            sibling.expires_at = now + 5;
            sibling.message.expires_at = sibling.expires_at;
            sibling.outbound = None;
        } else {
            // Case B: a sibling Grant with an unroutable outbound carrier must not error out Bob's recovery.
            sibling.request_id = [0x92; 32];
            sibling.leaf_index = sibling.leaf_index.saturating_add(11);
            let outbound = sibling
                .outbound
                .as_mut()
                .expect("retained challenge outbound");
            outbound.id = MessageId::new(vec![0x92; 32]);
            outbound.envelope = TransportEnvelope::Welcome {
                recipient: MemberId::new(vec![0xEE; 32]),
            };
        }
        sibling.message.request_id = sibling.request_id;
        storage.put_group_recovery(&sibling).unwrap();
        drop(storage);

        peers.coordinator.prepare_group_recovery().unwrap();
        if expired {
            // Advance past the sibling's expiry before staging the batch.
            peers.wall.set(now + 6);
        }
        let effects = advance_recovery(&mut peers.coordinator).await;
        assert_eq!(
            effects.fanout.len(),
            1,
            "sibling must not prevent Bob's recovery (expired={expired})"
        );
        assert!(peers.coordinator.session().epoch(&peers.group).unwrap() > peers.before);
    }
}

#[tokio::test]
async fn recovery_staging_refusal_does_not_arm_commit_cooldown() {
    use storage_sqlite::GroupRecoveryRole;

    let mut peers = recovery_peers(0).await;
    exchange_recovery(&mut peers).await;
    let key = raw_test_key("live recovery cancellation key");
    let path = peers._dir.path().join("alice.sqlite");
    let now = peers.wall.now().0;

    // Shorten this job's expiry on both coordinator and recipient so a fresh
    // request after expiry tests whether `commit_started_at` locked out `bob`.
    {
        for db in ["alice.sqlite", "bob.sqlite"] {
            let db_path = peers._dir.path().join(db);
            let storage = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
            let mut row = storage
                .list_group_recoveries()
                .unwrap()
                .into_iter()
                .next()
                .expect("recovery row");
            row.expires_at = now + 2;
            row.message.expires_at = row.expires_at;
            row.retry_at = now;
            storage.put_group_recovery(&row).unwrap();
        }
    }
    peers.coordinator.prepare_group_recovery().unwrap();

    // Stage an unrelated pending SelfUpdate so RecoverMembers hits GroupRecoveryUnsettled.
    let group_endpoint = TransportEndpoint("wss://recovery-group.example".into());
    peers.adapter.unavailable(vec![group_endpoint]);
    peers
        .coordinator
        .send(SendIntent::SelfUpdate {
            group_id: peers.group.clone(),
        })
        .await
        .unwrap();

    let effects = advance_recovery(&mut peers.coordinator).await;
    assert!(effects.fanout.is_empty());

    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let refused_row = storage
        .list_group_recoveries()
        .unwrap()
        .into_iter()
        .find(|r| r.role == GroupRecoveryRole::Coordinator)
        .expect("coordinator row");
    assert_eq!(
        refused_row.commit_started_at, None,
        "GroupRecoveryUnsettled refusal must not persist commit_started_at cooldown"
    );
    drop(storage);

    // Clear the pending SelfUpdate, advance 10s (past expiry, well under 600s cooldown),
    // and verify Bob can immediately start a fresh recovery without being locked out 10 minutes.
    peers.adapter.unavailable(Vec::new());
    peers.wall.set(now + 10);
    peers.coordinator.resume_outbound_fanouts().await.unwrap();
    peers.recipient.retry_group_rejoin(&peers.group).unwrap();
    let challenge = issue_recovery_challenge(&mut peers).await;
    let alice_id = peers.coordinator.self_id();
    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let has_new_challenge = storage
        .list_group_recoveries()
        .unwrap()
        .into_iter()
        .any(|r| r.role == GroupRecoveryRole::Coordinator && r.expires_at > now + 10);
    assert!(
        has_new_challenge && !challenge.payload.is_empty(),
        "coordinator must accept fresh recovery request within 600s after transient refusal {alice_id:?}"
    );
}

#[tokio::test]
async fn receive_recovery_request_prunes_expired_coordinator_jobs_before_capacity_check() {
    use storage_sqlite::{
        GroupRecoveryPhase, GroupRecoveryRecord, GroupRecoveryRole,
        MAX_GROUP_RECOVERY_COORDINATOR_JOBS_PER_GROUP,
    };

    let mut peers = recovery_peers(0).await;
    let (alice_id, request) = issue_recovery_request(&mut peers).await;

    // Fill coordinator per-group capacity with expired coordinator jobs before ingesting Request.
    let key = raw_test_key("live recovery cancellation key");
    let path = peers._dir.path().join("alice.sqlite");
    let now = peers.wall.now().0;
    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    for i in 0..MAX_GROUP_RECOVERY_COORDINATOR_JOBS_PER_GROUP {
        let req_id = [0x60_u8.wrapping_add(i as u8); 32];
        storage
            .put_group_recovery(&GroupRecoveryRecord {
                group_id: peers.group.clone(),
                request_id: req_id,
                role: GroupRecoveryRole::Coordinator,
                peer: MemberId::new(vec![0x30_u8.wrapping_add(i as u8); 32]),
                leaf_index: 100 + i as u32,
                local_state_token: None,
                expires_at: now.saturating_sub(10),
                retry_at: now.saturating_sub(10),
                attempts: 1,
                total_attempts: 1,
                candidate_set_hash: None,
                native_epoch: None,
                observed_epoch: None,
                remote_rearmed: false,
                commit_started_at: None,
                phase: GroupRecoveryPhase::Challenge,
                message: cgka_traits::GroupRecoveryMessage {
                    group_id: peers.group.clone(),
                    request_id: req_id,
                    expires_at: now.saturating_sub(10),
                    body: cgka_traits::GroupRecoveryBody::Request {
                        device_key_hash: [0x11; 32],
                    },
                },
                outbound: None,
                commit_id: None,
            })
            .unwrap();
    }
    drop(storage);

    let received = deliver_recovery(&mut peers.coordinator, alice_id, request).await;
    assert!(!received.left_object_unpersisted);

    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let live_challenges = storage
        .list_group_recoveries()
        .unwrap()
        .into_iter()
        .filter(|r| r.role == GroupRecoveryRole::Coordinator && r.expires_at > now)
        .count();
    assert_eq!(
        live_challenges, 1,
        "expired coordinator jobs must be pruned before capacity check so valid Request succeeds"
    );
}

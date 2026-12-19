// Multi-client ReInit to `0x0020` simulator tests (#4234).

use cgka_conformance_simulator::{ClientBuilder, TransportBus};
use cgka_engine::Ciphersuite;
use cgka_traits::app_components::{
    DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1, DeviceRosterV1, encode_device_roster_v1,
};
use cgka_traits::engine::{CgkaEngine as _, CreateGroupRequest};
use cgka_traits::error::EngineError;
use cgka_traits::group::ProtocolProfile;

const PQ_SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

fn pad32(name: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let n = name.len().min(32);
    out[..n].copy_from_slice(&name[..n]);
    out
}

mod pq_simulator {
    use super::*;
    use cgka_conformance_simulator::{HarnessClient, HarnessStorageMode};
    use cgka_engine::DEFAULT_CIPHERSUITE;
    use cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST;
    use cgka_traits::app_components::GROUP_REINIT_COMPONENT_ID;
    use cgka_traits::app_event::MarmotAppEvent;
    use cgka_traits::engine::{GroupEvent, SendIntent, SendResult};
    use cgka_traits::types::{EpochId, GroupId};

    #[tokio::test]
    async fn reinit_readiness_and_authorization_guards_over_bus() {
        let bus = TransportBus::ordered();
        let mut alice = ClientBuilder::new(pad32(b"reinit-sim-alice"))
            .protocol_profile(ProtocolProfile::Current)
            .reinit_supported(true)
            .attach(&bus);
        let mut bob = ClientBuilder::new(pad32(b"reinit-sim-bob"))
            .protocol_profile(ProtocolProfile::Current)
            .reinit_supported(false)
            .attach(&bus);

        let bob_kp = bob.fresh_key_package().await;
        let (gid, pending) = alice
            .create_group_with_admins_maybe_pending(
                "ReInit Readiness Guard",
                vec![bob_kp],
                vec![],
                vec![],
            )
            .await;
        assert!(pending.is_none());
        bus.deliver_all();
        bob.tick().await;

        let readiness = alice
            .engine()
            .reinit_readiness(&gid, PQ_SUITE)
            .expect("reinit_readiness succeeds for live non-device group");
        assert!(
            !readiness.all_capabilities_ready,
            "default [0x0001] peers and non-0x8010 Bob must not report capability readiness"
        );
        assert!(!readiness.all_offers_ready);

        // Non-admin Bob is rejected across both `kind 462` request and Phase-1 `ReInit` Commit.
        assert!(matches!(
            bob.engine_mut()
                .send_reinit_key_package_request(&gid, PQ_SUITE, None),
            Err(EngineError::ReInitAuthorizationFailed(
                "reinit_request_sender_not_admin"
            ))
        ));
        assert!(matches!(
            bob.engine_mut().prepare_reinit_commit(&gid, PQ_SUITE, None),
            Err(EngineError::ReInitAuthorizationFailed(
                "reinit_sender_not_admin"
            ))
        ));

        // `0x800e` device groups unconditionally reject all `ReInit` surfaces.
        let mut dev = ClientBuilder::new(pad32(b"reinit-sim-dev"))
            .protocol_profile(ProtocolProfile::Current)
            .device_roster_supported(true)
            .reinit_supported(true)
            .attach(&bus);
        let mut roster = DeviceRosterV1 {
            leaf_tag_key: [0x33; 32].into(),
            ..Default::default()
        };
        roster.devices.insert(
            [0x01; 32],
            DeviceEntryV1 {
                label: "primary".into(),
                client: "sim".into(),
                tag_signature_key: Some(dev.engine().own_signature_key()),
                ..DeviceEntryV1::default()
            },
        );
        let (dev_gid, _) = dev
            .engine_mut()
            .create_group(CreateGroupRequest {
                name: String::new(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![cgka_traits::app_components::AppComponentData {
                    component_id: DEVICE_ROSTER_COMPONENT_ID,
                    data: encode_device_roster_v1(&roster).unwrap(),
                }],
                initial_admins: vec![],
            })
            .expect("found 0x800e device group");
        assert!(matches!(
            dev.engine().reinit_readiness(&dev_gid, PQ_SUITE),
            Err(EngineError::ReInitAuthorizationFailed(
                "reinit_disallowed_on_device_group"
            ))
        ));
        assert!(matches!(
            dev.engine_mut()
                .send_reinit_key_package_request(&dev_gid, PQ_SUITE, None),
            Err(EngineError::ReInitAuthorizationFailed(
                "reinit_disallowed_on_device_group"
            ))
        ));
        assert!(matches!(
            dev.engine_mut()
                .prepare_reinit_commit(&dev_gid, PQ_SUITE, None),
            Err(EngineError::ReInitAuthorizationFailed(
                "reinit_disallowed_on_device_group"
            ))
        ));
    }

    fn new_pq_client(seed: &[u8], bus: &TransportBus) -> HarnessClient {
        ClientBuilder::new(pad32(seed))
            .storage_mode(HarnessStorageMode::TempFileBackedSqlite)
            .protocol_profile(ProtocolProfile::Current)
            .reinit_supported(true)
            .supported_ciphersuites(vec![DEFAULT_CIPHERSUITE, PQ_SUITE])
            .attach(bus)
    }

    async fn exchange_offers_over_bus(
        requester: &mut HarnessClient,
        gid: &GroupId,
        peers: &mut [&mut HarnessClient],
        bus: &TransportBus,
    ) {
        let SendResult::ApplicationMessage { msg: req_msg, .. } = requester
            .engine_mut()
            .send_reinit_key_package_request(gid, PQ_SUITE, None)
            .expect("send kind 462 request")
        else {
            panic!("expected ApplicationMessage for kind 462");
        };
        requester.broadcast_transport(req_msg);
        bus.deliver_all();

        for peer in peers.iter_mut() {
            let outcomes = peer.tick().await;
            assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
            let req_event = peer
                .drain_events()
                .into_iter()
                .find_map(|ev| match ev {
                    GroupEvent::MessageReceived {
                        group_id,
                        sender,
                        sender_leaf_index,
                        payload,
                        ..
                    } if group_id == *gid => {
                        let app = MarmotAppEvent::decode(&payload).ok()?;
                        (app.kind == KIND_REINIT_KEY_PACKAGE_REQUEST)
                            .then(|| (sender, sender_leaf_index.expect("sender leaf index"), app))
                    }
                    _ => None,
                })
                .expect("peer observed kind 462 request event");
            if let Some(SendResult::ApplicationMessage { msg: offer_msg, .. }) = peer
                .engine_mut()
                .respond_to_reinit_request(gid, req_event.1, &req_event.0, &req_event.2)
                .expect("respond with kind 463 offer")
            {
                peer.broadcast_transport(offer_msg);
            }
        }
        bus.deliver_all();
        let outcomes = requester.tick().await;
        assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
    }

    async fn run_multi_client_reinit(inline_ratchet_tree: bool) {
        let bus = TransportBus::ordered();
        let mut alice = new_pq_client(b"sim-pq-alice", &bus);
        let mut bob = new_pq_client(b"sim-pq-bob", &bus);
        let mut carol = new_pq_client(b"sim-pq-carol", &bus);

        let bob_kp = bob.fresh_key_package().await;
        let carol_kp = carol.fresh_key_package().await;
        let (old_gid, pending) = alice
            .create_group_with_admins_maybe_pending(
                "Sim PQ Upgrade",
                vec![bob_kp, carol_kp],
                vec![],
                vec![],
            )
            .await;
        assert!(pending.is_none());
        bus.deliver_all();
        assert!(bob.tick().await.iter().all(Result::is_ok));
        assert!(carol.tick().await.iter().all(Result::is_ok));
        bob.select_default_group(old_gid.clone());
        carol.select_default_group(old_gid.clone());

        let old_route = alice
            .engine()
            .group_context(&old_gid)
            .expect("old context")
            .transport_group_id()
            .expect("old route id");

        exchange_offers_over_bus(&mut alice, &old_gid, &mut [&mut bob, &mut carol], &bus).await;

        let SendResult::GroupEvolution {
            msg: phase1_msg,
            pending: phase1_pending,
            ..
        } = alice
            .engine_mut()
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .expect("prepare Phase-1 ReInit commit")
        else {
            panic!("expected GroupEvolution from prepare_reinit_commit");
        };
        alice
            .engine_mut()
            .confirm_published(phase1_pending)
            .expect("confirm Phase-1 publish");
        alice.broadcast_transport(phase1_msg);
        bus.deliver_all();

        for peer in [&mut alice, &mut bob, &mut carol] {
            let outcomes = peer.tick().await;
            assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
            peer.engine_mut()
                .advance_convergence_inputs_until_settled(&old_gid, u64::MAX)
                .expect("settle Phase-1 convergence");
            assert!(
                peer.engine()
                    .reinit_tombstone(&old_gid)
                    .expect("tombstone")
                    .is_some()
            );
            assert!(matches!(
                peer.engine_mut().send(SendIntent::AppMessage {
                    group_id: old_gid.clone(),
                    payload: b"after-settle".to_vec(),
                    expected_epoch: None,
                    only_to_members: None,
                }),
                Err(EngineError::InvalidTransition(t)) if t.from == "Reinitialized"
            ));
        }

        let phase2 = alice
            .complete_reinit_phase2(&old_gid, inline_ratchet_tree)
            .expect("complete Phase-2 G_new creation");
        assert_eq!(phase2.new_ciphersuite, PQ_SUITE);
        assert_eq!(phase2.external_ratchet_tree.is_none(), inline_ratchet_tree);
        let new_gid = phase2.new_group_id.clone();
        assert_ne!(new_gid, old_gid);
        assert_ne!(
            alice
                .engine()
                .group_context(&new_gid)
                .expect("new context")
                .transport_group_id()
                .expect("new route id"),
            old_route
        );

        alice
            .publish_reinit_welcomes(&phase2)
            .await
            .expect("seal & publish ReInit Welcomes");
        bus.deliver_all();

        let ext_tree = phase2.external_ratchet_tree.as_deref();
        for peer in [&mut bob, &mut carol] {
            let outcomes = peer.tick_ingest_only_with_ratchet_tree(ext_tree).await;
            assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
        }

        for peer in [&mut alice, &mut bob, &mut carol] {
            peer.select_default_group(new_gid.clone());
            assert_eq!(peer.epoch(), EpochId(1));
        }

        // Epoch-2 SelfUpdate on `bob` strips `0x8010` from Bob's LeafNode and propagates.
        let upd_pending = bob.self_update().await;
        bob.confirm(upd_pending).await;
        bus.deliver_all();
        assert!(alice.tick().await.iter().all(Result::is_ok));
        assert!(carol.tick().await.iter().all(Result::is_ok));
        for peer in [&alice, &bob, &carol] {
            assert_eq!(peer.epoch(), EpochId(2));
        }
        let bob_hex = hex::encode(bob.member_id().as_slice());
        let alice_snapshot = alice.canonical_group_snapshot();
        let bob_snapshot = bob.canonical_group_snapshot();
        let carol_snapshot = carol.canonical_group_snapshot();
        assert_eq!(alice_snapshot, bob_snapshot);
        assert_eq!(bob_snapshot, carol_snapshot);
        assert_eq!(alice_snapshot.ciphersuite, u16::from(PQ_SUITE));
        let origin_snap = alice_snapshot
            .reinit_origin
            .as_ref()
            .expect("ConformanceGroupSnapshot projects reinit_origin on G_new");
        assert_eq!(
            origin_snap.old_group_id_hex,
            hex::encode(old_gid.as_slice())
        );
        let old_alice = alice
            .engine()
            .conformance_canonical_state_snapshot(&old_gid)
            .expect("G_old ReInit tombstone snapshot");
        let old_bob = bob
            .engine()
            .conformance_canonical_state_snapshot(&old_gid)
            .expect("G_old ReInit tombstone snapshot");
        let old_carol = carol
            .engine()
            .conformance_canonical_state_snapshot(&old_gid)
            .expect("G_old ReInit tombstone snapshot");
        assert_eq!(old_alice, old_bob);
        assert_eq!(old_bob, old_carol);
        match &old_alice {
            cgka_conformance_simulator::ConformanceCanonicalStateSnapshot::Reinitialized(
                reinit,
            ) => {
                assert_eq!(reinit.group_id_hex, hex::encode(old_gid.as_slice()));
                assert_eq!(reinit.old_ciphersuite, u16::from(DEFAULT_CIPHERSUITE));
                assert_eq!(reinit.new_group_id_hex, hex::encode(new_gid.as_slice()));
                assert_eq!(reinit.new_ciphersuite, u16::from(PQ_SUITE));
                assert_eq!(reinit.epoch, origin_snap.old_group_epoch);
            }
            other => panic!("expected Reinitialized canonical snapshot on G_old, got {other:?}"),
        }
        let bob_own = bob_snapshot
            .leaves
            .iter()
            .find(|l| l.account_identity_hex == bob_hex)
            .expect("bob leaf present");
        assert!(
            bob_own
                .capabilities
                .app_components
                .contains(&GROUP_REINIT_COMPONENT_ID),
            "Epoch-2 SelfUpdate keeps 0x8010 capability advertised"
        );
        for peer in [&alice, &bob, &carol] {
            assert_eq!(peer.engine().group_ciphersuite(&new_gid).unwrap(), PQ_SUITE);
            let origin = peer
                .engine()
                .group_record(&new_gid)
                .unwrap()
                .reinit_origin
                .expect("reinit_origin persisted on G_new");
            assert_eq!(origin.old_group_id, old_gid);
        }

        // App messaging over `TransportBus` on `G_new` + full SQLite restart durability.
        alice.send_app("pq-over-bus").await;
        bus.deliver_all();
        assert!(bob.tick().await.iter().all(Result::is_ok));
        assert!(carol.tick().await.iter().all(Result::is_ok));
        assert!(
            bob.received_app_payloads()
                .iter()
                .any(|p| p == b"pq-over-bus")
        );
        assert!(
            carol
                .received_app_payloads()
                .iter()
                .any(|p| p == b"pq-over-bus")
        );

        alice.restart();
        bob.restart();
        carol.restart();
        for peer in [&alice, &bob, &carol] {
            assert!(peer.engine().reinit_tombstone(&old_gid).unwrap().is_some());
            assert_eq!(peer.engine().epoch(&new_gid).unwrap(), EpochId(2));
        }
        bob.send_app("pq-post-restart").await;
        bus.deliver_all();
        assert!(alice.tick().await.iter().all(Result::is_ok));
        assert!(
            alice
                .received_app_payloads()
                .iter()
                .any(|p| p == b"pq-post-restart")
        );
    }

    #[tokio::test]
    async fn reinit_multi_client_0x0001_to_0x0020_inline_and_external_tree() {
        run_multi_client_reinit(true).await;
        run_multi_client_reinit(false).await;
    }

    #[tokio::test]
    async fn reinit_concurrent_co_admin_race_over_bus() {
        let bus = TransportBus::ordered();
        let mut alice = new_pq_client(b"sim-race-alice", &bus);
        let mut bob = new_pq_client(b"sim-race-bob", &bus);
        let mut carol = new_pq_client(b"sim-race-carol", &bus);

        let bob_kp = bob.fresh_key_package().await;
        let carol_kp = carol.fresh_key_package().await;
        let bob_id = bob.member_id();
        let (old_gid, pending) = alice
            .create_group_with_admins_maybe_pending(
                "Sim CoAdmin Race",
                vec![bob_kp, carol_kp],
                vec![],
                vec![bob_id],
            )
            .await;
        assert!(pending.is_none());
        bus.deliver_all();
        assert!(bob.tick().await.iter().all(Result::is_ok));
        assert!(carol.tick().await.iter().all(Result::is_ok));
        bob.select_default_group(old_gid.clone());
        carol.select_default_group(old_gid.clone());

        exchange_offers_over_bus(&mut alice, &old_gid, &mut [&mut bob, &mut carol], &bus).await;
        exchange_offers_over_bus(&mut bob, &old_gid, &mut [&mut alice, &mut carol], &bus).await;

        let SendResult::GroupEvolution {
            msg: alice_msg,
            pending: alice_pending,
            ..
        } = alice
            .engine_mut()
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .expect("Alice prepares racing ReInit")
        else {
            panic!("expected GroupEvolution from Alice");
        };
        let SendResult::GroupEvolution {
            msg: bob_msg,
            pending: bob_pending,
            ..
        } = bob
            .engine_mut()
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .expect("Bob prepares racing ReInit")
        else {
            panic!("expected GroupEvolution from Bob");
        };
        alice.engine_mut().confirm_published(alice_pending).unwrap();
        bob.engine_mut().confirm_published(bob_pending).unwrap();
        alice.broadcast_transport(alice_msg);
        bob.broadcast_transport(bob_msg);
        bus.deliver_all();

        for peer in [&mut alice, &mut bob, &mut carol] {
            assert!(peer.tick().await.iter().all(Result::is_ok));
            peer.engine_mut()
                .advance_convergence_inputs_until_settled(&old_gid, u64::MAX)
                .unwrap();
        }

        let tomb_a = alice.engine().reinit_tombstone(&old_gid).unwrap().unwrap();
        let tomb_b = bob.engine().reinit_tombstone(&old_gid).unwrap().unwrap();
        let tomb_c = carol.engine().reinit_tombstone(&old_gid).unwrap().unwrap();
        assert_eq!(tomb_a.new_group_id, tomb_b.new_group_id);
        assert_eq!(tomb_a.new_group_id, tomb_c.new_group_id);
        assert_eq!(tomb_a.primary_creator, tomb_b.primary_creator);
        assert_eq!(tomb_a.primary_creator, tomb_c.primary_creator);
        assert_ne!(
            tomb_a.local_was_committer_leaf, tomb_b.local_was_committer_leaf,
            "co-admin ReInit race must elect one deterministic primary creator"
        );

        let (winner, loser) = if tomb_a.local_was_committer_leaf {
            (&mut alice, &mut bob)
        } else {
            (&mut bob, &mut alice)
        };
        assert!(matches!(
            loser.engine_mut().complete_reinit_phase2(&old_gid),
            Err(EngineError::ReInitAuthorizationFailed(
                "reinit_phase2_only_primary_creator"
            ))
        ));

        let phase2 = winner
            .engine_mut()
            .complete_reinit_phase2(&old_gid)
            .expect("winner completes Phase 2");
        let new_gid = phase2.new_group_id.clone();
        winner
            .publish_reinit_welcomes(&phase2)
            .await
            .expect("winner publishes Welcomes");
        bus.deliver_all();
        assert!(loser.tick().await.iter().all(Result::is_ok));
        assert!(carol.tick().await.iter().all(Result::is_ok));

        for peer in [winner, loser, &mut carol] {
            peer.select_default_group(new_gid.clone());
            assert_eq!(peer.epoch(), EpochId(1));
        }
    }

    #[tokio::test]
    async fn pq_reinit_deferred_nip59_welcome_survives_restart_and_joins_on_settlement() {
        use cgka_traits::engine::CgkaEngine as _;
        use cgka_traits::ingest::IngestOutcome;
        use cgka_traits::storage::WelcomeStorage as _;
        use cgka_traits::transport::TransportEnvelope;

        let bus = TransportBus::ordered();
        let mut alice = new_pq_client(b"nip59-defer-alice", &bus);
        let mut bob = new_pq_client(b"nip59-defer-bob", &bus);
        let mut carol = new_pq_client(b"nip59-defer-carol", &bus);

        let bob_kp = bob.fresh_key_package().await;
        let carol_kp = carol.fresh_key_package().await;
        let (old_gid, pending) = alice
            .create_group_with_admins_maybe_pending(
                "NIP-59 Deferred ReInit",
                vec![bob_kp, carol_kp],
                vec![],
                vec![],
            )
            .await;
        assert!(pending.is_none());
        alice.select_default_group(old_gid.clone());
        bus.deliver_all();
        assert!(bob.tick().await.iter().all(Result::is_ok));
        assert!(carol.tick().await.iter().all(Result::is_ok));
        bob.select_default_group(old_gid.clone());
        carol.select_default_group(old_gid.clone());

        exchange_offers_over_bus(&mut alice, &old_gid, &mut [&mut bob, &mut carol], &bus).await;
        // Drain peer-to-peer offer broadcasts before sending the held-back Phase-1 Commit.
        assert!(bob.tick().await.iter().all(Result::is_ok));
        assert!(carol.tick().await.iter().all(Result::is_ok));

        let SendResult::GroupEvolution {
            msg: p1_msg,
            pending: p1_pending,
            ..
        } = alice
            .engine_mut()
            .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
            .expect("Alice prepares Phase-1 ReInit Commit")
        else {
            panic!("expected GroupEvolution");
        };
        alice.engine_mut().confirm_published(p1_pending).unwrap();
        alice.broadcast_transport(p1_msg);
        bus.deliver_all();

        // Hold back the Phase-1 ReInit Commit from both Bob and Carol so their
        // Phase-2 Welcomes arrive BEFORE G_old settles.
        let bob_held_p1 = bus.mailbox(bob.bus_id);
        let carol_held_p1 = bus.mailbox(carol.bus_id);
        assert_eq!(bob_held_p1.len(), 1);
        assert_eq!(carol_held_p1.len(), 1);

        assert!(alice.tick().await.iter().all(Result::is_ok));
        alice
            .engine_mut()
            .advance_convergence_inputs_until_settled(&old_gid, u64::MAX)
            .expect("Alice settles Phase-1 ReInit");

        let phase2 = alice
            .engine_mut()
            .complete_reinit_phase2(&old_gid)
            .expect("Alice creates Phase-2 G_new");
        let new_gid = phase2.new_group_id.clone();
        alice
            .publish_reinit_welcomes(&phase2)
            .await
            .expect("Alice seals and broadcasts NIP-59 kind 444 Welcomes");
        bus.deliver_all();

        let bob_mailbox = bus.mailbox_snapshot(bob.bus_id);
        assert_eq!(bob_mailbox.len(), 2);
        let mut sealed_bob_payload = None;
        for msg in &bob_mailbox {
            assert!(matches!(msg.envelope, TransportEnvelope::Welcome { .. }));
            let wrapped_json: serde_json::Value =
                serde_json::from_slice(&msg.payload).expect("NIP-59 payload is JSON");
            assert_eq!(wrapped_json["kind"].as_u64(), Some(1059));
            if let TransportEnvelope::Welcome { recipient } = &msg.envelope
                && *recipient == bob.member_id()
            {
                sealed_bob_payload = Some(msg.payload.clone());
            }
        }
        let sealed_bob_payload =
            sealed_bob_payload.expect("Bob mailbox must include Bob's NIP-59 Welcome");

        // Deliver ONLY the real NIP-59 sealed GiftWrap Welcomes to Bob and Carol:
        // TransportBus::ordered broadcasts both Welcomes, so each peer ignores the
        // other peer's GiftWrap as WrongRecipient and defers its own
        // unsealed `PeeledContent::Welcome.bytes` cleanly without losing MLS bytes.
        let bob_outcomes = bob.tick().await;
        assert_eq!(bob_outcomes.len(), 2, "{bob_outcomes:?}");
        assert_eq!(
            bob_outcomes
                .iter()
                .filter(|o| matches!(o, Ok(IngestOutcome::Buffered { group_id, .. }) if group_id == &old_gid))
                .count(),
            1,
            "{bob_outcomes:?}"
        );
        assert_eq!(
            bob_outcomes
                .iter()
                .filter(|o| matches!(
                    o,
                    Ok(IngestOutcome::Ignored {
                        category: cgka_traits::ingest::InputRejectionCategory::WrongRecipient,
                    })
                ))
                .count(),
            1,
            "{bob_outcomes:?}"
        );
        let carol_outcomes = carol.tick().await;
        assert_eq!(carol_outcomes.len(), 2, "{carol_outcomes:?}");
        assert_eq!(
            carol_outcomes
                .iter()
                .filter(|o| matches!(o, Ok(IngestOutcome::Buffered { group_id, .. }) if group_id == &old_gid))
                .count(),
            1,
            "{carol_outcomes:?}"
        );
        assert_eq!(
            carol_outcomes
                .iter()
                .filter(|o| matches!(
                    o,
                    Ok(IngestOutcome::Ignored {
                        category: cgka_traits::ingest::InputRejectionCategory::WrongRecipient,
                    })
                ))
                .count(),
            1,
            "{carol_outcomes:?}"
        );

        let bob_welcomes = bob.storage().list_welcomes().unwrap();
        assert_eq!(bob_welcomes.len(), 1);
        let bob_deferred = bob_welcomes[0]
            .reinit_deferred
            .as_ref()
            .expect("reinit_deferred metadata must be stored");
        assert!(bob_deferred.is_reinit_welcome);
        assert!(!bob_deferred.unsealed_welcome_bytes.is_empty());
        assert_ne!(bob_deferred.unsealed_welcome_bytes, sealed_bob_payload);

        // Path A (Bob): crash & reopen SQLite BEFORE G_old settles -> open-time
        // re-evaluation must preserve the deferred NIP-59 Welcome rather than
        // misparsing the GiftWrap ciphertext as MLS bytes and deleting the row.
        bob.restart();
        assert_eq!(
            bob.storage().list_welcomes().unwrap().len(),
            1,
            "reopen before settlement must keep deferred NIP-59 Welcome"
        );

        for m in bob_held_p1 {
            bus.inject(bob.bus_id, m);
        }
        assert!(bob.tick().await.iter().all(Result::is_ok));
        bob.engine_mut()
            .advance_convergence_inputs_until_settled(&old_gid, u64::MAX)
            .unwrap();
        assert!(bob.storage().list_welcomes().unwrap().is_empty());
        assert!(
            bob.engine()
                .reinit_tombstone(&old_gid)
                .unwrap()
                .unwrap()
                .resumption_psk_erased
        );
        bob.select_default_group(new_gid.clone());
        assert_eq!(bob.epoch(), EpochId(1));
        assert_eq!(bob.engine().group_ciphersuite(&new_gid).unwrap(), PQ_SUITE);

        // Path B (Carol): settle G_old under a transient storage ABORT fault blocking
        // G_new insertion so the deferred NIP-59 Welcome stays queued on disk, drop
        // the fault, then restart SQLite -> restart recovery joins G_new cleanly from
        // `unsealed_welcome_bytes`.
        let new_gid_hex = hex::encode(new_gid.as_slice());
        let trigger_sql = format!(
            "CREATE TRIGGER test_block_nip59_defer_join \
             BEFORE INSERT ON cgka_groups \
             WHEN NEW.id = X'{new_gid_hex}' \
             BEGIN \
                 SELECT RAISE(ABORT, 'injected transient storage fault'); \
             END;"
        );
        carol
            .storage()
            .execute_batch_for_test(&trigger_sql)
            .unwrap();
        for m in carol_held_p1 {
            bus.inject(carol.bus_id, m);
        }
        let _ = carol.tick().await;
        let _ = carol
            .engine_mut()
            .advance_convergence_inputs_until_settled(&old_gid, u64::MAX);
        assert!(
            carol.engine().reinit_tombstone(&old_gid).unwrap().is_some(),
            "Carol must settle G_old to Reinitialized even while G_new join is blocked"
        );
        assert_eq!(
            carol.storage().list_welcomes().unwrap().len(),
            1,
            "transient failure during settlement must retain deferred NIP-59 Welcome"
        );
        carol
            .storage()
            .execute_batch_for_test("DROP TRIGGER test_block_nip59_defer_join;")
            .unwrap();
        carol.restart();
        assert!(carol.storage().list_welcomes().unwrap().is_empty());
        assert!(
            carol
                .engine()
                .reinit_tombstone(&old_gid)
                .unwrap()
                .unwrap()
                .resumption_psk_erased
        );
        carol.select_default_group(new_gid.clone());
        assert_eq!(carol.epoch(), EpochId(1));
        assert_eq!(
            carol.engine().group_ciphersuite(&new_gid).unwrap(),
            PQ_SUITE
        );

        // End-to-end PQ message exchange on G_new after both deferred join paths.
        alice.select_default_group(new_gid.clone());
        alice.send_app("hello-from-reinit-nip59-defer").await;
        bus.deliver_all();
        assert!(matches!(
            bob.tick().await.as_slice(),
            [Ok(IngestOutcome::Processed)]
        ));
        assert!(matches!(
            carol.tick().await.as_slice(),
            [Ok(IngestOutcome::Processed)]
        ));
        assert!(
            bob.received_app_payloads()
                .iter()
                .any(|p| p == b"hello-from-reinit-nip59-defer")
        );
        assert!(
            carol
                .received_app_payloads()
                .iter()
                .any(|p| p == b"hello-from-reinit-nip59-defer")
        );
    }

    #[tokio::test]
    async fn reinit_multi_client_0x0001_to_0x0020_pq_welcome_442_and_mixed_fallback() {
        use cgka_traits::StorageProvider as _;
        use cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_REINIT;
        use cgka_traits::storage::KeyPackageBundleStorage as _;

        for inline_ratchet_tree in [true, false] {
            let bus = TransportBus::ordered();
            let mut alice = ClientBuilder::new(pad32(b"sim-442-alice"))
                .protocol_profile(ProtocolProfile::Current)
                .reinit_supported(true)
                .welcome_wrap_key_supported(true)
                .supported_ciphersuites(vec![DEFAULT_CIPHERSUITE, PQ_SUITE])
                .attach(&bus);
            let mut bob = ClientBuilder::new(pad32(b"sim-442-bob"))
                .protocol_profile(ProtocolProfile::Current)
                .reinit_supported(true)
                .welcome_wrap_key_supported(true)
                .supported_ciphersuites(vec![DEFAULT_CIPHERSUITE, PQ_SUITE])
                .attach(&bus);
            // Carol omits 0x8014 to exercise per-recipient legacy kind 444 fallback alongside kind 442.
            let mut carol = ClientBuilder::new(pad32(b"sim-442-carol"))
                .protocol_profile(ProtocolProfile::Current)
                .reinit_supported(true)
                .welcome_wrap_key_supported(false)
                .supported_ciphersuites(vec![DEFAULT_CIPHERSUITE, PQ_SUITE])
                .attach(&bus);

            let bob_kp = bob.fresh_key_package().await;
            let carol_kp = carol.fresh_key_package().await;
            let (old_gid, pending) = alice
                .create_group_with_admins_maybe_pending(
                    "Sim 442 Mixed ReInit",
                    vec![bob_kp, carol_kp],
                    vec![],
                    vec![],
                )
                .await;
            assert!(pending.is_none());
            bus.deliver_all();
            assert!(bob.tick().await.iter().all(Result::is_ok));
            assert!(carol.tick().await.iter().all(Result::is_ok));
            bob.select_default_group(old_gid.clone());
            carol.select_default_group(old_gid.clone());

            exchange_offers_over_bus(&mut alice, &old_gid, &mut [&mut bob, &mut carol], &bus).await;
            assert_eq!(bob.storage().list_welcome_wrap_keys().unwrap().len(), 2);
            assert!(
                bob.storage()
                    .list_welcome_wrap_keys()
                    .unwrap()
                    .iter()
                    .any(|k| k.delivery_kind == PQ_WELCOME_DELIVERY_KIND_REINIT)
            );
            assert_eq!(carol.storage().list_welcome_wrap_keys().unwrap().len(), 0);

            let SendResult::GroupEvolution {
                msg: phase1_msg,
                pending: phase1_pending,
                ..
            } = alice
                .engine_mut()
                .prepare_reinit_commit(&old_gid, PQ_SUITE, None)
                .expect("prepare Phase-1 ReInit commit")
            else {
                panic!("expected GroupEvolution from prepare_reinit_commit");
            };
            alice
                .engine_mut()
                .confirm_published(phase1_pending)
                .expect("confirm Phase-1 publish");
            alice.broadcast_transport(phase1_msg);
            bus.deliver_all();

            for peer in [&mut alice, &mut bob, &mut carol] {
                let outcomes = peer.tick().await;
                assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
                peer.engine_mut()
                    .advance_convergence_inputs_until_settled(&old_gid, u64::MAX)
                    .expect("settle Phase-1 convergence");
            }

            let phase2 = alice
                .complete_reinit_phase2(&old_gid, inline_ratchet_tree)
                .expect("complete Phase-2 G_new creation");
            let new_gid = phase2.new_group_id.clone();

            let w_bob = phase2
                .welcomes
                .iter()
                .find(|w| w.recipient == bob.member_id())
                .unwrap();
            assert_eq!(
                w_bob
                    .metadata
                    .as_ref()
                    .and_then(|m| m.pq_wrap.as_ref())
                    .map(|p| p.delivery_kind),
                Some(PQ_WELCOME_DELIVERY_KIND_REINIT)
            );
            let w_carol = phase2
                .welcomes
                .iter()
                .find(|w| w.recipient == carol.member_id())
                .unwrap();
            assert!(
                w_carol
                    .metadata
                    .as_ref()
                    .and_then(|m| m.pq_wrap.as_ref())
                    .is_none()
            );

            alice
                .publish_reinit_welcomes(&phase2)
                .await
                .expect("seal & publish kind 442 + fallback kind 444 ReInit Welcomes");
            bus.deliver_all();

            let ext_tree = phase2.external_ratchet_tree.as_deref();
            for peer in [&mut bob, &mut carol] {
                let outcomes = peer.tick_ingest_only_with_ratchet_tree(ext_tree).await;
                assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
                peer.select_default_group(new_gid.clone());
                assert_eq!(peer.epoch(), EpochId(1));
                assert_eq!(peer.engine().group_ciphersuite(&new_gid).unwrap(), PQ_SUITE);
            }

            // Bob's delivery_kind=2 wrap_sk + ReInit offer bundle are atomically deleted upon join.
            assert!(
                !bob.storage()
                    .list_welcome_wrap_keys()
                    .unwrap()
                    .iter()
                    .any(|k| k.delivery_kind == PQ_WELCOME_DELIVERY_KIND_REINIT),
                "delivery_kind=2 wrap_sk must be atomically cleaned after G_new join"
            );
            assert!(
                bob.storage()
                    .private_key_package_storage()
                    .unwrap()
                    .list_issued_private_key_packages()
                    .unwrap()
                    .is_empty()
            );

            alice.select_default_group(new_gid.clone());
            let upd = bob.self_update().await;
            bob.confirm(upd).await;
            bus.deliver_all();
            assert!(alice.tick().await.iter().all(Result::is_ok));
            assert!(carol.tick().await.iter().all(Result::is_ok));
            alice.send_app("sim-442-ok").await;
            bus.deliver_all();
            assert!(bob.tick().await.iter().all(Result::is_ok));
            assert!(carol.tick().await.iter().all(Result::is_ok));
            assert!(
                bob.received_app_payloads()
                    .iter()
                    .any(|p| p == b"sim-442-ok")
            );
            assert!(
                carol
                    .received_app_payloads()
                    .iter()
                    .any(|p| p == b"sim-442-ok")
            );

            alice.restart();
            bob.restart();
            carol.restart();
            for peer in [&alice, &bob, &carol] {
                assert_eq!(peer.engine().epoch(&new_gid).unwrap(), EpochId(2));
            }
        }
    }
}

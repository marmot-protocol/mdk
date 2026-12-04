//! Per-group live-receive isolation and cursor safety (mdk#4011).

use super::*;
use crate::tests::remember_test_member_inbox;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::transport::EncryptedPayload;
use cgka_traits::{
    MemberId, TransportDelivery, TransportDeliveryPlane, TransportDeliverySource, TransportEndpoint,
};
use openmls::framing::{ContentType, MlsMessageBodyIn, MlsMessageIn};
use std::collections::HashMap;
use tls_codec::Deserialize;
use transport_nostr_peeler::{
    DEFAULT_EXPORTER_LABEL, KIND_MARMOT_GROUP_MESSAGE, NostrMlsPeeler, NostrTransportEvent,
};

fn runtime_op_count(runtime: &crate::MarmotAppRuntime, op: RuntimeOp) -> u64 {
    runtime
        .shared_services()
        .observer
        .performance()
        .snapshot()
        .runtime_operations
        .into_iter()
        .find(|entry| entry.operation == op)
        .map_or(0, |entry| entry.started)
}

fn live_group_delivery_for_bob(
    bob_id_hex: &str,
    group_b: &GroupId,
    event: &NostrTransportEvent,
    subscription_id: &str,
) -> TransportDelivery {
    let message = event
        .to_transport_message()
        .expect("valid kind-445 transport message");
    TransportDelivery {
        account_id: MemberId::new(hex::decode(bob_id_hex).expect("bob id hex")),
        group_id_hint: Some(group_b.clone()),
        received_at: message.timestamp,
        source: TransportDeliverySource {
            transport: message.source.clone(),
            plane: TransportDeliveryPlane::Group,
            endpoint: Some(TransportEndpoint("wss://relay.example".to_owned())),
            subscription_id: Some(subscription_id.to_owned()),
            wire: None,
        },
        message,
    }
}

async fn wait_for_bob_timeline_len(app: &MarmotApp, group_hex: &str, expected: usize) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let timeline = app
                .timeline_messages_with_query(
                    "bob",
                    crate::TimelineMessageQuery {
                        group_id_hex: Some(group_hex.to_owned()),
                        ..crate::TimelineMessageQuery::default()
                    },
                )
                .unwrap();
            if timeline.messages.len() >= expected {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("bob timeline for {group_hex} did not reach {expected} messages"));
}

async fn setup_alice_and_bob_in_two_groups(
    dir: &tempfile::TempDir,
) -> (
    MarmotApp,
    crate::MarmotAppRuntime,
    Arc<ScriptedPushRelayClient>,
    String,
    GroupId,
    GroupId,
    NostrTransportEvent,
) {
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime
        .accounts()
        .wait_for_account_network_startup_to_settle("alice")
        .await
        .unwrap();
    runtime
        .accounts()
        .wait_for_account_network_startup_to_settle("bob")
        .await
        .unwrap();

    let group_a = runtime
        .create_group(
            "alice",
            "healthy-group-a",
            std::slice::from_ref(&bob_id),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_b = runtime
        .create_group(
            "alice",
            "faulty-group-b",
            std::slice::from_ref(&bob_id),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    relay.replies_handled().await;

    let group_a_hex = hex::encode(group_a.as_slice());
    let group_b_hex = hex::encode(group_b.as_slice());
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let has_a = app.group("bob", &group_a_hex).unwrap().is_some();
            let has_b = app.group("bob", &group_b_hex).unwrap().is_some();
            if has_a && has_b {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bob joins both groups");
    runtime.catch_up_accounts().await.unwrap();

    // Send one seed message in Group B and confirm Bob receives it live so
    // Group B's state is live and synchronized before fault injection.
    let before_publish = relay.published_events.lock().unwrap().len();
    runtime
        .send_message("alice", &group_b, b"seed-group-b".to_vec())
        .await
        .unwrap();
    let seed_b_event = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .skip(before_publish)
        .find(|event| event.kind == KIND_MARMOT_GROUP_MESSAGE)
        .cloned()
        .expect("alice published group_b kind-445 event");
    wait_for_bob_timeline_len(&app, &group_b_hex, 1).await;

    (app, runtime, relay, bob_id, group_a, group_b, seed_b_event)
}

/// Build a real kind-445 event for `group_b` carrying a structurally valid
/// OpenMLS `PrivateMessage` (`ContentType::Application`) at the group's current
/// epoch whose AEAD ciphertext has been corrupted.
async fn build_corrupted_openmls_application_event(
    runtime: &crate::MarmotAppRuntime,
    alice_sent_event: &NostrTransportEvent,
    group_b: &GroupId,
) -> NostrTransportEvent {
    let secret = runtime
        .accounts()
        .exporter_secret("alice", group_b, DEFAULT_EXPORTER_LABEL, 32)
        .await
        .expect("read group_b exporter secret");
    let transport_group_id = hex::decode(
        alice_sent_event
            .single_tag_value("h")
            .expect("kind-445 event has h tag"),
    )
    .expect("hex h tag");
    let ctx = GroupContextSnapshot::new(
        cgka_traits::EpochId(1),
        HashMap::from([(
            DEFAULT_EXPORTER_LABEL.to_owned(),
            secret.as_slice().to_vec(),
        )]),
        Some(transport_group_id),
    );

    let peeler = NostrMlsPeeler::new(
        Arc::new(cgka_engine::OsEntropy),
        Arc::new(cgka_engine::SystemWallClock),
    );
    let transport_msg = alice_sent_event
        .to_transport_message()
        .expect("valid kind-445 transport message");
    let prepared = peeler
        .prepare_group_message(&transport_msg)
        .expect("prepare valid group_b event");
    let peeled = peeler
        .peel_group_message(&prepared, &ctx)
        .expect("peel valid group_b event");
    let mut corrupted_mls = match peeled.content {
        cgka_traits::ingest::PeeledContent::MlsMessage { bytes } => bytes,
        other => panic!("expected MlsMessage, got {other:?}"),
    };
    *corrupted_mls
        .last_mut()
        .expect("MLS PrivateMessage has ciphertext bytes") ^= 0xFF;
    let parsed = MlsMessageIn::tls_deserialize_exact(&corrupted_mls)
        .expect("corrupted ciphertext remains valid TLS MlsMessageIn");
    match parsed.extract() {
        MlsMessageBodyIn::PrivateMessage(private) => {
            assert_eq!(private.content_type(), ContentType::Application);
        }
        other => panic!("expected PrivateMessage, got {other:?}"),
    }

    let sealed = peeler
        .wrap_group_message(
            &EncryptedPayload {
                ciphertext: corrupted_mls,
                aad: Vec::new(),
            },
            &ctx,
        )
        .expect("seal corrupted MLS message into kind-445");
    NostrTransportEvent::from_transport_message(&sealed).expect("valid NostrTransportEvent")
}

/// mdk#4011: A corrupted OpenMLS `PrivateMessage` delivered on Bob's live
/// receive path for Group B must be terminalized per-group, released and
/// remembered without tearing down Bob's `AppClient`, without entering
/// reconnect backoff, and without dropping or blocking a concurrent send in
/// healthy Group A.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupted_openmls_event_in_group_b_does_not_reconnect_or_block_group_a() {
    let dir = tempfile::tempdir().unwrap();
    let (app, runtime, _relay, bob_id, group_a, group_b, seed_b_event) =
        setup_alice_and_bob_in_two_groups(&dir).await;
    let group_b_hex = hex::encode(group_b.as_slice());

    let bad_event =
        build_corrupted_openmls_application_event(&runtime, &seed_b_event, &group_b).await;
    let bad_event_id = bad_event.id.clone();

    let mut events = runtime.subscribe();
    runtime
        .shared_services()
        .relay_plane()
        .route_account_delivery_for_test(live_group_delivery_for_bob(
            &bob_id,
            &group_b,
            &bad_event,
            "group-b-corrupted-live",
        ));

    // Wait until Bob's live receive arm processes `bad_event`: after the fix it
    // is terminalized and persisted in `seen_events` with no receive failure;
    // before the fix it emits `AccountError("runtime receive failed: ...")` and
    // tears down `AppClient` into reconnect backoff.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match events.try_recv() {
                Ok(MarmotAppEvent::AccountError(error))
                    if error.account_id_hex == bob_id
                        && error.message.starts_with("runtime receive failed") =>
                {
                    // Prove the pre-fix bug also tears down the worker and drops
                    // healthy Group A commands before failing the test.
                    let send_a = runtime
                        .send_message("bob", &group_a, b"probe-during-bug".to_vec())
                        .await;
                    let reconnects = runtime_op_count(&runtime, RuntimeOp::WorkerReconnectWait);
                    let rejected = runtime_op_count(&runtime, RuntimeOp::ReconnectCommandRejected);
                    runtime.shutdown().await;
                    panic!(
                        "corrupted OpenMLS event in group B failed live receive ({}) \
                         with reconnects={reconnects}, rejected={rejected}, send_a={send_a:?}",
                        error.message
                    );
                }
                Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                    panic!("runtime events closed");
                }
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {}
            }
            let seen = app
                .account_storage("bob")
                .unwrap()
                .app_storage()
                .load_account_projection_state("bob", 1024)
                .unwrap()
                .seen_events;
            if seen.contains(&bad_event_id) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bob terminalizes and remembers corrupted group_b event");

    assert_eq!(
        runtime_op_count(&runtime, RuntimeOp::WorkerReconnectWait),
        0,
        "corrupted event in group B must not enter reconnect backoff"
    );
    assert_eq!(
        runtime_op_count(&runtime, RuntimeOp::WorkerReopen),
        0,
        "corrupted event in group B must not tear down and reopen AppClient"
    );
    assert_eq!(
        runtime_op_count(&runtime, RuntimeOp::ReconnectCommandRejected),
        0,
        "corrupted event in group B must not drop commands"
    );

    // Concurrent send in healthy Group A must succeed immediately.
    let send_a = runtime
        .send_message("bob", &group_a, b"healthy-group-a-message".to_vec())
        .await
        .expect("healthy group A send must succeed immediately");
    assert_eq!(
        send_a.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );

    // Re-serving the bad event and catching up must stay clean (no reopen loop).
    runtime
        .shared_services()
        .relay_plane()
        .route_account_delivery_for_test(live_group_delivery_for_bob(
            &bob_id,
            &group_b,
            &bad_event,
            "group-b-corrupted-replay",
        ));
    runtime.catch_up_accounts().await.unwrap();
    assert_eq!(
        runtime_op_count(&runtime, RuntimeOp::WorkerReconnectWait),
        0
    );

    // Subsequent valid Group B traffic still lands cleanly.
    runtime
        .send_message("alice", &group_b, b"group-b-still-works".to_vec())
        .await
        .unwrap();
    wait_for_bob_timeline_len(&app, &group_b_hex, 2).await;

    runtime.shutdown().await;
}

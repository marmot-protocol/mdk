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

async fn start_accounts(app: &MarmotApp) -> crate::MarmotAppRuntime {
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();

    for account in ["alice", "bob"] {
        runtime
            .accounts()
            .wait_for_account_network_startup_to_settle(account)
            .await
            .unwrap();
    }
    runtime
}

fn assert_no_reconnect(runtime: &crate::MarmotAppRuntime, cause: &str) {
    for (op, action) in [
        (RuntimeOp::WorkerReconnectWait, "enter reconnect backoff"),
        (RuntimeOp::WorkerReopen, "tear down and reopen AppClient"),
        (RuntimeOp::ReconnectCommandRejected, "drop commands"),
    ] {
        assert_eq!(
            runtime_op_count(runtime, op),
            0,
            "{cause} must not {action}"
        );
    }
}

async fn send_in_healthy_group(runtime: &crate::MarmotAppRuntime, group: &GroupId, message: &[u8]) {
    let send_a = runtime
        .send_message("bob", group, message.to_vec())
        .await
        .expect("healthy group A send must succeed immediately");
    assert_eq!(
        send_a.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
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
    let runtime = start_accounts(&app).await;

    let create = async |name: &str| {
        runtime
            .create_group("alice", name, std::slice::from_ref(&bob_id), None)
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    };
    let group_a = create("healthy-group-a").await;
    let group_b = create("faulty-group-b").await;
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

    assert_no_reconnect(&runtime, "corrupted event in group B");

    // Concurrent send in healthy Group A must succeed immediately.
    send_in_healthy_group(&runtime, &group_a, b"healthy-group-a-message").await;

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

/// mdk#4018: A transient `StorageError::Busy` during live receive / receipt
/// check on Group B must park that delivery in durable `account_delivery_spill`
/// and retry it after backoff without tearing down Bob's `AppClient`, without
/// entering reconnect backoff, and without blocking healthy Group A sends or
/// live receives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_live_receive_busy_error_spills_for_retry_without_reconnecting() {
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    remember_test_member_inbox(&app, &bob_id, &url);
    let runtime = start_accounts(&app).await;

    let create = async |name: &str, relay: String| {
        runtime
            .create_group_with_options(
                "alice",
                name,
                std::slice::from_ref(&bob_id),
                crate::AppCreateGroupOptions {
                    relays: Some(vec![relay]),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    };
    let group_a = create("healthy-group-a", url.clone()).await;

    let group_a_hex = hex::encode(group_a.as_slice());
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if app.group("bob", &group_a_hex).unwrap().is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bob joins group A");
    runtime.catch_up_accounts().await.unwrap();

    let bob_storage = app.account_storage("bob").unwrap();

    // Arm a one-shot transient `StorageError::Busy` on Bob's next live inbox
    // (Welcome) delivery BEFORE Alice creates Group B, so the real live Welcome
    // pushed over LocalRelay hits the transient receipt-check failure on Bob's
    // live receive path (`receive_next_delivery` -> `ingest_live_received_delivery`).
    let mut events = runtime.subscribe();
    *runtime
        .shared_services()
        .fail_live_receipt_check_once
        .lock()
        .unwrap() = Some(crate::runtime::LiveReceiptFaultTarget {
        account_label: "bob".to_owned(),
        transport_group_id: None,
    });
    let group_b = create("spilled-welcome-group-b", url).await;
    let group_b_hex = hex::encode(group_b.as_slice());

    let spill_status = || {
        let fault_consumed = runtime
            .shared_services()
            .fail_live_receipt_check_once
            .lock()
            .unwrap()
            .is_none();
        let spilled_rows = bob_storage
            .app_storage()
            .spilled_account_deliveries(10, u64::MAX >> 2)
            .unwrap()
            .deliveries
            .len();
        (fault_consumed, spilled_rows)
    };
    // Wait until Bob's worker consumes the armed fault and parks the Welcome in
    // `account_delivery_spill`. Before the fix, this emits
    // `AccountError("runtime receive failed: ...")` and tears down `AppClient`
    // into reconnect backoff.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match events.try_recv() {
                Ok(MarmotAppEvent::AccountError(error))
                    if error.account_id_hex == bob_id
                        && error.message.starts_with("runtime receive failed") =>
                {
                    let reconnects = runtime_op_count(&runtime, RuntimeOp::WorkerReconnectWait);
                    let reopens = runtime_op_count(&runtime, RuntimeOp::WorkerReopen);
                    runtime.shutdown().await;
                    panic!(
                        "transient live-receive Busy error tore down worker ({}) \
                         with reconnects={reconnects}, reopens={reopens}",
                        error.message
                    );
                }
                Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                    panic!("runtime events closed");
                }
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {}
            }
            let (fault_consumed, spilled_rows) = spill_status();
            if fault_consumed && spilled_rows > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        let (fault_consumed, spilled_rows) = spill_status();
        let has_b = app.group("bob", &group_b_hex).unwrap().is_some();
        panic!(
            "bob's worker did not spill faulted Group B Welcome: \
             fault_consumed={fault_consumed}, spilled_rows={spilled_rows}, has_b={has_b}"
        );
    });

    // Immediately verify zero teardown/reconnect and healthy Group A liveness
    // (both send AND live receive) while Group B's Welcome is parked in spill.
    assert_no_reconnect(&runtime, "transient Busy error");

    send_in_healthy_group(&runtime, &group_a, b"healthy-group-a-during-spill").await;
    runtime
        .send_message("alice", &group_a, b"healthy-group-a-live-receive".to_vec())
        .await
        .unwrap();
    wait_for_bob_timeline_len(&app, &group_a_hex, 2).await;

    // Wait for the deferred spill row to be retried, join Bob to Group B, and
    // clear `account_delivery_spill`.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let pending_spill = bob_storage
                .app_storage()
                .spilled_account_deliveries(10, u64::MAX >> 2)
                .unwrap()
                .deliveries;
            let joined_b = app.group("bob", &group_b_hex).unwrap().is_some();
            if pending_spill.is_empty() && joined_b {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("spilled Group B Welcome must retry and join without teardown");

    assert_no_reconnect(&runtime, "retrying a spilled Welcome");

    runtime.shutdown().await;
}

/// mdk#4018: Transport-fatal errors (`TransportClosed`) must still tear down
/// `AppClient` and trigger reconnect/reopen recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transport_closed_still_tears_down_and_reopens_worker() {
    let dir = tempfile::tempdir().unwrap();
    let (app, runtime, _relay, _bob_id, group_a, _group_b, _seed_b_event) =
        setup_alice_and_bob_in_two_groups(&dir).await;
    let group_a_hex = hex::encode(group_a.as_slice());

    assert_eq!(runtime_op_count(&runtime, RuntimeOp::WorkerReopen), 0);
    runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();

    // Both Alice and Bob share the relay plane, so wait for both workers to
    // reopen and serve commands again before sending follow-up traffic.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if runtime_op_count(&runtime, RuntimeOp::WorkerReopen) >= 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("TransportClosed must still trigger worker reopen");

    for account in ["alice", "bob"] {
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if crate::worker_fences::worker_round_trip(&runtime, account)
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("reopened {account} worker did not serve commands again"));
    }
    runtime
        .send_message("alice", &group_a, b"after-transport-reopen".to_vec())
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();
    wait_for_bob_timeline_len(&app, &group_a_hex, 1).await;

    runtime.shutdown().await;
}

use super::*;

use std::collections::BTreeSet;
use std::sync::Mutex as StdMutex;

use futures::{SinkExt, StreamExt};
use nostr_memory::MemoryDatabase;
use serde_json::{Value, json};
use std::num::NonZeroUsize;
use tokio_tungstenite::{accept_async, connect_async, tungstenite::Message};

#[derive(Default)]
struct ReplayRequests {
    next_connection: usize,
    filters: Vec<ReplayFilter>,
    completed_group_pages: Vec<usize>,
    refused_comparisons: usize,
}

struct ReplayFilter {
    connection: usize,
    filter: Value,
}

/// Keep real relay storage, signatures, newest-first replay and live fanout;
/// impose only the two production constraints relevant to these regressions:
/// a 500-event clamp and refused NIP-77.
struct OfflineReplayRelay {
    _upstream: LocalRelay,
    url: String,
    requests: Arc<StdMutex<ReplayRequests>>,
    accept: tokio::task::JoinHandle<()>,
}

impl OfflineReplayRelay {
    /// With `information`, the relay serves a NIP-11 document advertising its
    /// clamp. Without one, as some relays and White Noise Android's recovery
    /// qualification fixture do, MDK reads its caps as unknown.
    async fn start(information: bool) -> Self {
        let upstream = LocalRelay::builder()
            .database(MemoryDatabase::bounded(NonZeroUsize::new(8_192).unwrap()))
            .max_filter_limit(100_000)
            .max_event_size(2 * 1024 * 1024)
            .rate_limit(nostr_sdk::local_relay::RateLimit {
                notes_per_minute: 10_000,
                ..Default::default()
            })
            .build();
        upstream.run().await.unwrap();
        let upstream_url = upstream.url().await.to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let requests = Arc::new(StdMutex::new(ReplayRequests::default()));
        let captured = requests.clone();
        let accept = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((socket, _)) = listener.accept().await {
                let connection = {
                    let mut requests = captured.lock().unwrap();
                    let connection = requests.next_connection;
                    requests.next_connection += 1;
                    connection
                };
                let upstream_url = upstream_url.clone();
                let requests = captured.clone();
                connections.spawn(async move {
                    // NIP-11 discovery shares the relay endpoint with WS.
                    // Advertise the same 500-event clamp enforced below.
                    let mut socket = socket;
                    let mut header = [0; 8192];
                    let received = timeout(Duration::from_secs(5), async {
                        loop {
                            let n = socket.peek(&mut header).await.ok()?;
                            if n == 0 || n == header.len() {
                                return None;
                            }
                            if header[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                                return Some(n);
                            }
                            sleep(Duration::from_millis(1)).await;
                        }
                    })
                    .await;
                    let Ok(Some(received)) = received else { return };
                    let asks_information = String::from_utf8_lossy(&header[..received])
                        .lines()
                        .any(|line| line.split_once(':').is_some_and(|(name, value)| {
                            name.eq_ignore_ascii_case("accept")
                                && value.contains("application/nostr+json")
                        }));
                    if asks_information {
                        use tokio::io::AsyncWriteExt;
                        if !information {
                            let _ = socket
                                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                                .await;
                            return;
                        }
                        let body = r#"{"supported_nips":[],"limitation":{"max_limit":500}}"#;
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                        return;
                    }
                    let Ok(client) = accept_async(socket).await else { return };
                    let (relay, _) = connect_async(&upstream_url).await.unwrap();
                    let (mut client_write, mut client_read) = client.split();
                    let (mut relay_write, mut relay_read) = relay.split();
                    let mut group_pages = HashMap::<String, usize>::new();
                    loop {
                        tokio::select! {
                            frame = client_read.next() => {
                                let Some(Ok(message)) = frame else { break };
                                let Message::Text(text) = &message else { continue };
                                let mut frame: Value = serde_json::from_str(text).unwrap();
                                match frame[0].as_str() {
                                    Some("NEG-OPEN") => {
                                        requests.lock().unwrap().refused_comparisons += 1;
                                        let reply = json!(["NEG-ERR", frame[1], "blocked: NIP-77 unavailable"]);
                                        if client_write.send(Message::Text(reply.to_string().into())).await.is_err() {
                                            break;
                                        }
                                        continue;
                                    }
                                    Some("REQ") => {
                                        let id = frame[1].as_str().unwrap().to_owned();
                                        for filter in frame.as_array_mut().unwrap().iter_mut().skip(2) {
                                            requests.lock().unwrap().filters.push(ReplayFilter {
                                                connection,
                                                filter: filter.clone(),
                                            });
                                            if filter.get("#h").is_some() {
                                                group_pages.insert(id.clone(), 0);
                                            }
                                            let limit = filter.get("limit").and_then(Value::as_u64).unwrap_or(500);
                                            filter["limit"] = json!(limit.min(500));
                                        }
                                    }
                                    Some("CLOSE") => {
                                        group_pages.remove(frame[1].as_str().unwrap());
                                    }
                                    _ => {}
                                }
                                if relay_write.send(Message::Text(frame.to_string().into())).await.is_err() {
                                    break;
                                }
                            }
                            frame = relay_read.next() => {
                                let Some(Ok(message)) = frame else { break };
                                if let Message::Text(text) = &message {
                                    let frame: Value = serde_json::from_str(text).unwrap();
                                    if let Some(id) = frame[1].as_str() {
                                        match frame[0].as_str() {
                                            Some("EVENT") => {
                                                if let Some(count) = group_pages.get_mut(id) {
                                                    *count += 1;
                                                }
                                            }
                                            Some("EOSE") => {
                                                if let Some(count) = group_pages.remove(id) {
                                                    requests.lock().unwrap().completed_group_pages.push(count);
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                if client_write.send(message).await.is_err() { break; }
                            }
                        }
                    }
                });
            }
        });
        Self {
            _upstream: upstream,
            url,
            requests,
            accept,
        }
    }
}

impl Drop for OfflineReplayRelay {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

/// The relay takes events as large as the operated relays do: its NIP-11
/// document names no event size, and a Welcome into the six-sender group's
/// seven post-quantum leaves (#3973) outgrows the size an unknown relay is
/// trusted with, while this fixture serves no ratchet tree by reference.
fn replay_app(
    root: &Path,
    url: &str,
    policy: marmot_app::CursorPersistence,
    clock: &marmot_app::ManualSessionClock,
) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        root,
        url.to_owned(),
        MarmotAppConfig::white_noise()
            .with_deployment(marmot_app::MarmotDeployment {
                relay_event_limits: vec![marmot_app::RelayEventLimit {
                    relay: url.to_owned(),
                    max_event_bytes: 2 * 1024 * 1024,
                }],
                ..marmot_app::MarmotDeployment::white_noise()
            })
            .with_allow_loopback_relay_endpoints(true)
            .with_cursor_persistence(policy),
    )
    .with_session_clock_for_test(clock.clone())
}

async fn offline_plaintext_replay(senders: usize, per_sender: usize, offline: Duration) {
    storage_sqlite::relax_storage_for_test_process();
    let clock = marmot_app::ManualSessionClock::from_system_now();
    let relay = OfflineReplayRelay::start(true).await;
    let roots: Vec<_> = (0..=senders)
        .map(|_| tempfile::tempdir().unwrap())
        .collect();
    let mut runtimes = Vec::with_capacity(senders + 1);
    let mut accounts = Vec::with_capacity(senders + 1);
    for (index, root) in roots.iter().enumerate() {
        // A real wake-collection runtime may have joined a group without ever
        // advancing its durable transport cursor. Its next full app launch
        // must not rely on NIP-77 to recover history older than the live tail.
        let policy = if index == senders {
            marmot_app::CursorPersistence::Frozen
        } else {
            marmot_app::CursorPersistence::Advance
        };
        let runtime = MarmotAppRuntime::new(replay_app(root.path(), &relay.url, policy, &clock));
        let account = create_network_ready_identity(
            &runtime,
            AccountSetupRequest {
                default_relays: vec![endpoint(&relay.url)],
                bootstrap_relays: vec![endpoint(&relay.url)],
                publish_initial_key_package: true,
                ..Default::default()
            },
        )
        .await
        .account
        .account_id_hex;
        accounts.push(account);
        runtimes.push(runtime);
    }
    let group = runtimes[0]
        .create_group(&accounts[0], "offline replay", &accounts[1..], None)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    for index in 1..=senders {
        accept_group_invite_retrying_busy(&runtimes[index], &accounts[index], &group)
            .await
            .unwrap();
    }
    let baseline = "decrypted before going offline";
    let mut initial = runtimes[senders]
        .subscribe_messages(
            &accounts[senders],
            AppMessageQuery {
                group_id_hex: Some(hex::encode(group.as_slice())),
                kinds: Some(vec![MARMOT_APP_EVENT_KIND_CHAT]),
                limit: Some(1),
            },
        )
        .await
        .unwrap();
    runtimes[0]
        .send_message(&accounts[0], &group, baseline.as_bytes().to_vec())
        .await
        .unwrap();
    timeout(Duration::from_secs(30), async {
        loop {
            if let RuntimeMessageUpdate::Message(message) = initial.recv().await.unwrap()
                && message.message.plaintext == baseline
            {
                break;
            }
        }
    })
    .await
    .expect("the receiver decrypts the first message before disconnecting");
    drop(initial);
    let receiver = runtimes.pop().unwrap();
    receiver.shutdown_and_close().await.unwrap();
    drop(receiver);

    let mut expected = BTreeSet::from([baseline.to_owned()]);
    for sender in 0..senders {
        if sender != 0 {
            clock.advance_secs(1);
        }
        for index in 0..per_sender {
            // Preserve the real 100-generation ratchet. A second's outer ids
            // are random, so keep timestamp ties below that tolerance; the
            // regression concerns ordering across the complete replay range.
            if index != 0 && index % 50 == 0 {
                clock.advance_secs(1);
            }
            let plaintext = format!("offline sender {sender} message {index:03}");
            let sent = runtimes[sender]
                .send_message(&accounts[sender], &group, plaintext.as_bytes().to_vec())
                .await
                .unwrap();
            assert!(
                sent.published > 0,
                "every offline message reaches the real relay"
            );
            assert!(expected.insert(plaintext));
        }
    }
    if !offline.is_zero() {
        // Simulate the offline gap on the shared session, app, and transport
        // wall clock (real relay sockets stay local).
        clock.advance_ms(u64::try_from(offline.as_millis()).expect("offline duration fits in u64"));
    }
    let reopen_at = clock.wall_secs();
    {
        let mut requests = relay.requests.lock().unwrap();
        *requests = ReplayRequests {
            next_connection: requests.next_connection,
            ..Default::default()
        };
    }
    let receiver_app = replay_app(
        roots[senders].path(),
        &relay.url,
        marmot_app::CursorPersistence::Advance,
        &clock,
    );
    receiver_app
        .set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    let receiver_account = &accounts[senders];
    let route = receiver_app
        .group(receiver_account, &hex::encode(group.as_slice()))
        .unwrap()
        .unwrap()
        .nostr_routing
        .nostr_group_id_hex;
    let receiver = MarmotAppRuntime::new(receiver_app.clone());
    receiver.reconcile_accounts().await.unwrap();
    let mut subscription = receiver
        .subscribe_messages(
            receiver_account,
            AppMessageQuery {
                group_id_hex: Some(hex::encode(group.as_slice())),
                kinds: Some(vec![MARMOT_APP_EVENT_KIND_CHAT]),
                limit: Some(expected.len()),
            },
        )
        .await
        .unwrap();
    let mut observed: BTreeSet<_> = subscription
        .snapshot
        .iter()
        .map(|message| message.plaintext.clone())
        .collect();
    let complete = timeout(Duration::from_secs(60), async {
        while observed.len() < expected.len() {
            let RuntimeMessageUpdate::Message(message) = subscription
                .recv()
                .await
                .expect("permanent message consumer stays open");
            assert!(
                expected.contains(&message.message.plaintext),
                "only the expected authenticated chat texts are delivered"
            );
            observed.insert(message.message.plaintext);
        }
    })
    .await;
    let stored: BTreeSet<_> = receiver_app
        .messages_with_query(
            receiver_account,
            AppMessageQuery {
                group_id_hex: Some(hex::encode(group.as_slice())),
                kinds: Some(vec![MARMOT_APP_EVENT_KIND_CHAT]),
                limit: Some(expected.len()),
            },
        )
        .unwrap()
        .into_iter()
        .map(|message| message.plaintext)
        .collect();
    if complete.is_err() {
        let evidence = tempfile::Builder::new()
            .prefix("offline600-failure-")
            .tempdir()
            .unwrap()
            .keep();
        let request_evidence = {
            let requests = relay.requests.lock().unwrap();
            json!({
                "filters": requests.filters.iter().map(|r| json!({"connection":r.connection,"filter":r.filter})).collect::<Vec<_>>(),
                "completed_group_pages": requests.completed_group_pages,
                "refused_comparisons": requests.refused_comparisons,
            })
        };
        std::fs::write(
            evidence.join("requests.json"),
            serde_json::to_vec_pretty(&request_evidence).unwrap(),
        )
        .unwrap();
        receiver.shutdown_and_close().await.unwrap();
        for runtime in &runtimes {
            runtime.shutdown_and_close().await.unwrap();
        }
        let kept_roots = roots
            .into_iter()
            .map(|root| root.keep())
            .collect::<Vec<_>>();
        std::fs::write(
            evidence.join("accounts.json"),
            serde_json::to_vec_pretty(&json!({"roots":kept_roots,"receiver_index":senders}))
                .unwrap(),
        )
        .unwrap();
        std::fs::write(
            evidence.join("plaintexts.json"),
            serde_json::to_vec_pretty(
                &json!({"expected":expected,"observed":observed,"stored":stored}),
            )
            .unwrap(),
        )
        .unwrap();
        panic!(
            "permanent consumer saw {} of {} texts; durable projection holds {}; closed evidence={}",
            observed.len(),
            expected.len(),
            stored.len(),
            evidence.display()
        );
    }
    assert_eq!(
        observed, expected,
        "every exact MLS plaintext reaches the permanent consumer"
    );
    assert_eq!(
        stored, expected,
        "all plaintexts remain available after catch-up"
    );
    if !offline.is_zero() {
        timeout(Duration::from_secs(20), async {
            while relay.requests.lock().unwrap().refused_comparisons == 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the recovery owner attempts its separately authorized comparison");
    }
    {
        let requests = relay.requests.lock().unwrap();
        assert!(
            requests.completed_group_pages.contains(&500),
            "the relay actually applied its newest-first 500-event clamp"
        );
        assert!(
            requests
                .filters
                .iter()
                .any(|request| request.filter.get("#h").is_some()
                    && request.filter.get("until").is_some()),
            "group replay issues backward until paging"
        );
        let receiver_connection = requests
            .filters
            .iter()
            .filter(|request| {
                request
                    .filter
                    .get("#p")
                    .and_then(Value::as_array)
                    .is_some_and(|recipients| {
                        recipients
                            .iter()
                            .any(|recipient| recipient.as_str() == Some(receiver_account.as_str()))
                    })
            })
            .map(|request| request.connection)
            .min()
            .expect("the receiver installs its own inbox on a new connection");
        let activation = requests
            .filters
            .iter()
            .find(|request| {
                request.connection == receiver_connection
                    && request
                        .filter
                        .get("#h")
                        .and_then(Value::as_array)
                        .is_some_and(|routes| {
                            routes
                                .iter()
                                .any(|candidate| candidate.as_str() == Some(route.as_str()))
                        })
            })
            .expect("the receiver activates the persisted group route");
        assert!(
            activation.filter.get("since").is_none() && activation.filter.get("until").is_none(),
            "the receiver's first group REQ requests full history, before maintenance or paging"
        );
        if !offline.is_zero() {
            assert!(
                requests.refused_comparisons > 0,
                "the long-gap recovery encountered a relay without NIP-77"
            );
            let max_group_recovery_until = receiver_app
                .audit_log_files()
                .unwrap()
                .into_iter()
                .filter(|file| file.account_ref == *receiver_account)
                .flat_map(|file| {
                    std::fs::read_to_string(&file.path)
                        .unwrap()
                        .lines()
                        .filter_map(|line| {
                            let row: Value = serde_json::from_str(line).ok()?;
                            let event = row.get("event")?;
                            if event.get("type")?.as_str()? == "recovery_runner_fetched"
                                && event.get("route_kind")?.as_str()? == "group"
                            {
                                event.get("owed_until_secs")?.as_u64()
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<_>>()
                })
                .max();
            assert!(
                max_group_recovery_until.is_some_and(|until| until >= reopen_at.saturating_sub(1)),
                "reopened group recovery must leave the full simulated offline interval through {} eligible (max group owed_until_secs={max_group_recovery_until:?})",
                reopen_at.saturating_sub(1)
            );
        }
    }
    receiver.shutdown_and_close().await.unwrap();
    for runtime in runtimes {
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_sender_600_replay() {
    offline_plaintext_replay(1, 600, Duration::ZERO).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "1,600-message catch-up outruns slow queue runners (mdk#2538); runs in simulator-nightly.yml"]
async fn offline_replay_crosses_queue() {
    offline_plaintext_replay(1, 1_600, Duration::ZERO).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_150s_six_sender_replay() {
    offline_plaintext_replay(6, 100, Duration::from_secs(150)).await;
}

/// Waits up to 60 s, White Noise Android's qualification budget, for
/// `account` to receive `plaintext`.
async fn receives(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    account: &str,
    plaintext: &str,
) {
    wait_for_event_within(events, Duration::from_secs(60), |event| {
        matches!(event, MarmotAppEvent::MessageReceived(update)
            if update.account_id_hex == account && update.message.plaintext == plaintext)
    })
    .await;
}

/// mdk#3264: on a relay that publishes no NIP-11 document and refuses NIP-77,
/// the history a live REQ re-reads cannot be proven complete. Creating and
/// locally deleting another group can re-send the healthy group's REQ, and a
/// restart always does; either re-reads its stored messages. That second
/// stays owed, but the healthy group's newer live messages must still
/// arrive: before the fix they waited behind it until recovery broke, about
/// 15 minutes later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_messages_pass_history_a_relay_without_metadata_cannot_prove() {
    storage_sqlite::relax_storage_for_test_process();
    let relay = OfflineReplayRelay::start(false).await;
    let config = || MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let sender_dir = tempfile::tempdir().unwrap();
    let receiver_dir = tempfile::tempdir().unwrap();
    let sender = MarmotAppRuntime::new(MarmotApp::with_relay_and_config(
        sender_dir.path(),
        relay.url.clone(),
        config(),
    ));
    let receiver_app =
        || MarmotApp::with_relay_and_config(receiver_dir.path(), relay.url.clone(), config());
    let receiver = MarmotAppRuntime::new(receiver_app());
    let setup = AccountSetupRequest {
        default_relays: vec![endpoint(&relay.url)],
        bootstrap_relays: vec![endpoint(&relay.url)],
        discovery_relays: vec![endpoint(&relay.url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let alice = create_network_ready_identity(&sender, setup.relay_options_only()).await;
    let bob = create_network_ready_identity(&receiver, setup).await;
    let alice_id = alice.account.account_id_hex;
    let bob_id = bob.account.account_id_hex;
    let mut received = receiver.subscribe();
    let group = sender
        .create_group(&alice_id, "healthy", std::slice::from_ref(&bob_id), None)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    accept_group_invite_retrying_busy(&receiver, &bob_id, &group)
        .await
        .unwrap();
    let send = async |message: &str| {
        sender
            .send_message(&alice_id, &group, message.as_bytes().to_vec())
            .await
            .unwrap();
    };
    send("first").await;
    receives(&mut received, &bob_id, "first").await;

    let deleted = receiver
        .create_group(&bob_id, "deleted", &[], None)
        .await
        .unwrap()
        .operation
        .expect("a group with no other members");
    assert!(
        receiver
            .delete_group_local(&bob_id, &deleted)
            .await
            .unwrap()
    );
    send("after the deletion").await;
    receives(&mut received, &bob_id, "after the deletion").await;

    receiver.shutdown_and_close().await.unwrap();
    drop(receiver);
    let receiver = MarmotAppRuntime::new(receiver_app());
    let mut received = receiver.subscribe();
    receiver.reconcile_accounts().await.unwrap();
    send("after the restart").await;
    receives(&mut received, &bob_id, "after the restart").await;
    sender.shutdown().await;
    receiver.shutdown().await;
}

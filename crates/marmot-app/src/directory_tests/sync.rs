//! The directory sync worker over a real `MarmotApp`, whose block lists and
//! account locks are the app's. The worker's own tests stay with the worker.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nostr::prelude::FinalizeEvent;
use tokio::sync::{mpsc, oneshot};
use transport_nostr::MarmotRelayPlane;

use crate::MarmotApp;
use nostr_directory::DirectorySyncHandle;
use nostr_directory::{DirectorySyncCommand, run_directory_sync_worker};

async fn wait_for_background_rebuild_flag_to_clear(handle: &DirectorySyncHandle) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while handle.rebuild_queued() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker should clear queued rebuild flag after dequeuing the rebuild command");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_clears_background_rebuild_flag_when_dequeuing_command() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let relay_plane =
        MarmotRelayPlane::with_subscription_rebuild_lookback(std::time::Duration::from_secs(30));
    let handle = DirectorySyncHandle::spawn_for_test(app.directory(), relay_plane);

    handle.request_rebuild_for_test();
    wait_for_background_rebuild_flag_to_clear(&handle).await;

    handle.request_rebuild_for_test();
    wait_for_background_rebuild_flag_to_clear(&handle).await;

    handle.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_account_lock_does_not_stall_directory_drain_or_rebuild_completion() {
    use std::time::Duration;
    use transport_nostr::{DirectoryRelayEventRecord, DirectoryRelayPlaneEvent};
    use transport_nostr_peeler::NostrTransportEvent;

    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home().create_account("alice").unwrap();
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let storage = app.account_storage("alice").unwrap();
    let lock = app.block_update_lock("alice").await;
    let guard = lock.lock().await;
    let (commands, command_rx) = mpsc::channel(32);
    let (events, event_rx) = tokio::sync::broadcast::channel(64);
    let worker = tokio::spawn(run_directory_sync_worker(
        app.directory(),
        app.inner.relay_plane.clone(),
        command_rx,
        event_rx,
        Arc::new(AtomicBool::new(false)),
    ));
    let mute = nostr::prelude::EventBuilder::new(nostr::prelude::Kind::MuteList, "")
        .finalize(&keys)
        .unwrap();
    // Fill and exceed the bounded adoption task set while its account is
    // busy. Public records and rebuild responses must still be serviced.
    for _ in 0..40 {
        events
            .send(DirectoryRelayPlaneEvent::Record(
                DirectoryRelayEventRecord {
                    endpoints: vec![],
                    event: NostrTransportEvent::from_nostr_event(&mute).unwrap(),
                },
            ))
            .unwrap();
    }
    let remote = nostr::prelude::Keys::generate();
    let profile = nostr::prelude::EventBuilder::new(
        nostr::prelude::Kind::Metadata,
        r#"{"name":"directory stays live"}"#,
    )
    .finalize(&remote)
    .unwrap();
    events
        .send(DirectoryRelayPlaneEvent::Record(
            DirectoryRelayEventRecord {
                endpoints: vec![],
                event: NostrTransportEvent::from_nostr_event(&profile).unwrap(),
            },
        ))
        .unwrap();
    let (respond, response) = oneshot::channel();
    commands
        .send(DirectorySyncCommand::Rebuild {
            respond: Some(respond),
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), response)
        .await
        .expect("rebuild response must not wait for block reconciliation")
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if app
                .directory()
                .directory_entry_for_test(&remote.public_key().to_hex())
                .unwrap()
                .is_some_and(|entry| entry.profile.is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("blocked adoption must not park the directory event drain");
    commands.send(DirectorySyncCommand::Shutdown).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .unwrap()
        .unwrap();
    drop(guard);
    assert_eq!(
        storage.app_storage().block_list_revision().unwrap(),
        0,
        "queued adoption is cancelled at shutdown"
    );
}

/// Raw relay frames traverse the production SDK, live forwarder, sync worker,
/// and both real directory stores; a second author's profile fences the drain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_directory_forgery_cannot_change_persisted_metadata() {
    use crate::MarmotAppConfig;
    use cgka_traits::TransportEndpoint;
    use futures::{SinkExt, StreamExt};
    use nostr::prelude::{Event, EventBuilder, Keys, Kind, Tag, Timestamp};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use tokio_tungstenite::{accept_async, tungstenite::Message};
    use transport_nostr::{DirectorySyncBatch, DirectorySyncPlan};

    let temp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let endpoint = TransportEndpoint(url.clone());
    let app = MarmotApp::with_relay_and_config(
        temp.path(),
        url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    app.account_home().create_account("alice").unwrap();
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let author = keys.public_key().to_hex();
    let fence_keys = Keys::generate();
    let fence_author = fence_keys.public_key().to_hex();
    let first_follow = Keys::generate().public_key().to_hex();
    let second_follow = Keys::generate().public_key().to_hex();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 30;
    let records = |stamp, newer| {
        [
            (
                0,
                vec![],
                if newer {
                    r#"{"name":"newer"}"#
                } else {
                    r#"{"name":"original"}"#
                },
            ),
            (
                3,
                vec![
                    Tag::parse(["p", if newer { &second_follow } else { &first_follow }]).unwrap(),
                ],
                "",
            ),
            (
                10002,
                vec![
                    Tag::parse([
                        "r",
                        if newer {
                            "wss://newer.example"
                        } else {
                            "wss://original.example"
                        },
                    ])
                    .unwrap(),
                ],
                "",
            ),
            (
                10050,
                vec![
                    Tag::parse([
                        "relay",
                        if newer {
                            "wss://newer-inbox.example"
                        } else {
                            "wss://original-inbox.example"
                        },
                    ])
                    .unwrap(),
                ],
                "",
            ),
        ]
        .into_iter()
        .map(|(kind, tags, content)| {
            EventBuilder::new(Kind::from(kind), content)
                .tags(tags)
                .custom_created_at(Timestamp::from_secs(stamp))
                .finalize(&keys)
                .unwrap()
        })
        .collect::<Vec<Event>>()
    };
    let initial = records(stamp, false);
    let newer = records(stamp + 1, true);
    let deleted_event_id = "aa".repeat(32);
    let deletion = EventBuilder::new(Kind::from(5), "")
        .tags([
            Tag::parse(["e", &deleted_event_id]).unwrap(),
            Tag::parse(["k", "30443"]).unwrap(),
        ])
        .custom_created_at(Timestamp::from_secs(stamp + 4))
        .finalize(&keys)
        .unwrap();
    let (send_frames, mut frames) = mpsc::channel::<Vec<Event>>(4);
    let (ready, registered) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = accept_async(stream).await.unwrap();
        let mut regular_subscription = None;
        let mut deletion_subscription = None;
        while regular_subscription.is_none() || deletion_subscription.is_none() {
            let message = socket.next().await.unwrap().unwrap();
            let Message::Text(text) = message else {
                continue;
            };
            let request: serde_json::Value = serde_json::from_str(&text).unwrap();
            if request[0] == "REQ" {
                let subscription = request[1].as_str().unwrap().to_owned();
                let is_deletion = request[2]["kinds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|kind| kind.as_u64() == Some(5));
                if is_deletion {
                    assert_eq!(request[2]["#k"], serde_json::json!(["30443"]));
                    deletion_subscription = Some(subscription.clone());
                } else {
                    regular_subscription = Some(subscription.clone());
                }
                socket
                    .send(Message::Text(
                        serde_json::json!(["EOSE", subscription]).to_string().into(),
                    ))
                    .await
                    .unwrap();
            }
        }
        let regular_subscription = regular_subscription.unwrap();
        let deletion_subscription = deletion_subscription.unwrap();
        ready.send(()).unwrap();
        while let Some(batch) = frames.recv().await {
            for event in batch {
                let subscription = if event.kind == Kind::from(5) {
                    &deletion_subscription
                } else {
                    &regular_subscription
                };
                socket
                    .send(Message::Text(
                        serde_json::json!(["EVENT", subscription, event])
                            .to_string()
                            .into(),
                    ))
                    .await
                    .unwrap();
            }
        }
    });
    let (commands, command_rx) = mpsc::channel(8);
    let worker = tokio::spawn(run_directory_sync_worker(
        app.directory(),
        app.inner.relay_plane.clone(),
        command_rx,
        app.inner.relay_plane.subscribe_directory_events(),
        Arc::new(AtomicBool::new(false)),
    ));
    app.inner
        .relay_plane
        .sync_directory_user_subscriptions(
            DirectorySyncPlan {
                endpoints: vec![endpoint],
                watched_user_count: 2,
                batches: vec![
                    DirectorySyncBatch {
                        subscription_id: "directory_identity_regression".into(),
                        authors: vec![author.clone(), fence_author.clone()],
                        kinds: vec![0, 3, 10002, 10050],
                        reference: None,
                        since: None,
                    },
                    DirectorySyncBatch {
                        subscription_id: "directory_identity_deletions".into(),
                        authors: vec![author.clone(), fence_author.clone()],
                        kinds: vec![5],
                        reference: Some(('k', 30443.to_string())),
                        since: None,
                    },
                ],
            },
            false,
        )
        .await
        .unwrap();
    timeout(Duration::from_secs(5), registered)
        .await
        .unwrap()
        .unwrap();
    let mut baseline = None;
    for phase in 0..3 {
        let mut batch = if phase == 0 {
            initial.clone()
        } else if phase == 2 {
            newer.clone()
        } else {
            let mut batch = initial.clone(); // Legitimate within-window duplicates.
            for (old, valid) in initial.iter().zip(&newer) {
                let mut tampered = valid.clone();
                tampered.id = old.id;
                tampered.sig = old.sig;
                assert!(!tampered.verify_id());
                assert!(tampered.verify_signature());
                batch.push(tampered);
                let mut invalid_signature = valid.clone();
                invalid_signature.sig = nostr::event::Signature::from_byte_array([0; 64]);
                batch.push(invalid_signature);
            }
            batch
        };
        batch.push(
            EventBuilder::new(Kind::Metadata, format!(r#"{{"name":"fence-{phase}"}}"#))
                .custom_created_at(Timestamp::from_secs(stamp + phase + 2))
                .finalize(&fence_keys)
                .unwrap(),
        );
        send_frames.send(batch).await.unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                if app
                    .directory()
                    .directory_entry_for_account_id(&fence_author)
                    .unwrap()
                    .and_then(|entry| entry.profile)
                    .and_then(|profile| profile.name)
                    .as_deref()
                    == Some(format!("fence-{phase}").as_str())
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a later authenticated record must reach persistent storage");
        let entry = app
            .directory()
            .directory_entry_for_account_id(&author)
            .unwrap()
            .unwrap();
        let changed = phase == 2;
        assert_eq!(
            entry.profile.as_ref().unwrap().name.as_deref(),
            Some(if changed { "newer" } else { "original" })
        );
        assert_eq!(
            entry.follows,
            vec![if changed {
                second_follow.clone()
            } else {
                first_follow.clone()
            }]
        );
        assert_eq!(
            entry.relay_lists.nip65.relays,
            vec![if changed {
                "wss://newer.example"
            } else {
                "wss://original.example"
            }]
        );
        assert_eq!(
            entry.relay_lists.inbox.relays,
            vec![if changed {
                "wss://newer-inbox.example"
            } else {
                "wss://original-inbox.example"
            }]
        );
        assert_eq!(
            app.directory_caches().unwrap()[0]
                .entry(&author)
                .unwrap()
                .unwrap(),
            entry
        );
        let snapshot = (
            app.directory_caches().unwrap()[0].entry(&author).unwrap(),
            app.shared_storage()
                .unwrap()
                .public_directory_user(&author)
                .unwrap(),
        );
        if phase == 0 {
            baseline = Some(snapshot);
        } else if phase == 1 {
            assert_eq!(
                Some(snapshot),
                baseline,
                "forgeries must leave both stored rows unchanged"
            );
        }
    }
    send_frames.send(vec![deletion]).await.unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            let barriers = app
                .shared_storage()
                .unwrap()
                .public_key_package_barriers(&author)
                .unwrap();
            if barriers.iter().any(|barrier| {
                barrier.deleted_event_id.as_deref() == Some(deleted_event_id.as_str())
            }) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a live deletion must reach the shared availability barriers");

    let revision_before = app
        .shared_storage()
        .unwrap()
        .key_package_evidence_revision(&author)
        .unwrap();
    let barrier_count = app
        .shared_storage()
        .unwrap()
        .public_key_package_barriers(&author)
        .unwrap()
        .len();
    let unrelated = EventBuilder::new(Kind::from(5), "")
        .tags([Tag::parse(["e", "bb".repeat(32).as_str()]).unwrap()])
        .custom_created_at(Timestamp::from_secs(stamp + 5))
        .finalize(&keys)
        .unwrap();
    let fence = EventBuilder::new(Kind::Metadata, r#"{"name":"after-unrelated"}"#)
        .custom_created_at(Timestamp::from_secs(stamp + 6))
        .finalize(&fence_keys)
        .unwrap();
    send_frames.send(vec![unrelated, fence]).await.unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if app
                .directory()
                .directory_entry_for_account_id(&fence_author)
                .unwrap()
                .and_then(|entry| entry.profile)
                .and_then(|profile| profile.name)
                .as_deref()
                == Some("after-unrelated")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the unrelated deletion must drain");
    let shared = app.shared_storage().unwrap();
    assert_eq!(
        shared.key_package_evidence_revision(&author).unwrap(),
        revision_before
    );
    assert_eq!(
        shared.public_key_package_barriers(&author).unwrap().len(),
        barrier_count
    );

    let expected = app
        .directory()
        .directory_entry_for_account_id(&author)
        .unwrap()
        .unwrap();
    commands.send(DirectorySyncCommand::Shutdown).await.unwrap();
    timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap();
    app.inner.relay_plane.shutdown().await;
    app.close_storage().unwrap();
    server.abort();
    let _ = server.await;
    let reopened = MarmotApp::with_relays(temp.path(), vec![]);
    assert_eq!(
        reopened
            .directory()
            .directory_entry_for_account_id(&author)
            .unwrap(),
        Some(expected)
    );
    reopened.close_storage().unwrap();
}

async fn wait_for_profile_name(
    app: &MarmotApp,
    profile_updates: &mut tokio::sync::broadcast::Receiver<String>,
    account_id: &str,
    expected: &str,
    wait: std::time::Duration,
) {
    tokio::time::timeout(wait, async {
        loop {
            if app
                .directory()
                .directory_entry_for_account_id(account_id)
                .unwrap()
                .and_then(|entry| entry.profile)
                .and_then(|profile| profile.name)
                .as_deref()
                == Some(expected)
            {
                break;
            }
            match profile_updates.recv().await {
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("profile update channel closed before reaching {expected}")
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for profile name {expected}"));
}

struct MockDirectoryRelay {
    url: String,
    live_directory_reqs: Arc<std::sync::atomic::AtomicUsize>,
    finite_kind0_reqs: Arc<std::sync::atomic::AtomicUsize>,
    initial_subscribed_rx: oneshot::Receiver<()>,
    server: tokio::task::JoinHandle<()>,
}

async fn spawn_mock_directory_relay(
    finite_kind0_authors: Vec<String>,
    finite_kind0_events: Vec<serde_json::Value>,
    fail_first_finite_attempts: usize,
) -> MockDirectoryRelay {
    use futures::{SinkExt, StreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let live_directory_reqs = Arc::new(AtomicUsize::new(0));
    let finite_kind0_reqs = Arc::new(AtomicUsize::new(0));
    let server_live_reqs = live_directory_reqs.clone();
    let server_finite_reqs = finite_kind0_reqs.clone();
    let (initial_subscribed_tx, initial_subscribed_rx) = oneshot::channel();
    let initial_tx = Arc::new(std::sync::Mutex::new(Some(initial_subscribed_tx)));

    let server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let server_live_reqs = server_live_reqs.clone();
            let server_finite_reqs = server_finite_reqs.clone();
            let finite_kind0_authors = finite_kind0_authors.clone();
            let finite_kind0_events = finite_kind0_events.clone();
            let initial_tx = initial_tx.clone();
            connections.spawn(async move {
                let Ok(mut socket) = accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(message)) = socket.next().await {
                    let Message::Text(text) = message else {
                        continue;
                    };
                    let request: serde_json::Value = serde_json::from_str(&text).unwrap();
                    if request[0] == "REQ" {
                        let subscription = request[1].as_str().unwrap().to_owned();
                        let is_finite_kind0 = !subscription.starts_with("directory_")
                            && request
                                .as_array()
                                .into_iter()
                                .flatten()
                                .skip(2)
                                .any(|filter| {
                                    let has_kind_0 =
                                        filter["kinds"].as_array().is_some_and(|kinds| {
                                            kinds.iter().any(|k| k.as_u64() == Some(0))
                                        });
                                    let has_target_author =
                                        filter["authors"].as_array().is_some_and(|authors| {
                                            authors.iter().any(|a| {
                                                a.as_str().is_some_and(|hex| {
                                                    finite_kind0_authors.iter().any(|t| t == hex)
                                                })
                                            })
                                        });
                                    has_kind_0 && has_target_author
                                });
                        if is_finite_kind0 {
                            let attempt = server_finite_reqs.fetch_add(1, Ordering::SeqCst) + 1;
                            if attempt <= fail_first_finite_attempts {
                                return;
                            }
                            for event_json in &finite_kind0_events {
                                if socket
                                    .send(Message::Text(
                                        serde_json::json!(["EVENT", subscription, event_json])
                                            .to_string()
                                            .into(),
                                    ))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                        if socket
                            .send(Message::Text(
                                serde_json::json!(["EOSE", subscription]).to_string().into(),
                            ))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        if subscription.starts_with("directory_") {
                            let count = server_live_reqs.fetch_add(1, Ordering::SeqCst) + 1;
                            if count >= 4
                                && let Some(tx) = initial_tx.lock().unwrap().take()
                            {
                                let _ = tx.send(());
                            }
                        }
                    }
                }
            });
        }
    });

    MockDirectoryRelay {
        url,
        live_directory_reqs,
        finite_kind0_reqs,
        initial_subscribed_rx,
        server,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_directory_lag_burst_converges_without_force_rebuild_storm() {
    use crate::MarmotAppConfig;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Timestamp};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::time::timeout;
    use transport_nostr::{DirectoryRelayEventRecord, DirectoryRelayPlaneEvent};
    use transport_nostr_peeler::NostrTransportEvent;

    let temp = tempfile::tempdir().unwrap();
    let burst_keys = Keys::generate();
    let burst_author = burst_keys.public_key().to_hex();
    let missed_keys = Keys::generate();
    let missed_author = missed_keys.public_key().to_hex();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 120;
    let missed_profile =
        EventBuilder::new(Kind::Metadata, r#"{"name":"recovered-via-finite-fetch"}"#)
            .custom_created_at(Timestamp::from_secs(stamp))
            .finalize(&missed_keys)
            .unwrap();
    let relay = spawn_mock_directory_relay(
        vec![missed_author.clone()],
        vec![serde_json::to_value(&missed_profile).unwrap()],
        0,
    )
    .await;

    let app = MarmotApp::with_relay_and_config(
        temp.path(),
        relay.url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    app.account_home().create_account("alice").unwrap();
    for author in [&burst_author, &missed_author] {
        app.directory()
            .remember_directory_user_with_reason_for_test(author, "message")
            .unwrap();
    }
    let mut profile_updates = app.inner.presentation_signals.profile_updates.subscribe();

    let (commands, command_rx) = mpsc::channel(32);
    // Deliberately narrow broadcast capacity so a burst overflows into Lagged.
    let (events, event_rx) = tokio::sync::broadcast::channel(16);
    let worker = tokio::spawn(run_directory_sync_worker(
        app.directory(),
        app.inner.relay_plane.clone(),
        command_rx,
        event_rx,
        Arc::new(AtomicBool::new(false)),
    ));

    // Initial rebuild establishes 4 live subscriptions: local, users, local-deletions, users-deletions.
    let (respond, response) = oneshot::channel();
    commands
        .send(DirectorySyncCommand::Rebuild {
            respond: Some(respond),
        })
        .await
        .unwrap();
    timeout(Duration::from_secs(5), response)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), relay.initial_subscribed_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(relay.live_directory_reqs.load(Ordering::SeqCst), 4);
    assert_eq!(relay.finite_kind0_reqs.load(Ordering::SeqCst), 0);

    // Burst far more events than the 16-slot channel capacity plus repeated
    // RecoveryRequired notices, ending with a final fence profile.
    // `missed_author`'s profile stays solely on the relay to prove finite
    // backed-off recovery retrieves missed records without tearing down live subs.
    for index in 0..80_u64 {
        if index % 16 == 0 {
            let _ = events.send(DirectoryRelayPlaneEvent::RecoveryRequired);
        }
        let name = if index == 79 {
            "converged".to_owned()
        } else {
            format!("burst-{index}")
        };
        let profile = EventBuilder::new(Kind::Metadata, format!(r#"{{"name":"{name}"}}"#))
            .custom_created_at(Timestamp::from_secs(stamp + index))
            .finalize(&burst_keys)
            .unwrap();
        let _ = events.send(DirectoryRelayPlaneEvent::Record(
            DirectoryRelayEventRecord {
                endpoints: vec![],
                event: NostrTransportEvent::from_nostr_event(&profile).unwrap(),
            },
        ));
    }

    wait_for_profile_name(
        &app,
        &mut profile_updates,
        &burst_author,
        "converged",
        Duration::from_secs(5),
    )
    .await;
    wait_for_profile_name(
        &app,
        &mut profile_updates,
        &missed_author,
        "recovered-via-finite-fetch",
        Duration::from_secs(10),
    )
    .await;

    assert_eq!(
        relay.live_directory_reqs.load(Ordering::SeqCst),
        4,
        "lag recovery must not issue force_rebuild live directory REQ frames"
    );
    assert_eq!(
        relay.finite_kind0_reqs.load(Ordering::SeqCst),
        1,
        "lag/recovery burst must coalesce into one bounded finite fetch pass"
    );

    commands.send(DirectorySyncCommand::Shutdown).await.unwrap();
    timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap();
    app.inner.relay_plane.shutdown().await;
    app.close_storage().unwrap();
    relay.server.abort();
    let _ = relay.server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_directory_lag_recovery_preserves_multi_relay_author_coverage() {
    use crate::MarmotAppConfig;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Timestamp};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::time::timeout;
    use transport_nostr::DirectoryRelayPlaneEvent;

    let temp = tempfile::tempdir().unwrap();
    let author_a_keys = Keys::generate();
    let author_a = author_a_keys.public_key().to_hex();
    let author_b_keys = Keys::generate();
    let author_b = author_b_keys.public_key().to_hex();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 120;

    let a_newest = EventBuilder::new(Kind::Metadata, r#"{"name":"a-newest"}"#)
        .custom_created_at(Timestamp::from_secs(stamp + 20))
        .finalize(&author_a_keys)
        .unwrap();
    let a_middle = EventBuilder::new(Kind::Metadata, r#"{"name":"a-middle"}"#)
        .custom_created_at(Timestamp::from_secs(stamp + 10))
        .finalize(&author_a_keys)
        .unwrap();
    let b_older = EventBuilder::new(Kind::Metadata, r#"{"name":"b-older"}"#)
        .custom_created_at(Timestamp::from_secs(stamp))
        .finalize(&author_b_keys)
        .unwrap();

    // Relay 1 serves author_a (newest) + author_b (older); relay 2 serves only a
    // distinct middle version for author_a. Cross-relay limit truncation at 2
    // would select [a-newest, a-middle] and drop b-older completely.
    let relay_1 = spawn_mock_directory_relay(
        vec![author_a.clone(), author_b.clone()],
        vec![
            serde_json::to_value(&a_newest).unwrap(),
            serde_json::to_value(&b_older).unwrap(),
        ],
        0,
    )
    .await;
    let relay_2 = spawn_mock_directory_relay(
        vec![author_a.clone(), author_b.clone()],
        vec![serde_json::to_value(&a_middle).unwrap()],
        0,
    )
    .await;

    let app = MarmotApp::with_relays_and_config(
        temp.path(),
        vec![relay_1.url.clone(), relay_2.url.clone()],
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    app.account_home().create_account("alice").unwrap();
    for author in [&author_a, &author_b] {
        app.directory()
            .remember_directory_user_with_reason_for_test(author, "message")
            .unwrap();
    }
    let mut profile_updates = app.inner.presentation_signals.profile_updates.subscribe();

    let (commands, command_rx) = mpsc::channel(32);
    let (events, event_rx) = tokio::sync::broadcast::channel(16);
    let worker = tokio::spawn(run_directory_sync_worker(
        app.directory(),
        app.inner.relay_plane.clone(),
        command_rx,
        event_rx,
        Arc::new(AtomicBool::new(false)),
    ));

    let (respond, response) = oneshot::channel();
    commands
        .send(DirectorySyncCommand::Rebuild {
            respond: Some(respond),
        })
        .await
        .unwrap();
    timeout(Duration::from_secs(5), response)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), relay_1.initial_subscribed_rx)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), relay_2.initial_subscribed_rx)
        .await
        .unwrap()
        .unwrap();

    events
        .send(DirectoryRelayPlaneEvent::RecoveryRequired)
        .unwrap();

    wait_for_profile_name(
        &app,
        &mut profile_updates,
        &author_a,
        "a-newest",
        Duration::from_secs(10),
    )
    .await;
    wait_for_profile_name(
        &app,
        &mut profile_updates,
        &author_b,
        "b-older",
        Duration::from_secs(10),
    )
    .await;

    commands.send(DirectorySyncCommand::Shutdown).await.unwrap();
    timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap();
    app.inner.relay_plane.shutdown().await;
    app.close_storage().unwrap();
    relay_1.server.abort();
    relay_2.server.abort();
    let _ = relay_1.server.await;
    let _ = relay_2.server.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_directory_lag_recovery_retries_without_second_lag_notice() {
    use crate::MarmotAppConfig;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Timestamp};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::time::timeout;
    use transport_nostr::DirectoryRelayPlaneEvent;

    let temp = tempfile::tempdir().unwrap();
    let missed_keys = Keys::generate();
    let missed_author = missed_keys.public_key().to_hex();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 120;
    let missed_profile = EventBuilder::new(Kind::Metadata, r#"{"name":"recovered-after-retry"}"#)
        .custom_created_at(Timestamp::from_secs(stamp))
        .finalize(&missed_keys)
        .unwrap();

    // Fail attempt 1 by dropping the socket before EOSE, then succeed on attempt 2.
    let relay = spawn_mock_directory_relay(
        vec![missed_author.clone()],
        vec![serde_json::to_value(&missed_profile).unwrap()],
        1,
    )
    .await;

    let app = MarmotApp::with_relay_and_config(
        temp.path(),
        relay.url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    app.account_home().create_account("alice").unwrap();
    app.directory()
        .remember_directory_user_with_reason_for_test(&missed_author, "message")
        .unwrap();
    let mut profile_updates = app.inner.presentation_signals.profile_updates.subscribe();

    let (commands, command_rx) = mpsc::channel(32);
    let (events, event_rx) = tokio::sync::broadcast::channel(16);
    let worker = tokio::spawn(run_directory_sync_worker(
        app.directory(),
        app.inner.relay_plane.clone(),
        command_rx,
        event_rx,
        Arc::new(AtomicBool::new(false)),
    ));

    let (respond, response) = oneshot::channel();
    commands
        .send(DirectorySyncCommand::Rebuild {
            respond: Some(respond),
        })
        .await
        .unwrap();
    timeout(Duration::from_secs(5), response)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), relay.initial_subscribed_rx)
        .await
        .unwrap()
        .unwrap();

    // Send exactly ONE RecoveryRequired notice: backoff fires attempt 1 (2s),
    // fails, and automatically retries attempt 2 (+4s = ~6s total).
    events
        .send(DirectoryRelayPlaneEvent::RecoveryRequired)
        .unwrap();

    wait_for_profile_name(
        &app,
        &mut profile_updates,
        &missed_author,
        "recovered-after-retry",
        Duration::from_secs(15),
    )
    .await;

    assert_eq!(relay.finite_kind0_reqs.load(Ordering::SeqCst), 2);
    assert_eq!(relay.live_directory_reqs.load(Ordering::SeqCst), 4);

    commands.send(DirectorySyncCommand::Shutdown).await.unwrap();
    timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap();
    app.inner.relay_plane.shutdown().await;
    app.close_storage().unwrap();
    relay.server.abort();
    let _ = relay.server.await;
}

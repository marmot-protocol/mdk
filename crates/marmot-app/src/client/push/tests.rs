#![expect(
    deprecated,
    reason = "reads a relay's stored events with nostr-sdk's deprecated `fetch_events`"
)]
use crate::*;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures::future::BoxFuture;
use nostr_sdk::local_relay::{RateLimit, WritePolicy, WritePolicyResult};
use nostr_sdk::prelude::{Client, Event, Filter, Keys, Kind, MachineReadablePrefix};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[derive(Clone, Copy)]
enum PushRelay {
    LiveSubscriptions,
    StoppedSubscriptions,
    MixedEndpoints,
    RejectFirstChunk,
}

#[derive(Clone, Debug, Default)]
struct RejectFirstPush(Arc<OnceLock<Event>>);

impl WritePolicy for RejectFirstPush {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _: &'a std::net::SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            if event.kind == Kind::GiftWrap {
                let first = self.0.get_or_init(|| event.clone());
                if first.id == event.id {
                    return WritePolicyResult::reject(
                        MachineReadablePrefix::Blocked,
                        "injected push rejection",
                    );
                }
            }
            WritePolicyResult::Accept
        })
    }
}

fn push_group<'a>(
    url: &'a str,
    name: &'a str,
) -> impl Future<Output = (tempfile::TempDir, MarmotApp, AppClient, GroupId, String)> + 'a {
    crate::client::boxed(|| async move {
        let home = tempfile::tempdir().unwrap();
        let alice = AccountHome::open(home.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relays_and_config(
            home.path(),
            vec![url.to_owned()],
            MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group(name, &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        (home, app, client, group, alice.account_id_hex)
    })
}

fn wait_for_push_relay(client: &AppClient) -> impl Future<Output = ()> + '_ {
    crate::client::boxed(|| async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while client.relay_plane.relay_health().await.connected != 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "the test dials local relays directly"
)]
async fn push_batch_case(tokens: usize, mode: PushRelay, repeats: usize) {
    let rejection = RejectFirstPush::default();
    let builder = crate::tests::limited_relay::app_relay_builder().rate_limit(RateLimit {
        notes_per_minute: 10_000,
        ..Default::default()
    });
    let builder = match mode {
        PushRelay::RejectFirstChunk => builder.write_policy(rejection.clone()),
        _ => builder,
    };
    let relay = builder.build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    // Accept TCP but never finish a WebSocket handshake.
    let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_url = format!("ws://{}", stalled.local_addr().unwrap());
    let (_home, app, client, group, _) = push_group(&url, "push batch").await;
    let group_hex = hex::encode(group.as_slice());
    let server = Keys::generate();
    let mut expected = std::collections::BTreeSet::new();
    for index in 0..tokens {
        let mut encrypted_token = vec![0; notifications::PUSH_ENCRYPTED_TOKEN_LEN];
        encrypted_token[..8].copy_from_slice(&(index as u64).to_be_bytes());
        expected.insert(encrypted_token.clone());
        app.upsert_group_push_token(
            "alice",
            &GroupPushTokenRecord {
                group_id_hex: group_hex.clone(),
                member_id_hex: format!("{index:064x}"),
                leaf_index: index as u32 + 1,
                platform: PushPlatform::Fcm,
                token_fingerprint: format!("token-{index}"),
                server_pubkey_hex: server.public_key().to_hex(),
                relay_hint: Some(
                    if matches!(mode, PushRelay::MixedEndpoints) && index % 2 == 0 {
                        stalled_url.clone()
                    } else {
                        url.clone()
                    },
                ),
                encrypted_token,
                owner_ts: 1,
                owner_sig: String::new(),
                updated_at_ms: 1,
            },
        )
        .unwrap();
    }
    wait_for_push_relay(&client).await;
    if matches!(mode, PushRelay::StoppedSubscriptions) {
        client.relay_plane.shutdown().await;
    }
    let reader = Client::builder().build();
    reader.add_relay(&url).await.unwrap();
    reader.connect().await;
    // Synthetic members hold no leaf, so drive the delivery layer directly;
    // selection against the live roster is `tests::push_v2`'s.
    let stored_tokens = app.group_push_tokens("alice", &group_hex).unwrap();
    let mut known = std::collections::HashSet::new();
    let mut contents = std::collections::HashSet::new();
    for _ in 0..repeats {
        let deadline = if matches!(mode, PushRelay::MixedEndpoints) {
            3
        } else {
            30
        };
        let result = tokio::time::timeout(
            Duration::from_secs(deadline),
            client
                .trigger_publisher()
                .publish_notification_trigger_tokens(stored_tokens.clone()),
        )
        .await
        .expect("notification publication exceeded its deadline");
        let mut expected = expected.clone();
        let mut expected_chunks = tokens.div_ceil(18);
        if matches!(mode, PushRelay::RejectFirstChunk) {
            let error = result.expect_err("the rejected chunk must be reported");
            let AppError::Transport(cgka_traits::TransportAdapterError::PublishEndpoints(failure)) =
                error
            else {
                panic!("expected a relay refusal, got {error:?}");
            };
            assert_eq!(failure.endpoint_failures.len(), 1);
            let refusal = &failure.endpoint_failures[0];
            assert_eq!(
                refusal.endpoint.as_str().trim_end_matches('/'),
                url.trim_end_matches('/')
            );
            assert_eq!(
                refusal.kind,
                cgka_traits::TransportEndpointFailureKind::TerminalRejected
            );
            assert_eq!(
                refusal.rejection_category,
                Some(cgka_traits::TransportEndpointRejectionCategory::Blocked)
            );
            let rejected = rejection.0.get().unwrap();
            let gift = nostr::nips::nip59::extract_rumor(&server, rejected).unwrap();
            let content = BASE64_STANDARD.decode(gift.rumor.content).unwrap();
            let (real, _) =
                content.split_at(content.len() - notifications::PUSH_ENCRYPTED_TOKEN_LEN);
            for token in real
                .as_chunks::<{ notifications::PUSH_ENCRYPTED_TOKEN_LEN }>()
                .0
            {
                assert!(expected.remove(token.as_slice()));
            }
            expected_chunks -= 1;
        } else {
            result.unwrap();
        }
        let events = reader
            .fetch_events(nostr_sdk::prelude::ReqTarget::single(
                &url,
                [Filter::new()
                    .kind(Kind::GiftWrap)
                    .pubkey(server.public_key())],
            ))
            .timeout(Duration::from_secs(5))
            .await
            .unwrap();
        let mut actual = std::collections::BTreeSet::new();
        let mut chunks = 0;
        for event in events {
            if !known.insert(event.id) {
                continue;
            }
            chunks += 1;
            assert!(serde_json::to_vec(&event).unwrap().len() <= 65_536);
            let gift = nostr::nips::nip59::extract_rumor(&server, &event).unwrap();
            assert_eq!(gift.rumor.kind, Kind::Custom(446));
            let content = BASE64_STANDARD.decode(&gift.rumor.content).unwrap();
            assert_eq!(content.len() % notifications::PUSH_ENCRYPTED_TOKEN_LEN, 0);
            assert!(content.len() <= 19 * notifications::PUSH_ENCRYPTED_TOKEN_LEN);
            assert!(
                contents.insert(Sha256::digest(&content)),
                "trigger content repeats, so content-hash dedup would drop it"
            );
            // Each wrap carries its real tokens and then one padding chunk.
            let (real, padding) =
                content.split_at(content.len() - notifications::PUSH_ENCRYPTED_TOKEN_LEN);
            assert!(
                !expected.contains(padding),
                "padding must not be a real token"
            );
            for token in real
                .as_chunks::<{ notifications::PUSH_ENCRYPTED_TOKEN_LEN }>()
                .0
            {
                assert!(actual.insert(token.to_vec()), "recipient appears twice");
            }
        }
        assert_eq!(
            chunks, expected_chunks,
            "all non-rejected chunks are drained"
        );
        assert_eq!(
            actual, expected,
            "every accepted recipient appears exactly once"
        );
    }
    reader.shutdown().await;
    client.relay_plane.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_batch_delivery() {
    for tokens in [0, 18, 19, 128] {
        push_batch_case(tokens, PushRelay::LiveSubscriptions, 1).await;
    }
    push_batch_case(128, PushRelay::StoppedSubscriptions, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_repeat_triggers_differ() {
    for tokens in [1, 19] {
        push_batch_case(tokens, PushRelay::LiveSubscriptions, 2).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_batch_ignores_slow_hint() {
    push_batch_case(128, PushRelay::MixedEndpoints, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_drains_after_rejection() {
    push_batch_case(128, PushRelay::RejectFirstChunk, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_trigger_wakes_each_sibling_device_once() {
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let (_home, app, client, group, _) = push_group(&url, "siblings").await;
    let alice = app.account_home().account("alice").unwrap().account_id_hex;
    let bob = "bb".repeat(32);
    let server = Keys::generate();
    // (member, leaf, device token, owner_ts, expected in the trigger)
    let records = [
        (&bob, 1, "phone", 1, false),
        (&bob, 2, "tablet", 1, true),
        (&bob, 4, "phone", 2, true),
        (&alice, 0, "alice-phone", 1, false),
        (&alice, 3, "alice-tablet", 1, false),
    ];
    let mut expected = std::collections::BTreeSet::new();
    let mut excluded = std::collections::BTreeSet::new();
    for (member, leaf_index, device_token, owner_ts, sent) in records {
        let mut encrypted_token = vec![0; notifications::PUSH_ENCRYPTED_TOKEN_LEN];
        encrypted_token[0] = u8::from(member == &alice);
        encrypted_token[1] = leaf_index as u8;
        if sent {
            expected.insert(encrypted_token.clone());
        } else {
            excluded.insert(encrypted_token.clone());
        }
        app.upsert_group_push_token(
            "alice",
            &GroupPushTokenRecord {
                group_id_hex: hex::encode(group.as_slice()),
                member_id_hex: member.clone(),
                leaf_index,
                platform: PushPlatform::Apns,
                token_fingerprint: notifications::push_token_fingerprint(
                    group.as_slice(),
                    member,
                    PushPlatform::Apns,
                    device_token.as_bytes(),
                )
                .unwrap(),
                server_pubkey_hex: server.public_key().to_hex(),
                relay_hint: Some(url.clone()),
                encrypted_token,
                owner_ts,
                owner_sig: String::new(),
                updated_at_ms: owner_ts,
            },
        )
        .unwrap();
    }
    wait_for_push_relay(&client).await;
    // Bob's devices hold no leaf here, so drive the delivery layer directly.
    let stored_tokens = app
        .group_push_tokens("alice", &hex::encode(group.as_slice()))
        .unwrap();
    client
        .trigger_publisher()
        .publish_notification_trigger_tokens(stored_tokens)
        .await
        .unwrap();
    let sent = woken_tokens(&url, &server).await;
    for token in &expected {
        let copies = sent.iter().filter(|chunk| *chunk == token).count();
        assert_eq!(copies, 1, "each distinct sibling device is woken once");
    }
    assert!(
        !sent.iter().any(|chunk| excluded.contains(chunk)),
        "a superseded same-token leaf and the sender's own leaves are not woken"
    );
    client.relay_plane.shutdown().await;
}

/// The device tokens of every trigger `server` got through the relay at `url`.
async fn woken_tokens(url: &str, server: &Keys) -> Vec<Vec<u8>> {
    let reader = crate::network_proxy::nostr_builder().build();
    reader.add_relay(url).await.unwrap();
    reader.connect().await;
    let events = reader
        .fetch_events(nostr_sdk::prelude::ReqTarget::single(
            url,
            [Filter::new()
                .kind(Kind::GiftWrap)
                .pubkey(server.public_key())],
        ))
        .timeout(Duration::from_secs(5))
        .await
        .unwrap();
    reader.shutdown().await;
    let mut woken = Vec::new();
    for event in events {
        let gift = nostr::nips::nip59::extract_rumor(server, &event).unwrap();
        let content = BASE64_STANDARD.decode(&gift.rumor.content).unwrap();
        woken.extend(
            content
                .as_chunks::<{ notifications::PUSH_ENCRYPTED_TOKEN_LEN }>()
                .0
                .iter()
                .map(|chunk| chunk.to_vec()),
        );
    }
    woken
}

/// mdk#4827: a wake that has not started takes the devices of the next one of
/// its group, so a worker keeps one waiting wake per group and still wakes
/// every device, each with its newest token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_wake_takes_the_devices_of_the_next_one_of_its_group() {
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let (_home, _app, mut client, group, _) = push_group(&url, "merged wakes").await;
    let server = Keys::generate();
    let device = |member: &str, token: u8| GroupPushTokenRecord {
        group_id_hex: hex::encode(group.as_slice()),
        member_id_hex: member.to_owned(),
        leaf_index: 1,
        platform: PushPlatform::Apns,
        token_fingerprint: format!("device-{token}"),
        server_pubkey_hex: server.public_key().to_hex(),
        relay_hint: Some(url.clone()),
        encrypted_token: vec![token; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
        owner_ts: 1,
        owner_sig: String::new(),
        updated_at_ms: 1,
    };
    let (bob, carol) = ("bb".repeat(32), "cc".repeat(32));
    wait_for_push_relay(&client).await;

    client.detach_push_triggers();
    for v1_tokens in [
        vec![device(&bob, 1), device(&carol, 2)],
        vec![device(&carol, 3)],
    ] {
        client
            .publish_notification_trigger_snapshot_best_effort(
                &group,
                super::GroupPushTriggerSnapshot {
                    v2_tokens: Vec::new(),
                    v1_tokens,
                },
                Vec::new(),
                false,
            )
            .await;
    }
    let unsent = |client: &AppClient| client.app.inner.unsent_push_wakes.receiver_count();
    let mut waiting = client.take_pending_push_wakes();
    assert_eq!((waiting.len(), unsent(&client)), (1, 1));
    let wake = waiting.pop_front().unwrap();
    drop(wake.run(tokio_util::sync::CancellationToken::new()).await);
    assert_eq!(unsent(&client), 0);

    let woken = woken_tokens(&url, &server).await;
    let copies = [1, 2, 3].map(|token| {
        let token = vec![token; notifications::PUSH_ENCRYPTED_TOKEN_LEN];
        woken.iter().filter(|chunk| **chunk == token).count()
    });
    assert_eq!(copies, [1, 0, 1]);
    client.relay_plane.shutdown().await;
}

/// The sent event decides the wake, the same on a send and on its resumption
/// after a restart. A thread message wakes members, also when sent through the
/// custom-event path as White Noise Linux does; other custom kinds do not. The agent's remarks during a turn wake nobody, however they
/// are sent, nor do its words in a thread under its own item. An agent item or
/// a new version of one wakes members only while it needs a person or when its
/// turn failed.
#[test]
fn the_sent_event_decides_whether_members_wake() {
    use crate::client::push::event_wakes_members;
    use crate::messages::{AppMessageIntent, build_inner_event};
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_EDIT};
    let tag = |parts: &[&str]| {
        parts
            .iter()
            .map(|part| (*part).to_owned())
            .collect::<Vec<_>>()
    };
    let wakes = |intent: AppMessageIntent| {
        let event = build_inner_event(&intent, &"aa".repeat(32), 1).unwrap();
        event_wakes_members(event.kind, &event.tags, &event.pubkey)
    };
    let target = "bb".repeat(32);
    let commentary = vec![tag(&["phase", "commentary"])];

    assert!(wakes(AppMessageIntent::Chat {
        content: "hi".to_owned()
    }));
    assert!(!wakes(AppMessageIntent::TaggedChat {
        content: "Looking at the logs".to_owned(),
        tags: commentary.clone(),
    }));
    assert!(!wakes(AppMessageIntent::Reply {
        target_message_id: target.clone(),
        text: "Looking at the logs".to_owned(),
        tags: commentary,
    }));
    assert!(wakes(AppMessageIntent::Custom {
        kind: cgka_traits::NIP22_COMMENT_KIND,
        tags: vec![tag(&["e", &target])],
        content: "in the thread".to_owned(),
    }));
    assert!(!wakes(AppMessageIntent::Custom {
        kind: cgka_traits::NIP22_COMMENT_KIND,
        tags: vec![tag(&["E", &target])],
        content: "in the thread".to_owned(),
    }));
    assert!(!wakes(AppMessageIntent::Edit {
        target_message_id: target.clone(),
        content: "fixed".to_owned(),
        tags: Vec::new(),
    }));

    let item = |item_type: &str, state: &str| {
        vec![
            tag(&["v", "2"]),
            tag(&["state", state]),
            tag(&["title", "Step"]),
            tag(&["harness", "codex"]),
            tag(&["item_id", "i"]),
            tag(&["seq", "3"]),
            tag(&["fields", &format!(r#"{{"type":"{item_type}"}}"#)]),
        ]
    };
    for (item_type, state, alerts) in [
        ("approval", "waiting", true),
        ("question", "waiting", true),
        ("turn", "failed", true),
        ("approval", "done", false),
        ("tool", "failed", false),
        ("turn", "done", false),
    ] {
        let first = AppMessageIntent::Custom {
            kind: MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            tags: item(item_type, state),
            content: "Step".to_owned(),
        };
        let edit = AppMessageIntent::AgentItemEdit {
            target_message_id: target.clone(),
            content: "Step".to_owned(),
            tags: item(item_type, state),
        };
        assert_eq!(wakes(first), alerts, "{item_type} {state}");
        assert_eq!(wakes(edit), alerts, "{item_type} {state} edit");
    }
    assert!(!event_wakes_members(
        MARMOT_APP_EVENT_KIND_EDIT,
        &[tag(&["e", &target])],
        &"aa".repeat(32),
    ));

    // The agent's words in a thread under its own item wake nobody; a
    // comment under someone else's item does.
    let comment_under = |author: &str| AppMessageIntent::Custom {
        kind: cgka_traits::NIP22_COMMENT_KIND,
        tags: vec![
            tag(&["E", &target, "", author]),
            tag(&["K", "1201"]),
            tag(&["P", author]),
            tag(&["e", &target, "", author]),
            tag(&["k", "1201"]),
        ],
        content: "Found the fixtures".to_owned(),
    };
    assert!(!wakes(comment_under(&"aa".repeat(32))));
    assert!(wakes(comment_under(&"cc".repeat(32))));
}

/// Real WebSocket relay that sends NIP-42 `AUTH` on connect, rejects every
/// `EVENT` with `auth-required:`, and records every `EVENT` and `AUTH` frame.
async fn spawn_auth_required_push_relay() -> (
    String,
    Arc<tokio::sync::Mutex<Vec<(u64, String)>>>,
    Arc<tokio::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    use futures::{SinkExt, StreamExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let received_events = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let received_auth_pubkeys = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let events_sink = received_events.clone();
    let auth_sink = received_auth_pubkeys.clone();
    let server = tokio::spawn(async move {
        let mut sockets = tokio::task::JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            let events_sink = events_sink.clone();
            let auth_sink = auth_sink.clone();
            sockets.spawn(async move {
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let mut authenticated = false;
                let challenge = serde_json::json!(["AUTH", "push-auth-challenge-4428"]);
                if socket.send(challenge.to_string().into()).await.is_err() {
                    return;
                }
                while let Some(Ok(message)) = socket.next().await {
                    let Ok(text) = message.into_text() else {
                        continue;
                    };
                    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                        continue;
                    };
                    match value[0].as_str() {
                        Some("AUTH") => {
                            let id = value[1]["id"].as_str().unwrap_or_default().to_owned();
                            let pubkey = value[1]["pubkey"].as_str().unwrap_or_default().to_owned();
                            if value[1]["kind"].as_u64() == Some(22242) {
                                authenticated = true;
                            }
                            auth_sink.lock().await.push(pubkey);
                            let ok = serde_json::json!(["OK", id, true, ""]);
                            if socket.send(ok.to_string().into()).await.is_err() {
                                return;
                            }
                        }
                        Some("EVENT") => {
                            let id = value[1]["id"].as_str().unwrap_or_default().to_owned();
                            let kind = value[1]["kind"].as_u64().unwrap_or_default();
                            events_sink.lock().await.push((kind, id.clone()));
                            let ok = if authenticated {
                                serde_json::json!(["OK", id, true, ""])
                            } else {
                                serde_json::json!([
                                    "OK",
                                    id,
                                    false,
                                    "auth-required: write authentication required"
                                ])
                            };
                            if socket.send(ok.to_string().into()).await.is_err() {
                                return;
                            }
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    (url, received_events, received_auth_pubkeys, server)
}

/// Regression for #4428: `kind:1059` (`kind:446`) push triggers (both v1 and
/// v2) whose peer-supplied `relay_hint` returns NIP-42 `AUTH` + `OK false
/// "auth-required: ..."` must fail with typed `AuthRequired` and never send a
/// `kind:22242` event signed by the sender's account key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_triggers_never_authenticate_on_auth_required_relay() {
    let public_relay = crate::tests::limited_relay::app_relay().await;
    let public_url = public_relay.url().await.to_string();
    let (auth_url, received_events, received_auth_pubkeys, auth_server) =
        spawn_auth_required_push_relay().await;

    let (_home, _app, client, group, alice_id) =
        push_group(&public_url, "push auth regression").await;
    let group_hex = hex::encode(group.as_slice());
    let server_pubkey_hex = Keys::generate().public_key().to_hex();

    // 1. Push v1 trigger to an auth-required peer relay_hint alone.
    let v1_auth_only = vec![GroupPushTokenRecord {
        group_id_hex: group_hex.clone(),
        member_id_hex: "bb".repeat(32),
        leaf_index: 1,
        platform: PushPlatform::Fcm,
        token_fingerprint: "token-v1-auth".to_owned(),
        server_pubkey_hex: server_pubkey_hex.clone(),
        relay_hint: Some(auth_url.clone()),
        encrypted_token: vec![0x11; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
        owner_ts: 1,
        owner_sig: String::new(),
        updated_at_ms: 1,
    }];
    let v1_err = tokio::time::timeout(
        Duration::from_secs(10),
        client
            .trigger_publisher()
            .publish_notification_trigger_tokens(v1_auth_only.clone()),
    )
    .await
    .expect("v1 push trigger must finish within deadline")
    .expect_err("auth-required push relay must be refused, not authenticated");
    let assert_auth_required = |error: &AppError| match error {
        AppError::Transport(cgka_traits::TransportAdapterError::PublishEndpoints(failure)) => {
            assert!(
                failure.endpoint_failures.iter().any(|endpoint_failure| {
                    endpoint_failure.rejection_category
                        == Some(cgka_traits::TransportEndpointRejectionCategory::AuthRequired)
                }),
                "expected typed AuthRequired refusal, got: {failure:?}"
            );
        }
        other => panic!("expected PublishEndpoints(AuthRequired), got: {other:?}"),
    };
    assert_auth_required(&v1_err);

    // 2. Push v2 trigger to an auth-required peer relay_hint alone.
    let v2_auth_only = vec![notifications::StoredGroupPushTokenV2 {
        record: notifications::push_v2::GroupPushTokenRecordV2 {
            group_id_hex: group_hex.clone(),
            member_id_hex: "cc".repeat(32),
            leaf_index: 2,
            leaf_instance_id_hex: "cc".repeat(32),
            platform: PushPlatform::Apns,
            token_fingerprint: "token-v2-auth".to_owned(),
            server_pubkey_hex: server_pubkey_hex.clone(),
            relay_hint: Some(auth_url.clone()),
            encrypted_token: vec![
                0x22;
                cgka_traits::push_notifications::PUSH_ENCRYPTED_TOKEN_V2_LEN
            ],
            owner_ts: 1_800_000_000_000,
            owner_sig: vec![0xaa; 64],
        },
        leaf_sig_key_hash_hex: "dd".repeat(32),
        record_digest: "ee".repeat(32),
    }];
    let v2_err = tokio::time::timeout(
        Duration::from_secs(10),
        client
            .trigger_publisher()
            .publish_notification_trigger_v2_tokens(v2_auth_only.clone()),
    )
    .await
    .expect("v2 push trigger must finish within deadline")
    .expect_err("auth-required push v2 relay must be refused, not authenticated");
    assert_auth_required(&v2_err);

    // 3. Mixed peer relay hints [auth_url, public_url]: succeeds on public_url
    // without authenticating to auth_url.
    let mut mixed_v1 = v1_auth_only;
    mixed_v1.push(GroupPushTokenRecord {
        member_id_hex: "dd".repeat(32),
        leaf_index: 3,
        token_fingerprint: "token-v1-public".to_owned(),
        relay_hint: Some(public_url.clone()),
        encrypted_token: vec![0x33; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
        ..mixed_v1[0].clone()
    });
    tokio::time::timeout(
        Duration::from_secs(10),
        client
            .trigger_publisher()
            .publish_notification_trigger_tokens(mixed_v1),
    )
    .await
    .expect("mixed push trigger must finish")
    .expect("public relay hint must satisfy quorum without authenticating");

    let events = received_events.lock().await.clone();
    assert!(
        events.iter().filter(|(kind, _)| *kind == 1059).count() >= 2,
        "auth relay must have observed both v1 and v2 kind:1059 trigger attempts: {events:?}"
    );
    let auth_pubkeys = received_auth_pubkeys.lock().await.clone();
    assert!(
        auth_pubkeys.is_empty(),
        "push trigger publishes must never send NIP-42 AUTH (saw pubkeys: {auth_pubkeys:?}, account={})",
        alice_id
    );

    client.relay_plane.shutdown().await;
    auth_server.abort();
}

/// Real WebSocket relay that rejects the first `fail_count` EVENT frames with
/// `rate-limited: transient` (retryable) and accepts subsequent EVENT frames,
/// recording every received `(kind, event_id)`.
async fn spawn_flaky_push_relay(
    fail_count: usize,
    reject_message: &'static str,
) -> (
    String,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::sync::watch::Receiver<Vec<(u64, String, bool)>>,
    tokio::task::JoinHandle<()>,
) {
    use futures::{SinkExt, StreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let attempts = Arc::new(AtomicUsize::new(0));
    let (events_sink, events) = tokio::sync::watch::channel(Vec::new());
    let attempts_sink = attempts.clone();
    let server = tokio::spawn(async move {
        let mut sockets = tokio::task::JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            let attempts_sink = attempts_sink.clone();
            let events_sink = events_sink.clone();
            sockets.spawn(async move {
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(message)) = socket.next().await {
                    let Ok(text) = message.into_text() else {
                        continue;
                    };
                    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                        continue;
                    };
                    if value[0].as_str() == Some("EVENT") {
                        let id = value[1]["id"].as_str().unwrap_or_default().to_owned();
                        let kind = value[1]["kind"].as_u64().unwrap_or_default();
                        let prior = attempts_sink.fetch_add(1, Ordering::SeqCst);
                        let accepted = prior >= fail_count;
                        events_sink.send_modify(|events| events.push((kind, id.clone(), accepted)));
                        let ok = if accepted {
                            serde_json::json!(["OK", id, true, ""])
                        } else {
                            serde_json::json!(["OK", id, false, reject_message])
                        };
                        if socket.send(ok.to_string().into()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (url, attempts, events, server)
}

/// Regression for #4668 (part 1): when a recipient token carries a single
/// `relay_hint` that is unreachable or rejects, trigger publication must still
/// fan out to the push server's cached kind-10050 inbox relays and succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_trigger_fans_out_to_server_10050_when_hint_fails() {
    let inbox_relay = crate::tests::limited_relay::app_relay().await;
    let inbox_url = inbox_relay.url().await.to_string();
    let (auth_hint_url, _auth_events, _auth_pubkeys, auth_server) =
        spawn_auth_required_push_relay().await;

    let (_home, app, client, group, _alice_id) = push_group(&inbox_url, "push 10050 fanout").await;
    let group_hex = hex::encode(group.as_slice());
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();

    // Seed the push server's kind-10050 inbox list in the directory cache.
    let mut server_lists = AccountRelayListStatus::empty();
    server_lists.inbox.created_at = 1_700_000_000;
    server_lists.inbox.relays = vec![auth_hint_url.clone(), inbox_url.clone()];
    app.directory()
        .remember_directory_relay_lists(&server_hex, &server_lists)
        .unwrap();

    // Recipient token only carries the failing auth-required hint.
    let v1_tokens = vec![GroupPushTokenRecord {
        group_id_hex: group_hex.clone(),
        member_id_hex: "bb".repeat(32),
        leaf_index: 1,
        platform: PushPlatform::Apns,
        token_fingerprint: "token-v1-hint-fail".to_owned(),
        server_pubkey_hex: server_hex.clone(),
        relay_hint: Some(auth_hint_url.clone()),
        encrypted_token: vec![0x41; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
        owner_ts: 1,
        owner_sig: String::new(),
        updated_at_ms: 1,
    }];
    tokio::time::timeout(
        Duration::from_secs(5),
        client
            .trigger_publisher()
            .publish_notification_trigger_tokens(v1_tokens),
    )
    .await
    .expect("v1 fanout trigger must complete promptly")
    .expect("server kind-10050 inbox relay must satisfy quorum when relay_hint fails");

    let v2_tokens = vec![notifications::StoredGroupPushTokenV2 {
        record: notifications::push_v2::GroupPushTokenRecordV2 {
            group_id_hex: group_hex,
            member_id_hex: "cc".repeat(32),
            leaf_index: 2,
            leaf_instance_id_hex: "cc".repeat(32),
            platform: PushPlatform::Apns,
            token_fingerprint: "token-v2-hint-fail".to_owned(),
            server_pubkey_hex: server_hex,
            relay_hint: Some(auth_hint_url),
            encrypted_token: vec![
                0x42;
                cgka_traits::push_notifications::PUSH_ENCRYPTED_TOKEN_V2_LEN
            ],
            owner_ts: 1_800_000_000_000,
            owner_sig: vec![0xaa; 64],
        },
        leaf_sig_key_hash_hex: "dd".repeat(32),
        record_digest: "ee".repeat(32),
    }];
    tokio::time::timeout(
        Duration::from_secs(5),
        client
            .trigger_publisher()
            .publish_notification_trigger_v2_tokens(v2_tokens),
    )
    .await
    .expect("v2 fanout trigger must complete promptly")
    .expect("v2 server kind-10050 inbox relay must satisfy quorum when relay_hint fails");

    // Verify both triggers actually landed on the 10050 inbox relay.
    let reader = crate::network_proxy::nostr_builder().build();
    reader.add_relay(&inbox_url).await.unwrap();
    reader.connect().await;
    let events = reader
        .fetch_events(nostr_sdk::prelude::ReqTarget::single(
            &inbox_url,
            [Filter::new()
                .kind(Kind::GiftWrap)
                .pubkey(server.public_key())],
        ))
        .timeout(Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(
        events.len(),
        2,
        "both v1 and v2 triggers must reach the server kind-10050 relay"
    );

    reader.shutdown().await;
    client.relay_plane.shutdown().await;
    auth_server.abort();
}

/// Regression for #4668 (part 2): transient publish failures (e.g. `rate-limited:`)
/// on best-effort kind-446 triggers must recover via short bounded retry rather
/// than permanently dropping the wake notification on the first error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_trigger_retries_transient_failure_and_recovers() {
    let group_relay = crate::tests::limited_relay::app_relay().await;
    let group_url = group_relay.url().await.to_string();
    let (flaky_url, attempts, events, flaky_server) =
        spawn_flaky_push_relay(2, "rate-limited: slow down").await;

    let (_home, _app, mut client, group, _alice_id) =
        push_group(&group_url, "push transient retry").await;
    let server = Keys::generate();
    let snapshot = super::GroupPushTriggerSnapshot {
        v2_tokens: Vec::new(),
        v1_tokens: vec![GroupPushTokenRecord {
            group_id_hex: hex::encode(group.as_slice()),
            member_id_hex: "bb".repeat(32),
            leaf_index: 1,
            platform: PushPlatform::Fcm,
            token_fingerprint: "token-transient".to_owned(),
            server_pubkey_hex: server.public_key().to_hex(),
            relay_hint: Some(flaky_url),
            encrypted_token: vec![0x55; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
            owner_ts: 1,
            owner_sig: String::new(),
            updated_at_ms: 1,
        }],
    };

    tokio::time::timeout(
        Duration::from_secs(15),
        client.publish_notification_trigger_snapshot_best_effort(
            &group,
            snapshot,
            Vec::new(),
            false,
        ),
    )
    .await
    .expect("bounded retry must finish within deadline");

    assert_eq!(
        attempts.load(std::sync::atomic::Ordering::SeqCst),
        3,
        "trigger must retry twice after two transient rejections and stop on the 3rd acceptance"
    );
    let observed = events.borrow().clone();
    assert_eq!(observed.len(), 3);
    assert!(observed.iter().all(|(kind, _, _)| *kind == 1059));
    assert_eq!(
        observed[0].1, observed[1].1,
        "retries must republish the exact same signed gift wrap id"
    );
    assert_eq!(observed[1].1, observed[2].1);
    assert!(!observed[0].2 && !observed[1].2 && observed[2].2);

    client.relay_plane.shutdown().await;
    flaky_server.abort();
}

/// Regression for #4668 (error classification & D67): permanent errors
/// (`AuthRequired`, `Blocked`, `TooLarge`, `Invalid`, `NotExposed`,
/// `AccountUnlinked`, `Closed`) must never trigger retries, and unlinking an
/// account while a retry is in backoff must prevent any post-unlink publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_trigger_retry_never_retries_permanent_or_unlinked_failures() {
    use super::triggers::{TriggerPublishFailureClass, classify_trigger_publish_error};
    use cgka_traits::{
        TransportAdapterError, TransportEndpointFailure, TransportEndpointFailureKind,
        TransportEndpointRejectionCategory, TransportPublishFailure,
    };

    let ep_a = TransportEndpoint("wss://a.example".to_owned());
    let ep_b = TransportEndpoint("wss://b.example".to_owned());
    let make_ep_failure =
        |endpoint: TransportEndpoint,
         kind: TransportEndpointFailureKind,
         rejection_category: Option<TransportEndpointRejectionCategory>| {
            TransportEndpointFailure {
                endpoint,
                reason: "test".to_owned(),
                kind,
                rejection_category,
                size_class: None,
                required_pow_difficulty: None,
                pre_send: false,
            }
        };

    // Permanent errors must never retry.
    assert_eq!(
        classify_trigger_publish_error(&AppError::AccountHome(
            marmot_account::AccountHomeError::AccountUnlinked("alice".to_owned())
        )),
        TriggerPublishFailureClass::Permanent
    );
    assert_eq!(
        classify_trigger_publish_error(&AppError::InvalidPushServer("bad".to_owned())),
        TriggerPublishFailureClass::Permanent
    );
    assert_eq!(
        classify_trigger_publish_error(&AppError::Transport(TransportAdapterError::Closed)),
        TriggerPublishFailureClass::Permanent
    );
    assert_eq!(
        classify_trigger_publish_error(&AppError::Transport(TransportAdapterError::Publish(
            "this device is unlinked".to_owned()
        ))),
        TriggerPublishFailureClass::Permanent
    );
    for (kind, category) in [
        (
            TransportEndpointFailureKind::RetryableUnavailable,
            Some(TransportEndpointRejectionCategory::AuthRequired),
        ),
        (
            TransportEndpointFailureKind::TerminalRejected,
            Some(TransportEndpointRejectionCategory::Blocked),
        ),
        (
            TransportEndpointFailureKind::TerminalRejected,
            Some(TransportEndpointRejectionCategory::TooLarge),
        ),
        (
            TransportEndpointFailureKind::TerminalRejected,
            Some(TransportEndpointRejectionCategory::Invalid),
        ),
        (
            TransportEndpointFailureKind::NotExposed,
            Some(TransportEndpointRejectionCategory::TooLarge),
        ),
    ] {
        let err = AppError::Transport(TransportAdapterError::PublishEndpoints(
            TransportPublishFailure::with_endpoint_failures(
                "permanent",
                vec![make_ep_failure(ep_a.clone(), kind, category)],
            ),
        ));
        assert_eq!(
            classify_trigger_publish_error(&err),
            TriggerPublishFailureClass::Permanent,
            "kind={kind:?} category={category:?} must not retry"
        );
    }

    // Mixed [Blocked on ep_a, RateLimited on ep_b] is transient and remembers
    // ep_a as permanently failed so retries skip it.
    let mixed = AppError::Transport(TransportAdapterError::PublishEndpoints(
        TransportPublishFailure::with_endpoint_failures(
            "mixed",
            vec![
                make_ep_failure(
                    ep_a.clone(),
                    TransportEndpointFailureKind::TerminalRejected,
                    Some(TransportEndpointRejectionCategory::Blocked),
                ),
                make_ep_failure(
                    ep_b.clone(),
                    TransportEndpointFailureKind::RetryableUnavailable,
                    Some(TransportEndpointRejectionCategory::RateLimited),
                ),
            ],
        ),
    ));
    assert_eq!(
        classify_trigger_publish_error(&mixed),
        TriggerPublishFailureClass::Transient {
            permanent_endpoints: vec![ep_a.clone()],
        }
    );

    // Real-relay check: `blocked:` and `auth-required:` send exactly 1 frame
    // and trigger zero retries on best-effort publish.
    let group_relay = crate::tests::limited_relay::app_relay().await;
    let group_url = group_relay.url().await.to_string();
    let (blocked_url, blocked_attempts, _blocked_events, blocked_server) =
        spawn_flaky_push_relay(100, "blocked: permanent policy refusal").await;
    let (auth_url, auth_events, _auth_pubkeys, auth_server) =
        spawn_auth_required_push_relay().await;

    let (_home, app, mut client, group, alice_id) =
        push_group(&group_url, "push permanent no retry").await;
    let server = Keys::generate();
    let make_snapshot = |hint: String| super::GroupPushTriggerSnapshot {
        v2_tokens: Vec::new(),
        v1_tokens: vec![GroupPushTokenRecord {
            group_id_hex: hex::encode(group.as_slice()),
            member_id_hex: "bb".repeat(32),
            leaf_index: 1,
            platform: PushPlatform::Apns,
            token_fingerprint: "token-perm".to_owned(),
            server_pubkey_hex: server.public_key().to_hex(),
            relay_hint: Some(hint),
            encrypted_token: vec![0x61; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
            owner_ts: 1,
            owner_sig: String::new(),
            updated_at_ms: 1,
        }],
    };

    client
        .publish_notification_trigger_snapshot_best_effort(
            &group,
            make_snapshot(blocked_url),
            Vec::new(),
            false,
        )
        .await;
    assert_eq!(
        blocked_attempts.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "TerminalRejected (`blocked:`) must send once and never retry"
    );

    client
        .publish_notification_trigger_snapshot_best_effort(
            &group,
            make_snapshot(auth_url),
            Vec::new(),
            false,
        )
        .await;
    assert_eq!(
        auth_events.lock().await.len(),
        1,
        "AuthRequired on anonymous trigger must send once and never retry"
    );

    // Unlink check: once the account's publish stop is set, a prepared retry
    // aborts without publishing a single frame.
    let (flaky_url, flaky_attempts, _flaky_events, flaky_server) =
        spawn_flaky_push_relay(0, "rate-limited: transient").await;
    let retry = client.trigger_publisher().prepare_trigger_retry(
        &alice_id,
        &server.public_key().to_hex(),
        Arc::from([flaky_url]),
        transport_nostr_peeler::NostrTransportEvent {
            id: "11".repeat(32),
            pubkey: "22".repeat(32),
            created_at: 1_700_000_000,
            kind: transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            tags: Vec::new(),
            content: String::new(),
            sig: Some("33".repeat(64)),
        },
        super::TriggerRetryMode::AfterTransientFailure {
            permanently_failed_endpoints: Vec::new(),
        },
        tokio::time::Instant::now(),
    );
    app.stop_unlinked_account_publishing(&alice_id);
    let outcome = retry.run(tokio_util::sync::CancellationToken::new()).await;
    assert_eq!(outcome, super::triggers::TriggerRetryOutcome::Cancelled);
    assert_eq!(
        flaky_attempts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "unlinked account must never send a retry frame"
    );

    client.relay_plane.shutdown().await;
    blocked_server.abort();
    auth_server.abort();
    flaky_server.abort();
}

/// Paused-clock unit test pinning the exact production backoff schedule
/// (`1s`, `3s`, `7s`), 3-retry budget, 60-second freshness TTL cutoff, skipping
/// of permanently failed endpoints, and adoption of newly cached kind-10050
/// relays during retries.
#[tokio::test(start_paused = true)]
async fn push_trigger_retry_respects_production_backoff_and_freshness_ttl() {
    use async_trait::async_trait;
    use cgka_traits::{
        TransportAdapterError, TransportEndpoint, TransportEndpointFailure,
        TransportEndpointFailureKind, TransportEndpointRejectionCategory, TransportPublishFailure,
    };
    use transport_nostr_adapter::{
        NostrPublishOutcome, NostrRelayClient, NostrSubscribeReport, NostrSubscription,
    };
    use transport_nostr_peeler::NostrTransportEvent;

    type ScriptedPublishFn = Box<
        dyn FnMut(
                usize,
                &[TransportEndpoint],
                &NostrTransportEvent,
            ) -> Result<NostrPublishOutcome, TransportAdapterError>
            + Send,
    >;

    struct ScriptedTriggerRelay {
        calls: std::sync::Mutex<Vec<(tokio::time::Instant, Vec<TransportEndpoint>, String)>>,
        behavior: std::sync::Mutex<ScriptedPublishFn>,
    }

    #[async_trait]
    impl NostrRelayClient for ScriptedTriggerRelay {
        async fn subscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
            Ok(())
        }
        async fn subscribe_reporting(
            &self,
            _: NostrSubscription,
        ) -> Result<NostrSubscribeReport, TransportAdapterError> {
            Ok(NostrSubscribeReport::default())
        }
        async fn unsubscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
            Ok(())
        }
        async fn unsubscribe_account(
            &self,
            _: &cgka_traits::MemberId,
            _: &[NostrSubscription],
        ) -> Result<(), TransportAdapterError> {
            Ok(())
        }
        async fn publish_event(
            &self,
            endpoints: &[TransportEndpoint],
            event: &NostrTransportEvent,
            _: usize,
        ) -> Result<NostrPublishOutcome, TransportAdapterError> {
            let index = {
                let mut calls = self.calls.lock().unwrap();
                calls.push((
                    tokio::time::Instant::now(),
                    endpoints.to_vec(),
                    event.id.clone(),
                ));
                calls.len() - 1
            };
            (self.behavior.lock().unwrap())(index, endpoints, event)
        }
        async fn publish_event_for_account(
            &self,
            _: &cgka_traits::MemberId,
            endpoints: &[TransportEndpoint],
            event: &NostrTransportEvent,
            required_acks: usize,
        ) -> Result<NostrPublishOutcome, TransportAdapterError> {
            self.publish_event(endpoints, event, required_acks).await
        }
    }

    #[async_trait]
    impl transport_nostr::DirectoryRelayFetcher for ScriptedTriggerRelay {
        async fn fetch_directory_events(
            &self,
            _: transport_nostr::DirectoryFetchRequest,
        ) -> Result<Vec<transport_nostr::DirectoryRelayEventRecord>, String> {
            Ok(Vec::new())
        }
    }

    let make_transient_err = |endpoints: &[TransportEndpoint]| {
        TransportAdapterError::PublishEndpoints(TransportPublishFailure::with_endpoint_failures(
            "transient",
            endpoints
                .iter()
                .map(|ep| TransportEndpointFailure {
                    endpoint: ep.clone(),
                    reason: "rate-limited".to_owned(),
                    kind: TransportEndpointFailureKind::RetryableUnavailable,
                    rejection_category: Some(TransportEndpointRejectionCategory::RateLimited),
                    size_class: None,
                    required_pow_difficulty: None,
                    pre_send: false,
                })
                .collect(),
        ))
    };

    // 1. Exhaustion pins exact production [1s, 3s, 7s] backoff schedule.
    let home = tempfile::tempdir().unwrap();
    let alice = AccountHome::open(home.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedTriggerRelay {
        calls: std::sync::Mutex::new(Vec::new()),
        behavior: std::sync::Mutex::new(Box::new(move |_, endpoints, _| {
            Err(make_transient_err(endpoints))
        })),
    });
    let app = MarmotApp::with_relay(home.path(), "wss://hint.example")
        .with_test_relay_client(relay.clone());
    let client = app.client("alice").await.unwrap();
    relay.calls.lock().unwrap().clear();
    let server_hex = Keys::generate().public_key().to_hex();
    let start = tokio::time::Instant::now();
    let event = NostrTransportEvent {
        id: "aa".repeat(32),
        pubkey: "bb".repeat(32),
        created_at: 1_700_000_000,
        kind: transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
        tags: Vec::new(),
        content: String::new(),
        sig: Some("cc".repeat(64)),
    };
    let retry = client.trigger_publisher().prepare_trigger_retry(
        &alice.account_id_hex,
        &server_hex,
        Arc::from(["wss://hint.example".to_owned()]),
        event.clone(),
        super::TriggerRetryMode::AfterTransientFailure {
            permanently_failed_endpoints: Vec::new(),
        },
        start,
    );
    let outcome = retry.run(tokio_util::sync::CancellationToken::new()).await;
    assert_eq!(outcome, super::triggers::TriggerRetryOutcome::Exhausted);
    let calls = relay.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 3, "production budget allows exactly 3 retries");
    assert_eq!(calls[0].0.duration_since(start), Duration::from_secs(1));
    assert_eq!(calls[1].0.duration_since(start), Duration::from_secs(4));
    assert_eq!(calls[2].0.duration_since(start), Duration::from_secs(11));

    // 2. Freshness TTL cutoff: advancing near 60s expires before the 3rd retry.
    relay.calls.lock().unwrap().clear();
    let stale_start = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_secs(55)).await;
    // Remaining freshness is 5s: +1s (56s) and +3s (59s) run; +7s (66s >= 60s)
    // must expire immediately without sleeping past the 60s freshness deadline.
    let retry_expiring = client.trigger_publisher().prepare_trigger_retry(
        &alice.account_id_hex,
        &server_hex,
        Arc::from(["wss://hint.example".to_owned()]),
        event.clone(),
        super::TriggerRetryMode::AfterTransientFailure {
            permanently_failed_endpoints: Vec::new(),
        },
        stale_start,
    );
    let outcome = retry_expiring
        .run(tokio_util::sync::CancellationToken::new())
        .await;
    assert_eq!(outcome, super::triggers::TriggerRetryOutcome::Expired);
    let calls = relay.calls.lock().unwrap().clone();
    assert_eq!(
        calls.len(),
        2,
        "retries past the 60s freshness deadline must not execute"
    );

    // 3. Newly cached kind-10050 relay joins on retry while permanently failed
    // hint endpoint is excluded.
    let home2 = tempfile::tempdir().unwrap();
    let alice2 = AccountHome::open(home2.path())
        .create_account("alice")
        .unwrap();
    let relay2 = Arc::new(ScriptedTriggerRelay {
        calls: std::sync::Mutex::new(Vec::new()),
        behavior: std::sync::Mutex::new(Box::new(|_, _, _| {
            unreachable!("behavior installed below before running")
        })),
    });
    let app2 = MarmotApp::with_relay(home2.path(), "wss://hint.example")
        .with_test_relay_client(relay2.clone());
    let server2_hex = Keys::generate().public_key().to_hex();
    let app2_for_cb = app2.clone();
    let server2_for_cb = server2_hex.clone();
    *relay2.behavior.lock().unwrap() = Box::new(move |attempt, endpoints, _| {
        if attempt == 0 {
            let mut lists = AccountRelayListStatus::empty();
            lists.inbox.created_at = 1_700_000_000;
            lists.inbox.relays = vec!["wss://backup-10050.example".to_owned()];
            app2_for_cb
                .directory()
                .remember_directory_relay_lists(&server2_for_cb, &lists)
                .unwrap();
            Err(TransportAdapterError::PublishEndpoints(
                TransportPublishFailure::with_endpoint_failures(
                    "mixed",
                    vec![
                        TransportEndpointFailure {
                            endpoint: TransportEndpoint("wss://blocked-hint.example".to_owned()),
                            reason: "blocked".to_owned(),
                            kind: TransportEndpointFailureKind::TerminalRejected,
                            rejection_category: Some(TransportEndpointRejectionCategory::Blocked),
                            size_class: None,
                            required_pow_difficulty: None,
                            pre_send: false,
                        },
                        TransportEndpointFailure {
                            endpoint: TransportEndpoint("wss://hint.example".to_owned()),
                            reason: "rate-limited".to_owned(),
                            kind: TransportEndpointFailureKind::RetryableUnavailable,
                            rejection_category: Some(
                                TransportEndpointRejectionCategory::RateLimited,
                            ),
                            size_class: None,
                            required_pow_difficulty: None,
                            pre_send: false,
                        },
                    ],
                ),
            ))
        } else {
            assert!(
                endpoints
                    .iter()
                    .any(|ep| ep.as_str().contains("backup-10050.example")),
                "retry must pick up newly cached kind-10050 relay: {endpoints:?}"
            );
            assert!(
                !endpoints
                    .iter()
                    .any(|ep| ep.as_str().contains("blocked-hint.example")),
                "retry must exclude previously permanently-failed endpoint: {endpoints:?}"
            );
            let accepted = endpoints
                .iter()
                .find(|ep| ep.as_str().contains("backup-10050.example"))
                .cloned()
                .unwrap_or_else(|| endpoints[0].clone());
            Ok(NostrPublishOutcome {
                message_id: None,
                accepted: vec![cgka_traits::TransportEndpointReceipt {
                    endpoint: accepted,
                    accepted_at: None,
                    ack_kind: Some(cgka_traits::TransportEndpointAckKind::Affirmative),
                }],
                failed: Vec::new(),
            })
        }
    });
    let client2 = app2.client("alice").await.unwrap();
    relay2.calls.lock().unwrap().clear();
    let retry2 = client2.trigger_publisher().prepare_trigger_retry(
        &alice2.account_id_hex,
        &server2_hex,
        Arc::from([
            "wss://blocked-hint.example".to_owned(),
            "wss://hint.example".to_owned(),
        ]),
        event.clone(),
        super::TriggerRetryMode::AfterTransientFailure {
            permanently_failed_endpoints: Vec::new(),
        },
        tokio::time::Instant::now(),
    );
    let outcome2 = retry2.run(tokio_util::sync::CancellationToken::new()).await;
    assert_eq!(outcome2, super::triggers::TriggerRetryOutcome::Succeeded);
    assert_eq!(relay2.calls.lock().unwrap().len(), 2);

    // 4. Explicit cancellation witness: cancelling mid-backoff returns
    // `Cancelled` immediately and emits zero further relay calls even after
    // advancing virtual time well past the 60s freshness TTL.
    relay.calls.lock().unwrap().clear();
    let cancel_token = tokio_util::sync::CancellationToken::new();
    let cancelled_retry = client.trigger_publisher().prepare_trigger_retry(
        &alice.account_id_hex,
        &server_hex,
        Arc::from(["wss://hint.example".to_owned()]),
        event,
        super::TriggerRetryMode::AfterTransientFailure {
            permanently_failed_endpoints: Vec::new(),
        },
        tokio::time::Instant::now(),
    );
    let handle = tokio::spawn(cancelled_retry.run(cancel_token.clone()));
    tokio::time::advance(Duration::from_millis(500)).await;
    tokio::task::yield_now().await;
    cancel_token.cancel();
    let cancelled_outcome = handle.await.unwrap();
    assert_eq!(
        cancelled_outcome,
        super::triggers::TriggerRetryOutcome::Cancelled
    );
    tokio::time::advance(Duration::from_secs(120)).await;
    assert!(
        relay.calls.lock().unwrap().is_empty(),
        "cancelled retry must never publish after cancellation"
    );
}

/// Helper: create a live 2-member group (Bob founds and invites Alice, so Bob's
/// leaf immediately carries `0x8013` for canonical `marmot-push-v2` triggers), both
/// of them admins, on `group_url` with Bob's v2 push token stored on Alice's account, then release
/// the direct client so a managed `MarmotAppRuntime` can take over Alice's worker.
fn two_member_runtime_push_fixture<'a>(
    group_url: &'a str,
    server_pubkey_hex: &'a str,
    bob_relay_hint: Option<String>,
) -> impl Future<Output = (tempfile::TempDir, tempfile::TempDir, MarmotApp, GroupId)> + 'a {
    crate::client::boxed(move || async move {
        let alice_home = tempfile::tempdir().unwrap();
        let bob_home = tempfile::tempdir().unwrap();
        let alice = AccountHome::open(alice_home.path())
            .create_account("alice")
            .unwrap();
        let bob = AccountHome::open(bob_home.path())
            .create_account("bob")
            .unwrap();

        let cfg = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
        let bob_app = MarmotApp::with_relays_and_config(
            bob_home.path(),
            vec![group_url.to_owned()],
            cfg.clone(),
        );
        let alice_app =
            MarmotApp::with_relays_and_config(alice_home.path(), vec![group_url.to_owned()], cfg);

        // Seed Alice's relay lists and publish Alice's KeyPackage so Bob can found a 2-member group.
        let mut alice_lists = AccountRelayListStatus::empty();
        alice_lists.nip65.created_at = 1_700_000_000;
        alice_lists.nip65.relays = vec![group_url.to_owned()];
        alice_lists.inbox.created_at = 1_700_000_000;
        alice_lists.inbox.relays = vec![group_url.to_owned()];
        alice_app
            .directory()
            .remember_directory_relay_lists(&alice.account_id_hex, &alice_lists)
            .unwrap();
        bob_app
            .directory()
            .remember_directory_relay_lists(&alice.account_id_hex, &alice_lists)
            .unwrap();

        let mut alice_client = alice_app.client("alice").await.unwrap();
        alice_client.publish_key_package().await.unwrap();

        let mut bob_client = bob_app.client("bob").await.unwrap();
        let group = bob_client
            .create_group_with_options(
                "worker push fixture",
                &[alice.account_id_hex.as_str()],
                AppCreateGroupOptions {
                    initial_admins: vec![alice.account_id_hex.clone()],
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("alice must be eligible");
        bob_client.relay_plane.shutdown().await;
        drop(bob_client);

        // Wait for Alice to receive Bob's Welcome and accept the group invite.
        tokio::time::timeout(Duration::from_secs(5), async {
            let _ = alice_client.sync().await;
            while alice_client.runtime.group_push_v2_context(&group).is_err() {
                let _ = alice_client.next_event().await;
            }
        })
        .await
        .expect("alice must join bob's welcome");
        alice_client.accept_group_invite(&group).unwrap();

        let ctx = alice_client.runtime.group_push_v2_context(&group).unwrap();
        let bob_leaf = ctx
            .leaves
            .iter()
            .find(|leaf| hex::encode(leaf.member.as_slice()) == bob.account_id_hex)
            .expect("bob leaf present");
        let bob_leaf_instance_id_hex = hex::encode(
            bob_leaf
                .leaf_instance_id
                .as_ref()
                .expect("founder bob leaf carries 0x8013 instance id")
                .as_bytes(),
        );
        let stored_v2 = notifications::StoredGroupPushTokenV2 {
            record: notifications::push_v2::GroupPushTokenRecordV2 {
                group_id_hex: hex::encode(group.as_slice()),
                member_id_hex: bob.account_id_hex,
                leaf_index: bob_leaf.leaf_index,
                leaf_instance_id_hex: bob_leaf_instance_id_hex,
                platform: PushPlatform::Apns,
                token_fingerprint: "bob-worker-token".to_owned(),
                server_pubkey_hex: server_pubkey_hex.to_owned(),
                relay_hint: bob_relay_hint,
                encrypted_token: vec![
                    0x77;
                    cgka_traits::push_notifications::PUSH_ENCRYPTED_TOKEN_V2_LEN
                ],
                owner_ts: 1_800_000_000_000,
                owner_sig: vec![0xaa; 64],
            },
            leaf_sig_key_hash_hex: hex::encode(bob_leaf.leaf_sig_key_hash),
            record_digest: "ee".repeat(32),
        };
        alice_app
            .apply_group_push_token_v2("alice", &stored_v2)
            .unwrap();
        drop(alice_client);
        (alice_home, bob_home, alice_app, group)
    })
}

/// Regression for #4668 (worker non-blocking & shutdown cancellation):
/// on a managed `MarmotAppRuntime` worker, transient `kind 446` trigger failure
/// must hand retry off the serialized worker lane so `send_message` and
/// subsequent worker commands do not stall during backoff sleeps, and runtime
/// shutdown must cancel sleeping retries promptly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_trigger_retry_does_not_block_worker_send_and_cancels_on_shutdown() {
    let group_relay = crate::tests::limited_relay::app_relay().await;
    let group_url = group_relay.url().await.to_string();
    let (flaky_url, attempts, mut events, flaky_server) =
        spawn_flaky_push_relay(100, "rate-limited: slow down").await;
    let server_hex = Keys::generate().public_key().to_hex();

    let (_alice_home, _bob_home, alice_app, group) =
        two_member_runtime_push_fixture(&group_url, &server_hex, Some(flaky_url)).await;

    let runtime = crate::MarmotAppRuntime::new(alice_app);
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();

    // 1. Send returns promptly without waiting on the production 1s+3s+7s
    // (11s) retry schedule.
    let send_started = std::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(5),
        runtime.send_tagged_text(
            "alice",
            &group,
            "hello without stall".to_owned(),
            Vec::new(),
        ),
    )
    .await
    .expect("send must not stall on retry backoff")
    .unwrap();
    assert!(
        send_started.elapsed() < Duration::from_secs(5),
        "send took too long: {:?}",
        send_started.elapsed()
    );
    runtime.drain_push_wakes().await;
    let (first_id, initial_len) = {
        let frames = events.borrow();
        let (kind, id, accepted) = frames.first().expect("first send must reach the relay");
        assert_eq!((*kind, *accepted), (1059, false));
        (id.clone(), frames.len())
    };

    // 2. Subsequent worker command runs immediately on the serialized lane
    // while the first send's retry sleeps off-lane.
    tokio::time::timeout(
        Duration::from_secs(5),
        runtime.send_tagged_text(
            "alice",
            &group,
            "second send while retry sleeps".to_owned(),
            Vec::new(),
        ),
    )
    .await
    .expect("serialized worker lane must stay responsive while trigger retry sleeps")
    .unwrap();
    runtime.drain_push_wakes().await;
    assert!(
        events
            .borrow()
            .iter()
            .any(|(kind, id, accepted)| *kind == 1059 && *id != first_id && !accepted),
        "both sends must reach the relay"
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        events.wait_for(|frames| {
            frames[initial_len..]
                .iter()
                .any(|(kind, id, accepted)| *kind == 1059 && id == &first_id && !accepted)
        }),
    )
    .await
    .expect("the worker must retry the first rejected wrap")
    .unwrap();
    // 3. Shutdown cancels the sleeping retries promptly rather than waiting
    // out the 11-second production backoff schedule.
    let shutdown_started = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(3), runtime.shutdown_and_close())
        .await
        .expect("runtime shutdown must cancel sleeping push-trigger retries promptly")
        .unwrap();
    assert!(
        shutdown_started.elapsed() < Duration::from_secs(3),
        "shutdown took too long: {:?}",
        shutdown_started.elapsed()
    );
    let stopped = attempts.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        (3..=8).contains(&stopped),
        "unexpected frame count {stopped}"
    );
    events.borrow_and_update();
    assert!(
        tokio::time::timeout(Duration::from_secs(12), events.changed())
            .await
            .is_err(),
        "relay received a trigger after shutdown"
    );
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), stopped);

    flaky_server.abort();
}

/// Regression for #4668 (opportunistic kind-10050 discovery):
/// when a push server's `kind 10050` inbox relay list is published on Nostr
/// relays but NOT yet cached locally in the directory, a managed worker send
/// discovers it non-blockingly in the background so triggers fan out to the
/// server's `10050` relays even when the token's single `relay_hint` fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_trigger_discovers_uncached_server_10050_and_fans_out_off_worker() {
    use nostr::prelude::{EventBuilder, FinalizeEvent, Tag};

    use nostr_sdk::local_relay::{QueryPolicy, QueryPolicyResult};
    #[derive(Debug)]
    struct HoldDiscovery {
        server: nostr::prelude::PublicKey,
        reached: Arc<tokio::sync::Notify>,
        release: tokio::sync::watch::Receiver<bool>,
    }
    impl QueryPolicy for HoldDiscovery {
        fn admit_query<'a>(
            &'a self,
            query: &'a mut Filter,
            _: &'a std::net::SocketAddr,
        ) -> BoxFuture<'a, QueryPolicyResult> {
            Box::pin(async move {
                if query
                    .authors
                    .as_ref()
                    .is_some_and(|authors| authors.contains(&self.server))
                {
                    self.reached.notify_one();
                    self.release.clone().wait_for(|ready| *ready).await.unwrap();
                }
                QueryPolicyResult::Accept
            })
        }
    }
    let reached = Arc::new(tokio::sync::Notify::new());
    let (release, held) = tokio::sync::watch::channel(false);
    let push_server = Keys::generate();
    let inbox_relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(HoldDiscovery {
            server: push_server.public_key(),
            reached: reached.clone(),
            release: held,
        })
        .build();
    inbox_relay.run().await.unwrap();
    let inbox_url = inbox_relay.url().await.to_string();
    let (auth_hint_url, auth_events, _auth_pubkeys, auth_server) =
        spawn_auth_required_push_relay().await;

    // Publish the push server's kind-10050 inbox relay list on `inbox_relay`
    // (never pre-seeded into Alice's local directory cache).
    let server_hex = push_server.public_key().to_hex();
    let relay_list_event = EventBuilder::new(
        Kind::Custom(notifications::KIND_MARMOT_NOTIFICATION_SERVER_RELAYS as u16),
        "",
    )
    .tags([
        Tag::custom("relay", [auth_hint_url.as_str()]),
        Tag::custom("relay", [inbox_url.as_str()]),
    ])
    .finalize(&push_server)
    .unwrap();
    // Also publish a second push server's kind-10050 for a hintless token
    // (`relay_hint: None`) so Send 1 exercises the discovery-retry path too.
    let hintless_server = Keys::generate();
    let hintless_server_hex = hintless_server.public_key().to_hex();
    let hintless_relay_list = EventBuilder::new(
        Kind::Custom(notifications::KIND_MARMOT_NOTIFICATION_SERVER_RELAYS as u16),
        "",
    )
    .tags([Tag::custom("relay", [inbox_url.as_str()])])
    .finalize(&hintless_server)
    .unwrap();
    let publisher = crate::network_proxy::nostr_builder().build();
    publisher.add_relay(&inbox_url).await.unwrap();
    publisher.connect().await;
    publisher.send_event(&relay_list_event).await.unwrap();
    publisher.send_event(&hintless_relay_list).await.unwrap();
    publisher.shutdown().await;

    let (_alice_home, _bob_home, alice_app, group) =
        two_member_runtime_push_fixture(&inbox_url, &server_hex, Some(auth_hint_url.clone())).await;

    // Clone Bob's stored v2 token for the second hintless uncached server.
    let mut hintless_token = alice_app
        .active_group_push_tokens_v2("alice", &hex::encode(group.as_slice()))
        .unwrap()
        .into_iter()
        .next()
        .expect("bob token stored");
    hintless_token.record.server_pubkey_hex = hintless_server_hex.clone();
    hintless_token.record.relay_hint = None;
    hintless_token.record.token_fingerprint = "bob-worker-hintless".to_owned();
    hintless_token.record_digest = "ff".repeat(32);
    alice_app
        .apply_group_push_token_v2("alice", &hintless_token)
        .unwrap();

    // Confirm both push servers' kind-10050 lists start uncached.
    assert!(
        alice_app
            .directory()
            .directory_entry_for_account_id(&server_hex)
            .unwrap()
            .is_none(),
        "server kind-10050 must start uncached"
    );
    assert!(
        alice_app
            .directory()
            .directory_entry_for_account_id(&hintless_server_hex)
            .unwrap()
            .is_none(),
        "hintless server kind-10050 must start uncached"
    );

    let mut lookup_completions = alice_app
        .inner
        .push_server_relay_lookups
        .lock()
        .unwrap()
        .subscribe_completions();
    use futures::StreamExt as _;

    let reader = crate::network_proxy::nostr_builder().build();
    let mut notifications = reader.notifications();
    reader.add_relay(&inbox_url).await.unwrap();
    reader.connect().and_wait(Duration::from_secs(5)).await;
    reader
        .subscribe(
            Filter::new()
                .kind(Kind::GiftWrap)
                .pubkey(hintless_server.public_key()),
        )
        .await
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(alice_app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();

    // Send 1: hinted token fails on auth_hint_url while queuing 10050
    // discovery; hintless token queues both 10050 discovery and a discovery
    // retry that delivers automatically once 10050 lands.
    tokio::time::timeout(Duration::from_secs(5), async {
        runtime
            .send_tagged_text(
                "alice",
                &group,
                "first send triggers 10050 discovery".to_owned(),
                Vec::new(),
            )
            .await
            .unwrap();
        reached.notified().await;
        crate::worker_fences::worker_round_trip(&runtime, "alice")
            .await
            .unwrap();
    })
    .await
    .expect("worker must answer while server lookup is held");
    release.send(true).unwrap();
    // Wait for background kind-10050 discovery to populate the directory cache
    // and for the hintless server's discovery retry to deliver Send 1's trigger.
    tokio::time::timeout(Duration::from_secs(10), async {
        lookup_completions
            .wait_for(|_| {
                alice_app
                    .directory()
                    .directory_entry_for_account_id(&server_hex)
                    .ok()
                    .flatten()
                    .is_some_and(|entry| {
                        entry.relay_lists.inbox.relays.iter().any(|relay| {
                            relay.trim_end_matches('/') == inbox_url.trim_end_matches('/')
                        })
                    })
            })
            .await
            .unwrap();
        let existing = reader
            .fetch_events(nostr_sdk::prelude::ReqTarget::single(
                &inbox_url,
                [Filter::new()
                    .kind(Kind::GiftWrap)
                    .pubkey(hintless_server.public_key())],
            ))
            .timeout(Duration::from_secs(5))
            .await
            .unwrap();
        if let Some(event) = existing.iter().next() {
            assert_eq!(
                nostr::nips::nip59::extract_rumor(&hintless_server, event)
                    .unwrap()
                    .rumor
                    .kind,
                Kind::Custom(446)
            );
        } else {
            loop {
                let notification = notifications
                    .next()
                    .await
                    .expect("relay closed before hintless delivery");
                if let nostr_sdk::prelude::ClientNotification::Event { event, .. } = notification
                    && event.kind == Kind::GiftWrap
                    && let Ok(gift) = nostr::nips::nip59::extract_rumor(&hintless_server, &event)
                {
                    assert_eq!(gift.rumor.kind, Kind::Custom(446));
                    break;
                }
            }
        }
    })
    .await
    .expect("background lookup must cache 10050 and deliver the hintless trigger retry");

    let hinted_wraps = || async {
        reader
            .fetch_events(nostr_sdk::prelude::ReqTarget::single(
                &inbox_url,
                [Filter::new()
                    .kind(Kind::GiftWrap)
                    .pubkey(push_server.public_key())],
            ))
            .timeout(Duration::from_secs(5))
            .await
            .unwrap()
    };
    let first_id = {
        let attempts = auth_events.lock().await;
        let (kind, id) = attempts.first().expect("send 1 must try the failing hint");
        assert_eq!(*kind, 1059);
        assert!(attempts.iter().all(|(_, other)| other == id));
        id.clone()
    };
    reader
        .subscribe(
            Filter::new()
                .kind(Kind::GiftWrap)
                .pubkey(push_server.public_key()),
        )
        .await
        .unwrap();
    let before = hinted_wraps().await;

    // Send 2: with the hinted server's kind-10050 now cached, sending succeeds
    // in delivering the kind-446 trigger to `inbox_relay` despite the failing hint.
    runtime
        .send_tagged_text(
            "alice",
            &group,
            "second send fans out to discovered 10050".to_owned(),
            Vec::new(),
        )
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        let is_new = |event: &Event| {
            event.kind == Kind::GiftWrap
                && event.id.to_hex() != first_id
                && !before.iter().any(|old| old.id == event.id)
        };
        let events = hinted_wraps().await;
        if let Some(delivered) = events.iter().find(|event| is_new(event)) {
            let gift = nostr::nips::nip59::extract_rumor(&push_server, delivered).unwrap();
            assert_eq!(gift.rumor.kind, Kind::Custom(446));
            return;
        }
        loop {
            let notification = notifications
                .next()
                .await
                .expect("relay closed before send 2 delivery");
            if let nostr_sdk::prelude::ClientNotification::Event { event, .. } = notification
                && is_new(&event)
                && let Ok(gift) = nostr::nips::nip59::extract_rumor(&push_server, &event)
            {
                assert_eq!(gift.rumor.kind, Kind::Custom(446));
                break;
            }
        }
    })
    .await
    .expect("send 2 must deliver a new wrap to the discovered inbox");

    reader.shutdown().await;
    runtime.shutdown_and_close().await.unwrap();
    auth_server.abort();
}

/// Real WebSocket relay that optionally waits for `gate` before accepting
/// connections, then accepts every EVENT frame and notifies `on_ack` (if set).
async fn spawn_gated_accept_push_relay(
    wait_before_accept: Option<tokio::sync::watch::Receiver<bool>>,
    on_ack: Option<tokio::sync::watch::Sender<bool>>,
) -> (
    String,
    Arc<tokio::sync::Mutex<Vec<(u64, String)>>>,
    tokio::task::JoinHandle<()>,
) {
    use futures::{SinkExt, StreamExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let events = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let events_sink = events.clone();
    let server = tokio::spawn(async move {
        if let Some(mut gate) = wait_before_accept {
            let _ = gate.wait_for(|&ready| ready).await;
        }
        let mut sockets = tokio::task::JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            let events_sink = events_sink.clone();
            let on_ack = on_ack.clone();
            sockets.spawn(async move {
                let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(message)) = socket.next().await {
                    let Ok(text) = message.into_text() else {
                        continue;
                    };
                    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                        continue;
                    };
                    if value[0].as_str() == Some("EVENT") {
                        let id = value[1]["id"].as_str().unwrap_or_default().to_owned();
                        let kind = value[1]["kind"].as_u64().unwrap_or_default();
                        events_sink.lock().await.push((kind, id.clone()));
                        let ok = serde_json::json!(["OK", id, true, ""]);
                        if socket.send(ok.to_string().into()).await.is_err() {
                            return;
                        }
                        if let Some(tx) = &on_ack {
                            tx.send_replace(true);
                        }
                    }
                }
            });
        }
    });
    (url, events, server)
}

/// Regression for #4668 (stale-hint 1-ACK quorum cancellation):
/// when a non-10050 token `relay_hint` acknowledges before a server-listed
/// `kind 10050` inbox relay finishes, the caller must keep one bounded send to
/// the server-listed relay so a fast stale hint cannot cause the push server to
/// miss the wake; when a server-listed relay already acknowledges, no second
/// send is issued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_trigger_confirms_server_10050_when_stale_hint_acks_first() {
    // Part A: deterministic 1-ACK quorum cancellation model via
    // `ScriptedPushRelayClient::accept_first_endpoint_only()`.
    let dir = tempfile::tempdir().unwrap();
    let _alice = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://group.example")
        .with_test_relay_client(relay.clone());
    let server_hex = Keys::generate().public_key().to_hex();
    let mut server_lists = AccountRelayListStatus::empty();
    server_lists.inbox.created_at = 1_700_000_000;
    server_lists.inbox.relays = vec!["wss://server-inbox.example".to_owned()];
    app.directory()
        .remember_directory_relay_lists(&server_hex, &server_lists)
        .unwrap();

    let client = app.client("alice").await.unwrap();
    relay.accept_first_endpoint_only();

    let make_token = |hint: &str| {
        vec![GroupPushTokenRecord {
            group_id_hex: "aa".repeat(16),
            member_id_hex: "bb".repeat(32),
            leaf_index: 1,
            platform: PushPlatform::Apns,
            token_fingerprint: "token-stale-hint".to_owned(),
            server_pubkey_hex: server_hex.clone(),
            relay_hint: Some(hint.to_owned()),
            encrypted_token: vec![0x42; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
            owner_ts: 1,
            owner_sig: String::new(),
            updated_at_ms: 1,
        }]
    };

    // Case 1: stale hint is NOT in the server's kind-10050 inbox relays.
    // Attempt 1 acknowledges only the stale hint; follow-up confirms the
    // server-listed inbox relay with the exact same gift-wrap event id.
    let routes_before = relay.attempted_routes().len();
    let events_before = relay.attempted_events().len();
    client
        .trigger_publisher()
        .publish_notification_trigger_tokens(make_token("wss://stale-hint.example"))
        .await
        .unwrap();
    let new_routes = relay.attempted_routes()[routes_before..].to_vec();
    let new_events = relay.attempted_events()[events_before..].to_vec();
    assert_eq!(
        new_routes.len(),
        2,
        "stale-hint ACK must trigger one bounded follow-up to server kind-10050 inbox: {new_routes:?}"
    );
    assert_eq!(
        new_routes[0].0,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP
    );
    assert_eq!(new_routes[0].1.len(), 2);
    assert_eq!(
        new_routes[1].0,
        transport_nostr_peeler::KIND_NIP59_GIFT_WRAP
    );
    assert_eq!(new_routes[1].1.len(), 1);
    assert!(
        new_routes[1].1[0].as_str().contains("server-inbox.example"),
        "follow-up must target only the server-listed inbox relay: {:?}",
        new_routes[1].1
    );
    assert_eq!(
        new_events[0].id, new_events[1].id,
        "server-inbox follow-up must send the exact same signed gift wrap"
    );

    // Case 2: hint IS already in the server's kind-10050 inbox relays (including
    // bare-root trailing-slash equivalence) -> 1-ACK already satisfied a
    // server-listed relay, so zero follow-up is sent.
    for equivalent_hint in ["wss://server-inbox.example", "wss://server-inbox.example/"] {
        let routes_before = relay.attempted_routes().len();
        client
            .trigger_publisher()
            .publish_notification_trigger_tokens(make_token(equivalent_hint))
            .await
            .unwrap();
        let new_routes = relay.attempted_routes()[routes_before..].to_vec();
        assert_eq!(
            new_routes.len(),
            1,
            "when a server-listed relay already acknowledges ({equivalent_hint}), no extra follow-up should run: {new_routes:?}"
        );
        assert_eq!(
            new_routes[0].1.len(),
            1,
            "bare-root equivalent hint ({equivalent_hint}) must not duplicate the server inbox relay: {:?}",
            new_routes[0].1
        );
    }

    // Case 3: two distinct non-root paths on the same host
    // (`wss://relay.example/inbox` vs `wss://relay.example/inbox/`). A fast
    // ACK from the hinted path must NOT be treated as an inbox ACK by stripping
    // trailing slashes: the server-listed path must still get its bounded
    // follow-up confirmation send with the exact same signed gift wrap.
    for (hint_url, inbox_url) in [
        ("wss://relay.example/inbox", "wss://relay.example/inbox/"),
        ("wss://relay.example/inbox/", "wss://relay.example/inbox"),
    ] {
        let path_server_hex = Keys::generate().public_key().to_hex();
        let mut path_lists = AccountRelayListStatus::empty();
        path_lists.inbox.created_at = 1_700_000_000;
        path_lists.inbox.relays = vec![inbox_url.to_owned()];
        app.directory()
            .remember_directory_relay_lists(&path_server_hex, &path_lists)
            .unwrap();

        let routes_before = relay.attempted_routes().len();
        let events_before = relay.attempted_events().len();
        client
            .trigger_publisher()
            .publish_notification_trigger_tokens(vec![GroupPushTokenRecord {
                group_id_hex: "aa".repeat(16),
                member_id_hex: "bb".repeat(32),
                leaf_index: 1,
                platform: PushPlatform::Apns,
                token_fingerprint: "token-two-paths-one-host".to_owned(),
                server_pubkey_hex: path_server_hex,
                relay_hint: Some(hint_url.to_owned()),
                encrypted_token: vec![0x42; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
                owner_ts: 1,
                owner_sig: String::new(),
                updated_at_ms: 1,
            }])
            .await
            .unwrap();
        let new_routes = relay.attempted_routes()[routes_before..].to_vec();
        let new_events = relay.attempted_events()[events_before..].to_vec();
        assert_eq!(
            new_routes.len(),
            2,
            "fast ACK on {hint_url} must still confirm distinct path {inbox_url}: {new_routes:?}"
        );
        assert_eq!(
            new_routes[0].1,
            vec![
                TransportEndpoint(hint_url.to_owned()),
                TransportEndpoint(inbox_url.to_owned()),
            ],
            "initial attempt must target both distinct paths on the same host"
        );
        assert_eq!(
            new_routes[1].1,
            vec![TransportEndpoint(inbox_url.to_owned())],
            "follow-up must target only the server-listed path {inbox_url}"
        );
        assert_eq!(
            new_events[0].id, new_events[1].id,
            "server-inbox follow-up must send the exact same signed gift wrap"
        );
    }

    // Part B: real WebSocket fast hint ACK followed by a slower healthy inbox
    // relay (the slow inbox waits until the fast hint has already ACKed).
    let group_relay = crate::tests::limited_relay::app_relay().await;
    let group_url = group_relay.url().await.to_string();
    let (hint_acked_tx, hint_acked_rx) = tokio::sync::watch::channel(false);
    let (fast_hint_url, fast_hint_events, fast_hint_server) =
        spawn_gated_accept_push_relay(None, Some(hint_acked_tx)).await;
    let (slow_inbox_url, slow_inbox_events, slow_inbox_server) =
        spawn_gated_accept_push_relay(Some(hint_acked_rx), None).await;

    let (_home, ws_app, ws_client, group, _alice_id) =
        push_group(&group_url, "fast hint slow inbox").await;
    let ws_server_hex = Keys::generate().public_key().to_hex();
    let mut ws_lists = AccountRelayListStatus::empty();
    ws_lists.inbox.created_at = 1_700_000_000;
    ws_lists.inbox.relays = vec![slow_inbox_url.clone()];
    ws_app
        .directory()
        .remember_directory_relay_lists(&ws_server_hex, &ws_lists)
        .unwrap();

    ws_client
        .trigger_publisher()
        .publish_notification_trigger_tokens(vec![GroupPushTokenRecord {
            group_id_hex: hex::encode(group.as_slice()),
            member_id_hex: "cc".repeat(32),
            leaf_index: 1,
            platform: PushPlatform::Fcm,
            token_fingerprint: "token-fast-hint-slow-inbox".to_owned(),
            server_pubkey_hex: ws_server_hex,
            relay_hint: Some(fast_hint_url),
            encrypted_token: vec![0x77; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
            owner_ts: 1,
            owner_sig: String::new(),
            updated_at_ms: 1,
        }])
        .await
        .unwrap();

    let hint_received = fast_hint_events.lock().await.clone();
    let inbox_received = slow_inbox_events.lock().await.clone();
    assert_eq!(
        hint_received.len(),
        1,
        "fast hint relay should receive 1 gift wrap"
    );
    assert!(
        !inbox_received.is_empty(),
        "slower healthy server inbox relay must still receive the gift wrap after fast hint ACK"
    );
    assert!(
        inbox_received
            .iter()
            .all(|(kind, id)| *kind == 1059 && id == &hint_received[0].1),
        "server inbox relay must receive the identical signed gift wrap event id: {inbox_received:?}"
    );

    ws_client.relay_plane.shutdown().await;
    fast_hint_server.abort();
    slow_inbox_server.abort();
}

/// Regression for #4668 (shutdown cancellation before Welcome grace period):
/// when runtime shutdown begins while a Welcome wave is held for the 2-second
/// `WELCOME_WAVE_SHUTDOWN_WAIT` grace period, sleeping `kind 446` push retries
/// due at 1s must be cancelled immediately on entry to the shutdown arm so no
/// retry publication fires during the grace period.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_trigger_retry_cancelled_before_welcome_shutdown_grace_period() {
    let alice_home = tempfile::tempdir().unwrap();
    let bob_home = tempfile::tempdir().unwrap();
    let carol_home = tempfile::tempdir().unwrap();
    let alice = AccountHome::open(alice_home.path())
        .create_account("alice")
        .unwrap();
    let bob = AccountHome::open(bob_home.path())
        .create_account("bob")
        .unwrap();
    let carol = AccountHome::open(carol_home.path())
        .create_account("carol")
        .unwrap();
    let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let group_url = "wss://relay.example";
    let flaky_push_url = "wss://flaky-push.example";
    relay.make_endpoints_unavailable(&[flaky_push_url]);

    let make_app = |root: &std::path::Path| {
        MarmotApp::with_relays_and_config(
            root,
            vec![group_url.to_owned()],
            MarmotAppConfig::white_noise(),
        )
        .with_test_relay_client(relay.clone())
    };
    let alice_app = make_app(alice_home.path());
    let bob_app = make_app(bob_home.path());
    let carol_app = make_app(carol_home.path());
    for app in [&alice_app, &bob_app, &carol_app] {
        crate::tests::remember_test_member_inbox(app, &alice.account_id_hex, group_url);
        crate::tests::remember_test_member_inbox(app, &bob.account_id_hex, group_url);
        crate::tests::remember_test_member_inbox(app, &carol.account_id_hex, group_url);
    }

    // Publish Alice's and Carol's PQ KeyPackages, have Bob found a PQ V2Only
    // group inviting Alice (so founder Bob's leaf carries 0x8013), then deliver
    // Bob's Welcome from `ScriptedPushRelayClient` to Alice.
    let mut alice_client = alice_app.client("alice").await.unwrap();
    alice_client.publish_key_package().await.unwrap();
    let mut carol_client = carol_app.client("carol").await.unwrap();
    carol_client.publish_key_package().await.unwrap();
    drop(carol_client);

    let mut bob_client = bob_app.client("bob").await.unwrap();
    let events_before_welcome = relay.attempted_events().len();
    let bob_group = bob_client
        .create_group("push shutdown grace", &[alice.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("alice must be eligible");
    drop(bob_client);

    let alice_member_id = cgka_traits::MemberId::new(hex::decode(&alice.account_id_hex).unwrap());
    for event in &relay.attempted_events()[events_before_welcome..] {
        if event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP {
            alice_client
                .ingest_received_delivery(cgka_traits::TransportDelivery {
                    account_id: alice_member_id.clone(),
                    group_id_hint: None,
                    message: event.to_transport_message().unwrap(),
                    received_at: cgka_traits::Timestamp(crate::unix_now_seconds()),
                    source: cgka_traits::TransportDeliverySource {
                        transport: cgka_traits::transport::TransportSource("nostr".into()),
                        plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                        endpoint: None,
                        subscription_id: None,
                        wire: None,
                    },
                })
                .await
                .unwrap();
        }
    }
    alice_client.sync().await.unwrap();
    alice_client.accept_group_invite(&bob_group).unwrap();

    // Seed Bob's v2 push token on Alice's account pointing to the transiently
    // unavailable `flaky_push_url` so sending queues a 1s trigger retry.
    let server_hex = Keys::generate().public_key().to_hex();
    let ctx = alice_client
        .runtime
        .group_push_v2_context(&bob_group)
        .unwrap();
    let bob_leaf = ctx
        .leaves
        .iter()
        .find(|leaf| hex::encode(leaf.member.as_slice()) == bob.account_id_hex)
        .expect("bob leaf present");
    let bob_leaf_instance_id_hex = hex::encode(
        bob_leaf
            .leaf_instance_id
            .as_ref()
            .expect("founder bob leaf carries 0x8013 instance id")
            .as_bytes(),
    );
    let stored_v2 = notifications::StoredGroupPushTokenV2 {
        record: notifications::push_v2::GroupPushTokenRecordV2 {
            group_id_hex: hex::encode(bob_group.as_slice()),
            member_id_hex: bob.account_id_hex,
            leaf_index: bob_leaf.leaf_index,
            leaf_instance_id_hex: bob_leaf_instance_id_hex,
            platform: PushPlatform::Apns,
            token_fingerprint: "bob-shutdown-grace-token".to_owned(),
            server_pubkey_hex: server_hex,
            relay_hint: Some(flaky_push_url.to_owned()),
            encrypted_token: vec![
                0x5A;
                cgka_traits::push_notifications::PUSH_ENCRYPTED_TOKEN_V2_LEN
            ],
            owner_ts: 1_800_000_000_000,
            owner_sig: vec![0xaa; 64],
        },
        leaf_sig_key_hash_hex: hex::encode(bob_leaf.leaf_sig_key_hash),
        record_digest: "dd".repeat(32),
    };
    alice_app
        .apply_group_push_token_v2("alice", &stored_v2)
        .unwrap();
    drop(alice_client);

    let runtime = crate::MarmotAppRuntime::new(alice_app);
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();

    // Hold a Welcome wave for Carol so shutdown enters the full 2-second
    // `WELCOME_WAVE_SHUTDOWN_WAIT` grace period.
    let (welcome_entered, welcome_release) =
        relay.hold_next_publish_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
    let _held_group = runtime
        .create_group(
            "alice",
            "held welcome during shutdown",
            std::slice::from_ref(&carol.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("carol invite must create group");
    tokio::time::timeout(Duration::from_secs(5), welcome_entered.notified())
        .await
        .expect("Carol's founding Welcome must reach the held relay");

    let flaky_attempts = || {
        relay
            .attempted_routes()
            .into_iter()
            .filter(|(kind, endpoints)| {
                *kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP
                    && endpoints
                        .iter()
                        .any(|ep| ep.as_str().contains("flaky-push.example"))
            })
            .count()
    };

    // Send a message in Bob's group: Attempt 1 fails transiently against
    // `flaky_push_url` and queues a 1-second push retry on `push_trigger_runs`.
    runtime
        .send_tagged_text(
            "alice",
            &bob_group,
            "schedule 1s push retry right before shutdown".to_owned(),
            Vec::new(),
        )
        .await
        .unwrap();
    runtime.drain_push_wakes().await;
    assert_eq!(
        flaky_attempts(),
        1,
        "initial Attempt 1 must hit flaky_push_url once"
    );

    // Shutdown waits through the full 2-second Welcome grace period (past the
    // 1s retry timer), yet cancelling push work on entry to the shutdown arm
    // must prevent any retry publication from starting during that wait.
    let shutdown_started = std::time::Instant::now();
    runtime.shutdown_and_close().await.unwrap();
    assert!(
        shutdown_started.elapsed() >= crate::WELCOME_WAVE_SHUTDOWN_WAIT,
        "shutdown must exercise the Welcome grace period ({:?})",
        shutdown_started.elapsed()
    );
    assert_eq!(
        flaky_attempts(),
        1,
        "push retry due at 1s must be cancelled on shutdown entry before the 2s Welcome grace period"
    );

    welcome_release.notify_one();
}

/// Regression for #4668 (off-lane server-inbox confirmation on managed worker):
/// when a fast non-10050 token `relay_hint` acknowledges while the server's
/// cached `kind 10050` inbox relay is held/unresponsive, the managed worker
/// hands server-inbox confirmation off to `PushTriggerRuns` so neither the
/// send nor subsequent serialized worker commands stall waiting on the inbox,
/// and releasing the inbox still delivers the exact signed gift wrap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_trigger_worker_confirms_server_10050_off_lane_without_blocking_send() {
    let group_relay = crate::tests::limited_relay::app_relay().await;
    let group_url = group_relay.url().await.to_string();
    let (release_inbox_tx, release_inbox_rx) = tokio::sync::watch::channel(false);
    let (inbox_acked_tx, mut inbox_acked_rx) = tokio::sync::watch::channel(false);
    let (fast_hint_url, fast_hint_events, fast_hint_server) =
        spawn_gated_accept_push_relay(None, None).await;
    let (held_inbox_url, held_inbox_events, held_inbox_server) =
        spawn_gated_accept_push_relay(Some(release_inbox_rx), Some(inbox_acked_tx)).await;
    let server_hex = Keys::generate().public_key().to_hex();

    let (_alice_home, _bob_home, alice_app, group) =
        two_member_runtime_push_fixture(&group_url, &server_hex, Some(fast_hint_url)).await;
    let mut server_lists = AccountRelayListStatus::empty();
    server_lists.inbox.created_at = 1_700_000_000;
    server_lists.inbox.relays = vec![held_inbox_url];
    alice_app
        .directory()
        .remember_directory_relay_lists(&server_hex, &server_lists)
        .unwrap();

    let runtime = crate::MarmotAppRuntime::new(alice_app);
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();

    // Both sends must complete promptly BEFORE `held_inbox_relay` is released,
    // proving the 5s server-inbox confirmation runs off-lane in PushTriggerRuns.
    let send_1_started = std::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(3),
        runtime.send_tagged_text(
            "alice",
            &group,
            "send 1 while server inbox is held".to_owned(),
            Vec::new(),
        ),
    )
    .await
    .expect("send 1 must not stall on held server inbox confirmation")
    .unwrap();
    assert!(
        send_1_started.elapsed() < Duration::from_secs(3),
        "send 1 took too long: {:?}",
        send_1_started.elapsed()
    );

    let send_2_started = std::time::Instant::now();
    tokio::time::timeout(
        Duration::from_secs(3),
        runtime.send_tagged_text(
            "alice",
            &group,
            "send 2 while send 1 inbox confirmation runs off-lane".to_owned(),
            Vec::new(),
        ),
    )
    .await
    .expect("subsequent worker command must not stall on held server inbox confirmation")
    .unwrap();
    assert!(
        send_2_started.elapsed() < Duration::from_secs(3),
        "send 2 took too long: {:?}",
        send_2_started.elapsed()
    );
    tokio::time::timeout(Duration::from_secs(3), runtime.drain_push_wakes())
        .await
        .expect("attempt 1 must not wait for the held server inbox");

    assert!(
        held_inbox_events.lock().await.is_empty(),
        "server inbox must still be held when both sends complete"
    );
    let hint_ids = fast_hint_events
        .lock()
        .await
        .iter()
        .map(|(_, id)| id.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        hint_ids.len(),
        2,
        "fast hint relay should have acknowledged both sends"
    );

    // Release the held server inbox relay and confirm the off-lane task
    // delivers the identical signed gift wrap event id.
    release_inbox_tx.send_replace(true);
    tokio::time::timeout(
        Duration::from_secs(5),
        inbox_acked_rx.wait_for(|&acked| acked),
    )
    .await
    .expect("off-lane server inbox confirmation must deliver once inbox unblocks")
    .unwrap();
    let inbox_events = held_inbox_events.lock().await.clone();
    assert!(
        !inbox_events.is_empty(),
        "released server inbox must receive at least one off-lane confirmation"
    );
    assert!(
        inbox_events
            .iter()
            .all(|(kind, id)| *kind == 1059 && hint_ids.contains(id)),
        "off-lane confirmation must deliver the exact signed gift wraps from the sends: {inbox_events:?}"
    );

    runtime.shutdown_and_close().await.unwrap();
    fast_hint_server.abort();
    held_inbox_server.abort();
}

/// Alice's managed worker in a group with Bob, whose push relay takes a
/// connection and never answers until it is released.
struct StalledPush {
    alice_home: tempfile::TempDir,
    bob_home: tempfile::TempDir,
    app: MarmotApp,
    runtime: crate::MarmotAppRuntime,
    group: GroupId,
    group_url: String,
    release: tokio::sync::watch::Sender<bool>,
    answered: tokio::sync::watch::Receiver<bool>,
    triggers: Arc<tokio::sync::Mutex<Vec<(u64, String)>>>,
    _group_relay: nostr_sdk::local_relay::LocalRelay,
    push_relay: tokio::task::JoinHandle<()>,
}

impl StalledPush {
    fn start() -> impl Future<Output = Self> {
        crate::client::boxed(|| async {
            let group_relay = crate::tests::limited_relay::app_relay().await;
            let group_url = group_relay.url().await.to_string();
            let (release, held) = tokio::sync::watch::channel(false);
            let (on_answer, answered) = tokio::sync::watch::channel(false);
            let (push_url, triggers, push_relay) =
                spawn_gated_accept_push_relay(Some(held), Some(on_answer)).await;
            let server_hex = Keys::generate().public_key().to_hex();
            let (alice_home, bob_home, app, group) =
                two_member_runtime_push_fixture(&group_url, &server_hex, Some(push_url)).await;
            let runtime = crate::MarmotAppRuntime::new(app.clone());
            runtime.reconcile_accounts().await.unwrap();
            runtime.catch_up_accounts().await.unwrap();
            Self {
                alice_home,
                bob_home,
                app,
                runtime,
                group,
                group_url,
                release,
                answered,
                triggers,
                _group_relay: group_relay,
                push_relay,
            }
        })
    }

    fn bob(&self) -> String {
        AccountHome::open(self.bob_home.path())
            .account("bob")
            .unwrap()
            .account_id_hex
    }

    async fn send(&self, text: &str) {
        self.runtime
            .send_tagged_text("alice", &self.group, text.to_owned(), Vec::new())
            .await
            .unwrap();
    }

    fn unsent(&self) -> usize {
        self.app.inner.unsent_push_wakes.receiver_count()
    }

    /// The runtime that stopped owed one wake. The next one sends it, and the
    /// one after that owes nothing.
    async fn assert_restarts_send_one_wake(&self) {
        self.release.send_replace(true);
        for _ in 0..2 {
            let app = MarmotApp::with_relays_and_config(
                self.alice_home.path(),
                vec![self.group_url.clone()],
                MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
            );
            let runtime = crate::MarmotAppRuntime::new(app);
            runtime.reconcile_accounts().await.unwrap();
            let mut answered = self.answered.clone();
            tokio::time::timeout(
                Duration::from_secs(30),
                answered.wait_for(|answered| *answered),
            )
            .await
            .expect("a restart must send the owed wake")
            .unwrap();
            runtime.catch_up_accounts().await.unwrap();
            runtime.shutdown_and_close().await.unwrap();
        }
        assert_eq!(self.triggers.lock().await.len(), 1);
    }

    /// The change that just returned left its wake's first attempt out. Once
    /// the push relay answers, the wake reaches it.
    async fn assert_wake_followed_the_answer(mut self) {
        assert_eq!(self.unsent(), 1, "the call waited for its push wake");
        assert!(self.triggers.lock().await.is_empty());
        self.release.send_replace(true);
        tokio::time::timeout(
            Duration::from_secs(30),
            self.answered.wait_for(|answered| *answered),
        )
        .await
        .expect("the wake must still reach the device's push relay")
        .unwrap();
        assert_eq!(self.triggers.lock().await[0].0, 1059);
        self.runtime.shutdown_and_close().await.unwrap();
        self.push_relay.abort();
    }
}

/// mdk#4827: a send answers while its push relay does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_answers_before_its_push_wake() {
    let stalled = StalledPush::start().await;
    stalled.send("answered").await;
    stalled.assert_wake_followed_the_answer().await;
}

/// mdk#4827: an invite answers while the push relay does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invite_answers_before_its_push_wake() {
    let stalled = StalledPush::start().await;
    let carol_home = tempfile::tempdir().unwrap();
    let carol = AccountHome::open(carol_home.path())
        .create_account("carol")
        .unwrap();
    let mut lists = AccountRelayListStatus::empty();
    lists.nip65.created_at = 1_700_000_000;
    lists.nip65.relays = vec![stalled.group_url.clone()];
    lists.inbox = lists.nip65.clone();
    stalled
        .app
        .directory()
        .remember_directory_relay_lists(&carol.account_id_hex, &lists)
        .unwrap();
    crate::client::boxed(|| async {
        let carol_app = MarmotApp::with_relays_and_config(
            carol_home.path(),
            vec![stalled.group_url.clone()],
            MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );
        let mut carol = carol_app.client("carol").await.unwrap();
        carol.publish_key_package().await.unwrap();
        carol.relay_plane.shutdown().await;
    })
    .await;

    stalled
        .runtime
        .invite_members("alice", &stalled.group, &[carol.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("carol must be eligible");
    stalled.assert_wake_followed_the_answer().await;
}

/// mdk#4827: a removal answers while the removed member's push relay does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_answers_before_its_push_wake() {
    let stalled = StalledPush::start().await;
    stalled
        .runtime
        .remove_members("alice", &stalled.group, &[stalled.bob()])
        .await
        .unwrap();
    stalled.assert_wake_followed_the_answer().await;
}

/// mdk#4827: an admin change answers while the member's push relay does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admin_change_answers_before_its_push_wake() {
    let stalled = StalledPush::start().await;
    stalled
        .runtime
        .demote_admin("alice", &stalled.group, &stalled.bob())
        .await
        .unwrap();
    stalled.assert_wake_followed_the_answer().await;
}

/// mdk#4827: the account runs its next command while a first attempt is out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_command_runs_while_a_first_push_attempt_is_out() {
    let stalled = StalledPush::start().await;
    stalled.send("first").await;
    stalled.send("second").await;
    assert_eq!(
        stalled.unsent(),
        2,
        "the second send waited for the first one's push wake"
    );
    stalled.runtime.shutdown_and_close().await.unwrap();
    stalled.push_relay.abort();
}

/// mdk#4827: no later start sends the wake of an account that is wiped right
/// after a send, so the wipe lets it reach a push relay that answers.
#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wipe_right_after_a_send_lets_its_push_wake_go_out() {
    let stalled = StalledPush::start().await;
    let alice = AccountHome::open(stalled.alice_home.path())
        .account("alice")
        .unwrap()
        .account_id_hex;
    // Nobody commits Alice's leave. Waiting for that would outlast the attempt.
    stalled.app.set_sign_out_leaving_wait(Duration::ZERO);
    stalled.send("last words").await;
    let wiped = tokio::spawn({
        let runtime = stalled.runtime.clone();
        async move { runtime.sign_out_and_wipe("alice").await }
    });
    tokio::time::timeout(Duration::from_secs(60), async {
        while crate::runtime::tests::has_worker(&stalled.runtime, &alice).await {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the wipe stops the worker");
    assert!(stalled.triggers.lock().await.is_empty());
    stalled.release.send_replace(true);

    wiped.await.unwrap().unwrap();
    assert!(!stalled.triggers.lock().await.is_empty());
    stalled.runtime.shutdown_and_close().await.unwrap();
    stalled.push_relay.abort();
}

/// mdk#4827: shutdown and sign-out each end a first attempt that stays out, and
/// a host that is about to shut down can wait for it. After a restart the
/// wake goes out, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_ends_a_first_push_attempt_that_is_out() {
    for sign_out in [false, true] {
        let stalled = StalledPush::start().await;
        stalled.send("stopped").await;
        let mut drained = std::pin::pin!(stalled.runtime.drain_push_wakes());
        assert!(futures::poll!(&mut drained).is_pending());
        if sign_out {
            stalled
                .runtime
                .sign_out("alice", SignOutOptions::default())
                .await
                .unwrap();
        } else {
            stalled.runtime.shutdown().await;
        }
        // Nothing released the relay, so the attempt ran out of time and was
        // cancelled: no wake is left to reach it.
        assert_eq!(stalled.unsent(), 0, "sign_out={sign_out}");
        drained.await;
        assert!(stalled.triggers.lock().await.is_empty());
        stalled.runtime.shutdown_and_close().await.unwrap();
        if !sign_out {
            stalled.assert_restarts_send_one_wake().await;
        }
        stalled.push_relay.abort();
    }
}

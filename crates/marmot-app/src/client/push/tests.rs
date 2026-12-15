#![expect(
    deprecated,
    reason = "reads a relay's stored events with nostr-sdk's deprecated `fetch_events`"
)]
use crate::*;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use nostr_relay_builder::builder::{RateLimit, RelayBuilderNip42, RelayBuilderNip42Mode};
use nostr_relay_builder::prelude::{BoxedFuture, PolicyResult, WritePolicy};
use nostr_relay_builder::{LocalRelay, RelayBuilder};
use nostr_sdk::prelude::{Client, Event, Filter, Keys, Kind};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
enum PushRelay {
    LiveSubscriptions,
    StoppedSubscriptions,
    Authenticated,
    MixedEndpoints,
    RejectFirstChunk,
}

#[derive(Clone, Debug, Default)]
struct RejectFirstPush(Arc<OnceLock<Event>>);

impl WritePolicy for RejectFirstPush {
    fn admit_event<'a>(
        &'a self,
        event: &'a nostr_relay_builder::prelude::Event,
        _: &'a std::net::SocketAddr,
    ) -> BoxedFuture<'a, PolicyResult> {
        Box::pin(async move {
            if event.kind == nostr_relay_builder::prelude::Kind::GiftWrap {
                let first = self.0.get_or_init(|| {
                    serde_json::from_value(serde_json::to_value(event).unwrap()).unwrap()
                });
                if first.id.to_bytes() == event.id.to_bytes() {
                    return PolicyResult::Reject("injected push rejection".into());
                }
            }
            PolicyResult::Accept
        })
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the test dials local relays directly"
)]
async fn push_batch_case(
    tokens: usize,
    mode: PushRelay,
    repeats: usize,
    endpoint: Option<&str>,
) -> Vec<f64> {
    let rejection = RejectFirstPush::default();
    let builder = RelayBuilder::default().rate_limit(RateLimit {
        notes_per_minute: 10_000,
        ..Default::default()
    });
    let builder = match mode {
        PushRelay::Authenticated => builder.nip42(RelayBuilderNip42 {
            mode: RelayBuilderNip42Mode::Write,
        }),
        PushRelay::RejectFirstChunk => builder.write_policy(rejection.clone()),
        _ => builder,
    };
    let relay = LocalRelay::new(builder);
    relay.run().await.unwrap();
    let url = match endpoint {
        Some(url) => url.to_owned(),
        None => relay.url().await.to_string(),
    };
    // Accept TCP but never finish a WebSocket handshake.
    let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_url = format!("ws://{}", stalled.local_addr().unwrap());
    let home = tempfile::tempdir().unwrap();
    AccountHome::open(home.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relays_and_config(
        home.path(),
        vec![url.clone()],
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("push batch", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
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
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.relay_plane.relay_health().await.connected != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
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
    let mut samples = Vec::with_capacity(repeats);
    for _ in 0..repeats {
        let started = Instant::now();
        let deadline = if matches!(mode, PushRelay::MixedEndpoints) {
            3
        } else {
            30
        };
        let result = tokio::time::timeout(
            Duration::from_secs(deadline),
            client.publish_notification_trigger_tokens(stored_tokens.clone()),
        )
        .await
        .expect("notification publication exceeded its deadline");
        samples.push(started.elapsed().as_secs_f64() * 1000.0);
        let mut expected = expected.clone();
        let mut expected_chunks = tokens.div_ceil(18);
        if matches!(mode, PushRelay::RejectFirstChunk) {
            assert!(result.is_err(), "the rejected chunk must be reported");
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
    samples
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_batch_delivery() {
    for tokens in [0, 18, 19, 128] {
        push_batch_case(tokens, PushRelay::LiveSubscriptions, 1, None).await;
    }
    push_batch_case(128, PushRelay::StoppedSubscriptions, 1, None).await;
    push_batch_case(33, PushRelay::Authenticated, 1, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_repeat_triggers_differ() {
    for tokens in [1, 19] {
        push_batch_case(tokens, PushRelay::LiveSubscriptions, 2, None).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_batch_ignores_slow_hint() {
    push_batch_case(128, PushRelay::MixedEndpoints, 1, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_drains_after_rejection() {
    push_batch_case(128, PushRelay::RejectFirstChunk, 1, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_trigger_wakes_each_sibling_device_once() {
    let relay = LocalRelay::new(RelayBuilder::default());
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let home = tempfile::tempdir().unwrap();
    AccountHome::open(home.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relays_and_config(
        home.path(),
        vec![url.clone()],
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("siblings", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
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
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.relay_plane.relay_health().await.connected != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // Bob's devices hold no leaf here, so drive the delivery layer directly.
    let stored_tokens = app
        .group_push_tokens("alice", &hex::encode(group.as_slice()))
        .unwrap();
    client
        .publish_notification_trigger_tokens(stored_tokens)
        .await
        .unwrap();
    let reader = crate::network_proxy::nostr_builder().build();
    reader.add_relay(&url).await.unwrap();
    reader.connect().await;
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
    let mut sent = Vec::new();
    for event in events {
        let gift = nostr::nips::nip59::extract_rumor(&server, &event).unwrap();
        let content = BASE64_STANDARD.decode(&gift.rumor.content).unwrap();
        sent.extend(
            content
                .as_chunks::<{ notifications::PUSH_ENCRYPTED_TOKEN_LEN }>()
                .0
                .iter()
                .map(|chunk| chunk.to_vec()),
        );
    }
    for token in &expected {
        let copies = sent.iter().filter(|chunk| *chunk == token).count();
        assert_eq!(copies, 1, "each distinct sibling device is woken once");
    }
    assert!(
        !sent.iter().any(|chunk| excluded.contains(chunk)),
        "a superseded same-token leaf and the sender's own leaves are not woken"
    );
    reader.shutdown().await;
    client.relay_plane.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "notification publication scaling diagnostic; PUSH_RELAY selects an external relay"]
async fn push_batch_scaling() {
    let endpoint = std::env::var("PUSH_RELAY").ok();
    let environment = if endpoint.is_some() {
        "configured_endpoint"
    } else {
        "local_loopback"
    };
    for (label, mode) in [
        ("live_subscriptions", PushRelay::LiveSubscriptions),
        ("stopped_subscriptions", PushRelay::StoppedSubscriptions),
    ] {
        for tokens in [0, 18, 19, 32, 33, 128, 512] {
            let samples = push_batch_case(tokens, mode, 9, endpoint.as_deref()).await;
            let mut measured = samples[1..].to_vec();
            measured.sort_by(f64::total_cmp);
            eprintln!(
                "push_batch environment={environment} mode={label} tokens={tokens} samples={} mean_ms={:.3} median_ms={:.3} max_ms={:.3}",
                measured.len(),
                measured.iter().sum::<f64>() / measured.len() as f64,
                (measured[3] + measured[4]) / 2.0,
                measured.last().unwrap()
            );
        }
    }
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

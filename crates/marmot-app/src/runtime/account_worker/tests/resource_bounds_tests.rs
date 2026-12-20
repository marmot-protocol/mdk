//! Resource qualification at the relay text-frame and SDK acquisition boundaries.

use super::*;
use futures::{SinkExt, StreamExt};
use nostr_sdk::prelude::{
    Client as SdkClient, EventBuilder, EventId, Filter, FinalizeEvent, Keys, Kind, RelayUrl,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::{accept_async, tungstenite::Message};
use tokio_util::sync::CancellationToken;
use transport_nostr_adapter::{FiniteEnd, FiniteLimits, FiniteReply, NostrSdkRelayClient};

#[derive(Clone, Copy, Default, Debug)]
struct TextBoundary {
    sent_text: usize,
    sent_event_json: usize,
    sent_events: usize,
    received_text: usize,
    received_requests: usize,
    received_closes: usize,
}

#[derive(Default)]
struct CountedRelay {
    counts: Mutex<TextBoundary>,
    sent_events_done: tokio::sync::Notify,
}

impl CountedRelay {
    fn snapshot(&self) -> TextBoundary {
        *self.counts.lock().unwrap()
    }

    async fn wait_for_sent_events(&self, expected: usize) {
        loop {
            let notified = self.sent_events_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.snapshot().sent_events >= expected {
                return;
            }
            notified.await;
        }
    }
}

// The test owns text payload counts before any SDK filtering. WebSocket headers,
// TLS/TCP, parser allocation, and binary/control frames are outside this counter.
async fn counted_exact_relay(
    event: Option<Value>,
    copies: usize,
    send_eose: bool,
) -> (String, Arc<CountedRelay>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let counts = Arc::new(CountedRelay::default());
    let shared = counts.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let counts = shared.clone();
            let event = event.clone();
            tokio::spawn(async move {
                let Ok(socket) = accept_async(stream).await else {
                    return;
                };
                let (mut writer, mut reader) = socket.split();
                while let Some(Ok(message)) = reader.next().await {
                    let Message::Text(text) = message else {
                        continue;
                    };
                    let Ok(frame) = serde_json::from_str::<Vec<Value>>(&text) else {
                        continue;
                    };
                    {
                        let mut tally = counts.counts.lock().unwrap();
                        tally.received_text += text.len();
                        match frame.first().and_then(Value::as_str) {
                            Some("REQ") => tally.received_requests += 1,
                            Some("CLOSE") => tally.received_closes += 1,
                            _ => {}
                        }
                    }
                    if frame.first().and_then(Value::as_str) != Some("REQ") {
                        continue;
                    }
                    let Some(id) = frame.get(1).and_then(Value::as_str) else {
                        continue;
                    };
                    let ids = frame
                        .iter()
                        .skip(2)
                        .flat_map(|filter| filter["ids"].as_array().into_iter().flatten())
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>();
                    let exact = event
                        .as_ref()
                        .is_some_and(|event| ids.iter().any(|id| event["id"] == *id));
                    if exact {
                        let event = event.as_ref().unwrap();
                        for _ in 0..copies {
                            let frame = json!(["EVENT", id, event]);
                            let text = frame.to_string();
                            if writer
                                .send(Message::Text(text.clone().into()))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            {
                                let mut tally = counts.counts.lock().unwrap();
                                tally.sent_text += text.len();
                                tally.sent_event_json += event.to_string().len();
                                tally.sent_events += 1;
                            }
                            counts.sent_events_done.notify_waiters();
                        }
                    }
                    if send_eose {
                        let text = json!(["EOSE", id]).to_string();
                        if writer
                            .send(Message::Text(text.clone().into()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        counts.counts.lock().unwrap().sent_text += text.len();
                    }
                }
            });
        }
    });
    (url, counts)
}

fn signed_event(payload_len: usize) -> (Value, [u8; 32]) {
    let event = EventBuilder::new(Kind::TextNote, "x".repeat(payload_len))
        .finalize(&Keys::generate())
        .unwrap();
    let id = event.id.to_bytes();
    (serde_json::to_value(event).unwrap(), id)
}

#[expect(
    clippy::disallowed_methods,
    reason = "the test dials local relays directly"
)]
async fn acquire_exact(
    endpoints: &[String],
    id: [u8; 32],
    items: usize,
    bytes: usize,
    duration: Duration,
) -> Vec<FiniteReply> {
    let sdk = NostrSdkRelayClient::from_builder(SdkClient::builder());
    let urls = endpoints
        .iter()
        .map(|endpoint| RelayUrl::parse(endpoint).unwrap())
        .collect::<Vec<_>>();
    for url in &urls {
        assert!(sdk.ensure_read_relay(url).await);
    }
    sdk.client().connect().await;
    let finite = sdk
        .finite_requests()
        .expect("builder installs finite requests");
    let filter = Filter::new().ids([EventId::from_byte_array(id)]).limit(1);
    let cancel = CancellationToken::new();
    let limits = FiniteLimits {
        max_items: items,
        max_event_bytes: bytes,
        timeout: duration,
    };
    timeout(
        duration + Duration::from_secs(2),
        futures::future::join_all(urls.iter().map(|url| {
            let sdk = &sdk;
            let finite = &finite;
            let filter = &filter;
            let cancel = &cancel;
            async move {
                let relay = sdk.client().relay(url).await.unwrap().unwrap();
                finite
                    .fetch(&relay, vec![filter.clone()], limits, cancel)
                    .await
            }
        })),
    )
    .await
    .expect("bounded SDK call returns")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_no_data_has_an_absolute_text_budget_and_no_retained_input() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let (left_url, left) = counted_exact_relay(None, 0, true).await;
    let (right_url, right) = counted_exact_relay(None, 0, true).await;
    let result = acquire_exact(
        &[left_url, right_url],
        [0x42; 32],
        4,
        4096,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(result.len(), 2);
    for reply in result {
        assert_eq!(reply.end, FiniteEnd::Eose);
        assert!(reply.events.is_empty());
        assert_eq!(reply.received_items, 0);
    }
    let left = left.snapshot();
    let right = right.snapshot();
    assert_eq!(left.sent_event_json + right.sent_event_json, 0);
    assert_eq!(left.sent_events + right.sent_events, 0);
    assert_eq!(left.received_requests + right.received_requests, 2);
    assert!(
        left.sent_text + right.sent_text + left.received_text + right.received_text <= 4096,
        "fixture ceiling for two exact requests, EOSEs and CLOSEs: left={left:?} right={right:?}"
    );
    println!(
        "resource no-data: client_text={} relay_text={} event_json=0",
        left.received_text + right.received_text,
        left.sent_text + right.sent_text
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_missing_eose_returns_partial_input_and_incomplete_endpoint() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let (event, id) = signed_event(128);
    let event_bytes = event.to_string().len();
    let (left_url, left) = counted_exact_relay(Some(event), 1, true).await;
    let (right_url, right) = counted_exact_relay(None, 0, false).await;
    let result = acquire_exact(&[left_url, right_url], id, 4, 4096, Duration::from_secs(2)).await;
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].end, FiniteEnd::Eose);
    assert_eq!(result[0].events.len(), 1);
    assert_eq!(result[0].kept_event_bytes, event_bytes);
    assert_eq!(result[1].end, FiniteEnd::TimedOut);
    assert!(result[1].events.is_empty());
    assert_eq!(left.snapshot().sent_events, 1);
    assert_eq!(right.snapshot().sent_events, 0);
    assert_eq!(right.snapshot().received_requests, 1);
    assert!(left.snapshot().sent_text + right.snapshot().sent_text < 4096);
    println!(
        "resource partial: client_text={} relay_text={} event_json={}",
        left.snapshot().received_text + right.snapshot().received_text,
        left.snapshot().sent_text + right.snapshot().sent_text,
        left.snapshot().sent_event_json
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_notifications_spend_item_budget_before_retention_deduplication() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let (event, id) = signed_event(128);
    let event_bytes = event.to_string().len();
    let (left_url, _) = counted_exact_relay(Some(event.clone()), 24, false).await;
    let (right_url, _) = counted_exact_relay(Some(event), 24, false).await;
    let result = acquire_exact(
        &[left_url, right_url],
        id,
        4,
        16 * 1024,
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(result.len(), 2);
    for reply in result {
        assert_eq!(reply.end, FiniteEnd::ItemLimit);
        assert_eq!(reply.events.len(), 1);
        assert_eq!(reply.received_items, 5);
        assert_eq!(reply.duplicates, 3);
        assert_eq!(reply.kept_event_bytes, event_bytes);
        assert_eq!(reply.event_bytes, 5 * event_bytes);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_event_exhausts_byte_budget_without_retention() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let (event, id) = signed_event(4096);
    let event_bytes = event.to_string().len();
    let (left_url, left) = counted_exact_relay(Some(event.clone()), 1, true).await;
    let (right_url, right) = counted_exact_relay(Some(event), 1, true).await;
    let result = acquire_exact(&[left_url, right_url], id, 4, 1024, Duration::from_secs(3)).await;
    for reply in result {
        assert_eq!(reply.end, FiniteEnd::ByteLimit);
        assert!(reply.events.is_empty());
        assert_eq!(reply.received_items, 1);
        assert_eq!(reply.event_bytes, event_bytes);
    }
    // The SDK can receive the frame before its writer records the send.
    timeout(Duration::from_secs(5), async {
        tokio::join!(left.wait_for_sent_events(1), right.wait_for_sent_events(1));
    })
    .await
    .expect("both relay writers record their oversized EVENT frames");
    assert_eq!(
        left.snapshot().sent_event_json + right.snapshot().sent_event_json,
        2 * event_bytes
    );
    println!(
        "resource oversized: client_text={} relay_text={} relay_event_json={} sdk_retained_items=0",
        left.snapshot().received_text + right.snapshot().received_text,
        left.snapshot().sent_text + right.snapshot().sent_text,
        2 * event_bytes
    );
}

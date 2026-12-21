use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// strfry's NIP-11 document, trimmed to the fields the caps read.
const STRFRY_NIP11: &str = r#"{"name":"strfry","supported_nips":[1,2,4,9,11,22,28,40,70,77],"limitation":{"max_limit":500}}"#;

enum Reply {
    Document {
        status: u16,
        body: String,
    },
    /// Answers after a pause, so concurrent callers overlap.
    Slow {
        delay: Duration,
        body: String,
    },
    /// Accepts and never answers.
    Hang,
}

/// One local relay's HTTP side. Counts connections and keeps each request head.
struct DocumentServer {
    port: u16,
    connections: Arc<AtomicUsize>,
    max_concurrent: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
    connected: Arc<tokio::sync::Notify>,
}

impl DocumentServer {
    async fn start(reply: Reply) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(Mutex::new(Vec::new()));
        let connected = Arc::new(tokio::sync::Notify::new());
        let reply = Arc::new(reply);
        let (count, active_count, peak_count, kept, connected_notify) = (
            connections.clone(),
            active.clone(),
            max_concurrent.clone(),
            heads.clone(),
            connected.clone(),
        );
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                count.fetch_add(1, Ordering::SeqCst);
                connected_notify.notify_waiters();
                let current = active_count.fetch_add(1, Ordering::SeqCst) + 1;
                peak_count.fetch_max(current, Ordering::SeqCst);
                let (reply, active_count, kept) =
                    (reply.clone(), active_count.clone(), kept.clone());
                tokio::spawn(async move {
                    struct ActiveGuard(Arc<AtomicUsize>);
                    impl Drop for ActiveGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    let _guard = ActiveGuard(active_count);
                    let mut head = Vec::new();
                    let mut buf = [0; 1024];
                    while !head.ends_with(b"\r\n\r\n") {
                        let Ok(read) = stream.read(&mut buf).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        head.extend_from_slice(&buf[..read]);
                    }
                    kept.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&head).into_owned());
                    let (status, body) = match reply.as_ref() {
                        Reply::Document { status, body } => (*status, body.clone()),
                        Reply::Slow { delay, body } => {
                            tokio::time::sleep(*delay).await;
                            (200, body.clone())
                        }
                        Reply::Hang => {
                            std::future::pending::<()>().await;
                            unreachable!()
                        }
                    };
                    let response = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/nostr+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        Self {
            port,
            connections,
            max_concurrent,
            heads,
            connected,
        }
    }

    async fn wait_connected(&self) {
        let notified = self.connected.notified();
        if self.connections.load(Ordering::SeqCst) > 0 {
            return;
        }
        notified.await;
    }

    fn relay(&self, path: &str) -> String {
        format!("ws://127.0.0.1:{}{path}", self.port)
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn max_concurrent(&self) -> usize {
        self.max_concurrent.load(Ordering::SeqCst)
    }
}

fn fetch_with(resolve: impl Fn(String) -> Vec<IpAddr> + Send + Sync + 'static) -> Nip11Fetch {
    // These fetches run without a `MarmotApp`, so hand in its proxy policy as its constructors
    // do; the collector helper builds no client before one is handed in.
    marmot_observability::hand_in_http_builder(crate::network_proxy::http_builder);
    let resolve = Arc::new(resolve);
    Nip11Fetch {
        resolver: Arc::new(move |host, _port| {
            let ips = resolve(host);
            Box::pin(async move { Ok(ips) })
        }),
        ..Nip11Fetch::default()
    }
}

/// A resolver that fails the test if asked: the gate must refuse first.
fn no_dns() -> Nip11Fetch {
    fetch_with(|host| panic!("resolved {host} for a relay the gate must refuse"))
}

async fn fetch(
    fetch: &Nip11Fetch,
    endpoint: &str,
    allow_loopback: bool,
) -> Result<RelayCaps, Nip11Failure> {
    let url = document_url(
        endpoint,
        &transport_nostr::RelaySafetyPolicy::with_allow_loopback(allow_loopback),
    )?;
    fetch.caps(url, allow_loopback).await
}

fn cache_with(fetch: Nip11Fetch) -> RelayCapsCache {
    RelayCapsCache {
        fetch,
        ..RelayCapsCache::default()
    }
}

fn allow_loopback_policy() -> transport_nostr::RelaySafetyPolicy {
    transport_nostr::RelaySafetyPolicy::with_allow_loopback(true)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_the_caps_from_the_relays_own_url() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: STRFRY_NIP11.to_owned(),
    })
    .await;

    let caps = fetch(&no_dns(), &server.relay("/nostr"), true)
        .await
        .unwrap();

    assert_eq!(
        caps,
        RelayCaps {
            max_limit: Some(500),
            negentropy: true,
        }
    );
    let heads = server.heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 1);
    let head = heads[0].to_ascii_lowercase();
    assert!(head.starts_with("get /nostr http/1.1\r\n"), "{head}");
    assert!(
        head.contains("\r\naccept: application/nostr+json\r\n"),
        "{head}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_or_missing_document_reads_as_unknown_caps() {
    for (status, body, expected) in [
        (200, "not json".to_owned(), Err(Nip11Failure::Malformed)),
        (
            200,
            format!(r#"{{"description":"{}"}}"#, "x".repeat(MAX_DOCUMENT_BYTES)),
            Err(Nip11Failure::Malformed),
        ),
        // JSON without the fields, or with them mistyped, is a document that
        // advertises nothing: known, unlike a failed read.
        (200, "[500]".to_owned(), Ok(RelayCaps::default())),
        (
            200,
            r#"{"limitation":{"max_limit":"500"},"supported_nips":"77"}"#.to_owned(),
            Ok(RelayCaps::default()),
        ),
        (404, STRFRY_NIP11.to_owned(), Err(Nip11Failure::Missing)),
        (301, String::new(), Err(Nip11Failure::Missing)),
    ] {
        let server = DocumentServer::start(Reply::Document { status, body }).await;
        let relay = server.relay("/");
        assert_eq!(fetch(&no_dns(), &relay, true).await, expected, "{status}");
        assert_eq!(
            cache_with(no_dns())
                .caps_with_policy(&relay, &allow_loopback_policy())
                .await,
            expected.ok(),
            "{status}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_that_never_answers_times_out_to_unknown_caps() {
    let server = DocumentServer::start(Reply::Hang).await;
    let short = Nip11Fetch {
        request_timeout: Duration::from_millis(300),
        ..no_dns()
    };

    let started = std::time::Instant::now();
    let failure = fetch(&short, &server.relay("/"), true).await.unwrap_err();

    assert_eq!(failure, Nip11Failure::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(server.connections(), 1);
    assert_eq!(
        cache_with(short)
            .caps_with_policy(&server.relay("/"), &allow_loopback_policy())
            .await,
        None
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_relays_and_addresses_are_never_dialed() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: STRFRY_NIP11.to_owned(),
    })
    .await;
    let retired = format!("wss://{}", transport_nostr::retired_relay_hosts()[0]);

    // Refused before DNS: loopback without the dev flag, non-public literals,
    // retired hosts, public plaintext, and anything that is not a relay URL.
    for (endpoint, allow_loopback) in [
        (server.relay("/"), false),
        ("ws://localhost:7777".to_owned(), false),
        ("wss://10.1.2.3".to_owned(), true),
        ("wss://[fd00::1]".to_owned(), true),
        ("wss://169.254.169.254".to_owned(), true),
        (retired, true),
        ("ws://relay.example.com".to_owned(), true),
        ("https://relay.example.com".to_owned(), true),
        ("not a url".to_owned(), true),
    ] {
        assert_eq!(
            fetch(&no_dns(), &endpoint, allow_loopback).await,
            Err(Nip11Failure::Refused),
            "{endpoint}"
        );
    }

    // Refused after DNS: a public name with a private, link-local or loopback
    // address (the dev flag admits loopback only for a literal loopback
    // host), and `localhost` resolving anywhere but loopback.
    for (endpoint, ip) in [
        ("wss://relay.example.com", "10.0.0.7"),
        ("wss://relay.example.com", "169.254.169.254"),
        ("wss://relay.example.com", "127.0.0.1"),
        ("wss://relay.example.com", "::1"),
        ("ws://localhost:7777", "93.184.216.34"),
    ] {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        let resolving = fetch_with(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            vec![ip.parse().unwrap()]
        });
        assert_eq!(
            fetch(&resolving, endpoint, true).await,
            Err(Nip11Failure::Refused),
            "{endpoint} -> {ip}"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    // One unsafe address among public ones refuses the whole relay.
    let mixed = fetch_with(|_| {
        vec![
            "93.184.216.34".parse().unwrap(),
            "10.0.0.7".parse().unwrap(),
        ]
    });
    assert_eq!(
        fetch(&mixed, "wss://relay.example.com", true).await,
        Err(Nip11Failure::Refused)
    );

    assert_eq!(server.connections(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caps_are_fetched_once_per_freshness_window() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: STRFRY_NIP11.to_owned(),
    })
    .await;
    let cache = cache_with(no_dns());
    let relay = server.relay("/");

    let policy = allow_loopback_policy();
    let first = cache.caps_with_policy(&relay, &policy).await;
    // Another spelling of the same relay shares its entry.
    let second = cache
        .caps_with_policy(&server.relay("").to_uppercase(), &policy)
        .await;
    assert_eq!(first.unwrap().max_limit, Some(500));
    assert_eq!(second, first);
    assert_eq!(server.connections(), 1);

    // Past the window the document is fetched again.
    let key = resolve_relay_target(&relay, &policy)
        .unwrap()
        .canonical_relay;
    {
        let mut entries = cache.entries.lock().unwrap();
        let slot = entries.get_mut(&key).unwrap().nip11.as_mut().unwrap();
        assert!(slot.fresh_until >= Instant::now() + DOCUMENT_FRESH_FOR - Duration::from_secs(60));
        slot.fresh_until = Instant::now();
    }
    assert_eq!(cache.caps_with_policy(&relay, &policy).await, first);
    assert_eq!(server.connections(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_caps_are_retried_sooner_than_a_document_is_refreshed() {
    let server = DocumentServer::start(Reply::Document {
        status: 404,
        body: String::new(),
    })
    .await;
    let cache = cache_with(no_dns());
    let relay = server.relay("/");
    let policy = allow_loopback_policy();

    assert_eq!(cache.caps_with_policy(&relay, &policy).await, None);
    assert_eq!(cache.caps_with_policy(&relay, &policy).await, None);
    assert_eq!(server.connections(), 1);

    let key = resolve_relay_target(&relay, &policy)
        .unwrap()
        .canonical_relay;
    let fresh_until = cache
        .entries
        .lock()
        .unwrap()
        .get(&key)
        .unwrap()
        .nip11
        .as_ref()
        .unwrap()
        .fresh_until;
    assert!(fresh_until <= Instant::now() + UNKNOWN_FRESH_FOR);
    assert!(UNKNOWN_FRESH_FOR < DOCUMENT_FRESH_FOR);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_callers_share_one_fetch() {
    let server = DocumentServer::start(Reply::Slow {
        delay: Duration::from_millis(200),
        body: STRFRY_NIP11.to_owned(),
    })
    .await;
    let cache = cache_with(no_dns());
    let relay = server.relay("/");
    let policy = allow_loopback_policy();

    let (left, right) = tokio::join!(
        cache.caps_with_policy(&relay, &policy),
        cache.caps_with_policy(&relay, &policy)
    );

    assert_eq!(left.unwrap().max_limit, Some(500));
    assert_eq!(left, right);
    assert_eq!(server.connections(), 1);
}

#[test]
fn a_full_cache_drops_the_entry_due_soonest() {
    let now = Instant::now();
    let mut entries = HashMap::new();
    for (key, fresh_for) in [("a", 30), ("b", 10), ("c", 20)] {
        entries.insert(
            key.to_owned(),
            CacheEntry {
                nip11: Some(CachedNip11Slot {
                    status: Nip11FetchStatus::Available,
                    document: Some(Nip11Document::default()),
                    fetched_at_unix: 1_700_000_000,
                    fresh_until: now + Duration::from_secs(fresh_for),
                    fresh_until_unix: 1_700_000_000 + fresh_for,
                }),
                ..CacheEntry::default()
            },
        );
    }

    assert!(evict_one(&mut entries));

    let mut left = entries.keys().cloned().collect::<Vec<_>>();
    left.sort();
    assert_eq!(left, ["a", "c"]);
}

#[test]
fn in_flight_locks_clean_up_when_callers_finish_and_cache_stays_bounded() {
    let cache = cache_with(no_dns());
    {
        let mut entries = cache.entries.lock().unwrap();
        for relay in 0..MAX_CACHED_RELAYS + 5 {
            let entry = entry_for_insert(&mut entries, &format!("wss://relay-{relay}.example"));
            entry.storage_checked = true;
        }
        assert_eq!(entries.len(), MAX_CACHED_RELAYS);
    }

    let first = cache.acquire_in_flight("wss://relay.example");
    let second = cache.acquire_in_flight("wss://relay.example");
    assert_eq!(cache.in_flight.lock().unwrap().len(), 1);
    drop(first);
    assert_eq!(
        cache.in_flight.lock().unwrap().len(),
        1,
        "entry stays while another caller still holds it"
    );
    drop(second);
    assert!(
        cache.in_flight.lock().unwrap().is_empty(),
        "entry is removed once the last caller drops"
    );

    // Concurrent multi-thread drops must never leak single-flight map entries.
    let threads = 8;
    for round in 0..32 {
        let key = format!("wss://concurrent-{round}.example");
        let barrier = Arc::new(std::sync::Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let guard = cache.acquire_in_flight(&key);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                drop(guard);
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    }
    assert!(
        cache.in_flight.lock().unwrap().is_empty(),
        "concurrent InFlightGuard drops must never leak map entries"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_app_fetches_loopback_relays_only_under_the_dev_flag() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: STRFRY_NIP11.to_owned(),
    })
    .await;
    let relay = server.relay("/");
    let (production_root, dev_root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let production = crate::MarmotApp::with_relays_and_config(
        production_root.path(),
        vec![],
        crate::MarmotAppConfig::white_noise(),
    );
    let dev = crate::MarmotApp::with_relays_and_config(
        dev_root.path(),
        vec![],
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );

    assert_eq!(production.relay_caps(&relay).await, None);
    assert_eq!(server.connections(), 0);
    assert_eq!(dev.relay_caps(&relay).await.unwrap().max_limit, Some(500));
    assert_eq!(server.connections(), 1);
}

/// The message limit comes from the same cached document as the caps, so
/// asking for both costs one fetch (mdk#2334).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_message_limit_shares_the_caps_document() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body:
            r#"{"supported_nips":[11],"limitation":{"max_limit":500,"max_message_length":131072}}"#
                .to_owned(),
    })
    .await;
    let cache = cache_with(no_dns());
    let relay = server.relay("/");

    let policy = allow_loopback_policy();
    assert_eq!(
        cache.max_message_length_with_policy(&relay, &policy).await,
        Some(131_072)
    );
    assert_eq!(
        cache
            .caps_with_policy(&relay, &policy)
            .await
            .and_then(|caps| caps.max_limit),
        Some(500)
    );
    assert_eq!(server.connections(), 1);

    for body in [
        STRFRY_NIP11,
        r#"{"limitation":{"max_message_length":"131072"}}"#,
        r#"{"limitation":{"max_message_length":0}}"#,
    ] {
        let server = DocumentServer::start(Reply::Document {
            status: 200,
            body: body.to_owned(),
        })
        .await;
        assert_eq!(
            cache_with(no_dns())
                .max_message_length_with_policy(&server.relay("/"), &policy)
                .await,
            None,
            "{body}"
        );
    }
}

/// mdk#3499: the cached event limit fetches nothing. Before a lookup it is the
/// configured limit, or unknown; after one, the advertised limit counts too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cached_event_limit_holds_what_a_lookup_fetched() {
    use cgka_traits::TransportEndpoint;
    use transport_nostr::RelayEventLimits as _;

    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: r#"{"limitation":{"max_message_length":131072}}"#.to_owned(),
    })
    .await;
    let advertising = TransportEndpoint(server.relay("/"));
    let configured = TransportEndpoint(server.relay("/configured"));
    let limits = crate::relay_event_limits::AppRelayEventLimits::new(
        &[crate::RelayEventLimit {
            relay: configured.as_str().to_owned(),
            max_event_bytes: 1_000_000,
        }],
        cache_with(no_dns()),
        transport_nostr::RelaySafetyPolicy::with_allow_loopback(true),
    );

    assert_eq!(limits.cached_max_event_bytes(&advertising), None);
    assert_eq!(limits.cached_max_event_bytes(&configured), Some(1_000_000));
    assert_eq!(server.connections(), 0, "a cached read fetches nothing");

    // The plane's warm-up looks a limit up as for an event no limit admits.
    assert_eq!(
        limits.max_event_bytes(&advertising, usize::MAX).await,
        Some(131_062)
    );
    assert_eq!(server.connections(), 1);
    assert_eq!(limits.cached_max_event_bytes(&advertising), Some(131_062));
    assert_eq!(server.connections(), 1);
}

/// mdk#2332 (D9): a relay document that times out or is missing gives a
/// commit over the 64 KiB floor no limit, so the relay's connection decides:
/// one the device cannot connect to holds the commit unsent and retryable, and
/// one it can connect to refuses it as too large. Neither is sent anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unread_document_leaves_a_large_commit_to_the_relays_connection() {
    use cgka_traits::{
        GroupId, MemberId, TransportAdapter as _, TransportAdapterError, TransportEndpoint,
        TransportEndpointFailureKind, TransportPublishRequest, TransportPublishTarget,
    };
    use transport_nostr::RelayEventLimits as _;

    let hanging = DocumentServer::start(Reply::Hang).await;
    let missing = DocumentServer::start(Reply::Document {
        status: 404,
        body: String::new(),
    })
    .await;
    let limits = Arc::new(crate::relay_event_limits::AppRelayEventLimits::new(
        &[],
        cache_with(Nip11Fetch {
            request_timeout: Duration::from_millis(300),
            ..no_dns()
        }),
        transport_nostr::RelaySafetyPolicy::with_allow_loopback(true),
    ));
    let transport_group_id = [0xD4; 32];
    let commit = crate::tests::epoch_gap_probe(
        &hex::encode(transport_group_id),
        1_700_000_000,
        &"x".repeat(120_000),
    );
    let commit_bytes = serde_json::to_vec(&commit).unwrap().len();
    assert!(commit_bytes > transport_nostr::COMMIT_SIZE_FLOOR_BYTES);

    for (server, reachable) in [
        (&hanging, false),
        (&hanging, true),
        (&missing, false),
        (&missing, true),
    ] {
        let relay = TransportEndpoint(server.relay("/"));
        assert_eq!(
            limits.max_event_bytes(&relay, commit_bytes).await,
            None,
            "{relay:?}: an unread document gives no limit"
        );
        let client = Arc::new(crate::tests::ScriptedPushRelayClient::default());
        if !reachable {
            client.make_endpoints_unavailable(&[relay.as_str()]);
        }
        let plane = transport_nostr::MarmotRelayPlane::new_with_loopback(
            Some(Duration::from_secs(30)),
            client.clone(),
            true,
        );
        let account = MemberId::new(vec![0xA1; 32]);
        let adapter = plane
            .account_adapter(account.clone(), client.clone())
            .with_event_limits(limits.clone());
        let result = adapter
            .publish_commit(TransportPublishRequest {
                account_id: account,
                message: commit.to_transport_message().unwrap(),
                target: TransportPublishTarget::Group {
                    group_id: GroupId::new(vec![0xC3; 16]),
                    transport_group_id: transport_group_id.to_vec(),
                    endpoints: vec![relay.clone()],
                },
                required_acks: 1,
            })
            .await;

        let Err(TransportAdapterError::PublishEndpoints(failure)) = result else {
            panic!("{relay:?}, reachable {reachable}: the commit is not sent, got {result:?}");
        };
        let [answer] = failure.endpoint_failures.as_slice() else {
            panic!("{relay:?}: one answer, got {failure:?}");
        };
        assert!(answer.proves_nothing_sent(), "{answer:?}");
        if reachable {
            assert_eq!(
                *answer,
                cgka_traits::TransportEndpointFailure::over_known_limit(
                    relay.clone(),
                    commit_bytes
                )
            );
        } else {
            assert_eq!(
                answer.kind,
                TransportEndpointFailureKind::RetryableUnavailable,
                "{answer:?}"
            );
            assert_eq!(answer.size_class, None, "no size proof");
        }
        assert!(
            client.attempted_events().is_empty(),
            "{relay:?}: nothing was sent"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_only_policy_refuses_public_nip11_without_dns() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body:
            r#"{"supported_nips":[11],"limitation":{"max_limit":500,"max_message_length":131072}}"#
                .to_owned(),
    })
    .await;
    let loopback_relay = server.relay("/");
    let cache = cache_with(no_dns());
    let loopback_only =
        transport_nostr::RelaySafetyPolicy::with_allow_loopback(true).with_loopback_only(true);
    let offline_only = transport_nostr::RelaySafetyPolicy::default().with_loopback_only(true);

    assert_eq!(
        cache
            .caps_with_policy("wss://relay.example", &loopback_only)
            .await,
        None
    );
    assert_eq!(
        cache
            .max_message_length_with_policy("wss://relay.example", &loopback_only)
            .await,
        None
    );
    assert_eq!(
        cache.caps_with_policy(&loopback_relay, &offline_only).await,
        None
    );

    let caps = cache
        .caps_with_policy(&loopback_relay, &loopback_only)
        .await
        .expect("loopback-only with allow_loopback fetches local NIP-11");
    assert_eq!(caps.max_limit, Some(500));
    assert_eq!(
        cache
            .max_message_length_with_policy(&loopback_relay, &loopback_only)
            .await,
        Some(131_072)
    );
    assert_eq!(server.connections(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip11_min_pow_difficulty_is_cached_and_learned_pow_takes_maximum() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: r#"{"supported_nips":[11,13],"limitation":{"min_pow_difficulty":16,"max_message_length":524288}}"#
            .to_owned(),
    })
    .await;
    let relay = server.relay("/");
    let cache = cache_with(no_dns());
    let policy = transport_nostr::RelaySafetyPolicy::with_allow_loopback(true);

    // Before fetching NIP-11, cached PoW is unknown.
    assert_eq!(
        cache.cached_min_pow_difficulty_with_policy(&relay, &policy),
        None
    );

    // Warming via max_message_length populates min_pow_difficulty from the same document.
    assert_eq!(
        cache.max_message_length_with_policy(&relay, &policy).await,
        Some(524_288)
    );
    assert_eq!(
        cache.cached_min_pow_difficulty_with_policy(&relay, &policy),
        Some(16)
    );

    // Learning a higher difficulty from a wire `pow:` refusal raises the cached requirement.
    cache.note_min_pow_difficulty_with_policy(&relay, &policy, 20);
    assert_eq!(
        cache.cached_min_pow_difficulty_with_policy(&relay, &policy),
        Some(20)
    );

    // Learning a lower difficulty does not downgrade a higher fresh requirement.
    cache.note_min_pow_difficulty_with_policy(&relay, &policy, 12);
    assert_eq!(
        cache.cached_min_pow_difficulty_with_policy(&relay, &policy),
        Some(20)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip11_max_content_length_and_auth_required_are_parsed_and_cached() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: r#"{"supported_nips":[11,42],"limitation":{"max_message_length":524288,"max_content_length":65536,"auth_required":true}}"#
            .to_owned(),
    })
    .await;
    let relay = server.relay("/");
    let cache = cache_with(no_dns());
    let policy = transport_nostr::RelaySafetyPolicy::with_allow_loopback(true);

    assert_eq!(
        cache.cached_advertised_event_limits_with_policy(&relay, &policy),
        (None, None)
    );
    assert!(!cache.cached_auth_required_with_policy(&relay, &policy));

    assert_eq!(
        cache
            .advertised_event_limits_with_policy(&relay, &policy)
            .await,
        (Some(524_288), Some(65_536))
    );
    assert_eq!(
        cache.cached_advertised_event_limits_with_policy(&relay, &policy),
        (Some(524_288), Some(65_536))
    );
    assert!(cache.cached_auth_required_with_policy(&relay, &policy));
}

#[test]
fn hostile_display_metadata_is_sanitized_bounded_and_debug_redacted() {
    let long_name = format!(
        "  \x1b[31mRelay\u{202E} Spoof\x00\n\t \u{200B}\u{2066}Name\u{2069}\u{FEFF}  {} ",
        "é".repeat(100)
    );
    let long_software = format!(
        "https://git.example/\u{202E}repo\r\n  {} ",
        "s".repeat(RELAY_NIP11_MAX_SOFTWARE_BYTES + 40)
    );
    let long_version = format!(" 1.2.3\u{200B}\x07\t{} ", "v".repeat(100));
    let json = serde_json::json!({
        "name": long_name,
        "software": long_software,
        "version": long_version,
        "icon": "https://evil.example/tracker.png",
        "banner": "https://evil.example/banner.png",
        "contact": "mailto:operator@evil.example",
        "supported_nips": [77, 1, 42, 1, 70, 11, "not-a-nip", -5, 999_999],
        "limitation": {
            "max_limit": 500,
            "max_message_length": 524_288,
            "max_content_length": 65_536,
            "min_pow_difficulty": 18,
            "auth_required": true,
            "payment_required": true,
            "restricted_writes": true,
            "max_event_tags": 2_000,
            "created_at_lower_limit": 31_536_000
        }
    })
    .to_string();

    let doc = Nip11Document::from_json(&json).unwrap();
    assert_eq!(doc.caps.max_limit, Some(500));
    assert!(doc.caps.negentropy);
    assert_eq!(doc.max_message_length, Some(524_288));
    assert_eq!(doc.max_content_length, Some(65_536));
    assert_eq!(doc.min_pow_difficulty, Some(18));
    assert!(doc.auth_required);
    assert!(doc.payment_required);
    assert!(doc.restricted_writes);
    assert_eq!(doc.max_event_tags, Some(2_000));
    assert_eq!(doc.created_at_lower_limit, Some(31_536_000));
    assert_eq!(doc.supported_nips, vec![1, 11, 42, 70, 77]);

    let name = doc.name.as_deref().unwrap();
    assert!(name.len() <= RELAY_NIP11_MAX_NAME_BYTES);
    assert!(name.starts_with("[31mRelay Spoof Name "), "{name:?}");
    assert!(!name.contains('\x1b'));
    assert!(!name.contains('\x00'));
    assert!(!name.contains('\n'));
    assert!(!name.contains('\t'));
    assert!(!name.contains('\u{202E}'));
    assert!(!name.contains('\u{200B}'));
    assert!(!name.contains('\u{2066}'));
    assert!(!name.contains('\u{FEFF}'));
    assert!(!name.ends_with(' '));

    let software = doc.software.as_deref().unwrap();
    assert!(software.len() <= RELAY_NIP11_MAX_SOFTWARE_BYTES);
    assert!(
        software.starts_with("https://git.example/repo s"),
        "{software:?}"
    );
    assert!(!software.contains('\u{202E}'));
    assert!(!software.contains('\r'));
    assert!(!software.contains('\n'));

    let version = doc.version.as_deref().unwrap();
    assert!(version.len() <= RELAY_NIP11_MAX_VERSION_BYTES);
    assert!(version.starts_with("1.2.3 v"), "{version:?}");
    assert!(!version.contains('\x07'));

    // Pure control/bidi/whitespace metadata normalizes to None.
    assert_eq!(
        sanitize_nip11_display_field(Some(" \x00\x1b\u{202E}\u{200B}\n\t "), 128),
        None
    );

    // Privacy-safe Debug redaction omits untrusted metadata strings.
    let doc_debug = format!("{doc:?}");
    assert!(!doc_debug.contains("Spoof"), "{doc_debug}");
    assert!(!doc_debug.contains("git.example"), "{doc_debug}");
    assert!(!doc_debug.contains("1.2.3"), "{doc_debug}");
    assert!(doc_debug.contains("has_name: true"), "{doc_debug}");
    assert!(doc_debug.contains("has_software: true"), "{doc_debug}");
    assert!(doc_debug.contains("has_version: true"), "{doc_debug}");

    let info = CachedRelayInfo {
        status: Nip11FetchStatus::Available,
        name: Some("Secret Relay Name".to_owned()),
        software: Some("https://secret.example/relay".to_owned()),
        version: Some("9.8.7-internal".to_owned()),
        ..CachedRelayInfo::default()
    };
    let info_debug = format!("{info:?}");
    assert!(!info_debug.contains("Secret Relay Name"), "{info_debug}");
    assert!(!info_debug.contains("secret.example"), "{info_debug}");
    assert!(!info_debug.contains("9.8.7-internal"), "{info_debug}");
    assert!(info_debug.contains("has_name: true"), "{info_debug}");
    assert!(info_debug.contains("has_software: true"), "{info_debug}");
    assert!(info_debug.contains("has_version: true"), "{info_debug}");

    // Oversized supported_nips is deduped and capped while keeping NIP-77 detection.
    let many_nips: Vec<u16> = (1..=120).collect();
    let many_json = serde_json::json!({ "supported_nips": many_nips }).to_string();
    let many_doc = Nip11Document::from_json(&many_json).unwrap();
    assert_eq!(
        many_doc.supported_nips.len(),
        RELAY_NIP11_MAX_SUPPORTED_NIPS
    );
    assert!(many_doc.caps.negentropy);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_start_reloads_available_negative_and_empty_nip11_distinctly_from_shared_storage() {
    let dir = tempfile::tempdir().unwrap();
    let shared_path = dir.path().join("shared.sqlite3");
    let shared = SqliteSharedStorage::open(&shared_path).unwrap();

    let full_server = DocumentServer::start(Reply::Document {
        status: 200,
        body: serde_json::json!({
            "name": "  Primary\n\u{202E}Relay ",
            "software": "https://git.example/strfry",
            "version": "1.0.4",
            "supported_nips": [77, 1, 11, 42],
            "limitation": {
                "max_limit": 500,
                "max_message_length": 524_288,
                "max_content_length": 131_072,
                "min_pow_difficulty": 16,
                "auth_required": true,
                "payment_required": true,
                "restricted_writes": true,
                "max_event_tags": 1_500,
                "created_at_lower_limit": 86_400
            }
        })
        .to_string(),
    })
    .await;
    let empty_server = DocumentServer::start(Reply::Document {
        status: 200,
        body: "{}".to_owned(),
    })
    .await;
    let unavailable_server = DocumentServer::start(Reply::Document {
        status: 404,
        body: String::new(),
    })
    .await;
    let malformed_server = DocumentServer::start(Reply::Document {
        status: 200,
        body: "not json".to_owned(),
    })
    .await;

    let policy = allow_loopback_policy();
    let full_relay = full_server.relay("/");
    let empty_relay = empty_server.relay("/");
    let unavailable_relay = unavailable_server.relay("/");
    let malformed_relay = malformed_server.relay("/");

    let first_cache = RelayCapsCache {
        fetch: no_dns(),
        ..RelayCapsCache::with_shared_storage(shared.clone())
    };
    assert!(
        first_cache
            .caps_with_policy(&full_relay, &policy)
            .await
            .is_some()
    );
    assert_eq!(
        first_cache.caps_with_policy(&empty_relay, &policy).await,
        Some(RelayCaps::default())
    );
    assert_eq!(
        first_cache
            .caps_with_policy(&unavailable_relay, &policy)
            .await,
        None
    );
    assert_eq!(
        first_cache
            .caps_with_policy(&malformed_relay, &policy)
            .await,
        None
    );
    assert_eq!(full_server.connections(), 1);
    assert_eq!(empty_server.connections(), 1);
    assert_eq!(unavailable_server.connections(), 1);
    assert_eq!(malformed_server.connections(), 1);

    // Cold start: reopen shared.sqlite3 with a brand-new RelayCapsCache.
    drop(first_cache);
    drop(shared);
    let reopened = SqliteSharedStorage::open(&shared_path).unwrap();
    let cold_cache = RelayCapsCache {
        fetch: no_dns(),
        ..RelayCapsCache::with_shared_storage(reopened)
    };

    // Non-dialing inspection hydrates every status distinctly without network I/O.
    let full_info = cold_cache.cached_relay_info_with_policy(&full_relay, &policy, Some(262_144));
    assert_eq!(full_info.status, Nip11FetchStatus::Available);
    assert_eq!(full_info.max_event_bytes, Some(131_072));
    assert_eq!(full_info.max_content_length, Some(131_072));
    assert_eq!(full_info.min_pow_difficulty, Some(16));
    assert!(full_info.auth_required);
    assert!(full_info.payment_required);
    assert!(full_info.restricted_writes);
    assert!(full_info.supports_negentropy);
    assert_eq!(full_info.max_limit, Some(500));
    assert_eq!(full_info.max_event_tags, Some(1_500));
    assert_eq!(full_info.created_at_lower_limit, Some(86_400));
    assert_eq!(full_info.supported_nips, vec![1, 11, 42, 77]);
    assert_eq!(full_info.name.as_deref(), Some("Primary Relay"));
    assert_eq!(
        full_info.software.as_deref(),
        Some("https://git.example/strfry")
    );
    assert_eq!(full_info.version.as_deref(), Some("1.0.4"));
    assert!(full_info.fetched_at_unix.is_some());

    // Empty-limits document stays Available (distinct from Unavailable/Malformed/Unknown).
    let empty_info = cold_cache.cached_relay_info_with_policy(&empty_relay, &policy, None);
    assert_eq!(empty_info.status, Nip11FetchStatus::Available);
    assert_eq!(empty_info.max_event_bytes, None);
    assert!(!empty_info.auth_required);
    assert!(empty_info.fetched_at_unix.is_some());

    let unavailable_info =
        cold_cache.cached_relay_info_with_policy(&unavailable_relay, &policy, None);
    assert_eq!(unavailable_info.status, Nip11FetchStatus::Unavailable);
    assert!(!unavailable_info.auth_required);
    assert!(unavailable_info.fetched_at_unix.is_some());

    let malformed_info = cold_cache.cached_relay_info_with_policy(&malformed_relay, &policy, None);
    assert_eq!(malformed_info.status, Nip11FetchStatus::Malformed);
    assert!(malformed_info.fetched_at_unix.is_some());

    let unknown_info =
        cold_cache.cached_relay_info_with_policy("wss://never-fetched.example", &policy, None);
    assert_eq!(unknown_info.status, Nip11FetchStatus::Unknown);
    assert_eq!(unknown_info.fetched_at_unix, None);

    // Async lookups on the cold cache serve fresh persisted positive and negative entries with zero extra HTTP fetches.
    assert!(
        cold_cache
            .caps_with_policy(&full_relay, &policy)
            .await
            .is_some()
    );
    assert_eq!(
        cold_cache.caps_with_policy(&empty_relay, &policy).await,
        Some(RelayCaps::default())
    );
    assert_eq!(
        cold_cache
            .caps_with_policy(&unavailable_relay, &policy)
            .await,
        None
    );
    assert_eq!(
        cold_cache.caps_with_policy(&malformed_relay, &policy).await,
        None
    );
    assert_eq!(full_server.connections(), 1);
    assert_eq!(empty_server.connections(), 1);
    assert_eq!(unavailable_server.connections(), 1);
    assert_eq!(malformed_server.connections(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn learned_too_large_and_pow_tighten_persist_and_never_clobber_nip11() {
    use cgka_traits::{TransportEndpoint, TransportEndpointRejectionCategory};
    use transport_nostr::{KnownLimitPublishClient, RelayEventLimits as _};
    use transport_nostr_adapter::NostrRelayClient as _;

    let dir = tempfile::tempdir().unwrap();
    let shared_path = dir.path().join("shared.sqlite3");
    let shared = SqliteSharedStorage::open(&shared_path).unwrap();

    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: r#"{"name":"Tighten Relay","limitation":{"max_message_length":262144,"max_content_length":100000,"min_pow_difficulty":14}}"#
            .to_owned(),
    })
    .await;
    let relay = server.relay("/");
    let endpoint = TransportEndpoint(relay.clone());
    let policy = allow_loopback_policy();

    let cache = RelayCapsCache {
        fetch: no_dns(),
        ..RelayCapsCache::with_shared_storage(shared.clone())
    };
    assert_eq!(
        cache
            .advertised_event_limits_with_policy(&relay, &policy)
            .await,
        (Some(262_144), Some(100_000))
    );

    // Runtime-learned TooLarge tightens while fresh, ignores 0 and larger values,
    // and leaves cached NIP-11 document untouched.
    cache.note_max_event_bytes_with_policy(&relay, &policy, 0);
    assert_eq!(
        cache.cached_learned_max_event_bytes_with_policy(&relay, &policy),
        None
    );

    cache.note_max_event_bytes_with_policy(&relay, &policy, 89_999);
    assert_eq!(
        cache.cached_learned_max_event_bytes_with_policy(&relay, &policy),
        Some(89_999)
    );
    cache.note_max_event_bytes_with_policy(&relay, &policy, 119_999);
    assert_eq!(
        cache.cached_learned_max_event_bytes_with_policy(&relay, &policy),
        Some(89_999),
        "larger fresh rejection must not loosen bound"
    );
    cache.note_max_event_bytes_with_policy(&relay, &policy, 49_999);
    assert_eq!(
        cache.cached_learned_max_event_bytes_with_policy(&relay, &policy),
        Some(49_999),
        "smaller fresh rejection tightens bound"
    );

    // Learned PoW persists alongside NIP-11 and learned TooLarge without clobbering either.
    cache.note_min_pow_difficulty_with_policy(&relay, &policy, 20);

    // Cold-start reload verifies both learned bounds and the NIP-11 document survived.
    drop(cache);
    drop(shared);
    let reopened = SqliteSharedStorage::open(&shared_path).unwrap();
    let cold_cache = RelayCapsCache {
        fetch: no_dns(),
        ..RelayCapsCache::with_shared_storage(reopened.clone())
    };
    let info = cold_cache.cached_relay_info_with_policy(&relay, &policy, None);
    assert_eq!(info.status, Nip11FetchStatus::Available);
    assert_eq!(info.name.as_deref(), Some("Tighten Relay"));
    assert_eq!(info.max_event_bytes, Some(49_999));
    assert_eq!(info.max_content_length, Some(100_000));
    assert_eq!(info.min_pow_difficulty, Some(20));

    let limits = Arc::new(crate::relay_event_limits::AppRelayEventLimits::new(
        &[],
        cold_cache.clone(),
        policy.clone(),
    ));
    // Advertised limit stays distinct from learned upper bound, while
    // max_content_bytes keeps NIP-11 max_content_length separate (#4664).
    assert_eq!(limits.cached_max_event_bytes(&endpoint), Some(262_134));
    assert_eq!(
        limits.max_event_bytes(&endpoint, 70_000).await,
        Some(262_134)
    );
    assert_eq!(
        limits.cached_learned_max_event_bytes(&endpoint),
        Some(49_999)
    );
    assert_eq!(
        limits.learned_max_event_bytes(&endpoint, 70_000),
        Some(49_999)
    );
    assert_eq!(limits.learned_max_event_bytes(&endpoint, 40_000), None);
    assert_eq!(limits.cached_max_content_bytes(&endpoint), Some(100_000));
    assert_eq!(limits.cached_min_pow_difficulty(&endpoint), Some(20));
    assert_eq!(server.connections(), 1);

    // A NIP-11 refresh upsert must preserve persisted learned bounds.
    let key = resolve_relay_target(&relay, &policy)
        .unwrap()
        .canonical_relay;
    cold_cache
        .entries
        .lock()
        .unwrap()
        .get_mut(&key)
        .unwrap()
        .nip11
        .as_mut()
        .unwrap()
        .fresh_until = Instant::now();
    assert!(cold_cache.caps_with_policy(&relay, &policy).await.is_some());
    assert_eq!(server.connections(), 2);
    let reloaded = RelayCapsCache::with_shared_storage(reopened);
    let reloaded_info = reloaded.cached_relay_info_with_policy(&relay, &policy, None);
    assert_eq!(reloaded_info.max_event_bytes, Some(49_999));
    assert_eq!(reloaded_info.min_pow_difficulty, Some(20));
    assert_eq!(
        reloaded.cached_learned_max_event_bytes_with_policy(&relay, &policy),
        Some(49_999)
    );
    assert_eq!(
        reloaded.cached_min_pow_difficulty_with_policy(&relay, &policy),
        Some(20)
    );

    // Wire TooLarge rejection through KnownLimitPublishClient tightens the learned bound
    // and prevents resending an oversized event, while pre-send max_content_length
    // refusals never pollute learned_max_event_bytes.
    let wire_relay = TransportEndpoint(server.relay("/wire"));
    let content_server = DocumentServer::start(Reply::Document {
        status: 200,
        body: r#"{"limitation":{"max_content_length":100}}"#.to_owned(),
    })
    .await;
    let content_only_relay = TransportEndpoint(content_server.relay("/"));
    assert_eq!(
        cold_cache
            .advertised_event_limits_with_policy(content_only_relay.as_str(), &policy)
            .await,
        (None, Some(100))
    );

    let inner = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let event =
        crate::tests::epoch_gap_probe(&hex::encode([0xAA; 32]), 1_700_000_000, &"x".repeat(70_000));
    let event_bytes = serde_json::to_vec(&event).unwrap().len();
    assert!(event_bytes > 64 * 1024);
    inner.refuse_publishes_of_kind_at(
        event.kind,
        wire_relay.as_str(),
        TransportEndpointRejectionCategory::TooLarge,
    );
    let client = KnownLimitPublishClient::new(inner.clone(), limits.clone());
    let outcome = client
        .publish_event(&[wire_relay.clone(), content_only_relay.clone()], &event, 1)
        .await
        .unwrap();
    assert!(outcome.accepted.is_empty());
    assert_eq!(outcome.failed.len(), 2);
    assert_eq!(
        limits.cached_learned_max_event_bytes(&wire_relay),
        Some(event_bytes - 1)
    );
    assert_eq!(
        limits.cached_learned_max_event_bytes(&content_only_relay),
        None,
        "pre_send content-limit refusal must not pollute learned_max_event_bytes"
    );
    let attempts_before = inner.attempted_events().len();
    // Subsequent publish of the same > 64 KiB event is refused pre-send without hitting the wire.
    assert!(
        client
            .publish_event(std::slice::from_ref(&wire_relay), &event, 1)
            .await
            .is_err()
    );
    assert_eq!(inner.attempted_events().len(), attempts_before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn learned_too_large_above_commit_floor_preserves_unknown_limit_commit_safeguard() {
    use cgka_traits::{
        GroupId, MemberId, TransportAdapter as _, TransportAdapterError, TransportEndpoint,
        TransportEndpointFailureKind, TransportEndpointRejectionCategory, TransportPublishRequest,
        TransportPublishTarget,
    };
    use transport_nostr::RelayEventLimits as _;

    // Relay advertises no max_message_length (unknown event limit).
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: "{}".to_owned(),
    })
    .await;
    let relay = TransportEndpoint(server.relay(""));
    let policy = allow_loopback_policy();
    let cache = cache_with(no_dns());
    let limits = Arc::new(crate::relay_event_limits::AppRelayEventLimits::new(
        &[],
        cache.clone(),
        policy.clone(),
    ));

    let client = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let plane = transport_nostr::MarmotRelayPlane::new_with_loopback(
        Some(Duration::from_secs(30)),
        client.clone(),
        true,
    );
    let account = MemberId::new(vec![0xB1; 32]);
    let adapter = plane
        .account_adapter(account.clone(), client.clone())
        .with_event_limits(limits.clone());
    let transport_group_id = [0xE5; 32];

    // Step 1: a 512 KiB non-commit publish is rejected as TooLarge on the wire
    // through AccountRelayAdapter::publish, learning a 512 KiB - 1 upper bound.
    let huge_event = crate::tests::epoch_gap_probe(
        &hex::encode(transport_group_id),
        1_700_000_000,
        &"x".repeat(512 * 1024),
    );
    let huge_bytes = serde_json::to_vec(&huge_event).unwrap().len();
    client.refuse_publishes_of_kind_at(
        huge_event.kind,
        relay.as_str(),
        TransportEndpointRejectionCategory::TooLarge,
    );
    let report = adapter
        .publish(TransportPublishRequest {
            account_id: account.clone(),
            message: huge_event.to_transport_message().unwrap(),
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC4; 16]),
                transport_group_id: transport_group_id.to_vec(),
                endpoints: vec![relay.clone()],
            },
            required_acks: 1,
        })
        .await
        .unwrap();
    assert!(report.accepted.is_empty());
    assert_eq!(report.failed.len(), 1);
    assert_eq!(
        limits.cached_learned_max_event_bytes(&relay),
        Some(huge_bytes - 1),
        "AccountRelayAdapter::publish must record wire TooLarge upper bound"
    );
    // Learned bound >= COMMIT_SIZE_FLOOR_BYTES must NOT masquerade as a known limit.
    assert_eq!(limits.cached_max_event_bytes(&relay), None);
    assert_eq!(adapter.event_size_limits().max_event_bytes(&relay), None);

    // Step 2: a 256 KiB commit (> 128 KiB floor, < 512 KiB learned bound) must STILL
    // hit the 128 KiB unknown-limit commit safeguard — never sent on the wire.
    let mid_commit = crate::tests::epoch_gap_probe(
        &hex::encode(transport_group_id),
        1_700_000_001,
        &"y".repeat(256 * 1024),
    );
    let mid_bytes = serde_json::to_vec(&mid_commit).unwrap().len();
    assert!(mid_bytes > transport_nostr::COMMIT_SIZE_FLOOR_BYTES);
    assert!(mid_bytes < huge_bytes - 1);

    let attempts_before = client.attempted_events().len();
    let Err(TransportAdapterError::PublishEndpoints(failure)) = adapter
        .publish_commit(TransportPublishRequest {
            account_id: account.clone(),
            message: mid_commit.to_transport_message().unwrap(),
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC4; 16]),
                transport_group_id: transport_group_id.to_vec(),
                endpoints: vec![relay.clone()],
            },
            required_acks: 1,
        })
        .await
    else {
        panic!("256 KiB commit must be refused under the 128 KiB unknown-limit safeguard");
    };
    assert_eq!(
        client.attempted_events().len(),
        attempts_before,
        "256 KiB commit must never be sent over the wire"
    );
    assert_eq!(
        failure.endpoint_failures,
        vec![cgka_traits::TransportEndpointFailure::over_known_limit(
            relay.clone(),
            mid_bytes,
        )]
    );

    // When the relay is unreachable, the 256 KiB commit is held (not misjudged as too large),
    // while a 600 KiB commit (> learned bound) is still refused immediately.
    client.make_endpoints_unavailable(&[relay.as_str()]);
    let Err(TransportAdapterError::PublishEndpoints(held_failure)) = adapter
        .publish_commit(TransportPublishRequest {
            account_id: account.clone(),
            message: mid_commit.to_transport_message().unwrap(),
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC4; 16]),
                transport_group_id: transport_group_id.to_vec(),
                endpoints: vec![relay.clone()],
            },
            required_acks: 1,
        })
        .await
    else {
        panic!("offline 256 KiB commit must be held");
    };
    assert_eq!(
        held_failure.endpoint_failures[0].kind,
        TransportEndpointFailureKind::RetryableUnavailable
    );

    let over_learned_commit = crate::tests::epoch_gap_probe(
        &hex::encode(transport_group_id),
        1_700_000_002,
        &"z".repeat(600 * 1024),
    );
    let over_learned_bytes = serde_json::to_vec(&over_learned_commit).unwrap().len();
    let Err(TransportAdapterError::PublishEndpoints(over_failure)) = adapter
        .publish_commit(TransportPublishRequest {
            account_id: account.clone(),
            message: over_learned_commit.to_transport_message().unwrap(),
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC4; 16]),
                transport_group_id: transport_group_id.to_vec(),
                endpoints: vec![relay.clone()],
            },
            required_acks: 1,
        })
        .await
    else {
        panic!("commit above learned upper bound must be refused");
    };
    assert_eq!(
        over_failure.endpoint_failures,
        vec![cgka_traits::TransportEndpointFailure::over_known_limit(
            relay.clone(),
            over_learned_bytes,
        )]
    );

    // Step 3: even with a learned bound above 128 KiB, cached preflight still
    // enforces the learned bound for > learned events while `max_event_bytes`
    // stays `None` so unknown-limit floor checks are never lifted.
    let size_limits = adapter.event_size_limits();
    assert_eq!(size_limits.max_event_bytes(&relay), None);
    assert_eq!(
        size_limits.learned_max_event_bytes(&relay),
        Some(huge_bytes - 1)
    );
    let inbox_target = TransportPublishTarget::Inbox {
        recipient: MemberId::new(vec![0xD5; 32]),
        endpoints: vec![relay.clone()],
    };
    assert_eq!(
        size_limits.welcome_size_class_over(over_learned_bytes, 590 * 1024, &inbox_target),
        Some(cgka_traits::EventSizeClass::of_bytes(over_learned_bytes))
    );

    // Learning a bound below COMMIT_SIZE_FLOOR_BYTES tightens `learned_max_event_bytes`
    // while `max_event_bytes` remains `None` (still unadvertised).
    cache.note_max_event_bytes_with_policy(relay.as_str(), &policy, 90_000);
    assert_eq!(adapter.event_size_limits().max_event_bytes(&relay), None);
    assert_eq!(
        adapter.event_size_limits().learned_max_event_bytes(&relay),
        Some(90_000)
    );
    assert_eq!(
        adapter
            .event_size_limits()
            .welcome_size_class_over(100_000, 95_000, &inbox_target),
        Some(cgka_traits::EventSizeClass::From64To128Kib)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn learned_too_large_over_128kib_refuses_welcome_preflight_without_lifting_commit_floor() {
    use cgka_traits::{
        EventSizeClass, GroupId, MemberId, TransportAdapter as _, TransportAdapterError,
        TransportEndpoint, TransportPublishRequest, TransportPublishTarget,
    };

    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: r#"{"name":"Unknown Limit Relay","limitation":{}}"#.to_owned(),
    })
    .await;
    let policy = allow_loopback_policy();
    let relay = TransportEndpoint(server.relay(""));
    let cache = cache_with(no_dns());
    let limits = Arc::new(crate::relay_event_limits::AppRelayEventLimits::new(
        &[],
        cache.clone(),
        policy.clone(),
    ));
    let client = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let plane = transport_nostr::MarmotRelayPlane::new_with_loopback(
        Some(Duration::from_secs(30)),
        client.clone(),
        true,
    );
    let account = MemberId::new(vec![0xE1; 32]);
    let adapter = plane
        .account_adapter(account.clone(), client.clone())
        .with_event_limits(limits);

    // Relay has no advertised/configured limit, then learns a 200 KiB TooLarge bound.
    cache.note_max_event_bytes_with_policy(relay.as_str(), &policy, 200 * 1024);

    let size_limits = adapter.event_size_limits();
    assert_eq!(
        size_limits.max_event_bytes(&relay),
        None,
        "learned > 128 KiB bound must not populate advertised max_event_bytes or lift COMMIT_SIZE_FLOOR_BYTES"
    );
    assert_eq!(
        size_limits.learned_max_event_bytes(&relay),
        Some(200 * 1024)
    );

    let inbox_target = TransportPublishTarget::Inbox {
        recipient: MemberId::new(vec![0xE2; 32]),
        endpoints: vec![relay.clone()],
    };
    let group_target = TransportPublishTarget::Group {
        group_id: GroupId::new(vec![0xE3; 16]),
        transport_group_id: vec![0xE4; 32],
        endpoints: vec![relay.clone()],
    };

    // 250 KiB Welcome and Commit are both refused preflight so an invite cannot
    // publish its Commit before discovering the Welcome will be refused.
    assert_eq!(
        size_limits.welcome_size_class_over(250 * 1024, 240 * 1024, &inbox_target),
        Some(EventSizeClass::From128To256Kib)
    );
    assert_eq!(
        size_limits.size_class_over(250 * 1024, &group_target),
        Some(EventSizeClass::From128To256Kib)
    );

    // 150 KiB Welcome (under 200 KiB learned bound) still fits Welcome preflight.
    assert_eq!(
        size_limits.welcome_size_class_over(150 * 1024, 140 * 1024, &inbox_target),
        None
    );

    // Meanwhile, a ~150 KiB Commit (> 128 KiB unknown-limit floor, < 200 KiB learned bound)
    // is still refused unsent under the unknown-limit Commit safeguard.
    let transport_group_id = [0xE4u8; 32];
    let commit_150k = crate::tests::epoch_gap_probe(
        &hex::encode(transport_group_id),
        1_700_000_010,
        &"c".repeat(110 * 1024),
    );
    let commit_bytes = serde_json::to_vec(&commit_150k).unwrap().len();
    assert!(commit_bytes > transport_nostr::COMMIT_SIZE_FLOOR_BYTES);
    assert!(commit_bytes < 200 * 1024);

    let attempts_before = client.attempted_events().len();
    let Err(TransportAdapterError::PublishEndpoints(failure)) = adapter
        .publish_commit(TransportPublishRequest {
            account_id: account,
            message: commit_150k.to_transport_message().unwrap(),
            target: group_target,
            required_acks: 1,
        })
        .await
    else {
        panic!("150 KiB commit must remain refused under the 128 KiB unknown-limit safeguard");
    };
    assert_eq!(
        client.attempted_events().len(),
        attempts_before,
        "150 KiB commit must never be sent over the wire"
    );
    assert_eq!(
        failure.endpoint_failures,
        vec![cgka_traits::TransportEndpointFailure::over_known_limit(
            relay,
            commit_bytes,
        )]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credential_and_query_relay_urls_are_never_persisted_to_shared_storage() {
    let dir = tempfile::tempdir().unwrap();
    let shared_path = dir.path().join("shared.sqlite3");
    let shared = SqliteSharedStorage::open(&shared_path).unwrap();
    let ok_server = DocumentServer::start(Reply::Document {
        status: 200,
        body: r#"{"name":"Private Relay","limitation":{"max_limit":250}}"#.to_owned(),
    })
    .await;
    let err_server = DocumentServer::start(Reply::Document {
        status: 404,
        body: String::new(),
    })
    .await;
    let policy = allow_loopback_policy();
    let cache = RelayCapsCache {
        fetch: no_dns(),
        ..RelayCapsCache::with_shared_storage(shared.clone())
    };

    let user_a = format!("ws://alice:secretA@127.0.0.1:{}/nostr", ok_server.port);
    let user_b = format!("ws://bob:secretB@127.0.0.1:{}/nostr", ok_server.port);
    let query_a = format!("ws://127.0.0.1:{}/nostr?token=alpha", ok_server.port);
    let query_b = format!("ws://127.0.0.1:{}/nostr?token=beta", ok_server.port);
    let path_token_a = format!("ws://127.0.0.1:{}/private-token-a", ok_server.port);
    let path_token_b = format!("ws://127.0.0.1:{}/private-token-b", ok_server.port);
    let failing_cred = format!("ws://carol:secretC@127.0.0.1:{}/", err_server.port);
    let failing_path_token = format!("ws://127.0.0.1:{}/private-token-err", err_server.port);

    for url in [
        &user_a,
        &user_b,
        &query_a,
        &query_b,
        &path_token_a,
        &path_token_b,
    ] {
        assert_eq!(
            cache
                .caps_with_policy(url, &policy)
                .await
                .and_then(|c| c.max_limit),
            Some(250),
            "{url}"
        );
    }
    assert_eq!(cache.caps_with_policy(&failing_cred, &policy).await, None);
    assert_eq!(
        cache.caps_with_policy(&failing_path_token, &policy).await,
        None
    );
    // Distinct credentialed/tokenized/non-root URLs must not collapse onto one in-memory key.
    assert_eq!(ok_server.connections(), 6);

    // Learned limits stay isolated per URL in memory and never touch shared.sqlite3.
    cache.note_max_event_bytes_with_policy(&user_a, &policy, 80_000);
    cache.note_max_event_bytes_with_policy(&user_b, &policy, 60_000);
    cache.note_min_pow_difficulty_with_policy(&query_a, &policy, 18);
    cache.note_min_pow_difficulty_with_policy(&query_b, &policy, 22);
    cache.note_max_event_bytes_with_policy(&path_token_a, &policy, 75_000);
    cache.note_min_pow_difficulty_with_policy(&path_token_b, &policy, 19);
    assert_eq!(
        cache.cached_learned_max_event_bytes_with_policy(&user_a, &policy),
        Some(80_000)
    );
    assert_eq!(
        cache.cached_learned_max_event_bytes_with_policy(&user_b, &policy),
        Some(60_000)
    );
    assert_eq!(
        cache.cached_min_pow_difficulty_with_policy(&query_a, &policy),
        Some(18)
    );
    assert_eq!(
        cache.cached_min_pow_difficulty_with_policy(&query_b, &policy),
        Some(22)
    );
    assert_eq!(
        cache.cached_learned_max_event_bytes_with_policy(&path_token_a, &policy),
        Some(75_000)
    );
    assert_eq!(
        cache.cached_min_pow_difficulty_with_policy(&path_token_b, &policy),
        Some(19)
    );

    // Verify shared.sqlite3 has zero rows written for any of those URLs.
    let conn = rusqlite::Connection::open(&shared_path).unwrap();
    let count: i64 = conn
        .query_row("SELECT count(*) FROM relay_nip11_cache", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        count, 0,
        "credential-bearing, query-token, and non-root path URLs must never persist into shared.sqlite3"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warm_hydration_at_cache_capacity_does_not_evict_freshly_loaded_rows() {
    let dir = tempfile::tempdir().unwrap();
    let shared_path = dir.path().join("shared.sqlite3");
    let shared = SqliteSharedStorage::open(&shared_path).unwrap();

    let server_persisted = DocumentServer::start(Reply::Document {
        status: 200,
        body: r#"{"name":"Persisted Relay","limitation":{"max_message_length":262144}}"#.to_owned(),
    })
    .await;
    let server_missing = DocumentServer::start(Reply::Document {
        status: 200,
        body: r#"{"name":"Missing Relay","limitation":{"max_message_length":131072}}"#.to_owned(),
    })
    .await;
    let persisted_url = server_persisted.relay("");
    let missing_url = server_missing.relay("");
    let policy = allow_loopback_policy();

    // Persist one relay with a shorter remaining TTL than long-lived in-memory fillers.
    let now_unix = crate::unix_now_seconds();
    shared
        .upsert_relay_nip11(&storage_sqlite::CachedRelayNip11 {
            relay_url: persisted_url.clone(),
            status: storage_sqlite::RelayNip11Status::Available(
                storage_sqlite::CachedRelayNip11Document {
                    name: Some("Persisted Relay".to_owned()),
                    software: None,
                    version: None,
                    supported_nips: vec![1, 11],
                    max_limit: None,
                    negentropy: false,
                    max_message_length: Some(262_144),
                    max_content_length: None,
                    max_event_tags: None,
                    min_pow_difficulty: None,
                    created_at_lower_limit: None,
                    auth_required: false,
                    payment_required: false,
                    restricted_writes: false,
                },
            ),
            fetched_at_unix: now_unix.saturating_sub(1_800),
            fresh_until_unix: now_unix + 600,
            learned_limits: storage_sqlite::LearnedRelayLimits::default(),
        })
        .unwrap();

    let cache = RelayCapsCache {
        fetch: no_dns(),
        ..RelayCapsCache::with_shared_storage(shared)
    };

    // Fill the cache to MAX_CACHED_RELAYS with long-lived entries (fresh for 1 hour > 600s).
    let long_fresh = Instant::now() + DOCUMENT_FRESH_FOR;
    {
        let mut entries = cache.entries.lock().unwrap();
        for idx in 0..MAX_CACHED_RELAYS {
            entries.insert(
                format!("wss://filler-{idx}.example"),
                CacheEntry {
                    nip11: Some(CachedNip11Slot {
                        status: Nip11FetchStatus::Available,
                        document: Some(Nip11Document::default()),
                        fetched_at_unix: now_unix,
                        fresh_until: long_fresh,
                        fresh_until_unix: now_unix + DOCUMENT_FRESH_FOR.as_secs(),
                    }),
                    learned_max_event_bytes: None,
                    learned_min_pow_difficulty: None,
                    storage_checked: true,
                },
            );
        }
    }

    // Warm both the persisted relay and a missing relay together at full capacity:
    // marking `missing_url` as `storage_checked` must NOT evict `persisted_url`
    // (which has a shorter 600s TTL than the 1h fillers) and force an HTTP refetch.
    cache
        .warm_relays_with_policy(&[persisted_url.clone(), missing_url.clone()], &policy)
        .await;

    assert_eq!(
        server_persisted.connections(),
        0,
        "persisted fresh row must not be evicted by its own hydration batch"
    );
    assert_eq!(
        server_missing.connections(),
        1,
        "missing relay must still be fetched once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn small_learned_too_large_preserves_direct_and_queued_invite_admission() {
    use cgka_traits::{
        GroupId, MemberId, TransportAdapter as _, TransportEndpoint, TransportPublishTarget,
    };
    use transport_nostr::LEARNED_EVENT_SIZE_FLOOR_BYTES;

    let policy = allow_loopback_policy();
    let relay = TransportEndpoint("ws://127.0.0.1:45555".to_owned());
    let stricter_relay = TransportEndpoint("ws://127.0.0.1:45556".to_owned());
    let cache = cache_with(no_dns());
    let limits = Arc::new(crate::relay_event_limits::AppRelayEventLimits::new(
        &[crate::RelayEventLimit {
            relay: stricter_relay.as_str().to_owned(),
            max_event_bytes: 2_000,
        }],
        cache.clone(),
        policy.clone(),
    ));

    // Record a transient small 4 KiB TooLarge rejection on both relays.
    cache.note_max_event_bytes_with_policy(relay.as_str(), &policy, 4_095);
    cache.note_max_event_bytes_with_policy(stricter_relay.as_str(), &policy, 4_095);

    let client = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let plane = transport_nostr::MarmotRelayPlane::new_with_loopback(
        Some(Duration::from_secs(30)),
        client.clone(),
        true,
    );
    let adapter = plane
        .account_adapter(MemberId::new(vec![0xC1; 32]), client)
        .with_event_limits(limits);
    let size_limits = adapter.event_size_limits();

    // Cached admission keeps advertised/configured limits in `max_event_bytes`
    // and floors learned bounds at 64 KiB in `learned_max_event_bytes`.
    assert_eq!(size_limits.max_event_bytes(&relay), None);
    assert_eq!(
        size_limits.learned_max_event_bytes(&relay),
        Some(LEARNED_EVENT_SIZE_FLOOR_BYTES)
    );
    assert_eq!(size_limits.max_event_bytes(&stricter_relay), Some(2_000));
    assert_eq!(
        size_limits.learned_max_event_bytes(&stricter_relay),
        Some(LEARNED_EVENT_SIZE_FLOOR_BYTES)
    );

    let group_target = TransportPublishTarget::Group {
        group_id: GroupId::new(vec![0xA2; 16]),
        transport_group_id: vec![0xB3; 32],
        endpoints: vec![relay.clone()],
    };
    let inbox_target = TransportPublishTarget::Inbox {
        recipient: MemberId::new(vec![0xD4; 32]),
        endpoints: vec![relay.clone()],
    };

    // An 8 KiB direct or queued invite commit/Welcome is NOT refused locally after a 4 KiB refusal.
    assert_eq!(size_limits.size_class_over(8 * 1024, &group_target), None);
    assert_eq!(
        size_limits.welcome_size_class_over(8 * 1024, 6 * 1024, &inbox_target),
        None
    );

    // An event over 64 KiB IS refused preflight, and diagnostic CachedRelayInfo keeps the exact 4,095 bound.
    assert!(
        size_limits
            .size_class_over(70 * 1024, &group_target)
            .is_some()
    );
    assert!(
        size_limits
            .welcome_size_class_over(70 * 1024, 60 * 1024, &inbox_target)
            .is_some()
    );
    let info = cache.cached_relay_info_with_policy(relay.as_str(), &policy, None);
    assert_eq!(info.max_event_bytes, Some(4_095));

    // End-to-end direct invite check: after a transient 4 KiB TooLarge rejection on
    // both the group relay and invitee inbox relay, an ordinary small direct invite
    // (> 4,095 bytes, < 64 KiB) succeeds instead of being rejected preflight.
    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap();
    let scripted = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec!["wss://relay.example".into()],
        // Classical ciphersuite keeps a 2-member inline Welcome under 64 KiB
        // (and > 4,095 bytes) so this test exercises the <= 64 KiB learned-bound
        // floor on direct invites instead of PQ (~77 KiB) Welcomes.
        crate::MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_open_ranking_provider(None, Vec::new())
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID]),
    )
    .with_test_relay_client(scripted.clone());
    let mut lists = nostr_directory::AccountRelayListStatus::empty();
    lists.inbox.created_at = crate::unix_now_seconds() + 60;
    lists.inbox.relays = vec!["wss://inbox.example".into()];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&bob.account_id_hex, &lists)
        .unwrap();
    app.client("bob")
        .await
        .unwrap()
        .publish_key_package()
        .await
        .unwrap();
    let app_policy = app.inner.config.relay_safety_policy();
    app.inner.relay_caps.note_max_event_bytes_with_policy(
        "wss://relay.example",
        &app_policy,
        4_095,
    );
    app.inner.relay_caps.note_max_event_bytes_with_policy(
        "wss://inbox.example",
        &app_policy,
        4_095,
    );

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("small-learned-invite", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let direct = alice
        .invite_members(&group, &[bob.account_id_hex.as_str()])
        .await;
    assert!(
        direct.is_ok(),
        "small direct invite must not be rejected after a 4 KiB TooLarge bound: {direct:?}"
    );
    let welcome_event_bytes = scripted
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == 1059)
        .map(|event| serde_json::to_vec(event).unwrap().len())
        .max()
        .expect("direct invite must publish a kind-1059 Welcome");
    assert!(
        welcome_event_bytes > 4_095 && welcome_event_bytes <= LEARNED_EVENT_SIZE_FLOOR_BYTES,
        "test Welcome ({welcome_event_bytes} bytes) must sit above the 4,095-byte learned bound and within the 64 KiB floor"
    );
}

#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn small_learned_too_large_does_not_retire_queued_invite_unsent() {
    const OPEN_WINDOW_QUIESCENCE_MS: u64 = 60_000;

    async fn deliver_all(
        client: &mut crate::AppClient,
        account_id_hex: &str,
        relay: &crate::tests::ScriptedPushRelayClient,
        cursor: &mut usize,
    ) {
        let events = relay.published_events.lock().unwrap().clone();
        for event in &events[*cursor..] {
            let plane = match event.kind {
                1059 if event.tags.iter().any(|tag| {
                    tag.first().is_some_and(|v| v == "p")
                        && tag.get(1).is_some_and(|v| v == account_id_hex)
                }) =>
                {
                    cgka_traits::TransportDeliveryPlane::AccountInbox
                }
                transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE => {
                    cgka_traits::TransportDeliveryPlane::Group
                }
                _ => continue,
            };
            client
                .ingest_received_delivery(cgka_traits::TransportDelivery {
                    account_id: cgka_traits::MemberId::new(hex::decode(account_id_hex).unwrap()),
                    group_id_hint: None,
                    message: event.to_transport_message().unwrap(),
                    received_at: cgka_traits::Timestamp(crate::unix_now_seconds()),
                    source: cgka_traits::TransportDeliverySource {
                        transport: cgka_traits::transport::TransportSource("nostr".into()),
                        plane,
                        endpoint: None,
                        subscription_id: None,
                        wire: None,
                    },
                })
                .await
                .unwrap();
        }
        *cursor = events.len();
        client.sync().await.unwrap();
    }

    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    let alice_acct = home.create_account("alice").unwrap();
    let bob_acct = home.create_account("bob").unwrap();
    let carol_acct = home.create_account("carol").unwrap();
    let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let build_app = |quiescence_ms| {
        crate::MarmotApp::with_relays_and_config(
            dir.path(),
            vec!["wss://relay.example".into()],
            // Classical ciphersuite keeps a 3-member Welcome under 64 KiB
            // (and > 4,095 bytes) so this test exercises the <= 64 KiB
            // learned-bound floor on queued invites.
            crate::MarmotAppConfig::white_noise()
                .with_allow_loopback_relay_endpoints(true)
                .with_open_ranking_provider(None, Vec::new())
                .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID])
                .with_dev_settlement_quiescence_ms(quiescence_ms)
                .with_dev_scheduled_convergence_delay_ms(0),
        )
        .with_test_relay_client(relay.clone())
    };

    let app = build_app(OPEN_WINDOW_QUIESCENCE_MS);
    for member in [
        &alice_acct.account_id_hex,
        &bob_acct.account_id_hex,
        &carol_acct.account_id_hex,
    ] {
        let mut lists = nostr_directory::AccountRelayListStatus::empty();
        lists.inbox.created_at = crate::unix_now_seconds() + 60;
        lists.inbox.relays = vec!["wss://inbox.example".into()];
        lists.refresh();
        app.directory()
            .remember_directory_relay_lists(member, &lists)
            .unwrap();
    }

    let mut alice = app.client("alice").await.unwrap();
    alice.publish_key_package().await.unwrap();
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    app.client("carol")
        .await
        .unwrap()
        .publish_key_package()
        .await
        .unwrap();

    let mut alice_cursor = 0;
    let mut bob_cursor = 0;
    let group = alice
        .create_group("queued-small-learned", &[&bob_acct.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    deliver_all(&mut bob, &bob_acct.account_id_hex, &relay, &mut bob_cursor).await;
    bob.accept_group_invite(&group).unwrap();
    bob.runtime
        .send(cgka_traits::engine::SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    deliver_all(
        &mut alice,
        &alice_acct.account_id_hex,
        &relay,
        &mut alice_cursor,
    )
    .await;

    // Queue Carol's invite while Alice's settlement window is open.
    alice
        .invite_members(&group, &[carol_acct.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("queued invite accepted");
    assert!(alice.runtime.has_queued_outbound_intents(&group).unwrap());
    drop(alice);
    drop(bob);

    // Reopen Alice with zero quiescence AND a transient 4 KiB learned TooLarge bound
    // on both the group relay and Carol's inbox relay.
    let settled_app = build_app(0);
    let policy = settled_app.inner.config.relay_safety_policy();
    settled_app
        .inner
        .relay_caps
        .note_max_event_bytes_with_policy("wss://relay.example", &policy, 4_095);
    settled_app
        .inner
        .relay_caps
        .note_max_event_bytes_with_policy("wss://inbox.example", &policy, 4_095);

    let mut alice = settled_app.client("alice").await.unwrap();
    let mut events = Vec::new();
    for _ in 0..8 {
        let effects = alice.runtime.advance_convergence(&group).await.unwrap();
        events.extend(effects.events);
        if !alice.runtime.has_queued_outbound_intents(&group).unwrap() {
            break;
        }
    }
    assert!(
        !alice.runtime.has_queued_outbound_intents(&group).unwrap(),
        "queued invite should drain once the settlement window closes"
    );
    assert!(
        events
            .iter()
            .all(|event| !matches!(event, cgka_traits::GroupEvent::QueuedIntentRefused { .. })),
        "small queued invite must not be retired unsent after a 4 KiB TooLarge bound: {events:?}"
    );
    let carol_id = cgka_traits::MemberId::new(hex::decode(&carol_acct.account_id_hex).unwrap());
    let members = alice.runtime.group_record(&group).unwrap().members;
    assert!(
        members.iter().any(|m| m.id == carol_id),
        "carol must be added when the queued invite drains"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn synchronous_transport_limit_callbacks_perform_zero_storage_io() {
    use cgka_traits::TransportEndpoint;
    use transport_nostr::RelayEventLimits as _;

    let dir = tempfile::tempdir().unwrap();
    let shared = SqliteSharedStorage::open(dir.path().join("shared.sqlite3")).unwrap();
    let policy = allow_loopback_policy();
    let relay = "ws://127.0.0.1:44444";
    let endpoint = TransportEndpoint(relay.to_owned());
    let now_unix = now_unix_secs();

    // Pre-populate shared.sqlite3 with a fresh NIP-11 doc and learned limits.
    shared
        .upsert_relay_nip11(&CachedRelayNip11 {
            relay_url: relay.to_owned(),
            status: RelayNip11Status::Available(CachedRelayNip11Document {
                max_message_length: Some(262_144),
                max_content_length: Some(65_536),
                min_pow_difficulty: Some(16),
                auth_required: true,
                ..CachedRelayNip11Document::default()
            }),
            fetched_at_unix: now_unix,
            fresh_until_unix: now_unix + 1_800,
            learned_limits: LearnedRelayLimits {
                max_event_bytes: Some(LearnedRelayMaxEventBytes {
                    max_event_bytes: 90_000,
                    fresh_until_unix: now_unix + 1_800,
                }),
                min_pow_difficulty: Some(LearnedRelayMinPowDifficulty {
                    min_pow_difficulty: 20,
                    fresh_until_unix: now_unix + 1_800,
                }),
            },
        })
        .unwrap();

    let opener_calls = Arc::new(AtomicUsize::new(0));
    let calls_counter = opener_calls.clone();
    let shared_clone = shared.clone();
    let cold_cache = RelayCapsCache {
        fetch: no_dns(),
        ..RelayCapsCache::with_storage_opener(move || {
            calls_counter.fetch_add(1, Ordering::SeqCst);
            Some(shared_clone.clone())
        })
    };
    let limits = crate::relay_event_limits::AppRelayEventLimits::new(
        &[],
        cold_cache.clone(),
        policy.clone(),
    );

    // On a cold cache, every synchronous transport callback and <= 64 KiB check
    // stays strictly in memory and never touches SQLite.
    assert_eq!(limits.cached_max_event_bytes(&endpoint), None);
    assert_eq!(limits.cached_max_content_bytes(&endpoint), None);
    assert_eq!(limits.cached_learned_max_event_bytes(&endpoint), None);
    assert_eq!(limits.learned_max_event_bytes(&endpoint, 100_000), None);
    assert_eq!(limits.cached_min_pow_difficulty(&endpoint), None);
    assert!(!limits.cached_welcome_auth_required(&endpoint));
    assert_eq!(limits.max_event_bytes(&endpoint, 4_000).await, None);
    assert_eq!(limits.max_content_bytes(&endpoint, 4_000).await, None);
    assert_eq!(
        opener_calls.load(Ordering::SeqCst),
        0,
        "synchronous RelayEventLimits callbacks must perform zero SQLite I/O"
    );

    // Async warming hydrates from SharedStore off the worker thread; afterwards
    // memory-only transport callbacks see every persisted limit with zero further I/O.
    cold_cache.warm_relays_with_policy([relay], &policy).await;
    assert_eq!(opener_calls.load(Ordering::SeqCst), 1);
    assert_eq!(limits.cached_max_event_bytes(&endpoint), Some(262_134));
    assert_eq!(limits.cached_max_content_bytes(&endpoint), Some(65_536));
    assert_eq!(
        limits.cached_learned_max_event_bytes(&endpoint),
        Some(90_000)
    );
    assert_eq!(limits.cached_min_pow_difficulty(&endpoint), Some(20));
    assert!(limits.cached_welcome_auth_required(&endpoint));
    assert_eq!(opener_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warm_relays_is_bounded_skips_fresh_entries_and_is_cancel_safe() {
    let dir = tempfile::tempdir().unwrap();
    let shared = SqliteSharedStorage::open(dir.path().join("shared.sqlite3")).unwrap();
    let policy = allow_loopback_policy();

    let fast_server = DocumentServer::start(Reply::Document {
        status: 200,
        body: STRFRY_NIP11.to_owned(),
    })
    .await;
    let disk_server = DocumentServer::start(Reply::Document {
        status: 200,
        body: STRFRY_NIP11.to_owned(),
    })
    .await;

    // Pre-populate one root-path relay in SharedStore and another in memory; both must be skipped.
    let pre_cached_disk = disk_server.relay("/");
    let disk_key = resolve_relay_target(&pre_cached_disk, &policy)
        .unwrap()
        .canonical_relay;
    let now_unix = now_unix_secs();
    shared
        .upsert_relay_nip11(&CachedRelayNip11 {
            relay_url: disk_key,
            status: RelayNip11Status::Available(CachedRelayNip11Document {
                name: Some("Disk\u{202E}Cached".to_owned()),
                ..CachedRelayNip11Document::default()
            }),
            fetched_at_unix: now_unix,
            fresh_until_unix: now_unix + 1_800,
            learned_limits: LearnedRelayLimits::default(),
        })
        .unwrap();

    let cache = RelayCapsCache {
        fetch: no_dns(),
        ..RelayCapsCache::with_shared_storage(shared)
    };
    let pre_cached_mem = fast_server.relay("/from-mem");
    assert!(
        cache
            .caps_with_policy(&pre_cached_mem, &policy)
            .await
            .is_some()
    );
    assert_eq!(fast_server.connections(), 1);

    // Feed refused relays, duplicate spellings, fresh entries, and > MAX_WARM_RELAYS unique endpoints.
    let mut endpoints = vec![
        "ws://public-plaintext.example".to_owned(),
        format!("wss://{}", transport_nostr::retired_relay_hosts()[0]),
        pre_cached_disk.clone(),
        pre_cached_mem.clone(),
        pre_cached_mem.to_uppercase(),
    ];
    for idx in 0..(MAX_WARM_RELAYS + 6) {
        endpoints.push(fast_server.relay(&format!("/r-{idx}")));
    }

    cache.warm_relays_with_policy(&endpoints, &policy).await;

    // At most MAX_WARM_RELAYS allowed unique relays were admitted: 2 were already
    // fresh (disk + mem), so at most MAX_WARM_RELAYS - 2 new HTTP fetches ran.
    assert_eq!(disk_server.connections(), 0);
    assert_eq!(
        fast_server.connections(),
        1 + (MAX_WARM_RELAYS - 2),
        "warm must cap at MAX_WARM_RELAYS and skip fresh memory/disk entries"
    );
    // Legacy unsanitized name in SharedStore is also sanitized on hydration.
    let disk_info = cache.cached_relay_info_with_policy(&pre_cached_disk, &policy, None);
    assert_eq!(disk_info.status, Nip11FetchStatus::Available);
    assert_eq!(disk_info.name.as_deref(), Some("DiskCached"));

    // Verify bounded concurrency (<= WARM_CONCURRENCY) across multiple slow relays.
    let slow_server = DocumentServer::start(Reply::Slow {
        delay: Duration::from_millis(60),
        body: STRFRY_NIP11.to_owned(),
    })
    .await;
    let slow_endpoints: Vec<String> = (0..10)
        .map(|idx| slow_server.relay(&format!("/slow-{idx}")))
        .collect();
    let slow_cache = cache_with(no_dns());
    slow_cache
        .warm_relays_with_policy(&slow_endpoints, &policy)
        .await;
    assert_eq!(slow_server.connections(), 10);
    assert!(
        slow_server.max_concurrent() <= WARM_CONCURRENCY,
        "peak concurrency {} exceeded WARM_CONCURRENCY ({WARM_CONCURRENCY})",
        slow_server.max_concurrent()
    );

    // Verify cancel-safety on a hanging relay: cancelling warm once the request is in flight
    // leaves zero stuck in_flight locks.
    let hanging_server = DocumentServer::start(Reply::Hang).await;
    let hanging_relay = hanging_server.relay("/hang");
    let cancel_cache = cache_with(no_dns());
    let warm_future = cancel_cache.warm_relays_with_policy([&hanging_relay], &policy);
    tokio::select! {
        _ = warm_future => panic!("hanging relay warm unexpectedly finished"),
        _ = hanging_server.wait_connected() => {}
    }
    assert!(
        cancel_cache.in_flight.lock().unwrap().is_empty(),
        "dropping an in-flight warm must clean up its single-flight lock"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_relays_do_zero_io() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: STRFRY_NIP11.to_owned(),
    })
    .await;
    let relay = server.relay("/");

    // Production app with refused loopback relay performs zero network or SQLite I/O.
    let prod_dir = tempfile::tempdir().unwrap();
    let prod_app = crate::MarmotApp::with_relays_and_config(
        prod_dir.path(),
        vec![],
        crate::MarmotAppConfig::white_noise(),
    );
    assert_eq!(prod_app.relay_caps(&relay).await, None);
    prod_app.warm_relay_caps(std::slice::from_ref(&relay)).await;
    assert_eq!(
        prod_app.cached_relay_info(&relay).status,
        Nip11FetchStatus::Unknown
    );
    assert_eq!(server.connections(), 0);
    assert!(
        !prod_app.shared_storage_path().exists(),
        "refused relays must not open shared.sqlite3"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_test_cache_does_zero_io() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: STRFRY_NIP11.to_owned(),
    })
    .await;
    let relay = server.relay("/");

    let dir = tempfile::tempdir().unwrap();
    let app = crate::MarmotApp::with_relays_and_config(
        dir.path(),
        vec![],
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
    .with_offline_noop_relay_client_for_test();

    assert_eq!(app.relay_caps(&relay).await, None);
    app.warm_relay_caps(std::slice::from_ref(&relay)).await;
    let info = app.cached_relay_info(&relay);
    assert_eq!(info.status, Nip11FetchStatus::Unknown);
    assert_eq!(server.connections(), 0);
    assert!(
        !app.shared_storage_path().exists(),
        "offline test cache must not open or create shared.sqlite3"
    );

    // Offline cache ignores note_* and keeps zero I/O even if a storage opener exists.
    let opener_calls = Arc::new(AtomicUsize::new(0));
    let calls = opener_calls.clone();
    let mut cache = RelayCapsCache::disabled_for_test();
    cache.storage = Some(Arc::new(move || {
        calls.fetch_add(1, Ordering::SeqCst);
        None
    }));
    let changes = cache.subscribe_learned_limit_changes();
    let policy = allow_loopback_policy();
    let note_limits = |cache: &RelayCapsCache| {
        cache.note_max_event_bytes_with_policy(&relay, &policy, 50_000);
        cache.note_min_pow_difficulty_with_policy(&relay, &policy, 20);
    };
    note_limits(&cache);
    assert_eq!(opener_calls.load(Ordering::SeqCst), 0);
    assert!(!changes.has_changed().unwrap());
    assert_eq!(
        cache.cached_learned_max_event_bytes_with_policy(&relay, &policy),
        None
    );
    assert_eq!(
        cache.cached_min_pow_difficulty_with_policy(&relay, &policy),
        None
    );
    assert_eq!(opener_calls.load(Ordering::SeqCst), 0);
    cache.offline_disabled = false;
    assert_eq!(
        cache.cached_learned_max_event_bytes_with_policy(&relay, &policy),
        None
    );
    assert_eq!(
        cache.cached_min_pow_difficulty_with_policy(&relay, &policy),
        None
    );
    let before_notes = opener_calls.load(Ordering::SeqCst);
    note_limits(&cache);
    assert!(opener_calls.load(Ordering::SeqCst) > before_notes);
    assert!(changes.has_changed().unwrap());
    assert_eq!(
        cache.cached_learned_max_event_bytes_with_policy(&relay, &policy),
        Some(50_000)
    );
    assert_eq!(
        cache.cached_min_pow_difficulty_with_policy(&relay, &policy),
        Some(20)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn marmot_app_persists_nip11_across_reopen_and_respects_close_storage() {
    let server = DocumentServer::start(Reply::Document {
        status: 200,
        body: r#"{"name":"App Relay","limitation":{"max_message_length":262144,"max_content_length":131072}}"#
            .to_owned(),
    })
    .await;
    let relay = server.relay("/");
    let dir = tempfile::tempdir().unwrap();
    let deployment = crate::MarmotDeployment {
        relay_event_limits: vec![crate::RelayEventLimit {
            relay: relay.clone(),
            max_event_bytes: 200_000,
        }],
        ..crate::MarmotDeployment::white_noise()
    };
    let config = crate::MarmotAppConfig::white_noise()
        .with_deployment(deployment)
        .with_allow_loopback_relay_endpoints(true);

    let app = crate::MarmotApp::with_relays_and_config(dir.path(), vec![], config.clone());
    app.warm_relay_caps(std::slice::from_ref(&relay)).await;
    assert_eq!(server.connections(), 1);

    let limits = app.cached_effective_limits(&relay);
    assert_eq!(limits.max_serialized_event_bytes, Some(200_000));
    assert_eq!(limits.max_event_bytes, Some(131_072));
    assert_eq!(limits.max_content_length, Some(131_072));

    app.close_storage().unwrap();
    // After terminal close, shared_storage stays closed and does not reopen.
    assert!(app.shared_storage().is_err());

    // Reopen a fresh MarmotApp on the same root: cached_relay_info hydrates from shared.sqlite3 with zero HTTP fetches.
    let reopened = crate::MarmotApp::with_relays_and_config(dir.path(), vec![], config);
    let info = reopened.cached_relay_info(&relay);
    assert_eq!(info.status, Nip11FetchStatus::Available);
    assert_eq!(info.name.as_deref(), Some("App Relay"));
    assert_eq!(info.max_event_bytes, Some(131_072));
    assert_eq!(server.connections(), 1);
}

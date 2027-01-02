#![expect(
    clippy::disallowed_methods,
    reason = "the fixture dials local relays directly; the proxy policy is crate-private"
)]
#![expect(
    deprecated,
    reason = "reads a relay's stored events with nostr-sdk's deprecated `fetch_events`"
)]

#[path = "support/benchmark.rs"]
mod benchmark;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Once};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID;
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_REACTION};
use cgka_traits::{GroupId, TransportEndpoint};
use futures::future::BoxFuture;
use marmot_account::{AccountHome, AccountHomeError, AccountSecretStore, KeychainSecretStore};
use marmot_app::AccountKeyPackageLocalState;
use marmot_app::audit_otlp_sender::AuditOtlpSender;
use marmot_app::{
    AccountRelayListBootstrap, AccountSetupRequest, AccountSetupResult, AppError, AppMessageQuery,
    AuditLogSettings, ChatListRow, ChatNotificationMode, MarmotApp, MarmotAppConfig,
    MarmotAppEvent, MarmotAppRuntime, MediaUploadAttachmentRequest, MediaUploadRequest,
    MissingRelayListKind, NotificationTrigger, NotificationWakeSource, PushPlatform,
    RetentionSweepStatus, RuntimeMessageUpdate, RuntimeNotificationsSubscription, SelfMembership,
    SignOutOptions, TimelineMessageQuery, TimelinePagination, UserProfileMetadata, tag_value,
};
use marmot_forensics::v5::{EndpointRef, Record as V5Record};
use nostr_sdk::local_relay::{
    LocalRelay, QueryPolicy, QueryPolicyResult, WritePolicy, WritePolicyResult,
};
use nostr_sdk::prelude::{
    Client as NostrSdkClient, Event, EventBuilder, Filter, FinalizeEvent, Keys, Kind,
    MachineReadablePrefix, Tag, Timestamp as NostrTimestamp,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tokio::time::{Duration, Instant, sleep, timeout};
use transport_nostr_adapter::{
    KIND_MARMOT_KEY_PACKAGE, KIND_NIP65_RELAY_LIST, NostrRelayClient, NostrSdkRelayClient,
};
use transport_nostr_peeler::{NOSTR_GROUP_CONTENT_MIN_LEN, NostrTransportEvent};

#[cfg(marmot_app_feature = "test-policy-overrides")]
const AUDIT_TRACKER_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(not(marmot_app_feature = "test-policy-overrides"))]
const AUDIT_TRACKER_REQUEST_TIMEOUT: Duration = Duration::from_secs(45);

fn use_fast_audit_batches(runtime: &MarmotAppRuntime) {
    #[cfg(marmot_app_feature = "test-policy-overrides")]
    runtime.set_audit_log_batch_window_for_test(Duration::ZERO);
    #[cfg(not(marmot_app_feature = "test-policy-overrides"))]
    let _ = runtime;
}

const AUDIT_TRACKER_NON_BLOCKING_TIMEOUT: Duration = Duration::from_secs(5);

#[test]
#[ignore = "diagnostic active-group send and publication timing matrix"]
fn active_group_send_timings() {
    benchmark::run(run_active_group_send_timings);
}

#[tokio::main(flavor = "multi_thread", worker_threads = 16)]
async fn run_active_group_send_timings() {
    for member_count in [2, 5, 9] {
        eprintln!("starting members={member_count}");
        let dir = tempfile::tempdir().unwrap();
        let (_relay, url) = timeout(Duration::from_secs(5), mock_relay())
            .await
            .expect("local relay starts");
        eprintln!("local relay ready");
        let mut runtimes = Vec::new();
        let mut accounts = Vec::new();
        for index in 0..member_count {
            let app = MarmotApp::with_relay_and_config(
                dir.path().join(index.to_string()),
                url.clone(),
                MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
            );
            let runtime = MarmotAppRuntime::new(app);
            let account = timeout(
                Duration::from_secs(45),
                create_network_ready_identity(
                    &runtime,
                    AccountSetupRequest {
                        default_relays: vec![endpoint(&url)],
                        bootstrap_relays: vec![endpoint(&url)],
                        publish_initial_key_package: true,
                        ..AccountSetupRequest::default()
                    },
                ),
            )
            .await
            .expect("identity setup completes");
            eprintln!("created member={index}");
            accounts.push(account.account.account_id_hex);
            runtimes.push(runtime);
        }
        let group = timeout(
            Duration::from_secs(45),
            runtimes[0].create_group(&accounts[0], "active latency probe", &accounts[1..], None),
        )
        .await
        .expect("group setup completes")
        .unwrap()
        .operation
        .expect("eligible fixture members");
        eprintln!("created group members={member_count}");
        for index in 1..member_count {
            accept_group_invite_retrying_busy(&runtimes[index], &accounts[index], &group)
                .await
                .unwrap();
        }
        sleep(Duration::from_secs(2)).await;
        let group_hex = hex::encode(group.as_slice());
        for round in 0..7 {
            // Contrast ordinary traffic with sends during a group-state change.
            if round >= 5 {
                runtimes[0]
                    .update_group_profile(
                        &accounts[0],
                        &group,
                        Some(format!("epoch round {round}")),
                        None,
                    )
                    .await
                    .unwrap();
            }
            let sends = runtimes.iter().zip(&accounts).map(|(runtime, account)| {
                let group = &group;
                let group_hex = &group_hex;
                async move {
                    let before = runtime
                        .app_performance_snapshot()
                        .outbound_message_send
                        .duration_ms
                        .sum_ms;
                    let started = Instant::now();
                    let result = runtime
                        .send_message(account, group, format!("active round {round}").into_bytes())
                        .await
                        .unwrap();
                    let elapsed = started.elapsed().as_millis();
                    let worker_ms = runtime
                        .app_performance_snapshot()
                        .outbound_message_send
                        .duration_ms
                        .sum_ms
                        - before;
                    let visible = timeout(Duration::from_secs(30), async {
                        loop {
                            let row = runtime
                                .timeline_message(account, group_hex, &result.message_ids[0])
                                .unwrap();
                            if row.is_some_and(|row| row.source_message_id_hex.is_some()) {
                                break;
                            }
                            sleep(Duration::from_millis(10)).await;
                        }
                    })
                    .await
                    .is_ok();
                    assert!(visible, "accepted message must obtain a published source");
                    (
                        elapsed,
                        worker_ms,
                        result.published,
                        started.elapsed().as_millis(),
                        visible,
                    )
                }
            });
            let timings = futures::future::join_all(sends).await;
            eprintln!(
                "members={member_count} round={round} total_ms_worker_ms_published_visible_ms_visible={timings:?}"
            );
        }
        sleep(Duration::from_secs(2)).await;
        let started = Instant::now();
        let result = runtimes[0]
            .send_message(&accounts[0], &group, b"idle probe".to_vec())
            .await
            .unwrap();
        eprintln!(
            "members={member_count} idle_ms={} published={}",
            started.elapsed().as_millis(),
            result.published
        );
        for runtime in runtimes {
            runtime.shutdown_and_close().await.unwrap();
        }
    }
}

#[test]
#[ignore = "send latency and connection reuse diagnostic"]
fn send_connection_reuse() {
    benchmark::run(run_send_connection_reuse);
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn run_send_connection_reuse() {
    // Warm-up plus thirty messages and pushes exceed the mock's 60-event
    // budget once group setup uses the same persistent connection.
    let relay = app_relay_builder()
        .rate_limit(nostr_sdk::local_relay::RateLimit {
            notes_per_minute: 1_000,
            ..Default::default()
        })
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let relay_addr = relay_url
        .strip_prefix("ws://")
        .unwrap()
        .trim_end_matches('/')
        .to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let connections = Arc::new(AtomicUsize::new(0));
    let accepts = connections.clone();
    // Optional setup delay isolates the cost of reconnecting. No delay by default.
    let setup_ms = std::env::var("SEND_CONNECT_MS")
        .unwrap_or_default()
        .parse::<u64>()
        .unwrap_or(0);
    let proxy = tokio::spawn(async move {
        let mut peers = tokio::task::JoinSet::new();
        loop {
            let (mut downstream, _) = listener.accept().await.unwrap();
            downstream.set_nodelay(true).unwrap();
            accepts.fetch_add(1, Ordering::SeqCst);
            let addr = relay_addr.clone();
            peers.spawn(async move {
                let mut upstream = TcpStream::connect(addr).await.unwrap();
                upstream.set_nodelay(true).unwrap();
                sleep(Duration::from_millis(setup_ms)).await;
                tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
            });
        }
    });
    let urls = std::env::var("SEND_RELAYS")
        .map(|value| value.split(",").map(str::to_owned).collect::<Vec<_>>())
        .unwrap_or_else(|_| vec![url]);
    let mut config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    config.usage_diagnostics_silent = true;
    let mut runtimes = Vec::new();
    let mut homes = Vec::new();
    let mut accounts = Vec::new();
    for _ in 0..2 {
        let home = tempfile::tempdir().unwrap();
        let runtime = MarmotAppRuntime::new(MarmotApp::with_relays_and_config(
            home.path(),
            urls.clone(),
            config.clone(),
        ));
        let account = create_network_ready_identity(
            &runtime,
            AccountSetupRequest {
                default_relays: urls.iter().map(|url| endpoint(url)).collect(),
                bootstrap_relays: urls.iter().map(|url| endpoint(url)).collect(),
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            },
        )
        .await;
        accounts.push(account.account.account_id_hex);
        homes.push(home);
        runtimes.push(runtime);
    }
    let group = runtimes[0]
        .create_group(&accounts[0], "socket reuse", &accounts[1..], None)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    accept_group_invite_retrying_busy(&runtimes[1], &accounts[1], &group)
        .await
        .unwrap();
    let push_server = Keys::generate();
    if std::env::var_os("SEND_PUSH").is_some() {
        runtimes[1]
            .set_native_push_enabled(&accounts[1], true)
            .await
            .unwrap();
        runtimes[1]
            .upsert_push_registration(
                &accounts[1],
                PushPlatform::Fcm,
                "latency-test-token",
                &push_server.public_key().to_hex(),
                Some(urls[0].clone()),
            )
            .await
            .unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                if runtimes[0]
                    .group_push_debug_info(&accounts[0], &group)
                    .await
                    .unwrap()
                    .active_token_count
                    == 1
                {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("sender receives peer push token");
    }
    sleep(Duration::from_secs(2)).await;
    let mut received = runtimes[1].subscribe();
    let mut before = connections.load(Ordering::SeqCst);
    let mut samples = Vec::new();
    for index in 0..=30 {
        let text = format!("connection probe {index}");
        let started = Instant::now();
        let sent = runtimes[0]
            .send_message(&accounts[0], &group, text.clone().into_bytes())
            .await
            .unwrap();
        assert!(
            sent.published > 0,
            "send must obtain a relay acknowledgement"
        );
        let caller_ms = started.elapsed().as_secs_f64() * 1000.0;
        wait_for_event(&mut received, |event| {
            matches!(event,
                MarmotAppEvent::MessageReceived(message)
                    if message.account_id_hex == accounts[1] && message.message.group_id == group
                        && message.message.plaintext == text
            )
        })
        .await;
        if index == 0 {
            // The anonymous WRITE pool is intentionally separate from receive
            // subscriptions. Warm its socket before measuring retained reuse.
            before = connections.load(Ordering::SeqCst);
            continue;
        }
        samples.push(caller_ms);
        eprintln!(
            "send_sample={index} caller_ms={caller_ms:.3} received_ms={:.3}",
            started.elapsed().as_secs_f64() * 1000.0
        );
    }
    samples.sort_by(f64::total_cmp);
    let opened = std::env::var_os("SEND_RELAYS")
        .is_none()
        .then(|| connections.load(Ordering::SeqCst) - before);
    let p95_index = (samples.len() * 95).div_ceil(100) - 1;
    eprintln!(
        "send_summary setup_ms={setup_ms} samples={} caller_mean_ms={:.3} caller_p95_ms={:.3} caller_max_ms={:.3} new_connections={opened:?}",
        samples.len(),
        samples.iter().sum::<f64>() / samples.len() as f64,
        samples[p95_index],
        samples.last().unwrap()
    );
    if std::env::var_os("SEND_PUSH").is_some() {
        let client = NostrSdkClient::builder().build();
        client.add_relay(&urls[0]).await.unwrap();
        client.connect().await;
        let events = client
            .fetch_events(nostr_sdk::prelude::ReqTarget::single(
                &urls[0],
                [Filter::new()
                    .kind(Kind::GiftWrap)
                    .pubkey(push_server.public_key())],
            ))
            .timeout(Duration::from_secs(5))
            .await
            .unwrap();
        // Convergence can re-publish retained messages and emit extra wakes.
        // Token-only envelopes do not identify their originating message.
        let minimum_triggers = samples.len() + 1;
        let observed_triggers = events.len();
        assert!(
            observed_triggers >= minimum_triggers,
            "expected at least {minimum_triggers} triggers, got {observed_triggers}"
        );
        let mut contents = std::collections::HashSet::new();
        for event in events {
            let gift = nostr::nips::nip59::extract_rumor(&push_server, &event).unwrap();
            assert_eq!(gift.rumor.kind, Kind::Custom(446));
            let content = BASE64_STANDARD.decode(&gift.rumor.content).unwrap();
            assert_eq!(
                content.len(),
                2 * marmot_app::PUSH_ENCRYPTED_TOKEN_LEN,
                "each trigger carries the peer's single encrypted token and one padding chunk"
            );
            assert!(
                contents.insert(Sha256::digest(&content)),
                "repeat triggers must not share content-hash dedup keys"
            );
        }
        eprintln!("push_summary minimum={minimum_triggers} verified={observed_triggers}");
        client.shutdown().await;
    }
    for runtime in runtimes {
        runtime.shutdown_and_close().await.unwrap();
    }
    proxy.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_socket_isolation() {
    use cgka_traits::{
        MemberId, TransportAccountActivation, TransportAdapter, TransportPublishRequest,
        TransportPublishTarget,
    };
    use marmot_app::MarmotRelayPlane;
    use nostr_sdk::local_relay::LocalRelayBuilderNip42;

    #[derive(Clone, Debug, Default)]
    struct ConnectionAudit {
        reads: Arc<Mutex<Vec<SocketAddr>>>,
        writes: Arc<Mutex<Vec<SocketAddr>>>,
    }

    impl QueryPolicy for ConnectionAudit {
        fn admit_query<'a>(
            &'a self,
            _: &'a mut Filter,
            addr: &'a SocketAddr,
        ) -> BoxFuture<'a, QueryPolicyResult> {
            Box::pin(async move {
                self.reads.lock().await.push(*addr);
                QueryPolicyResult::Accept
            })
        }
    }

    impl WritePolicy for ConnectionAudit {
        fn admit_event<'a>(
            &'a self,
            event: &'a Event,
            addr: &'a SocketAddr,
        ) -> BoxFuture<'a, WritePolicyResult> {
            Box::pin(async move {
                if event.kind == Kind::MlsGroupMessage {
                    self.writes.lock().await.push(*addr);
                }
                WritePolicyResult::Accept
            })
        }
    }

    let audit = ConnectionAudit::default();
    let relay = app_relay_builder()
        .nip42(LocalRelayBuilderNip42::read())
        .query_policy(audit.clone())
        .write_policy(audit.clone())
        .build();
    relay.run().await.unwrap();
    let endpoint = TransportEndpoint(relay.url().await.to_string());
    let plane = MarmotRelayPlane::runtime_default_with_loopback(Duration::from_secs(30), true);
    let first = Keys::generate();
    let account = MemberId::new(first.public_key().to_bytes().to_vec());
    plane
        .set_transport_signer(&account, Arc::new(first))
        .await
        .unwrap();
    // Neither account publisher can rescue an accidental public send through
    // the signer-bound path. The receive socket must authenticate for REQs.
    let fallback = NostrSdkRelayClient::new(NostrSdkClient::builder().build());
    fallback.client().shutdown().await;
    let adapter = plane.account_adapter(account.clone(), Arc::new(fallback.clone()));
    adapter
        .activate_account(TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![endpoint.clone()],
            group_subscriptions: Vec::new(),
            since: None,
        })
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while audit.reads.lock().await.is_empty() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("receive socket must issue its authenticated subscription");

    let request = |account_id, content: &str| {
        let event = EventBuilder::new(Kind::MlsGroupMessage, content)
            .tags([Tag::custom("h", [hex::encode([0xD4; 32])])])
            .finalize(&Keys::generate())
            .unwrap();
        TransportPublishRequest {
            account_id,
            message: NostrTransportEvent::from_nostr_event(&event)
                .unwrap()
                .to_transport_message()
                .unwrap(),
            target: TransportPublishTarget::Group {
                group_id: GroupId::new(vec![0xC3; 32]),
                transport_group_id: vec![0xD4; 32],
                endpoints: vec![endpoint.clone()],
            },
            required_acks: 1,
        }
    };
    let publish = async |adapter: &marmot_app::MarmotRelayPlaneAccountAdapter, account, content| {
        let request = request(account, content);
        let report = timeout(Duration::from_secs(5), adapter.publish(request.clone()))
            .await
            .unwrap()
            .unwrap();
        assert!(report.met_required_acks());
        assert_eq!(report.message_id, request.message.id);
    };
    publish(&adapter, account.clone(), "first").await;
    publish(&adapter.clone(), account.clone(), "clone").await;
    let second = Keys::generate();
    let second_id = MemberId::new(second.public_key().to_bytes().to_vec());
    let second_adapter = plane.account_adapter(second_id.clone(), Arc::new(fallback));
    plane
        .set_transport_signer(&second_id, Arc::new(second))
        .await
        .unwrap();
    publish(&second_adapter, second_id.clone(), "second account").await;
    second_adapter.deactivate_account(&second_id).await.unwrap();
    publish(&adapter, account.clone(), "first after switch").await;
    plane.shutdown().await;
    publish(&adapter, account, "receive pool shut down").await;

    let reads = audit.reads.lock().await;
    let writes = audit.writes.lock().await;
    assert_eq!(writes.len(), 5);
    assert!(
        writes.iter().all(|peer| !reads.contains(peer)),
        "group writes must never use an authenticated receive socket"
    );
    assert_eq!(
        writes[0], writes[1],
        "adapter clones reuse the anonymous socket"
    );
    assert_ne!(writes[0], writes[2], "accounts own independent publishers");
    assert_eq!(
        writes[0], writes[3],
        "account switches do not replace its publisher"
    );
    assert_eq!(
        writes[0], writes[4],
        "receive shutdown does not replace its publisher"
    );
}

#[path = "support/sticker_pack.rs"]
mod sticker_pack;

#[path = "support/limited_relay.rs"]
mod limited_relay;
use limited_relay::{TestRelay, app_relay_builder, mock_relay};

async fn mock_app(dir: &tempfile::TempDir) -> (TestRelay, MarmotApp, String) {
    mock_app_with(dir, |config| config).await
}

/// Classical pin for push v1 tests: v1 tokens reach only a `0x0001` group, so
/// these accounts found and join their groups on `0x0001` alone. A `0x0020`
/// group, the shipped default's when every member supports it, takes push v2
/// only (#4236).
fn push_v1_classical(config: MarmotAppConfig) -> MarmotAppConfig {
    config.with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID])
}

/// [`mock_app`] with its config adjusted by `configure`.
async fn mock_app_with(
    dir: &tempfile::TempDir,
    configure: impl FnOnce(MarmotAppConfig) -> MarmotAppConfig,
) -> (TestRelay, MarmotApp, String) {
    // Opt in at ordinary app fixtures; shared relay/setup helpers also serve
    // ignored diagnostics and nightly replay, which keep their original settings.
    storage_sqlite::relax_storage_for_test_process();
    let (relay, url) = mock_relay().await;
    // The test harness exercises encrypted-media upload/download against a
    // loopback MockBlossom server, which is exactly the dev/test scenario the
    // loopback-HTTP gate is for. Enable it so the act paths reach 127.0.0.1.
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        configure(
            MarmotAppConfig::default()
                .with_allow_loopback_blob_endpoints(true)
                .with_allow_loopback_relay_endpoints(true),
        ),
    );
    (relay, app, url)
}

async fn sync_to_epoch(client: &mut marmot_app::AppClient, group: &GroupId, epoch: u64) {
    timeout(Duration::from_secs(20), async {
        loop {
            client.sync().await.unwrap();
            client.retry_group_convergence(group).await.unwrap();
            if client.group_mls_state(group).unwrap().epoch >= epoch {
                return;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("recipient did not settle the committed group epoch");
}

async fn mock_audit_app(dir: &tempfile::TempDir) -> (TestRelay, MarmotApp, String) {
    storage_sqlite::relax_storage_for_test_process();
    let (relay, url) = mock_relay().await;
    let app = MarmotApp::try_with_relays_and_account_home_and_config(
        dir.path(),
        vec![url.clone()],
        AccountHome::open(dir.path()),
        MarmotAppConfig::default()
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true),
    )
    .unwrap();
    (relay, app, url)
}

fn configure_v5_audit_tracker(runtime: &MarmotAppRuntime, addr: SocketAddr, token: &str) {
    runtime
        .set_audit_otlp_sender(Some(
            AuditOtlpSender::for_loopback_dev(
                "relay-runtime-v5",
                format!("http://{addr}/v1/logs"),
                token.to_owned(),
            )
            .unwrap(),
        ))
        .unwrap();
}

fn create_runtime_group<'a>(
    runtime: &'a MarmotAppRuntime,
    creator: &'a str,
    name: &'a str,
    members: &'a [String],
) -> BoxFuture<'a, GroupId> {
    Box::pin(async move {
        runtime
            .create_group(creator, name, members, None)
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    })
}

fn create_pair_group<'a>(
    runtime: &'a MarmotAppRuntime,
    name: &'a str,
    alice: &'a AccountSetupResult,
    bob: &'a AccountSetupResult,
) -> BoxFuture<'a, GroupId> {
    create_runtime_group(
        runtime,
        &alice.account.account_id_hex,
        name,
        std::slice::from_ref(&bob.account.account_id_hex),
    )
}

fn create_client_group<'a>(
    creator: &'a mut marmot_app::AppClient,
    name: &'a str,
    members: &'a [&str],
) -> BoxFuture<'a, GroupId> {
    Box::pin(async move {
        creator
            .create_group(name, members)
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    })
}

fn invite_member<'a>(
    runtime: &'a MarmotAppRuntime,
    sender: &'a str,
    group: &'a GroupId,
    member: &'a String,
) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        runtime
            .invite_members(sender, group, std::slice::from_ref(member))
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
    })
}

fn spawn_invite(
    runtime: &MarmotAppRuntime,
    sender: String,
    group: &GroupId,
    recipient: String,
) -> tokio::task::JoinHandle<Result<marmot_app::GroupMemberResult<marmot_app::SendSummary>, AppError>>
{
    let runtime = runtime.clone();
    let group = group.clone();
    tokio::spawn(async move { runtime.invite_members(&sender, &group, &[recipient]).await })
}

fn send_and_receive<'a>(
    runtime: &'a MarmotAppRuntime,
    events: &'a mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    sender: &'a str,
    recipient: &'a str,
    group: &'a GroupId,
    text: &'a str,
) -> BoxFuture<'a, marmot_app::RuntimeMessageReceived> {
    Box::pin(async move {
        runtime
            .send_message(sender, group, text.as_bytes().to_vec())
            .await
            .unwrap();
        let event = wait_for_event(events, |event| {
            matches!(event, MarmotAppEvent::MessageReceived(message)
                if message.account_id_hex == recipient
                    && &message.message.group_id == group
                    && message.message.plaintext == text)
        })
        .await;
        let MarmotAppEvent::MessageReceived(received) = event else {
            unreachable!()
        };
        received
    })
}

async fn accept_group_invite_retrying_busy(
    runtime: &MarmotAppRuntime,
    account_ref: &str,
    group_id: &GroupId,
) -> Result<marmot_app::AppGroupRecord, AppError> {
    let group_id_hex = hex::encode(group_id.as_slice());
    // Whether the last attempt found no saved row for the group.
    let mut row_missing = false;
    timeout(Duration::from_secs(5), async {
        loop {
            if row_missing {
                // Wait for the row with the lookup `accept_group_invite`
                // makes, read off the account worker: a refused attempt
                // would cost the worker a turn, and attempts back to back can
                // keep it from receiving the Welcome. `GroupJoined` is no such
                // signal: a projection save that fails after the Welcome's
                // ingest announces the join before the row exists, and its
                // retry saves the row without announcing it again. A probe
                // that finds the row starts a group-state watch, dropped
                // here, which reads off the worker and ends at the row's
                // next change or at shutdown.
                row_missing = matches!(
                    runtime
                        .subscribe_group_state(account_ref, &group_id_hex)
                        .await,
                    Err(AppError::UnknownGroup(_))
                );
                if !row_missing {
                    continue;
                }
            } else {
                match runtime.accept_group_invite(account_ref, group_id).await {
                    Err(AppError::UnknownGroup(_)) => row_missing = true,
                    // A startup or catch-up sync holds the live client and
                    // refused before starting the mutation. The runtime emits
                    // nothing when that sync lets go; these refusals answer
                    // without a worker turn.
                    Err(AppError::AccountWorkerBusy) => {}
                    result => return result,
                }
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| AppError::AccountWorkerResponseTimedOut)?
}

async fn wait_for_account_network_ready(runtime: &MarmotAppRuntime, account_ref: &str) {
    timeout(Duration::from_secs(20), async {
        loop {
            if runtime.account_setup_readiness(account_ref).unwrap()
                == marmot_app::AccountSetupReadiness::NetworkReady
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("account setup must reach network readiness");
}

async fn create_network_ready_identity(
    runtime: &MarmotAppRuntime,
    request: AccountSetupRequest,
) -> AccountSetupResult {
    runtime.create_identity(request).await.unwrap()
}

fn relay_setup(url: &str) -> AccountSetupRequest {
    AccountSetupRequest {
        default_relays: vec![endpoint(url)],
        bootstrap_relays: vec![endpoint(url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    }
}

fn create_pair<'a>(
    runtime: &'a MarmotAppRuntime,
    url: &'a str,
) -> BoxFuture<'a, (AccountSetupResult, AccountSetupResult)> {
    Box::pin(async move {
        let alice = create_network_ready_identity(runtime, relay_setup(url)).await;
        let bob = create_network_ready_identity(runtime, relay_setup(url)).await;
        (alice, bob)
    })
}

fn install_mock_keyring() {
    static KEYRING_INIT: Once = Once::new();
    KEYRING_INIT.call_once(|| {
        if keyring_core::get_default_store().is_none() {
            let store = keyring_core::mock::Store::new().expect("create mock keyring store");
            keyring_core::set_default_store(store);
        }
    });
}

/// Rejects kind-445 group messages while armed. Lets a test accept setup
/// traffic normally, then fail exactly one member's outbound publish window.
#[cfg(marmot_app_feature = "test-policy-overrides")]
#[derive(Debug)]
struct RejectGroupMessagesWhileArmed(Arc<AtomicBool>);

#[cfg(marmot_app_feature = "test-policy-overrides")]
impl WritePolicy for RejectGroupMessagesWhileArmed {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            if self.0.load(Ordering::Relaxed) && event.kind == Kind::MlsGroupMessage {
                WritePolicyResult::reject(
                    MachineReadablePrefix::Blocked,
                    "injected group-message rejection",
                )
            } else {
                WritePolicyResult::Accept
            }
        })
    }
}

#[derive(Debug)]
struct RejectDeletionEvents;

impl WritePolicy for RejectDeletionEvents {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            if event.kind == Kind::EventDeletion {
                WritePolicyResult::reject(
                    MachineReadablePrefix::Blocked,
                    "injected deletion rejection",
                )
            } else {
                WritePolicyResult::Accept
            }
        })
    }
}

#[derive(Clone, Debug)]
struct ObservedWrites {
    kind: Kind,
    reject: Arc<AtomicBool>,
    events: Arc<std::sync::Mutex<Vec<Event>>>,
    received: Arc<Notify>,
}

impl ObservedWrites {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            reject: Arc::default(),
            events: Arc::default(),
            received: Arc::default(),
        }
    }

    fn count(&self) -> usize {
        self.events.lock().unwrap().len()
    }

    fn take(&self) -> Vec<Event> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }

    async fn wait_for_write(&self) {
        timeout(Duration::from_secs(10), self.received.notified())
            .await
            .expect("expected relay write");
    }
}

impl WritePolicy for ObservedWrites {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            if event.kind == self.kind {
                let reject = self.reject.load(Ordering::SeqCst);
                self.events.lock().unwrap().push(event.clone());
                self.received.notify_one();
                if reject {
                    return WritePolicyResult::reject(
                        MachineReadablePrefix::Blocked,
                        "injected publication rejection",
                    );
                }
            }
            WritePolicyResult::Accept
        })
    }
}

#[derive(Debug)]
struct RejectKeyPackagesWhileArmed(Arc<AtomicBool>);

impl WritePolicy for RejectKeyPackagesWhileArmed {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            if self.0.load(Ordering::Relaxed)
                && event.kind == Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16)
            {
                WritePolicyResult::reject(
                    MachineReadablePrefix::Blocked,
                    "injected key package rejection",
                )
            } else {
                WritePolicyResult::Accept
            }
        })
    }
}

#[derive(Clone, Debug, Default)]
struct RejectMultiAuthorQueries {
    rejected: Arc<AtomicUsize>,
    accepted: Arc<AtomicUsize>,
}

impl QueryPolicy for RejectMultiAuthorQueries {
    fn admit_query<'a>(
        &'a self,
        query: &'a mut Filter,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        Box::pin(async move {
            if query
                .authors
                .as_ref()
                .is_some_and(|authors| authors.len() > 1)
            {
                self.rejected.fetch_add(1, Ordering::SeqCst);
                QueryPolicyResult::reject(
                    MachineReadablePrefix::Error,
                    "multi-author queries unsupported",
                )
            } else {
                self.accepted.fetch_add(1, Ordering::SeqCst);
                QueryPolicyResult::Accept
            }
        })
    }
}

#[derive(Debug)]
struct BlockKeyPackagesWhileArmed {
    attempted: Arc<std::sync::OnceLock<nostr::prelude::EventId>>,
    armed: Arc<AtomicBool>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

#[derive(Clone, Debug)]
struct BlockNextEvents {
    kind: Kind,
    remaining: Arc<AtomicUsize>,
    blocked: Arc<AtomicUsize>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl BlockNextEvents {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            remaining: Arc::new(AtomicUsize::new(0)),
            blocked: Arc::new(AtomicUsize::new(0)),
            entered: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        }
    }

    fn arm(&self, count: usize) {
        self.blocked.store(0, Ordering::SeqCst);
        self.remaining.store(count, Ordering::SeqCst);
    }

    async fn wait_for_blocked(&self, count: usize) {
        while self.blocked.load(Ordering::SeqCst) < count {
            self.entered.notified().await;
        }
    }

    fn release(&self) {
        self.release.notify_waiters();
    }
}

impl WritePolicy for BlockNextEvents {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            let should_block = event.kind == self.kind
                && self
                    .remaining
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                        remaining.checked_sub(1)
                    })
                    .is_ok();
            if should_block {
                let released = self.release.notified();
                tokio::pin!(released);
                released.as_mut().enable();
                self.blocked.fetch_add(1, Ordering::SeqCst);
                self.entered.notify_one();
                released.await;
            }
            WritePolicyResult::Accept
        })
    }
}

fn blocking_app(
    dir: &tempfile::TempDir,
    kind: Kind,
) -> BoxFuture<'_, (LocalRelay, BlockNextEvents, MarmotApp, String)> {
    blocking_app_with_config(
        dir,
        kind,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
}

fn blocking_app_with_config(
    dir: &tempfile::TempDir,
    kind: Kind,
    config: MarmotAppConfig,
) -> BoxFuture<'_, (LocalRelay, BlockNextEvents, MarmotApp, String)> {
    Box::pin(async move {
        storage_sqlite::relax_storage_for_test_process();
        let gate = BlockNextEvents::new(kind);
        let relay = app_relay_builder().write_policy(gate.clone()).build();
        relay.run().await.unwrap();
        let url = relay.url().await.to_string();
        let app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
        (relay, gate, app, url)
    })
}

#[cfg(marmot_app_feature = "test-policy-overrides")]
#[derive(Debug)]
struct RejectGiftWrapsWhileArmed(Arc<AtomicBool>);

#[cfg(marmot_app_feature = "test-policy-overrides")]
impl WritePolicy for RejectGiftWrapsWhileArmed {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            if self.0.load(Ordering::Relaxed) && event.kind == Kind::GiftWrap {
                WritePolicyResult::reject(
                    MachineReadablePrefix::Blocked,
                    "injected gift-wrap rejection",
                )
            } else {
                WritePolicyResult::Accept
            }
        })
    }
}

async fn gift_wrap_counting_app(
    dir: &tempfile::TempDir,
    gate: ObservedWrites,
    configure: impl FnOnce(MarmotAppConfig) -> MarmotAppConfig,
) -> (LocalRelay, MarmotApp, String) {
    storage_sqlite::relax_storage_for_test_process();
    let relay = app_relay_builder().write_policy(gate).build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        configure(MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true)),
    );
    (relay, app, url)
}

#[derive(Clone, Debug)]
struct BlockGiftWraps {
    blocking: Arc<AtomicBool>,
    /// The id of each gift wrap held, in order.
    held: Arc<std::sync::Mutex<Vec<String>>>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl BlockGiftWraps {
    fn new() -> Self {
        Self {
            blocking: Arc::new(AtomicBool::new(false)),
            held: Arc::default(),
            entered: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        }
    }

    fn block(&self) {
        self.blocking.store(true, Ordering::SeqCst);
    }

    async fn wait_until_blocked(&self) {
        self.entered.notified().await;
    }

    fn held(&self) -> Vec<String> {
        self.held.lock().unwrap().clone()
    }

    fn release(&self) {
        self.blocking.store(false, Ordering::SeqCst);
        self.release.notify_waiters();
    }
}

impl WritePolicy for BlockGiftWraps {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            if event.kind != Kind::GiftWrap {
                return WritePolicyResult::Accept;
            }
            if self.blocking.load(Ordering::SeqCst) {
                self.held.lock().unwrap().push(event.id.to_hex());
                self.entered.notify_one();
                self.release.notified().await;
            }
            WritePolicyResult::Accept
        })
    }
}

impl WritePolicy for BlockKeyPackagesWhileArmed {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            if self.armed.load(Ordering::Relaxed)
                && event.kind == Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16)
            {
                self.attempted.get_or_init(|| event.id);
                self.entered.notify_one();
                self.release.notified().await;
            }
            WritePolicyResult::Accept
        })
    }
}

async fn deletion_rejecting_app(dir: &tempfile::TempDir) -> (LocalRelay, MarmotApp, String) {
    storage_sqlite::relax_storage_for_test_process();
    let relay = app_relay_builder()
        .write_policy(RejectDeletionEvents)
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    (relay, app, url)
}

#[derive(Clone)]
struct MockBlossom {
    url: String,
    blobs: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    ledger: Arc<BlossomLedger>,
}

/// Independent fixture counters; never infer HTTP activity from app progress.
#[derive(Default)]
struct BlossomLedger {
    connections: AtomicUsize,
    puts: AtomicUsize,
    gets: AtomicUsize,
    heads: AtomicUsize,
    uploaded_bytes: AtomicUsize,
    response_bytes: AtomicUsize,
    deny_reads: AtomicBool,
    deny_puts: AtomicBool,
}

struct CapturedAuditUpload {
    method: String,
    path: String,
    authorization: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    headers.lines().find_map(|line| {
        let (candidate, value) = line.split_once(':')?;
        candidate
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

async fn capture_delayed_audit_upload(
    listener: TcpListener,
    expected: &'static str,
    tx: oneshot::Sender<CapturedAuditUpload>,
    release: oneshot::Receiver<()>,
) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let Some(captured) = read_captured_audit_upload(&mut stream).await else {
            continue;
        };
        if v5_rows_from_otlp(&captured.body)
            .iter()
            .any(|r| r["event"]["type"] == expected)
        {
            let _ = tx.send(captured);

            let _ = release.await;
            write_http_response(&mut stream, 200, "application/json", b"{}").await;
            return;
        }
        write_http_response(&mut stream, 200, "application/json", b"{}").await;
    }
}

/// Accept audit uploads in a loop, forwarding each request body over `bodies`
/// and answering the exact OTLP success contract. Unlike gated helpers,
/// this drains a stream of uploads so a test can wait for the *one* whose body
/// carries a specific forensic row while ignoring earlier unrelated uploads.
async fn forward_audit_upload_bodies(
    listener: TcpListener,
    bodies: mpsc::UnboundedSender<Vec<u8>>,
) {
    loop {
        let Ok((mut stream, _peer)) = listener.accept().await else {
            return;
        };
        let Some(captured) = read_captured_audit_upload(&mut stream).await else {
            continue;
        };
        write_http_response(&mut stream, 200, "application/json", b"{}").await;
        if bodies.send(captured.body).is_err() {
            return;
        }
    }
}

async fn read_captured_audit_upload(stream: &mut TcpStream) -> Option<CapturedAuditUpload> {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let read = match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => read,
        };
        request.extend_from_slice(&buffer[..read]);
        if let Some(offset) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            break offset + 4;
        }
    };
    let headers = String::from_utf8_lossy(&request[..header_end]).to_string();
    let content_length = header_value(&headers, "content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or_default();
    while request.len() < header_end + content_length {
        let read = match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => read,
        };
        request.extend_from_slice(&buffer[..read]);
    }

    let request_line = headers.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let body = request[header_end..header_end + content_length].to_vec();
    Some(CapturedAuditUpload {
        method,
        path,
        authorization: header_value(&headers, "authorization"),
        content_type: header_value(&headers, "content-type"),
        body,
    })
}

fn v5_rows_from_otlp(body: &[u8]) -> Vec<serde_json::Value> {
    let wire: serde_json::Value = serde_json::from_slice(body).unwrap();
    let rows = wire["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        .as_array()
        .expect("OTLP log records");
    assert!(!rows.is_empty());
    rows.iter()
        .map(|row| {
            let original = row["body"]["stringValue"].as_str().unwrap();
            let record: serde_json::Value = serde_json::from_str(original).unwrap();
            assert_eq!(record["schema_version"], "marmot-forensics-audit/v5");
            record
        })
        .collect()
}

impl MockBlossom {
    async fn blob(&self, hash_hex: &str) -> Option<Vec<u8>> {
        self.blobs.lock().await.get(hash_hex).cloned()
    }
}

/// Serve encrypted generated fixtures with independent request and byte counters.
async fn mock_blossom() -> MockBlossom {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let blobs = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
    let server_blobs = blobs.clone();
    let server_url = url.clone();
    let ledger = Arc::new(BlossomLedger::default());
    let server_ledger = ledger.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                break;
            };
            server_ledger.connections.fetch_add(1, Ordering::SeqCst);
            let blobs = server_blobs.clone();
            let server_url = server_url.clone();
            let ledger = server_ledger.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0_u8; 4096];
                let header_end = loop {
                    let read = stream.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(offset) =
                        request.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break offset + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&request[..header_end]).to_string();
                let mut lines = headers.lines();
                let request_line = lines.next().unwrap_or_default();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_owned();
                let path = parts.next().unwrap_or_default().to_owned();
                let mut content_length = 0_usize;
                let mut x_sha256 = None;
                let mut authorization = None;
                for line in lines {
                    let Some((name, value)) = line.split_once(':') else {
                        continue;
                    };
                    match name.to_ascii_lowercase().as_str() {
                        "content-length" => {
                            content_length = value.trim().parse().unwrap_or_default();
                        }
                        "x-sha-256" => x_sha256 = Some(value.trim().to_owned()),
                        "authorization" => authorization = Some(value.trim().to_owned()),
                        _ => {}
                    }
                }
                while request.len() < header_end + content_length {
                    let read = stream.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..read]);
                }
                let body = request[header_end..header_end + content_length].to_vec();
                match (method.as_str(), path.as_str()) {
                    ("PUT", "/upload") => {
                        ledger.puts.fetch_add(1, Ordering::SeqCst);
                        if ledger.deny_puts.load(Ordering::SeqCst) {
                            write_http_response(
                                &mut stream,
                                500,
                                "text/plain",
                                b"upload unavailable",
                            )
                            .await;
                            return;
                        }
                        ledger
                            .uploaded_bytes
                            .fetch_add(body.len(), Ordering::SeqCst);
                        assert!(
                            authorization
                                .as_deref()
                                .is_some_and(|value| value.starts_with("Nostr "))
                        );
                        let encrypted_hash = hex::encode(Sha256::digest(&body));
                        assert_eq!(x_sha256.as_deref(), Some(encrypted_hash.as_str()));
                        blobs
                            .lock()
                            .await
                            .insert(encrypted_hash.clone(), body.clone());
                        let descriptor = serde_json::json!({
                            "url": format!("{server_url}/{encrypted_hash}"),
                            "sha256": encrypted_hash,
                            "size": body.len(),
                            "type": "application/octet-stream",
                            "uploaded": 1_u64,
                        })
                        .to_string();
                        write_http_response(
                            &mut stream,
                            201,
                            "application/json",
                            descriptor.as_bytes(),
                        )
                        .await;
                    }
                    ("GET", blob_path) => {
                        ledger.gets.fetch_add(1, Ordering::SeqCst);
                        if ledger.deny_reads.load(Ordering::SeqCst) {
                            write_http_response(&mut stream, 410, "text/plain", b"denied").await;
                            return;
                        }
                        let hash = blob_path
                            .trim_start_matches('/')
                            .split_once('.')
                            .map(|(hash, _)| hash)
                            .unwrap_or_else(|| blob_path.trim_start_matches('/'));
                        let blob = blobs.lock().await.get(hash).cloned();
                        if let Some(blob) = blob {
                            ledger
                                .response_bytes
                                .fetch_add(blob.len(), Ordering::SeqCst);
                            write_http_response(
                                &mut stream,
                                200,
                                "application/octet-stream",
                                &blob,
                            )
                            .await;
                        } else {
                            write_http_response(&mut stream, 404, "text/plain", b"not found").await;
                        }
                    }
                    ("HEAD", _) => {
                        ledger.heads.fetch_add(1, Ordering::SeqCst);
                        write_http_response(&mut stream, 410, "text/plain", b"denied").await;
                    }
                    _ => {
                        write_http_response(&mut stream, 404, "text/plain", b"not found").await;
                    }
                }
            });
        }
    });
    MockBlossom { url, blobs, ledger }
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        404 => "Not Found",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
}

fn signed_sdk_client(keys: Keys) -> NostrSdkRelayClient {
    let account_id = cgka_traits::MemberId::new(keys.public_key().to_bytes().to_vec());
    let client = NostrSdkClient::builder()
        .authenticator(nostr_sdk::authenticator::SignerAuthenticator::new(
            transport_nostr_peeler::SdkSigner(Arc::new(keys.clone())),
        ))
        .build();
    NostrSdkRelayClient::with_account_signer(client, account_id, Arc::new(keys))
}

fn endpoint(url: &str) -> TransportEndpoint {
    TransportEndpoint(url.to_owned())
}

/// The account's published `0x0001` KeyPackage, the one in its primary slot.
/// A device on the shipped default also publishes a `0x0020` one into a slot
/// derived from that one, after it, so the account's latest KeyPackage is the
/// post-quantum one (#3973).
async fn fetch_primary_key_package(
    app: &MarmotApp,
    account_id_hex: &str,
    relays: Vec<TransportEndpoint>,
) -> nostr_directory::FetchedKeyPackage {
    let slots = app
        .directory()
        .read_account_key_package_slots(account_id_hex, &relays, None)
        .await
        .unwrap();
    let mut primary = slots
        .all_valid_key_packages
        .into_iter()
        .filter(|slot| slot.ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID);
    let fetched = primary
        .next()
        .expect("a published 0x0001 KeyPackage")
        .fetched;
    assert!(primary.next().is_none(), "one 0x0001 slot per device");
    fetched
}

/// The KeyPackage slots of a device whose `0x0001` slot is `primary_hex`: that
/// one and, on the shipped default, the `0x0020` slot derived from it (#3973).
fn device_key_package_slots(primary_hex: &str) -> Vec<String> {
    let primary: [u8; 32] = hex::decode(primary_hex).unwrap().try_into().unwrap();
    vec![
        primary_hex.to_owned(),
        cgka_traits::app_components::derive_suite_slot_hex(&primary, 0x0020),
    ]
}

#[path = "support/external_account_signer.rs"]
mod external_account_signer;

#[derive(Clone, Debug)]
struct TestExternalAccountSigner {
    keys: nostr::prelude::Keys,
}

impl TestExternalAccountSigner {
    fn signing_keys(&self) -> &Keys {
        &self.keys
    }

    fn encrypt_nip44<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip44_encrypt(&self.keys, public_key, content)
    }
}

async fn publish_nostr_event_at(
    home: &AccountHome,
    label: &str,
    relay_url: &str,
    kind: u64,
    tags: Vec<Vec<String>>,
    content: String,
    created_at: u64,
) {
    let keys = home.load_signing_keys(label).unwrap();
    let mut event = NostrTransportEvent::new_unsigned(
        keys.public_key().to_hex(),
        kind,
        tags,
        content,
        &cgka_traits::SystemWallClock,
    );
    event.created_at = created_at;
    let relay_client = signed_sdk_client(keys);
    relay_client
        .publish_event(&[endpoint(relay_url)], &event, 1)
        .await
        .unwrap();
}

/// Publish an envelope-shaped undecryptable kind-445 probe with a fresh
/// ephemeral key, h-tagged to `nostr_group_id_hex`. Mirrors the probe publisher
/// in `next_event_backfill.rs`: real kind-445 senders always sign with a fresh
/// per-event key, and a zero-nonce marker body peels to a clean
/// `TransportDeferred` — the typed availability outcome the epoch-stall detector
/// counts toward arming a backfill. Distinct `marker`s yield distinct event ids,
/// hence distinct undecryptables at the group's one stalled epoch.
async fn publish_garbage_group_message(
    relay_url: &str,
    nostr_group_id_hex: &str,
    created_at: u64,
    marker: &str,
) {
    let mut envelope = vec![0u8; 12];
    envelope.extend_from_slice(format!("backfill-armed-probe:{marker}").as_bytes());
    assert!(envelope.len() >= NOSTR_GROUP_CONTENT_MIN_LEN);
    let ephemeral = Keys::generate();
    let signed = EventBuilder::new(Kind::MlsGroupMessage, BASE64_STANDARD.encode(envelope))
        .tags([Tag::custom("h", [nostr_group_id_hex.to_owned()])])
        .custom_created_at(NostrTimestamp::from_secs(created_at))
        .finalize(&ephemeral)
        .expect("sign ephemeral kind-445 test event");
    let transport_event =
        NostrTransportEvent::from_nostr_event(&signed).expect("dto from signed event");
    let relay_client = NostrSdkRelayClient::new(NostrSdkClient::builder().build());
    relay_client
        .publish_event(&[endpoint(relay_url)], &transport_event, 1)
        .await
        .expect("publish garbage kind-445 test event");
}

async fn publish_account_relay_lists_at(
    home: &AccountHome,
    label: &str,
    relay_url: &str,
    declared_relay_url: &str,
    created_at: u64,
) {
    for (kind, tag_name) in [(10002, "r"), (10050, "relay")] {
        publish_nostr_event_at(
            home,
            label,
            relay_url,
            kind,
            vec![vec![tag_name.to_owned(), declared_relay_url.to_owned()]],
            String::new(),
            created_at,
        )
        .await;
    }
}

async fn publish_follow_list_at(
    home: &AccountHome,
    label: &str,
    relay_url: &str,
    follows: &[String],
    created_at: u64,
) {
    let tags = follows
        .iter()
        .map(|follow| vec!["p".to_owned(), follow.clone()])
        .collect::<Vec<_>>();
    publish_nostr_event_at(home, label, relay_url, 3, tags, String::new(), created_at).await;
}

async fn publish_profile_at(
    home: &AccountHome,
    label: &str,
    relay_url: &str,
    name: &str,
    created_at: u64,
) {
    publish_nostr_event_at(
        home,
        label,
        relay_url,
        0,
        Vec::new(),
        serde_json::json!({ "name": name }).to_string(),
        created_at,
    )
    .await;
}

fn test_unix_now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn assert_two_word_pseudonym(value: &str) {
    let words = value.split(' ').collect::<Vec<_>>();
    assert_eq!(words.len(), 2, "expected two words: {value}");
    for word in words {
        let mut chars = word.chars();
        assert!(
            chars.next().is_some_and(|ch| ch.is_ascii_uppercase()),
            "word should start uppercase: {word}"
        );
        assert!(
            chars.all(|ch| ch.is_ascii_lowercase()),
            "word should be title-cased ASCII: {word}"
        );
    }
}

fn sqlite_file_requires_key_for_test(path: &Path) -> bool {
    rusqlite::Connection::open(path)
        .and_then(|conn| {
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
                row.get::<_, i64>(0)
            })
        })
        .is_err()
}

/// The account read-state oracle runs in marmot-app's integration tests (the
/// `marmot-app-tests` package), which link this crate without `cfg(test)`:
/// their runner names the package and `oracle::enabled` accepts that name.
/// `marmot-uniffi`'s `read_state_oracle_stays_off_in_downstream_tests` is the
/// other half (mdk#3273).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_state_oracle_runs_in_marmot_app_integration_tests() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);
    let account = create_network_ready_identity(
        &runtime,
        AccountSetupRequest {
            default_relays: vec![endpoint(&url)],
            bootstrap_relays: vec![endpoint(&url)],
            ..AccountSetupRequest::default()
        },
    )
    .await
    .account
    .account_id_hex;
    marmot_app::worker_fences::worker_round_trip(&runtime, &account)
        .await
        .unwrap();
    assert!(marmot_app::read_state_oracle_checks() > 0);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_with_stalled_discovery_endpoint_completes_within_the_advisory_cap() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());

    // A discovery endpoint that accepts TCP and then never speaks: the
    // advisory directory preflight against it can only end via its time cap.
    let stall = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_url = format!("ws://{}", stall.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = stall.accept().await {
            held.push(socket);
        }
    });

    use nostr::prelude::ToBech32;
    let keys = nostr::prelude::Keys::generate();
    let secret = keys.secret_key().to_bech32().unwrap();
    let relay_client = signed_sdk_client(keys.clone());
    for (kind, tag) in [
        (10002, vec!["r".to_owned(), url.clone(), "write".to_owned()]),
        (10050, vec!["relay".to_owned(), url.clone()]),
    ] {
        let event = NostrTransportEvent::new_unsigned(
            keys.public_key().to_hex(),
            kind,
            vec![tag],
            String::new(),
            &cgka_traits::SystemWallClock,
        );
        relay_client
            .publish_event(&[endpoint(&url)], &event, 1)
            .await
            .unwrap();
    }
    let imported = timeout(
        Duration::from_secs(40),
        runtime.create_or_import_account(AccountSetupRequest {
            identity: None,
            import_nsec: Some(zeroize::Zeroizing::new(secret)),
            default_relays: vec![endpoint(&url)],
            bootstrap_relays: vec![endpoint(&url)],
            inbox_relays: Vec::new(),
            discovery_relays: vec![endpoint(&url), endpoint(&stall_url)],
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
            selected_relays_only: false,
        }),
    )
    .await
    .expect("import must not hang on a stalled discovery endpoint")
    .expect("import should succeed without the advisory preflight");
    assert!(imported.account.local_signing);
    assert!(
        runtime
            .shared_services()
            .relay_plane()
            .relay_health()
            .await
            .directory_failed_fetches
            > 0,
        "partial reads must remain visible even when known metadata permits login"
    );
    assert_eq!(
        runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot()
            .account_session_open
            .attempts,
        1,
        "nsec setup must use the worker-owned session instead of a one-shot open"
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_private_key_import_recovers_orphaned_keychain_credential() {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let (_relay, url) = mock_relay().await;
    let keys = Keys::generate();
    let account_id = keys.public_key().to_hex();
    let secret = keys.secret_key().to_bech32().unwrap();
    let service_name = format!("com.marmot.test.runtime-orphan-{account_id}");
    let relay_endpoint = endpoint(&url);
    let setup = |secret: &str| AccountSetupRequest {
        identity: None,
        import_nsec: Some(zeroize::Zeroizing::new(secret.to_owned())),
        default_relays: vec![relay_endpoint.clone()],
        bootstrap_relays: vec![relay_endpoint.clone()],
        publish_missing_relay_lists: true,
        ..AccountSetupRequest::default()
    };
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);

    let first_home = AccountHome::open_with_keychain(dir.path(), service_name.clone()).unwrap();
    let first_app = MarmotApp::with_relays_and_account_home_and_config(
        dir.path(),
        vec![url.clone()],
        first_home,
        config.clone(),
    )
    .unwrap();
    let first_runtime = MarmotAppRuntime::new(first_app.clone());
    let first = first_runtime
        .create_or_import_account(setup(&secret))
        .await
        .unwrap();
    assert_eq!(first.account.account_id_hex, account_id);
    assert!(matches!(
        first_runtime
            .create_or_import_account(setup(&secret))
            .await,
        Err(AppError::AccountHome(AccountHomeError::AccountExists(
            duplicate
        ))) if duplicate == account_id
    ));
    first_runtime.shutdown().await;
    drop(first_runtime);
    drop(first_app);

    std::fs::remove_dir_all(dir.path()).unwrap();
    std::fs::create_dir_all(dir.path()).unwrap();

    let recovered_home = AccountHome::open_with_keychain(dir.path(), service_name).unwrap();
    let recovered_app = MarmotApp::with_relays_and_account_home_and_config(
        dir.path(),
        vec![url],
        recovered_home.clone(),
        config,
    )
    .unwrap();
    let recovered_runtime = MarmotAppRuntime::new(recovered_app.clone());
    let recovered = recovered_runtime
        .create_or_import_account(setup(&secret))
        .await
        .expect("runtime import should recover the matching orphaned Keychain credential");

    assert_eq!(recovered.account.account_id_hex, account_id);
    assert_eq!(
        recovered_home.account(&account_id).unwrap(),
        recovered.account
    );
    assert_eq!(
        recovered_home
            .load_signing_keys(&account_id)
            .unwrap()
            .public_key(),
        keys.public_key()
    );

    recovered_runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_key_package_setup_retries_same_nsec_after_restart() {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let rejecting = Arc::new(AtomicBool::new(true));
    let relay = app_relay_builder()
        .write_policy(RejectKeyPackagesWhileArmed(rejecting.clone()))
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let secret = Keys::generate().secret_key().to_bech32().unwrap();
    let account_id = AccountHome::account_id_for_secret(&secret).unwrap();
    let setup = |secret: &str| AccountSetupRequest {
        identity: None,
        import_nsec: Some(zeroize::Zeroizing::new(secret.to_owned())),
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };

    let first_app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config.clone());
    let first_runtime = MarmotAppRuntime::new(first_app.clone());
    let error = first_runtime
        .create_or_import_account(setup(&secret))
        .await
        .expect_err("the first KeyPackage publish must be rejected");
    assert!(
        error.to_string().contains("key package publication failed"),
        "unexpected setup boundary: {error}"
    );
    let first_home = AccountHome::open(dir.path());
    let account = first_home.account(&account_id).unwrap();
    assert_eq!(
        first_home
            .account_setup_state(&account.label)
            .unwrap()
            .unwrap()
            .phase,
        marmot_account::AccountSetupPhase::KeyPackagePublicationStarted
    );
    assert!(
        first_home
            .account_dir(&account.label)
            .join("session.sqlite")
            .exists()
    );
    // Simulate the exact shape left by an older app build: the encrypted
    // lifecycle owns an exact pending publication, but setup predates the
    // durable journal introduced by this fix.
    std::fs::remove_file(
        first_home
            .account_dir(&account.label)
            .join(".account-setup.json"),
    )
    .unwrap();
    first_runtime.shutdown().await;
    drop(first_runtime);
    drop(first_app);

    rejecting.store(false, Ordering::Relaxed);
    let second_app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
    let second_runtime = MarmotAppRuntime::new(second_app.clone());
    let retried = second_runtime
        .create_or_import_account(setup(&secret))
        .await
        .expect("the same nsec must resume after restart");
    assert_eq!(retried.account.account_id_hex, account_id);
    let second_home = AccountHome::open(dir.path());
    assert_eq!(second_home.accounts().unwrap().len(), 1);
    assert!(
        second_home
            .account_setup_state(&retried.account.label)
            .unwrap()
            .is_none(),
        "the setup journal is removed only after commit"
    );
    let lifecycle = second_runtime
        .key_package_maintenance_status(&account_id)
        .await
        .unwrap()
        .unwrap();
    assert!(lifecycle.current_key_package.is_some());
    assert!(lifecycle.pending_replacement.is_none());
    assert_eq!(lifecycle.stable_slot_id.len(), 64);
    second_runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_reactivation_key_package_publish_restores_signed_out_retry() {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let writes = ObservedWrites::new(Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16));
    let rejecting = &writes.reject;

    let relay = app_relay_builder().write_policy(writes.clone()).build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let secret = Keys::generate().secret_key().to_bech32().unwrap();
    let account_id = AccountHome::account_id_for_secret(&secret).unwrap();
    let setup = |secret: &str| AccountSetupRequest {
        import_nsec: Some(zeroize::Zeroizing::new(secret.to_owned())),
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        inbox_relays: Vec::new(),
        discovery_relays: vec![endpoint(&url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };

    let app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
    let runtime = MarmotAppRuntime::new(app.clone());
    let created = runtime
        .create_or_import_account(setup(&secret))
        .await
        .expect("initial import should publish its KeyPackage");
    runtime
        .sign_out(
            &created.account.label,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();

    writes.take();
    rejecting.store(true, Ordering::Relaxed);
    let error = runtime
        .create_or_import_account(setup(&secret))
        .await
        .expect_err("reactivation must surface the rejected KeyPackage publication");
    assert!(
        matches!(
            error,
            AppError::Account(marmot_session::AccountError::KeyPackage(_))
        ),
        "{error:?}"
    );
    assert!(
        writes
            .take()
            .iter()
            .any(|e| e.pubkey.to_hex() == account_id)
    );
    assert!(
        AccountHome::open(dir.path())
            .account(&account_id)
            .unwrap()
            .signed_out,
        "failed reactivation must restore the durable signed-out marker"
    );

    rejecting.store(false, Ordering::Relaxed);
    let retried = runtime
        .create_or_import_account(setup(&secret))
        .await
        .expect("the same nsec must resume instead of returning AccountExists");
    assert_eq!(retried.account.account_id_hex, account_id);
    assert!(!retried.account.signed_out);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_external_signer_reactivation_restores_signed_out_retry() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let writes = ObservedWrites::new(Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16));
    let rejecting = &writes.reject;

    let relay = app_relay_builder().write_policy(writes.clone()).build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let keys = Keys::generate();
    let public_key = keys.public_key().to_hex();
    let setup = || AccountSetupRequest {
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        inbox_relays: Vec::new(),
        discovery_relays: vec![endpoint(&url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };

    let app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config.clone());
    let runtime = MarmotAppRuntime::new(app);
    let created = runtime
        .login_external_signer(
            public_key.clone(),
            TestExternalAccountSigner { keys: keys.clone() },
            setup(),
        )
        .await
        .expect("initial external-signer login should publish its KeyPackage");
    runtime.shutdown().await;
    AccountHome::open(dir.path())
        .set_account_signed_out(&created.account.label, true)
        .unwrap();
    let app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
    let runtime = MarmotAppRuntime::new(app);

    writes.take();
    rejecting.store(true, Ordering::Relaxed);
    let error = runtime
        .login_external_signer(
            public_key.clone(),
            TestExternalAccountSigner { keys: keys.clone() },
            setup(),
        )
        .await
        .expect_err("external-signer reactivation must surface KeyPackage rejection");
    assert!(
        matches!(
            error,
            AppError::Account(marmot_session::AccountError::KeyPackage(_))
        ),
        "{error:?}"
    );
    assert!(
        writes
            .take()
            .iter()
            .any(|e| e.pubkey.to_hex() == public_key)
    );
    assert!(
        AccountHome::open(dir.path())
            .account(&public_key)
            .unwrap()
            .signed_out,
        "failed external-signer reactivation must restore signed-out state"
    );

    rejecting.store(false, Ordering::Relaxed);
    let retried = runtime
        .login_external_signer(
            public_key.clone(),
            TestExternalAccountSigner { keys },
            setup(),
        )
        .await
        .expect("external-signer reactivation retry must resume");
    assert_eq!(retried.account.account_id_hex, public_key);
    assert!(!retried.account.signed_out);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_generated_identity_setup_resumes_same_identity_after_restart() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let writes = ObservedWrites::new(Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16));
    let rejecting = &writes.reject;
    rejecting.store(true, Ordering::SeqCst);
    let relay = app_relay_builder().write_policy(writes.clone()).build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let setup = || AccountSetupRequest {
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };

    let first_app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config.clone());
    let first_runtime = MarmotAppRuntime::new(first_app);
    let first = first_runtime
        .create_identity_local_ready(setup())
        .await
        .expect("KeyPackage rejection must not erase local readiness");
    assert_eq!(
        first.readiness,
        marmot_app::AccountSetupReadiness::LocalReady
    );
    writes.wait_for_write().await;
    assert!(
        writes
            .take()
            .iter()
            .any(|e| e.pubkey.to_hex() == first.account.account_id_hex)
    );
    let first_home = AccountHome::open(dir.path());
    let first_account = first_home.accounts().unwrap().into_iter().next().unwrap();
    let state = timeout(Duration::from_secs(10), async {
        loop {
            let state = first_home
                .account_setup_state(&first_account.label)
                .unwrap()
                .unwrap();
            if state.phase == marmot_account::AccountSetupPhase::KeyPackagePublicationStarted {
                break state;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("rejected setup retains its publication journal");
    assert_eq!(
        state.kind,
        marmot_account::AccountSetupKind::GeneratedIdentity
    );

    first_runtime.shutdown().await;

    rejecting.store(false, Ordering::Relaxed);
    let second_app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
    let second_runtime = MarmotAppRuntime::new(second_app);
    let retried = second_runtime
        .create_identity(setup())
        .await
        .expect("create-identity retry must resume the generated identity");
    assert_eq!(retried.account.account_id_hex, first_account.account_id_hex);
    assert_eq!(AccountHome::open(dir.path()).accounts().unwrap().len(), 1);
    second_runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_external_signer_setup_resumes_after_restart() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let rejecting = Arc::new(AtomicBool::new(true));
    let relay = app_relay_builder()
        .write_policy(RejectKeyPackagesWhileArmed(rejecting.clone()))
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let keys = Keys::generate();
    let public_key = keys.public_key().to_hex();
    let setup = || AccountSetupRequest {
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };

    let first_app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config.clone());
    let first_runtime = MarmotAppRuntime::new(first_app);
    first_runtime
        .login_external_signer(
            public_key.clone(),
            TestExternalAccountSigner { keys: keys.clone() },
            setup(),
        )
        .await
        .expect_err("the first external-signer KeyPackage publish must fail");
    let first_home = AccountHome::open(dir.path());
    assert_eq!(
        first_home
            .account_setup_state(&public_key)
            .unwrap()
            .unwrap()
            .phase,
        marmot_account::AccountSetupPhase::KeyPackagePublicationStarted
    );
    first_runtime.shutdown().await;

    rejecting.store(false, Ordering::Relaxed);
    let second_app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
    let second_runtime = MarmotAppRuntime::new(second_app);
    let retried = second_runtime
        .login_external_signer(
            public_key.clone(),
            TestExternalAccountSigner { keys },
            setup(),
        )
        .await
        .expect("external-signer retry must resume its pending publication");
    assert_eq!(retried.account.account_id_hex, public_key);
    assert!(
        AccountHome::open(dir.path())
            .account_setup_state(&retried.account.label)
            .unwrap()
            .is_none()
    );
    second_runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_key_package_setup_resumes_exact_pending_attempt_after_restart() {
    use marmot_account::AccountSetupPhase;
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let armed = Arc::new(AtomicBool::new(true));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let attempted = Arc::new(std::sync::OnceLock::new());
    let relay = app_relay_builder()
        .write_policy(BlockKeyPackagesWhileArmed {
            attempted: attempted.clone(),
            armed: armed.clone(),
            entered: entered.clone(),
            release: release.clone(),
        })
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let secret = Keys::generate().secret_key().to_bech32().unwrap();
    let account_id = AccountHome::account_id_for_secret(&secret).unwrap();
    let setup = |secret: &str| AccountSetupRequest {
        identity: None,
        import_nsec: Some(zeroize::Zeroizing::new(secret.to_owned())),
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };

    let first_app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config.clone());
    let first_runtime = MarmotAppRuntime::new(first_app.clone());
    let attempt_runtime = first_runtime.clone();
    let first_setup = setup(&secret);
    let attempt =
        tokio::spawn(async move { attempt_runtime.create_or_import_account(first_setup).await });
    timeout(Duration::from_secs(10), entered.notified())
        .await
        .expect("KeyPackage publication must reach the blocking relay");
    attempt.abort();
    assert!(attempt.await.unwrap_err().is_cancelled());

    let first_home = AccountHome::open(dir.path());
    let account = first_home.account(&account_id).unwrap();
    assert_eq!(
        first_home
            .account_setup_state(&account.label)
            .unwrap()
            .unwrap()
            .phase,
        AccountSetupPhase::KeyPackagePublicationStarted
    );
    assert!(
        first_home
            .account_dir(&account.label)
            .join("session.sqlite")
            .exists()
    );

    armed.store(false, Ordering::Relaxed);
    release.notify_one();
    first_runtime.shutdown().await;
    drop(first_runtime);
    drop(first_app);

    let second_app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
    let second_runtime = MarmotAppRuntime::new(second_app);
    let retried = second_runtime
        .create_or_import_account(setup(&secret))
        .await
        .expect("cancelled setup must resume without deleting local data");
    assert_eq!(retried.account.account_id_hex, account_id);
    let lifecycle = second_runtime
        .key_package_maintenance_status(&account_id)
        .await
        .unwrap()
        .unwrap();
    assert!(lifecycle.current_key_package.is_some());
    assert_eq!(
        lifecycle.authored_event_id.unwrap().as_slice(),
        attempted.get().unwrap().as_bytes()
    );
    assert!(lifecycle.pending_replacement.is_none());
    second_runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_private_key_setup_rollback_preserves_only_recovered_keychain_secret() {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let (_relay, url) = mock_relay().await;
    let recovered_keys = Keys::generate();
    let recovered_account_id = recovered_keys.public_key().to_hex();
    let recovered_secret = recovered_keys.secret_key().to_bech32().unwrap();
    let recovered_service =
        format!("com.marmot.test.runtime-rollback-recovered-{recovered_account_id}");
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let successful_setup = AccountSetupRequest {
        identity: None,
        import_nsec: Some(zeroize::Zeroizing::new(recovered_secret.clone())),
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        publish_missing_relay_lists: true,
        ..AccountSetupRequest::default()
    };

    let first_home =
        AccountHome::open_with_keychain(dir.path(), recovered_service.clone()).unwrap();
    let first_app = MarmotApp::with_relays_and_account_home_and_config(
        dir.path(),
        vec![url.clone()],
        first_home,
        config.clone(),
    )
    .unwrap();
    let first_runtime = MarmotAppRuntime::new(first_app.clone());
    first_runtime
        .create_or_import_account(AccountSetupRequest {
            identity: None,
            import_nsec: Some(zeroize::Zeroizing::new(recovered_secret.clone())),
            default_relays: successful_setup.default_relays.clone(),
            bootstrap_relays: successful_setup.bootstrap_relays.clone(),
            publish_missing_relay_lists: successful_setup.publish_missing_relay_lists,
            ..AccountSetupRequest::default()
        })
        .await
        .unwrap();
    first_runtime.shutdown().await;
    drop(first_runtime);
    drop(first_app);

    std::fs::remove_dir_all(dir.path()).unwrap();
    std::fs::create_dir_all(dir.path()).unwrap();

    let recovered_home =
        AccountHome::open_with_keychain(dir.path(), recovered_service.clone()).unwrap();
    let recovered_app = MarmotApp::with_relays_and_account_home_and_config(
        dir.path(),
        vec![url.clone()],
        recovered_home.clone(),
        config.clone(),
    )
    .unwrap();
    let recovered_runtime = MarmotAppRuntime::new(recovered_app);
    assert!(matches!(
        recovered_runtime
            .create_or_import_account(AccountSetupRequest {
                identity: None,
                import_nsec: Some(zeroize::Zeroizing::new(recovered_secret)),
                ..AccountSetupRequest::default()
            })
            .await,
        Err(AppError::MissingDefaultRelays)
    ));
    assert!(recovered_home.accounts().unwrap().is_empty());
    assert!(
        KeychainSecretStore::new(recovered_service)
            .unwrap()
            .has_secret_for_account_id(&recovered_account_id)
            .unwrap(),
        "rollback must retain the exact Keychain credential that predated setup"
    );

    let new_keys = Keys::generate();
    let new_account_id = new_keys.public_key().to_hex();
    let new_service = format!("com.marmot.test.runtime-rollback-new-{new_account_id}");
    let new_dir = tempfile::tempdir().unwrap();
    let new_home = AccountHome::open_with_keychain(new_dir.path(), new_service.clone()).unwrap();
    let new_app = MarmotApp::with_relays_and_account_home_and_config(
        new_dir.path(),
        vec![url],
        new_home.clone(),
        config,
    )
    .unwrap();
    let new_runtime = MarmotAppRuntime::new(new_app);
    assert!(matches!(
        new_runtime
            .create_or_import_account(AccountSetupRequest {
                identity: None,
                import_nsec: Some(zeroize::Zeroizing::new(
                    new_keys.secret_key().to_bech32().unwrap(),
                )),
                ..AccountSetupRequest::default()
            })
            .await,
        Err(AppError::MissingDefaultRelays)
    ));
    assert!(new_home.accounts().unwrap().is_empty());
    assert!(
        !KeychainSecretStore::new(new_service)
            .unwrap()
            .has_secret_for_account_id(&new_account_id)
            .unwrap(),
        "rollback must still delete a signing credential created by failed setup"
    );

    recovered_runtime.shutdown().await;
    new_runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_create_identity_bootstraps_managed_account_and_key_package() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());

    let created = runtime
        .create_identity_local_ready(relay_setup(&url))
        .await
        .unwrap();

    assert!(created.account.local_signing);
    assert_eq!(
        created.readiness,
        marmot_app::AccountSetupReadiness::LocalReady
    );
    assert!(!created.relay_lists.complete);
    assert!(created.key_package_bytes.is_some_and(|bytes| bytes > 0));
    wait_for_account_network_ready(&runtime, &created.account.label).await;
    assert!(
        app.account_relay_list_status(&created.account.label)
            .unwrap()
            .complete
    );
    let directory_entry = app
        .directory()
        .directory_entry_for_account_id(&created.account.account_id_hex)
        .unwrap()
        .expect("directory entry");
    let profile = directory_entry.profile.expect("created identity profile");
    let profile_name = profile.name.as_deref().expect("profile name");
    assert_eq!(profile.display_name.as_deref(), Some(profile_name));
    assert_two_word_pseudonym(profile_name);
    assert_eq!(
        runtime
            .accounts()
            .managed_accounts()
            .unwrap()
            .into_iter()
            .filter(|account| account.account_id_hex == created.account.account_id_hex)
            .count(),
        1
    );
    // At most one relay-list/follow-list fetch, plus the background sign-in
    // check's read of this account's KeyPackage slots, which device groups
    // (on by default) start at the worker's first maintenance pass. That
    // read does not block setup, so it may or may not have completed here.
    let relay_health = runtime.shared_services().relay_plane().relay_health().await;
    assert!(
        relay_health.directory_completed_fetches <= 2,
        "generated setup must not add synchronous relay-list/follow-list refetches; observed {} directory fetches",
        relay_health.directory_completed_fetches,
    );
    assert_eq!(
        runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot()
            .account_session_open
            .attempts,
        1,
        "setup must open the worker-owned session exactly once"
    );

    let fetched =
        fetch_primary_key_package(&app, &created.account.account_id_hex, vec![endpoint(&url)])
            .await;
    assert_eq!(
        fetched.key_package.bytes().len(),
        created.key_package_bytes.unwrap()
    );
    assert_eq!(
        app.directory()
            .fetch_current_follow_list_event_for_account_id(
                &created.account.account_id_hex,
                vec![endpoint(&url)],
            )
            .await
            .unwrap()
            .map(|current| current.follow_list.follows),
        Some(Vec::new()),
        "a new identity should publish a kind-3 event with no p tags"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_creation_succeeds_with_one_unreachable_bootstrap_relay() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, live_url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);
    let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unreachable_url = format!("ws://{}", unused.local_addr().unwrap());
    drop(unused);

    let created = timeout(
        Duration::from_secs(20),
        runtime.create_identity_local_ready(AccountSetupRequest {
            default_relays: vec![endpoint(&live_url), endpoint(&unreachable_url)],
            bootstrap_relays: vec![endpoint(&live_url), endpoint(&unreachable_url)],
            publish_initial_key_package: true,
            ..AccountSetupRequest::default()
        }),
    )
    .await
    .expect("one unreachable relay must not multiply setup deadlines")
    .expect("one acknowledged relay is sufficient for account setup");

    assert_eq!(
        created.readiness,
        marmot_app::AccountSetupReadiness::LocalReady
    );
    assert!(created.key_package_bytes.is_some());
    wait_for_account_network_ready(&runtime, &created.account.label).await;
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_profile_publish_preserves_unknown_kind0_fields() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let bootstrap = AccountRelayListBootstrap::new(vec![endpoint(&url)], vec![endpoint(&url)]);

    let created = create_network_ready_identity(
        &runtime,
        AccountSetupRequest {
            default_relays: vec![endpoint(&url)],
            bootstrap_relays: vec![endpoint(&url)],
            ..AccountSetupRequest::default()
        },
    )
    .await;

    runtime
        .publish_user_profile(
            &created.account.label,
            UserProfileMetadata {
                name: Some("first".to_owned()),
                display_name: Some("First".to_owned()),
                banner: Some("https://example.test/banner.png".to_owned()),
                extra: std::collections::BTreeMap::from([
                    (
                        "website".to_owned(),
                        serde_json::json!("https://example.test"),
                    ),
                    ("bot".to_owned(), serde_json::json!(false)),
                ]),
                ..UserProfileMetadata::default()
            },
            bootstrap,
        )
        .await
        .unwrap();

    let updated = runtime
        .publish_user_profile_using_account_relays(
            &created.account.label,
            UserProfileMetadata {
                name: Some("second".to_owned()),
                about: Some("known-field edit".to_owned()),
                banner: Some("https://example.test/banner.png".to_owned()),
                ..UserProfileMetadata::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(updated.name.as_deref(), Some("second"));
    assert_eq!(updated.about.as_deref(), Some("known-field edit"));
    assert_eq!(
        updated.extra.get("website"),
        Some(&serde_json::json!("https://example.test"))
    );
    assert_eq!(
        updated.banner.as_deref(),
        Some("https://example.test/banner.png")
    );
    assert_eq!(updated.extra.get("bot"), Some(&serde_json::json!(false)));

    let fetched = app
        .directory()
        .fetch_current_user_profile_for_account_id(
            &created.account.account_id_hex,
            vec![endpoint(&url)],
        )
        .await
        .unwrap()
        .expect("profile on relay");
    assert_eq!(fetched.name.as_deref(), Some("second"));
    assert_eq!(
        fetched.extra.get("website"),
        Some(&serde_json::json!("https://example.test"))
    );
    assert_eq!(
        fetched.banner.as_deref(),
        Some("https://example.test/banner.png")
    );
    assert_eq!(fetched.extra.get("bot"), Some(&serde_json::json!(false)));

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_and_refresh_profile_inherit_extra_field_bounds_from_shared_parser() {
    let dir_fetch = tempfile::tempdir().unwrap();
    let (_relay, fetch_app, url) = mock_app(&dir_fetch).await;
    let fetch_runtime = MarmotAppRuntime::new(fetch_app.clone());
    let _fetch_account = create_network_ready_identity(
        &fetch_runtime,
        AccountSetupRequest {
            default_relays: vec![endpoint(&url)],
            bootstrap_relays: vec![endpoint(&url)],
            ..AccountSetupRequest::default()
        },
    )
    .await;

    let publisher = Keys::generate();
    let mut content = serde_json::json!({
        "name": "hostile",
        "website": "https://example.test",
        "bot": false,
        "custom_blob": "x".repeat(8000),
        "created_at": 42,
        "source_relays": ["wss://spoof.example"]
    });
    let signed = EventBuilder::new(Kind::Metadata, content.to_string())
        .custom_created_at(NostrTimestamp::from_secs(1_700_000_867))
        .finalize(&publisher)
        .expect("sign hostile kind:0");
    let transport_event =
        NostrTransportEvent::from_nostr_event(&signed).expect("dto from signed kind:0");
    let relay_client = NostrSdkRelayClient::new(NostrSdkClient::builder().build());
    relay_client
        .publish_event(&[endpoint(&url)], &transport_event, 1)
        .await
        .expect("publish hostile kind:0 from a separate publisher");

    let publisher_hex = publisher.public_key().to_hex();
    let fetched = fetch_app
        .directory()
        .fetch_current_user_profile_for_account_id(&publisher_hex, vec![endpoint(&url)])
        .await
        .unwrap()
        .expect("profile on relay");
    assert_eq!(fetched.name.as_deref(), Some("hostile"));
    assert_eq!(
        fetched.extra.get("website"),
        Some(&serde_json::json!("https://example.test"))
    );
    assert_eq!(fetched.extra.get("bot"), Some(&serde_json::json!(false)));
    assert!(!fetched.extra.contains_key("custom_blob"));
    assert!(!fetched.extra.contains_key("created_at"));
    assert!(!fetched.extra.contains_key("source_relays"));
    assert_eq!(fetched.created_at, 1_700_000_867);
    assert!(
        fetched
            .source_relays
            .iter()
            .all(|relay| !relay.contains("spoof")),
        "provenance must stay endpoint-derived"
    );

    // A newer event makes refresh prove it fetched and filtered new content,
    // rather than passing against the profile already cached by fetch.
    content["name"] = serde_json::json!("refreshed");
    content["bot"] = serde_json::json!(true);
    let newer = EventBuilder::new(Kind::Metadata, content.to_string())
        .custom_created_at(NostrTimestamp::from_secs(1_700_000_868))
        .finalize(&publisher)
        .unwrap();
    relay_client
        .publish_event(
            &[endpoint(&url)],
            &NostrTransportEvent::from_nostr_event(&newer).unwrap(),
            1,
        )
        .await
        .unwrap();
    fetch_app
        .directory()
        .refresh_profile_for_account_id(&publisher_hex, vec![endpoint(&url)])
        .await
        .unwrap();
    let refreshed = fetch_app
        .directory()
        .directory_entry_for_account_id(&publisher_hex)
        .unwrap()
        .expect("refresh cached the inbound profile")
        .profile
        .expect("refreshed profile");
    assert_eq!(refreshed.name.as_deref(), Some("refreshed"));
    let mut expected_extra = fetched.extra;
    expected_extra.insert("bot".into(), serde_json::json!(true));
    assert_eq!(refreshed.extra, expected_extra);
    assert_eq!(refreshed.created_at, 1_700_000_868);

    fetch_runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_republish_key_package_resends_exact_current_event() {
    let dir = tempfile::tempdir().unwrap();
    storage_sqlite::relax_storage_for_test_process();
    let writes = ObservedWrites::new(Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16));
    let relay = app_relay_builder().write_policy(writes.clone()).build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());

    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let first =
        fetch_primary_key_package(&app, &created.account.account_id_hex, vec![endpoint(&url)])
            .await;
    let before = runtime
        .key_package_maintenance_status(&created.account.account_id_hex)
        .await
        .unwrap()
        .expect("initial publication must promote lifecycle state");
    let durable_before = runtime
        .durably_owned_key_packages(&created.account.account_id_hex)
        .await
        .unwrap()
        .len();

    writes.take();
    let republished_bytes = runtime
        .publish_key_package(&created.account.account_id_hex)
        .await
        .unwrap();
    assert!(
        writes
            .take()
            .iter()
            .any(|event| event.id.to_hex() == first.key_package_event_id)
    );
    let after_republish = runtime
        .key_package_maintenance_status(&created.account.account_id_hex)
        .await
        .unwrap()
        .expect("republish must keep lifecycle state");
    let relay_after_republish =
        fetch_primary_key_package(&app, &created.account.account_id_hex, vec![endpoint(&url)])
            .await;

    assert_eq!(republished_bytes, first.key_package.bytes().len());
    assert_eq!(
        relay_after_republish.key_package.bytes(),
        first.key_package.bytes()
    );
    assert_eq!(
        relay_after_republish.key_package_ref_hex,
        first.key_package_ref_hex
    );
    assert_eq!(
        relay_after_republish.key_package_event_id,
        first.key_package_event_id
    );
    assert_eq!(after_republish.stable_slot_id, before.stable_slot_id);
    assert_eq!(
        after_republish.current_key_package_ref,
        before.current_key_package_ref
    );
    assert_eq!(after_republish.authored_event_id, before.authored_event_id);
    assert_eq!(
        after_republish.authored_event_created_at,
        before.authored_event_created_at
    );
    assert_eq!(
        after_republish.authored_signed_event,
        before.authored_signed_event
    );
    assert_eq!(after_republish.phase, before.phase);
    assert_eq!(
        after_republish.retained_private_material.len(),
        before.retained_private_material.len()
    );
    assert!(after_republish.pending_replacement.is_none());
    assert_eq!(
        runtime
            .durably_owned_key_packages(&created.account.account_id_hex)
            .await
            .unwrap()
            .len(),
        durable_before,
        "republish must not mint or prune durable private bundles"
    );

    runtime.shutdown().await;
    drop(runtime);
    drop(app);

    let restarted_app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::default()
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true),
    );
    let restarted = MarmotAppRuntime::new(restarted_app.clone());
    restarted.reconcile_accounts().await.unwrap();

    writes.take();
    let republished_after_restart_bytes = restarted
        .publish_key_package(&created.account.account_id_hex)
        .await
        .unwrap();
    assert!(
        writes
            .take()
            .iter()
            .any(|event| event.id.to_hex() == first.key_package_event_id)
    );
    let after_restart = restarted
        .key_package_maintenance_status(&created.account.account_id_hex)
        .await
        .unwrap()
        .expect("restart must retain lifecycle state");
    let relay_after_restart = fetch_primary_key_package(
        &restarted_app,
        &created.account.account_id_hex,
        vec![endpoint(&url)],
    )
    .await;

    assert_eq!(
        republished_after_restart_bytes,
        first.key_package.bytes().len()
    );
    assert_eq!(
        relay_after_restart.key_package.bytes(),
        first.key_package.bytes()
    );
    assert_eq!(
        relay_after_restart.key_package_ref_hex,
        first.key_package_ref_hex
    );
    assert_eq!(
        relay_after_restart.key_package_event_id,
        first.key_package_event_id
    );
    assert_eq!(after_restart.stable_slot_id, before.stable_slot_id);
    assert_eq!(
        after_restart.current_key_package_ref,
        before.current_key_package_ref
    );
    assert_eq!(after_restart.authored_event_id, before.authored_event_id);
    assert_eq!(
        after_restart.authored_signed_event,
        before.authored_signed_event
    );
    assert_eq!(
        after_restart.retained_private_material.len(),
        before.retained_private_material.len()
    );
    assert_eq!(
        restarted
            .durably_owned_key_packages(&created.account.account_id_hex)
            .await
            .unwrap()
            .len(),
        durable_before,
        "restart republish must not mint or prune durable private bundles"
    );

    let rotated_bytes = restarted
        .rotate_key_package(&created.account.account_id_hex)
        .await
        .unwrap();
    let after_rotation = restarted
        .key_package_maintenance_status(&created.account.account_id_hex)
        .await
        .unwrap()
        .expect("rotation must promote lifecycle state");
    let relay_after_rotation = fetch_primary_key_package(
        &restarted_app,
        &created.account.account_id_hex,
        vec![endpoint(&url)],
    )
    .await;

    assert_eq!(
        rotated_bytes,
        relay_after_rotation.key_package.bytes().len()
    );
    assert_eq!(after_rotation.stable_slot_id, before.stable_slot_id);
    assert_ne!(
        after_rotation.current_key_package_ref,
        before.current_key_package_ref
    );
    assert_ne!(after_rotation.authored_event_id, before.authored_event_id);
    assert_ne!(
        relay_after_rotation.key_package.bytes(),
        first.key_package.bytes()
    );
    assert_eq!(
        after_rotation.retained_private_material.len(),
        before.retained_private_material.len() + 1,
        "explicit rotation must retain the prior unconsumed private bundle"
    );

    restarted.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_package_fetch_rejects_future_event_and_keeps_cached_package() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());

    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let cached = app
        .directory()
        .fetch_latest_key_package_for_account_id(
            &created.account.account_id_hex,
            vec![endpoint(&url)],
        )
        .await
        .unwrap();
    let id = &created.account.account_id_hex;
    let kind = Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16);
    let original = relay_events_of(&url, id, kind)
        .await
        .into_iter()
        .find(|e| e.id.to_hex() == cached.key_package_event_id)
        .unwrap();
    let (_isolated, isolated) = mock_relay().await;
    let now = test_unix_now_seconds();
    publish_account_relay_lists_at(&home, &created.account.label, &isolated, &isolated, now + 5)
        .await;
    let future_created_at = now + 600;
    publish_nostr_event_at(
        &home,
        &created.account.label,
        &isolated,
        KIND_MARMOT_KEY_PACKAGE,
        event_tags(&original),
        original.content,
        future_created_at,
    )
    .await;
    let control_dir = tempfile::tempdir().unwrap();
    let control = MarmotApp::with_relay_and_config(
        control_dir.path(),
        isolated.clone(),
        MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_directory_max_future_skew(Duration::from_secs(900)),
    );
    let accepted = control
        .directory()
        .fetch_latest_key_package_for_account_id(id, vec![endpoint(&isolated)])
        .await
        .unwrap();
    assert_eq!(accepted.created_at, future_created_at);
    assert_eq!(accepted.key_package, cached.key_package);
    assert_ne!(accepted.key_package_event_id, cached.key_package_event_id);

    let fetched = app
        .directory()
        .fetch_latest_key_package_for_account_id(
            &created.account.account_id_hex,
            vec![endpoint(&isolated)],
        )
        .await
        .unwrap();

    assert_eq!(fetched.relay_lists.nip65.relays, [isolated]);
    assert_eq!(fetched.key_package, cached.key_package);
    assert_eq!(fetched.key_package_id, cached.key_package_id);
    assert_eq!(fetched.key_package_event_id, cached.key_package_event_id);
    assert!(
        fetched.created_at < future_created_at,
        "future-dated KeyPackage should not replace cached package"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_can_rotate_key_package_on_request() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());

    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let first =
        fetch_primary_key_package(&app, &created.account.account_id_hex, vec![endpoint(&url)])
            .await;

    let rotated_bytes = runtime
        .rotate_key_package(&created.account.account_id_hex)
        .await
        .unwrap();
    let rotated =
        fetch_primary_key_package(&app, &created.account.account_id_hex, vec![endpoint(&url)])
            .await;
    runtime
        .publish_key_package(&created.account.account_id_hex)
        .await
        .unwrap();
    let republished =
        fetch_primary_key_package(&app, &created.account.account_id_hex, vec![endpoint(&url)])
            .await;

    assert_eq!(rotated_bytes, rotated.key_package.bytes().len());
    assert_eq!(rotated.key_package_id, first.key_package_id);
    assert_ne!(rotated.key_package_ref_hex, first.key_package_ref_hex);
    assert_eq!(republished.key_package.bytes(), rotated.key_package.bytes());
    assert_eq!(republished.key_package_id, rotated.key_package_id);
    assert_eq!(republished.key_package_ref_hex, rotated.key_package_ref_hex);
    assert!(!rotated.key_package_id.is_empty());
    assert!(!republished.key_package_id.is_empty());
    assert!(!rotated.key_package_ref_hex.is_empty());
    assert!(!republished.key_package_ref_hex.is_empty());

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_key_packages_reports_durable_ownership_merges_relay_echo_and_survives_restart() {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let first_dir = tempfile::tempdir().unwrap();
    let second_dir = tempfile::tempdir().unwrap();
    let (relay, url) = mock_relay().await;
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let first_app = MarmotApp::with_relay_and_config(first_dir.path(), url.clone(), config.clone());
    let second_app = MarmotApp::with_relay_and_config(second_dir.path(), url.clone(), config);
    let first_runtime = MarmotAppRuntime::new(first_app.clone());
    let second_runtime = MarmotAppRuntime::new(second_app);
    let secret = Keys::generate().secret_key().to_bech32().unwrap();
    let setup = |secret: &str| AccountSetupRequest {
        identity: None,
        import_nsec: Some(zeroize::Zeroizing::new(secret.to_owned())),
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };

    let first = first_runtime
        .create_or_import_account(setup(&secret))
        .await
        .unwrap();
    second_runtime
        .create_or_import_account(setup(&secret))
        .await
        .unwrap();

    let before_rotation = first_runtime
        .account_key_packages(&first.account.account_id_hex, vec![endpoint(&url)])
        .await
        .unwrap();
    // Each device publishes one KeyPackage per suite it operates: `0x0001`
    // and, on the shipped default, `0x0020` (#3973).
    assert_eq!(
        before_rotation
            .iter()
            .filter(|package| package.local && package.relay)
            .count(),
        2,
        "this device's relay echoes must merge with its durable local bundles"
    );
    assert_eq!(
        before_rotation
            .iter()
            .filter(|package| !package.local && package.relay)
            .count(),
        2,
        "the other device's packages have no private material in this database"
    );

    first_runtime
        .publish_new_key_package(&first.account.account_id_hex)
        .await
        .unwrap();
    let fetched_ref = first_runtime
        .key_package_maintenance_status(&first.account.account_id_hex)
        .await
        .unwrap()
        .and_then(|lifecycle| lifecycle.current_key_package_ref)
        .map(hex::encode)
        .expect("rotation must promote a current locally owned package");
    let after_rotation = first_runtime
        .account_key_packages(&first.account.account_id_hex, vec![endpoint(&url)])
        .await
        .unwrap();
    let rotated = after_rotation
        .iter()
        .filter(|package| package.key_package_ref_hex == fetched_ref)
        .collect::<Vec<_>>();
    assert_eq!(rotated.len(), 1, "local and fetched copies must not split");
    assert!(rotated[0].local);
    assert!(rotated[0].relay);

    first_runtime
        .sign_out(
            &first.account.account_id_hex,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();
    let while_signed_out = first_runtime
        .account_key_packages(&first.account.account_id_hex, vec![endpoint(&url)])
        .await
        .unwrap();
    let signed_out_rotated = while_signed_out
        .iter()
        .filter(|package| package.key_package_ref_hex == fetched_ref)
        .collect::<Vec<_>>();
    assert_eq!(signed_out_rotated.len(), 1);
    assert!(
        signed_out_rotated[0].local && signed_out_rotated[0].relay,
        "signed-out ownership must be read from durable storage without a worker"
    );

    first_runtime.shutdown().await;
    drop(first_runtime);
    drop(first_app);
    let reopened_app = MarmotApp::with_relay_and_config(
        first_dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let restarted = MarmotAppRuntime::new(reopened_app);
    restarted.reconcile_accounts().await.unwrap();
    let after_restart = restarted
        .account_key_packages(&first.account.account_id_hex, vec![endpoint(&url)])
        .await
        .unwrap();
    let restarted_rotated = after_restart
        .iter()
        .filter(|package| package.key_package_ref_hex == fetched_ref)
        .collect::<Vec<_>>();
    assert_eq!(restarted_rotated.len(), 1);
    assert!(restarted_rotated[0].local);
    assert!(restarted_rotated[0].relay);

    restarted.shutdown().await;
    second_runtime.shutdown().await;
    drop(relay);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(marmot_app_feature = "test-policy-overrides")]
async fn local_account_key_packages_are_readable_while_startup_is_held() {
    storage_sqlite::relax_storage_for_test_process();
    async fn read_while_startup_is_held(
        runtime: &MarmotAppRuntime,
        account_id: &str,
        startup_barrier: &tokio::sync::Barrier,
    ) -> Vec<marmot_app::AccountKeyPackageInventoryEntry> {
        let mut read = tokio::task::spawn_blocking({
            let runtime = runtime.clone();
            let account_id = account_id.to_owned();
            move || runtime.local_account_key_packages(&account_id)
        });
        let result = timeout(Duration::from_secs(2), &mut read).await;
        if result.is_err() {
            // A timed-out blocking task is not cancelled. Release startup
            // before failing so runtime teardown can finish the read.
            timeout(Duration::from_secs(5), startup_barrier.wait())
                .await
                .expect("release startup after local inventory timeout");
        }
        result
            .expect("local inventory must not wait for startup")
            .expect("local inventory task must not panic")
            .unwrap()
    }

    let first_dir = tempfile::tempdir().unwrap();
    let (_relay, url) = mock_relay().await;
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let app = MarmotApp::with_relay_and_config(first_dir.path(), url.clone(), config.clone());
    let runtime = MarmotAppRuntime::new(app);
    let created = runtime
        .create_or_import_account(AccountSetupRequest {
            default_relays: vec![endpoint(&url)],
            bootstrap_relays: vec![endpoint(&url)],
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
            ..AccountSetupRequest::default()
        })
        .await
        .unwrap();
    let account_id = created.account.account_id_hex.clone();
    runtime.rotate_key_package(&account_id).await.unwrap();
    let current_ref = runtime
        .key_package_maintenance_status(&account_id)
        .await
        .unwrap()
        .and_then(|lifecycle| lifecycle.current_key_package_ref)
        .map(hex::encode)
        .expect("rotation must promote a current locally owned package");

    runtime.catch_up_accounts().await.unwrap();
    let startup_sync_barrier = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(startup_sync_barrier.clone());
    timeout(Duration::from_secs(5), runtime.restart_account(&account_id))
        .await
        .expect("restart must not wait for initial catch-up")
        .unwrap();
    timeout(Duration::from_secs(5), startup_sync_barrier.wait())
        .await
        .expect("restarted worker must reach initial sync");

    let local = read_while_startup_is_held(&runtime, &account_id, &startup_sync_barrier).await;
    let current = local
        .iter()
        .find(|entry| entry.record.key_package_ref_hex == current_ref)
        .expect("committed current package is visible locally");
    assert_eq!(current.local_state, AccountKeyPackageLocalState::Current);
    assert!(current.record.local);
    assert!(!current.record.relay);

    let refresh = runtime.refresh_account_key_packages(&account_id, vec![endpoint(&url)]);
    tokio::pin!(refresh);
    assert!(
        timeout(Duration::from_millis(150), &mut refresh)
            .await
            .is_err(),
        "refresh must remain pending while startup is held"
    );
    let local_again =
        read_while_startup_is_held(&runtime, &account_id, &startup_sync_barrier).await;
    assert_eq!(
        local_again
            .iter()
            .find(|entry| entry.record.key_package_ref_hex == current_ref)
            .map(|entry| entry.local_state),
        Some(AccountKeyPackageLocalState::Current)
    );

    timeout(Duration::from_secs(5), startup_sync_barrier.wait())
        .await
        .expect("initial sync must remain held during local reads");
    let refreshed = timeout(Duration::from_secs(10), refresh)
        .await
        .expect("refresh completes after startup release")
        .unwrap();
    assert!(
        refreshed
            .iter()
            .any(|entry| entry.record.key_package_ref_hex == current_ref
                && entry.local_state == AccountKeyPackageLocalState::Current)
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_rotate_publishes_key_package_to_nip65_outbox_relays() {
    rotate_publishes_key_package_to_nip65_outbox_relays(false).await;
}

/// The relay lists go out before the account's first open, so the device
/// groups' publish gate looks for a stored removal before the KeyPackage
/// cutover has classified the fresh account; that look must not leave it
/// without a slot to rotate in (mdk#3477).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_rotate_publishes_key_package_to_nip65_outbox_relays_with_device_groups() {
    rotate_publishes_key_package_to_nip65_outbox_relays(true).await;
}

async fn rotate_publishes_key_package_to_nip65_outbox_relays(device_groups: bool) {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("bob").unwrap();
    let (_relay, app, url) =
        mock_app_with(&dir, |config| config.with_device_groups(device_groups)).await;
    let (_outbox, outbox) = mock_relay().await;
    let (_inbox, inbox) = mock_relay().await;

    app.publish_account_relay_list_kind(
        "bob",
        "nip65",
        vec![endpoint(&outbox)],
        vec![endpoint(&url)],
    )
    .await
    .unwrap();
    let complete = app
        .publish_account_relay_list_kind(
            "bob",
            "inbox",
            vec![endpoint(&inbox)],
            vec![endpoint(&url)],
        )
        .await
        .unwrap();
    assert!(complete.complete);
    assert!(complete.missing.is_empty());

    let runtime = MarmotAppRuntime::new(app.clone());
    let bob = home.account("bob").unwrap().account_id_hex;
    let rotated_bytes = runtime.rotate_key_package("bob").await.unwrap();
    let fetched = app
        .directory()
        .fetch_latest_key_package_for_account_id(&bob, vec![endpoint(&url)])
        .await
        .unwrap();

    // KeyPackages publish to and are fetched from the account's NIP-65 outbox
    // relays; there is no dedicated KeyPackage relay list.
    let promoted = runtime
        .key_package_maintenance_status("bob")
        .await
        .unwrap()
        .unwrap()
        .authored_event_id
        .unwrap();
    let kind = Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16);
    assert!(
        relay_events_of(&outbox, &bob, kind)
            .await
            .iter()
            .any(|e| e.id.as_bytes() == promoted.as_slice())
    );
    for other in [&url, &inbox] {
        assert!(relay_events_of(other, &bob, kind).await.is_empty());
    }
    assert_eq!(fetched.relay_lists.nip65.relays, [outbox]);
    assert_eq!(fetched.key_package.bytes().len(), rotated_bytes);

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_ignores_invalid_legacy_json_cache_when_publishing() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());

    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    // Identity creation returns at local readiness, and the open maintenance
    // that ends startup removes a cached KeyPackage it cannot decode. Wait for
    // startup to finish, so only the publish below sees the injected file.
    marmot_app::worker_fences::worker_startup_finished(&runtime, &created.account.account_id_hex)
        .await
        .unwrap();
    let cache_path = dir
        .path()
        .join("key-packages")
        .join(format!("{}.json", created.account.label));
    std::fs::write(
        &cache_path,
        serde_json::json!({
            "account_label": created.account.label,
            "account_id_hex": created.account.account_id_hex,
            "key_package_id": "legacy-invalid",
            "key_package_hex": "010203",
        })
        .to_string(),
    )
    .unwrap();

    let republished_bytes = runtime
        .publish_key_package(&created.account.account_id_hex)
        .await
        .unwrap();
    let published =
        fetch_primary_key_package(&app, &created.account.account_id_hex, vec![endpoint(&url)])
            .await;
    let cache: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&cache_path).unwrap()).unwrap();

    assert!(republished_bytes > 3);
    assert_eq!(published.key_package.bytes().len(), republished_bytes);
    assert_ne!(published.key_package_id, "legacy-invalid");
    assert_eq!(cache["key_package_id"], "legacy-invalid");
    assert_eq!(cache["key_package_hex"], "010203");

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_executes_group_and_message_intents_on_managed_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let bob_id = bob.account.account_id_hex.clone();
    let mut events = runtime.subscribe();

    runtime.catch_up_accounts().await.unwrap();
    let account_sync_attempts = || {
        runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot()
            .account_sync
            .attempts
    };
    let sync_attempts_before_create = account_sync_attempts();

    // Gate the detached post-create catch-up behind a deterministic barrier:
    // the caller boundary must hold no matter how fast the worker is
    // scheduled, so the assertions below cannot race the catch-up.
    let catch_up_barrier = Arc::new(tokio::sync::Notify::new());
    runtime
        .shared_services()
        .set_create_group_catch_up_barrier(Some(catch_up_barrier.clone()));

    let group_id = runtime
        .create_group(
            &alice.account.account_id_hex,
            "runtime intents",
            std::slice::from_ref(&bob.account.account_id_hex),
            Some("initial description".to_owned()),
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert_eq!(
        account_sync_attempts(),
        sync_attempts_before_create,
        "create_group must return before the repairable account-wide catch-up completes",
    );
    let alice_group = app
        .groups(&alice.account.label)
        .unwrap()
        .into_iter()
        .find(|group| group.group_id_hex == hex::encode(group_id.as_slice()))
        .expect("founder projection is queryable when create returns");
    assert_eq!(alice_group.profile.description, "initial description");
    assert_eq!(
        runtime
            .group_mls_state(&alice.account.account_id_hex, &group_id)
            .await
            .unwrap()
            .epoch,
        1,
        "one invited member should require only the founding epoch transition"
    );
    assert_eq!(
        account_sync_attempts(),
        sync_attempts_before_create,
        "the blocked catch-up must not touch account workers while the caller proceeds",
    );
    catch_up_barrier.notify_one();
    let catch_up_deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if account_sync_attempts() > sync_attempts_before_create {
            break;
        }
        assert!(
            std::time::Instant::now() < catch_up_deadline,
            "post-create catch-up must still complete in the background",
        );
        sleep(Duration::from_millis(25)).await;
    }
    wait_for_group_join(&mut events, &bob_id, &group_id).await;
    let bob_group = app
        .groups(&bob.account.label)
        .unwrap()
        .into_iter()
        .find(|group| group.group_id_hex == hex::encode(group_id.as_slice()))
        .expect("joiner projected the founding Welcome");
    assert_eq!(bob_group.profile.description, "initial description");

    send_and_receive(
        &runtime,
        &mut events,
        &alice.account.account_id_hex,
        &bob_id,
        &group_id,
        "hello through runtime intents",
    )
    .await;

    runtime.shutdown().await;
}

async fn wait_component_epoch(
    runtime: &MarmotAppRuntime,
    source: &str,
    peer: &str,
    group: &GroupId,
) {
    let epoch = runtime.group_mls_state(source, group).await.unwrap().epoch;
    timeout(Duration::from_secs(15), async {
        while runtime.group_mls_state(peer, group).await.unwrap().epoch < epoch {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("peer must adopt admin change");
}

async fn wait_app_component(
    runtime: &MarmotAppRuntime,
    account: &str,
    group: &GroupId,
    expected: &[u8],
) {
    timeout(Duration::from_secs(15), async {
        loop {
            if runtime
                .group_app_component(account, group, 0xf301)
                .await
                .unwrap()
                .as_deref()
                == Some(expected)
            {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("component must converge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_component_lifecycle() {
    const COMPONENT: u16 = 0xf301;
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let setup = relay_setup(&url);
    let alice = create_network_ready_identity(&runtime, setup.relay_options_only())
        .await
        .account
        .account_id_hex;
    let bob = create_network_ready_identity(&runtime, setup.relay_options_only())
        .await
        .account
        .account_id_hex;
    let carol = create_network_ready_identity(&runtime, setup)
        .await
        .account
        .account_id_hex;
    let mut events = runtime.subscribe();
    let group =
        create_runtime_group(&runtime, &alice, "components", std::slice::from_ref(&bob)).await;
    wait_for_group_join(&mut events, &bob, &group).await;
    accept_group_invite_retrying_busy(&runtime, &bob, &group)
        .await
        .unwrap();
    assert_eq!(
        runtime
            .group_app_component(&alice, &group, COMPONENT)
            .await
            .unwrap(),
        None
    );

    let epoch = runtime.group_mls_state(&alice, &group).await.unwrap().epoch;
    // Protocol space: an assigned id, the withdrawn multi-device-join id
    // (marmot#427), 0x800d, and an id the registry never assigned. All are
    // below the application range and none of them reaches an MLS commit.
    for protocol_id in [0x8003, 0x800a, 0x800d, 0xefff] {
        let reserved = runtime
            .update_app_component(&alice, &group, protocol_id, vec![])
            .await
            .unwrap_err();
        assert!(
            matches!(reserved, AppError::InvalidAppComponent(_)),
            "{protocol_id:#06x} must be refused"
        );
    }
    let oversized = runtime
        .update_app_component(
            &alice,
            &group,
            COMPONENT,
            vec![0u8; cgka_traits::app_components::APP_COMPONENT_DATA_MAX_LEN + 1],
        )
        .await
        .unwrap_err();
    assert!(matches!(oversized, AppError::InvalidAppComponent(_)));
    let forbidden = runtime
        .update_app_component(&bob, &group, COMPONENT, vec![1, 1])
        .await
        .unwrap_err();
    assert!(matches!(
        forbidden.as_engine_error(),
        Some(cgka_traits::EngineError::NotGroupAdmin { .. })
    ));
    assert_eq!(
        runtime.group_mls_state(&alice, &group).await.unwrap().epoch,
        epoch
    );

    runtime
        .update_app_component(&alice, &group, COMPONENT, vec![1, 1])
        .await
        .unwrap();
    wait_app_component(&runtime, &bob, &group, &[1, 1]).await;
    // A group event lets a client invalidate its local view without chat traffic.
    wait_for_event(&mut events, |event| matches!(event,
        MarmotAppEvent::GroupEvent(event) if event.account_id_hex == bob && matches!(
            &event.event, cgka_traits::engine::GroupEvent::EpochChanged { group_id, .. } if group_id == &group
        )
    )).await;

    invite_member(&runtime, &alice, &group, &carol).await;
    wait_for_group_join(&mut events, &carol, &group).await;
    accept_group_invite_retrying_busy(&runtime, &carol, &group)
        .await
        .unwrap();
    wait_app_component(&runtime, &carol, &group, &[1, 1]).await;

    runtime.promote_admin(&alice, &group, &bob).await.unwrap();
    wait_component_epoch(&runtime, &alice, &bob, &group).await;
    runtime
        .update_app_component(&bob, &group, COMPONENT, vec![1, 0])
        .await
        .unwrap();
    wait_app_component(&runtime, &alice, &group, &[1, 0]).await;
    runtime.demote_admin(&alice, &group, &bob).await.unwrap();
    wait_component_epoch(&runtime, &alice, &bob, &group).await;
    let forbidden = runtime
        .update_app_component(&bob, &group, COMPONENT, vec![1, 1])
        .await
        .unwrap_err();
    assert!(matches!(
        forbidden.as_engine_error(),
        Some(cgka_traits::EngineError::NotGroupAdmin { .. })
    ));

    // Keep live relay processing from expiring the fixture before the explicit
    // sweep. The supplied clock below advances a full day to test deletion.
    runtime
        .update_message_retention(&alice, &group, 3_600)
        .await
        .unwrap();
    runtime
        .send_message(&alice, &group, b"expires".to_vec())
        .await
        .unwrap();
    let later = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 86_400_000;
    // The sweep reports nothing until alice's own retention row is projected,
    // and defers while any received row is still unread, so mark the group read
    // and retry until it actually prunes.
    let group_hex = hex::encode(group.as_slice());
    timeout(Duration::from_secs(15), async {
        loop {
            let newest = runtime
                .timeline_messages_with_query(
                    &alice,
                    TimelineMessageQuery {
                        group_id_hex: Some(group_hex.clone()),
                        ..TimelineMessageQuery::default()
                    },
                )
                .unwrap()
                .messages
                .into_iter()
                .max_by_key(|message| message.timeline_at);
            if let Some(newest) = newest {
                runtime
                    .mark_timeline_message_read(&alice, &group_hex, &newest.message_id_hex)
                    .unwrap();
            }
            let sweep = runtime
                .sweep_expired_retention(&alice, later)
                .await
                .unwrap();
            if sweep
                .groups
                .iter()
                .any(|outcome| outcome.pruned_messages > 0)
            {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("retention sweep must prune the expired message");
    wait_app_component(&runtime, &alice, &group, &[1, 0]).await;
    runtime
        .update_app_component(&alice, &group, COMPONENT, vec![])
        .await
        .unwrap();
    wait_app_component(&runtime, &carol, &group, &[]).await;

    runtime.shutdown_and_close().await.unwrap();
    drop(runtime);
    drop(app);
    let reopened = MarmotApp::with_relay_and_config(
        dir.path(),
        url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(reopened);
    runtime.reconcile_accounts().await.unwrap();
    for account in [&alice, &bob, &carol] {
        wait_app_component(&runtime, account, &group, &[]).await;
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_custom_events_roundtrip_and_filter_by_kind() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut events) = create_joined_group(&runtime, "custom events", &alice, &bob).await;
    let alice_id = alice.account.account_id_hex;
    let bob_id = bob.account.account_id_hex;
    let bob_label = bob.account.label;
    accept_group_invite_retrying_busy(&runtime, &bob_id, &group_id)
        .await
        .unwrap();
    let group_id_hex = hex::encode(group_id.as_slice());

    // A kind MDK owns must be rejected before anything is committed.
    let rejected = runtime
        .send_custom_event(
            &alice_id,
            &group_id,
            MARMOT_APP_EVENT_KIND_CHAT,
            Vec::new(),
            "forged".to_owned(),
        )
        .await
        .unwrap_err();
    assert!(matches!(rejected, AppError::InvalidAppMessagePayload(_)));

    let summary = runtime
        .send_custom_event(
            &alice_id,
            &group_id,
            30078,
            vec![vec!["d".to_owned(), "game-1".to_owned()]],
            "{\"move\":\"e4\"}".to_owned(),
        )
        .await
        .unwrap();
    assert!(summary.published >= 1);

    // Bob receives the custom event live.
    wait_for_event(&mut events, |event| {
        matches!(
            event,
            MarmotAppEvent::MessageReceived(message)
                if message.account_id_hex == bob_id
                    && message.message.group_id == group_id
                    && message.message.kind == 30078
        )
    })
    .await;

    // It materializes in bob's timeline as a standalone row with its tags and
    // content intact...
    let bob_timeline = app
        .timeline_messages_with_query(
            &bob_label,
            TimelineMessageQuery {
                group_id_hex: Some(group_id_hex.clone()),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap()
        .messages;
    let custom = bob_timeline
        .iter()
        .find(|message| message.kind == 30078)
        .expect("custom event projected to the timeline");
    assert_eq!(custom.plaintext, "{\"move\":\"e4\"}");
    assert_eq!(tag_value(&custom.tags, "d"), Some("game-1"));

    // ...and the kinds filter fetches it from the raw app-event store.
    let filtered = app
        .messages_with_query(
            &bob_label,
            AppMessageQuery {
                group_id_hex: Some(group_id_hex.clone()),
                kinds: Some(vec![30078]),
                limit: None,
            },
        )
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].plaintext, "{\"move\":\"e4\"}");

    // A kind filter that excludes it returns no custom rows.
    let chat_only = app
        .messages_with_query(
            &bob_label,
            AppMessageQuery {
                group_id_hex: Some(group_id_hex),
                kinds: Some(vec![MARMOT_APP_EVENT_KIND_CHAT]),
                limit: None,
            },
        )
        .unwrap();
    assert!(
        chat_only
            .iter()
            .all(|message| message.kind == MARMOT_APP_EVENT_KIND_CHAT)
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tagged_poll_sticker_peer() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, gate, app, url) = durable_send_relay(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (alice, bob) = (alice.account, bob.account);
    let a = &alice.account_id_hex;
    let b = &bob.account_id_hex;
    let mut events = runtime.subscribe();
    let group = runtime
        .create_group(a, "tagged context", std::slice::from_ref(b), None)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    wait_for_event(&mut events, |event| {
        matches!(event, MarmotAppEvent::GroupJoined { account_id_hex, group_id, .. }
            if account_id_hex == b && group_id == &group)
    })
    .await;
    accept_group_invite_retrying_busy(&runtime, b, &group)
        .await
        .unwrap();
    let group_hex = hex::encode(group.as_slice());
    let mut bob_timeline = runtime
        .subscribe_timeline_messages(
            b,
            TimelineMessageQuery {
                group_id_hex: Some(group_hex.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let root = runtime
        .send_message(a, &group, b"Choose a drink".to_vec())
        .await
        .unwrap();
    let root_id = &root.message_ids[0];
    let tags = vec![
        vec!["e".into(), root_id.clone()],
        vec!["E".into(), root_id.clone(), String::new(), a.clone()],
        vec!["K".into(), "9".into()],
        vec!["P".into(), a.clone()],
        vec!["effect".into(), "party".into()],
    ];
    let sent = runtime
        .create_tagged_poll(
            a,
            &group,
            "Drink?".into(),
            vec!["Tea".into(), "Coffee".into()],
            cgka_traits::PollType::MultipleChoice,
            None,
            tags.clone(),
        )
        .await
        .unwrap();
    let poll_id = &sent.message_ids[0];
    wait_for_timeline_update(&mut bob_timeline, |update| {
        matches!(update, marmot_app::RuntimeTimelineMessageUpdate::Projection(projection)
            if projection.update.timeline_messages.iter().any(|row| row.message_id_hex == *poll_id && row.poll.is_some()))
    }).await;
    let peer = runtime
        .timeline_message(b, &group_hex, poll_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        peer.reply_to_message_id_hex.as_deref(),
        Some(root_id.as_str())
    );
    assert_eq!(
        peer.reply_preview.as_ref().unwrap().plaintext,
        "Choose a drink"
    );
    for tag in &tags {
        assert!(peer.tags.contains(tag));
    }
    let poll = peer.poll.unwrap();
    assert_eq!(poll.question, "Drink?");
    assert_eq!(poll.poll_type, cgka_traits::PollType::MultipleChoice);
    assert_eq!(
        poll.options
            .iter()
            .map(|option| option.label.as_str())
            .collect::<Vec<_>>(),
        ["Tea", "Coffee"]
    );
    let mut alice_timeline = runtime
        .subscribe_timeline_messages(
            a,
            TimelineMessageQuery {
                group_id_hex: Some(group_hex.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    runtime
        .cast_poll_vote(a, &group, poll_id.clone(), vec!["0".into()])
        .await
        .unwrap();
    wait_for_timeline_update(&mut bob_timeline, |update| {
        matches!(update, marmot_app::RuntimeTimelineMessageUpdate::Projection(projection)
            if projection.update.timeline_messages.iter().any(|row|
                row.message_id_hex == *poll_id && row.poll.as_ref().is_some_and(|poll|
                    poll.participants == 1 && poll.options[0].votes == 1)))
    })
    .await;
    for (selection, participants, counts) in [
        (&["0", "1"][..], 2, [2, 1]),
        (&["1"][..], 2, [1, 1]),
        (&[][..], 1, [1, 0]),
        (&["1"][..], 2, [1, 1]),
    ] {
        if selection.is_empty() {
            runtime
                .withdraw_poll_vote(b, &group, poll_id.clone())
                .await
                .unwrap();
        } else {
            runtime
                .cast_poll_vote(
                    b,
                    &group,
                    poll_id.clone(),
                    selection.iter().map(|id| (*id).to_owned()).collect(),
                )
                .await
                .unwrap();
        }

        let matches_tally = |poll: &cgka_traits::PollProjection| {
            poll.participants == participants
                && [poll.options[0].votes, poll.options[1].votes] == counts
        };
        wait_for_timeline_update(&mut alice_timeline, |update| {
            matches!(update, marmot_app::RuntimeTimelineMessageUpdate::Projection(projection)
                if projection.update.timeline_messages.iter().any(|row|
                    row.message_id_hex == *poll_id && row.poll.as_ref().is_some_and(matches_tally)))
        })
        .await;
        for (account, local_selection) in [(a, &["0"][..]), (b, selection)] {
            let voted = runtime
                .timeline_message(account, &group_hex, poll_id)
                .unwrap()
                .unwrap()
                .poll
                .unwrap();
            assert!(matches_tally(&voted));
            assert_eq!(voted.local_selection, local_selection);
            if selection.is_empty() {
                let votes = runtime
                    .poll_votes(account, &group_hex, poll_id, None, 100)
                    .unwrap()
                    .votes;
                assert_eq!(votes.len(), 1);
                assert_eq!(&votes[0].voter, a);
            }
        }
    }

    // Fetch a signed pack through the public path so sticker authorization is real.
    let author = Keys::generate();
    let coordinate = format!("30031:{}:context", author.public_key().to_hex());
    let hash = "11".repeat(32);
    let pack_tags = sticker_pack::pack_tags("context", "Context", "wave");
    let signed = EventBuilder::new(Kind::Custom(30031), "")
        .tags(pack_tags)
        .finalize(&author)
        .unwrap();
    let relay_client = NostrSdkRelayClient::new(NostrSdkClient::builder().build());
    relay_client
        .publish_event(
            &[endpoint(&url)],
            &NostrTransportEvent::from_nostr_event(&signed).unwrap(),
            1,
        )
        .await
        .unwrap();
    app.fetch_sticker_pack(a, &coordinate).await.unwrap();
    let sticker = marmot_app::AppStickerRef {
        pack_coordinate: coordinate,
        shortcode: "wave".into(),
        plaintext_sha256: hash,
    };
    let unauthorized_token = "unauthorized-sticker-token";
    assert!(matches!(
        runtime
            .submit_tagged_sticker(
                a,
                &group,
                marmot_app::AppStickerRef {
                    plaintext_sha256: "22".repeat(32),
                    ..sticker.clone()
                },
                tags.clone(),
                unauthorized_token.into(),
            )
            .await,
        Err(AppError::StickerNotFound)
    ));
    assert!(
        runtime
            .local_send_status(a, &group, unauthorized_token)
            .unwrap()
            .is_none()
    );

    let token = "durable-sticker-token";
    gate.arm(1);
    runtime
        .submit_text(a, &group, "hold the send worker".into(), "blocker".into())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), gate.wait_for_blocked(1))
        .await
        .unwrap();
    let sent = timeout(
        Duration::from_secs(5),
        runtime.submit_tagged_sticker(a, &group, sticker.clone(), tags.clone(), token.into()),
    )
    .await
    .expect("sticker admission waited for relay publication")
    .unwrap();
    assert_eq!(sent.client_token, token);
    assert_eq!(
        runtime.local_send_status(a, &group, token).unwrap(),
        Some(marmot_app::LocalSendStatus::Queued {
            message_id_hex: sent.message_id_hex.clone()
        })
    );
    let sticker_id = &sent.message_id_hex;
    assert!(
        runtime
            .timeline_message(b, &group_hex, sticker_id)
            .unwrap()
            .is_none()
    );
    let poll_token = "durable-poll-token";
    let submit_poll = async |runtime: &MarmotAppRuntime| {
        runtime
            .submit_tagged_poll(
                a,
                &group,
                "Snack?".into(),
                vec!["Cake".into(), "Fruit".into()],
                cgka_traits::PollType::SingleChoice,
                None,
                tags.clone(),
                poll_token.into(),
            )
            .await
            .unwrap()
    };
    let sent_poll = timeout(Duration::from_secs(5), submit_poll(&runtime))
        .await
        .expect("poll admission waited for relay publication");
    let pending = runtime
        .timeline_message(a, &group_hex, &sent_poll.message_id_hex)
        .unwrap()
        .unwrap();
    assert_eq!(pending.client_token.as_deref(), Some(poll_token));
    assert_eq!(pending.poll.unwrap().question, "Snack?");
    drop(bob_timeline);
    runtime.shutdown_and_close().await.unwrap();
    gate.release();

    let reopened = durable_send_app(&dir, url);
    let pack = reopened
        .sticker_pack(a, &sticker.pack_coordinate)
        .unwrap()
        .unwrap();
    assert_eq!(pack.event_id_hex, signed.id.to_hex());
    let restored = pack.stickers[0].reference();
    assert_eq!(restored, sticker);
    let runtime = MarmotAppRuntime::new(reopened);
    let mut events = runtime.subscribe();
    assert_eq!(
        runtime.local_send_status(a, &group, token).unwrap(),
        Some(marmot_app::LocalSendStatus::Queued {
            message_id_hex: sent.message_id_hex.clone()
        })
    );
    assert_eq!(
        runtime.local_send_status(a, &group, poll_token).unwrap(),
        Some(marmot_app::LocalSendStatus::Queued {
            message_id_hex: sent_poll.message_id_hex.clone()
        })
    );
    runtime.start().await.unwrap();
    let replay = runtime
        .submit_tagged_sticker(a, &group, sticker.clone(), tags.clone(), token.into())
        .await
        .unwrap();
    assert_eq!(replay, sent);
    assert_eq!(submit_poll(&runtime).await, sent_poll);
    // The peer may receive the backlog in any order.
    let mut undelivered = vec![sticker_id, &sent_poll.message_id_hex];
    wait_for_event(&mut events, |event| {
        if let MarmotAppEvent::MessageReceived(m) = event
            && &m.account_id_hex == b
        {
            undelivered.retain(|id| **id != m.message.message_id_hex);
        }
        undelivered.is_empty()
    })
    .await;
    let peer = runtime
        .timeline_message(b, &group_hex, &sent_poll.message_id_hex)
        .unwrap()
        .unwrap();
    for tag in &tags {
        assert!(peer.tags.contains(tag));
    }
    assert_eq!(peer.poll.unwrap().question, "Snack?");
    assert_sender_only_token(&runtime, a, b, &group_hex, &sent_poll);
    let peer = runtime
        .timeline_message(b, &group_hex, sticker_id)
        .unwrap()
        .unwrap();
    for tag in &tags {
        assert!(peer.tags.contains(tag));
    }
    assert_eq!(
        peer.reply_to_message_id_hex.as_deref(),
        Some(root_id.as_str())
    );
    assert_eq!(peer.reply_preview.unwrap().plaintext, "Choose a drink");
    assert_eq!(
        marmot_app::sticker_ref_from_tags(peer.kind, &peer.tags),
        Some(sticker.clone())
    );
    assert_durable_send_conflict(
        runtime
            .submit_tagged_sticker(a, &group, sticker.clone(), vec![], token.into())
            .await
            .unwrap_err(),
    );
    assert_durable_send_conflict(
        runtime
            .submit_tagged_sticker(
                a,
                &group,
                marmot_app::AppStickerRef {
                    plaintext_sha256: "22".repeat(32),
                    ..sticker
                },
                tags,
                token.into(),
            )
            .await
            .unwrap_err(),
    );
    assert_sender_only_token(&runtime, a, b, &group_hex, &sent);
    let fresh = runtime
        .submit_tagged_sticker(a, &group, restored, vec![], "reopened-sticker".into())
        .await
        .unwrap();
    wait_for_event(&mut events, |event| {
        matches!(event, MarmotAppEvent::MessageReceived(m)
            if &m.account_id_hex == b && m.message.message_id_hex == fresh.message_id_hex)
    })
    .await;
    let received = runtime
        .timeline_message(b, &group_hex, &fresh.message_id_hex)
        .unwrap()
        .unwrap();
    assert_eq!(
        marmot_app::sticker_ref_from_tags(received.kind, &received.tags),
        Some(pack.stickers[0].reference())
    );
    runtime.shutdown_and_close().await.unwrap();
}

async fn durable_send_relay(
    dir: &tempfile::TempDir,
) -> (TestRelay, BlockNextEvents, MarmotApp, String) {
    durable_send_relay_with(dir, |config| config).await
}

async fn durable_send_relay_with(
    dir: &tempfile::TempDir,
    configure: impl FnOnce(MarmotAppConfig) -> MarmotAppConfig,
) -> (TestRelay, BlockNextEvents, MarmotApp, String) {
    storage_sqlite::relax_storage_for_test_process();
    let gate = BlockNextEvents::new(Kind::MlsGroupMessage);
    let (relay, url) = limited_relay::relay_publishing_with(
        app_relay_builder().write_policy(gate.clone()),
        Some(500),
    )
    .await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        configure(
            MarmotAppConfig::default()
                .with_allow_loopback_relay_endpoints(true)
                .with_allow_loopback_blob_endpoints(true),
        ),
    );
    (relay, gate, app, url)
}

fn durable_send_app(dir: &tempfile::TempDir, url: String) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir.path(),
        url,
        MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_allow_loopback_blob_endpoints(true),
    )
}

fn assert_durable_send_conflict(error: AppError) {
    assert!(
        matches!(&error, AppError::InvalidAppMessagePayload(detail) if detail.contains("another submission")),
        "unexpected replay error: {error:?}"
    );
}

fn assert_sender_only_token(
    runtime: &MarmotAppRuntime,
    sender: &str,
    peer: &str,
    group: &str,
    send: &marmot_app::LocalSendAcceptance,
) {
    let rows = runtime
        .timeline_messages_with_query(
            sender,
            TimelineMessageQuery {
                group_id_hex: Some(group.into()),
                ..Default::default()
            },
        )
        .unwrap()
        .messages;
    let sent = rows
        .iter()
        .find(|row| row.message_id_hex == send.message_id_hex)
        .expect("accepted message is in the sender's timeline");
    assert_eq!(
        sent.client_token.as_deref(),
        Some(send.client_token.as_str())
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row.kind == sent.kind
                && row.plaintext == sent.plaintext
                && row.tags == sent.tags)
            .count(),
        1,
        "replay must not add a second copy"
    );
    let peer = runtime
        .timeline_message(peer, group, &send.message_id_hex)
        .unwrap()
        .unwrap();
    assert!(peer.client_token.is_none());
    assert!(!peer.plaintext.contains(&send.client_token));
    assert!(
        !peer
            .tags
            .iter()
            .flatten()
            .any(|field| field.contains(&send.client_token))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_delete_group_local_removes_projection_without_publishing_leave() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let alice_id = alice.account.account_id_hex.clone();
    let bob_id = bob.account.account_id_hex.clone();
    let bob_label = bob.account.label.clone();
    let mut events = runtime.subscribe();
    // Bob's current KeyPackages, one per suite, and whether a replacement
    // of one is still pending. The first invite consumes the one in the
    // group's suite, `0x0020` on the shipped default (#3973).
    let bob_key_packages = || {
        let inventory = runtime.local_account_key_packages(&bob_id).unwrap();
        let current = inventory
            .iter()
            .filter(|entry| entry.local_state == AccountKeyPackageLocalState::Current)
            .map(|entry| entry.record.key_package_ref_hex.clone())
            .collect::<std::collections::BTreeSet<_>>();
        let pending = inventory
            .iter()
            .any(|entry| entry.local_state == AccountKeyPackageLocalState::PendingReplacement);
        (current, pending)
    };
    let (first_key_packages, _) = bob_key_packages();

    let group_id = create_pair_group(&runtime, "local delete", &alice, &bob).await;
    wait_for_group_join(&mut events, &bob_id, &group_id).await;
    accept_group_invite_retrying_busy(&runtime, &bob_id, &group_id)
        .await
        .unwrap();
    // Publish Bob's replacement for the KeyPackage the first invite consumed
    // before inviting him again. Otherwise Alice's lookup can read the
    // consumed package, then journal the replacement before selecting, which
    // fences the package it read and reports Bob `Incomplete`.
    runtime.rotate_key_package(&bob_id).await.unwrap();
    let (replaced, pending) = bob_key_packages();
    assert!(!pending);
    assert_eq!(replaced.len(), first_key_packages.len());
    assert_ne!(replaced, first_key_packages);

    let second_group_id = create_pair_group(&runtime, "second local delete", &alice, &bob).await;
    wait_for_group_join(&mut events, &bob_id, &second_group_id).await;
    accept_group_invite_retrying_busy(&runtime, &bob_id, &second_group_id)
        .await
        .unwrap();
    let group_id_hex = hex::encode(group_id.as_slice());
    let second_group_id_hex = hex::encode(second_group_id.as_slice());
    let mut bob_chats = runtime.subscribe_chats(&bob_id, false).await.unwrap();
    assert!(
        bob_chats
            .snapshot
            .iter()
            .any(|group| group.group_id_hex == group_id_hex)
    );
    assert!(
        bob_chats
            .snapshot
            .iter()
            .any(|group| group.group_id_hex == second_group_id_hex)
    );

    send_and_receive(
        &runtime,
        &mut events,
        &alice_id,
        &bob_id,
        &group_id,
        "local rows must be wiped",
    )
    .await;

    runtime
        .initialize_chat_read_state(&bob_id, &group_id_hex)
        .unwrap();
    assert!(app.group(&bob_label, &group_id_hex).unwrap().is_some());
    assert!(
        !app.messages_with_query(
            &bob_label,
            AppMessageQuery {
                group_id_hex: Some(group_id_hex.clone()),
                kinds: None,
                limit: None,
            },
        )
        .unwrap()
        .is_empty(),
        "fixture must contain group-scoped app events before the wipe"
    );
    assert!(
        !app.timeline_messages_with_query(
            &bob_label,
            TimelineMessageQuery {
                group_id_hex: Some(group_id_hex.clone()),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap()
        .messages
        .is_empty(),
        "fixture must contain materialized timeline rows before the wipe"
    );

    assert!(
        runtime
            .delete_group_local(&bob_id, &group_id)
            .await
            .unwrap()
    );
    let deleted_chat = wait_for_chat_update(&mut bob_chats, |group| {
        group.group_id_hex == group_id_hex && group.archived
    })
    .await;
    assert!(deleted_chat.archived);
    assert!(
        runtime
            .delete_group_local(&bob_id, &second_group_id)
            .await
            .unwrap()
    );
    let second_deleted_chat = wait_for_chat_update(&mut bob_chats, |group| {
        group.group_id_hex == second_group_id_hex && group.archived
    })
    .await;
    assert!(second_deleted_chat.archived);

    assert!(app.group(&bob_label, &group_id_hex).unwrap().is_none());
    assert!(
        app.group(&bob_label, &second_group_id_hex)
            .unwrap()
            .is_none()
    );
    assert!(
        app.visible_groups(&bob_label)
            .unwrap()
            .iter()
            .all(|group| group.group_id_hex != group_id_hex)
    );
    assert!(
        app.messages_with_query(
            &bob_label,
            AppMessageQuery {
                group_id_hex: Some(group_id_hex.clone()),
                kinds: None,
                limit: None,
            },
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        app.timeline_messages_with_query(
            &bob_label,
            TimelineMessageQuery {
                group_id_hex: Some(group_id_hex.clone()),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap()
        .messages
        .is_empty()
    );

    // Foreground/process recreation must not mistake the deliberately absent
    // projection for an engine/projection tear. Awaiting catch-up also replays
    // the relay's historical group delivery and proves that replay is inert.
    runtime.restart_account(&bob_id).await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    assert!(
        app.group(&bob_label, &group_id_hex).unwrap().is_none(),
        "restart reconciliation must preserve the local deletion"
    );
    assert!(
        app.group(&bob_label, &second_group_id_hex)
            .unwrap()
            .is_none(),
        "restart reconciliation must preserve every deleted group"
    );
    runtime
        .publish_key_package(&alice_id)
        .await
        .expect("retiring Bob's signer must not disrupt Alice's transport");

    // A full routing rebuild for unrelated account activity must preserve the
    // hidden live routes that can receive a future resurrection message.
    runtime.publish_key_package(&bob_id).await.unwrap();

    // Authenticated MLS state changes are not chat activity and must not make
    // the local projection visible again. The following fresh chat also proves
    // that suppressing this event did not discard the hidden transport route.
    runtime
        .update_group_profile(
            &alice_id,
            &group_id,
            Some("renamed while locally deleted".to_owned()),
            None,
        )
        .await
        .unwrap();
    assert!(
        app.group(&bob_label, &group_id_hex).unwrap().is_none(),
        "non-chat group updates must preserve the local deletion"
    );

    // A causally newer chat message is the explicit resurrection edge. It may
    // arrive in the same wall-clock second because the frontier is the engine's
    // durable ingress order, not a sender-controlled timestamp.
    send_and_receive(
        &runtime,
        &mut events,
        &alice_id,
        &bob_id,
        &group_id,
        "fresh activity restores the projection",
    )
    .await;
    assert!(
        app.group(&bob_label, &group_id_hex).unwrap().is_some(),
        "causally newer group activity must restore the app projection"
    );
    assert!(
        app.group(&bob_label, &second_group_id_hex)
            .unwrap()
            .is_none(),
        "fresh activity in one group must not clear another group's frontier"
    );

    let alice_members = runtime.group_members(&alice_id, &group_id).await.unwrap();
    assert!(
        alice_members
            .iter()
            .any(|member| member.member_id_hex == bob_id),
        "local delete must not publish an MLS leave visible to other members"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(marmot_app_feature = "test-policy-overrides")]
async fn app_runtime_serves_member_reads_during_scheduled_convergence() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (_relay, url) = mock_relay().await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_dev_settlement_quiescence_ms(100),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, _events) = create_joined_group(&runtime, "scheduled reads", &alice, &bob).await;
    let alice_id = alice.account.account_id_hex;
    let bob_id = bob.account.account_id_hex;
    runtime.catch_up_accounts().await.unwrap();
    let group_id_hex = hex::encode(group_id.as_slice());
    let mut group_state = runtime
        .subscribe_group_state(&bob_id, &group_id_hex)
        .await
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_scheduled_convergence_barrier(barrier.clone());

    // A real inbound commit arms the scheduled pass. Its work cannot finish
    // until every public read below has completed; no sleep creates the window.
    let rename = runtime.update_group_profile(
        &alice_id,
        &group_id,
        Some("recovered profile".to_owned()),
        None,
    );
    let read_during_recovery = async {
        timeout(Duration::from_secs(10), barrier.wait())
            .await
            .expect("inbound commit must reach scheduled convergence");
        for account_id in [&alice_id, &bob_id] {
            let members = timeout(
                Duration::from_secs(2),
                runtime.group_members(account_id, &group_id),
            )
            .await
            .expect("member reads must not wait for scheduled recovery")
            .unwrap();
            let mut member_ids = members
                .into_iter()
                .map(|member| member.member_id_hex)
                .collect::<Vec<_>>();
            member_ids.sort();
            let mut expected = vec![alice_id.clone(), bob_id.clone()];
            expected.sort();
            assert_eq!(member_ids, expected);
            let roster = timeout(
                Duration::from_secs(2),
                runtime.group_roster(account_id, &group_id),
            )
            .await
            .expect("roster reads must not wait for scheduled recovery")
            .unwrap();
            assert_eq!(roster.roster_revision, roster.epoch.saturating_mul(4));
            assert_eq!(roster.self_membership, SelfMembership::Member);
            assert_eq!(roster.members.len(), 2);
        }
        timeout(Duration::from_secs(2), barrier.wait())
            .await
            .expect("scheduled recovery must remain held throughout the reads");
    };
    let (renamed, ()) = tokio::join!(rename, read_during_recovery);
    renamed.unwrap();
    wait_for_group_state_update(&mut group_state, |group| {
        group.profile.name == "recovered profile"
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(marmot_app_feature = "test-policy-overrides")]
async fn app_runtime_serves_member_reads_before_initial_catch_up_completes() {
    // Regression: the account worker must answer read commands as soon as the
    // session is hydrated, WITHOUT blocking on the initial relay catch-up. On
    // iOS the runtime is rebuilt on every foreground resume, so each resume
    // re-runs worker startup; routing the conversation's `Members` read through
    // the catch-up made the first conversation opened take seconds.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    // Establish a real group over the relay before restarting Bob's worker.
    let (group_id, _events) = create_joined_group(&runtime, "fast reads", &alice, &bob).await;
    let alice_id = alice.account.account_id_hex;
    let bob_id = bob.account.account_id_hex;

    // Finish the existing workers' startup before arming the one-shot gate.
    // A global sync counter includes Alice and detached post-create work, and
    // a relay drain duration does not establish ordering across task polls.
    runtime.catch_up_accounts().await.unwrap();
    let startup_sync_barrier = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(startup_sync_barrier.clone());

    // Foreground-resume analog: Bob must become command-ready while his
    // initial sync is unable to finish, regardless of scheduler timing.
    timeout(Duration::from_secs(5), runtime.restart_account(&bob_id))
        .await
        .expect("restart must not wait for initial catch-up")
        .unwrap();
    timeout(Duration::from_secs(5), startup_sync_barrier.wait())
        .await
        .expect("restarted worker must reach initial sync");

    // The bounded chat-list companion read answers from the read state
    // published before the detached catch-up, so batching does not
    // reintroduce a readiness wait.
    let member_ids_page = timeout(
        Duration::from_secs(2),
        runtime.group_member_ids_page(&bob_id, std::slice::from_ref(&group_id)),
    )
    .await
    .expect("member-id page must not block on the initial catch-up")
    .unwrap();
    assert_eq!(member_ids_page.len(), 1);
    assert!(member_ids_page[0].member_ids_hex.contains(&alice_id));
    assert!(member_ids_page[0].member_ids_hex.contains(&bob_id));
    assert!(
        member_ids_page[0].admin_ids_hex.contains(&alice_id),
        "creator admin identifier must be present on the bounded page"
    );
    assert!(
        !member_ids_page[0].admin_ids_hex.contains(&bob_id),
        "invited member must not be reported as an admin"
    );
    // The combined roster read must also answer from that post-hydration
    // version while the startup sync is held behind the barrier.
    let roster = timeout(
        Duration::from_secs(2),
        runtime.group_roster(&bob_id, &group_id),
    )
    .await
    .expect("roster read must not block on the initial catch-up")
    .unwrap();
    assert_eq!(roster.roster_revision, roster.epoch.saturating_mul(4));
    assert_eq!(roster.self_membership, SelfMembership::Member);
    let roster_member_ids = roster
        .members
        .into_iter()
        .map(|member| member.member_id_hex)
        .collect::<std::collections::HashSet<_>>();
    assert!(
        roster_member_ids.contains(&alice_id) && roster_member_ids.contains(&bob_id),
        "the published roster read must report the full roster",
    );

    // The existing member-only read remains command-ready as well.
    let members = timeout(
        Duration::from_secs(2),
        runtime.group_members(&bob_id, &group_id),
    )
    .await
    .expect("member read must not block on the initial catch-up")
    .unwrap();
    let member_ids = members
        .into_iter()
        .map(|member| member.member_id_hex)
        .collect::<std::collections::HashSet<_>>();
    assert!(
        member_ids.contains(&alice_id) && member_ids.contains(&bob_id),
        "the published member read must report the full roster",
    );

    // Release Bob's initial sync and await the real catch-up result so the
    // test also proves this work is not dropped.
    timeout(Duration::from_secs(5), startup_sync_barrier.wait())
        .await
        .expect("initial sync must remain at the release barrier during reads");
    timeout(Duration::from_secs(5), runtime.catch_up_accounts())
        .await
        .expect("background catch-up must complete after release")
        .unwrap();

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_conversation_snapshot_is_internally_consistent_around_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);
    let endpoint = endpoint(&url);
    let alice = runtime
        .create_identity(AccountSetupRequest {
            default_relays: vec![endpoint.clone()],
            bootstrap_relays: vec![endpoint],
            publish_initial_key_package: true,
            ..AccountSetupRequest::default()
        })
        .await
        .unwrap();
    let alice_id = alice.account.account_id_hex;
    let group_id = create_runtime_group(&runtime, &alice_id, "before snapshot", &[]).await;

    let before = runtime
        .group_conversation_snapshot(&alice_id, &group_id)
        .await
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mutation_runtime = runtime.clone();
    let mutation_account = alice_id.clone();
    let mutation_group = group_id.clone();
    let mutation_barrier = barrier.clone();
    let mutation = tokio::spawn(async move {
        mutation_barrier.wait().await;
        mutation_runtime
            .update_group_profile(
                &mutation_account,
                &mutation_group,
                Some("after snapshot".to_owned()),
                None,
            )
            .await
    });
    let read_runtime = runtime.clone();
    let read_account = alice_id.clone();
    let read_group = group_id.clone();
    let read = tokio::spawn(async move {
        barrier.wait().await;
        read_runtime
            .group_conversation_snapshot(&read_account, &read_group)
            .await
    });

    let concurrent = read.await.unwrap().unwrap();
    mutation.await.unwrap().unwrap();
    let after = runtime
        .group_conversation_snapshot(&alice_id, &group_id)
        .await
        .unwrap();

    let observed = (
        concurrent.group.profile.name.as_str(),
        concurrent.mls_state.epoch,
    );
    let before_pair = (before.group.profile.name.as_str(), before.mls_state.epoch);
    let after_pair = (after.group.profile.name.as_str(), after.mls_state.epoch);
    assert_eq!(before_pair.0, "before snapshot");
    assert_eq!(after_pair.0, "after snapshot");
    assert!(after_pair.1 > before_pair.1);
    for snapshot in [&before, &concurrent, &after] {
        assert_eq!(
            snapshot.group.admin_policy.admins.as_slice(),
            std::slice::from_ref(&alice_id)
        );
        assert_eq!(snapshot.members.len(), 1);
        assert_eq!(snapshot.members[0].member_id_hex, alice_id);
    }
    assert!(
        observed == before_pair || observed == after_pair,
        "snapshot must be wholly before or wholly after the concurrent commit: observed {observed:?}, before {before_pair:?}, after {after_pair:?}"
    );
    assert_eq!(
        concurrent.members.len(),
        concurrent.mls_state.member_count,
        "member rows and MLS member count must share one frontier"
    );
    assert!(concurrent.group.admin_policy.admins.iter().all(|admin| {
        concurrent
            .members
            .iter()
            .any(|member| &member.member_id_hex == admin)
    }));

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_roster_reports_left_after_local_leave_without_worker_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, _events) = create_joined_group(&runtime, "roster leave", &alice, &bob).await;
    let bob_id = bob.account.account_id_hex;

    let revision_before_leave = runtime
        .group_roster(&bob_id, &group_id)
        .await
        .unwrap()
        .roster_revision;

    runtime.leave_group(&bob_id, &group_id).await.unwrap();

    let roster = runtime.group_roster(&bob_id, &group_id).await.unwrap();
    assert_eq!(
        roster.self_membership,
        SelfMembership::Left,
        "groupRoster must read storage-owned self_membership without restarting the worker"
    );
    assert_ne!(
        roster.roster_revision, revision_before_leave,
        "caller membership changes must invalidate the roster revision"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_roster_reports_removed_after_admin_eviction_without_worker_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut events) =
        create_joined_group(&runtime, "roster eviction", &alice, &bob).await;
    let alice_id = alice.account.account_id_hex;
    let bob_id = bob.account.account_id_hex;

    let revision_before_eviction = runtime
        .group_roster(&bob_id, &group_id)
        .await
        .unwrap()
        .roster_revision;

    runtime
        .remove_members(&alice_id, &group_id, std::slice::from_ref(&bob_id))
        .await
        .unwrap();
    wait_for_event(&mut events, |event| {
        matches!(
            event,
            MarmotAppEvent::GroupEvent(group_event)
                if group_event.account_id_hex == bob_id
                    && matches!(
                        &group_event.event,
                        cgka_traits::engine::GroupEvent::GroupStateChanged {
                            group_id: changed_group,
                            change:
                                cgka_traits::engine::GroupStateChange::MemberRemoved { member },
                            ..
                        } if changed_group == &group_id
                            && hex::encode(member.as_slice()) == bob_id
                    )
        )
    })
    .await;

    let roster = runtime.group_roster(&bob_id, &group_id).await.unwrap();
    assert_eq!(
        roster.self_membership,
        SelfMembership::Removed,
        "groupRoster must read storage-owned self_membership without restarting the worker"
    );
    assert_ne!(
        roster.roster_revision, revision_before_eviction,
        "observed eviction must invalidate the roster revision"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_schedules_audit_tracker_update_after_managed_send() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_audit_app(&dir).await;
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());
    let peer_dir = tempfile::tempdir().unwrap();
    let peer = MarmotAppRuntime::new(MarmotApp::with_relay_and_config(
        peer_dir.path(),
        url.clone(),
        MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    ));
    let alice = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let bob = create_network_ready_identity(&peer, relay_setup(&url)).await;
    let group_id = create_pair_group(&runtime, "runtime audit tracker", &alice, &bob).await;

    runtime.drain_in_flight_work().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(capture_delayed_audit_upload(
        listener,
        "send_entry",
        tx,
        release_rx,
    ));
    use_fast_audit_batches(&runtime);
    configure_v5_audit_tracker(&runtime, addr, "audit_runtime_secret");

    let send_runtime = runtime.clone();
    let send_account = alice.account.account_id_hex.clone();
    let send_group_id = group_id.clone();
    let send = tokio::spawn(async move {
        send_runtime
            .send_message(
                &send_account,
                &send_group_id,
                b"send should not wait for audit tracker".to_vec(),
            )
            .await
    });

    let captured = timeout(AUDIT_TRACKER_REQUEST_TIMEOUT, rx)
        .await
        .expect("audit tracker should receive background upload")
        .unwrap();
    let sent = timeout(AUDIT_TRACKER_NON_BLOCKING_TIMEOUT, send)
        .await
        .expect("send should finish before tracker response is released")
        .unwrap()
        .unwrap();

    assert_eq!(sent.published, 1);
    assert_eq!(captured.method, "POST");
    assert_eq!(captured.path, "/v1/logs");
    assert_eq!(
        captured.authorization.as_deref(),
        Some("Bearer audit_runtime_secret")
    );
    assert_eq!(captured.content_type.as_deref(), Some("application/json"));
    let group_ref = marmot_forensics::v5::GroupRef::from_group_id(group_id.as_slice()).unwrap();
    assert!(
        v5_rows_from_otlp(&captured.body)
            .iter()
            .any(|row| row["event"]["type"] == "send_entry"
                && row["event"]["record_context"]["human_action"]["action"] == "send_message"
                && row["group_ref"] == group_ref.as_str())
    );

    let _ = release_tx.send(());
    server.await.unwrap();
    peer.shutdown().await;
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_schedules_audit_tracker_update_after_create_group_welcome() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_audit_app(&dir).await;
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());
    let peer_dir = tempfile::tempdir().unwrap();
    let peer = MarmotAppRuntime::new(MarmotApp::with_relay_and_config(
        peer_dir.path(),
        url.clone(),
        MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    ));
    let alice = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let bob = create_network_ready_identity(&peer, relay_setup(&url)).await;

    runtime.drain_in_flight_work().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(capture_delayed_audit_upload(
        listener,
        "welcome_prepared",
        tx,
        release_rx,
    ));
    use_fast_audit_batches(&runtime);
    configure_v5_audit_tracker(&runtime, addr, "audit_welcome_secret");

    let create_runtime = runtime.clone();
    let create_account = alice.account.account_id_hex.clone();
    let members = vec![bob.account.account_id_hex.clone()];
    let create = tokio::spawn(async move {
        create_runtime
            .create_group(&create_account, "runtime audit welcome", &members, None)
            .await
    });

    let captured = timeout(AUDIT_TRACKER_REQUEST_TIMEOUT, rx)
        .await
        .expect("audit tracker should receive welcome-triggered upload")
        .unwrap();
    let group_id = timeout(AUDIT_TRACKER_NON_BLOCKING_TIMEOUT, create)
        .await
        .expect("create_group should finish before tracker response is released")
        .unwrap()
        .unwrap()
        .operation
        .expect("group created");

    assert_eq!(captured.method, "POST");
    assert_eq!(captured.path, "/v1/logs");
    assert_eq!(
        captured.authorization.as_deref(),
        Some("Bearer audit_welcome_secret")
    );
    let group_ref = marmot_forensics::v5::GroupRef::from_group_id(group_id.as_slice()).unwrap();
    assert!(
        v5_rows_from_otlp(&captured.body)
            .iter()
            .any(|row| row["event"]["type"] == "welcome_prepared"
                && row["group_ref"] == group_ref.as_str())
    );

    let _ = release_tx.send(());
    server.await.unwrap();
    peer.shutdown().await;
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_schedules_audit_tracker_update_after_inbound_welcome() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("bob").unwrap();
    let bob_id = home.account("bob").unwrap().account_id_hex;

    let (_relay, app, url) = mock_audit_app(&dir).await;
    let sender_dir = tempfile::tempdir().unwrap();
    AccountHome::open(sender_dir.path())
        .create_account("alice")
        .unwrap();
    let sender = MarmotApp::with_relay_and_config(
        sender_dir.path(),
        url,
        MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let mut alice = sender.client("alice").await.unwrap();
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    let mut bob_setup = app.client("bob").await.unwrap();
    bob_setup.publish_key_package().await.unwrap();
    drop(bob_setup);

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.start().await.unwrap();
    let mut events = runtime.subscribe();
    runtime.drain_in_flight_work().await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let server = tokio::spawn(capture_delayed_audit_upload(
        listener,
        "welcome_join_finished",
        tx,
        release_rx,
    ));
    use_fast_audit_batches(&runtime);
    configure_v5_audit_tracker(&runtime, addr, "audit_inbound_secret");
    let group_id = create_client_group(&mut alice, "runtime inbound audit", &[&bob_id]).await;
    wait_for_group_join(&mut events, &bob_id, &group_id).await;

    let captured = timeout(AUDIT_TRACKER_REQUEST_TIMEOUT, rx)
        .await
        .expect("audit tracker should receive inbound-triggered upload")
        .unwrap();
    assert_eq!(captured.method, "POST");
    assert_eq!(captured.path, "/v1/logs");
    assert_eq!(
        captured.authorization.as_deref(),
        Some("Bearer audit_inbound_secret")
    );
    let group_ref = marmot_forensics::v5::GroupRef::from_group_id(group_id.as_slice()).unwrap();
    assert!(
        v5_rows_from_otlp(&captured.body)
            .iter()
            .any(|row| row["event"]["type"] == "welcome_join_finished"
                && row["group_ref"] == group_ref.as_str())
    );

    let _ = release_tx.send(());
    server.await.unwrap();
    runtime.shutdown().await;
}

/// The epoch-stall backfill arms on a run of undecryptable traffic that carries
/// NO visible `SyncSummary` content, so the summary-gated audit-tracker schedule
/// never fires for it. The arm still records an `epoch_stall_backfill_armed`
/// forensic row, and the runtime worker must push it to the field tracker — a
/// passively-stalled account whose only traffic is undecryptable is exactly the
/// case the field-evidence loop needs to observe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_uploads_armed_backfill_row_without_visible_activity() {
    // Mirrors `EPOCH_STALL_BACKFILL_THRESHOLD` (crate-private): the distinct
    // undecryptable messages at one stalled epoch that arm a backfill.
    const BACKFILL_THRESHOLD: usize = 8;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    let bob_id = home.account("bob").unwrap().account_id_hex;

    let (_relay, app, url) = mock_audit_app(&dir).await;
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    let mut bob_setup = app.client("bob").await.unwrap();
    bob_setup.publish_key_package().await.unwrap();
    drop(bob_setup);

    let runtime = MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    let (body_tx, mut body_rx) = mpsc::unbounded_channel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(forward_audit_upload_bodies(listener, body_tx));
    use_fast_audit_batches(&runtime);
    configure_v5_audit_tracker(&runtime, addr, "audit_backfill_secret");
    runtime.start().await.unwrap();

    // bob's managed worker joins the group so it holds a live subscription on
    // which the undecryptable probes below are delivered.
    let group_id = create_runtime_group(
        &runtime,
        "alice",
        "runtime epoch backfill arm",
        &["bob".to_owned()],
    )
    .await;
    wait_for_group_join(&mut events, &bob_id, &group_id).await;

    let group_id_hex = hex::encode(group_id.as_slice());
    let nostr_group_id_hex = app
        .group("bob", &group_id_hex)
        .unwrap()
        .expect("bob's group projection")
        .nostr_routing
        .nostr_group_id_hex;

    // Arm bob's detector with exactly the threshold of distinct undecryptable
    // messages at his live epoch. Present-dated so they clear any since floor;
    // none yields visible summary content, so the summary-gated schedule stays
    // silent and only the armed-backfill schedule can deliver these rows.
    // Stamped past the clock-skew margin after bob's Welcome: traffic within
    // it may be the group's pre-Welcome history, which is not stall evidence.
    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        + cgka_traits::group::PRE_WELCOME_CLOCK_SKEW_SECS;
    for arm in 0..BACKFILL_THRESHOLD {
        publish_garbage_group_message(&url, &nostr_group_id_hex, created_at, &format!("arm-{arm}"))
            .await;
    }

    // Wait, across uploads, for the one carrying the armed row. Earlier uploads
    // (e.g. the welcome-join schedule) are drained and ignored.
    let deadline = Instant::now() + AUDIT_TRACKER_REQUEST_TIMEOUT;
    let mut carried_armed_row = false;
    while Instant::now() < deadline {
        match timeout(
            deadline.saturating_duration_since(Instant::now()),
            body_rx.recv(),
        )
        .await
        {
            Ok(Some(body)) => {
                if v5_rows_from_otlp(&body)
                    .iter()
                    .any(|row| row["event"]["type"] == "epoch_stall_backfill_armed")
                {
                    carried_armed_row = true;
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    assert!(
        carried_armed_row,
        "the runtime must push the epoch_stall_backfill_armed row to the audit \
         tracker even though the arming traffic produced no visible activity",
    );

    // The read answers from the published read state: fence the worker
    // first, so it has published every write it made before.
    marmot_app::worker_fences::worker_round_trip(&runtime, "bob")
        .await
        .unwrap();
    assert!(
        !runtime
            .group_recovery_status("bob", &group_id)
            .await
            .unwrap()
            .automatic_recovery_failed,
        "an undecryptable burst and initial backfill arm must not claim recovery failed"
    );
    assert!(
        app.group("bob", &group_id_hex)
            .unwrap()
            .unwrap()
            .pending_confirmation
    );
    server.abort();
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_registration_settings_accept_apns_fcm_and_redact_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let account = create_network_ready_identity(&runtime, relay_setup(&url))
        .await
        .account;
    let server_pubkey = nostr::prelude::Keys::generate().public_key().to_hex();

    let settings = app
        .set_local_notifications_enabled(&account.account_id_hex, true)
        .unwrap();
    assert!(settings.local_notifications_enabled);
    assert!(!settings.native_push_enabled);

    let apns = app
        .upsert_push_registration(
            &account.account_id_hex,
            PushPlatform::Apns,
            "00aaff",
            &server_pubkey,
            Some(url.clone()),
        )
        .unwrap();
    assert_eq!(apns.platform, PushPlatform::Apns);
    assert!(apns.token_fingerprint.starts_with("sha256:"));
    assert!(!format!("{apns:?}").contains("00aaff"));

    let fcm = app
        .upsert_push_registration(
            &account.account_id_hex,
            PushPlatform::Fcm,
            "opaque-fcm-registration-token",
            &server_pubkey,
            Some(url),
        )
        .unwrap();
    assert_eq!(fcm.platform, PushPlatform::Fcm);
    assert!(!format!("{fcm:?}").contains("opaque-fcm-registration-token"));
    assert_eq!(
        app.push_registration(&account.account_id_hex)
            .unwrap()
            .unwrap()
            .token_fingerprint,
        fcm.token_fingerprint
    );

    runtime.shutdown().await;
}

/// The member accepts the invitation: an unanswered one shares no push token
/// (mdk#4672).
async fn accept_push_group(runtime: &MarmotAppRuntime, account: &str, group: &GroupId) {
    accept_group_invite_retrying_busy(runtime, account, group)
        .await
        .expect("the recipient must install the Welcome and accept it");
}

/// Catch-up completion is not a push publication or recipient-ingestion fence.
/// Observe the exact canonical token state without initiating another retry.
async fn wait_for_group_push_registration(
    runtime: &MarmotAppRuntime,
    account: &str,
    group: &GroupId,
    fingerprint: Option<&str>,
) -> marmot_app::GroupPushDebugInfo {
    let mut last_counts = (0, 0, 0);
    let result = timeout(Duration::from_secs(20), async {
        loop {
            let view = runtime.group_push_debug_info(account, group).await.unwrap();
            last_counts = (
                view.total_token_count,
                view.active_token_count,
                view.stale_token_count,
            );
            let matches = match fingerprint {
                Some(fingerprint) => {
                    view.active_token_count == 1
                        && view
                            .tokens
                            .first()
                            .is_some_and(|token| token.token_fingerprint == fingerprint)
                }
                None => view.active_token_count == 0,
            };
            if matches {
                return view;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    result.unwrap_or_else(|_| {
        panic!(
            "canonical push token state did not converge: total={} active={} stale={}",
            last_counts.0, last_counts.1, last_counts.2,
        )
    })
}

/// A scheduled retry may already have completed the revision before the RPC;
/// either way the explicit attempt must leave no failed or pending work.
fn assert_push_share_complete(outcome: marmot_app::PushRegistrationShareOutcome) {
    assert_eq!(
        outcome.status,
        marmot_app::PushRegistrationShareStatus::Complete
    );
    assert_eq!(outcome.pending_groups, 0);
    assert_eq!(outcome.failed_groups, 0);
    assert_eq!(outcome.succeeded_groups, outcome.attempted_groups);
    assert!(
        outcome.attempted_groups <= 1,
        "the fixture has one joined group"
    );
}

fn register_and_share_fcm<'a>(
    app: &'a MarmotApp,
    runtime: &'a MarmotAppRuntime,
    account: &'a str,
    group: &'a GroupId,
    token: &'a str,
    server: &'a str,
    relay: String,
) -> BoxFuture<'a, (marmot_app::PushRegistration, String)> {
    Box::pin(async move {
        let registration = app
            .upsert_push_registration(account, PushPlatform::Fcm, token, server, Some(relay))
            .unwrap();
        let share = runtime.share_push_registration(account).await.unwrap();
        assert_push_share_complete(share);
        runtime.catch_up_accounts().await.unwrap();
        let fingerprint = marmot_app::push_token_fingerprint(
            group.as_slice(),
            account,
            PushPlatform::Fcm,
            token.as_bytes(),
        )
        .unwrap();
        (registration, fingerprint)
    })
}

fn share_wake_token<'a>(
    app: &'a MarmotApp,
    runtime: &'a MarmotAppRuntime,
    alice: &'a AccountSetupResult,
    bob: &'a AccountSetupResult,
    group: &'a GroupId,
    token: &'a str,
    relay: String,
) -> BoxFuture<'a, Keys> {
    Box::pin(async move {
        let server = Keys::generate();
        let bob_id = &bob.account.account_id_hex;
        app.set_native_push_enabled(bob_id, true).unwrap();
        let (_, fingerprint) = register_and_share_fcm(
            app,
            runtime,
            bob_id,
            group,
            token,
            &server.public_key().to_hex(),
            relay,
        )
        .await;
        wait_for_group_push_registration(
            runtime,
            &alice.account.account_id_hex,
            group,
            Some(&fingerprint),
        )
        .await;
        server
    })
}

fn notification_group<'a>(
    app: &'a MarmotApp,
    runtime: &'a MarmotAppRuntime,
    name: &'a str,
    alice: &'a AccountSetupResult,
    bob: &'a AccountSetupResult,
) -> BoxFuture<'a, (GroupId, RuntimeNotificationsSubscription)> {
    Box::pin(async move {
        let group = create_pair_group(runtime, name, alice, bob).await;
        app.set_local_notifications_enabled(&bob.account.account_id_hex, true)
            .unwrap();
        runtime.catch_up_accounts().await.unwrap();
        (group, runtime.subscribe_notifications().unwrap())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_token_gossip_register_replace_and_remove_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app_with(&dir, push_v1_classical).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let group_id = create_pair_group(&runtime, "push lifecycle", &alice, &bob).await;
    accept_push_group(&runtime, &bob.account.account_id_hex, &group_id).await;
    let server_pubkey = nostr::prelude::Keys::generate().public_key().to_hex();

    app.set_native_push_enabled(&bob.account.account_id_hex, true)
        .unwrap();
    let (first, first_group_fp) = register_and_share_fcm(
        &app,
        &runtime,
        &bob.account.account_id_hex,
        &group_id,
        "first-fcm-token",
        &server_pubkey,
        url.clone(),
    )
    .await;
    assert_ne!(first_group_fp, first.token_fingerprint);
    let alice_view = wait_for_group_push_registration(
        &runtime,
        &alice.account.account_id_hex,
        &group_id,
        Some(&first_group_fp),
    )
    .await;
    assert_eq!(alice_view.active_token_count, 1);
    assert_eq!(alice_view.tokens[0].token_fingerprint, first_group_fp);

    let (second, second_group_fp) = register_and_share_fcm(
        &app,
        &runtime,
        &bob.account.account_id_hex,
        &group_id,
        "second-fcm-token",
        &server_pubkey,
        url,
    )
    .await;
    assert_ne!(second_group_fp, second.token_fingerprint);
    let alice_view = wait_for_group_push_registration(
        &runtime,
        &alice.account.account_id_hex,
        &group_id,
        Some(&second_group_fp),
    )
    .await;
    assert_eq!(alice_view.active_token_count, 1);
    assert_eq!(alice_view.tokens[0].token_fingerprint, second_group_fp);

    runtime
        .remove_push_registration(&bob.account.account_id_hex, second)
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();
    let alice_view =
        wait_for_group_push_registration(&runtime, &alice.account.account_id_hex, &group_id, None)
            .await;
    assert_eq!(alice_view.active_token_count, 0);

    // Push-token gossip (kinds 447 update / 448 list / 449 removal) is protocol
    // plumbing, not conversation content: the sender skips local projection and
    // the receiver diverts it to push-token ingestion, so after a full
    // update/replace/remove lifecycle neither side's timeline may contain a
    // push-token row — the generic custom-kind projection must never see one.
    let group_id_hex = hex::encode(group_id.as_slice());
    for label in [alice.account.label.as_str(), bob.account.label.as_str()] {
        let timeline = app
            .timeline_messages_with_query(
                label,
                TimelineMessageQuery {
                    group_id_hex: Some(group_id_hex.clone()),
                    ..TimelineMessageQuery::default()
                },
            )
            .unwrap()
            .messages;
        assert!(
            timeline
                .iter()
                .all(|message| !(447..=449).contains(&message.kind)),
            "push-token gossip must not materialize as timeline rows"
        );
    }

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_registration_before_join_is_automatically_shared_without_catch_up() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app_with(&dir, push_v1_classical).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    // Settle initial account startup before creating any group so the no-op
    // share below cannot be deferred until after the Welcome arrives.
    runtime.catch_up_accounts().await.unwrap();
    app.set_native_push_enabled(&bob.account.account_id_hex, true)
        .unwrap();
    let registration = app
        .upsert_push_registration(
            &bob.account.account_id_hex,
            PushPlatform::Fcm,
            "registration-before-group-join",
            &nostr::prelude::Keys::generate().public_key().to_hex(),
            Some(url),
        )
        .unwrap();
    let share = runtime
        .share_push_registration(&bob.account.account_id_hex)
        .await
        .unwrap();
    assert_push_share_complete(share);
    assert_eq!(share.attempted_groups, 0);
    assert_eq!(share.succeeded_groups, 0);
    assert!(
        app.push_registration(&bob.account.account_id_hex)
            .unwrap()
            .unwrap()
            .last_shared_at_ms
            .is_none(),
        "the pre-group no-op must not claim that a token was published"
    );

    let group = create_pair_group(&runtime, "automatic push after join", &alice, &bob).await;
    // No host retry/share/catch-up follows the accept: the worker must drain
    // the new group's durable push outbox itself.
    accept_push_group(&runtime, &bob.account.account_id_hex, &group).await;
    let expected_group_fp = marmot_app::push_token_fingerprint(
        group.as_slice(),
        &bob.account.account_id_hex,
        PushPlatform::Fcm,
        b"registration-before-group-join",
    )
    .unwrap();
    assert_ne!(expected_group_fp, registration.token_fingerprint);
    let view = wait_for_group_push_registration(
        &runtime,
        &alice.account.account_id_hex,
        &group,
        Some(&expected_group_fp),
    )
    .await;
    assert_eq!(view.active_token_count, 1);
    assert_eq!(view.tokens[0].token_fingerprint, expected_group_fp);
    // Alice can receive the token before Bob's publication completion commits.
    // Observe that durable completion without initiating another share or retry.
    timeout(Duration::from_secs(20), async {
        loop {
            if app
                .push_registration(&bob.account.account_id_hex)
                .unwrap()
                .unwrap()
                .last_shared_at_ms
                .is_some()
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("automatic publication must commit durable share completion");
    runtime.shutdown().await;
}

/// Wait until `account` has joined `group` and holds a token record of `member`.
async fn wait_for_member_push_token(
    runtime: &MarmotAppRuntime,
    account: &str,
    group: &GroupId,
    member: &str,
) {
    timeout(Duration::from_secs(30), async {
        loop {
            match runtime.group_push_debug_info(account, group).await {
                Ok(view)
                    if view
                        .tokens
                        .iter()
                        .any(|token| token.member_id_hex == member) =>
                {
                    break;
                }
                Ok(_) | Err(AppError::AccountWorkerBusy | AppError::UnknownGroup(_)) => {}
                Err(error) => panic!("push debug info failed: {error}"),
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the member's push token must reach the account");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removed_member_triggers_local_push_token_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app_with(&dir, push_v1_classical).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let setup = relay_setup(&url);
    let alice = create_network_ready_identity(&runtime, setup.relay_options_only()).await;
    let bob = create_network_ready_identity(&runtime, setup.relay_options_only()).await;
    let carol = create_network_ready_identity(&runtime, setup).await;
    let server_pubkey = nostr::prelude::Keys::generate().public_key().to_hex();
    // Tokens are registered before anyone joins; no host share or catch-up
    // follows, so every share below is the workers' own.
    for member in [&bob, &carol] {
        app.set_native_push_enabled(&member.account.account_id_hex, true)
            .unwrap();
        app.upsert_push_registration(
            &member.account.account_id_hex,
            PushPlatform::Fcm,
            &format!("token-{}", &member.account.account_id_hex[..8]),
            &server_pubkey,
            Some(url.clone()),
        )
        .unwrap();
    }
    let group_id = create_pair_group(&runtime, "removal cleanup", &alice, &bob).await;
    accept_push_group(&runtime, &bob.account.account_id_hex, &group_id).await;
    // Bob's token reaches Alice before Carol is added, so only Bob's re-share
    // after the add can bring it to Carol (mdk#2604).
    wait_for_member_push_token(
        &runtime,
        &alice.account.account_id_hex,
        &group_id,
        &bob.account.account_id_hex,
    )
    .await;
    invite_member(
        &runtime,
        &alice.account.account_id_hex,
        &group_id,
        &carol.account.account_id_hex,
    )
    .await;
    accept_push_group(&runtime, &carol.account.account_id_hex, &group_id).await;
    wait_for_member_push_token(
        &runtime,
        &carol.account.account_id_hex,
        &group_id,
        &bob.account.account_id_hex,
    )
    .await;
    wait_for_member_push_token(
        &runtime,
        &bob.account.account_id_hex,
        &group_id,
        &carol.account.account_id_hex,
    )
    .await;

    let bob_view_before = runtime
        .group_push_debug_info(&bob.account.account_id_hex, &group_id)
        .await
        .unwrap();
    assert!(
        bob_view_before
            .tokens
            .iter()
            .any(|t| t.member_id_hex == carol.account.account_id_hex),
        "bob should see carol's token before removal"
    );

    runtime
        .remove_members(
            &alice.account.account_id_hex,
            &group_id,
            std::slice::from_ref(&carol.account.account_id_hex),
        )
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();

    // The mutation refreshes its own account. Bob applies the peer removal
    // through his independent worker, so await that observable cleanup.
    timeout(Duration::from_secs(5), async {
        loop {
            let view = runtime
                .group_push_debug_info(&bob.account.account_id_hex, &group_id)
                .await
                .unwrap();
            if view
                .tokens
                .iter()
                .all(|token| token.member_id_hex != carol.account.account_id_hex)
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("MemberRemoved must eventually clear carol's tokens from bob's projection");

    runtime.shutdown().await;
}

/// Wait until `account` holds no token record of `member`.
async fn wait_for_no_member_push_token(
    runtime: &MarmotAppRuntime,
    account: &str,
    group: &GroupId,
    member: &str,
) {
    timeout(Duration::from_secs(30), async {
        loop {
            let view = runtime.group_push_debug_info(account, group).await.unwrap();
            if view
                .tokens
                .iter()
                .all(|token| token.member_id_hex != member)
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the departed member's push tokens must leave the account");
}

/// A removal blanks a leaf, so a later member's leaf no longer equals its
/// position in member order. Push debug info checks each record against the
/// real (member, leaf) roster and reports the device's own leaf (mdk#2622).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_debug_info_reads_real_leaves_after_a_removal() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app_with(&dir, push_v1_classical).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let setup = relay_setup(&url);
    let alice = create_network_ready_identity(&runtime, setup.relay_options_only()).await;
    let bob = create_network_ready_identity(&runtime, setup.relay_options_only()).await;
    let carol = create_network_ready_identity(&runtime, setup).await;
    let alice_id = &alice.account.account_id_hex;
    let bob_id = &bob.account.account_id_hex;
    let carol_id = &carol.account.account_id_hex;
    let server_pubkey = nostr::prelude::Keys::generate().public_key().to_hex();
    for member in [bob_id, carol_id] {
        app.set_native_push_enabled(member, true).unwrap();
        app.upsert_push_registration(
            member,
            PushPlatform::Fcm,
            &format!("token-{}", &member[..8]),
            &server_pubkey,
            Some(url.clone()),
        )
        .unwrap();
    }
    // Bob joins in the founding Commit (leaf 1) and Carol after him (leaf 2).
    let group_id = create_pair_group(&runtime, "leaf positions", &alice, &bob).await;
    accept_push_group(&runtime, bob_id, &group_id).await;
    wait_for_member_push_token(&runtime, alice_id, &group_id, bob_id).await;
    invite_member(&runtime, alice_id, &group_id, carol_id).await;
    accept_push_group(&runtime, carol_id, &group_id).await;
    wait_for_member_push_token(&runtime, carol_id, &group_id, bob_id).await;
    wait_for_member_push_token(&runtime, carol_id, &group_id, carol_id).await;
    wait_for_member_push_token(&runtime, alice_id, &group_id, carol_id).await;

    runtime
        .remove_members(alice_id, &group_id, std::slice::from_ref(bob_id))
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();
    // Bob's records leave each device once it applies his removal.
    wait_for_no_member_push_token(&runtime, alice_id, &group_id, bob_id).await;
    wait_for_no_member_push_token(&runtime, carol_id, &group_id, bob_id).await;

    for (account, local_leaf_index) in [(alice_id, 0), (carol_id, 2)] {
        let view = runtime
            .group_push_debug_info(account, &group_id)
            .await
            .unwrap();
        assert_eq!(
            view.local_registration.local_leaf_index,
            Some(local_leaf_index),
            "the device's own leaf, not its position in member order"
        );
        let carol_record = view
            .tokens
            .iter()
            .find(|token| &token.member_id_hex == carol_id)
            .expect("each device holds Carol's record");
        assert_eq!(carol_record.leaf_index, 2);
        assert!(carol_record.active_leaf);
        assert!(carol_record.member_matches_active_leaf);
        assert_eq!(view.stale_token_count, 0);
        assert_eq!(view.active_token_count, view.total_token_count);
    }

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eviction_projects_removed_from_group_notification() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut subscription) =
        notification_group(&app, &runtime, "eviction notify", &alice, &bob).await;
    let bob_id = bob.account.account_id_hex.clone();
    runtime
        .remove_members(
            &alice.account.account_id_hex,
            &group_id,
            std::slice::from_ref(&bob_id),
        )
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();

    let update = wait_for_notification(&mut subscription, |update| {
        update.account_id_hex == bob_id
            && matches!(update.trigger, NotificationTrigger::RemovedFromGroup)
    })
    .await;
    assert!(
        update.notification_key.starts_with("group-state:"),
        "live eviction keys must be deterministic group-state ids"
    );
    assert!(!update.is_from_self);

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_grant_projects_made_admin_notification() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut subscription) =
        notification_group(&app, &runtime, "admin notify", &alice, &bob).await;
    let bob_id = bob.account.account_id_hex.clone();
    runtime
        .promote_admin(&alice.account.account_id_hex, &group_id, &bob_id)
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();

    let update = wait_for_notification(&mut subscription, |update| {
        update.account_id_hex == bob_id && matches!(update.trigger, NotificationTrigger::MadeAdmin)
    })
    .await;
    assert!(matches!(update.trigger, NotificationTrigger::MadeAdmin));

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_revoke_projects_removed_as_admin_notification() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut subscription) =
        notification_group(&app, &runtime, "admin revoke notify", &alice, &bob).await;
    let bob_id = bob.account.account_id_hex.clone();
    runtime
        .promote_admin(&alice.account.account_id_hex, &group_id, &bob_id)
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();
    wait_for_notification(&mut subscription, |update| {
        update.account_id_hex == bob_id && matches!(update.trigger, NotificationTrigger::MadeAdmin)
    })
    .await;

    runtime
        .demote_admin(&alice.account.account_id_hex, &group_id, &bob_id)
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();

    let update = wait_for_notification(&mut subscription, |update| {
        update.account_id_hex == bob_id
            && matches!(update.trigger, NotificationTrigger::RemovedAsAdmin)
    })
    .await;
    assert!(
        update.notification_key.starts_with("group-state:"),
        "live admin-revoke keys must be deterministic group-state ids"
    );
    assert!(!update.is_from_self);

    runtime.shutdown().await;
}

fn assert_push_wake(server: &Keys, event: &Event) {
    assert!(
        event
            .tags
            .iter()
            .any(|t| t.as_slice() == ["p", &server.public_key().to_hex()])
    );
    let gift = nostr::nips::nip59::extract_rumor(server, event).unwrap();
    assert_eq!(gift.rumor.kind, Kind::Custom(446));
    assert_eq!(gift.rumor.tags.len(), 1);
    assert_eq!(
        gift.rumor.tags.iter().next().unwrap().as_slice(),
        ["v", "marmot-push-v1"]
    );
    assert_eq!(
        BASE64_STANDARD.decode(&gift.rumor.content).unwrap().len(),
        2 * marmot_app::PUSH_ENCRYPTED_TOKEN_LEN
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_members_sends_context_free_wake_from_snapshotted_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let gate = ObservedWrites::new(Kind::GiftWrap);
    let (_relay, app, url) = gift_wrap_counting_app(&dir, gate.clone(), push_v1_classical).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let setup = relay_setup(&url);
    let alice = create_network_ready_identity(&runtime, setup.relay_options_only()).await;
    let bob = create_network_ready_identity(&runtime, setup.relay_options_only()).await;
    let carol = create_network_ready_identity(&runtime, setup).await;
    let group_id = create_runtime_group(
        &runtime,
        &alice.account.account_id_hex,
        "eviction wake",
        &[
            bob.account.account_id_hex.clone(),
            carol.account.account_id_hex.clone(),
        ],
    )
    .await;
    accept_push_group(&runtime, &bob.account.account_id_hex, &group_id).await;
    accept_push_group(&runtime, &carol.account.account_id_hex, &group_id).await;
    let server = share_wake_token(
        &app,
        &runtime,
        &alice,
        &bob,
        &group_id,
        "bob-wake-token",
        url,
    )
    .await;

    let wraps_before = gate.count();
    runtime
        .remove_members(
            &alice.account.account_id_hex,
            &group_id,
            std::slice::from_ref(&bob.account.account_id_hex),
        )
        .await
        .unwrap();
    assert!(
        gate.count() > wraps_before,
        "successful eviction must publish a context-free kind-446 gift wrap from the snapshot"
    );

    {
        let events = gate.events.lock().unwrap();
        let [wake] = &events[wraps_before..] else {
            panic!("expected one eviction wake")
        };
        assert_push_wake(&server, wake);
    }
    let wraps_after_remove = gate.count();
    runtime
        .leave_group(&carol.account.account_id_hex, &group_id)
        .await
        .unwrap();
    assert_eq!(
        gate.count(),
        wraps_after_remove,
        "voluntary leave must not publish a membership wake"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_members_succeeds_when_wake_publish_fails() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app_with(&dir, push_v1_classical).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let group_id = create_pair_group(&runtime, "wake failure", &alice, &bob).await;
    accept_push_group(&runtime, &bob.account.account_id_hex, &group_id).await;
    let writes = ObservedWrites::new(Kind::GiftWrap);
    writes.reject.store(true, Ordering::SeqCst);
    let push = app_relay_builder().write_policy(writes.clone()).build();
    push.run().await.unwrap();
    let server = share_wake_token(
        &app,
        &runtime,
        &alice,
        &bob,
        &group_id,
        "failing-wake-token",
        push.url().await.to_string(),
    )
    .await;

    runtime
        .remove_members(
            &alice.account.account_id_hex,
            &group_id,
            std::slice::from_ref(&bob.account.account_id_hex),
        )
        .await
        .expect("successful eviction must ignore best-effort wake failure");
    let remaining = runtime
        .group_members(&alice.account.account_id_hex, &group_id)
        .await
        .unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].member_id_hex, alice.account.account_id_hex);

    writes.wait_for_write().await;
    runtime.drain_in_flight_work().await.unwrap();
    for event in writes.take() {
        assert_push_wake(&server, &event);
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthorized_remove_and_self_demotion_send_no_wake() {
    let dir = tempfile::tempdir().unwrap();
    let gate = ObservedWrites::new(Kind::GiftWrap);
    let (_relay, app, url) = gift_wrap_counting_app(&dir, gate.clone(), push_v1_classical).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let group_id = create_pair_group(&runtime, "no wake", &alice, &bob).await;
    accept_push_group(&runtime, &bob.account.account_id_hex, &group_id).await;
    share_wake_token(
        &app,
        &runtime,
        &bob,
        &alice,
        &group_id,
        "alice-wake-token",
        url.clone(),
    )
    .await;
    let wraps_before = gate.count();
    let unauthorized = runtime
        .remove_members(
            &bob.account.account_id_hex,
            &group_id,
            std::slice::from_ref(&alice.account.account_id_hex),
        )
        .await;
    assert!(matches!(
        unauthorized.unwrap_err().as_engine_error(),
        Some(cgka_traits::EngineError::NotGroupAdmin { .. })
    ));
    assert_eq!(
        gate.count(),
        wraps_before,
        "unauthorized removal must not publish a wake"
    );

    let server = Keys::generate();
    app.set_native_push_enabled(&bob.account.account_id_hex, true)
        .unwrap();
    let (_, fingerprint) = register_and_share_fcm(
        &app,
        &runtime,
        &bob.account.account_id_hex,
        &group_id,
        "bob-admin-token",
        &server.public_key().to_hex(),
        url,
    )
    .await;
    wait_for_member_push_token(
        &runtime,
        &alice.account.account_id_hex,
        &group_id,
        &bob.account.account_id_hex,
    )
    .await;
    let tokens = runtime
        .group_push_debug_info(&alice.account.account_id_hex, &group_id)
        .await
        .unwrap();
    assert!(tokens.tokens.iter().any(|token| token.member_matches_active_leaf && token.token_fingerprint == fingerprint));
    let before_promote = gate.count();
    app.set_local_notifications_enabled(&bob.account.account_id_hex, true)
        .unwrap();
    let mut subscription = runtime.subscribe_notifications().unwrap();
    runtime
        .promote_admin(
            &alice.account.account_id_hex,
            &group_id,
            &bob.account.account_id_hex,
        )
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();
    runtime.drain_in_flight_work().await.unwrap();
    wait_for_notification(&mut subscription, |update| {
        update.account_id_hex == bob.account.account_id_hex
            && matches!(update.trigger, NotificationTrigger::MadeAdmin)
    })
    .await;
    let wraps_after_promote = gate.count();
    assert!(
        wraps_after_promote > before_promote,
        "promoting another member must publish a context-free wake"
    );

    assert_push_wake(&server, &gate.events.lock().unwrap()[before_promote]);
    runtime
        .self_demote_admin(&bob.account.account_id_hex, &group_id)
        .await
        .unwrap();
    runtime.drain_in_flight_work().await.unwrap();
    assert_eq!(
        gate.count(),
        wraps_after_promote,
        "self-demotion must not publish a wake"
    );

    runtime.shutdown().await;
}

/// Timed and indefinite mutes silence ordinary messages and direct mentions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_muted_chat_suppresses_ordinary_messages_and_direct_mentions() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let alice_id = alice.account.account_id_hex;
    let bob_id = bob.account.account_id_hex;
    let group_id = create_runtime_group(
        &runtime,
        &alice_id,
        "muted mention",
        std::slice::from_ref(&bob_id),
    )
    .await;
    // The create's Welcome wave runs beside the worker (mdk#3466): wait for
    // it to publish before Bob catches up, so his join notification comes
    // before the subscription.
    timeout(Duration::from_secs(10), runtime.drain_in_flight_work())
        .await
        .expect("the create's Welcome wave settles")
        .unwrap();
    let group_hex = hex::encode(group_id.as_slice());
    app.set_local_notifications_enabled(&bob_id, true).unwrap();
    runtime.catch_up_accounts().await.unwrap();
    // Catch-up completion does not fence the Welcome's ingestion on a
    // multi-thread runtime: muting needs the group installed for Bob.
    timeout(Duration::from_secs(20), async {
        while !app
            .group(&bob_id, &group_hex)
            .unwrap()
            .is_some_and(|group| group.self_membership == SelfMembership::Member)
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the recipient must install the Welcome before muting the chat");
    let mut events = runtime.subscribe();
    let mut subscription = runtime.subscribe_notifications().unwrap();
    let bob_npub = marmot_app::npub_for_account_id(&bob_id).unwrap();
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
        + 86_400_000;
    for (mute, until) in [("indefinite", None), ("timed", Some(expires_at))] {
        runtime.set_chat_muted(&bob_id, &group_hex, until).unwrap();
        for text in [format!("{mute} ordinary"), format!("{mute} @{bob_npub}")] {
            runtime
                .send_message(&alice_id, &group_id, text.as_bytes().to_vec())
                .await
                .unwrap();
            runtime.catch_up_accounts().await.unwrap();
            wait_for_event(&mut events, |event| {
                matches!(event, MarmotAppEvent::MessageReceived(message)
                    if message.account_id_hex == bob_id && message.message.plaintext == text)
            })
            .await;
        }
        assert!(
            timeout(Duration::from_millis(600), subscription.recv())
                .await
                .is_err(),
            "the {mute} mute must silence both received messages"
        );
    }

    runtime.clear_chat_muted(&bob_id, &group_hex).unwrap();
    runtime
        .send_message(
            &alice_id,
            &group_id,
            format!("unmuted @{bob_npub}").into_bytes(),
        )
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();
    let unmuted_mention = wait_for_notification(&mut subscription, |update| {
        update.account_id_hex == bob_id && update.is_mention
    })
    .await;
    assert!(matches!(
        unmuted_mention.trigger,
        NotificationTrigger::NewMessage
    ));

    runtime
        .send_message(&alice_id, &group_id, b"ordinary after unmute".to_vec())
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();
    let unmuted = wait_for_notification(&mut subscription, |update| {
        update.account_id_hex == bob_id
            && update.preview_text.as_deref() == Some("ordinary after unmute")
    })
    .await;
    assert!(!unmuted.is_mention);

    runtime.block_user(&bob_id, &alice_id).await.unwrap();
    runtime
        .send_message(
            &alice_id,
            &group_id,
            format!("blocked @{bob_npub}").into_bytes(),
        )
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();
    assert!(
        timeout(Duration::from_millis(600), subscription.recv())
            .await
            .is_err(),
        "a mention from a blocked sender must stay silent"
    );

    runtime.shutdown().await;
}

/// Foreground and cold wake consumers share one typed mention identity in mentions-only mode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_wake_collection_and_foreground_subscription_share_notification_key() {
    storage_sqlite::relax_storage_for_test_process();
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let (_relay, url) = mock_relay().await;
    let config = || MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true);
    let alice_app = MarmotApp::with_relay_and_config(alice_dir.path(), url.clone(), config());
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), url.clone(), config());
    let alice_runtime = MarmotAppRuntime::new(alice_app.clone());
    let bob_runtime = MarmotAppRuntime::new(bob_app.clone());
    let alice = create_network_ready_identity(&alice_runtime, relay_setup(&url)).await;
    let bob = create_network_ready_identity(&bob_runtime, relay_setup(&url)).await;
    let group_id = create_pair_group(&alice_runtime, "concurrent wake", &alice, &bob).await;
    // The create's Welcome wave runs beside the worker (mdk#3466): wait for
    // it to publish before Bob catches up and sets the notification mode.
    timeout(
        Duration::from_secs(10),
        alice_runtime.drain_in_flight_work(),
    )
    .await
    .expect("the create's Welcome wave settles")
    .unwrap();

    let bob_ref = bob.account.account_id_hex.clone();
    let bob_npub = marmot_app::npub_for_account_id(&bob_ref).unwrap();
    let group_hex = hex::encode(group_id.as_slice());
    bob_app
        .set_local_notifications_enabled(&bob_ref, true)
        .unwrap();
    let mut bob_events = bob_runtime.subscribe();
    bob_runtime.catch_up_accounts().await.unwrap();
    timeout(Duration::from_secs(20), async {
        while !bob_app
            .group(&bob_ref, &group_hex)
            .unwrap()
            .is_some_and(|group| group.self_membership == SelfMembership::Member)
        {
            let _ = bob_events.recv().await;
        }
    })
    .await
    .expect("Bob must install the Welcome before setting the notification mode");
    bob_runtime
        .set_chat_notification_mode(
            &bob_ref,
            &group_hex,
            ChatNotificationMode::DirectMentionsOnly,
        )
        .unwrap();

    // Reopen Bob under `CursorPersistence::Frozen` (which keeps a runtime-owned
    // `WakeNotificationListener` attached from creation) so both the live
    // foreground subscription and the cold-wake collector observe the exact
    // same `MessageReceived` broadcast once Bob's worker projects Alice's
    // mention.
    bob_runtime.shutdown_and_close().await.unwrap();
    drop(bob_app);

    let bob_wake_app = MarmotApp::with_relay_and_config(
        bob_dir.path(),
        url.clone(),
        config().with_cursor_persistence(marmot_app::CursorPersistence::Frozen),
    );
    let bob_wake_runtime = MarmotAppRuntime::new(bob_wake_app.clone());
    bob_wake_runtime.start().await.unwrap();
    bob_wake_runtime.catch_up_accounts().await.unwrap();

    let mut subscription = bob_wake_runtime.subscribe_notification_events().unwrap();
    let (wake, sent) = tokio::join!(
        bob_wake_runtime.collect_notifications_after_wake(8_000, NotificationWakeSource::ApnsNse),
        alice_runtime.send_message(
            &alice.account.account_id_hex,
            &group_id,
            format!("hello @{bob_npub} over both consumers").into_bytes(),
        ),
    );
    sent.unwrap();
    let covering_id = bob_wake_runtime
        .catch_up_accounts_reporting()
        .await
        .unwrap()
        .catch_up_id;

    let mut subscription_updates = Vec::new();
    let mut saw_covering_marker = false;
    let drain_deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !saw_covering_marker {
        let remaining = drain_deadline.saturating_duration_since(std::time::Instant::now());
        match timeout(remaining, subscription.recv_event())
            .await
            .expect("subscription must report Bob's mention and the covering drain marker in time")
            .expect("notification subscription must stay open")
        {
            marmot_app::NotificationSubscriptionEvent::Notification(update) => {
                subscription_updates.push(*update);
            }
            marmot_app::NotificationSubscriptionEvent::DrainedThrough { catch_up_id } => {
                if catch_up_id == covering_id {
                    saw_covering_marker = true;
                }
            }
        }
    }

    let wake_keys: Vec<String> = wake
        .notifications
        .iter()
        .filter(|update| update.account_ref == bob_ref)
        .map(|update| update.notification_key.clone())
        .collect();
    let sub_keys: Vec<String> = subscription_updates
        .iter()
        .filter(|update| update.account_ref == bob_ref)
        .map(|update| update.notification_key.clone())
        .collect();
    assert!(
        wake.notifications
            .iter()
            .any(|update| update.account_ref == bob_ref && update.is_mention),
        "wake collection must report Bob's mention: {wake:?}"
    );
    assert!(
        subscription_updates
            .iter()
            .any(|update| update.account_ref == bob_ref && update.is_mention)
    );
    assert!(
        !wake_keys.is_empty(),
        "wake collection should produce at least one update"
    );
    assert!(
        !sub_keys.is_empty(),
        "subscription should produce at least one update"
    );
    let wake_unique: std::collections::HashSet<_> = wake_keys.iter().cloned().collect();
    assert_eq!(
        wake_unique.len(),
        wake_keys.len(),
        "wake collection must dedup updates by notification_key within a single call"
    );
    let sub_unique: std::collections::HashSet<_> = sub_keys.iter().cloned().collect();
    let common = wake_unique.intersection(&sub_unique).count();
    assert!(
        common > 0,
        "at least one notification_key must appear in both consumers (stable identity across wake + subscription)"
    );

    bob_wake_runtime.shutdown().await;
    alice_runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_send_succeeds_when_notification_trigger_publish_fails() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app_with(&dir, push_v1_classical).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let group_id = create_pair_group(&runtime, "push failure", &alice, &bob).await;
    let writes = ObservedWrites::new(Kind::GiftWrap);
    writes.reject.store(true, Ordering::SeqCst);
    let push = app_relay_builder().write_policy(writes.clone()).build();
    push.run().await.unwrap();
    accept_push_group(&runtime, &bob.account.account_id_hex, &group_id).await;
    let server = share_wake_token(
        &app,
        &runtime,
        &alice,
        &bob,
        &group_id,
        "failing-relay-token",
        push.url().await.to_string(),
    )
    .await;

    let summary = runtime
        .send_message(
            &alice.account.account_id_hex,
            &group_id,
            b"delivery must not depend on push".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(summary.published, 1);
    assert_eq!(summary.message_ids.len(), 1);

    writes.wait_for_write().await;
    runtime.drain_in_flight_work().await.unwrap();
    for event in writes.take() {
        assert_push_wake(&server, &event);
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_reciprocal_invites_deliver_both_incoming_welcomes() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, gate, app, url) = blocking_app(&dir, Kind::MlsGroupMessage).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let alice_id = alice.account.account_id_hex.clone();
    let bob_id = bob.account.account_id_hex.clone();
    let alice_group =
        create_runtime_group(&runtime, &alice_id, "alice reciprocal invite", &[]).await;
    let bob_group = create_runtime_group(&runtime, &bob_id, "bob reciprocal invite", &[]).await;
    let mut alice_events = runtime.subscribe();
    let mut bob_events = runtime.subscribe();

    gate.arm(2);
    let alice_invite = spawn_invite(&runtime, alice_id, &alice_group, bob_id.clone());
    let bob_invite = spawn_invite(
        &runtime,
        bob_id,
        &bob_group,
        alice.account.account_id_hex.clone(),
    );
    timeout(Duration::from_secs(10), gate.wait_for_blocked(2))
        .await
        .expect("both reciprocal invites should overlap at commit publication");
    gate.release();
    alice_invite
        .await
        .expect("alice invite task should not panic")
        .expect("alice invite should succeed");
    bob_invite
        .await
        .expect("bob invite task should not panic")
        .expect("bob invite should succeed");

    wait_for_group_join(&mut alice_events, &alice.account.account_id_hex, &bob_group).await;
    wait_for_group_join(&mut bob_events, &bob.account.account_id_hex, &alice_group).await;

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn successful_invite_delivers_while_overlapping_invite_fails() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, gate, app, url) = blocking_app(&dir, Kind::MlsGroupMessage).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let missing_key_package_member = nostr::prelude::Keys::generate().public_key().to_hex();
    let alice_id = alice.account.account_id_hex.clone();
    let bob_id = bob.account.account_id_hex.clone();
    let alice_group = create_runtime_group(&runtime, &alice_id, "successful overlap", &[]).await;
    let bob_group = create_runtime_group(&runtime, &bob_id, "failed overlap", &[]).await;
    let mut bob_events = runtime.subscribe();

    gate.arm(1);
    let successful_invite = spawn_invite(&runtime, alice_id, &alice_group, bob_id.clone());
    timeout(Duration::from_secs(10), gate.wait_for_blocked(1))
        .await
        .expect("successful invite should remain in flight at commit publication");

    let failed = runtime
        .invite_members(
            &bob_id,
            &bob_group,
            std::slice::from_ref(&missing_key_package_member),
        )
        .await;
    let failed = failed.unwrap();
    assert!(failed.operation.is_none());
    assert_eq!(failed.member_outcomes.len(), 1);
    assert_eq!(
        failed.member_outcomes[0].account_id_hex,
        missing_key_package_member
    );
    assert_eq!(failed.member_outcomes[0].selected_device_count, 0);
    gate.release();
    successful_invite
        .await
        .expect("successful invite task should not panic")
        .expect("alice invite should succeed");

    wait_for_group_join(&mut bob_events, &bob.account.account_id_hex, &alice_group).await;

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_marks_welcome_joined_groups_pending_until_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, _events) = create_joined_group(&runtime, "pending invite", &alice, &bob).await;
    let bob_label = bob.account.label;

    let group_id_hex = hex::encode(group_id.as_slice());
    let pending = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert!(pending.pending_confirmation);
    assert!(!pending.archived);
    assert!(pending.via_welcome_message_id_hex.is_some());
    assert_eq!(
        pending.welcomer_account_id_hex.as_deref(),
        Some(alice.account.account_id_hex.as_str())
    );

    let accepted =
        accept_group_invite_retrying_busy(&runtime, &bob.account.account_id_hex, &group_id)
            .await
            .unwrap();
    assert!(!accepted.pending_confirmation);
    assert!(!accepted.archived);

    // The accept path records its caller-visible phase on the runtime's
    // app-performance snapshot (mdk#1303). The retrying helper may have
    // logged busy rejections before this success, so assert the success side
    // only.
    let performance = runtime.app_performance_snapshot();
    assert!(
        performance.group_accept_invite.successes >= 1,
        "accept-invite phase must record the successful accept: {performance:?}"
    );

    let reloaded = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert!(!reloaded.pending_confirmation);
    assert!(!reloaded.archived);

    runtime.shutdown().await;
}

/// The account's timeline rows recording `subject_id_hex` being added to the
/// group, with their row ids.
fn member_added_rows(
    app: &MarmotApp,
    account: &str,
    group_id_hex: &str,
    subject_id_hex: &str,
) -> Vec<(String, storage_sqlite::GroupSystemEventProjection)> {
    app.timeline_messages_with_query(
        account,
        TimelineMessageQuery {
            group_id_hex: Some(group_id_hex.to_owned()),
            ..TimelineMessageQuery::default()
        },
    )
    .unwrap()
    .messages
    .into_iter()
    .filter_map(|message| {
        let event = message.group_system?;
        (event.system_type == "member_added"
            && event.subject_account_id_hex.as_deref() == Some(subject_id_hex))
        .then_some((message.message_id_hex, event))
    })
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_readd_after_remove_resurfaces_removed_member_group() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut events) =
        create_joined_group(&runtime, "readd after remove", &alice, &bob).await;
    let alice_id = alice.account.account_id_hex;
    let bob_id = bob.account.account_id_hex;
    let alice_label = alice.account.label;
    let bob_label = bob.account.label;

    let group_id_hex = hex::encode(group_id.as_slice());
    let first_pending = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert!(first_pending.pending_confirmation);
    let first_welcome_id = first_pending.via_welcome_message_id_hex.clone();
    accept_group_invite_retrying_busy(&runtime, &bob_id, &group_id)
        .await
        .unwrap();
    let accepted = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert!(!accepted.pending_confirmation);
    assert!(!accepted.archived);
    let duplicate_accept = accept_group_invite_retrying_busy(&runtime, &bob_id, &group_id)
        .await
        .expect_err("an already accepted member projection is not a pending invite");
    assert!(matches!(duplicate_accept, AppError::GroupInviteNotPending));

    runtime
        .remove_members(&alice_id, &group_id, std::slice::from_ref(&bob_id))
        .await
        .unwrap();
    wait_for_event(&mut events, |event| {
        matches!(
            event,
            MarmotAppEvent::GroupEvent(group_event)
                if group_event.account_id_hex == bob_id
                    && matches!(
                        &group_event.event,
                        cgka_traits::engine::GroupEvent::GroupStateChanged {
                            group_id: changed_group,
                            change:
                                cgka_traits::engine::GroupStateChange::MemberRemoved { member }
                                | cgka_traits::engine::GroupStateChange::MemberLeft { member },
                            ..
                        } if changed_group == &group_id
                            && hex::encode(member.as_slice()) == bob_id
                    )
        )
    })
    .await;
    assert!(
        !runtime
            .group_members(&bob_id, &group_id)
            .await
            .unwrap()
            .iter()
            .any(|member| member.member_id_hex == bob_id),
        "bob should be absent from his retained tombstoned record after removal"
    );

    runtime
        .set_group_archived(&bob_id, &group_id_hex, true)
        .await
        .expect("the terminal projection can remain archived while a stale invite action exists");
    let removed = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert_eq!(removed.self_membership, SelfMembership::Removed);
    assert!(
        !removed.pending_confirmation,
        "authoritative removal leaves no pending invite to accept"
    );
    assert!(removed.archived);
    assert!(
        member_added_rows(&app, &bob_label, &group_id_hex, &bob_id).is_empty(),
        "a first join records no add of the joiner"
    );
    let removed_bytes = serde_json::to_vec(&removed).unwrap();
    let mut stale_accept_events = runtime.subscribe();

    let stale_accept = accept_group_invite_retrying_busy(&runtime, &bob_id, &group_id)
        .await
        .expect_err("a terminal removed projection must reject stale invite acceptance");
    assert!(matches!(stale_accept, AppError::GroupInviteNotPending));
    let still_removed = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert_eq!(
        serde_json::to_vec(&still_removed).unwrap(),
        removed_bytes,
        "terminal invite refusal must leave the complete durable projection unchanged"
    );
    let success_update = timeout(Duration::from_millis(250), async {
        loop {
            match stale_accept_events.recv().await {
                Ok(MarmotAppEvent::GroupStateUpdated {
                    ref account_id_hex,
                    group_id: ref updated_group_id,
                    ..
                }) if account_id_hex == &bob_id && updated_group_id == &group_id => return,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime event channel closed while checking invite refusal")
                }
            }
        }
    })
    .await;
    assert!(
        success_update.is_err(),
        "a refused invite acceptance must not publish GroupStateUpdated"
    );

    runtime.shutdown().await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::default()
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let restart_accept = accept_group_invite_retrying_busy(&runtime, &bob_id, &group_id)
        .await
        .expect_err("restart must not make a terminal stale invite acceptable");
    assert!(matches!(restart_accept, AppError::GroupInviteNotPending));
    runtime
        .publish_key_package(&bob_id)
        .await
        .expect("restart must publish a fresh key package before a genuine re-invite");
    let mut events = runtime.subscribe();

    invite_member(&runtime, &alice_id, &group_id, &bob_id).await;
    wait_for_group_join(&mut events, &bob_id, &group_id).await;

    let readded = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert!(readded.pending_confirmation);
    assert!(!readded.archived);
    assert_eq!(
        readded.welcomer_account_id_hex.as_deref(),
        Some(alice_id.as_str())
    );
    assert_ne!(
        readded.via_welcome_message_id_hex, first_welcome_id,
        "a genuine re-add should carry a fresh Welcome id"
    );
    assert!(
        app.visible_groups(&bob_label)
            .unwrap()
            .iter()
            .any(|group| group.group_id_hex == group_id_hex),
        "the re-added group should be visible instead of stuck in the removed state"
    );
    // Bob joins from the Welcome and never reads the commit that re-added him,
    // so his timeline records the add itself: alice's row, under its id.
    let bob_rows = member_added_rows(&app, &bob_label, &group_id_hex, &bob_id);
    assert_eq!(bob_rows.len(), 1, "one add row for bob; got {bob_rows:?}");
    let (readded_row_id, readded_row) = &bob_rows[0];
    assert_eq!(
        readded_row.actor_account_id_hex.as_deref(),
        Some(alice_id.as_str())
    );
    // Hosts render membership rows only as authenticated group state.
    assert_eq!(
        readded_row.provenance,
        marmot_app::GroupSystemEventProvenance::AuthenticatedGroupState
    );
    let alice_rows = member_added_rows(&app, &alice_label, &group_id_hex, &bob_id);
    assert!(
        alice_rows.iter().any(|(id, _)| id == readded_row_id),
        "bob's row is the adder's row; alice holds {alice_rows:?}"
    );
    let readded_row_id = readded_row_id.clone();
    let bob_members = runtime.group_members(&bob_id, &group_id).await.unwrap();
    assert!(
        bob_members
            .iter()
            .any(|member| member.member_id_hex == bob_id),
        "bob should be a member again after the re-add; got {bob_members:?}"
    );

    accept_group_invite_retrying_busy(&runtime, &bob_id, &group_id)
        .await
        .unwrap();
    let accepted = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert_eq!(accepted.self_membership, SelfMembership::Member);
    assert!(!accepted.pending_confirmation);
    assert!(!accepted.archived);
    send_and_receive(
        &runtime,
        &mut events,
        &bob_id,
        &alice_id,
        &group_id,
        "hello after re-add",
    )
    .await;

    runtime.shutdown().await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url,
        MarmotAppConfig::default()
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let restarted = runtime
        .group_roster(&bob_id, &group_id)
        .await
        .expect("accepted re-invite must survive account-worker restart");
    assert_eq!(restarted.self_membership, SelfMembership::Member);
    let restarted_rows = member_added_rows(&app, &bob_label, &group_id_hex, &bob_id);
    assert_eq!(
        restarted_rows
            .iter()
            .map(|(id, _)| id.as_str())
            .collect::<Vec<_>>(),
        [readded_row_id.as_str()],
        "a restart adds no second add row"
    );
    let restarted_projection = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert!(!restarted_projection.pending_confirmation);
    assert!(!restarted_projection.archived);
    runtime.shutdown().await;
}

// Regression test for mdk#178: an external `set_group_archived` must not
// be reverted by the long-lived account worker's stale in-memory snapshot when
// the next inbound delivery re-persists the worker's `AccountState`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_archive_survives_subsequent_inbound_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut events) =
        create_joined_group(&runtime, "archive persistence", &alice, &bob).await;
    let bob_id = bob.account.account_id_hex;
    let bob_label = bob.account.label;

    let group_id_hex = hex::encode(group_id.as_slice());

    // Bob archives the chat. This must update the worker's authoritative
    // in-memory state, not just the database.
    let archived = runtime
        .set_group_archived(&bob_id, &group_id_hex, true)
        .await
        .unwrap();
    assert!(archived.archived);
    assert!(
        app.group(&bob_label, &group_id_hex)
            .unwrap()
            .unwrap()
            .archived
    );

    // A subsequent inbound delivery causes Bob's worker to re-persist its
    // in-memory snapshot via `save_state`. Before the fix, the stale snapshot
    // (archived = false) would clobber the archive flag.
    send_and_receive(
        &runtime,
        &mut events,
        &alice.account.account_id_hex,
        &bob_id,
        &group_id,
        "delivery after archive",
    )
    .await;

    // The archive flag must survive the delivery.
    let reloaded = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert!(
        reloaded.archived,
        "external archive must not be reverted by the worker's stale in-memory state"
    );
    assert!(
        !app.visible_groups(&bob_label)
            .unwrap()
            .iter()
            .any(|group| group.group_id_hex == group_id_hex),
        "archived chat must stay hidden from the visible chat list"
    );

    runtime.shutdown().await;
}

// Regression for the mdk#178 review: a local-signing account must NEVER
// fall back to a direct `MarmotApp::set_group_archived` write when the account
// worker is unavailable (e.g. a startup/reconcile failure). The direct write
// can race a freshly spawned worker holding the pre-archive snapshot and revert
// the flag again. Only an account that signs on no worker is allowed the
// direct-write path (mdk#3318). Here we make the worker
// unavailable by stopping the runtime and assert the toggle surfaces the error
// instead of silently persisting through the bypass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_archive_does_not_direct_write_when_worker_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    assert!(
        bob.account.local_signing,
        "this regression requires a local-signing account that owns a worker"
    );
    let (group_id, _events) =
        create_joined_group(&runtime, "archive bypass guard", &alice, &bob).await;
    let bob_label = bob.account.label;

    let group_id_hex = hex::encode(group_id.as_slice());
    assert!(
        !app.group(&bob_label, &group_id_hex)
            .unwrap()
            .unwrap()
            .archived
    );

    // Make the worker unavailable for the local-signing account. After shutdown
    // the runtime is stopping, so `worker_commands` fails before any worker
    // command can run.
    runtime.shutdown().await;

    // The archive toggle must propagate the worker error rather than taking the
    // old `Err(_) => direct write` fallback.
    let result = runtime
        .set_group_archived(&bob.account.account_id_hex, &group_id_hex, true)
        .await;
    assert!(
        result.is_err(),
        "local-signing archive toggle must surface the worker error, not direct-write the DB"
    );

    // Critically, the database must be untouched: the bypass path is exactly
    // what reintroduces the stale-snapshot revert this fix eliminates.
    assert!(
        !app.group(&bob_label, &group_id_hex)
            .unwrap()
            .unwrap()
            .archived,
        "archive must not be persisted via the direct-write bypass for a local-signing account"
    );
}

/// Log in an external-signer account, whose registered signer gives it a
/// running account worker.
async fn login_external_signer_with_worker(
    runtime: &MarmotAppRuntime,
    url: &str,
) -> AccountSetupResult {
    let keys = Keys::generate();
    let created = runtime
        .login_external_signer(
            keys.public_key().to_hex(),
            TestExternalAccountSigner { keys },
            AccountSetupRequest {
                default_relays: vec![endpoint(url)],
                bootstrap_relays: vec![endpoint(url)],
                inbox_relays: Vec::new(),
                discovery_relays: vec![endpoint(url)],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(created.account.external_signing && !created.account.local_signing);
    created
}

/// mdk#3318: archiving an external-signer account's chat goes through its
/// running worker, as for a local signer (mdk#178). A direct storage write
/// left the worker's in-memory record unarchived, and the worker's next save
/// of that group's record, here for an inbound rename commit, wrote
/// `archived = false` back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_signer_archive_survives_an_inbound_commit() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let alice = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let alice_id = alice.account.account_id_hex.clone();
    let bob = login_external_signer_with_worker(&runtime, &url).await;
    let bob_id = bob.account.account_id_hex.clone();
    let bob_label = bob.account.label.clone();
    let mut events = runtime.subscribe();

    let group_id = runtime
        .create_group(
            &alice_id,
            "external signer archive",
            std::slice::from_ref(&bob_id),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    wait_for_event(&mut events, |event| {
        matches!(
            event,
            MarmotAppEvent::GroupJoined { account_id_hex, group_id: joined_group, .. }
                if account_id_hex == &bob_id && joined_group == &group_id
        )
    })
    .await;
    let group_id_hex = hex::encode(group_id.as_slice());

    let archived = runtime
        .set_group_archived(&bob_id, &group_id_hex, true)
        .await
        .unwrap();
    assert!(archived.archived);

    // Bob's worker applies Alice's rename and saves the group's whole record.
    let mut bob_group = runtime
        .subscribe_group_state(&bob_id, &group_id_hex)
        .await
        .unwrap();
    runtime
        .update_group_profile(
            &alice_id,
            &group_id,
            Some("renamed after archive".to_owned()),
            None,
        )
        .await
        .unwrap();
    wait_for_group_state_update(&mut bob_group, |group| {
        group.profile.name == "renamed after archive"
    })
    .await;

    let stored = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert_eq!(stored.profile.name, "renamed after archive");
    assert!(
        stored.archived,
        "the worker's save of the renamed record must not unarchive the chat"
    );
    assert!(
        runtime
            .group_conversation_snapshot(&bob_id, &group_id)
            .await
            .unwrap()
            .group
            .archived,
        "the worker's own record must carry the archive"
    );
    runtime.shutdown().await;
}

/// mdk#3318: forgetting or deleting an external-signer account's group goes
/// through its running worker, as for a local signer. The worker drops the
/// group from its own state before the host hears of it. A direct storage
/// write left the worker holding the group's record: after a delete it kept
/// answering for the group, and after a forget it read the record and failed
/// in storage instead of not knowing the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_signer_forget_and_delete_go_through_the_accounts_worker() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);
    let account = login_external_signer_with_worker(&runtime, &url).await;
    let account_id = account.account.account_id_hex;

    for forget in [true, false] {
        let group = runtime
            .create_group(&account_id, "local only", &[], None)
            .await
            .unwrap()
            .operation
            .expect("a group with no other members");
        let group_hex = hex::encode(group.as_slice());
        runtime.group_mls_state(&account_id, &group).await.unwrap();
        let removed = if forget {
            runtime.forget_group_local(&account_id, &group).await
        } else {
            runtime.delete_group_local(&account_id, &group).await
        };
        assert!(removed.unwrap());
        let mls_state = runtime.group_mls_state(&account_id, &group).await;
        assert!(
            matches!(&mls_state, Err(AppError::UnknownGroup(id)) if *id == group_hex),
            "forget={forget}: the worker's published reads must not hold the removed group: {mls_state:?}"
        );
        let snapshot = runtime
            .group_conversation_snapshot(&account_id, &group)
            .await
            .map(|_| ());
        assert!(
            matches!(&snapshot, Err(AppError::UnknownGroup(id)) if *id == group_hex),
            "forget={forget}: the worker's published reads must not hold the removed group: {snapshot:?}"
        );
    }

    runtime.shutdown().await;
}

/// mdk#3318: an account that signs on no worker, here a signed-out external
/// signer, archives, forgets and deletes its chats in storage directly, and
/// the worker it signs back in with starts from those writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_out_account_archives_forgets_and_deletes_without_a_worker() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);
    let account = login_external_signer_with_worker(&runtime, &url).await;
    let account_id = account.account.account_id_hex;
    let mut groups = Vec::new();
    for name in ["archived", "forgotten", "deleted"] {
        groups.push(
            runtime
                .create_group(&account_id, name, &[], None)
                .await
                .unwrap()
                .operation
                .expect("a group with no other members"),
        );
    }
    let [archived, forgotten, deleted] = groups.try_into().unwrap();
    runtime
        .sign_out(&account_id, SignOutOptions::default())
        .await
        .unwrap();

    let record = runtime
        .set_group_archived(&account_id, &hex::encode(archived.as_slice()), true)
        .await
        .unwrap();
    assert!(record.archived);
    assert!(
        runtime
            .forget_group_local(&account_id, &forgotten)
            .await
            .unwrap()
    );
    assert!(
        runtime
            .delete_group_local(&account_id, &deleted)
            .await
            .unwrap()
    );

    assert!(runtime.sign_in_account(&account_id).await.unwrap().running);
    assert!(
        runtime
            .group_conversation_snapshot(&account_id, &archived)
            .await
            .unwrap()
            .group
            .archived
    );
    for removed in [forgotten, deleted] {
        let snapshot = runtime
            .group_conversation_snapshot(&account_id, &removed)
            .await
            .map(|_| ());
        assert!(
            matches!(&snapshot, Err(AppError::UnknownGroup(id))
                if *id == hex::encode(removed.as_slice())),
            "the new worker must start without the removed group: {snapshot:?}"
        );
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_declines_pending_invite_by_leaving_and_archiving() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut events) =
        create_joined_group(&runtime, "declined invite", &alice, &bob).await;
    let bob_id = bob.account.account_id_hex;
    let bob_label = bob.account.label;

    let group_id_hex = hex::encode(group_id.as_slice());
    let pending = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert!(pending.pending_confirmation);

    let declined = runtime
        .decline_group_invite(&bob_id, &group_id)
        .await
        .unwrap();
    assert_eq!(declined.summary.published, 1);
    assert!(!declined.group.pending_confirmation);
    assert!(declined.group.archived);
    wait_for_event(&mut events, |event| {
        matches!(
            event,
            MarmotAppEvent::GroupStateUpdated {
                account_id_hex,
                group_id: updated,
                ..
            } if account_id_hex == &bob_id && updated == &group_id
        ) || matches!(
            event,
            MarmotAppEvent::ProjectionUpdated(update)
                if update.account_id_hex == bob_id
                    && update.update.group_id_hex == group_id_hex
        )
    })
    .await;

    // Drain the leave's remaining projection work before comparing the full
    // durable row across a rejected stale acceptance. Alice commits Bob's
    // removal on her own worker, so wait for it to reach Bob's row as well.
    runtime.catch_up_accounts().await.unwrap();
    let reloaded = timeout(Duration::from_secs(10), async {
        loop {
            let group = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
            if group.member_count == Some(1) {
                break group;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Alice commits Bob's removal");
    assert_eq!(reloaded.self_membership, SelfMembership::Left);
    assert!(!reloaded.pending_confirmation);
    assert!(reloaded.archived);
    let reloaded_bytes = serde_json::to_vec(&reloaded).unwrap();
    let stale_accept = accept_group_invite_retrying_busy(&runtime, &bob_id, &group_id)
        .await
        .expect_err("a terminal left projection must reject stale invite acceptance");
    assert!(matches!(stale_accept, AppError::GroupInviteNotPending));
    let still_left = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert_eq!(
        serde_json::to_vec(&still_left).unwrap(),
        reloaded_bytes,
        "left invite refusal must leave the complete durable projection unchanged"
    );
    assert!(
        !app.visible_groups(&bob_label)
            .unwrap()
            .iter()
            .any(|group| group.group_id_hex == group_id_hex)
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_emits_live_messages_for_local_accounts_without_manual_sync() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    let bob_id = home.account("bob").unwrap().account_id_hex;

    let (_relay, app, _url) = mock_app(&dir).await;
    let mut bob_setup = app.client("bob").await.unwrap();
    bob_setup.publish_key_package().await.unwrap();
    drop(bob_setup);

    let runtime = MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.start().await.unwrap();

    let group_id = create_runtime_group(&runtime, "alice", "live", &["bob".to_owned()]).await;
    wait_for_group_join(&mut events, &bob_id, &group_id).await;

    let received = send_and_receive(
        &runtime,
        &mut events,
        "alice",
        &bob_id,
        &group_id,
        "hello through the app runtime",
    )
    .await;
    let group_hex = hex::encode(group_id.as_slice());
    let stored = runtime
        .message_by_id(
            &received.account_label,
            &group_hex,
            &received.message.message_id_hex,
        )
        .unwrap()
        .expect("ordinary inbound source is committed when the event arrives");
    assert!(stored.insert_order > 0);
    let page = runtime
        .messages_after_insert_order(
            &received.account_label,
            AppMessageQuery {
                group_id_hex: Some(group_hex),
                kinds: Some(vec![received.message.kind]),
                limit: Some(1),
            },
            0,
        )
        .unwrap();
    assert_eq!(page, [stored]);
    runtime.shutdown().await;
}

/// An agent's item reaches the person as a readable row, and the person's
/// answers and controls reach the agent as `MessageReceived` only once stored,
/// in their insertion order (mdk#3603), with no row of their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_carries_agent_items_and_requests() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let agent_id = home.create_account("alice").unwrap().account_id_hex;
    home.create_account("bob").unwrap();
    let bob_id = home.account("bob").unwrap().account_id_hex;

    let (_relay, app, _url) = mock_app(&dir).await;
    let mut bob_setup = app.client("bob").await.unwrap();
    bob_setup.publish_key_package().await.unwrap();
    drop(bob_setup);

    let runtime = MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.start().await.unwrap();
    let group_id = create_runtime_group(&runtime, "alice", "agent", &["bob".to_owned()]).await;
    wait_for_group_join(&mut events, &bob_id, &group_id).await;
    let group_hex = hex::encode(group_id.as_slice());
    let tag = |parts: &[&str]| {
        parts
            .iter()
            .map(|part| (*part).to_owned())
            .collect::<Vec<_>>()
    };

    let item = runtime
        .send_custom_event(
            "alice",
            &group_id,
            marmot_app::MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            vec![
                tag(&["v", "1"]),
                tag(&["state", "waiting"]),
                tag(&["title", "Allow this command?"]),
                tag(&["harness", "codex"]),
                tag(&["item_id", "call-1"]),
                tag(&["seq", "3"]),
                tag(&["fields", r#"{"type":"approval","body":{}}"#]),
            ],
            "Allow `ls`?".to_owned(),
        )
        .await
        .unwrap();
    let item_id = item.message_ids[0].clone();
    wait_for_event(&mut events, |event| {
        matches!(
            event,
            MarmotAppEvent::MessageReceived(message)
                if message.account_id_hex == bob_id && message.message.message_id_hex == item_id
        )
    })
    .await;
    let row = runtime
        .timeline_message("bob", &group_hex, &item_id)
        .unwrap()
        .expect("the person sees the item");
    let parsed = row.agent_item.expect("a readable item");
    assert_eq!(parsed.item_type, "approval");
    assert!(parsed.alerts());

    let mut sent = Vec::new();
    for (choice, words) in [("allow", "Allow once"), ("deny", "Deny")] {
        let request = runtime
            .send_custom_event(
                "bob",
                &group_id,
                marmot_app::MARMOT_APP_EVENT_KIND_AGENT_REQUEST,
                vec![
                    tag(&["p", &agent_id]),
                    tag(&["e", &item_id]),
                    tag(&[
                        "details",
                        &format!(r#"{{"action":"choice","choice":"{choice}"}}"#),
                    ]),
                ],
                words.to_owned(),
            )
            .await
            .unwrap();
        sent.push(request.message_ids[0].clone());
    }
    // Whatever order the relay delivers them in, each is announced after it is
    // stored, and in the order it was stored.
    let mut seen_orders = Vec::new();
    let mut announced = Vec::new();
    while announced.len() < sent.len() {
        let received = wait_for_event(&mut events, |event| {
            matches!(
                event,
                MarmotAppEvent::MessageReceived(message)
                    if message.account_id_hex == agent_id
                        && sent.contains(&message.message.message_id_hex)
                        && !announced.contains(&message.message.message_id_hex)
            )
        })
        .await;
        let MarmotAppEvent::MessageReceived(received) = received else {
            unreachable!()
        };
        let id = &received.message.message_id_hex;
        announced.push(id.clone());
        assert_eq!(
            received.message.kind,
            marmot_app::MARMOT_APP_EVENT_KIND_AGENT_REQUEST
        );
        let request = marmot_app::AgentRequest::from_tags(&received.message.tags).unwrap();
        assert_eq!(request.agent_pubkey_hex, agent_id);
        assert_eq!(
            request.item_message_id_hex.as_deref(),
            Some(item_id.as_str())
        );
        let stored = runtime
            .message_by_id("alice", &group_hex, id)
            .unwrap()
            .expect("stored before it is announced");
        seen_orders.push(stored.insert_order);
        assert!(
            runtime
                .timeline_message("alice", &group_hex, id)
                .unwrap()
                .is_none(),
            "an answer or a control has no row"
        );
    }
    assert!(seen_orders.windows(2).all(|pair| pair[0] < pair[1]));
    let page = runtime
        .messages_after_insert_order(
            "alice",
            AppMessageQuery {
                group_id_hex: Some(group_hex.clone()),
                kinds: Some(vec![marmot_app::MARMOT_APP_EVENT_KIND_AGENT_REQUEST]),
                limit: Some(10),
            },
            0,
        )
        .unwrap();
    assert_eq!(
        page.iter()
            .map(|message| message.message_id_hex.clone())
            .collect::<Vec<_>>(),
        announced,
        "the stored order is the announced order"
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_starts_directory_subscriptions_for_known_users() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);
    create_network_ready_identity(&runtime, relay_setup(&url)).await;

    runtime.start().await.unwrap();

    let health = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let health = runtime.shared_services().relay_plane().relay_health().await;
            if health.directory_active_subscriptions == 2
                // A relay recovery can legitimately complete another rebuild
                // before this poll observes the initial one. This counter is
                // monotonic, so waiting for exact equality races that recovery.
                && health.directory_completed_subscription_syncs >= 1
            {
                break health;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("directory subscriptions should complete asynchronously");
    assert_eq!(health.directory_active_subscriptions, 2);
    assert!(health.directory_completed_subscription_syncs >= 1);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_sync_worker_ingests_profile_metadata_events() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let setup = create_network_ready_identity(&runtime, relay_setup(&url)).await;

    runtime.start().await.unwrap();
    // `create_identity` publishes a default profile (kind-0) for this account at
    // ~now, and the directory keeps only the *newer* of two profiles (ties go to
    // the cached copy, mdk#206). Stamp the test profile a minute ahead so
    // it deterministically wins regardless of how fast `start()` returns —
    // `start()` no longer blocks on the account worker's initial catch-up, so the
    // two profiles can otherwise land in the same wall-clock second and tie. The
    // offset must stay within `directory_max_future_skew` (5 min) or the event is
    // rejected as future-dated.
    publish_profile_at(
        &AccountHome::open(dir.path()),
        &setup.account.label,
        &url,
        "sync-alice",
        test_unix_now_seconds() + 60,
    )
    .await;

    timeout(Duration::from_secs(5), async {
        loop {
            let name = app
                .directory()
                .directory_entry_for_account_id(&setup.account.account_id_hex)
                .unwrap()
                .and_then(|entry| entry.profile)
                .and_then(|profile| profile.name);
            if name.as_deref() == Some("sync-alice") {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("directory profile ingested");
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_sync_worker_caches_follow_edges_without_promoting_follows() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let setup = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let followed = format!("{:064x}", 77);

    runtime.start().await.unwrap();
    let initial_follow_list_timestamp = app
        .directory()
        .directory_entry_for_account_id(&setup.account.account_id_hex)
        .unwrap()
        .expect("directory entry for the local account")
        .follows_created_at;
    publish_follow_list_at(
        &AccountHome::open(dir.path()),
        &setup.account.label,
        &url,
        std::slice::from_ref(&followed),
        // The directory accepts only contact lists newer than the initial list.
        initial_follow_list_timestamp + 1,
    )
    .await;

    // The local account's own contact list is ingested and its follow edges are
    // cached on the account's directory entry for bounded search, but the
    // followed pubkey must NOT be promoted into a known directory entry: doing
    // so would feed the unbounded transitive social-graph crawl (mdk#687).
    timeout(Duration::from_secs(5), async {
        loop {
            let cached_follow = app
                .directory()
                .directory_entry_for_account_id(&setup.account.account_id_hex)
                .unwrap()
                .is_some_and(|entry| entry.follows.contains(&followed));
            if cached_follow {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("follow edge cached on the account's own directory entry");

    assert!(
        app.directory()
            .directory_entry_for_account_id(&followed)
            .unwrap()
            .is_none(),
        "ingested follows must not be promoted into known directory entries"
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_message_subscription_returns_snapshot_then_live_updates() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut events) =
        create_joined_group(&runtime, "message subscriptions", &alice, &bob).await;
    let bob_id = bob.account.account_id_hex;

    send_and_receive(
        &runtime,
        &mut events,
        &alice.account.account_id_hex,
        &bob_id,
        &group_id,
        "already projected",
    )
    .await;

    let group_id_hex = hex::encode(group_id.as_slice());
    let mut subscription = runtime
        .subscribe_messages(
            &bob_id,
            AppMessageQuery {
                group_id_hex: Some(group_id_hex),
                kinds: None,
                limit: Some(10),
            },
        )
        .await
        .unwrap();
    assert_eq!(subscription.snapshot.len(), 1);
    assert_eq!(subscription.snapshot[0].plaintext, "already projected");

    runtime
        .send_message(
            &alice.account.account_id_hex,
            &group_id,
            b"live through runtime subscription".to_vec(),
        )
        .await
        .unwrap();
    wait_for_message_update(&mut subscription, |update| {
        matches!(
            update,
            RuntimeMessageUpdate::Message(message)
                if message.account_id_hex == bob_id
                    && message.message.group_id == group_id
                    && message.message.plaintext == "live through runtime subscription"
        )
    })
    .await;

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_message_subscription_kinds_filter_applies_to_live_updates() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut events) =
        create_joined_group(&runtime, "kind-filtered subscription", &alice, &bob).await;
    let bob_id = bob.account.account_id_hex;

    const CUSTOM_KIND: u64 = 30100;
    let group_id_hex = hex::encode(group_id.as_slice());
    let mut subscription = runtime
        .subscribe_messages(
            &bob_id,
            AppMessageQuery {
                group_id_hex: Some(group_id_hex),
                kinds: Some(vec![CUSTOM_KIND]),
                limit: None,
            },
        )
        .await
        .unwrap();
    assert!(subscription.snapshot.is_empty());

    // A chat message (kind 9) does not match the filter and must not reach
    // the subscriber.
    send_and_receive(
        &runtime,
        &mut events,
        &alice.account.account_id_hex,
        &bob_id,
        &group_id,
        "filtered out chat",
    )
    .await;

    runtime
        .send_custom_event(
            &alice.account.account_id_hex,
            &group_id,
            CUSTOM_KIND,
            Vec::new(),
            "matching custom event".to_owned(),
        )
        .await
        .unwrap();

    // The chat event was published before the custom one over the same
    // pipeline, so a broken filter would deliver it first: the first live
    // update must be the kind-matching custom event.
    let update = timeout(Duration::from_secs(5), subscription.recv())
        .await
        .expect("live update")
        .expect("subscription update");
    assert!(
        matches!(
            &update,
            RuntimeMessageUpdate::Message(message)
                if message.account_id_hex == bob_id
                    && message.message.kind == CUSTOM_KIND
                    && message.message.plaintext == "matching custom event"
        ),
        "first live update must be the kind-matching custom event, got {update:?}",
    );

    runtime.shutdown().await;
}

async fn wait_for_event<F>(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    matches_event: F,
) -> MarmotAppEvent
where
    F: FnMut(&MarmotAppEvent) -> bool,
{
    wait_for_event_within(events, Duration::from_secs(5), matches_event).await
}

async fn wait_for_event_within<F>(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    budget: Duration,
    mut matches_event: F,
) -> MarmotAppEvent
where
    F: FnMut(&MarmotAppEvent) -> bool,
{
    timeout(budget, async {
        loop {
            let event = events.recv().await.unwrap();
            if matches_event(&event) {
                return event;
            }
        }
    })
    .await
    .expect("runtime event")
}

async fn wait_for_notification<F>(
    subscription: &mut RuntimeNotificationsSubscription,
    mut matches_update: F,
) -> marmot_app::NotificationUpdate
where
    F: FnMut(&marmot_app::NotificationUpdate) -> bool,
{
    timeout(Duration::from_secs(8), async {
        loop {
            let update = subscription.recv().await.expect("notification update");
            if matches_update(&update) {
                return update;
            }
        }
    })
    .await
    .expect("notification update")
}

async fn wait_for_message_update<F>(
    subscription: &mut marmot_app::RuntimeMessagesSubscription,
    mut matches_update: F,
) -> RuntimeMessageUpdate
where
    F: FnMut(&RuntimeMessageUpdate) -> bool,
{
    timeout(Duration::from_secs(5), async {
        loop {
            let update = subscription.recv().await.expect("message update");
            if matches_update(&update) {
                return update;
            }
        }
    })
    .await
    .expect("runtime message update")
}

async fn wait_for_timeline_update<F>(
    subscription: &mut marmot_app::RuntimeTimelineMessagesSubscription,
    mut matches_update: F,
) -> marmot_app::RuntimeTimelineMessageUpdate
where
    F: FnMut(&marmot_app::RuntimeTimelineMessageUpdate) -> bool,
{
    timeout(Duration::from_secs(5), async {
        loop {
            let update = subscription.recv().await.expect("timeline update");
            if matches_update(&update) {
                return update;
            }
        }
    })
    .await
    .expect("runtime timeline update")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_chat_and_group_state_subscriptions_stream_projection_updates() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;

    let mut bob_chats = runtime
        .subscribe_chats(&bob.account.account_id_hex, false)
        .await
        .unwrap();
    assert!(bob_chats.snapshot.is_empty());

    let group_id = create_pair_group(&runtime, "runtime chats", &alice, &bob).await;
    let group_id_hex = hex::encode(group_id.as_slice());
    let chat = wait_for_chat_update(&mut bob_chats, |chat| chat.group_id_hex == group_id_hex).await;
    assert_eq!(chat.profile.name, "runtime chats");

    let mut group_state = runtime
        .subscribe_group_state(&bob.account.account_id_hex, &group_id_hex)
        .await
        .unwrap();
    assert_eq!(group_state.snapshot.group_id_hex, group_id_hex);

    runtime
        .update_group_profile(
            &alice.account.account_id_hex,
            &group_id,
            Some("renamed runtime chat".to_owned()),
            None,
        )
        .await
        .unwrap();
    let updated = wait_for_group_state_update(&mut group_state, |group| {
        group.profile.name == "renamed runtime chat"
    })
    .await;
    assert_eq!(updated.group_id_hex, group_id_hex);

    runtime.shutdown().await;
}

/// A member send that lands while a peer's rename commit sits in the
/// convergence collection window folds that commit inside the send, so its
/// group events surface through the send's effects rather than the inbound
/// ingest or scheduled-convergence seams. The runtime must still broadcast
/// them: bob's group-state subscription has to observe the rename even though
/// his own send — not a receive — applied it.
///
/// This regression uses explicit test-policy overrides to create the precise
/// post-cutoff/pre-scheduler state. Cross-account catch-up is best-effort, so
/// the test witnesses the rename's commit edge in bob's durable active
/// pass before allowing its engine cutoff to elapse while holding the
/// scheduled worker for 60s. The send is therefore the only operation that can
/// move bob's durable row from the old name to the new one, and the
/// subscription must update within 5s, well before scheduled convergence can
/// provide an alternate broadcasting seam.
#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_state_subscription_observes_rename_applied_during_interleaved_send() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (_relay, url) = mock_relay().await;
    assert_retained_rename_during_send(
        &dir,
        url,
        "interleaved send",
        "renamed during retained send",
        b"bob interleaved",
        None,
    )
    .await;
}

/// Same interleaving as
/// `group_state_subscription_observes_rename_applied_during_interleaved_send`,
/// but bob's own outbound publish is rejected by the relay. A send that folds
/// the retained rename commit has durably applied it before the publish
/// attempt, so the commit's group events must reach the subscription even
/// when the message itself hard-fails: the witnessed round requires the
/// injected publish error plus the immediate post-send row flip, and the
/// subscription assertion runs while the relay still rejects bob's publishes,
/// so the queued-drain seam stays blocked and cannot deliver the rename on a
/// build that drops send-applied events.
#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_state_subscription_observes_rename_applied_during_failed_send() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let reject_armed = Arc::new(AtomicBool::new(false));
    // Publish the enforced cap, like the interleaved-send sibling's relay. A
    // relay with no NIP-11 page leaves bob's post-join group REQ unprovable
    // when it is answered after alice's rename is stored: the unknown-cap
    // replay fence then holds the rename for longer than the retention wait,
    // which is a different contract with its own tests.
    let (_relay, url) = limited_relay::relay_publishing_with(
        app_relay_builder().write_policy(RejectGroupMessagesWhileArmed(reject_armed.clone())),
        Some(500),
    )
    .await;
    assert_retained_rename_during_send(
        &dir,
        url,
        "failed send fold",
        "renamed during rejected send",
        b"bob rejected",
        Some(&reject_armed),
    )
    .await;
}

#[cfg(marmot_app_feature = "test-policy-overrides")]
fn assert_retained_rename_during_send<'a>(
    dir: &'a tempfile::TempDir,
    url: String,
    name: &'a str,
    renamed: &'a str,
    message: &'a [u8],
    reject_armed: Option<&'a AtomicBool>,
) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            url.clone(),
            MarmotAppConfig::default()
                .with_allow_loopback_blob_endpoints(true)
                .with_allow_loopback_relay_endpoints(true)
                .with_dev_settlement_quiescence_ms(100)
                .with_dev_scheduled_convergence_delay_ms(60_000),
        );
        let runtime = MarmotAppRuntime::new(app.clone());
        let (alice, bob) = create_pair(&runtime, &url).await;
        let (group_id, _events) = create_joined_group(&runtime, name, &alice, &bob).await;
        let alice_id = alice.account.account_id_hex;
        let bob_id = bob.account.account_id_hex;
        let group_id_hex = hex::encode(group_id.as_slice());

        let mut group_state = runtime
            .subscribe_group_state(&bob_id, &group_id_hex)
            .await
            .unwrap();

        let source_epoch = runtime
            .group_mls_state(&bob_id, &group_id)
            .await
            .unwrap()
            .epoch;
        let rename_summary = runtime
            .update_group_profile(&alice_id, &group_id, Some(renamed.to_owned()), None)
            .await
            .unwrap();
        assert!(rename_summary.published > 0, "the rename must be published");
        wait_for_retained_commit_cutoff(&app, &bob.account.label, &group_id, source_epoch).await;
        assert_ne!(
            row_title(&app, &bob.account.label, &group_id_hex).as_deref(),
            Some(renamed),
            "the test scheduler delay must hold the post-cutoff rename"
        );

        if let Some(armed) = reject_armed {
            armed.store(true, Ordering::Relaxed);
        }
        let send_result = runtime
            .send_message(&bob_id, &group_id, message.to_vec())
            .await;
        let fold_message = if reject_armed.is_some() {
            assert!(
                matches!(send_result, Err(AppError::Publish(_))),
                "the folded send must reach the injected hard-publish failure"
            );
            "the failed send must still synchronously fold the retained rename"
        } else {
            let summary = send_result.unwrap();
            assert!(
                summary.published > 0,
                "the interleaved send must publish rather than queue"
            );
            "the send must synchronously fold the retained rename"
        };
        assert_eq!(
            row_title(&app, &bob.account.label, &group_id_hex).as_deref(),
            Some(renamed),
            "{fold_message}"
        );

        // The fold consumed the retained commit. Keep rejection armed through
        // the update so a queued send cannot broadcast the rename instead.
        let updated =
            wait_for_group_state_update(&mut group_state, |group| group.profile.name == renamed)
                .await;
        assert_eq!(updated.group_id_hex, group_id_hex);
        if let Some(armed) = reject_armed {
            armed.store(false, Ordering::Relaxed);
        }
        runtime.shutdown().await;
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_timeline_subscription_reopen_keeps_local_sent_message() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let alice_id = alice.account.account_id_hex.clone();

    let group_id = create_pair_group(&runtime, "runtime timeline", &alice, &bob).await;
    let group_id_hex = hex::encode(group_id.as_slice());
    let query = TimelineMessageQuery {
        group_id_hex: Some(group_id_hex.clone()),
        ..TimelineMessageQuery::default()
    };
    let mut timeline = runtime
        .subscribe_timeline_messages(&alice_id, query.clone())
        .await
        .unwrap();
    assert!(timeline.take_snapshot().messages.is_empty());

    runtime
        .send_message(&alice_id, &group_id, b"persist through reopen".to_vec())
        .await
        .unwrap();
    let update = wait_for_timeline_update(&mut timeline, |update| {
        matches!(
            update,
            marmot_app::RuntimeTimelineMessageUpdate::Projection(projection)
                if projection.update.timeline_messages.iter().any(|message| {
                    message.direction == "sent" && message.plaintext == "persist through reopen"
                })
        )
    })
    .await;
    assert!(matches!(
        update,
        marmot_app::RuntimeTimelineMessageUpdate::Projection(_)
    ));
    drop(timeline);

    let reopened = runtime
        .subscribe_timeline_messages(&alice_id, query)
        .await
        .unwrap();
    let reopened_snapshot = reopened.take_snapshot();
    assert_eq!(reopened_snapshot.messages.len(), 1);
    assert_eq!(reopened_snapshot.messages[0].direction, "sent");
    assert_eq!(reopened_snapshot.messages[0].sender, alice_id);
    assert_eq!(
        reopened_snapshot.messages[0].plaintext,
        "persist through reopen"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_timeline_subscription_paginates_backwards_through_real_store() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let alice_id = alice.account.account_id_hex.clone();

    let group_id = create_pair_group(&runtime, "runtime pagination", &alice, &bob).await;
    let group_id_hex = hex::encode(group_id.as_slice());

    // Five messages, oldest to newest. (Intra-second `timeline_at` ties are
    // possible, so the test asserts counts/flags/membership, not exact order.)
    for index in 0..5 {
        runtime
            .send_message(&alice_id, &group_id, format!("m{index}").into_bytes())
            .await
            .unwrap();
    }

    let full_query = TimelineMessageQuery {
        group_id_hex: Some(group_id_hex.clone()),
        ..TimelineMessageQuery::default()
    };
    timeout(Duration::from_secs(5), async {
        loop {
            let page = runtime
                .timeline_messages_with_query(&alice_id, full_query.clone())
                .unwrap();
            if page.messages.len() == 5 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("five messages materialized in the store");

    // Subscribe with a window of two: the snapshot holds the two newest, with
    // older history available and no gap to the head.
    let query = TimelineMessageQuery {
        group_id_hex: Some(group_id_hex.clone()),
        pagination: TimelinePagination {
            limit: Some(2),
            ..TimelinePagination::default()
        },
        ..TimelineMessageQuery::default()
    };
    let timeline = runtime
        .subscribe_timeline_messages(&alice_id, query)
        .await
        .unwrap();
    let snapshot = timeline.take_snapshot();
    assert_eq!(snapshot.messages.len(), 2);
    assert!(snapshot.has_more_before);
    assert!(!snapshot.has_more_after);

    // Page backward: the window grows to the four newest, still with older
    // history and no gap to the head.
    let page = timeline.paginate_backwards(2).await.unwrap();
    assert_eq!(page.messages.len(), 4);
    assert!(page.has_more_before);
    assert!(!page.has_more_after);
    assert!(timeline_plaintexts_unique(&page));

    // Page backward again: the whole history is loaded; no more older history.
    let page = timeline.paginate_backwards(2).await.unwrap();
    assert_eq!(page.messages.len(), 5);
    assert!(!page.has_more_before);
    assert!(!page.has_more_after);
    assert!(timeline_plaintexts_unique(&page));
    let loaded: std::collections::BTreeSet<String> = page
        .messages
        .iter()
        .map(|message| message.plaintext.clone())
        .collect();
    assert_eq!(
        loaded,
        ["m0", "m1", "m2", "m3", "m4"]
            .into_iter()
            .map(String::from)
            .collect()
    );

    // A further call past the start is a no-op.
    let page = timeline.paginate_backwards(2).await.unwrap();
    assert_eq!(page.messages.len(), 5);
    assert!(!page.has_more_before);

    runtime.shutdown().await;
}

fn timeline_plaintexts_unique(page: &marmot_app::TimelinePage) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    page.messages
        .iter()
        .all(|message| seen.insert(message.message_id_hex.clone()))
}

async fn wait_for_chat_update<F>(
    subscription: &mut marmot_app::RuntimeChatsSubscription,
    mut matches_update: F,
) -> marmot_app::AppGroupRecord
where
    F: FnMut(&marmot_app::AppGroupRecord) -> bool,
{
    timeout(Duration::from_secs(5), async {
        loop {
            let update = subscription.recv().await.expect("chat update");
            if matches_update(&update) {
                return update;
            }
        }
    })
    .await
    .expect("runtime chat update")
}

/// Witness a rename admitted at the receiver's current epoch before waiting
/// out its cutoff. A completed best-effort catch-up and an unchanged title do
/// not prove delivery. Passive reads leave the send as the only settling seam.
#[cfg(marmot_app_feature = "test-policy-overrides")]
async fn wait_for_retained_commit_cutoff(
    app: &MarmotApp,
    label: &str,
    group_id: &GroupId,
    source_epoch: u64,
) {
    use cgka_traits::convergence_pass::{ConvergencePassMemberRole, ConvergencePassPhase};

    let pass = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(pass) = app.convergence_pass_for_test(label, group_id).unwrap()
                && matches!(
                    pass.phase,
                    ConvergencePassPhase::Collecting | ConvergencePassPhase::Frozen
                )
                && pass.base_epoch.0 == source_epoch
                && pass.members.iter().any(|member| {
                    member.role == ConvergencePassMemberRole::CommitEdge
                        && member.source_epoch == source_epoch
                })
            {
                break pass;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("receiver must retain the rename in its active pass");
    // Wait a full observed pass window using a monotonic timer, avoiding any
    // assumption about how long publication/catch-up took or wall-clock phase.
    sleep(Duration::from_millis(
        pass.cutoff_monotonic_ms()
            .saturating_sub(pass.opened_monotonic_ms)
            .saturating_add(1),
    ))
    .await;
}

/// Current chat-list row title for one group, read fresh from the projection
/// (rebuilt on read after any state save). Used as the durable witness that a
/// group-state commit has been applied locally.
#[cfg(marmot_app_feature = "test-policy-overrides")]
fn row_title(app: &MarmotApp, label: &str, group_id_hex: &str) -> Option<String> {
    app.chat_list_row(label, group_id_hex)
        .unwrap()
        .map(|row| row.title)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(marmot_app_feature = "test-policy-overrides")]
async fn accepted_disband_finishes_for_both_members_without_followup_commands() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (_relay, url) = mock_relay().await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_dev_settlement_quiescence_ms(100),
    );
    let runtime = MarmotAppRuntime::new(app);
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, _events) = create_joined_group(&runtime, "closure", &alice, &bob).await;
    let alice_id = alice.account.account_id_hex;
    let bob_id = bob.account.account_id_hex;
    runtime.catch_up_accounts().await.unwrap();
    let group_id_hex = hex::encode(group_id.as_slice());
    let mut alice_state = runtime
        .subscribe_group_state(&alice_id, &group_id_hex)
        .await
        .unwrap();
    let mut bob_state = runtime
        .subscribe_group_state(&bob_id, &group_id_hex)
        .await
        .unwrap();

    let request = runtime.disband_group(&alice_id, &group_id).await.unwrap();
    assert!(matches!(
        request,
        marmot_app::AppDisbandRequest::Pending { .. }
    ));
    // Only observe: no sends, explicit catch-up or manual convergence calls
    // may rescue the accepted request's autonomous scheduling.
    async fn observe_closure(
        state: &mut marmot_app::RuntimeGroupStateSubscription,
        role: &str,
    ) -> bool {
        let mut last = state.snapshot.clone();
        let completed = timeout(Duration::from_secs(20), async {
            while !last.disbanded {
                last = state.recv().await.expect("group state stream stays open");
            }
        })
        .await;
        assert!(completed.is_ok(), "{role} did not observe terminal disband");
        last.disbanded
    }
    let (alice_group, bob_group) = tokio::join!(
        observe_closure(&mut alice_state, "admin"),
        observe_closure(&mut bob_state, "member"),
    );
    assert!(alice_group && bob_group);
    runtime.shutdown().await;
}

async fn wait_for_group_state_update<F>(
    subscription: &mut marmot_app::RuntimeGroupStateSubscription,
    mut matches_update: F,
) -> marmot_app::AppGroupRecord
where
    F: FnMut(&marmot_app::AppGroupRecord) -> bool,
{
    timeout(Duration::from_secs(5), async {
        loop {
            let update = subscription.recv().await.expect("group state update");
            if matches_update(&update) {
                return update;
            }
        }
    })
    .await
    .expect("runtime group state update")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_runtime_exchanges_messages_without_lab() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    let alice_id = home.account("alice").unwrap().account_id_hex;

    let (_relay, app, _url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "general", &["bob"]).await;

    let joined = bob.sync().await.unwrap();
    assert_eq!(joined.joined_groups, vec![group_id.clone()]);

    alice
        .send(&group_id, b"hello from app runtime")
        .await
        .unwrap();

    let received = bob.sync().await.unwrap();
    assert_eq!(received.messages.len(), 1);
    assert_eq!(received.messages[0].sender, alice_id);
    assert_eq!(
        received.messages[0].sender_display_name.as_deref(),
        Some("alice")
    );
    assert_eq!(received.messages[0].group_id, group_id);
    assert_eq!(received.messages[0].plaintext, "hello from app runtime");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_removal_suppresses_account_unread_while_peer_removal_advances_it() {
    // mdk#573: the projection-only account unread aggregate must exclude groups
    // the local account left / was removed from. Issue #822 additionally makes
    // a peer removal visible chat-list activity for observers who remain.
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_account = home.create_account("alice").unwrap();
    let bob_account = home.create_account("bob").unwrap();
    let carol_account = home.create_account("carol").unwrap();

    let (_relay, app, _url) = mock_app(&dir).await;
    let clock = marmot_app::ManualSessionClock::from_system_now();
    let app = app.with_session_clock_for_test(clock.clone());
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut carol = app.client("carol").await.unwrap();
    carol.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "departures", &["bob", "carol"]).await;
    bob.sync().await.unwrap();
    carol.sync().await.unwrap();

    // Account attention excludes invitations until explicitly accepted.
    bob.accept_group_invite(&group_id).unwrap();
    carol.accept_group_invite(&group_id).unwrap();

    let group_id_hex = hex::encode(group_id.as_slice());

    // Establish a read baseline on existing history for bob and carol, then send
    // a fresh message so it lands as unread for both observers. `timeline_at` is
    // second-granular and the read watermark is set from the baseline message's
    // timestamp, so the unread message must land in a strictly later second to
    // advance past the watermark; wait out the current second before sending it.
    alice.send(&group_id, b"baseline").await.unwrap();
    bob.sync().await.unwrap();
    carol.sync().await.unwrap();
    app.initialize_chat_read_state("bob", &group_id_hex)
        .unwrap();
    app.initialize_chat_read_state("carol", &group_id_hex)
        .unwrap();

    clock.advance_secs(2);
    alice.send(&group_id, b"unread one").await.unwrap();

    let unread_for = |account_id_hex: &str| {
        app.account_unread_summary()
            .unwrap()
            .into_iter()
            .find(|summary| summary.account_id_hex == account_id_hex)
            .map(|summary| summary.unread_count)
            .unwrap_or(0)
    };

    // Relay delivery is asynchronous, so a single `sync()` poll can return before
    // the message lands. Poll each observer until the expected unread state
    // materializes (bounded by a deadline) so the test is order-independent under
    // CI's serial `--test-threads=1` run.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        bob.sync().await.unwrap();
        carol.sync().await.unwrap();
        if unread_for(&bob_account.account_id_hex) == 1
            && unread_for(&carol_account.account_id_hex) == 1
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for bob and carol to each register one unread before any removal"
        );
        sleep(Duration::from_millis(50)).await;
    }
    let _ = &alice_account;

    // Alice removes carol. From carol's perspective this is a self-removal; from
    // bob's it is a peer removal.
    alice.remove_members(&group_id, &["carol"]).await.unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        bob.sync().await.unwrap();
        carol.sync().await.unwrap();
        if unread_for(&bob_account.account_id_hex) != 2 {
            clock.advance_ms(marmot_session::V1_SETTLEMENT_QUIESCENCE_MS + 1);
            bob.retry_group_convergence(&group_id).await.unwrap();
        }
        if unread_for(&carol_account.account_id_hex) != 0 {
            clock.advance_ms(marmot_session::V1_SETTLEMENT_QUIESCENCE_MS + 1);
            carol.retry_group_convergence(&group_id).await.unwrap();
        }
        // Carol's self-removal must zero her summary. Bob remains a member, so
        // the peer-removal system row advances his existing unread count.
        if unread_for(&carol_account.account_id_hex) == 0
            && unread_for(&bob_account.account_id_hex) == 2
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for carol's self-removal to suppress while bob sees peer-removal activity"
        );
        sleep(Duration::from_millis(50)).await;
    }

    assert_eq!(
        unread_for(&carol_account.account_id_hex),
        0,
        "carol's self-removal must suppress her account unread total"
    );
    assert_eq!(
        unread_for(&bob_account.account_id_hex),
        2,
        "a peer removal must advance bob's unread total while he remains a member"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_leave_suppresses_account_unread_total() {
    // mdk#573 review follow-up: a locally initiated leave departs the
    // group just like an observed self-removal, but the leaver's own relay echo
    // is skipped, so `observe_account_device_effects` never fires for it. The
    // leave path itself must suppress the account unread aggregate, otherwise a
    // frozen unread row for the left group keeps inflating the leaver's total.
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_account = home.create_account("bob").unwrap();

    let (_relay, app, _url) = mock_app(&dir).await;
    let clock = marmot_app::ManualSessionClock::from_system_now();
    let app = app.with_session_clock_for_test(clock.clone());
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "departures", &["bob"]).await;
    bob.sync().await.unwrap();

    // Account attention excludes invitations until explicitly accepted.
    bob.accept_group_invite(&group_id).unwrap();

    let group_id_hex = hex::encode(group_id.as_slice());

    // Establish a read baseline for bob, then send a fresh message in a strictly
    // later second so it advances past the second-granular read watermark and
    // lands as unread.
    alice.send(&group_id, b"baseline").await.unwrap();
    bob.sync().await.unwrap();
    app.initialize_chat_read_state("bob", &group_id_hex)
        .unwrap();

    clock.advance_secs(2);
    alice.send(&group_id, b"unread one").await.unwrap();

    let unread_for = |account_id_hex: &str| {
        app.account_unread_summary()
            .unwrap()
            .into_iter()
            .find(|summary| summary.account_id_hex == account_id_hex)
            .map(|summary| summary.unread_count)
            .unwrap_or(0)
    };

    // Poll until bob registers the unread before leaving.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        bob.sync().await.unwrap();
        if unread_for(&bob_account.account_id_hex) == 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for bob to register one unread before leaving"
        );
        sleep(Duration::from_millis(50)).await;
    }

    // Bob leaves the group locally. No inbound sync observes his own departure,
    // so the leave path must suppress his account unread aggregate directly.
    bob.leave_group(&group_id).await.unwrap();

    assert_eq!(
        unread_for(&bob_account.account_id_hex),
        0,
        "a local leave must suppress the leaver's frozen account unread total"
    );

    // The same leave records the chat-list row as a voluntary `Left` (not an
    // involuntary `Removed`), end to end through the projection refresh, so the
    // chat list can label the departure.
    let bob_row = app
        .chat_list("bob", true)
        .unwrap()
        .into_iter()
        .find(|row| row.group_id_hex == group_id_hex)
        .expect("bob's chat-list row survives the leave");
    assert_eq!(bob_row.self_membership, SelfMembership::Left);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_leave_request_survives_a_cold_launch() {
    // The durable `LeaveRequest` is recorded before the leave publishes, but
    // nothing above the engine could see it, so a cold launch could not
    // rediscover the intent.
    //
    // The two states are orthogonal, and this pins that: `self_membership`
    // becomes `Left` as soon as the proposal publishes (the local classification
    // of a voluntary departure), while the request stays outstanding until some
    // member commits the SelfRemove — which in this two-party group alice never
    // does. So `Left` and a pending request coexist here, and a host must read
    // the pending flag rather than infer resolution from `Left`.
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, app, url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "pending departures", &["bob"]).await;
    bob.sync().await.unwrap();
    let group_id_hex = hex::encode(group_id.as_slice());

    // Nothing pending before the leave.
    assert_eq!(
        app.chat_list_row("bob", &group_id_hex)
            .unwrap()
            .expect("bob's row exists before the leave")
            .leave_requested_at_ms,
        None
    );

    bob.leave_group(&group_id).await.unwrap();
    drop(bob);
    drop(alice);

    // Alice has not committed the SelfRemove yet, so the request is still
    // outstanding even though the local projection optimistically reads `Left`.
    let row = app
        .chat_list_row("bob", &group_id_hex)
        .unwrap()
        .expect("bob's row survives the leave");
    let requested_at = row
        .leave_requested_at_ms
        .expect("the durable leave request must be visible on the chat-list row");
    assert!(
        requested_at > 0,
        "requested_at_ms should be a real clock reading"
    );
    // The documented coexistence, asserted rather than merely narrated: an
    // optimistic `Left` alongside an unresolved request. If a future change made
    // `Left` imply resolution, this is what would catch it.
    assert_eq!(
        row.self_membership,
        SelfMembership::Left,
        "a published leave classifies as Left immediately, while the request stays pending"
    );
    let group = app
        .group("bob", &group_id_hex)
        .unwrap()
        .expect("bob's group record survives the leave");
    assert_eq!(group.leave_requested_at_ms, Some(requested_at));

    // Cold launch: a fresh `MarmotApp` over the same directory, as if the process
    // had been terminated mid-leave. This is the case that was previously
    // unrecoverable.
    drop(app);
    let reopened = MarmotApp::with_relay_and_config(
        dir.path(),
        url,
        MarmotAppConfig::default()
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true),
    );
    assert_eq!(
        reopened
            .chat_list_row("bob", &group_id_hex)
            .unwrap()
            .expect("bob's row survives the reopen")
            .leave_requested_at_ms,
        Some(requested_at),
        "a cold launch must rediscover the pending leave intent"
    );
    assert_eq!(
        reopened
            .group("bob", &group_id_hex)
            .unwrap()
            .expect("bob's group record survives the reopen")
            .leave_requested_at_ms,
        Some(requested_at)
    );
    assert_eq!(
        reopened
            .pending_leave_requests("bob")
            .unwrap()
            .get(&group_id_hex),
        Some(&requested_at)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_backfill_preserves_unread_for_still_member_account() {
    // mdk#573 review follow-up (blocking finding 1): the one-time
    // open/upgrade backfill derives `self_membership` from current engine
    // state for rows that predate migration 0018. It must only suppress groups
    // the local account is no longer a member of — a still-member account that
    // reopens must keep its unread counted (uncertainty / membership never
    // suppresses). This exercises the open-path wiring + the no-op/idempotent
    // direction; the removed-roster direction is unit-tested over the pure
    // `local_account_removed_from_roster` decision.
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_account = home.create_account("bob").unwrap();

    let (_relay, app, _url) = mock_app(&dir).await;
    let clock = marmot_app::ManualSessionClock::from_system_now();
    let app = app.with_session_clock_for_test(clock.clone());
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "backfill", &["bob"]).await;
    bob.sync().await.unwrap();

    // Account attention excludes invitations until explicitly accepted.
    bob.accept_group_invite(&group_id).unwrap();

    let group_id_hex = hex::encode(group_id.as_slice());

    // Establish a read baseline, then send a strictly-later unread message.
    alice.send(&group_id, b"baseline").await.unwrap();
    bob.sync().await.unwrap();
    app.initialize_chat_read_state("bob", &group_id_hex)
        .unwrap();
    clock.advance_secs(2);
    alice.send(&group_id, b"unread one").await.unwrap();

    let unread_for = |account_id_hex: &str| {
        app.account_unread_summary()
            .unwrap()
            .into_iter()
            .find(|summary| summary.account_id_hex == account_id_hex)
            .map(|summary| summary.unread_count)
            .unwrap_or(0)
    };

    // Poll until bob registers the unread.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        bob.sync().await.unwrap();
        if unread_for(&bob_account.account_id_hex) == 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for bob to register one unread"
        );
        sleep(Duration::from_millis(50)).await;
    }

    // Reopen bob's account. `client()` runs the one-time backfill on open. Bob
    // is still a member, so the backfill must derive 'member' (no suppression)
    // and the unread stays counted.
    drop(bob);
    let _bob_reopened = app.client("bob").await.unwrap();
    assert_eq!(
        unread_for(&bob_account.account_id_hex),
        1,
        "open backfill must not suppress unread for an account still in the roster"
    );

    // A second reopen is gated by the once-only marker and likewise preserves
    // the count (idempotent, projection-only hot path).
    drop(_bob_reopened);
    let _bob_reopened_again = app.client("bob").await.unwrap();
    assert_eq!(
        unread_for(&bob_account.account_id_hex),
        1,
        "repeat open must remain a no-op for a still-member account"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unresolved_send_keeps_local_message_read_marker_and_inbound_unread() {
    // mdk#338/#1577: the local-send projection recorded BEFORE publish must
    // not advance the per-group read marker. If it did, an unresolved publish
    // would leave the marker pointing at the unconfirmed own message and
    // silently mark older inbound unreads as read. Only the post-publish
    // success projection may advance the marker.
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_account = home.create_account("bob").unwrap();

    let (relay, app, _url) = mock_app(&dir).await;
    let clock = marmot_app::ManualSessionClock::from_system_now();
    let app = app.with_session_clock_for_test(clock.clone());
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "markers", &["bob"]).await;
    bob.sync().await.unwrap();

    // Account attention excludes invitations until explicitly accepted.
    bob.accept_group_invite(&group_id).unwrap();

    let group_id_hex = hex::encode(group_id.as_slice());
    let bob_row = || {
        app.chat_list_row("bob", &group_id_hex)
            .unwrap()
            .expect("bob's chat-list row exists after joining")
    };

    // Phase 1: a SUCCESSFUL own send must still advance bob's read marker to
    // his own event id — the marker advance is deferred to the post-publish
    // projection, so this guards that it still fires on success.
    let bob_success_id = bob
        .send(&group_id, b"bob success")
        .await
        .unwrap()
        .message_ids[0]
        .clone();
    assert_eq!(
        bob_row().last_read_message_id_hex.as_deref(),
        Some(bob_success_id.as_str()),
        "a successful own send must advance the sender's read marker to his own event"
    );

    // `timeline_at` is second-granular and the unread window is strictly after
    // the marker tuple, so each subsequent message must land in a strictly
    // later second to register past the previous watermark.
    clock.advance_secs(2);
    let read_baseline_id = alice
        .send(&group_id, b"baseline")
        .await
        .unwrap()
        .message_ids[0]
        .clone();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        bob.sync().await.unwrap();
        if bob_row().unread_count == 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for bob to register alice's baseline as unread"
        );
        sleep(Duration::from_millis(50)).await;
    }
    app.mark_timeline_message_read("bob", &group_id_hex, &read_baseline_id)
        .unwrap();
    let row = bob_row();
    assert_eq!(
        row.last_read_message_id_hex.as_deref(),
        Some(read_baseline_id.as_str())
    );
    assert_eq!(row.unread_count, 0);

    clock.advance_secs(2);
    let inbound_unread_id = alice
        .send(&group_id, b"inbound unread")
        .await
        .unwrap()
        .message_ids[0]
        .clone();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        bob.sync().await.unwrap();
        if bob_row().unread_count == 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for bob to register the inbound unread"
        );
        sleep(Duration::from_millis(50)).await;
    }

    // No relay remains to confirm whether bob's message was accepted. The
    // attempt can take up to the adapter's ~25s publish overall-wait
    // (SDK_RELAY_PUBLISH_OVERALL_WAIT) before it reports completion unknown.
    // Dropping the fixture closes its listener and every connection.
    drop(relay);
    let unresolved = bob
        .send(&group_id, b"bob unresolved")
        .await
        .expect("an ambiguous publish is retained rather than reported as a hard failure");
    assert_eq!(
        unresolved.accept_disposition,
        cgka_traits::SendAcceptDisposition::CompletionUnknown
    );
    assert_eq!(unresolved.published, 0);
    let timeline = app
        .timeline_messages_with_query(
            "bob",
            TimelineMessageQuery {
                group_id_hex: Some(group_id_hex.clone()),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap();
    assert!(
        timeline.messages.iter().any(|message| {
            message.direction == "sent" && message.plaintext == "bob unresolved"
        }),
        "an unresolved local send must remain in the timeline"
    );

    let row = bob_row();
    assert_eq!(
        row.unread_count, 1,
        "an unresolved send must not mark inbound unreads as read"
    );
    assert_eq!(
        row.last_read_message_id_hex.as_deref(),
        Some(read_baseline_id.as_str()),
        "an unresolved send must leave the read marker untouched"
    );
    assert_eq!(
        row.first_unread_message_id_hex.as_deref(),
        Some(inbound_unread_id.as_str()),
        "the first unread must still be alice's inbound message"
    );
    let account_unread = app
        .account_unread_summary()
        .unwrap()
        .into_iter()
        .find(|summary| summary.account_id_hex == bob_account.account_id_hex)
        .map(|summary| summary.unread_count)
        .unwrap_or(0);
    assert_eq!(
        account_unread, 1,
        "the account-level unread aggregate must survive the unresolved send"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_runtime_publishes_member_leave() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, app, url) = mock_app(&dir).await;
    let clock = marmot_app::ManualSessionClock::from_system_now();
    let app = app.with_session_clock_for_test(clock.clone());
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "departures", &["bob"]).await;
    bob.sync().await.unwrap();

    let leave = bob.leave_group(&group_id).await.unwrap();
    assert_eq!(leave.published, 1);

    let alice_sync = alice.sync().await.unwrap();
    assert!(
        !alice_sync.events.iter().any(|event| matches!(
            event,
            cgka_traits::GroupEvent::GroupStateChanged {
                group_id: removed_group,
                change:
                    cgka_traits::GroupStateChange::MemberRemoved { .. }
                    | cgka_traits::GroupStateChange::MemberLeft { .. },
                ..
            } if removed_group == &group_id
        )),
        "sync should observe the SelfRemove proposal and schedule convergence, not publish immediately"
    );

    clock.advance_ms(2_100);
    let convergence = alice.retry_group_convergence(&group_id).await.unwrap();
    assert_eq!(convergence.published, 1);
    assert_eq!(alice.members(&group_id).unwrap().len(), 1);

    // The authenticated departure is synthesized into alice's timeline as a
    // durable kind-1210 group system row (no kind-1210 message is sent).
    let alice_timeline = MarmotApp::with_relay(dir.path(), url)
        .timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group_id.as_slice())),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap();
    let has_departure_row = alice_timeline.messages.iter().any(|message| {
        message.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
            && (message.plaintext.contains("member_left")
                || message.plaintext.contains("member_removed"))
    });
    assert!(
        has_departure_row,
        "alice's timeline should contain a kind-1210 departure row; got {:?}",
        alice_timeline.messages
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_runtime_synthesizes_system_row_for_own_invite() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    home.create_account("carol").unwrap();

    let (_relay, app, url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut carol = app.client("carol").await.unwrap();
    carol.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "ops", &["bob"]).await;

    // Own action: alice invites carol post-creation. The confirmed commit
    // synthesizes a kind-1210 member_added row in alice's own timeline.
    alice
        .invite_members(&group_id, &["carol"])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");

    let alice_timeline = MarmotApp::with_relay(dir.path(), url)
        .timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group_id.as_slice())),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap();
    let has_added_row = alice_timeline.messages.iter().any(|message| {
        message.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
            && message.plaintext.contains("member_added")
    });
    assert!(
        has_added_row,
        "alice's own invite should synthesize a member_added row; got {:?}",
        alice_timeline.messages
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_runtime_synthesizes_system_row_for_retention_change() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, app, url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let alice_id = home.account("alice").unwrap().account_id_hex;
    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "ops", &["bob"]).await;
    bob.sync().await.unwrap();

    alice.update_message_retention(&group_id, 60).await.unwrap();

    let alice_timeline = MarmotApp::with_relay(dir.path(), url.clone())
        .timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group_id.as_slice())),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap();
    let retention_row = alice_timeline
        .messages
        .iter()
        .find(|message| {
            message.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && message.plaintext.contains("disappearing_timer_changed")
        })
        .unwrap_or_else(|| {
            panic!(
                "alice's timeline should contain a kind-1210 retention row; got {:?}",
                alice_timeline.messages
            )
        });
    let parsed =
        marmot_app::group_system_event_from_message(retention_row.kind, &retention_row.plaintext)
            .expect("typed group-system payload");

    assert_eq!(parsed.system_type, "disappearing_timer_changed");
    assert_eq!(
        parsed.actor_account_id_hex.as_deref(),
        Some(alice_id.as_str())
    );
    assert_eq!(parsed.old_retention_seconds, Some(0));
    assert_eq!(parsed.new_retention_seconds, Some(60));

    sync_to_epoch(
        &mut bob,
        &group_id,
        alice.group_mls_state(&group_id).unwrap().epoch,
    )
    .await;
    let bob_timeline = MarmotApp::with_relay(dir.path(), url)
        .timeline_messages_with_query(
            "bob",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group_id.as_slice())),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap();
    let bob_retention_row = bob_timeline
        .messages
        .iter()
        .find(|message| {
            message.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && message.plaintext.contains("disappearing_timer_changed")
        })
        .unwrap_or_else(|| {
            panic!(
                "bob's timeline should contain an inbound kind-1210 retention row; got {:?}",
                bob_timeline.messages
            )
        });
    let bob_parsed = marmot_app::group_system_event_from_message(
        bob_retention_row.kind,
        &bob_retention_row.plaintext,
    )
    .expect("typed group-system payload");

    assert_eq!(bob_parsed.system_type, "disappearing_timer_changed");
    assert_eq!(
        bob_parsed.actor_account_id_hex.as_deref(),
        Some(alice_id.as_str())
    );
    assert_eq!(bob_parsed.old_retention_seconds, Some(0));
    assert_eq!(bob_parsed.new_retention_seconds, Some(60));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_retention_sweep_prunes_with_the_supplied_clock() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, app, _url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "retention sweep", &["bob"]).await;
    alice.update_message_retention(&group_id, 60).await.unwrap();
    alice
        .send(&group_id, b"expire through runtime")
        .await
        .unwrap();
    drop(alice);
    drop(bob);

    let runtime = MarmotAppRuntime::new(app);
    runtime.start().await.unwrap();
    let supplied_now_seconds = test_unix_now_seconds().saturating_add(120);
    let report = runtime
        .sweep_expired_retention("alice", supplied_now_seconds.saturating_mul(1_000))
        .await
        .unwrap();

    assert_eq!(report.groups.len(), 1);
    let outcome = &report.groups[0];
    assert_eq!(outcome.group_id_hex, hex::encode(group_id.as_slice()));
    assert_eq!(outcome.status, RetentionSweepStatus::Pruned);
    assert!(outcome.pruned_messages > 0);
    assert_eq!(outcome.failure_kind, None);

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_runtime_synthesizes_initial_retention_row_on_join() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    home.create_account("carol").unwrap();

    let (_relay, app, url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut carol = app.client("carol").await.unwrap();
    carol.publish_key_package().await.unwrap();

    let alice_id = home.account("alice").unwrap().account_id_hex;
    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "ops", &["bob"]).await;
    bob.sync().await.unwrap();
    alice.update_message_retention(&group_id, 60).await.unwrap();
    bob.sync().await.unwrap();

    alice
        .invite_members(&group_id, &["carol"])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    carol.sync().await.unwrap();

    let carol_timeline = MarmotApp::with_relay(dir.path(), url)
        .timeline_messages_with_query(
            "carol",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group_id.as_slice())),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap();
    let retention_row = carol_timeline
        .messages
        .iter()
        .find(|message| {
            message.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && message.plaintext.contains("disappearing_timer_changed")
        })
        .unwrap_or_else(|| {
            panic!(
                "carol's timeline should contain initial retention row on join; got {:?}",
                carol_timeline.messages
            )
        });
    let parsed =
        marmot_app::group_system_event_from_message(retention_row.kind, &retention_row.plaintext)
            .expect("typed group-system payload");

    assert_eq!(parsed.system_type, "disappearing_timer_changed");
    assert_eq!(
        parsed.actor_account_id_hex.as_deref(),
        Some(alice_id.as_str())
    );
    assert_eq!(parsed.old_retention_seconds, Some(0));
    assert_eq!(parsed.new_retention_seconds, Some(60));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_runtime_synthesizes_rows_for_multi_member_invite() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    home.create_account("carol").unwrap();
    home.create_account("dave").unwrap();

    let (_relay, app, url) = mock_app(&dir).await;
    for label in ["bob", "carol", "dave"] {
        let mut client = app.client(label).await.unwrap();
        client.publish_key_package().await.unwrap();
    }

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "ops", &["bob"]).await;

    // One commit invites two members, so two member_added rows must both persist
    // — previously they collided on the unique source index and one was dropped.
    alice
        .invite_members(&group_id, &["carol", "dave"])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");

    let alice_timeline = MarmotApp::with_relay(dir.path(), url)
        .timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group_id.as_slice())),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap();
    let mut subjects = alice_timeline
        .messages
        .iter()
        .filter(|m| m.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM)
        .filter_map(|m| m.group_system.as_ref())
        .filter(|e| e.system_type == "member_added")
        .map(|e| {
            e.subject_account_id_hex
                .as_deref()
                .expect("member_added subject")
        })
        .collect::<Vec<_>>();
    let carol = home.account("carol").unwrap();
    let dave = home.account("dave").unwrap();
    let mut expected = [carol.account_id_hex.as_str(), dave.account_id_hex.as_str()];
    expected.sort_unstable();
    subjects.sort_unstable();
    assert_eq!(subjects, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_runtime_projects_typed_reactions_and_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let blossom = mock_blossom().await;
    let (_relay, app, _url) = mock_app_with(&dir, |config| {
        config.with_deployment(marmot_app::MarmotDeployment {
            new_group_media_endpoints: vec![blossom.url.clone()],
            ..marmot_app::MarmotDeployment::neutral()
        })
    })
    .await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "updates", &["bob"]).await;
    drop(bob);
    app.sync_account("bob").await.unwrap().unwrap();
    let mut bob = app.client("bob").await.unwrap();

    let sent = alice
        .send(&group_id, b"message with lifecycle")
        .await
        .unwrap();
    let target_message_id = sent.message_ids[0].clone();
    bob.sync().await.unwrap();

    bob.react_to_message(&group_id, &target_message_id, "+")
        .await
        .unwrap();
    let reaction = alice.sync().await.unwrap();
    assert_eq!(reaction.messages.len(), 1);
    // A reaction is a kind-7 event whose content is the emoji and whose `e` tag
    // references the reacted-to message.
    assert_eq!(reaction.messages[0].plaintext, "+");
    assert_eq!(reaction.messages[0].kind, MARMOT_APP_EVENT_KIND_REACTION);
    assert_eq!(
        tag_value(&reaction.messages[0].tags, "e"),
        Some(target_message_id.as_str())
    );

    let empty_reaction = bob
        .react_to_message(&group_id, &target_message_id, "")
        .await
        .unwrap_err();
    assert!(empty_reaction.to_string().contains("non-empty emoji"));

    assert!(
        bob.delete_message(&group_id, &target_message_id)
            .await
            .is_err()
    );
    alice
        .delete_message(&group_id, &target_message_id)
        .await
        .unwrap();
    let deletion = bob.sync().await.unwrap();
    // An admin retracts their own chat as its author, with kind 5.
    assert_eq!(deletion.messages[0].plaintext, "");
    assert_eq!(deletion.messages[0].kind, 5);
    assert_eq!(
        tag_value(&deletion.messages[0].tags, "e"),
        Some(target_message_id.as_str())
    );

    // Use real upload provenance: the projection must preserve the uploaded
    // descriptors without putting their device-local identity on the wire.
    let uploaded = bob
        .upload_media(
            &group_id,
            MediaUploadRequest {
                attachments: vec![
                    MediaUploadAttachmentRequest {
                        file_name: "diagram.png".into(),
                        media_type: "image/png".into(),
                        plaintext: b"diagram fixture".to_vec(),
                        dim: Some("800x600".into()),
                        thumbhash: Some("1QcSHQRnh493V4dIh4eXh1h4kJUI".into()),
                    },
                    MediaUploadAttachmentRequest {
                        file_name: "audio.ogg".into(),
                        media_type: "audio/ogg".into(),
                        plaintext: b"audio fixture".to_vec(),
                        dim: None,
                        thumbhash: None,
                    },
                ],
                caption: None,
                send: false,
                blossom_server: Some(blossom.url.clone()),
                message_tags: Vec::new(),
            },
        )
        .await
        .unwrap();
    let references: Vec<_> = uploaded
        .attachments
        .into_iter()
        .map(|attachment| attachment.reference)
        .collect();
    let diagram = references[0].clone();
    bob.send_media_attachments(&group_id, references, Some("launch diagram".into()))
        .await
        .unwrap();
    let media = alice.sync().await.unwrap();
    // Media is a kind-9 chat: content is the caption, attachment is an `imeta`.
    assert_eq!(media.messages[0].plaintext, "launch diagram");
    assert_eq!(media.messages[0].kind, MARMOT_APP_EVENT_KIND_CHAT);
    let imeta_tags: Vec<_> = media.messages[0]
        .tags
        .iter()
        .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
        .collect();
    assert_eq!(imeta_tags.len(), 2);
    let imeta = imeta_tags[0];
    assert!(
        imeta
            .iter()
            .any(|field| field == &format!("locator blossom-v1 {}", diagram.locators[0].value))
    );
    assert!(imeta.iter().any(|field| field == "m image/png"));
    assert!(imeta.iter().any(|field| field == "filename diagram.png"));
    assert!(
        imeta
            .iter()
            .any(|field| field == &format!("nonce {}", diagram.nonce_hex))
    );
    assert!(imeta.iter().any(|field| field == "dim 800x600"));
    assert!(
        imeta
            .iter()
            .all(|field| !field.starts_with("source_epoch_identity "))
    );
    assert!(imeta.iter().any(|field| field == "v encrypted-media-v2"));
    assert!(imeta.iter().any(|field| field.starts_with("thumbhash ")));
    assert!(imeta.iter().all(|field| !field.starts_with("blurhash ")));
    assert!(
        imeta_tags[1]
            .iter()
            .any(|field| field == "filename audio.ogg")
    );

    let mut malformed = diagram;
    malformed.plaintext_sha256 = "not-hex".into();
    let bad_media = bob
        .send_media_attachments(&group_id, vec![malformed], None)
        .await
        .unwrap_err();
    assert!(bad_media.to_string().contains("media plaintext_sha256"));
}

/// New groups no longer carry the retired agent text stream component
/// (`0x8006`), so neither member's record holds it
/// (agent-text-stream-quic-v1.md, "Retirement").
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_groups_omit_the_retired_agent_text_stream_component() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, app, _url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "agent", &["bob"]).await;
    let group_id_hex = hex::encode(group_id.as_slice());
    bob.sync().await.unwrap();

    for label in ["alice", "bob"] {
        let group = app.group(label, &group_id_hex).unwrap().unwrap();
        assert!(
            group
                .unknown_components
                .iter()
                .all(|component| component.component_id != 0x8006),
            "{label}"
        );
    }
}

/// mdk#4230: a host can hold a reference from before a block. Once the
/// sender is blocked, `download_media` for that message fetches nothing,
/// whether the caller names the message (of any kind) or only the reference
/// (an agent). A message that does not carry the reference, or a reference no
/// stored message carries, cannot vouch for its author.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_media_refuses_a_blocked_senders_message() {
    let dir = tempfile::tempdir().unwrap();
    let blossom = mock_blossom().await;
    let (_relay, _gate, app, url) = durable_send_relay_with(&dir, |config| {
        config.with_deployment(marmot_app::MarmotDeployment {
            new_group_media_endpoints: vec![blossom.url.clone()],
            ..marmot_app::MarmotDeployment::neutral()
        })
    })
    .await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (alice, bob) = (alice.account, bob.account);
    let a = &alice.account_id_hex;
    let b = &bob.account_id_hex;
    let mut events = runtime.subscribe();
    let group = create_runtime_group(&runtime, a, "blocked media", std::slice::from_ref(b)).await;
    wait_for_group_join(&mut events, b, &group).await;
    accept_group_invite_retrying_busy(&runtime, b, &group)
        .await
        .unwrap();
    let plaintext = b"blocked sender payload".to_vec();
    let upload = runtime
        .upload_media(
            a,
            &group,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "photo.png".into(),
                    media_type: "image/png".into(),
                    plaintext: plaintext.clone(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    let id = upload.sent.as_ref().unwrap().message_ids[0].clone();
    wait_for_event(&mut events, |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == b && m.message.message_id_hex == id)).await;
    let reference = upload.attachments[0].reference.clone();
    let downloaded = runtime
        .download_media(b, &group, Some(&id), reference.clone())
        .await
        .unwrap();
    assert_eq!(downloaded.plaintext, plaintext);
    // Without a message id (an agent's request), the chat's attachment
    // history names the message by its ciphertext.
    let downloaded = runtime
        .download_media(b, &group, None, reference.clone())
        .await
        .unwrap();
    assert_eq!(downloaded.plaintext, plaintext);
    // A custom kind carries the same attachment; attachment history does
    // not index it, its stored tags do.
    let imeta = runtime
        .build_media_imeta_tag(a, &group, reference.clone())
        .await
        .unwrap();
    let custom = runtime
        .send_custom_event(a, &group, 30078, vec![imeta], String::new())
        .await
        .unwrap()
        .message_ids[0]
        .clone();
    wait_for_event(&mut events, |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == b && m.message.message_id_hex == custom)).await;
    let downloaded = runtime
        .download_media(b, &group, Some(&custom), reference.clone())
        .await
        .unwrap();
    assert_eq!(downloaded.plaintext, plaintext);
    // Bob's own message does not carry Alice's attachment.
    let own = runtime
        .send_message(b, &group, b"not the carrier".to_vec())
        .await
        .unwrap()
        .message_ids[0]
        .clone();

    runtime.block_user(b, a).await.unwrap();
    let gets = blossom.ledger.gets.load(Ordering::SeqCst);
    for message in [Some(id.as_str()), Some(custom.as_str()), None] {
        assert!(matches!(
            runtime
                .download_media(b, &group, message, reference.clone())
                .await,
            Err(AppError::HeldForBlockedAccount)
        ));
    }
    let mut unstored = reference.clone();
    unstored.ciphertext_sha256 = "cd".repeat(32);
    for (message, reference) in [
        (Some("ab".repeat(32)), reference.clone()),
        (Some(own), reference.clone()),
        (None, unstored),
    ] {
        assert!(matches!(
            runtime
                .download_media(b, &group, message.as_deref(), reference)
                .await,
            Err(AppError::MediaUnfetchable(_))
        ));
    }
    assert_eq!(blossom.ledger.gets.load(Ordering::SeqCst), gets);

    runtime.unblock_user(b, a).await.unwrap();
    let downloaded = runtime
        .download_media(b, &group, Some(&id), reference)
        .await
        .unwrap();
    assert_eq!(downloaded.plaintext, plaintext);
}

/// A pending invitation's sender chose the attachment's server, so nothing is
/// fetched from it before the user accepts. Leaving later keeps the history's
/// downloads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_media_waits_for_invitation_acceptance() {
    let dir = tempfile::tempdir().unwrap();
    let blossom = mock_blossom().await;
    let (_relay, _gate, app, url) = durable_send_relay_with(&dir, |config| {
        config.with_deployment(marmot_app::MarmotDeployment {
            new_group_media_endpoints: vec![blossom.url.clone()],
            ..marmot_app::MarmotDeployment::neutral()
        })
    })
    .await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (alice, bob) = (alice.account, bob.account);
    let a = &alice.account_id_hex;
    let b = &bob.account_id_hex;
    let mut events = runtime.subscribe();
    let group = create_runtime_group(&runtime, a, "invite media", std::slice::from_ref(b)).await;
    wait_for_group_join(&mut events, b, &group).await;
    let plaintext = b"sent before acceptance".to_vec();
    let upload = runtime
        .upload_media(
            a,
            &group,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "photo.png".into(),
                    media_type: "image/png".into(),
                    plaintext: plaintext.clone(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    // The uploader's own reads.
    let gets = blossom.ledger.gets.load(Ordering::SeqCst);
    let id = upload.sent.as_ref().unwrap().message_ids[0].clone();
    wait_for_event(&mut events, |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == b && m.message.message_id_hex == id)).await;
    let reference = upload.attachments[0].reference.clone();
    for message in [Some(id.as_str()), None] {
        assert!(matches!(
            runtime
                .download_media(b, &group, message, reference.clone())
                .await,
            Err(AppError::MediaUnfetchable(_))
        ));
    }
    assert_eq!(blossom.ledger.gets.load(Ordering::SeqCst), gets);

    accept_group_invite_retrying_busy(&runtime, b, &group)
        .await
        .unwrap();
    let downloaded = runtime
        .download_media(b, &group, Some(&id), reference.clone())
        .await
        .unwrap();
    assert_eq!(downloaded.plaintext, plaintext);

    runtime.leave_group(b, &group).await.unwrap();
    let downloaded = runtime
        .download_media(b, &group, Some(&id), reference)
        .await
        .unwrap();
    assert_eq!(downloaded.plaintext, plaintext);
}

/// mdk#4230: a blocked account's kind:0 picture URL is its choice, so MDK
/// refuses to fetch it before resolving or dialing anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_profile_image_refuses_a_blocked_accounts_picture() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, _gate, app, url) = durable_send_relay(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let setup = AccountSetupRequest {
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        ..Default::default()
    };
    let viewer = create_network_ready_identity(&runtime, setup).await.account;
    let owner = "cd".repeat(32);
    // Loopback fails MDK's dial safety, so reaching that check shows the
    // block list let the fetch through; a held fetch never gets that far.
    let picture = || "http://127.0.0.1:9/picture.png".to_owned();
    assert!(matches!(
        runtime
            .download_profile_image(&viewer.account_id_hex, &owner, picture(), 1024)
            .await,
        Err(AppError::UnsafeMediaFetch(_))
    ));
    runtime
        .block_user(&viewer.account_id_hex, &owner)
        .await
        .unwrap();
    assert!(matches!(
        runtime
            .download_profile_image(&viewer.account_id_hex, &owner, picture(), 1024)
            .await,
        Err(AppError::HeldForBlockedAccount)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tagged_upload_and_text_reach_peer() {
    let dir = tempfile::tempdir().unwrap();
    let blossom = mock_blossom().await;
    let (_relay, gate, app, url) = durable_send_relay_with(&dir, |config| {
        config.with_deployment(marmot_app::MarmotDeployment {
            new_group_media_endpoints: vec![blossom.url.clone()],
            ..marmot_app::MarmotDeployment::neutral()
        })
    })
    .await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (alice, bob) = (alice.account, bob.account);
    let a = &alice.account_id_hex;
    let b = &bob.account_id_hex;
    let mut events = runtime.subscribe();
    let group = create_runtime_group(&runtime, a, "tagged", std::slice::from_ref(b)).await;
    wait_for_group_join(&mut events, b, &group).await;
    accept_group_invite_retrying_busy(&runtime, b, &group)
        .await
        .unwrap();
    let reply = runtime
        .send_message(a, &group, b"reply target".to_vec())
        .await
        .unwrap();
    let plaintext = b"tagged payload".to_vec();
    let tags = vec![
        vec!["effect".into(), "party".into()],
        vec!["e".into(), reply.message_ids[0].clone()],
        vec!["q".into(), reply.message_ids[0].clone()],
    ];
    let upload = runtime
        .upload_media(
            a,
            &group,
            MediaUploadRequest {
                message_tags: tags.clone(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "sticker.png".into(),
                    media_type: "image/png".into(),
                    plaintext: plaintext.clone(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    let id = &upload.sent.as_ref().unwrap().message_ids[0];
    wait_for_event(&mut events, |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == b && &m.message.message_id_hex == id)).await;
    let received = app
        .message_by_id(&bob.label, &hex::encode(group.as_slice()), id)
        .unwrap()
        .unwrap();
    for tag in &tags {
        assert!(received.tags.contains(tag));
    }
    let downloaded = runtime
        .download_media(b, &group, None, upload.attachments[0].reference.clone())
        .await
        .unwrap();
    assert_eq!(downloaded.plaintext, plaintext);
    let effects = vec![vec!["effect".into(), "party".into()]];
    let text_token = "durable-tagged-text-token";
    let sent = runtime
        .submit_tagged_text(
            a,
            &group,
            "with an effect".into(),
            effects.clone(),
            text_token.into(),
        )
        .await
        .unwrap();
    let id = &sent.message_id_hex;
    wait_for_event(&mut events, |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == b && &m.message.message_id_hex == id)).await;
    let received = app
        .message_by_id(&bob.label, &hex::encode(group.as_slice()), id)
        .unwrap()
        .unwrap();
    assert_eq!(received.plaintext, "with an effect");
    assert!(received.tags.contains(&effects[0]));

    Box::pin(async {
        let group_hex = hex::encode(group.as_slice());
        let root = &reply.message_ids[0];
        let parent = runtime
            .send_thread_message(a, &group, root, "thread parent".into(), vec![], vec![])
            .await
            .unwrap()
            .message_ids
            .remove(0);
        let upload = runtime
            .upload_media(
                a,
                &group,
                MediaUploadRequest {
                    message_tags: vec![],
                    attachments: ["first.txt", "second.txt"]
                        .into_iter()
                        .map(|file_name| MediaUploadAttachmentRequest {
                            file_name: file_name.into(),
                            media_type: "text/plain".into(),
                            plaintext: file_name.as_bytes().to_vec(),
                            dim: None,
                            thumbhash: None,
                        })
                        .collect(),
                    caption: None,
                    send: false,
                    blossom_server: Some(blossom.url.clone()),
                },
            )
            .await
            .unwrap();
        let attachments = upload
            .attachments
            .into_iter()
            .map(|a| a.reference)
            .rev()
            .collect::<Vec<_>>();
        let app_tag = vec!["effect".into(), "thread sparkle".into()];
        let thread_token = "durable-thread-token";
        gate.arm(1);
        let thread = timeout(
            Duration::from_secs(5),
            runtime.submit_thread_message(
                a,
                &group,
                parent.clone(),
                "nested with attachments".into(),
                attachments.clone(),
                vec![app_tag.clone()],
                thread_token.into(),
            ),
        )
        .await
        .expect("thread admission waited for relay publication")
        .unwrap();
        assert_eq!(thread.client_token, thread_token);
        timeout(Duration::from_secs(5), gate.wait_for_blocked(1)).await.unwrap();
        let peer_before_release = runtime.timeline_message(b, &group_hex, &thread.message_id_hex).unwrap();
        gate.release();
        assert!(peer_before_release.is_none());
        wait_for_event(&mut events, |event| {
            matches!(event, MarmotAppEvent::MessageReceived(m)
                if &m.account_id_hex == b && m.message.message_id_hex == thread.message_id_hex)
        })
        .await;
        let peer = runtime
            .timeline_message(b, &group_hex, &thread.message_id_hex)
            .unwrap()
            .unwrap();
        assert_eq!(peer.kind, cgka_traits::NIP22_COMMENT_KIND);
        assert_eq!(peer.plaintext, "nested with attachments");
        assert_eq!(tag_value(&peer.tags, "E"), Some(root.as_str()));
        assert_eq!(tag_value(&peer.tags, "e"), Some(parent.as_str()));
        let placement = peer.thread.unwrap();
        assert_eq!(placement.root_message_id_hex, *root);
        assert_eq!(placement.parent_message_id_hex, parent);
        assert!(peer.tags.contains(&app_tag));
        let filenames = peer
            .tags
            .iter()
            .filter(|tag| tag.first().is_some_and(|name| name == "imeta"))
            .map(|tag| {
                tag.iter().find_map(|field| field.strip_prefix("filename ")).unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(filenames, ["second.txt", "first.txt"]);

        let reply_token = "durable-reply-token";
        let tagged_reply = runtime
            .submit_tagged_reply(
                a,
                &group,
                thread.message_id_hex.clone(),
                "inline reply".into(),
                vec![app_tag.clone()],
                reply_token.into(),
            )
            .await
            .unwrap();
        assert_eq!(tagged_reply.client_token, reply_token);
        wait_for_event(&mut events, |event| {
            matches!(event, MarmotAppEvent::MessageReceived(m)
                if &m.account_id_hex == b && m.message.message_id_hex == tagged_reply.message_id_hex)
        })
        .await;
        let peer = runtime
            .timeline_message(b, &group_hex, &tagged_reply.message_id_hex)
            .unwrap()
            .unwrap();
        assert_eq!(peer.kind, MARMOT_APP_EVENT_KIND_CHAT);
        assert_eq!(peer.plaintext, "inline reply");
        assert!(peer.thread.is_none());
        assert_eq!(tag_value(&peer.tags, "e"), Some(thread.message_id_hex.as_str()));
        assert_eq!(tag_value(&peer.tags, "q"), Some(thread.message_id_hex.as_str()));
        assert!(peer.tags.contains(&app_tag));

        let upload_epoch = attachments[0].source_epoch;
        let rename = runtime
            .update_group_profile(a, &group, Some("advanced after thread upload".into()), None)
            .await
            .unwrap();
        assert!(rename.published > 0);
        runtime.shutdown_and_close().await.unwrap();
        let runtime = MarmotAppRuntime::new(durable_send_app(&dir, url));
        let current_epoch = runtime.group_mls_state(a, &group).await.unwrap().epoch;
        assert!(current_epoch > upload_epoch);
        let stale_token = "stale-thread-token";
        let stale = runtime
            .submit_thread_message(
                a,
                &group,
                parent.clone(),
                "new thread with old attachments".into(),
                attachments.clone(),
                vec![],
                stale_token.into(),
            )
            .await
            .unwrap_err();
        assert!(matches!(stale, AppError::MediaReferenceStaleEpoch {
            source_epoch, current_epoch: rejected_epoch,
        } if (source_epoch, rejected_epoch) == (upload_epoch, current_epoch)), "unexpected stale media error: {stale:?}");
        assert!(runtime.local_send_status(a, &group, stale_token).unwrap().is_none());

        let thread_retry = |parent, attachments| {
            runtime.submit_thread_message(
                a,
                &group,
                parent,
                "nested with attachments".into(),
                attachments,
                vec![app_tag.clone()],
                thread_token.into(),
            )
        };
        assert_eq!(thread_retry(parent.clone(), attachments.clone()).await.unwrap(), thread);
        assert_durable_send_conflict(
            thread_retry(root.clone(), attachments.clone()).await.unwrap_err(),
        );
        assert_durable_send_conflict(
            thread_retry(parent, attachments.into_iter().rev().collect()).await.unwrap_err(),
        );
        let reply_retry = |target: String| {
            runtime.submit_tagged_reply(
                a,
                &group,
                target,
                "inline reply".into(),
                vec![app_tag.clone()],
                reply_token.into(),
            )
        };
        assert_eq!(reply_retry(thread.message_id_hex.clone()).await.unwrap(), tagged_reply);
        assert_durable_send_conflict(reply_retry(root.clone()).await.unwrap_err());
        let replay = runtime
            .submit_tagged_text(a, &group, "with an effect".into(), effects, text_token.into())
            .await
            .unwrap();
        assert_eq!(replay, sent);
        for send in [&thread, &tagged_reply, &sent] {
            assert_sender_only_token(&runtime, a, b, &group_hex, send);
        }
        runtime.shutdown_and_close().await.unwrap();
    }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_media_upload_sends_ciphertext_and_download_decrypts_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let blossom = mock_blossom().await;
    let (_relay, app, _url) = mock_app_with(&dir, |config| {
        config.with_deployment(marmot_app::MarmotDeployment {
            new_group_media_endpoints: vec![blossom.url.clone()],
            ..marmot_app::MarmotDeployment::neutral()
        })
    })
    .await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "media", &["bob"]).await;
    drop(bob);
    app.sync_account("bob").await.unwrap().unwrap();
    let mut bob = app.client("bob").await.unwrap();
    bob.accept_group_invite(&group_id).unwrap();
    let group_state = alice.group_mls_state(&group_id).unwrap();
    assert!(
        group_state
            .required_app_components
            .contains(&GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID),
        "encrypted media v2 is a required app component"
    );

    let plaintext = b"marmot encrypted media tracer bullet".to_vec();
    let second_plaintext = b"second attachment in the same message".to_vec();
    let upload = alice
        .upload_media(
            &group_id,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![
                    MediaUploadAttachmentRequest {
                        file_name: "note.txt".to_owned(),
                        media_type: "Text/Plain; charset=utf-8".to_owned(),
                        plaintext: plaintext.clone(),
                        dim: None,
                        thumbhash: Some("1QcSHQRnh493V4dIh4eXh1h4kJUI".to_owned()),
                    },
                    MediaUploadAttachmentRequest {
                        file_name: "clip.mp4".to_owned(),
                        media_type: "video/mp4".to_owned(),
                        plaintext: second_plaintext.clone(),
                        dim: Some("640x360".to_owned()),
                        thumbhash: None,
                    },
                ],
                caption: Some("secret note".to_owned()),
                send: true,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();

    assert_eq!(upload.attachments.len(), 2);
    let reference = upload.attachments[0].reference.clone();
    let second_reference = upload.attachments[1].reference.clone();
    assert_eq!(reference.file_name, "note.txt");
    assert_eq!(reference.media_type, "text/plain");
    assert_eq!(reference.version, "encrypted-media-v2");
    assert_eq!(
        reference.plaintext_sha256,
        hex::encode(Sha256::digest(&plaintext))
    );
    assert_eq!(reference.nonce_hex.len(), 24);
    assert!(reference.thumbhash.is_some());
    assert_eq!(second_reference.file_name, "clip.mp4");
    assert_eq!(second_reference.media_type, "video/mp4");
    assert_eq!(
        second_reference.plaintext_sha256,
        hex::encode(Sha256::digest(&second_plaintext))
    );
    assert!(upload.sent.as_ref().is_some_and(|sent| sent.published > 0));

    let optimistic_tag = alice
        .build_media_imeta_tag(&group_id, &reference)
        .await
        .expect("current group accepts its V2 upload reference");
    assert!(
        optimistic_tag
            .iter()
            .any(|field| field == "v encrypted-media-v2")
    );
    let mut wrong_version = reference.clone();
    wrong_version.version = "encrypted-media-v1".to_owned();
    let mismatch = alice
        .build_media_imeta_tag(&group_id, &wrong_version)
        .await
        .expect_err("current group must reject a V1 optimistic reference");
    assert!(mismatch.to_string().contains("requires encrypted-media-v2"));

    let stored = blossom
        .blob(&reference.ciphertext_sha256)
        .await
        .expect("encrypted blob was uploaded");
    assert_ne!(stored, plaintext);
    assert_eq!(
        hex::encode(Sha256::digest(&stored)),
        reference.ciphertext_sha256
    );
    let second_stored = blossom
        .blob(&second_reference.ciphertext_sha256)
        .await
        .expect("second encrypted blob was uploaded");
    assert_ne!(second_stored, second_plaintext);

    let sync = bob.sync().await.unwrap();
    assert_eq!(sync.messages[0].plaintext, "secret note");
    let imeta_tags: Vec<_> = sync.messages[0]
        .tags
        .iter()
        .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
        .collect();
    assert_eq!(imeta_tags.len(), 2);
    let imeta = imeta_tags[0];
    let second_imeta = imeta_tags[1];
    assert!(
        imeta
            .iter()
            .any(|field| field == &format!("locator blossom-v1 {}", reference.locators[0].value))
    );
    assert!(imeta.iter().any(|field| field == "m text/plain"));
    assert!(imeta.iter().any(|field| field == "filename note.txt"));
    assert!(imeta.iter().any(|field| field == "v encrypted-media-v2"));
    assert!(imeta.iter().any(|field| field.starts_with("thumbhash ")));
    assert!(imeta.iter().all(|field| !field.starts_with("blurhash ")));
    assert!(second_imeta.iter().any(
        |field| field == &format!("locator blossom-v1 {}", second_reference.locators[0].value)
    ));
    assert!(second_imeta.iter().any(|field| field == "m video/mp4"));
    assert!(
        second_imeta
            .iter()
            .any(|field| field == "filename clip.mp4")
    );

    let download = bob
        .download_media(&group_id, reference.clone())
        .await
        .unwrap();
    assert_eq!(download.plaintext, plaintext);
    assert_eq!(download.file_name, "note.txt");
    assert_eq!(download.media_type, "text/plain");
    let second_download = bob
        .download_media(&group_id, second_reference.clone())
        .await
        .unwrap();
    assert_eq!(second_download.plaintext, second_plaintext);
    assert_eq!(second_download.file_name, "clip.mp4");
    assert_eq!(second_download.media_type, "video/mp4");

    let repeat_plaintext = b"another alice upload in the same epoch".to_vec();
    let repeat_upload = alice
        .upload_media(
            &group_id,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "repeat.txt".to_owned(),
                    media_type: "text/plain".to_owned(),
                    plaintext: repeat_plaintext.clone(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    let repeat_reference = repeat_upload.attachments[0].reference.clone();
    assert_eq!(repeat_reference.source_epoch, reference.source_epoch);
    let repeat_download = bob
        .download_media(&group_id, repeat_reference)
        .await
        .unwrap();
    assert_eq!(repeat_download.plaintext, repeat_plaintext);

    let bob_plaintext = b"bob upload after caching alice media secret".to_vec();
    let bob_upload = bob
        .upload_media(
            &group_id,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "bob.txt".to_owned(),
                    media_type: "text/plain".to_owned(),
                    plaintext: bob_plaintext.clone(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    let bob_reference = bob_upload.attachments[0].reference.clone();
    assert_eq!(bob_reference.source_epoch, reference.source_epoch);

    alice.update_message_retention(&group_id, 60).await.unwrap();
    sync_to_epoch(
        &mut bob,
        &group_id,
        alice.group_mls_state(&group_id).unwrap().epoch,
    )
    .await;
    let later_epoch_download = bob
        .download_media(&group_id, reference.clone())
        .await
        .unwrap();
    assert_eq!(later_epoch_download.plaintext, plaintext);
    let bob_download = alice
        .download_media(&group_id, bob_reference)
        .await
        .unwrap();
    assert_eq!(bob_download.plaintext, bob_plaintext);

    let third_plaintext = b"third media after the epoch update".to_vec();
    let third_upload = alice
        .upload_media(
            &group_id,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "third.txt".to_owned(),
                    media_type: "text/plain".to_owned(),
                    plaintext: third_plaintext.clone(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    let third_reference = third_upload.attachments[0].reference.clone();
    let third_download = bob
        .download_media(&group_id, third_reference)
        .await
        .unwrap();
    assert_eq!(third_download.plaintext, third_plaintext);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_media_rehydrates_a_retired_current_epoch_before_the_group_advances() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let blossom = mock_blossom().await;
    let (_relay, app, _url) = mock_app_with(&dir, |config| {
        config.with_deployment(marmot_app::MarmotDeployment {
            new_group_media_endpoints: vec![blossom.url.clone()],
            ..marmot_app::MarmotDeployment::neutral()
        })
    })
    .await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "retired media epoch", &["bob"]).await;
    let group_id_hex = hex::encode(group_id.as_slice());
    drop(bob);
    app.sync_account("bob").await.unwrap().unwrap();
    let mut bob = app.client("bob").await.unwrap();
    bob.accept_group_invite(&group_id).unwrap();
    // Keep automatic wall-clock pruning out of this regression: relay sync
    // may take longer than a short retention window, including for the later
    // message that must remain retained across the commit.
    let retention_seconds = 24 * 60 * 60;
    alice
        .update_message_retention(&group_id, retention_seconds)
        .await
        .unwrap();
    sync_to_epoch(
        &mut bob,
        &group_id,
        alice.group_mls_state(&group_id).unwrap().epoch,
    )
    .await;

    let expired = alice
        .upload_media(
            &group_id,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "expired.txt".to_owned(),
                    media_type: "text/plain".to_owned(),
                    plaintext: b"expired media".to_vec(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    let expired_reference = expired.attachments[0].reference.clone();
    let expired_source_epoch = expired_reference.source_epoch;
    bob.sync().await.unwrap();

    let expired_message_id = &expired.sent.as_ref().unwrap().message_ids[0];
    let expired_message = app
        .messages("bob")
        .unwrap()
        .into_iter()
        .find(|message| &message.message_id_hex == expired_message_id)
        .expect("the first media message must be retained before the explicit sweep");
    let retention = expired_message.retention.unwrap();
    assert_eq!(retention.retention_seconds, retention_seconds);
    app.mark_timeline_message_read("bob", &group_id_hex, expired_message_id)
        .unwrap();
    // Drive the existing sweep from the durable authenticated expiry, past
    // its five-second clock-skew guard, without advancing the real clock.
    let prune_at_ms = (retention.expires_at.unwrap() + 6) * 1_000;
    let report = bob.sweep_expired_retention(prune_at_ms).unwrap();
    assert_eq!(report.groups.len(), 1);
    let pruned = &report.groups[0];
    assert_eq!(pruned.group_id_hex, group_id_hex);
    assert_eq!(pruned.status, RetentionSweepStatus::Pruned);
    assert!(pruned.pruned_messages > 0);
    assert!(pruned.secrets_deleted > 0);
    assert!(
        pruned
            .media_ciphertext_sha256
            .contains(&expired_reference.ciphertext_sha256)
    );
    assert!(
        bob.download_media(&group_id, expired_reference.clone())
            .await
            .is_err(),
        "a retired source epoch must not be re-derived from live MLS state"
    );
    drop(bob);
    let mut bob = app.client("bob").await.unwrap();
    assert!(
        bob.download_media(&group_id, expired_reference)
            .await
            .is_err(),
        "a retired source epoch must stay unavailable after restart"
    );

    let retained_plaintext = b"retained after epoch retirement".to_vec();
    let retained = alice
        .upload_media(
            &group_id,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "retained.txt".to_owned(),
                    media_type: "text/plain".to_owned(),
                    plaintext: retained_plaintext.clone(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    let retained_reference = retained.attachments[0].reference.clone();
    assert_eq!(
        retained_reference.source_epoch, expired_source_epoch,
        "the retained message must reuse the retired epoch for this regression"
    );
    alice
        .update_group_profile(&group_id, Some("advanced after media"), None)
        .await
        .unwrap();

    sync_to_epoch(
        &mut bob,
        &group_id,
        alice.group_mls_state(&group_id).unwrap().epoch,
    )
    .await;
    let download = bob
        .download_media(&group_id, retained_reference)
        .await
        .expect("retained media must preserve its source-epoch secret across the next commit");
    assert_eq!(download.plaintext, retained_plaintext);
}

/// mdk#2425: the sweep and the unread projection must agree on the full read
/// cursor. Two received messages in one wall-clock second are separated only
/// by message id; classifying the sweep by time alone pruned the one above
/// the marker even while the projection still counted it unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sweep_keeps_unread_message_in_read_marker_wall_second() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, app, _url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "read cursor retention", &["bob"]).await;
    let group_id_hex = hex::encode(group_id.as_slice());
    bob.sync().await.unwrap();
    alice
        .update_message_retention(&group_id, 24 * 60 * 60)
        .await
        .unwrap();
    sync_to_epoch(
        &mut bob,
        &group_id,
        alice.group_mls_state(&group_id).unwrap().epoch,
    )
    .await;

    let bob_timeline = |app: &MarmotApp| {
        app.timeline_messages_with_query(
            "bob",
            TimelineMessageQuery {
                group_id_hex: Some(group_id_hex.clone()),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap()
        .messages
    };

    // Two chat messages inside one wall-clock second. Sends land away from a
    // second boundary; retry if one slipped between the pair anyway.
    let mut same_second_pair = None;
    for _attempt in 0..10 {
        loop {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            if (200..=700).contains(&(now_ms % 1_000)) {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        let first = alice
            .send(&group_id, b"cursor pair first")
            .await
            .unwrap()
            .message_ids;
        let second = alice
            .send(&group_id, b"cursor pair second")
            .await
            .unwrap()
            .message_ids;
        let first_id = first.into_iter().next().expect("send accepted");
        let second_id = second.into_iter().next().expect("send accepted");
        bob.sync().await.unwrap();
        let messages = bob_timeline(&app);
        let first_at = messages
            .iter()
            .find(|message| message.message_id_hex == first_id)
            .map(|message| message.timeline_at);
        let second_at = messages
            .iter()
            .find(|message| message.message_id_hex == second_id)
            .map(|message| message.timeline_at);
        if first_at.is_some() && first_at == second_at {
            same_second_pair = Some((first_id, second_id));
            break;
        }
    }
    let (first_id, second_id) =
        same_second_pair.expect("ten mid-second send attempts land a same-second pair");
    let (read_id, unread_id) = if first_id < second_id {
        (first_id, second_id)
    } else {
        (second_id, first_id)
    };

    app.mark_timeline_message_read("bob", &group_id_hex, &read_id)
        .unwrap();
    let bob_row = app
        .chat_list("bob", false)
        .unwrap()
        .into_iter()
        .find(|row| row.group_id_hex == group_id_hex)
        .expect("bob has the chat row");
    assert_eq!(bob_row.unread_count, 1);
    assert_eq!(
        bob_row.first_unread_message_id_hex.as_deref(),
        Some(unread_id.as_str())
    );

    let sweep_now_ms = (bob_timeline(&app)
        .iter()
        .find(|message| message.message_id_hex == unread_id)
        .and_then(|message| message.retention_expires_at)
        .expect("retention decision pins an expiry")
        + 6)
        * 1_000;
    // The first sweep prunes the read message (and any earlier read rows) while
    // keeping the same-second unread message intact (mdk#2425, mdk#4433).
    let report = bob.sweep_expired_retention(sweep_now_ms).unwrap();
    let outcome = report
        .groups
        .iter()
        .find(|outcome| outcome.group_id_hex == group_id_hex)
        .expect("sweep reports the group");
    assert_eq!(outcome.status, RetentionSweepStatus::Pruned);
    assert!(outcome.pruned_messages >= 1);
    let remaining_ids: Vec<String> = bob_timeline(&app)
        .into_iter()
        .map(|message| message.message_id_hex)
        .collect();
    assert!(
        !remaining_ids.contains(&read_id),
        "the already-read expired message must be pruned despite the same-second unread message"
    );
    assert!(
        remaining_ids.contains(&unread_id),
        "the message the projection counts unread must survive the sweep"
    );
    // With only the unread expired message left, a follow-up sweep defers as
    // unread and no sweep is due now (mdk#3986).
    let repeat_report = bob.sweep_expired_retention(sweep_now_ms).unwrap();
    let repeat_outcome = repeat_report
        .groups
        .iter()
        .find(|outcome| outcome.group_id_hex == group_id_hex)
        .expect("repeat sweep reports the group");
    assert_eq!(repeat_outcome.status, RetentionSweepStatus::DeferredUnread);
    let due = bob.next_retention_sweep_due(sweep_now_ms).unwrap();
    assert!(
        due.is_none_or(|due| due > sweep_now_ms),
        "an unread expired row makes no sweep due: {due:?}"
    );

    app.mark_timeline_message_read("bob", &group_id_hex, &unread_id)
        .unwrap();
    assert_eq!(
        bob.next_retention_sweep_due(sweep_now_ms).unwrap(),
        Some(sweep_now_ms),
        "once read, the remaining expired message makes a sweep due now"
    );
    let report = bob.sweep_expired_retention(sweep_now_ms).unwrap();
    let outcome = report
        .groups
        .iter()
        .find(|outcome| outcome.group_id_hex == group_id_hex)
        .expect("sweep reports the group");
    assert_eq!(outcome.status, RetentionSweepStatus::Pruned);
    assert!(outcome.pruned_messages >= 1);
    assert!(
        !bob_timeline(&app)
            .iter()
            .any(|message| message.message_id_hex == unread_id),
        "once read, the remaining expired message prunes"
    );
    let due = bob.next_retention_sweep_due(sweep_now_ms).unwrap();
    assert!(
        due.is_none_or(|due| due > sweep_now_ms),
        "nothing is due right after the prune: {due:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sweep_prunes_expired_messages_after_policy_turns_off() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, app, _url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "policy zero retention", &["bob"]).await;
    let group_id_hex = hex::encode(group_id.as_slice());
    bob.sync().await.unwrap();

    alice
        .update_message_retention(&group_id, 24 * 60 * 60)
        .await
        .unwrap();
    sync_to_epoch(
        &mut bob,
        &group_id,
        alice.group_mls_state(&group_id).unwrap().epoch,
    )
    .await;

    let expiring_id = alice
        .send(&group_id, b"must expire after policy turns off")
        .await
        .unwrap()
        .message_ids
        .into_iter()
        .next()
        .expect("send accepted");
    bob.sync().await.unwrap();
    app.mark_timeline_message_read("bob", &group_id_hex, &expiring_id)
        .unwrap();
    let expires_at = app
        .timeline_messages_with_query(
            "bob",
            TimelineMessageQuery {
                group_id_hex: Some(group_id_hex.clone()),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap()
        .messages
        .into_iter()
        .find(|message| message.message_id_hex == expiring_id)
        .and_then(|message| message.retention_expires_at)
        .expect("disappearing message pins an expiry");

    // Turning disappearing messages off must not strand previously sent
    // disappearing messages whose source epoch pinned an expiry.
    alice.update_message_retention(&group_id, 0).await.unwrap();
    sync_to_epoch(
        &mut bob,
        &group_id,
        alice.group_mls_state(&group_id).unwrap().epoch,
    )
    .await;

    // The pinned expiry still schedules a sweep once the policy is 0: due no
    // later than the expiry plus the sweep's tolerance, and due now after it
    // (mdk#3986).
    let before_ms = (expires_at - 1) * 1_000;
    let due = bob.next_retention_sweep_due(before_ms).unwrap();
    assert!(
        due.is_some_and(|due| due > before_ms && due <= expires_at * 1_000 + 5_000),
        "a policy-0 group's pinned expiry is still due: {due:?}"
    );
    let sweep_now_ms = (expires_at + 6) * 1_000;
    assert_eq!(
        bob.next_retention_sweep_due(sweep_now_ms).unwrap(),
        Some(sweep_now_ms)
    );
    let report = bob.sweep_expired_retention(sweep_now_ms).unwrap();
    let outcome = report
        .groups
        .iter()
        .find(|outcome| outcome.group_id_hex == group_id_hex)
        .expect("policy-0 group with expiring row must still be swept");
    assert_eq!(outcome.status, RetentionSweepStatus::Pruned);
    assert!(outcome.pruned_messages >= 1);
    assert!(
        !app.timeline_messages_with_query(
            "bob",
            TimelineMessageQuery {
                group_id_hex: Some(group_id_hex),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap()
        .messages
        .iter()
        .any(|message| message.message_id_hex == expiring_id),
        "disappearing message must be pruned even after retention policy is set to 0"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_media_endpoint_updates_are_full_replacement_and_admin_only() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, app, _url) = mock_app_with(&dir, |_| {
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true)
    })
    .await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "media endpoints", &["bob"]).await;
    let group_id_hex = hex::encode(group_id.as_slice());
    bob.sync().await.unwrap();

    let initial_group = app.group("alice", &group_id_hex).unwrap().unwrap();
    let initial_endpoints = initial_group
        .encrypted_media
        .default_blob_endpoints
        .iter()
        .map(|endpoint| endpoint.base_url.as_str())
        .collect::<Vec<_>>();
    // The White Noise configuration signs its media servers into new groups.
    let expected_endpoints = marmot_app::MarmotAppConfig::white_noise()
        .deployment
        .new_group_media_endpoints;
    assert_eq!(
        initial_endpoints
            .iter()
            .map(|endpoint| endpoint.trim_end_matches('/'))
            .collect::<Vec<_>>(),
        expected_endpoints
            .iter()
            .map(|endpoint| endpoint.trim_end_matches('/'))
            .collect::<Vec<_>>()
    );

    let bob_error = bob
        .replace_encrypted_media_blob_endpoints(
            &group_id,
            vec![marmot_app::AppBlobEndpoint {
                locator_kind: "blossom-v1".to_owned(),
                base_url: "https://bob.example".to_owned(),
            }],
        )
        .await
        .unwrap_err();
    assert!(bob_error.to_string().contains("admin"));

    alice
        .replace_encrypted_media_blob_endpoints(
            &group_id,
            vec![marmot_app::AppBlobEndpoint {
                locator_kind: "blossom-v1".to_owned(),
                base_url: "https://media.example".to_owned(),
            }],
        )
        .await
        .unwrap();
    sync_to_epoch(
        &mut bob,
        &group_id,
        alice.group_mls_state(&group_id).unwrap().epoch,
    )
    .await;

    let bob_group = app.group("bob", &group_id_hex).unwrap().unwrap();
    assert_eq!(
        bob_group.encrypted_media.allowed_locator_kinds,
        vec!["blossom-v1".to_owned()]
    );
    assert_eq!(bob_group.encrypted_media.default_blob_endpoints.len(), 1);
    assert_eq!(
        bob_group.encrypted_media.default_blob_endpoints[0].base_url,
        // WHATWG normalization (group-encrypted-media-v1.md) serializes an empty
        // path as `/`, so the stored canonical endpoint URL carries the slash.
        "https://media.example/"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_neutral_deployment_creates_text_only_groups_and_refuses_group_images() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, url) = mock_relay().await;
    // The default deployment is neutral: no media or group-image servers, and
    // nothing falls back to White Noise's.
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url,
        MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "text only", &["bob"]).await;
    let group = app
        .group("alice", &hex::encode(group_id.as_slice()))
        .unwrap()
        .unwrap();
    assert!(
        group.encrypted_media.data_hex.is_empty()
            && group.encrypted_media.default_blob_endpoints.is_empty(),
        "a neutral deployment must sign no encrypted-media component into a new group"
    );
    alice.send(&group_id, b"text still sends").await.unwrap();

    let endpoint_error = alice
        .replace_encrypted_media_blob_endpoints(
            &group_id,
            vec![marmot_app::AppBlobEndpoint {
                locator_kind: "blossom-v1".to_owned(),
                base_url: "https://media.example".to_owned(),
            }],
        )
        .await
        .unwrap_err();
    assert!(
        endpoint_error
            .to_string()
            .contains("no encrypted-media servers"),
        "{endpoint_error}"
    );
    let image_error = alice
        .update_group_image(&group_id, b"image bytes".to_vec(), "image/png")
        .await
        .unwrap_err();
    assert!(
        image_error.to_string().contains("no group-image server"),
        "{image_error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_media_errors_when_policy_has_no_blossom_endpoint() {
    // PR #328 review Finding 1: `upload_encrypted_media` always performs Blossom
    // upload semantics, so `upload_media` MUST select a `blossom-v1` policy
    // endpoint. A group whose policy lists only a non-Blossom endpoint has no
    // usable upload target, so the upload MUST fail early rather than push
    // Blossom bytes to the wrong backend.
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let blossom = mock_blossom().await;
    let (_relay, app, _url) = mock_app_with(&dir, |config| {
        config.with_deployment(marmot_app::MarmotDeployment {
            new_group_media_endpoints: vec![blossom.url.clone()],
            ..marmot_app::MarmotDeployment::neutral()
        })
    })
    .await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "non-blossom media", &["bob"]).await;
    drop(bob);
    app.sync_account("bob").await.unwrap().unwrap();
    let _bob = app.client("bob").await.unwrap();

    // Replace the default Blossom policy with one that serves only a non-Blossom
    // locator kind. `replace_encrypted_media_blob_endpoints` derives
    // `allowed_locator_kinds` from the endpoint kinds, so the resulting policy
    // allows `ipfs-v1` only and has no Blossom endpoint.
    alice
        .replace_encrypted_media_blob_endpoints(
            &group_id,
            vec![marmot_app::AppBlobEndpoint {
                locator_kind: "ipfs-v1".to_owned(),
                base_url: "https://ipfs.example".to_owned(),
            }],
        )
        .await
        .unwrap();

    let error = alice
        .upload_media(
            &group_id,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "note.txt".to_owned(),
                    media_type: "text/plain".to_owned(),
                    plaintext: b"bytes that must never be uploaded".to_vec(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                // An explicit Blossom override pins a single upload server,
                // but it does not relax the requirement that the group policy
                // actually allow Blossom uploads.
                send: false,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .expect_err("upload must fail when the group policy has no Blossom endpoint");
    assert!(
        error.to_string().contains("Blossom endpoint"),
        "expected a no-usable-Blossom-endpoint error, got: {error}"
    );
}

/// Default media uploads (`blossom_server: None`) preserve the group's
/// endpoint order for primary uploads and best-effort mirror to a deployment
/// trusted server (preferring one also in the group's endpoints, skipping
/// mirroring when the primary already used a deployment server) so both same-
/// deployment and cross-deployment receivers whose deployments trust the
/// primary or mirror server auto-fetch under `TrustedServersOnly` without
/// dialing untrusted hosts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_media_uploads_serve_same_and_cross_deployment_trusted_auto_fetch() {
    use marmot_app::{
        AttachmentAcquisitionMode, AttachmentLocalTarget, AttachmentTransferState,
        AutoFetchHostPolicy, MediaFileTransferControl, MediaFileUploadAttachmentRequest,
        MediaFileUploadRequest, RuntimeNetworkClass,
    };

    async fn acquire_auto_attachment_bytes(
        app: &MarmotApp,
        runtime: &MarmotAppRuntime,
        account_label: &str,
        account_id: &str,
        group: &GroupId,
        msg_id: &str,
    ) -> Vec<u8> {
        let group_hex = hex::encode(group.as_slice());
        let row = app
            .timeline_message(account_label, &group_hex, msg_id)
            .unwrap()
            .expect("received media message row");
        let target = AttachmentLocalTarget {
            message_id_hex: msg_id.to_owned(),
            source_message_id_hex: row
                .source_message_id_hex
                .expect("received message source_message_id_hex"),
            attachment_index: 0,
        };
        let transfers = runtime
            .subscribe_attachment_transfers(account_id, group, vec![target.clone()])
            .await
            .unwrap();
        assert!(
            runtime
                .request_automatic_attachment(account_id, group, target.clone())
                .await
                .unwrap()
                .status
                .is_some()
        );
        timeout(Duration::from_secs(20), async {
            loop {
                let rows = transfers
                    .next()
                    .await
                    .unwrap()
                    .expect("live attachment transfer subscription");
                let row = rows[0].as_ref().expect("attachment status");
                if row.state == AttachmentTransferState::Ready {
                    break;
                }
                assert!(
                    !matches!(
                        row.state,
                        AttachmentTransferState::PolicyBlocked
                            | AttachmentTransferState::Failed
                            | AttachmentTransferState::RetryExhausted
                    ),
                    "default upload must auto-fetch cleanly under TrustedServersOnly, got: {row:?}"
                );
            }
        })
        .await
        .expect("default upload auto-fetched under TrustedServersOnly");
        transfers.close();

        let asset = runtime
            .attachment_local_assets(account_id, group, vec![target])
            .await
            .unwrap()
            .remove(0)
            .expect("retained local asset");
        runtime
            .read_attachment_asset(account_id, asset.reference, 0, 4096)
            .await
            .unwrap()
            .expect("readable local asset")
            .to_vec()
    }

    storage_sqlite::relax_storage_for_test_process();
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (_relay, relay_url) = mock_relay().await;
    let trusted_a1 = mock_blossom().await;
    let trusted_a2 = mock_blossom().await;
    let group_b = mock_blossom().await;

    let build_app = |root: &std::path::Path, endpoints: Vec<String>| {
        MarmotApp::with_relay_and_config(
            root,
            relay_url.clone(),
            MarmotAppConfig::default()
                .with_allow_loopback_blob_endpoints(true)
                .with_allow_loopback_relay_endpoints(true)
                .with_attachment_acquisition_mode(AttachmentAcquisitionMode::HostManaged)
                .with_deployment(marmot_app::MarmotDeployment {
                    new_group_media_endpoints: endpoints,
                    ..marmot_app::MarmotDeployment::neutral()
                }),
        )
    };
    let app_a = build_app(
        dir_a.path(),
        vec![trusted_a1.url.clone(), trusted_a2.url.clone()],
    );
    let app_b = build_app(dir_b.path(), vec![group_b.url.clone()]);
    let runtime_a = MarmotAppRuntime::new(app_a.clone());
    let runtime_b = MarmotAppRuntime::new(app_b.clone());

    let make_setup = || AccountSetupRequest {
        default_relays: vec![endpoint(&relay_url)],
        bootstrap_relays: vec![endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..Default::default()
    };
    let sender_a = create_network_ready_identity(&runtime_a, make_setup().relay_options_only())
        .await
        .account;
    let receiver_a = create_network_ready_identity(&runtime_a, make_setup())
        .await
        .account;
    let receiver_b = create_network_ready_identity(&runtime_b, make_setup())
        .await
        .account;
    let sa = &sender_a.account_id_hex;
    let ra = &receiver_a.account_id_hex;
    let rb = &receiver_b.account_id_hex;

    for (rt, acct) in [(&runtime_a, ra), (&runtime_b, rb)] {
        assert_eq!(
            rt.automatic_fetch_policy(acct).await.unwrap().host_policy,
            AutoFetchHostPolicy::TrustedServersOnly
        );
        let generation = rt.begin_network_class_update(acct).await.unwrap();
        assert!(
            rt.set_runtime_network_class(acct, generation, RuntimeNetworkClass::Unmetered)
                .await
                .unwrap()
        );
    }

    let mut events_a = runtime_a.subscribe();
    let mut events_b = runtime_b.subscribe();
    let group = runtime_a
        .create_group(sa, "two deployments", &[ra.clone(), rb.clone()], None)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    wait_for_event(
        &mut events_a,
        |event| matches!(event, MarmotAppEvent::GroupJoined { account_id_hex, group_id, .. } if account_id_hex == ra && group_id == &group),
    )
    .await;
    // Deployment B does not trust Deployment A's media servers, so the founding
    // out-of-band ratchet-tree Welcome is held for explicit consent rather than
    // auto-dialing A1/A2. Accept that external-tree invite so receiver B joins.
    let pending_invite = timeout(Duration::from_secs(20), async {
        loop {
            let pending = runtime_b.pending_external_tree_invites(rb).await.unwrap();
            if let Some(invite) = pending.into_iter().next() {
                break invite;
            }
            let _ = events_b.recv().await;
        }
    })
    .await
    .expect("receiver B receives cross-deployment external-tree invite");
    runtime_b
        .accept_external_tree_invite(rb, &pending_invite.delivery_id_hex)
        .await
        .unwrap();
    accept_group_invite_retrying_busy(&runtime_a, ra, &group)
        .await
        .unwrap();
    accept_group_invite_retrying_busy(&runtime_b, rb, &group)
        .await
        .unwrap();

    // 1. Partial overlap (`trusted_A = [A1, A2]`, `group = [B, A2]`, `trusted_B = [B]`):
    //    primary preserves group order and lands on B, while best-effort mirroring
    //    prefers shared deployment endpoint A2 over off-group A1 (zero PUT to A1).
    //    BOTH receiver_a (from A2) and receiver_b (from B) auto-fetch without
    //    dialing untrusted hosts.
    let epoch_before = runtime_a.group_mls_state(sa, &group).await.unwrap().epoch;
    runtime_a
        .replace_encrypted_media_blob_endpoints(
            sa,
            &group,
            vec![
                marmot_app::AppBlobEndpoint {
                    locator_kind: "blossom-v1".to_owned(),
                    base_url: group_b.url.clone(),
                },
                marmot_app::AppBlobEndpoint {
                    locator_kind: "blossom-v1".to_owned(),
                    base_url: trusted_a2.url.clone(),
                },
            ],
        )
        .await
        .unwrap();
    timeout(Duration::from_secs(20), async {
        loop {
            if runtime_a.group_mls_state(sa, &group).await.unwrap().epoch > epoch_before
                && runtime_a.group_mls_state(ra, &group).await.unwrap().epoch > epoch_before
                && runtime_b.group_mls_state(rb, &group).await.unwrap().epoch > epoch_before
            {
                break;
            }
            tokio::select! {
                _ = events_a.recv() => {}
                _ = events_b.recv() => {}
            }
        }
    })
    .await
    .expect("all peers apply partially overlapping endpoints");

    let a1_puts = trusted_a1.ledger.puts.load(Ordering::SeqCst);
    let a2_puts = trusted_a2.ledger.puts.load(Ordering::SeqCst);
    let b_puts = group_b.ledger.puts.load(Ordering::SeqCst);
    let overlap_bytes = b"shared endpoint image payload".to_vec();
    let overlap_upload = runtime_a
        .upload_media(
            sa,
            &group,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "shared.png".into(),
                    media_type: "image/png".into(),
                    plaintext: overlap_bytes.clone(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(group_b.ledger.puts.load(Ordering::SeqCst) - b_puts, 1);
    assert_eq!(trusted_a2.ledger.puts.load(Ordering::SeqCst) - a2_puts, 1);
    assert_eq!(trusted_a1.ledger.puts.load(Ordering::SeqCst) - a1_puts, 0);
    assert!(
        overlap_upload.attachments[0].reference.locators[0]
            .value
            .starts_with(&group_b.url),
        "primary locator must preserve group endpoint order (group_b first), got: {}",
        overlap_upload.attachments[0].reference.locators[0].value
    );
    let overlap_msg_id = overlap_upload.sent.as_ref().unwrap().message_ids[0].clone();
    wait_for_event(
        &mut events_a,
        |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == ra && m.message.message_id_hex == overlap_msg_id),
    )
    .await;
    wait_for_event(
        &mut events_b,
        |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == rb && m.message.message_id_hex == overlap_msg_id),
    )
    .await;
    let b_conns_before = group_b.ledger.connections.load(Ordering::SeqCst);
    let fetched_a = acquire_auto_attachment_bytes(
        &app_a,
        &runtime_a,
        &receiver_a.label,
        ra,
        &group,
        &overlap_msg_id,
    )
    .await;
    assert_eq!(fetched_a, overlap_bytes);
    assert_eq!(
        group_b.ledger.connections.load(Ordering::SeqCst),
        b_conns_before,
        "same-deployment receiver A must auto-fetch from A2 without opening any TCP connection to B"
    );
    let a1_conns_before_b = trusted_a1.ledger.connections.load(Ordering::SeqCst);
    let a2_conns_before_b = trusted_a2.ledger.connections.load(Ordering::SeqCst);
    let fetched_b = acquire_auto_attachment_bytes(
        &app_b,
        &runtime_b,
        &receiver_b.label,
        rb,
        &group,
        &overlap_msg_id,
    )
    .await;
    assert_eq!(fetched_b, overlap_bytes);
    assert_eq!(
        trusted_a1.ledger.connections.load(Ordering::SeqCst),
        a1_conns_before_b,
        "cross-deployment receiver B must auto-fetch from B without opening any TCP connection to A1"
    );
    assert_eq!(
        trusted_a2.ledger.connections.load(Ordering::SeqCst),
        a2_conns_before_b,
        "cross-deployment receiver B must auto-fetch from B without opening any TCP connection to A2"
    );

    // 2. Disjoint deployments (`trusted_A = [A1, A2]`, `group = [B]`, `trusted_B = [B]`):
    //    primary upload lands on group server B AND mirrors to A1 so BOTH
    //    same-deployment (A) and cross-deployment (B) receivers auto-fetch cleanly
    //    without dialing untrusted hosts.
    let epoch_before = runtime_a.group_mls_state(sa, &group).await.unwrap().epoch;
    runtime_a
        .replace_encrypted_media_blob_endpoints(
            sa,
            &group,
            vec![marmot_app::AppBlobEndpoint {
                locator_kind: "blossom-v1".to_owned(),
                base_url: group_b.url.clone(),
            }],
        )
        .await
        .unwrap();
    timeout(Duration::from_secs(20), async {
        loop {
            if runtime_a.group_mls_state(sa, &group).await.unwrap().epoch > epoch_before
                && runtime_a.group_mls_state(ra, &group).await.unwrap().epoch > epoch_before
                && runtime_b.group_mls_state(rb, &group).await.unwrap().epoch > epoch_before
            {
                break;
            }
            tokio::select! {
                _ = events_a.recv() => {}
                _ = events_b.recv() => {}
            }
        }
    })
    .await
    .expect("all peers apply disjoint group endpoint");

    // 2a. Byte upload (`upload_media`, `blossom_server: None`).
    let a1_puts = trusted_a1.ledger.puts.load(Ordering::SeqCst);
    let a2_puts = trusted_a2.ledger.puts.load(Ordering::SeqCst);
    let b_puts = group_b.ledger.puts.load(Ordering::SeqCst);
    let byte_payload = b"cross-deployment byte image payload".to_vec();
    let byte_upload = runtime_a
        .upload_media(
            sa,
            &group,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "chart.png".into(),
                    media_type: "image/png".into(),
                    plaintext: byte_payload.clone(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: Some("chart".into()),
                send: true,
                blossom_server: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(group_b.ledger.puts.load(Ordering::SeqCst) - b_puts, 1);
    assert_eq!(trusted_a1.ledger.puts.load(Ordering::SeqCst) - a1_puts, 1);
    assert_eq!(trusted_a2.ledger.puts.load(Ordering::SeqCst) - a2_puts, 0);
    assert!(
        byte_upload.attachments[0].reference.locators[0]
            .value
            .starts_with(&group_b.url),
        "primary imeta locator must preserve the group's chosen endpoint, got: {}",
        byte_upload.attachments[0].reference.locators[0].value
    );
    let byte_msg_id = byte_upload.sent.as_ref().unwrap().message_ids[0].clone();
    wait_for_event(
        &mut events_a,
        |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == ra && m.message.message_id_hex == byte_msg_id),
    )
    .await;
    wait_for_event(
        &mut events_b,
        |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == rb && m.message.message_id_hex == byte_msg_id),
    )
    .await;

    let b_conns_before_a = group_b.ledger.connections.load(Ordering::SeqCst);
    assert_eq!(
        acquire_auto_attachment_bytes(
            &app_a,
            &runtime_a,
            &receiver_a.label,
            ra,
            &group,
            &byte_msg_id
        )
        .await,
        byte_payload
    );
    assert_eq!(
        group_b.ledger.connections.load(Ordering::SeqCst),
        b_conns_before_a,
        "Deployment A receiver must auto-fetch from A1 without opening any TCP connection to B"
    );

    let a1_conns_before_b = trusted_a1.ledger.connections.load(Ordering::SeqCst);
    let a2_conns_before_b = trusted_a2.ledger.connections.load(Ordering::SeqCst);
    assert_eq!(
        acquire_auto_attachment_bytes(
            &app_b,
            &runtime_b,
            &receiver_b.label,
            rb,
            &group,
            &byte_msg_id
        )
        .await,
        byte_payload
    );
    assert_eq!(
        trusted_a1.ledger.connections.load(Ordering::SeqCst),
        a1_conns_before_b,
        "Deployment B receiver must auto-fetch from B without opening any TCP connection to A1"
    );
    assert_eq!(
        trusted_a2.ledger.connections.load(Ordering::SeqCst),
        a2_conns_before_b,
        "Deployment B receiver must auto-fetch from B without opening any TCP connection to A2"
    );

    // 2b. File-backed upload (`upload_media_files`, `blossom_server: None`).
    let a1_puts = trusted_a1.ledger.puts.load(Ordering::SeqCst);
    let a2_puts = trusted_a2.ledger.puts.load(Ordering::SeqCst);
    let b_puts = group_b.ledger.puts.load(Ordering::SeqCst);
    let file_payload = b"cross-deployment file-backed image payload".to_vec();
    let file_path = dir_a.path().join("upload-source.png");
    fs_private::write_private(&file_path, &file_payload).unwrap();
    let file_upload = runtime_a
        .upload_media_files(
            sa,
            &group,
            MediaFileUploadRequest {
                attachments: vec![MediaFileUploadAttachmentRequest {
                    source_path: file_path.to_string_lossy().into_owned(),
                    expected_size: Some(file_payload.len() as u64),
                    file_name: "photo.png".into(),
                    media_type: "image/png".into(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: None,
                message_tags: Vec::new(),
            },
            Arc::new(MediaFileTransferControl::default()),
        )
        .await
        .unwrap();
    assert_eq!(group_b.ledger.puts.load(Ordering::SeqCst) - b_puts, 1);
    assert_eq!(trusted_a1.ledger.puts.load(Ordering::SeqCst) - a1_puts, 1);
    assert_eq!(trusted_a2.ledger.puts.load(Ordering::SeqCst) - a2_puts, 0);
    assert!(
        file_upload.attachments[0].reference.locators[0]
            .value
            .starts_with(&group_b.url)
    );
    let file_msg_id = file_upload.sent.as_ref().unwrap().message_ids[0].clone();
    wait_for_event(
        &mut events_a,
        |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == ra && m.message.message_id_hex == file_msg_id),
    )
    .await;
    wait_for_event(
        &mut events_b,
        |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == rb && m.message.message_id_hex == file_msg_id),
    )
    .await;

    let b_conns_before_a = group_b.ledger.connections.load(Ordering::SeqCst);
    assert_eq!(
        acquire_auto_attachment_bytes(
            &app_a,
            &runtime_a,
            &receiver_a.label,
            ra,
            &group,
            &file_msg_id
        )
        .await,
        file_payload
    );
    assert_eq!(
        group_b.ledger.connections.load(Ordering::SeqCst),
        b_conns_before_a
    );
    let a1_conns_before_b = trusted_a1.ledger.connections.load(Ordering::SeqCst);
    let a2_conns_before_b = trusted_a2.ledger.connections.load(Ordering::SeqCst);
    assert_eq!(
        acquire_auto_attachment_bytes(
            &app_b,
            &runtime_b,
            &receiver_b.label,
            rb,
            &group,
            &file_msg_id
        )
        .await,
        file_payload
    );
    assert_eq!(
        trusted_a1.ledger.connections.load(Ordering::SeqCst),
        a1_conns_before_b
    );
    assert_eq!(
        trusted_a2.ledger.connections.load(Ordering::SeqCst),
        a2_conns_before_b
    );

    // 3. Best-effort mirror failure is non-fatal (both A1 and A2 fail while B succeeds),
    //    and total group endpoint outage falls back to deployment trusted server A1.
    trusted_a1.ledger.deny_puts.store(true, Ordering::SeqCst);
    trusted_a2.ledger.deny_puts.store(true, Ordering::SeqCst);
    let a1_puts = trusted_a1.ledger.puts.load(Ordering::SeqCst);
    let a2_puts = trusted_a2.ledger.puts.load(Ordering::SeqCst);
    let b_puts = group_b.ledger.puts.load(Ordering::SeqCst);
    let mirror_fail_ok = runtime_a
        .upload_media(
            sa,
            &group,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "mirror-fail.png".into(),
                    media_type: "image/png".into(),
                    plaintext: b"non-fatal mirror failure payload".to_vec(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: None,
            },
        )
        .await
        .expect("dead deployment mirror servers must not fail the group upload");
    assert_eq!(group_b.ledger.puts.load(Ordering::SeqCst) - b_puts, 1);
    assert_eq!(trusted_a1.ledger.puts.load(Ordering::SeqCst) - a1_puts, 1);
    assert_eq!(trusted_a2.ledger.puts.load(Ordering::SeqCst) - a2_puts, 1);
    assert!(
        mirror_fail_ok.attachments[0].reference.locators[0]
            .value
            .starts_with(&group_b.url)
    );

    trusted_a1.ledger.deny_puts.store(false, Ordering::SeqCst);
    group_b.ledger.deny_puts.store(true, Ordering::SeqCst);
    let a1_puts = trusted_a1.ledger.puts.load(Ordering::SeqCst);
    let a2_puts = trusted_a2.ledger.puts.load(Ordering::SeqCst);
    let b_puts = group_b.ledger.puts.load(Ordering::SeqCst);
    let group_outage_fallback = runtime_a
        .upload_media(
            sa,
            &group,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "fallback.png".into(),
                    media_type: "image/png".into(),
                    plaintext: b"group outage fallback payload".to_vec(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: None,
            },
        )
        .await
        .expect("total group outage must fall back to deployment trusted server");
    assert_eq!(group_b.ledger.puts.load(Ordering::SeqCst) - b_puts, 1);
    assert_eq!(trusted_a1.ledger.puts.load(Ordering::SeqCst) - a1_puts, 1);
    assert_eq!(trusted_a2.ledger.puts.load(Ordering::SeqCst) - a2_puts, 0);
    assert!(
        group_outage_fallback.attachments[0].reference.locators[0]
            .value
            .starts_with(&trusted_a1.url)
    );

    runtime_a.shutdown_and_close().await.unwrap();
    runtime_b.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_runtime_reopens_account_state() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, app, url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "restart", &["bob"]).await;
    assert!(bob.sync().await.unwrap().joined_groups.contains(&group_id));
    drop(alice);
    drop(bob);

    let reopened = MarmotApp::with_relay(dir.path(), url);
    let status = reopened.status("bob").unwrap();
    assert_eq!(status.account, "bob");
    assert_eq!(
        status.groups[0].group_id_hex,
        hex::encode(group_id.as_slice())
    );
    let account_storage_path = dir.path().join("accounts/bob/session.sqlite");
    assert!(account_storage_path.exists());
    let plain_open_result = rusqlite::Connection::open(&account_storage_path).and_then(|conn| {
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        })
    });
    assert!(plain_open_result.is_err());
    assert!(!dir.path().join("accounts/bob/app-state.json").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_publishes_account_relay_lists_for_setup() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let (_seed, app, seed_url) = mock_app(&dir).await;

    let status = app
        .publish_account_relay_lists(
            "alice",
            AccountRelayListBootstrap::new(
                vec![
                    TransportEndpoint("wss://relay1.example".into()),
                    TransportEndpoint("wss://relay2.example".into()),
                ],
                vec![endpoint(&seed_url)],
            ),
        )
        .await
        .unwrap();

    assert!(status.complete);
    assert_eq!(
        status.default_relays,
        vec![
            "wss://relay1.example".to_owned(),
            "wss://relay2.example".to_owned()
        ]
    );
    assert_eq!(status.bootstrap_relays, vec![seed_url.clone()]);
    assert_eq!(status.nip65.kind, 10002);
    assert_eq!(status.inbox.kind, 10050);

    let account_id = home.account("alice").unwrap().account_id_hex;
    let fetched = app
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &account_id,
            vec![endpoint(&seed_url)],
            None,
        )
        .await
        .unwrap()
        .expect("published lists");
    assert!(fetched.complete);
    assert_eq!(fetched.nip65, status.nip65);
    assert_eq!(fetched.inbox, status.inbox);
    assert_eq!(fetched.nip65.relays, status.default_relays);
    assert_eq!(fetched.inbox.relays, status.default_relays);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_public_methods_read_and_update_each_account_relay_list() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let (_seed, app, seed_url) = mock_app(&dir).await;
    let (_inbox_relay, inbox_url) = mock_relay().await;

    let status = app
        .set_account_nip65_relays(
            "alice",
            vec![endpoint(&seed_url)],
            vec![endpoint(&seed_url)],
        )
        .await
        .unwrap();
    assert_eq!(status.nip65.relays, vec![seed_url.clone()]);
    assert_eq!(
        app.account_nip65_relays("alice").unwrap(),
        vec![seed_url.clone()]
    );

    let status = app
        .set_account_inbox_relays(
            "alice",
            vec![endpoint(&inbox_url)],
            vec![endpoint(&seed_url)],
        )
        .await
        .unwrap();
    assert!(status.complete);
    assert_eq!(status.inbox.relays, vec![inbox_url.clone()]);
    assert_eq!(
        app.account_inbox_relays("alice").unwrap(),
        vec![inbox_url.clone()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_app_nip65_getter_setter_round_trip_preserves_roles() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let (_seed, app, seed_url) = mock_app(&dir).await;
    let read_only_url = "wss://read-only.example".to_owned();

    let status = app
        .publish_account_nip65_relay_set(
            "alice",
            vec![endpoint(&seed_url), endpoint(&read_only_url)],
            vec![endpoint(&seed_url)],
            vec![endpoint(&seed_url)],
        )
        .await
        .unwrap();
    assert_eq!(
        status.nip65.read_relays,
        vec![seed_url.clone(), read_only_url.clone()]
    );
    assert_eq!(status.nip65.write_relays, vec![seed_url.clone()]);

    let editable_relays = app.account_nip65_relays("alice").unwrap();
    assert_eq!(
        editable_relays,
        vec![seed_url.clone(), read_only_url.clone()]
    );
    let status = app
        .set_account_nip65_relays(
            "alice",
            editable_relays.into_iter().map(TransportEndpoint).collect(),
            vec![endpoint(&seed_url)],
        )
        .await
        .unwrap();

    assert_eq!(
        status.nip65.read_relays,
        vec![seed_url.clone(), read_only_url]
    );
    assert_eq!(status.nip65.write_relays, vec![seed_url]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_list_fetch_only_uses_requested_bootstrap_relays_without_cache() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let (seed_a, seed_a_url) = mock_relay().await;
    let (seed_b, seed_b_url) = mock_relay().await;
    let _relays = (seed_a, seed_b);
    let app = MarmotApp::with_relay(dir.path(), seed_a_url.clone());

    publish_account_relay_lists_at(
        &home,
        "alice",
        &seed_a_url,
        &seed_a_url,
        test_unix_now_seconds(),
    )
    .await;

    let account_id = home.account("alice").unwrap().account_id_hex;
    let missing_from_seed_b = app
        .directory()
        .fetch_account_relay_list_status_for_account_id(&account_id, vec![endpoint(&seed_b_url)])
        .await
        .unwrap();

    assert!(!missing_from_seed_b.complete);
    assert_eq!(
        missing_from_seed_b.missing,
        vec![MissingRelayListKind::Nip65, MissingRelayListKind::Inbox]
    );
    assert_eq!(missing_from_seed_b.bootstrap_relays, vec![seed_b_url]);
}

// Investigation-only regression: metadata is split across discovery and the
// identity's advertised outbox, with a third relay owning Welcome delivery.
async fn existing_login_preserves_outbox_only_inbox(external_signer: bool, stale_first_hop: bool) {
    storage_sqlite::relax_storage_for_test_process();
    use nostr::prelude::ToBech32;

    let publisher_dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(publisher_dir.path());
    let keys = Keys::generate();
    home.import_account("publisher", &keys.secret_key().to_secret_hex())
        .unwrap();
    let (_discovery, discovery_url) = mock_relay().await;
    let (_outbox, outbox_url) = mock_relay().await;
    let (_inbox, inbox_url) = mock_relay().await;
    let created_at = test_unix_now_seconds().saturating_sub(60);
    if stale_first_hop {
        publish_nostr_event_at(
            &home,
            "publisher",
            &discovery_url,
            10050,
            vec![vec!["relay".into(), discovery_url.clone()]],
            String::new(),
            created_at.saturating_sub(60),
        )
        .await;
    }
    publish_nostr_event_at(
        &home,
        "publisher",
        &discovery_url,
        10002,
        vec![vec!["r".into(), outbox_url.clone(), "write".into()]],
        String::new(),
        created_at,
    )
    .await;
    publish_nostr_event_at(
        &home,
        "publisher",
        &outbox_url,
        10050,
        vec![vec!["relay".into(), inbox_url.clone()]],
        String::new(),
        created_at,
    )
    .await;

    let app_dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay_and_config(
        app_dir.path(),
        discovery_url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let request = AccountSetupRequest {
        default_relays: vec![endpoint(&discovery_url)],
        bootstrap_relays: vec![endpoint(&discovery_url)],
        inbox_relays: Vec::new(),
        discovery_relays: vec![endpoint(&discovery_url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: false,
        ..AccountSetupRequest::default()
    };
    let result = if external_signer {
        runtime
            .login_external_signer(
                keys.public_key().to_hex(),
                TestExternalAccountSigner { keys },
                request,
            )
            .await
    } else {
        runtime
            .create_or_import_account(AccountSetupRequest {
                import_nsec: Some(zeroize::Zeroizing::new(
                    keys.secret_key().to_bech32().unwrap(),
                )),
                ..request
            })
            .await
    };
    runtime.shutdown().await;
    let result = result.expect("existing account setup must resolve its advertised inbox");
    assert_eq!(result.relay_lists.nip65.relays, vec![outbox_url]);
    assert_eq!(
        result.relay_lists.inbox.relays,
        vec![inbox_url],
        "login must discover kind 10050 on the advertised outbox and preserve its inbox instead of publishing defaults"
    );
    assert_eq!(
        result.relay_lists.inbox.created_at, created_at,
        "login must preserve the existing inbox advertisement timestamp"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_preserves_inbox_metadata_only_on_discovered_outbox() {
    existing_login_preserves_outbox_only_inbox(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_signer_preserves_inbox_metadata_only_on_discovered_outbox() {
    existing_login_preserves_outbox_only_inbox(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_stale_first_hop_inbox_does_not_mask_newer_outbox_inbox() {
    existing_login_preserves_outbox_only_inbox(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_signer_stale_first_hop_inbox_does_not_mask_newer_outbox_inbox() {
    existing_login_preserves_outbox_only_inbox(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_list_empty_fetch_keeps_cached_lists() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let (seed_a, seed_a_url) = mock_relay().await;
    let (seed_b, seed_b_url) = mock_relay().await;
    let _relays = (seed_a, seed_b);
    let app = MarmotApp::with_relay(dir.path(), seed_a_url.clone());

    let cached = app
        .publish_account_relay_lists(
            "alice",
            AccountRelayListBootstrap::new(
                vec![endpoint(&seed_a_url)],
                vec![endpoint(&seed_a_url)],
            ),
        )
        .await
        .unwrap();

    let account_id = home.account("alice").unwrap().account_id_hex;
    let fetched = app
        .directory()
        .fetch_account_relay_list_status_for_account_id(&account_id, vec![endpoint(&seed_b_url)])
        .await
        .unwrap();

    assert_eq!(fetched, cached);
    let directory_entry = app
        .directory()
        .directory_entry_for_account_id(&account_id)
        .unwrap()
        .expect("cached directory entry");
    assert_eq!(directory_entry.relay_lists, cached);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_ignores_retired_published_routes_without_rewriting_relay_lists() {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let publisher_dir = tempfile::tempdir().unwrap();
    let publisher_home = AccountHome::open(publisher_dir.path());
    let keys = Keys::generate();
    let secret_hex = keys.secret_key().to_secret_hex();
    let secret_nsec = keys.secret_key().to_bech32().unwrap();
    publisher_home
        .import_account("publisher", &secret_hex)
        .unwrap();

    let (_relay, relay_url) = mock_relay().await;
    publish_account_relay_lists_at(
        &publisher_home,
        "publisher",
        &relay_url,
        "wss://relay.nostr.band",
        test_unix_now_seconds(),
    )
    .await;

    let app_dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay_and_config(
        app_dir.path(),
        relay_url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let imported = runtime
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(zeroize::Zeroizing::new(secret_nsec)),
            default_relays: vec![endpoint(&relay_url)],
            bootstrap_relays: vec![endpoint(&relay_url)],
            inbox_relays: Vec::new(),
            discovery_relays: vec![endpoint(&relay_url)],
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
            ..AccountSetupRequest::default()
        })
        .await
        .expect("a retired published relay must not block account import");

    assert!(imported.relay_lists.complete);
    assert_eq!(
        imported.relay_lists.nip65.relays,
        vec!["wss://relay.nostr.band"]
    );
    assert_eq!(
        imported.relay_lists.inbox.relays,
        vec!["wss://relay.nostr.band"]
    );
    assert!(imported.key_package_bytes.is_some());
    assert_eq!(
        app.account_relay_list_status(&imported.account.label)
            .unwrap(),
        imported.relay_lists,
        "runtime filtering must not rewrite or hide the published relay lists"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
// External signers were a distinct reported failure mode: this intentionally
// pins `login_external_signer`, not only the shared routing helpers exercised
// by the nsec-import regression above.
async fn external_signer_login_ignores_retired_routes_without_rewriting_relay_lists() {
    storage_sqlite::relax_storage_for_test_process();
    let publisher_dir = tempfile::tempdir().unwrap();
    let publisher_home = AccountHome::open(publisher_dir.path());
    let keys = Keys::generate();
    publisher_home
        .import_account("publisher", &keys.secret_key().to_secret_hex())
        .unwrap();

    let (_relay, relay_url) = mock_relay().await;
    publish_account_relay_lists_at(
        &publisher_home,
        "publisher",
        &relay_url,
        "wss://relay.nostr.band",
        test_unix_now_seconds(),
    )
    .await;

    let app_dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay_and_config(
        app_dir.path(),
        relay_url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let logged_in = runtime
        .login_external_signer(
            keys.public_key().to_hex(),
            TestExternalAccountSigner { keys },
            AccountSetupRequest {
                default_relays: vec![endpoint(&relay_url)],
                bootstrap_relays: vec![endpoint(&relay_url)],
                inbox_relays: Vec::new(),
                discovery_relays: vec![endpoint(&relay_url)],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            },
        )
        .await
        .expect("a retired published relay must not block external-signer login");

    assert!(logged_in.account.external_signing);
    assert!(!logged_in.account.local_signing);
    assert!(logged_in.relay_lists.complete);
    assert_eq!(
        logged_in.relay_lists.nip65.relays,
        vec!["wss://relay.nostr.band"]
    );
    assert_eq!(
        logged_in.relay_lists.inbox.relays,
        vec!["wss://relay.nostr.band"]
    );
    assert!(logged_in.key_package_bytes.is_some());
    assert_eq!(
        app.account_relay_list_status(&logged_in.account.label)
            .unwrap(),
        logged_in.relay_lists,
        "runtime filtering must not rewrite or hide external accounts' published relay lists"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_key_package_fetch_falls_back_when_published_outbox_is_retired() {
    let publisher_dir = tempfile::tempdir().unwrap();
    let publisher_home = AccountHome::open(publisher_dir.path());
    let (_relay, publisher_app, relay_url) = mock_app(&publisher_dir).await;
    let publisher_runtime = MarmotAppRuntime::new(publisher_app.clone());
    let created = create_network_ready_identity(&publisher_runtime, relay_setup(&relay_url)).await;
    publish_account_relay_lists_at(
        &publisher_home,
        &created.account.label,
        &relay_url,
        "wss://relay.nostr.band",
        test_unix_now_seconds() + 1,
    )
    .await;

    let consumer_dir = tempfile::tempdir().unwrap();
    let consumer = MarmotApp::with_relay_and_config(
        consumer_dir.path(),
        relay_url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let fetched = consumer
        .directory()
        .fetch_latest_key_package_for_account_id(
            &created.account.account_id_hex,
            vec![endpoint(&relay_url)],
        )
        .await
        .expect("configured directory relays should recover a remote KeyPackage");

    assert_eq!(
        fetched.relay_lists.nip65.relays,
        vec!["wss://relay.nostr.band"]
    );
    // The latest of the account's KeyPackages: on the shipped default its
    // `0x0020` one, published after the `0x0001` one setup reports (#3973).
    let published = consumer
        .directory()
        .read_account_key_package_slots(
            &created.account.account_id_hex,
            &[endpoint(&relay_url)],
            None,
        )
        .await
        .unwrap();
    assert!(
        published
            .all_valid_key_packages
            .iter()
            .any(
                |slot| slot.fetched.key_package_event_id == fetched.key_package_event_id
                    && slot.fetched.key_package == fetched.key_package
            )
    );
    assert!(published.all_valid_key_packages.iter().any(|slot| {
        slot.ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID
            && slot.fetched.key_package.bytes().len() == created.key_package_bytes.unwrap()
    }));

    publisher_runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_list_edits_reject_retired_endpoints_in_every_input_role() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let (_seed, app, seed_url) = mock_app(&dir).await;

    let inbox = app
        .set_account_inbox_relays(
            "alice",
            vec![endpoint(&seed_url), endpoint("wss://relay.nostr.band")],
            vec![endpoint(&seed_url)],
        )
        .await;
    assert!(
        matches!(inbox, Err(AppError::RelayDirectory(message)) if message.contains("account relay-list declaration") && message.contains("retired"))
    );

    let bootstrap = app
        .publish_account_relay_lists(
            "alice",
            AccountRelayListBootstrap::new(
                vec![endpoint(&seed_url)],
                vec![endpoint("wss://relay.nostr.band")],
            ),
        )
        .await;
    assert!(
        matches!(bootstrap, Err(AppError::RelayDirectory(message)) if message.contains("account relay-list publication") && message.contains("retired"))
    );

    let nip65_read = app
        .publish_account_nip65_relay_set(
            "alice",
            vec![endpoint("wss://relay.nostr.band")],
            vec![endpoint(&seed_url)],
            vec![endpoint(&seed_url)],
        )
        .await;
    assert!(
        matches!(nip65_read, Err(AppError::RelayDirectory(message)) if message.contains("account NIP-65 read-relay declaration") && message.contains("retired"))
    );

    let nip65_write = app
        .publish_account_nip65_relay_set(
            "alice",
            vec![endpoint(&seed_url)],
            vec![endpoint("wss://relay.nostr.band")],
            vec![endpoint(&seed_url)],
        )
        .await;
    assert!(
        matches!(nip65_write, Err(AppError::RelayDirectory(message)) if message.contains("account NIP-65 write-relay declaration") && message.contains("retired"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_list_all_read_fetch_clears_cached_write_targets() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let (_seed, app, seed_url) = mock_app(&dir).await;

    let cached = app
        .publish_account_relay_lists(
            "alice",
            AccountRelayListBootstrap::new(vec![endpoint(&seed_url)], vec![endpoint(&seed_url)]),
        )
        .await
        .unwrap();
    assert_eq!(cached.nip65.relays, vec![seed_url.clone()]);

    publish_nostr_event_at(
        &home,
        "alice",
        &seed_url,
        KIND_NIP65_RELAY_LIST,
        vec![vec![
            "r".to_owned(),
            "wss://read-only.example".to_owned(),
            "read".to_owned(),
        ]],
        String::new(),
        test_unix_now_seconds() + 1,
    )
    .await;

    let account_id = home.account("alice").unwrap().account_id_hex;
    let fetched = app
        .directory()
        .fetch_account_relay_list_status_for_account_id(&account_id, vec![endpoint(&seed_url)])
        .await
        .unwrap();

    assert!(fetched.nip65.relays.is_empty());
    assert!(fetched.nip65.write_relays.is_empty());
    assert_eq!(fetched.nip65.read_relays, vec!["wss://read-only.example"]);
    assert_eq!(fetched.inbox, cached.inbox);
    assert_eq!(fetched.missing, vec![MissingRelayListKind::Nip65]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_list_fetch_rejects_future_events_and_keeps_cached_lists() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let (seed_a, seed_a_url) = mock_relay().await;
    let (seed_b, seed_b_url) = mock_relay().await;
    let _relays = (seed_a, seed_b);
    let app = MarmotApp::with_relay(dir.path(), seed_a_url.clone());

    let cached = app
        .publish_account_relay_lists(
            "alice",
            AccountRelayListBootstrap::new(
                vec![endpoint(&seed_a_url)],
                vec![endpoint(&seed_a_url)],
            ),
        )
        .await
        .unwrap();
    publish_account_relay_lists_at(
        &home,
        "alice",
        &seed_b_url,
        "wss://future.example",
        test_unix_now_seconds() + 600,
    )
    .await;

    let account_id = home.account("alice").unwrap().account_id_hex;
    let fetched = app
        .directory()
        .fetch_account_relay_list_status_for_account_id(&account_id, vec![endpoint(&seed_b_url)])
        .await
        .unwrap();

    assert_eq!(fetched, cached);
    let directory_entry = app
        .directory()
        .directory_entry_for_account_id(&account_id)
        .unwrap()
        .expect("cached directory entry");
    assert_eq!(directory_entry.relay_lists, cached);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_list_future_skew_is_configurable_at_app_instantiation() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let (_seed, seed_url) = mock_relay().await;
    let app = MarmotApp::with_relays_and_config(
        dir.path(),
        vec![seed_url.clone()],
        MarmotAppConfig::white_noise()
            .with_directory_max_future_skew(Duration::from_secs(900))
            .with_allow_loopback_relay_endpoints(true),
    );

    publish_account_relay_lists_at(
        &home,
        "alice",
        &seed_url,
        "wss://within-skew.example",
        test_unix_now_seconds() + 600,
    )
    .await;

    let account_id = home.account("alice").unwrap().account_id_hex;
    let fetched = app
        .directory()
        .fetch_account_relay_list_status_for_account_id(&account_id, vec![endpoint(&seed_url)])
        .await
        .unwrap();

    assert!(fetched.complete);
    assert_eq!(
        fetched.default_relays,
        vec!["wss://within-skew.example".to_owned()]
    );
}

// NIP-30: upload unsent, then name the attachment by its locator url.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nip30_emoji_media_and_reaction_reach_peer() {
    use marmot_app::{
        AttachmentAcquisitionMode, AttachmentAutomaticPermission, AttachmentLocalTarget,
        AttachmentTransferState, MediaAttachmentOutcome,
    };

    storage_sqlite::relax_storage_for_test_process();
    async fn acquire(
        runtime: &MarmotAppRuntime,
        account: &str,
        group: &GroupId,
        target: AttachmentLocalTarget,
        expected: &[u8],
    ) -> marmot_app::AttachmentAssetRef {
        let transfers = runtime
            .subscribe_attachment_transfers(account, group, vec![target.clone()])
            .await
            .unwrap();
        assert!(
            runtime
                .request_automatic_attachment(account, group, target.clone())
                .await
                .unwrap()
                .status
                .is_some()
        );
        timeout(Duration::from_secs(20), async {
            loop {
                let rows = transfers
                    .next()
                    .await
                    .unwrap()
                    .expect("live attachment transfer subscription");
                let row = rows[0]
                    .as_ref()
                    .expect("source remains available while acquiring");
                if row.state == AttachmentTransferState::Ready {
                    break;
                }
                assert!(
                    !matches!(
                        row.state,
                        AttachmentTransferState::Failed | AttachmentTransferState::RetryExhausted
                    ),
                    "artwork transfer failed: {:?}",
                    row.state
                );
            }
        })
        .await
        .expect("reaction artwork acquired through HostManaged policy");
        transfers.close();
        let asset = runtime
            .attachment_local_assets(account, group, vec![target])
            .await
            .unwrap()
            .remove(0)
            .expect("verified local artwork");
        let bytes = runtime
            .read_attachment_asset(account, asset.reference.clone(), 0, 1024)
            .await
            .unwrap()
            .expect("opaque local artwork read");
        assert_eq!(bytes.as_slice(), expected);
        asset.reference
    }

    async fn advance_epoch(
        runtime: &MarmotAppRuntime,
        sender: &str,
        peer: &str,
        group: &GroupId,
        events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
        name: &str,
    ) {
        let before = runtime.group_mls_state(sender, group).await.unwrap().epoch;
        runtime
            .update_group_profile(sender, group, Some(name.into()), None)
            .await
            .unwrap();
        timeout(Duration::from_secs(20), async {
            loop {
                if runtime.group_mls_state(sender, group).await.unwrap().epoch > before
                    && runtime.group_mls_state(peer, group).await.unwrap().epoch > before
                {
                    break;
                }
                events.recv().await.unwrap();
            }
        })
        .await
        .expect("both peers advance before the artwork step");
    }

    let dir = tempfile::tempdir().unwrap();
    let (_relay, url) = mock_relay().await;
    let blossom = mock_blossom().await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise()
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true)
            .with_attachment_acquisition_mode(AttachmentAcquisitionMode::HostManaged)
            .with_deployment(marmot_app::MarmotDeployment {
                new_group_media_endpoints: vec![blossom.url.clone()],
                ..marmot_app::MarmotDeployment::white_noise()
            }),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (alice, bob) = (alice.account, bob.account);
    let a = &alice.account_id_hex;
    let b = &bob.account_id_hex;
    for account in [a, b] {
        let generation = runtime
            .begin_attachment_permission_update(account)
            .await
            .unwrap();
        assert!(
            runtime
                .set_attachment_automatic_permission(
                    account,
                    generation,
                    AttachmentAutomaticPermission {
                        images: true,
                        ..Default::default()
                    }
                )
                .await
                .unwrap()
        );
    }
    let mut events = runtime.subscribe();
    let group = create_runtime_group(&runtime, a, "emoji", std::slice::from_ref(b)).await;
    wait_for_group_join(&mut events, b, &group).await;
    accept_group_invite_retrying_busy(&runtime, b, &group)
        .await
        .unwrap();

    let emoji_png = b"emoji payload".to_vec();
    let upload = runtime
        .upload_media(
            a,
            &group,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "party.png".into(),
                    media_type: "image/png".into(),
                    plaintext: emoji_png.clone(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    assert!(upload.sent.is_none());
    let reference = upload.attachments[0].reference.clone();
    let url = reference.locators[0].value.clone();
    let emoji: Vec<String> = vec!["emoji".into(), "party".into(), url.clone()];
    let sent = runtime
        .send_tagged_media(
            a,
            &group,
            vec![reference.clone()],
            Some("hi :party:".into()),
            vec![emoji.clone()],
        )
        .await
        .unwrap();
    let id = &sent.message_ids[0];
    wait_for_event(&mut events, |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == b && &m.message.message_id_hex == id)).await;
    let received = app
        .message_by_id(&bob.label, &hex::encode(group.as_slice()), id)
        .unwrap()
        .unwrap();
    assert_eq!(received.plaintext, "hi :party:");
    assert!(received.tags.contains(&emoji));
    let locator = format!("locator blossom-v1 {url}");
    assert!(
        received
            .tags
            .iter()
            .any(|tag| tag[0] == "imeta" && tag.contains(&locator))
    );
    acquire(
        &runtime,
        b,
        &group,
        AttachmentLocalTarget {
            message_id_hex: id.clone(),
            source_message_id_hex: app
                .timeline_message(&bob.label, &hex::encode(group.as_slice()), id)
                .unwrap()
                .unwrap()
                .source_message_id_hex
                .unwrap(),
            attachment_index: 0,
        },
        &emoji_png,
    )
    .await;

    // Reaction-only media uses a fresh epoch, independently of the earlier chat's key.
    advance_epoch(&runtime, a, b, &group, &mut events, "before reaction").await;
    // The same shape on a kind-7: the reaction carries its own imeta.
    let reaction = runtime
        .upload_media(
            b,
            &group,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "cat.png".into(),
                    media_type: "image/png".into(),
                    plaintext: b"cat payload".to_vec(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    let cat = reaction.attachments[0].reference.clone();
    assert!(cat.source_epoch > reference.source_epoch);
    let cat_tag: Vec<String> = vec!["emoji".into(), "cat".into(), cat.locators[0].value.clone()];
    let reacted = runtime
        .react_with_media(
            b,
            &group,
            id,
            ":cat:",
            vec![cat_tag.clone()],
            vec![cat.clone()],
        )
        .await
        .unwrap();
    let reaction_id = &reacted.message_ids[0];
    wait_for_event(&mut events, |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == a && &m.message.message_id_hex == reaction_id)).await;
    let received = app
        .message_by_id(&alice.label, &hex::encode(group.as_slice()), reaction_id)
        .unwrap()
        .unwrap();
    assert_eq!(received.plaintext, ":cat:");
    assert!(received.tags.contains(&cat_tag));
    assert!(received.tags.iter().any(|tag| tag[0] == "imeta"));
    // Acquisition must still decrypt the reaction after its source epoch passes.
    advance_epoch(&runtime, a, b, &group, &mut events, "after reaction").await;
    assert!(runtime.group_mls_state(a, &group).await.unwrap().epoch > cat.source_epoch);
    let artwork = runtime
        .reaction_attachment(a, &group, reaction_id)
        .await
        .unwrap()
        .expect("bounded reaction artwork lookup");
    let MediaAttachmentOutcome::Accepted {
        attachment_index,
        reference: resolved,
    } = artwork.attachment
    else {
        panic!("validated artwork")
    };
    assert_eq!(resolved.ciphertext_sha256, cat.ciphertext_sha256);
    let target = AttachmentLocalTarget {
        message_id_hex: artwork.message_id_hex,
        source_message_id_hex: artwork.source_message_id_hex,
        attachment_index,
    };
    let old_asset = acquire(&runtime, a, &group, target.clone(), b"cat payload").await;

    // Another author uses the same shortcode on the same target with different artwork.
    // Choose the actual canonical earliest source below, including timestamp ties.
    let uploaded = runtime
        .upload_media(
            a,
            &group,
            MediaUploadRequest {
                message_tags: Vec::new(),
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "another-cat.png".into(),
                    media_type: "image/png".into(),
                    plaintext: b"other cat".to_vec(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: Some(blossom.url.clone()),
            },
        )
        .await
        .unwrap();
    let other_cat = uploaded.attachments[0].reference.clone();
    let other_reaction = runtime
        .react_with_media(
            a,
            &group,
            id,
            ":cat:",
            vec![vec![
                "emoji".into(),
                "cat".into(),
                other_cat.locators[0].value.clone(),
            ]],
            vec![other_cat.clone()],
        )
        .await
        .unwrap();
    let other_reaction_id = &other_reaction.message_ids[0];
    wait_for_event(&mut events, |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == b && &m.message.message_id_hex == other_reaction_id)).await;
    let other_artwork = runtime
        .reaction_attachment(a, &group, other_reaction_id)
        .await
        .unwrap()
        .unwrap();
    let MediaAttachmentOutcome::Accepted {
        attachment_index,
        reference: resolved,
    } = other_artwork.attachment
    else {
        panic!("other validated artwork")
    };
    assert_eq!(resolved.ciphertext_sha256, other_cat.ciphertext_sha256);
    assert_ne!(resolved.ciphertext_sha256, cat.ciphertext_sha256);
    let other_target = AttachmentLocalTarget {
        message_id_hex: other_artwork.message_id_hex,
        source_message_id_hex: other_artwork.source_message_id_hex,
        attachment_index,
    };
    let other_asset = acquire(&runtime, a, &group, other_target.clone(), b"other cat").await;
    let mut window = runtime
        .open_conversation_window(
            a,
            &group,
            marmot_app::ConversationOpenQuery {
                target: marmot_app::ConversationOpenTarget::Message(id.clone()),
                limit: 20,
            },
        )
        .await
        .unwrap();
    let tally = window
        .snapshot
        .presentation
        .messages
        .iter()
        .find(|row| &row.message_id_hex == id)
        .unwrap()
        .reactions
        .items
        .iter()
        .find(|reaction| reaction.emoji == ":cat:")
        .unwrap();
    assert_eq!(tally.count, 2);
    let earliest = tally.reaction_message_id_hex.clone().unwrap();
    let (removed_id, successor_id, owner, receiver, removed_target, removed_asset, expected_hash) =
        if earliest == *reaction_id {
            (
                reaction_id,
                other_reaction_id,
                b,
                a,
                target,
                old_asset,
                &other_cat.ciphertext_sha256,
            )
        } else {
            assert_eq!(&earliest, other_reaction_id);
            (
                other_reaction_id,
                reaction_id,
                a,
                b,
                other_target,
                other_asset,
                &cat.ciphertext_sha256,
            )
        };
    let removal = runtime
        .unreact_from_message(owner, &group, id)
        .await
        .unwrap();
    let removal_id = &removal.message_ids[0];
    wait_for_event(&mut events, |event| matches!(event, MarmotAppEvent::MessageReceived(m) if &m.account_id_hex == receiver && &m.message.message_id_hex == removal_id)).await;
    assert!(
        runtime
            .reaction_attachment(a, &group, removed_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .attachment_local_assets(a, &group, vec![removed_target.clone()])
            .await
            .unwrap()[0]
            .is_none()
    );
    assert!(
        runtime
            .read_attachment_asset(a, removed_asset, 0, 1024)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .request_automatic_attachment(a, &group, removed_target)
            .await
            .unwrap()
            .status
            .is_none()
    );
    let successor = runtime
        .reaction_attachment(a, &group, successor_id)
        .await
        .unwrap()
        .expect("successor source stays acquirable");
    let MediaAttachmentOutcome::Accepted { reference, .. } = successor.attachment else {
        panic!("successor artwork")
    };
    assert_eq!(&reference.ciphertext_sha256, expected_hash);
    timeout(Duration::from_secs(20), async {
        loop {
            let snapshot = window
                .recv()
                .await
                .unwrap()
                .expect("live conversation window");
            let Some(tally) = snapshot
                .presentation
                .messages
                .iter()
                .find(|row| &row.message_id_hex == id)
                .and_then(|row| {
                    row.reactions
                        .items
                        .iter()
                        .find(|reaction| reaction.emoji == ":cat:")
                })
            else {
                continue;
            };
            if tally.reaction_message_id_hex.as_ref() == Some(successor_id) {
                assert_eq!(tally.count, 1);
                break;
            }
        }
    })
    .await
    .expect("removal selects the next active reaction artwork source");
    drop(window);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_cache_is_durable_app_state_not_json_user_files() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let (_seed, app, seed_url) = mock_app(&dir).await;
    let account_id = home.account("alice").unwrap().account_id_hex;

    app.publish_account_relay_lists(
        "alice",
        AccountRelayListBootstrap::new(vec![endpoint(&seed_url)], vec![endpoint(&seed_url)]),
    )
    .await
    .unwrap();

    let reopened = MarmotApp::with_relay(dir.path(), seed_url);
    let cached = reopened
        .directory()
        .directory_entry_for_account_id(&account_id)
        .unwrap()
        .expect("directory entry");

    assert_eq!(cached.account_id_hex, account_id);
    assert!(cached.relay_lists.complete);
    let cache_path = home.account_dir("alice").join("app-cache.sqlite3");
    assert!(cache_path.exists());
    assert!(sqlite_file_requires_key_for_test(&cache_path));
    assert!(!dir.path().join("app-cache.sqlite3").exists());
    assert!(!dir.path().join("directory/users").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_directory_refresh_precaches_follows_profiles_and_searches_by_radius() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    home.create_account("carol").unwrap();
    let alice_id = home.account("alice").unwrap().account_id_hex;
    let bob_id = home.account("bob").unwrap().account_id_hex;
    let carol_id = home.account("carol").unwrap().account_id_hex;
    let (_seed, app, seed_url) = mock_app(&dir).await;
    let bootstrap =
        AccountRelayListBootstrap::new(vec![endpoint(&seed_url)], vec![endpoint(&seed_url)]);

    app.publish_user_profile(
        "bob",
        UserProfileMetadata {
            name: Some("bob".into()),
            display_name: Some("Bob Builder".into()),
            about: Some("Can we fix it".into()),
            picture: None,
            banner: None,
            nip05: Some("bob@example.test".into()),
            lud16: None,
            created_at: 0,
            source_relays: Vec::new(),
            extra: Default::default(),
        },
        bootstrap.clone(),
    )
    .await
    .unwrap();
    app.publish_user_profile(
        "carol",
        UserProfileMetadata {
            name: Some("carol".into()),
            display_name: Some("Carol Singer".into()),
            about: None,
            picture: None,
            banner: None,
            nip05: None,
            lud16: None,
            created_at: 0,
            source_relays: Vec::new(),
            extra: Default::default(),
        },
        bootstrap.clone(),
    )
    .await
    .unwrap();
    app.publish_account_follow_list("alice", &[&bob_id], bootstrap.clone())
        .await
        .unwrap();
    app.publish_account_follow_list("bob", &[&carol_id], bootstrap.clone())
        .await
        .unwrap();

    let alice_refresh = app
        .directory()
        .refresh_user_directory_for_account_id(&alice_id, vec![endpoint(&seed_url)])
        .await
        .unwrap();
    assert_eq!(alice_refresh.follow_count, 1);
    assert_eq!(alice_refresh.profile_count, 1);

    let bob_refresh = app
        .directory()
        .refresh_user_directory_for_account_id(&bob_id, vec![endpoint(&seed_url)])
        .await
        .unwrap();
    assert_eq!(bob_refresh.follow_count, 1);
    assert_eq!(bob_refresh.profile_count, 1);

    let alice_record = app
        .directory()
        .directory_entry_for_account_id(&alice_id)
        .unwrap()
        .expect("alice directory record");
    assert_eq!(alice_record.account_id_hex, alice_id);
    assert!(alice_record.npub.starts_with("npub1"));
    assert_eq!(alice_record.local_account.as_ref().unwrap().label, "alice");
    assert_eq!(alice_record.follows, vec![bob_id.clone()]);

    let bob_record = app
        .directory()
        .directory_entry_for_account_id(&bob_id)
        .unwrap()
        .expect("bob directory record");
    assert_eq!(
        bob_record.profile.as_ref().unwrap().display_name.as_deref(),
        Some("Bob Builder")
    );

    async fn collect_search(
        app: &MarmotApp,
        searcher_account_id_hex: String,
        query: &str,
        radius_end: u8,
    ) -> std::collections::HashMap<String, marmot_app::UserDirectorySearchResult> {
        let mut sub = app
            .directory()
            .search_users(marmot_app::UserSearchParams {
                searcher_account_id_hex,
                query: query.into(),
                radius_start: 0,
                radius_end,
                radius_one_seeds: Vec::new(),
            })
            .await
            .unwrap();
        let mut results = std::collections::HashMap::new();
        while let Some(update) = sub.next_update().await {
            for item in update.new_results.into_iter().chain(update.updated_results) {
                results.insert(item.account_id_hex.clone(), item);
            }
        }
        results
    }

    let bob_results = collect_search(&app, alice_id.clone(), "builder", 1).await;
    assert_eq!(bob_results[&bob_id].radius, 1);

    let carol_too_close = collect_search(&app, alice_id.clone(), "carol", 1).await;
    assert!(
        carol_too_close
            .get(&carol_id)
            .is_none_or(|result| result.radius == marmot_app::OFF_GRAPH_SEARCH_RADIUS)
    );

    let carol_results = collect_search(&app, alice_id, "carol", 2).await;
    assert_eq!(carol_results[&carol_id].radius, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_directory_refresh_rejects_future_follow_and_profile_events() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    home.create_account("carol").unwrap();
    let alice_id = home.account("alice").unwrap().account_id_hex;
    let bob_id = home.account("bob").unwrap().account_id_hex;
    let carol_id = home.account("carol").unwrap().account_id_hex;
    let (seed_a, seed_a_url) = mock_relay().await;
    let (seed_b, seed_b_url) = mock_relay().await;
    let _relays = (seed_a, seed_b);
    let app = MarmotApp::with_relay(dir.path(), seed_a_url.clone());
    let bootstrap =
        AccountRelayListBootstrap::new(vec![endpoint(&seed_a_url)], vec![endpoint(&seed_a_url)]);

    app.publish_user_profile(
        "bob",
        UserProfileMetadata {
            name: Some("Bob Builder".into()),
            ..UserProfileMetadata::default()
        },
        bootstrap.clone(),
    )
    .await
    .unwrap();
    app.publish_account_follow_list("alice", &[&bob_id], bootstrap)
        .await
        .unwrap();
    app.directory()
        .refresh_user_directory_for_account_id(&alice_id, vec![endpoint(&seed_a_url)])
        .await
        .unwrap();

    let future_created_at = test_unix_now_seconds() + 600;
    publish_follow_list_at(
        &home,
        "alice",
        &seed_b_url,
        std::slice::from_ref(&carol_id),
        future_created_at,
    )
    .await;
    publish_profile_at(&home, "bob", &seed_b_url, "Future Bob", future_created_at).await;

    let refresh = app
        .directory()
        .refresh_user_directory_for_account_id(&alice_id, vec![endpoint(&seed_b_url)])
        .await
        .unwrap();
    assert_eq!(refresh.follow_count, 1);
    assert_eq!(refresh.profile_count, 0);

    let alice_record = app
        .directory()
        .directory_entry_for_account_id(&alice_id)
        .unwrap()
        .expect("alice directory record");
    assert_eq!(alice_record.follows, vec![bob_id.clone()]);
    let bob_record = app
        .directory()
        .directory_entry_for_account_id(&bob_id)
        .unwrap()
        .expect("bob directory record");
    assert_eq!(
        bob_record.profile.as_ref().unwrap().name.as_deref(),
        Some("Bob Builder")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_storage_records_received_messages() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    let alice_id = home.account("alice").unwrap().account_id_hex;

    let (_relay, app, url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "messages", &["bob"]).await;
    let alice_groups = app.groups("alice").unwrap();
    assert_eq!(alice_groups[0].profile.component_id, 0x8001);
    assert_eq!(alice_groups[0].profile.component, "marmot.group.profile.v1");
    assert_eq!(alice_groups[0].profile.name, "messages");
    assert_eq!(alice_groups[0].image.component_id, 0x8002);
    assert_eq!(
        alice_groups[0].image.component,
        "marmot.group.blossom.image.v1"
    );
    assert!(!alice_groups[0].image.present);
    assert_eq!(alice_groups[0].admin_policy.component_id, 0x8003);
    assert_eq!(
        alice_groups[0].admin_policy.component,
        "marmot.group.admin-policy.v1"
    );
    assert_eq!(alice_groups[0].admin_policy.admins.len(), 1);
    bob.sync().await.unwrap();
    let bob_groups = app.groups("bob").unwrap();
    assert_eq!(bob_groups[0].profile.name, "messages");
    assert_eq!(bob_groups[0].admin_policy, alice_groups[0].admin_policy);

    alice
        .send(&group_id, b"persist this projection")
        .await
        .unwrap();
    let alice_messages = MarmotApp::with_relay(dir.path(), url.clone())
        .messages("alice")
        .unwrap();
    assert_eq!(alice_messages.len(), 1);
    assert_eq!(alice_messages[0].direction, "sent");
    assert_eq!(alice_messages[0].sender, alice_id);
    assert_eq!(alice_messages[0].plaintext, "persist this projection");
    let alice_timeline = MarmotApp::with_relay(dir.path(), url.clone())
        .timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group_id.as_slice())),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap();
    assert_eq!(alice_timeline.messages.len(), 1);
    assert_eq!(alice_timeline.messages[0].direction, "sent");
    assert_eq!(alice_timeline.messages[0].sender, alice_id);
    assert_eq!(
        alice_timeline.messages[0].plaintext,
        "persist this projection"
    );

    alice.sync().await.unwrap();
    let alice_messages = MarmotApp::with_relay(dir.path(), url.clone())
        .messages("alice")
        .unwrap();
    assert_eq!(alice_messages.len(), 1);
    let alice_timeline = MarmotApp::with_relay(dir.path(), url.clone())
        .timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group_id.as_slice())),
                ..TimelineMessageQuery::default()
            },
        )
        .unwrap();
    assert_eq!(alice_timeline.messages.len(), 1);
    assert_eq!(alice_timeline.messages[0].direction, "sent");
    assert_eq!(
        alice_timeline.messages[0].plaintext,
        "persist this projection"
    );

    bob.sync().await.unwrap();

    let messages = MarmotApp::with_relay(dir.path(), url)
        .messages("bob")
        .unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].direction, "received");
    assert_eq!(messages[0].sender, alice_id);
    assert_eq!(messages[0].group_id_hex, hex::encode(group_id.as_slice()));
    assert_eq!(messages[0].plaintext, "persist this projection");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_publishes_route_to_own_nip65_not_bootstrap() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (_home, home_url) = mock_relay().await;
    let (_other, other_url) = mock_relay().await;
    let app = MarmotApp::with_relay(dir.path(), home_url.clone());
    let runtime = MarmotAppRuntime::new(app.clone());

    // The account's NIP-65 write relay is the home relay.
    let created = create_network_ready_identity(&runtime, relay_setup(&home_url)).await;
    let id = created.account.account_id_hex.clone();
    let label = created.account.label.clone();

    let status = app
        .directory()
        .account_relay_list_status_for_account_id(&id)
        .unwrap();
    assert!(
        status.nip65.relays.iter().any(|r| r == &home_url),
        "nip65 should include the home relay, got {:?}",
        status.nip65.relays
    );

    // Publish a distinct profile, passing the OTHER relay as bootstrap.
    // Outbox routing must send it to the account's NIP-65 (home), not other.
    app.publish_user_profile(
        &label,
        UserProfileMetadata {
            name: Some("OutboxTest".to_owned()),
            ..UserProfileMetadata::default()
        },
        AccountRelayListBootstrap::new(vec![endpoint(&other_url)], vec![endpoint(&other_url)]),
    )
    .await
    .unwrap();

    // The bootstrap relay must NOT have the profile (outbox ignored it).
    let from_other = app
        .directory()
        .fetch_current_user_profile_for_account_id(&id, vec![endpoint(&other_url)])
        .await
        .unwrap()
        .and_then(|profile| profile.name);
    assert_ne!(
        from_other.as_deref(),
        Some("OutboxTest"),
        "profile must not be on the bootstrap relay; outbox should target nip65"
    );

    // The account's NIP-65 (home) relay SHOULD have it.
    let from_home = app
        .directory()
        .fetch_current_user_profile_for_account_id(&id, vec![endpoint(&home_url)])
        .await
        .unwrap()
        .and_then(|profile| profile.name);
    assert_eq!(
        from_home.as_deref(),
        Some("OutboxTest"),
        "profile should be retrievable from the account's nip65 (home) relay"
    );
}

async fn assert_published_relay_lists(
    app: &MarmotApp,
    account_id_hex: &str,
    route: &str,
    nip65: &str,
    inbox: &str,
) {
    let status = app
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            account_id_hex,
            vec![endpoint(route)],
            None,
        )
        .await
        .unwrap()
        .expect("published lists");
    assert!(status.complete);
    assert_eq!(status.nip65.relays, [nip65]);
    assert_eq!(status.inbox.relays, [inbox]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generated_account_declares_separate_inbox_relays() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (_relay, url) = mock_relay().await;
    let (_inbox_relay, inbox_url) = mock_relay().await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let created = runtime
        .create_identity(AccountSetupRequest {
            default_relays: vec![endpoint(&url)],
            bootstrap_relays: vec![endpoint(&url)],
            inbox_relays: vec![endpoint(&inbox_url)],
            publish_initial_key_package: true,
            ..AccountSetupRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(created.relay_lists.nip65.relays, vec![url.clone()]);
    assert_eq!(created.relay_lists.inbox.relays, vec![inbox_url.clone()]);
    assert_published_relay_lists(
        &app,
        &created.account.account_id_hex,
        &url,
        &url,
        &inbox_url,
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn imported_account_publishes_missing_lists_with_separate_inbox_relays() {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (_relay, url) = mock_relay().await;
    let (_inbox_relay, inbox_url) = mock_relay().await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let keys = Keys::generate();
    let imported = runtime
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(zeroize::Zeroizing::new(
                keys.secret_key().to_bech32().unwrap(),
            )),
            default_relays: vec![endpoint(&url)],
            bootstrap_relays: vec![endpoint(&url)],
            inbox_relays: vec![endpoint(&inbox_url)],
            discovery_relays: vec![endpoint(&url)],
            publish_missing_relay_lists: true,
            publish_initial_key_package: false,
            ..AccountSetupRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(imported.relay_lists.nip65.relays, vec![url.clone()]);
    assert_eq!(imported.relay_lists.inbox.relays, vec![inbox_url.clone()]);
    assert_published_relay_lists(
        &app,
        &imported.account.account_id_hex,
        &url,
        &url,
        &inbox_url,
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_owned_profile_publish_uses_the_selected_accounts_relay_configuration() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (_alice_relay, alice_relay_url) = mock_relay().await;
    let (_bob_relay, bob_relay_url) = mock_relay().await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        alice_relay_url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());

    let alice = runtime
        .create_identity(relay_setup(&alice_relay_url))
        .await
        .unwrap();
    let bob = runtime
        .create_identity(relay_setup(&bob_relay_url))
        .await
        .unwrap();

    runtime
        .publish_user_profile_using_account_relays(
            &bob.account.account_id_hex,
            UserProfileMetadata {
                name: Some("BobAccountOwned".to_owned()),
                ..UserProfileMetadata::default()
            },
        )
        .await
        .unwrap();

    let from_bob_relay = app
        .directory()
        .fetch_current_user_profile_for_account_id(
            &bob.account.account_id_hex,
            vec![endpoint(&bob_relay_url)],
        )
        .await
        .unwrap()
        .and_then(|profile| profile.name);
    assert_eq!(from_bob_relay.as_deref(), Some("BobAccountOwned"));

    let from_alice_relay = app
        .directory()
        .fetch_current_user_profile_for_account_id(
            &bob.account.account_id_hex,
            vec![endpoint(&alice_relay_url)],
        )
        .await
        .unwrap()
        .and_then(|profile| profile.name);
    assert_ne!(from_alice_relay.as_deref(), Some("BobAccountOwned"));

    assert_ne!(alice.account.account_id_hex, bob.account.account_id_hex);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_and_wipe_removes_account_and_deletes_key_package() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let home = AccountHome::open(dir.path());
    let runtime = MarmotAppRuntime::new(app.clone());

    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let account_id = created.account.account_id_hex.clone();

    // The initial KeyPackage was published to the relay during setup, so the
    // wipe's stage 2 deletes this device's slot.
    let before = runtime
        .account_key_packages(&account_id, vec![endpoint(&url)])
        .await
        .unwrap();
    assert!(
        before.iter().any(|pkg| pkg.relay),
        "setup should leave a relay-published key package to delete"
    );

    let outcome = runtime.sign_out_and_wipe(&account_id).await.unwrap();

    // No groups joined, so nothing to leave and no leave failures.
    assert_eq!(outcome.groups_left, 0);
    assert!(outcome.group_leave_failures.is_empty());
    // The published key package is deleted with no per-relay failures.
    assert!(
        outcome.key_packages_deleted == 1,
        "expected this device's key package slot deleted, got {}",
        outcome.key_packages_deleted
    );
    assert!(
        outcome.key_package_failures.is_empty(),
        "unexpected key package failures: {:?}",
        outcome.key_package_failures
    );
    // Local cleanup is the all-or-nothing stage and must complete.
    assert!(outcome.local_cleanup.completed);
    assert!(outcome.local_cleanup.reason.is_none());

    // The account is gone from both the runtime view and on-disk storage.
    assert!(
        runtime
            .accounts()
            .managed_accounts()
            .unwrap()
            .into_iter()
            .all(|account| account.account_id_hex != account_id),
        "wiped account must not remain managed"
    );
    assert!(
        home.accounts()
            .unwrap()
            .into_iter()
            .all(|account| account.account_id_hex != account_id),
        "wiped account directory must be removed"
    );

    // Stage 5 invariant: the account ref is no longer valid for any FFI call.
    assert!(runtime.accounts().resolve(&account_id).is_err());

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_delete_key_package_event_nip09_succeeds_and_clears_matching_cache() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let packages = runtime
        .account_key_packages(&created.account.account_id_hex, vec![endpoint(&url)])
        .await
        .unwrap();
    let relay_package = packages
        .iter()
        .find(|package| package.relay)
        .expect("setup should publish a relay key package");
    let event_id = relay_package.key_package_event_id.clone();
    let record_path = dir
        .path()
        .join("key-packages")
        .join(format!("{}.json", created.account.label));
    std::fs::create_dir_all(record_path.parent().unwrap()).unwrap();
    std::fs::write(
        &record_path,
        serde_json::json!({
            "account_label": created.account.label,
            "account_id_hex": created.account.account_id_hex,
            "key_package_id": "integration-slot",
            "key_package_ref_hex": "aa".repeat(32),
            "key_package_event_id": event_id,
            "published_at": 1,
            "key_package_hex": "00",
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        record_path.exists(),
        "local publication metadata should exist before deletion"
    );

    let deleted = runtime
        .delete_key_package(
            &created.account.account_id_hex,
            &event_id,
            vec![endpoint(&url)],
        )
        .await
        .unwrap();
    assert!(deleted >= 1);
    assert!(
        !record_path.exists(),
        "successful deletion must remove matching local publication metadata"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_wipe_reports_deletion_failure_and_still_removes_local_account() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = deletion_rejecting_app(&dir).await;
    let home = AccountHome::open(dir.path());
    let runtime = MarmotAppRuntime::new(app);
    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let account_id = created.account.account_id_hex;

    let outcome = runtime.sign_out_and_wipe(&account_id).await.unwrap();

    assert_eq!(outcome.key_packages_deleted, 0);
    assert!(!outcome.key_package_failures.is_empty());
    assert!(outcome.local_cleanup.completed);
    assert!(
        home.accounts()
            .unwrap()
            .into_iter()
            .all(|account| account.account_id_hex != account_id),
        "best-effort remote failure must not block destructive local cleanup"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_and_wipe_leaves_pending_confirmation_groups() {
    // Regression for mdk#478: an incoming Welcome auto-joins MLS state
    // while the app keeps the invite `pending_confirmation` until accepted. A
    // destructive wipe must still leave such a group before destroying the
    // local MLS state — otherwise the account keeps a residual remote
    // membership it can never sign a leave for once its keys are gone.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    // Alice invites Bob; Bob's runtime auto-joins the MLS group on the Welcome.
    let (group_id, _events) = create_joined_group(&runtime, "pending wipe", &alice, &bob).await;
    let bob_id = bob.account.account_id_hex;
    let bob_label = bob.account.label;

    // Bob has never accepted, so the projection is still pending confirmation,
    // yet the group is a real committed MLS membership.
    let group_id_hex = hex::encode(group_id.as_slice());
    let pending = app.group(&bob_label, &group_id_hex).unwrap().unwrap();
    assert!(
        pending.pending_confirmation,
        "Bob's auto-joined invite should still be pending confirmation"
    );

    // Wiping Bob must leave that pending group (stage 1) before wiping local
    // MLS state — exactly one group left, with no leave failure.
    let outcome = runtime.sign_out_and_wipe(&bob_id).await.unwrap();
    assert_eq!(
        outcome.groups_left, 1,
        "the pending-confirmation group must be left before the wipe"
    );
    assert!(
        outcome.group_leave_failures.is_empty(),
        "unexpected group leave failures: {:?}",
        outcome.group_leave_failures
    );
    // Local cleanup is the all-or-nothing stage and must complete.
    assert!(outcome.local_cleanup.completed);
    assert!(outcome.local_cleanup.reason.is_none());

    // The account is fully gone afterward.
    assert!(runtime.accounts().resolve(&bob_id).is_err());

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_and_wipe_rejects_unknown_account() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, _url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);

    // A ref that resolves to no account must error rather than report a
    // successful (empty) wipe.
    let missing = "0".repeat(64);
    assert!(
        matches!(runtime.sign_out_and_wipe(&missing).await, Err(AppError::AccountHome(AccountHomeError::UnknownAccount(account))) if account == missing)
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_and_wipe_removes_external_signer_account() {
    // mdk#1509: an external-signer account (Amber and friends) publishes
    // KeyPackages and joins groups exactly like a local-signing one, so it has
    // a real device footprint to wipe. The old `local_signing` gate rejected it
    // outright, leaving field users unable to remove the account at all.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let home = AccountHome::open(dir.path());
    let runtime = MarmotAppRuntime::new(app);
    let keys = Keys::generate();
    let account_id = keys.public_key().to_hex();

    let created = runtime
        .login_external_signer(
            account_id.clone(),
            TestExternalAccountSigner { keys },
            AccountSetupRequest {
                default_relays: vec![endpoint(&url)],
                bootstrap_relays: vec![endpoint(&url)],
                inbox_relays: Vec::new(),
                discovery_relays: vec![endpoint(&url)],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(created.account.external_signing);
    assert!(!created.account.local_signing);

    let before = runtime
        .account_key_packages(&account_id, vec![endpoint(&url)])
        .await
        .unwrap();
    assert!(
        before.iter().any(|pkg| pkg.relay),
        "external-signer setup should leave a relay-published key package to delete"
    );

    let outcome = runtime.sign_out_and_wipe(&account_id).await.unwrap();

    // No groups joined, so nothing to leave and no leave failures.
    assert_eq!(outcome.groups_left, 0);
    assert!(outcome.group_leave_failures.is_empty());
    // Stage 2 signs the kind:5 deletion through the registered external
    // signer, so the relay cleanup is as complete as it is for a local account.
    assert!(
        outcome.key_packages_deleted == 1,
        "expected this device's key package slot deleted, got {}",
        outcome.key_packages_deleted
    );
    assert!(
        outcome.key_package_failures.is_empty(),
        "unexpected key package failures: {:?}",
        outcome.key_package_failures
    );
    // The local wipe has no nsec to delete; a missing secret must not surface
    // as a cleanup failure.
    assert!(outcome.local_cleanup.completed);
    assert!(outcome.local_cleanup.reason.is_none());

    assert!(
        runtime
            .accounts()
            .managed_accounts()
            .unwrap()
            .into_iter()
            .all(|account| account.account_id_hex != account_id),
        "wiped external-signer account must not remain managed"
    );
    assert!(
        home.accounts()
            .unwrap()
            .into_iter()
            .all(|account| account.account_id_hex != account_id),
        "wiped external-signer account directory must be removed"
    );
    assert!(runtime.accounts().resolve(&account_id).is_err());

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_and_wipe_rejects_tracked_only_account() {
    // A tracked-only (npub) follow has no signing key of any kind, so it never
    // joined a group or published a KeyPackage from this device. It must keep
    // failing with exactly the `SecretNotFound` app clients already classify
    // on, and the tracked record must survive the rejection.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, _url) = mock_app(&dir).await;
    let home = AccountHome::open(dir.path());
    let runtime = MarmotAppRuntime::new(app);
    let account_id = Keys::generate().public_key().to_hex();
    home.add_public_account(&account_id).unwrap();

    let error = runtime.sign_out_and_wipe(&account_id).await.unwrap_err();
    assert!(
        matches!(
            &error,
            AppError::AccountHome(AccountHomeError::SecretNotFound(id)) if *id == account_id
        ),
        "tracked-only wipe must keep returning SecretNotFound, got {error:?}"
    );
    assert!(
        home.accounts()
            .unwrap()
            .into_iter()
            .any(|account| account.account_id_hex == account_id),
        "a rejected wipe must leave the tracked account record untouched"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_wipe_drops_external_signer_registration() {
    // A wipe removes the account's footprint from this device, and the host
    // callback handle registered for its external signer is part of that
    // footprint. If it outlived the wipe, a later record for the same npub
    // would silently sign with the stale handle instead of reporting that no
    // signer is attached.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let home = AccountHome::open(dir.path());
    let runtime = MarmotAppRuntime::new(app);
    let keys = Keys::generate();
    let account_id = keys.public_key().to_hex();

    runtime
        .login_external_signer(
            account_id.clone(),
            TestExternalAccountSigner { keys },
            AccountSetupRequest {
                default_relays: vec![endpoint(&url)],
                bootstrap_relays: vec![endpoint(&url)],
                inbox_relays: Vec::new(),
                discovery_relays: vec![endpoint(&url)],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            },
        )
        .await
        .unwrap();
    runtime.sign_out_and_wipe(&account_id).await.unwrap();

    // Re-add the same npub as an external-signer record without re-attaching a
    // signer. Work that needs a signature must now report the signer as
    // unavailable rather than reuse the wiped account's handle.
    home.add_external_signer_account(&account_id).unwrap();
    let error = runtime
        .delete_key_package(&account_id, &"11".repeat(32), vec![endpoint(&url)])
        .await
        .unwrap_err();
    assert!(
        matches!(&error, AppError::ExternalSignerUnavailable(id) if *id == account_id),
        "a wiped account's external signer registration must not survive, got {error:?}"
    );

    runtime.shutdown().await;
}

/// The events `author` has of `kind` on the relay at `url`.
async fn relay_events_of(url: &str, author: &str, kind: Kind) -> Vec<nostr::prelude::Event> {
    let client = NostrSdkClient::builder().build();
    client.add_relay(url).await.unwrap();
    client.connect().await;
    let events = client
        .fetch_events(nostr_sdk::prelude::ReqTarget::manual(vec![(
            nostr_sdk::prelude::RelayUrl::parse(url).unwrap(),
            vec![
                nostr::prelude::Filter::new()
                    .author(nostr::prelude::PublicKey::parse(author).unwrap())
                    .kind(kind),
            ],
        )]))
        .timeout(Duration::from_secs(3))
        .await
        .unwrap();
    client.shutdown().await;
    events.into_iter().collect()
}

fn event_tags(event: &nostr::prelude::Event) -> Vec<Vec<String>> {
    event
        .tags
        .iter()
        .map(|tag| tag.as_slice().to_vec())
        .collect()
}

fn slot_of(event: &nostr::prelude::Event) -> Option<String> {
    event_tags(event)
        .into_iter()
        .find(|tag| tag.first().is_some_and(|name| name == "d"))
        .and_then(|tag| tag.get(1).cloned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signing_out_one_device_deletes_only_its_own_key_package_slot() {
    storage_sqlite::relax_storage_for_test_process();
    // mdk#1697: each device of an account publishes into its own slot, and
    // signing one out deletes that slot and nothing else
    // (`foundation/key-packages.md`, "Stopping publication").
    let (_relay, url) = mock_relay().await;
    let config = || MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_inviter = tempfile::tempdir().unwrap();
    let device_a = MarmotAppRuntime::new(MarmotApp::with_relay_and_config(
        dir_a.path(),
        url.clone(),
        config(),
    ));
    let app_b = MarmotApp::with_relay_and_config(dir_b.path(), url.clone(), config());
    let device_b = MarmotAppRuntime::new(app_b.clone());
    let inviter = MarmotApp::with_relay_and_config(dir_inviter.path(), url.clone(), config());
    let setup = AccountSetupRequest {
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        discovery_relays: vec![endpoint(&url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let created = create_network_ready_identity(&device_a, setup.relay_options_only()).await;
    let account_id = created.account.account_id_hex.clone();
    let nsec = AccountHome::open(dir_a.path())
        .reveal_nsec(&created.account.label)
        .unwrap();
    device_b
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(zeroize::Zeroizing::new(nsec.to_string())),
            ..setup
        })
        .await
        .unwrap();
    let slot_a = device_a
        .key_package_maintenance_status(&account_id)
        .await
        .unwrap()
        .unwrap()
        .stable_slot_id;
    let lifecycle_b = device_b
        .key_package_maintenance_status(&account_id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(slot_a, lifecycle_b.stable_slot_id);
    let mut slots = relay_events_of(&url, &account_id, Kind::Custom(30443))
        .await
        .iter()
        .filter_map(slot_of)
        .collect::<Vec<_>>();
    slots.sort();
    let slots_a = device_key_package_slots(&slot_a);
    let mut slots_b = device_key_package_slots(&lifecycle_b.stable_slot_id);
    slots_b.sort();
    let mut expected = [slots_a.clone(), slots_b.clone()].concat();
    expected.sort();
    assert_eq!(slots, expected);

    let outcome = device_a
        .sign_out(&account_id, SignOutOptions::default())
        .await
        .unwrap();
    assert_eq!(outcome.key_packages_deleted, 1);
    assert!(outcome.key_package_failures.is_empty());

    // One kind 5 per slot of A's, each with exactly one `a` and one `k` tag.
    let deletions = relay_events_of(&url, &account_id, Kind::EventDeletion).await;
    let mut deleted = deletions.iter().map(event_tags).collect::<Vec<_>>();
    deleted.sort();
    let mut expected_deletions = slots_a
        .iter()
        .map(|slot| {
            vec![
                vec!["a".to_owned(), format!("30443:{account_id}:{slot}")],
                vec!["k".to_owned(), "30443".to_owned()],
            ]
        })
        .collect::<Vec<_>>();
    expected_deletions.sort();
    assert_eq!(deleted, expected_deletions);
    // B's KeyPackages stay on the relay, and an inviter still selects one.
    let remaining = relay_events_of(&url, &account_id, Kind::Custom(30443)).await;
    let mut remaining_slots = remaining.iter().filter_map(slot_of).collect::<Vec<_>>();
    remaining_slots.sort();
    assert_eq!(remaining_slots, slots_b);
    let resolved = test_resolve_member_key_packages(&inviter.directory(), &[account_id.as_str()])
        .await
        .unwrap();
    let published_b = inviter
        .directory()
        .read_account_key_package_slots(&account_id, &[endpoint(&url)], None)
        .await
        .unwrap()
        .all_valid_key_packages;
    assert_eq!(resolved.len(), 1);
    assert!(
        published_b
            .iter()
            .any(|slot| slots_b.contains(&slot.fetched.key_package_id)
                && slot.fetched.key_package == resolved[0])
    );

    // Signing A back in and publishing republishes both its slots and
    // deletes nothing more.
    device_a.sign_in_account(&account_id).await.unwrap();
    device_a.publish_key_package(&account_id).await.unwrap();
    let mut slots = relay_events_of(&url, &account_id, Kind::Custom(30443))
        .await
        .iter()
        .filter_map(slot_of)
        .collect::<Vec<_>>();
    slots.sort();
    assert_eq!(slots, expected, "A republishes both of its slots");
    assert_eq!(
        relay_events_of(&url, &account_id, Kind::EventDeletion)
            .await
            .len(),
        slots_a.len()
    );
    device_a.shutdown_and_close().await.unwrap();
    device_b.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_deletes_key_packages_but_keeps_local_state() {
    // mdk#477: a non-destructive sign-out must clean up the relay
    // KeyPackages (so strangers can't gift-wrap a Welcome while signed out)
    // while keeping ALL local state, so the same identity can be signed back
    // in. This is the reversible counterpart to `sign_out_and_wipe`.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let home = AccountHome::open(dir.path());
    let runtime = MarmotAppRuntime::new(app.clone());

    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let account_id = created.account.account_id_hex.clone();

    // Setup published a KeyPackage to the relay, so the sign-out deletes this
    // device's slot.
    let before = runtime
        .account_key_packages(&account_id, vec![endpoint(&url)])
        .await
        .unwrap();
    assert!(
        before.iter().any(|pkg| pkg.relay),
        "setup should leave a relay-published key package to delete"
    );

    let outcome = runtime
        .sign_out(&account_id, SignOutOptions::default())
        .await
        .unwrap();

    // The published key package is deleted with no per-relay failures.
    assert!(
        outcome.key_packages_deleted == 1,
        "expected this device's key package slot deleted, got {}",
        outcome.key_packages_deleted
    );
    assert!(
        outcome.key_package_failures.is_empty(),
        "unexpected key package failures: {:?}",
        outcome.key_package_failures
    );
    // Local teardown ran, persisted the signed-out marker, and never touches
    // on-disk account state.
    assert!(outcome.local_cleanup.completed);
    assert!(outcome.local_cleanup.reason.is_none());
    let signed_out_account = home.account(&account_id).unwrap();
    assert!(
        signed_out_account.signed_out,
        "non-destructive sign-out must persist a signed-out marker"
    );

    let managed_after_sign_out = runtime
        .accounts()
        .managed_accounts()
        .unwrap()
        .into_iter()
        .find(|account| account.account_id_hex == account_id)
        .expect("signed-out account should remain listed");
    assert!(managed_after_sign_out.signed_out);
    assert!(
        !managed_after_sign_out.running,
        "sign-out should stop the worker immediately"
    );

    // Regression for PR #496 review: routine reconcile/catch-up and foreground
    // restart must honor the durable signed-out marker instead of re-spawning
    // the worker and re-warming subscriptions without an explicit sign-in.
    runtime.catch_up_accounts().await.unwrap();
    runtime.restart_account(&account_id).await.unwrap();
    let managed_after_reconcile = runtime
        .accounts()
        .managed_accounts()
        .unwrap()
        .into_iter()
        .find(|account| account.account_id_hex == account_id)
        .expect("signed-out account should remain listed");
    assert!(managed_after_reconcile.signed_out);
    assert!(
        !managed_after_reconcile.running,
        "reconcile/restart must not reactivate a signed-out account"
    );

    let signed_in = runtime.sign_in_account(&account_id).await.unwrap();
    assert!(!signed_in.signed_out);
    assert!(signed_in.running);
    assert!(!home.account(&account_id).unwrap().signed_out);

    // Crucially, the account survives a non-destructive sign-out: it is still a
    // live record on disk and still resolvable for a later sign-in (unlike a
    // wipe, which removes it entirely).
    assert!(
        home.accounts()
            .unwrap()
            .into_iter()
            .any(|account| account.account_id_hex == account_id),
        "signed-out account directory must remain on disk"
    );
    assert!(
        runtime.accounts().resolve(&account_id).is_ok(),
        "signed-out account ref must stay valid for a later sign-in"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_reports_deletion_failure_and_keeps_local_state() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = deletion_rejecting_app(&dir).await;
    let home = AccountHome::open(dir.path());
    let runtime = MarmotAppRuntime::new(app);
    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let account_id = created.account.account_id_hex;
    let before = runtime
        .key_package_maintenance_status(&account_id)
        .await
        .unwrap()
        .unwrap();

    let outcome = runtime
        .sign_out(&account_id, SignOutOptions::default())
        .await
        .unwrap();

    assert_eq!(outcome.key_packages_deleted, 0);
    assert!(!outcome.key_package_failures.is_empty());
    assert!(outcome.local_cleanup.completed);
    assert!(home.account(&account_id).unwrap().signed_out);
    assert!(
        runtime.accounts().resolve(&account_id).is_ok(),
        "best-effort remote failure must keep the local account"
    );
    // No relay accepted the deletion, so the slot is recorded as it was.
    runtime.sign_in_account(&account_id).await.unwrap();
    let after = runtime
        .key_package_maintenance_status(&account_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.slot_withdrawn_at, None);
    assert_eq!(after.authored_event_id, before.authored_event_id);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_skips_key_package_deletion_when_disabled() {
    // With the toggle off, sign-out must NOT delete any relay KeyPackages and
    // must still keep all local state intact.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let home = AccountHome::open(dir.path());
    let runtime = MarmotAppRuntime::new(app.clone());

    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let account_id = created.account.account_id_hex.clone();

    // Confirm a relay key package exists before signing out.
    let before = runtime
        .account_key_packages(&account_id, vec![endpoint(&url)])
        .await
        .unwrap();
    assert!(
        before.iter().any(|pkg| pkg.relay),
        "setup should leave a relay-published key package"
    );

    let outcome = runtime
        .sign_out(
            &account_id,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();

    // No deletions attempted, no failures recorded.
    assert_eq!(outcome.key_packages_deleted, 0);
    assert!(outcome.key_package_failures.is_empty());
    assert!(outcome.local_cleanup.completed);

    // The relay key package is still retrievable (we did not delete it), and
    // the account survives on disk.
    let after = runtime
        .account_key_packages(&account_id, vec![endpoint(&url)])
        .await
        .unwrap();
    assert!(
        after.iter().any(|pkg| pkg.relay),
        "key package must remain published when deletion is disabled"
    );
    assert!(
        home.accounts()
            .unwrap()
            .into_iter()
            .any(|account| account.account_id_hex == account_id),
        "signed-out account directory must remain on disk"
    );
    assert!(runtime.accounts().resolve(&account_id).is_ok());

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wiping_a_signed_out_account_deletes_its_key_package_slot() {
    // A signed-out account runs no worker; wiping it still deletes the slot
    // it left published before its private material goes.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);
    let created = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let account_id = created.account.account_id_hex;
    let slot = runtime
        .key_package_maintenance_status(&account_id)
        .await
        .unwrap()
        .unwrap()
        .stable_slot_id;
    let mut slots = device_key_package_slots(&slot);
    slots.sort();
    runtime
        .sign_out(
            &account_id,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();
    let mut published = relay_events_of(&url, &account_id, Kind::Custom(30443))
        .await
        .iter()
        .filter_map(slot_of)
        .collect::<Vec<_>>();
    published.sort();
    assert_eq!(published, slots);

    let outcome = runtime.sign_out_and_wipe(&account_id).await.unwrap();

    // A signed-out account signs out on its own at once: no sibling went
    // unasked.
    assert!(!outcome.siblings_not_reached);
    assert_eq!(outcome.key_packages_deleted, 1);
    assert!(outcome.key_package_failures.is_empty());
    assert!(outcome.local_cleanup.completed);
    // One kind 5 per slot, each with exactly one `a` and one `k` tag.
    let mut deleted = relay_events_of(&url, &account_id, Kind::EventDeletion)
        .await
        .iter()
        .map(event_tags)
        .collect::<Vec<_>>();
    deleted.sort();
    let mut expected = slots
        .iter()
        .map(|slot| {
            vec![
                vec!["a".to_owned(), format!("30443:{account_id}:{slot}")],
                vec!["k".to_owned(), "30443".to_owned()],
            ]
        })
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(deleted, expected);
    assert!(
        relay_events_of(&url, &account_id, Kind::Custom(30443))
            .await
            .is_empty()
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_rejects_unknown_account() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, _url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);

    // A ref that resolves to no account must error rather than report a
    // successful (empty) sign-out.
    let missing = "0".repeat(64);
    assert!(
        matches!(runtime.sign_out(&missing, SignOutOptions::default()).await, Err(AppError::AccountHome(AccountHomeError::UnknownAccount(account))) if account == missing)
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_succeeds_for_external_signer_account() {
    // mdk#1509: reversible sign-out must work for an external-signer account.
    // Its KeyPackages are real relay publications, so they are cleaned up with
    // the external signer, and every byte of local state survives for the
    // sign-back-in.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let home = AccountHome::open(dir.path());
    let runtime = MarmotAppRuntime::new(app);
    let keys = Keys::generate();
    let account_id = keys.public_key().to_hex();

    runtime
        .login_external_signer(
            account_id.clone(),
            TestExternalAccountSigner { keys },
            AccountSetupRequest {
                default_relays: vec![endpoint(&url)],
                bootstrap_relays: vec![endpoint(&url)],
                inbox_relays: Vec::new(),
                discovery_relays: vec![endpoint(&url)],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            },
        )
        .await
        .unwrap();

    let before = runtime
        .account_key_packages(&account_id, vec![endpoint(&url)])
        .await
        .unwrap();
    assert!(
        before.iter().any(|pkg| pkg.relay),
        "external-signer setup should leave a relay-published key package to delete"
    );

    let outcome = runtime
        .sign_out(&account_id, SignOutOptions::default())
        .await
        .unwrap();

    assert!(
        outcome.key_packages_deleted == 1,
        "expected this device's key package slot deleted, got {}",
        outcome.key_packages_deleted
    );
    assert!(
        outcome.key_package_failures.is_empty(),
        "unexpected key package failures: {:?}",
        outcome.key_package_failures
    );
    assert!(outcome.local_cleanup.completed);
    assert!(outcome.local_cleanup.reason.is_none());

    let signed_out_account = home.account(&account_id).unwrap();
    assert!(signed_out_account.signed_out);
    assert!(signed_out_account.external_signing);
    let managed = runtime
        .accounts()
        .managed_accounts()
        .unwrap()
        .into_iter()
        .find(|account| account.account_id_hex == account_id)
        .expect("signed-out external-signer account should remain listed");
    assert!(managed.signed_out);
    assert!(
        !managed.running,
        "sign-out should stop the worker immediately"
    );

    // Reversible means reversible: the account is still a live on-disk record
    // and signs back in with its registered signer.
    let signed_in = runtime.sign_in_account(&account_id).await.unwrap();
    assert!(!signed_in.signed_out);
    assert!(signed_in.running);

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_sign_out_rejects_tracked_only_account() {
    // The gate's real purpose: a tracked-only (npub) follow has nothing to sign
    // out. It must keep failing with exactly the `SecretNotFound` app clients
    // already classify on.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, _url) = mock_app(&dir).await;
    let home = AccountHome::open(dir.path());
    let runtime = MarmotAppRuntime::new(app);
    let account_id = Keys::generate().public_key().to_hex();
    home.add_public_account(&account_id).unwrap();

    let error = runtime
        .sign_out(&account_id, SignOutOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            AppError::AccountHome(AccountHomeError::SecretNotFound(id)) if *id == account_id
        ),
        "tracked-only sign-out must keep returning SecretNotFound, got {error:?}"
    );
    assert!(
        !home.account(&account_id).unwrap().signed_out,
        "a rejected sign-out must not persist a signed-out marker"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_sync_emits_subscription_rebuild_and_sync_drain_audit_rows() {
    // A scripted sync produces the two forensic diagnostic rows a field export
    // relies on — the subscription rebuild's `since` floor + per-relay
    // registration, and the drain's cursor before/after — so the
    // persisted-cursor-vs-missed-`created_at` mismatch is evident in any export.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    // Enable recording before the runtime starts so the live worker records.
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();

    let runtime = MarmotAppRuntime::new(app.clone());
    let alice = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    // Force a completed sync so the rebuild + drain rows are flushed to disk.
    runtime.catch_up_accounts().await.unwrap();

    // Read every file for the account, not the first: the recorder seals the
    // active file into `-seg<NNNNNN>` siblings (mdk#1181), and those sort ahead
    // of it, so picking one file silently reads a prefix once audit volume
    // crosses the segment threshold. Path order is session order.
    let mut files = app.audit_log_files().unwrap();
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let alice_files = files
        .iter()
        .filter(|file| file.account_ref == alice.account.label)
        .collect::<Vec<_>>();
    assert!(!alice_files.is_empty(), "alice has a live audit file");
    let events = alice_files
        .iter()
        .flat_map(|file| {
            std::fs::read_to_string(&file.path)
                .unwrap()
                .lines()
                .map(|line| {
                    V5Record::from_json(line.as_bytes()).expect("strict v5 audit row");
                    serde_json::from_str::<serde_json::Value>(line).unwrap()
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();

    // subscription_rebuild: exact wire tag, the lookback recorded, and the mock
    // relay registered. A successful catch-up implies subscribe registered on
    // >= 1 relay (the adapter hard-errors on 0-of-N), so with the single mock
    // relay the SDK-backed plane must have marked it accepted.
    let rebuild = events
        .iter()
        .find(|event| event["event"]["type"] == "subscription_rebuild")
        .expect("a subscription_rebuild row is emitted per rebuild");
    assert!(
        rebuild["event"]["lookback_secs"].is_u64(),
        "rebuild records the lookback: {rebuild}"
    );
    let relay_results = rebuild["event"]["relay_results"]
        .as_array()
        .expect("relay_results is an array");
    let expected_endpoint = EndpointRef::from_normalized_url(&url).unwrap();
    assert!(
        relay_results.iter().any(|entry| {
            entry["endpoint_ref"] == expected_endpoint.as_str() && entry["accepted"] == true
        }),
        "the mock relay registered the subscription: {rebuild}"
    );
    assert!(!rebuild.to_string().contains(&url), "raw relay URL leaked");

    // sync_drain: exact wire tag and scalar drain accounting present. A fresh
    // account drains no inbound 445s, so `deliveries` is 0 and the cursor
    // fields stay absent (no delivery advanced the cursor) — both valid.
    let drain = events
        .iter()
        .find(|event| event["event"]["type"] == "sync_drain")
        .expect("a sync_drain row is emitted at the drain exit");
    assert!(drain["event"]["duration_ms"].is_u64(), "{drain}");
    assert!(drain["event"]["deliveries"].is_u64(), "{drain}");

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_records_app_checkpoint_and_separate_broadcast_outcomes_for_received_message() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut events) =
        create_joined_group(&runtime, "app outcome boundary", &alice, &bob).await;
    runtime
        .send_message(
            &alice.account.account_id_hex,
            &group_id,
            b"app outcome test message".to_vec(),
        )
        .await
        .unwrap();
    let received = wait_for_event(&mut events, |event| {
        matches!(event, MarmotAppEvent::MessageReceived(message)
            if message.account_id_hex == bob.account.account_id_hex
                && message.message.group_id == group_id)
    })
    .await;
    let message_id = match received {
        MarmotAppEvent::MessageReceived(message) => message.message.source_message_id_hex,
        _ => unreachable!(),
    };
    let message_ref =
        marmot_forensics::v5::EngineMessageRef::from_message_id(&hex::decode(message_id).unwrap())
            .unwrap();

    // The broadcast reaches the subscriber before its outcome row is flushed.
    // Observe the row itself within a bounded wait, rather than racing that
    // final local recorder write.
    let rows = timeout(Duration::from_secs(5), async {
        loop {
            let rows = app
                .audit_log_files()
                .unwrap()
                .iter()
                .filter(|file| file.account_ref == bob.account.label)
                .flat_map(|file| {
                    std::fs::read_to_string(&file.path)
                        .unwrap()
                        .lines()
                        .map(|line| {
                            V5Record::from_json(line.as_bytes()).expect("strict v5 audit row");
                            serde_json::from_str::<serde_json::Value>(line).unwrap()
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            if rows.iter().any(|row| {
                row["event"]["type"] == "runtime_publication_outcome"
                    && row["event"]["category"] == "sync_summary"
                    && row["event"]["message_ref"] == message_ref.as_str()
            }) {
                break rows;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("received message has a recorded runtime publication outcome");
    assert!(
        rows.iter().any(|row| {
            row["event"]["type"] == "app_update_outcome"
                && row["event"]["category"] == "account_projection_checkpoint"
                && row["event"]["transaction"] == "committed"
                && row["event"]["message_ref"] == message_ref.as_str()
        }),
        "app outcomes: {:?}",
        rows.iter()
            .filter(|row| row["event"]["type"] == "app_update_outcome")
            .map(|row| &row["event"])
            .collect::<Vec<_>>()
    );
    assert!(
        rows.iter().any(|row| {
            row["event"]["type"] == "runtime_publication_outcome"
                && row["event"]["category"] == "sync_summary"
                && row["event"]["message_ref"] == message_ref.as_str()
                && row["event"]["accepted_by_broadcast"] != "0"
        }),
        "runtime outcomes: {:?}",
        rows.iter()
            .filter(|row| row["event"]["type"] == "runtime_publication_outcome")
            .map(|row| &row["event"])
            .collect::<Vec<_>>()
    );

    // The next app transaction can still commit after the last runtime
    // subscriber disappears. Broadcast rejection must stay a separate fact.
    drop(events);
    let sent = runtime
        .send_message(
            &alice.account.account_id_hex,
            &group_id,
            b"committed without a runtime subscriber".to_vec(),
        )
        .await
        .unwrap();
    let [id] = sent.message_ids.as_slice() else {
        panic!("expected one sent message")
    };
    let group_hex = hex::encode(group_id.as_slice());
    timeout(Duration::from_secs(5), async {
        loop {
            let rows = app
                .audit_log_files()
                .unwrap()
                .iter()
                .filter(|file| file.account_ref == bob.account.label)
                .flat_map(|file| {
                    std::fs::read_to_string(&file.path)
                        .unwrap()
                        .lines()
                        .map(|line| {
                            V5Record::from_json(line.as_bytes()).expect("strict v5 audit row");
                            serde_json::from_str::<serde_json::Value>(line).unwrap()
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let source = app
                .timeline_message(&bob.account.label, &group_hex, id)
                .unwrap()
                .and_then(|row| row.source_message_id_hex);
            if let Some(source) = source {
                let second = marmot_forensics::v5::EngineMessageRef::from_message_id(
                    &hex::decode(source).unwrap(),
                )
                .unwrap();
                assert_ne!(second, message_ref);
                if rows.iter().any(|row| {
                    row["event"]["type"] == "app_update_outcome"
                        && row["event"]["category"] == "account_projection_checkpoint"
                        && row["event"]["transaction"] == "committed"
                        && row["event"]["message_ref"] == second.as_str()
                }) && rows.iter().any(|row| {
                    row["event"]["type"] == "runtime_publication_outcome"
                        && row["event"]["category"] == "sync_summary"
                        && row["event"]["message_ref"] == second.as_str()
                        && row["event"]["accepted_by_broadcast"] == "0"
                        && row["event"]["no_subscribers"]
                            .as_str()
                            .is_some_and(|count| count != "0")
                }) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("committed app update remains distinct from unobserved broadcast");
    runtime.shutdown().await;
}

#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_shutdown_during_initial_sync_records_clean_audit_stop() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());
    let account = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(barrier.clone());
    runtime
        .restart_account(&account.account.account_id_hex)
        .await
        .unwrap();
    timeout(Duration::from_secs(5), barrier.wait())
        .await
        .expect("restarted worker entered initial sync");
    timeout(Duration::from_secs(5), runtime.shutdown_and_close())
        .await
        .expect("explicit shutdown interrupts initial sync")
        .unwrap();
    let rows = app
        .audit_log_files()
        .unwrap()
        .iter()
        .filter(|file| file.account_ref == account.account.label)
        .flat_map(|file| {
            std::fs::read_to_string(&file.path)
                .unwrap()
                .lines()
                .map(|line| V5Record::from_json(line.as_bytes()).unwrap())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert!(matches!(
        &rows.last().expect("v5 audit rows").fields().event,
        marmot_forensics::v5::Event::RecordingSessionStopped(stop)
            if stop.reason == marmot_forensics::v5::RecordingStopReason::CleanRuntimeShutdown
    ));
}

#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_shutdown_during_startup_hydration_records_clean_audit_stop() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let account = AccountHome::open(dir.path())
        .create_account("hydration-audit")
        .unwrap();
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    let mut client = app.client("hydration-audit").await.unwrap();
    client
        .create_group("stored hydration group", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    drop(client);

    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url,
        MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_dev_startup_hydration_batch_delay_ms(3_000),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(5), runtime.shutdown_and_close())
        .await
        .expect("explicit shutdown interrupts hydration")
        .unwrap();
    let rows = app
        .audit_log_files()
        .unwrap()
        .iter()
        .filter(|file| file.account_ref == account.label)
        .flat_map(|file| {
            std::fs::read_to_string(&file.path)
                .unwrap()
                .lines()
                .map(|line| V5Record::from_json(line.as_bytes()).unwrap())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert!(matches!(
        &rows.last().expect("v5 audit rows").fields().event,
        marmot_forensics::v5::Event::RecordingSessionStopped(stop)
            if stop.reason == marmot_forensics::v5::RecordingStopReason::CleanRuntimeShutdown
    ));
}

/// mdk#1451: create returns at the canonical founding boundary even when the
/// first Welcome attempt is blocked on a delayed relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_group_returns_before_blocked_founding_welcome() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, gate, app, url) = blocking_app(&dir, Kind::GiftWrap).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let bob_id = bob.account.account_id_hex.clone();
    let mut events = runtime.subscribe();

    gate.arm(1);
    let group_id = timeout(
        Duration::from_secs(5),
        runtime.create_group(
            &alice.account.account_id_hex,
            "canonical create before welcome",
            std::slice::from_ref(&bob.account.account_id_hex),
            None,
        ),
    )
    .await
    .expect("create_group must return while a founding Welcome is still blocked")
    .unwrap()
    .operation
    .expect("eligible fixture members");

    timeout(Duration::from_secs(5), gate.wait_for_blocked(1))
        .await
        .expect("the founding Welcome should still be blocked after create returns");
    timeout(
        Duration::from_secs(2),
        runtime.group_members(&alice.account.account_id_hex, &group_id),
    )
    .await
    .expect("same-account post-create projection reads must not queue behind Welcome fanout")
    .expect("founder membership should be readable while Welcome is blocked");
    timeout(Duration::from_secs(2), async {
        while runtime
            .shared_services()
            .app_performance_telemetry()
            .snapshot()
            .group_create_subscription_refresh
            .successes
            == 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("subscription registration must finish while Welcome publication is blocked");
    let alice_group = app
        .groups(&alice.account.label)
        .unwrap()
        .into_iter()
        .find(|group| group.group_id_hex == hex::encode(group_id.as_slice()))
        .expect("founder projection is queryable when create returns");
    assert_eq!(alice_group.profile.name, "canonical create before welcome");

    gate.release();
    wait_for_group_join(&mut events, &bob_id, &group_id).await;
    runtime.shutdown().await;
}

async fn direct_roles(
    runtime: &MarmotAppRuntime,
    account: &str,
    group: &GroupId,
) -> (u64, std::collections::BTreeMap<String, bool>) {
    let roster = runtime.group_roster(account, group).await.unwrap();
    (
        roster.epoch,
        roster
            .members
            .into_iter()
            .map(|member| (member.member_id_hex, member.is_admin))
            .collect(),
    )
}

#[cfg(marmot_app_feature = "test-policy-overrides")]
fn direct_options(disappearing_message_secs: u64) -> marmot_app::DirectConversationOptions {
    marmot_app::DirectConversationOptions {
        disappearing_message_secs,
    }
}

#[cfg(marmot_app_feature = "test-policy-overrides")]
fn direct_retention(app: &MarmotApp, account_label: &str, group: &GroupId) -> u64 {
    app.group(account_label, &hex::encode(group.as_slice()))
        .unwrap()
        .expect("projected direct conversation")
        .message_retention
        .disappearing_message_secs
}

#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_start_is_shared() {
    use std::task::Poll;

    let dir = tempfile::tempdir().unwrap();
    let (_relay, gate, app, url) = blocking_app(&dir, Kind::GiftWrap).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let alice_id = &alice.account.account_id_hex;
    let bob_id = &bob.account.account_id_hex;
    let bob_npub = marmot_app::npub_for_account_id(bob_id).unwrap();
    let expected =
        std::collections::BTreeMap::from([(alice_id.clone(), true), (bob_id.clone(), true)]);
    let mut events = runtime.subscribe();

    runtime.catch_up_accounts().await.unwrap();
    let startup = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(startup.clone());
    runtime.restart_account(alice_id).await.unwrap();
    timeout(Duration::from_secs(5), startup.wait())
        .await
        .expect("the restarted worker must hold startup before either start");
    gate.arm(1);
    // Only the first admitted start founds the group; every later start
    // proposes another duration and must keep the founding one.
    let mut lost_response = Box::pin(runtime.start_direct_conversation_with_options(
        alice_id,
        &bob_npub,
        direct_options(300),
    ));
    std::future::poll_fn(|cx| {
        assert!(lost_response.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let mut concurrent = Box::pin(runtime.start_direct_conversation_with_options(
        alice_id,
        bob_id,
        direct_options(600),
    ));
    std::future::poll_fn(|cx| {
        assert!(concurrent.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert!(app.groups(&alice.account.label).unwrap().is_empty());
    timeout(Duration::from_secs(5), startup.wait())
        .await
        .expect("both starts must be admitted before startup resumes");
    timeout(Duration::from_secs(5), gate.wait_for_blocked(1))
        .await
        .expect("the admitted command must create and retain its founding Welcome");
    drop(lost_response);
    let groups = app.groups(&alice.account.label).unwrap();
    assert_eq!(groups.len(), 1);
    assert!(groups[0].profile.name.is_empty());
    let created_hex = groups[0].group_id_hex.clone();
    gate.release();
    let (first, second) = tokio::join!(
        concurrent,
        runtime.start_direct_conversation_with_options(alice_id, &bob_npub, direct_options(60))
    );
    let group_id = first.unwrap();
    assert_eq!(second.unwrap(), group_id);
    assert_eq!(hex::encode(group_id.as_slice()), created_hex);
    assert_eq!(app.groups(&alice.account.label).unwrap().len(), 1);
    assert_eq!(
        direct_roles(&runtime, alice_id, &group_id).await,
        (1, expected.clone())
    );
    assert_eq!(direct_retention(&app, &alice.account.label, &group_id), 300);

    wait_for_group_join(&mut events, bob_id, &group_id).await;
    assert_eq!(
        direct_roles(&runtime, bob_id, &group_id).await,
        (1, expected.clone())
    );
    assert_eq!(direct_retention(&app, &bob.account.label, &group_id), 300);
    for _ in 0..2 {
        for (account, peer) in [(alice_id, bob_id), (bob_id, alice_id)] {
            assert_eq!(
                runtime
                    .start_direct_conversation_with_options(account, peer, direct_options(3_600))
                    .await
                    .unwrap(),
                group_id
            );
            assert_eq!(
                direct_roles(&runtime, account, &group_id).await,
                (1, expected.clone())
            );
        }
    }
    for label in [&alice.account.label, &bob.account.label] {
        assert_eq!(direct_retention(&app, label, &group_id), 300);
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_reuse_preserves_roles() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let alice_id = &alice.account.account_id_hex;
    let bob_id = &bob.account.account_id_hex;
    let mut events = runtime.subscribe();
    let mut group_ids = Vec::new();
    for name in ["generic named group", "", ""] {
        let group_id = create_pair_group(&runtime, name, &alice, &bob).await;
        wait_for_group_join(&mut events, bob_id, &group_id).await;
        // Publish Bob's replacement KeyPackage before the next invite so
        // Alice's lookup does not race with the shared directory journal fence
        // and report Bob `Incomplete` (mdk#3951).
        runtime.run_due_maintenance(bob_id).await.unwrap();
        let replaced = runtime
            .key_package_maintenance_status(bob_id)
            .await
            .unwrap()
            .expect("Bob has a KeyPackage lifecycle");
        assert!(replaced.pending_replacement.is_none());
        group_ids.push(group_id);
    }
    let expected =
        std::collections::BTreeMap::from([(alice_id.clone(), true), (bob_id.clone(), false)]);
    for _ in 0..2 {
        for (account, peer) in [(alice_id, bob_id), (bob_id, alice_id)] {
            let selected = runtime
                .existing_direct_conversation(account, peer)
                .await
                .unwrap()
                .expect("the generic unnamed conversations are eligible for reuse");
            assert_ne!(selected.group_id_hex, hex::encode(group_ids[0].as_slice()));
            assert!(
                group_ids[1..]
                    .iter()
                    .any(|group| { hex::encode(group.as_slice()) == selected.group_id_hex })
            );
            assert_eq!(
                hex::encode(
                    runtime
                        .start_direct_conversation(account, peer)
                        .await
                        .unwrap()
                        .as_slice()
                ),
                selected.group_id_hex
            );
            for group_id in &group_ids {
                assert_eq!(
                    direct_roles(&runtime, account, group_id).await,
                    (1, expected.clone())
                );
            }
        }
    }
    assert_eq!(app.groups(&alice.account.label).unwrap().len(), 3);
    assert_eq!(app.groups(&bob.account.label).unwrap().len(), 3);
    runtime.shutdown().await;
}

#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_retry_survives_restart() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let rejecting = Arc::new(AtomicBool::new(false));
    let relay = app_relay_builder()
        .write_policy(RejectGiftWrapsWhileArmed(rejecting.clone()))
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let config = MarmotAppConfig::white_noise()
        .with_allow_loopback_relay_endpoints(true)
        .with_dev_fail_create_local_projection(true);
    let app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let alice_id = &alice.account.account_id_hex;
    let bob_id = &bob.account.account_id_hex;
    let expected =
        std::collections::BTreeMap::from([(alice_id.clone(), true), (bob_id.clone(), true)]);
    let catch_up = Arc::new(Notify::new());
    runtime
        .shared_services()
        .set_create_group_catch_up_barrier(Some(catch_up.clone()));
    rejecting.store(true, Ordering::Relaxed);
    let group_id = runtime
        .start_direct_conversation_with_options(alice_id, bob_id, direct_options(300))
        .await
        .unwrap();
    assert!(app.groups(&alice.account.label).unwrap().is_empty());
    let group_hex = hex::encode(group_id.as_slice());
    let pending = timeout(Duration::from_secs(5), async {
        loop {
            let pending = runtime.pending_welcome_deliveries(alice_id).await.unwrap();
            if !pending.is_empty() {
                break pending;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("post-canonical projection failure must retain the founding Welcome");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].group_id_hex, group_hex);
    let mut repaired_events = runtime.subscribe();
    assert_eq!(
        runtime
            .start_direct_conversation_with_options(alice_id, bob_id, direct_options(600))
            .await
            .unwrap(),
        group_id
    );
    wait_for_event(&mut repaired_events, |event| {
        matches!(event, MarmotAppEvent::ProjectionUpdated(update)
            if update.account_id_hex == *alice_id
                && update.update.chat_list_trigger == marmot_app::ChatListUpdateTrigger::NewGroup
                && update.update.chat_list_row.as_ref()
                    .is_some_and(|row| row.group_id_hex == group_hex))
    })
    .await;
    assert_eq!(
        direct_roles(&runtime, alice_id, &group_id).await,
        (1, expected.clone())
    );
    assert_eq!(direct_retention(&app, &alice.account.label, &group_id), 300);
    assert!(app.groups(&bob.account.label).unwrap().is_empty());
    catch_up.notify_one();
    runtime.shutdown().await;
    drop(runtime);
    drop(app);

    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    assert_eq!(
        runtime
            .start_direct_conversation_with_options(alice_id, bob_id, direct_options(60))
            .await
            .unwrap(),
        group_id
    );
    assert_eq!(app.groups(&alice.account.label).unwrap().len(), 1);
    assert_eq!(direct_retention(&app, &alice.account.label, &group_id), 300);
    let pending = runtime.pending_welcome_deliveries(alice_id).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].group_id_hex, group_hex);
    assert_eq!(
        direct_roles(&runtime, alice_id, &group_id).await,
        (1, expected.clone())
    );

    rejecting.store(false, Ordering::Relaxed);
    runtime.restart_account(alice_id).await.unwrap();
    // The restart sends nothing: the relay that refused the Welcome is inside
    // its backoff (mdk#3589). The host's explicit redelivery skips it.
    runtime
        .redeliver_welcome(alice_id, &pending[0].message_id_hex)
        .await
        .unwrap();
    wait_for_group_join(&mut events, bob_id, &group_id).await;
    assert_eq!(
        direct_roles(&runtime, bob_id, &group_id).await,
        (1, expected.clone())
    );
    // The Welcome retained across restart carries the founding duration.
    assert_eq!(direct_retention(&app, &bob.account.label, &group_id), 300);
    assert_eq!(
        runtime
            .start_direct_conversation_with_options(bob_id, alice_id, direct_options(3_600))
            .await
            .unwrap(),
        group_id
    );
    assert_eq!(direct_retention(&app, &bob.account.label, &group_id), 300);
    assert_eq!(
        direct_roles(&runtime, alice_id, &group_id).await,
        (1, expected)
    );
    assert_eq!(app.groups(&bob.account.label).unwrap().len(), 1);
    timeout(Duration::from_secs(5), async {
        loop {
            if runtime
                .pending_welcome_deliveries(alice_id)
                .await
                .unwrap()
                .is_empty()
            {
                break;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("successful retained Welcome delivery must retire its obligation");
    runtime.shutdown().await;
}

/// mdk#1487: the detailed create response carries the exact durable chat-list
/// row emitted to subscribers at the response boundary. Ordinary queries keep
/// its content, while projection maintenance may advance `updated_at`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_group_detailed_returns_durable_emitted_chat_list_row() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, gate, app, url) = blocking_app(&dir, Kind::GiftWrap).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let mut events = runtime.subscribe();

    gate.arm(1);
    let created = timeout(
        Duration::from_secs(5),
        runtime.create_group_detailed(
            &alice.account.account_id_hex,
            "durable detailed create",
            std::slice::from_ref(&bob.account.account_id_hex),
            None,
        ),
    )
    .await
    .expect("detailed create must return before Welcome fanout")
    .unwrap()
    .operation
    .expect("eligible fixture members");

    assert_eq!(
        created.chat_list_row.group_id_hex,
        hex::encode(created.group_id.as_slice())
    );
    let queried = app
        .chat_list_row(&alice.account.label, &created.chat_list_row.group_id_hex)
        .unwrap()
        .expect("created chat-list row is queryable immediately");
    // Race: `updated_at` is the projection's maintenance stamp, not durable
    // conversation content. Storage fences it against the source tables'
    // timestamps in `chat_list_projection_complete_tx`, so every rebuild
    // re-stamps it to wall-clock now even when the row is otherwise
    // identical. This is the account's first chat-list query, so
    // `ensure_chat_list_projection` may rebuild the whole projection (it is
    // not warm yet, and an earlier account-state save may already have
    // marked it stale) instead of serving the row the create tail wrote.
    // When a wall-clock second boundary falls between that
    // write and this query, the stamp moves forward by one. The durable-row
    // contract is every other field; the stamp may only advance.
    assert!(
        queried.updated_at >= created.chat_list_row.updated_at,
        "projection maintenance may only advance updated_at"
    );
    assert_eq!(
        ChatListRow {
            updated_at: queried.updated_at,
            ..created.chat_list_row.clone()
        },
        queried
    );

    let emitted = wait_for_event(&mut events, |event| {
        matches!(
            event,
            MarmotAppEvent::ProjectionUpdated(update)
                if update.update.chat_list_trigger == marmot_app::ChatListUpdateTrigger::NewGroup
                    && update.update.chat_list_row.as_ref() == Some(&created.chat_list_row)
        )
    })
    .await;
    let MarmotAppEvent::ProjectionUpdated(emitted) = emitted else {
        unreachable!("wait predicate only accepts projection updates")
    };
    assert_eq!(
        emitted.update.chat_list_row.as_ref(),
        Some(&created.chat_list_row)
    );

    gate.release();
    runtime.shutdown().await;
}

/// mdk#1487: a process cut after the engine commit but before the sole app
/// projection transaction is repaired from engine-authoritative group and
/// Welcome state on restart.
#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_group_post_canonical_projection_crash_recovers_visibility_and_welcome() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let rejecting = Arc::new(AtomicBool::new(false));
    let relay = app_relay_builder()
        .write_policy(RejectGiftWrapsWhileArmed(rejecting.clone()))
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let config = MarmotAppConfig::white_noise()
        .with_allow_loopback_relay_endpoints(true)
        .with_dev_fail_create_local_projection(true);
    let app = MarmotApp::with_relay_and_config(dir.path(), url.clone(), config);
    let runtime = MarmotAppRuntime::new(app.clone());
    let setup = relay_setup(&url);
    let alice = runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let bob = runtime.create_identity(setup).await.unwrap();

    rejecting.store(true, Ordering::Relaxed);
    let error = runtime
        .create_group_detailed(
            &alice.account.account_id_hex,
            "projection crash recovery",
            std::slice::from_ref(&bob.account.account_id_hex),
            None,
        )
        .await
        .expect_err("fault injection cuts the app write after canonical MLS persistence");
    let detailed_group_id_hex = match error {
        marmot_app::AppError::CreatedGroupProjectionUnavailable(group_id_hex) => group_id_hex,
        other => panic!("expected typed post-canonical projection result, got {other:?}"),
    };
    let legacy_group_id = runtime
        .create_group(
            &alice.account.account_id_hex,
            "legacy projection crash recovery",
            std::slice::from_ref(&bob.account.account_id_hex),
            None,
        )
        .await
        .expect("the compatibility API must preserve post-canonical success")
        .operation
        .expect("eligible fixture members");
    assert!(
        app.groups(&alice.account.label)
            .unwrap()
            .iter()
            .all(|group| group.profile.name != "projection crash recovery")
    );
    runtime.shutdown().await;

    let restarted = MarmotAppRuntime::new(app.clone());
    restarted.reconcile_accounts().await.unwrap();
    let recovered = timeout(Duration::from_secs(5), async {
        loop {
            let groups = app.groups(&alice.account.label).unwrap();
            let pending = restarted
                .pending_welcome_deliveries(&alice.account.account_id_hex)
                .await;
            let recovered_names = groups
                .iter()
                .map(|group| group.profile.name.as_str())
                .collect::<std::collections::HashSet<_>>();
            if let Ok(pending) = pending
                && pending.len() == 2
                && recovered_names.contains("projection crash recovery")
                && recovered_names.contains("legacy projection crash recovery")
            {
                return pending;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("restart must reconcile the projection and retained Welcome");
    let recovered_group_ids = recovered
        .iter()
        .map(|delivery| delivery.group_id_hex.as_str())
        .collect::<std::collections::HashSet<_>>();
    let legacy_group_id_hex = hex::encode(legacy_group_id.as_slice());
    assert!(recovered_group_ids.contains(detailed_group_id_hex.as_str()));
    assert!(recovered_group_ids.contains(legacy_group_id_hex.as_str()));
    restarted.shutdown().await;
}

async fn wait_for_group_join(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    account_id: &str,
    group_id: &GroupId,
) {
    wait_for_event(events, |event| {
        matches!(
            event,
            MarmotAppEvent::GroupJoined { account_id_hex, group_id: joined, .. }
                if account_id_hex == account_id && joined == group_id
        )
    })
    .await;
}

fn create_joined_group<'a>(
    runtime: &'a MarmotAppRuntime,
    name: &'a str,
    alice: &'a AccountSetupResult,
    bob: &'a AccountSetupResult,
) -> BoxFuture<'a, (GroupId, tokio::sync::broadcast::Receiver<MarmotAppEvent>)> {
    Box::pin(async move {
        let mut events = runtime.subscribe();
        let group_id = create_pair_group(runtime, name, alice, bob).await;
        wait_for_group_join(&mut events, &bob.account.account_id_hex, &group_id).await;
        (group_id, events)
    })
}

struct InviteGroup {
    alice_id: String,
    alice_label: String,
    bob_id: String,
    carol_id: String,
    group_id: GroupId,
    events: tokio::sync::broadcast::Receiver<MarmotAppEvent>,
}

impl InviteGroup {
    fn new<'a>(runtime: &'a MarmotAppRuntime, url: &'a str, name: &'a str) -> BoxFuture<'a, Self> {
        Box::pin(async move {
            let (alice, bob) = create_pair(runtime, url).await;
            let carol = create_network_ready_identity(runtime, relay_setup(url)).await;
            Self::from_accounts(runtime, name, alice, bob, carol).await
        })
    }

    fn from_accounts<'a>(
        runtime: &'a MarmotAppRuntime,
        name: &'a str,
        alice: AccountSetupResult,
        bob: AccountSetupResult,
        carol: AccountSetupResult,
    ) -> BoxFuture<'a, Self> {
        Box::pin(async move {
            let (group_id, events) = create_joined_group(runtime, name, &alice, &bob).await;
            Self {
                alice_id: alice.account.account_id_hex,
                alice_label: alice.account.label,
                bob_id: bob.account.account_id_hex,
                carol_id: carol.account.account_id_hex,
                group_id,
                events,
            }
        })
    }
}

/// mdk#1451: existing-group invite returns after the confirmed commit while a
/// delayed Welcome remains durably pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_members_returns_before_blocked_welcome() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, gate, app, url) = blocking_app(&dir, Kind::GiftWrap).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let InviteGroup {
        alice_id,
        alice_label,
        carol_id,
        group_id,
        mut events,
        ..
    } = InviteGroup::new(&runtime, &url, "canonical invite before welcome").await;

    gate.arm(1);
    timeout(
        Duration::from_secs(5),
        runtime.invite_members(&alice_id, &group_id, std::slice::from_ref(&carol_id)),
    )
    .await
    .expect("invite_members must return while a Welcome is still blocked")
    .unwrap()
    .operation
    .expect("eligible fixture members");

    timeout(Duration::from_secs(5), gate.wait_for_blocked(1))
        .await
        .expect("the invite Welcome should still be blocked after invite returns");
    let (members, mls_state) = timeout(Duration::from_secs(2), async {
        let members = runtime.group_members(&alice_id, &group_id).await?;
        let mls_state = runtime.group_mls_state(&alice_id, &group_id).await?;
        Ok::<_, AppError>((members, mls_state))
    })
    .await
    .expect("same-account post-invite projection reads must not queue behind Welcome fanout")
    .expect("invite_members_detailed worker reads should succeed while Welcome is blocked");
    assert!(
        members.len() >= 3,
        "invite commit must be visible to worker reads while Welcome is still blocked"
    );
    assert!(mls_state.member_count >= 3);
    let members = app
        .groups(&alice_label)
        .unwrap()
        .into_iter()
        .find(|group| group.group_id_hex == hex::encode(group_id.as_slice()))
        .expect("inviter projection is queryable when invite returns");
    assert_eq!(members.profile.name, "canonical invite before welcome");

    let drain_runtime = runtime.clone();
    let mut drain = tokio::spawn(async move { drain_runtime.drain_in_flight_work().await });
    assert!(
        timeout(Duration::from_secs(6), &mut drain).await.is_err(),
        "delivery barrier must not abandon fanout at the old five-second shutdown budget"
    );
    gate.release();
    timeout(Duration::from_secs(5), drain)
        .await
        .expect("delivery barrier should finish after the relay unblocks")
        .expect("delivery barrier task should not panic")
        .expect("delivery barrier should report successful completion");
    wait_for_group_join(&mut events, &carol_id, &group_id).await;
    runtime.shutdown().await;
}

/// mdk#1803, mdk#3273 PR 4, mdk#3466, mdk#4309: while startup holds the worker
/// with deferred invite and remove mutations queued in FIFO order, group reads
/// answer from the published read state before either mutation runs. Once
/// startup releases, the invite's Welcome wave runs detached on the invitee's
/// inbox relay without blocking the queued removal on the group relay, and
/// after the Welcome releases the invitee joins and catches up through the
/// removal commit under the shipped post-quantum default (`0x0020`).
#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_deferred_invite_lets_queued_remove_proceed_during_welcome_fanout() {
    use std::future::Future;
    use std::task::Poll;

    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (group_relay, group_url) = mock_relay().await;
    let welcome_gate = BlockNextEvents::new(Kind::GiftWrap);
    let welcome_relay = app_relay_builder()
        .write_policy(welcome_gate.clone())
        .build();
    welcome_relay.run().await.unwrap();
    let welcome_url = welcome_relay.url().await.to_string();
    let config = || MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);

    let app = MarmotApp::with_relay_and_config(dir.path(), group_url.clone(), config());
    let runtime = MarmotAppRuntime::new(app);
    let (alice, bob) = create_pair(&runtime, &group_url).await;
    let carol = create_network_ready_identity(
        &runtime,
        AccountSetupRequest {
            inbox_relays: vec![endpoint(&welcome_url)],
            ..relay_setup(&group_url)
        },
    )
    .await;
    let InviteGroup {
        alice_id,
        bob_id,
        carol_id,
        group_id,
        ..
    } = InviteGroup::from_accounts(
        &runtime,
        "startup-deferred invite before welcome",
        alice,
        bob,
        carol,
    )
    .await;
    runtime.shutdown().await;

    let app = MarmotApp::with_relay_and_config(dir.path(), group_url, config());
    let runtime = MarmotAppRuntime::new(app);
    runtime.reconcile_accounts().await.unwrap();
    for account_id in [&alice_id, &bob_id, &carol_id] {
        timeout(
            Duration::from_secs(10),
            marmot_app::worker_fences::worker_startup_finished(&runtime, account_id),
        )
        .await
        .expect("reopened account worker should finish startup")
        .unwrap();
    }

    let startup = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(startup.clone());
    runtime.restart_account(&alice_id).await.unwrap();
    timeout(Duration::from_secs(5), startup.wait())
        .await
        .expect("restarted worker must hold startup sync");

    welcome_gate.arm(1);
    let mut invite = Box::pin(tokio::task::unconstrained(runtime.invite_members(
        &alice_id,
        &group_id,
        std::slice::from_ref(&carol_id),
    )));
    assert!(
        std::future::poll_fn(|cx| Poll::Ready(invite.as_mut().poll(cx).is_pending())).await,
        "invite must stay deferred while startup sync is held"
    );
    timeout(
        Duration::from_secs(5),
        marmot_app::worker_fences::startup_sync_took_queued_commands(&runtime, &alice_id),
    )
    .await
    .expect("startup sync must take the deferred invite before remove is queued")
    .unwrap();

    let mut remove = Box::pin(tokio::task::unconstrained(runtime.remove_members(
        &alice_id,
        &group_id,
        std::slice::from_ref(&bob_id),
    )));
    assert!(
        std::future::poll_fn(|cx| Poll::Ready(remove.as_mut().poll(cx).is_pending())).await,
        "remove must stay deferred while startup sync is held"
    );
    timeout(
        Duration::from_secs(5),
        marmot_app::worker_fences::startup_sync_took_queued_commands(&runtime, &alice_id),
    )
    .await
    .expect("startup sync must take the deferred remove in FIFO order")
    .unwrap();

    let members = timeout(
        Duration::from_secs(2),
        runtime.group_members(&alice_id, &group_id),
    )
    .await
    .expect("a group read must bypass held startup and queued mutations")
    .expect("published members should remain readable");
    assert!(
        members.iter().any(|member| member.member_id_hex == bob_id),
        "the published read state must retain the member whose removal is still queued"
    );
    assert!(
        members
            .iter()
            .all(|member| member.member_id_hex != carol_id),
        "the published read state must not show the invitee whose invite is still queued"
    );
    let epoch_before = timeout(
        Duration::from_secs(2),
        runtime.group_mls_state(&alice_id, &group_id),
    )
    .await
    .expect("MLS state read must bypass held startup and queued mutations")
    .expect("published MLS state should remain readable")
    .epoch;

    let mut events = runtime.subscribe();
    timeout(Duration::from_secs(5), startup.wait())
        .await
        .expect("startup sync barrier should release");
    let invite_result = timeout(Duration::from_secs(30), invite)
        .await
        .expect("startup-deferred invite must return after startup sync")
        .unwrap();
    assert!(
        invite_result.operation.is_some(),
        "startup-deferred invite should commit for Carol"
    );

    timeout(Duration::from_secs(5), welcome_gate.wait_for_blocked(1))
        .await
        .expect("the invite Welcome should be held on Carol's inbox relay");
    // Detached Welcome waves (#3466): holding Carol's Welcome on her inbox
    // relay must not block the queued removal on the group relay.
    timeout(Duration::from_secs(10), remove)
        .await
        .expect("queued remove must proceed while Welcome fanout is held")
        .expect("startup-deferred remove should succeed");
    let members = timeout(
        Duration::from_secs(5),
        runtime.group_members(&alice_id, &group_id),
    )
    .await
    .expect("read should succeed after remove commits")
    .expect("group members should remain readable");
    assert!(
        members
            .iter()
            .any(|member| member.member_id_hex == carol_id),
        "read must observe the invited member"
    );
    assert!(
        members.iter().all(|member| member.member_id_hex != bob_id),
        "read must observe the queued remove while Welcome fanout is still held"
    );
    let alice_epoch_after_remove = timeout(
        Duration::from_secs(5),
        runtime.group_mls_state(&alice_id, &group_id),
    )
    .await
    .expect("MLS state read should succeed after remove commits")
    .expect("group MLS state should remain readable")
    .epoch;
    assert_eq!(
        alice_epoch_after_remove,
        epoch_before.saturating_add(2),
        "invite and remove must advance Alice by two epochs"
    );

    welcome_gate.release();
    timeout(Duration::from_secs(10), runtime.drain_in_flight_work())
        .await
        .expect("detached Welcome wave should settle after relay unblocks")
        .unwrap();
    wait_for_group_join(&mut events, &carol_id, &group_id).await;
    accept_group_invite_retrying_busy(&runtime, &carol_id, &group_id)
        .await
        .unwrap();
    // Require Carol to observe Bob's removal commit after joining: if Bob's
    // removal had committed before the invite, Carol's Welcome would already
    // exclude Bob and she would never emit `GroupMemberLeavesRemoved`.
    let bob_member = cgka_traits::MemberId::new(hex::decode(&bob_id).unwrap());
    wait_for_event_within(&mut events, Duration::from_secs(10), |event| {
        matches!(
            event,
            MarmotAppEvent::GroupEvent(event)
                if event.account_id_hex == carol_id
                    && matches!(
                        &event.event,
                        cgka_traits::engine::GroupEvent::GroupMemberLeavesRemoved {
                            group_id: updated,
                            epoch,
                            departed_members,
                            ..
                        } if updated == &group_id
                            && *epoch == cgka_traits::EpochId(alice_epoch_after_remove)
                            && departed_members.contains(&bob_member)
                    )
        )
    })
    .await;
    let carol_epoch = timeout(
        Duration::from_secs(5),
        runtime.group_mls_state(&carol_id, &group_id),
    )
    .await
    .expect("Carol's MLS state should be readable after catching up")
    .expect("Carol's MLS state should exist")
    .epoch;
    assert_eq!(
        carol_epoch, alice_epoch_after_remove,
        "Carol must reach the post-removal epoch after observing the removal commit"
    );
    let carol_members = timeout(
        Duration::from_secs(5),
        runtime.group_members(&carol_id, &group_id),
    )
    .await
    .expect("Carol's group members should remain readable after catching up")
    .expect("Carol's members should exist");
    assert!(
        carol_members
            .iter()
            .any(|member| member.member_id_hex == carol_id),
        "Carol's roster must include Carol"
    );
    assert!(
        carol_members
            .iter()
            .all(|member| member.member_id_hex != bob_id),
        "Carol's roster must exclude Bob after catching up through the removal commit"
    );
    runtime.shutdown().await;
    drop(welcome_relay);
    drop(group_relay);
}

/// mdk#1451: an injected local-projection failure after confirm must not fail
/// the caller or suppress the first Welcome attempt.
#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_members_returns_when_local_refresh_fails() {
    let dir = tempfile::tempdir().unwrap();
    let config = MarmotAppConfig::white_noise()
        .with_allow_loopback_relay_endpoints(true)
        .with_dev_fail_invite_local_refresh(true);
    let (_relay, gate, app, url) = blocking_app_with_config(&dir, Kind::GiftWrap, config).await;
    let runtime = MarmotAppRuntime::new(app);
    let InviteGroup {
        alice_id,
        carol_id,
        group_id,
        mut events,
        ..
    } = InviteGroup::new(
        &runtime,
        &url,
        "canonical invite despite post-confirm failure",
    )
    .await;

    gate.arm(1);
    timeout(
        Duration::from_secs(5),
        runtime.invite_members(&alice_id, &group_id, std::slice::from_ref(&carol_id)),
    )
    .await
    .expect("invite_members must return while a Welcome is still blocked")
    .expect("canonical invite must not tell the caller to retry after a post-confirm failure")
    .operation
    .expect("eligible fixture members");

    timeout(Duration::from_secs(5), gate.wait_for_blocked(1))
        .await
        .expect("the exact Welcome must still get its first attempt after a post-confirm failure");

    gate.release();
    wait_for_group_join(&mut events, &carol_id, &group_id).await;
    runtime.shutdown().await;
}

/// mdk#1298: inviting a member as admin is one group evolution. The invitee is
/// an admin after the invite returns, without a follow-on promote_admin commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_members_with_initial_admins_grants_admin_in_one_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let InviteGroup {
        alice_id,
        bob_id,
        carol_id,
        group_id,
        mut events,
        ..
    } = InviteGroup::new(&runtime, &url, "invite with admin").await;

    let epoch_before = runtime
        .group_roster(&alice_id, &group_id)
        .await
        .unwrap()
        .epoch;

    runtime
        .invite_members_with_initial_admins(
            &alice_id,
            &group_id,
            std::slice::from_ref(&carol_id),
            std::slice::from_ref(&carol_id),
            marmot_app::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");

    let roster = runtime.group_roster(&alice_id, &group_id).await.unwrap();
    assert_eq!(
        roster.epoch,
        epoch_before.saturating_add(1),
        "invite-with-admin must be a single epoch transition, not invite then promote"
    );
    let carol_member = roster
        .members
        .iter()
        .find(|member| member.member_id_hex == carol_id)
        .expect("invited member is in the local roster when invite returns");
    assert!(
        carol_member.is_admin,
        "carol must be an admin after the invite commit, without promote_admin"
    );
    let bob_member = roster
        .members
        .iter()
        .find(|member| member.member_id_hex == bob_id)
        .expect("existing member remains in the roster");
    assert!(!bob_member.is_admin, "bob was not granted admin");

    wait_for_group_join(&mut events, &carol_id, &group_id).await;

    let carol_roster = runtime.group_roster(&carol_id, &group_id).await.unwrap();
    assert_eq!(carol_roster.epoch, roster.epoch);
    assert!(
        carol_roster
            .members
            .iter()
            .any(|member| member.member_id_hex == carol_id && member.is_admin),
        "invitee must observe their own admin grant from the Welcome commit"
    );

    runtime.shutdown().await;
}

/// mdk#1451: a rejected founding Welcome stays a single durable obligation
/// across restart. Keep the relay rejecting until pending is observed after
/// restart so a successful resume cannot clear the row before the poll.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn founding_welcome_resumes_exactly_once_after_restart() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let writes = ObservedWrites::new(Kind::GiftWrap);
    let rejecting = &writes.reject;
    let (_relay, url) = limited_relay::relay_publishing_with(
        app_relay_builder().write_policy(writes.clone()),
        Some(500),
    )
    .await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;

    rejecting.store(true, Ordering::Relaxed);
    let group_id = create_pair_group(&runtime, "resume founding welcome", &alice, &bob).await;
    let alice_id = alice.account.account_id_hex;
    let alice_label = alice.account.label;
    let pending = timeout(Duration::from_secs(5), async {
        loop {
            let pending = runtime.pending_welcome_deliveries(&alice_id).await.unwrap();
            if !pending.is_empty() {
                return pending;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("rejected founding Welcome must remain durably pending");
    assert_eq!(pending.len(), 1);
    let original = &pending[0];
    assert_eq!(original.group_id_hex, hex::encode(group_id.as_slice()));
    assert_eq!(original.recipient_hex, bob.account.account_id_hex);
    let assert_group = |app: &MarmotApp| {
        let groups = app.groups(&alice_label).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].group_id_hex, original.group_id_hex);
    };
    assert_group(&app);
    writes.wait_for_write().await;
    let rejected = writes.take();
    assert_eq!(rejected[0].id.to_hex(), original.message_id_hex);

    runtime.shutdown().await;
    drop(runtime);
    drop(app);
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    let pending = timeout(Duration::from_secs(5), async {
        loop {
            match runtime.pending_welcome_deliveries(&alice_id).await {
                Ok(pending) if !pending.is_empty() => return pending,
                Ok(_) => sleep(Duration::from_millis(25)).await,
                Err(AppError::AccountWorkerBusy) | Err(AppError::TransportClosed) => {
                    sleep(Duration::from_millis(25)).await;
                }
                Err(error) => panic!("pending welcome query failed: {error}"),
            }
        }
    })
    .await
    .expect("undelivered founding Welcome must survive restart");
    assert_eq!(pending.len(), 1);
    assert_eq!(&pending[0], original);
    assert_group(&app);
    let mut events = runtime.subscribe();
    rejecting.store(false, Ordering::SeqCst);
    runtime
        .redeliver_welcome(&alice_id, &original.message_id_hex)
        .await
        .unwrap();
    runtime.catch_up_accounts().await.unwrap();
    wait_for_group_join(&mut events, &bob.account.account_id_hex, &group_id).await;
    runtime.drain_in_flight_work().await.unwrap();
    assert!(
        runtime
            .pending_welcome_deliveries(&alice_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_group(&app);
    let resent = writes.take();
    assert!(!resent.is_empty());
    assert!(resent.iter().all(|event| event.id == rejected[0].id));
    runtime.shutdown().await;
}

/// mdk#1451: once an existing-group Add commit is confirmed, its exact
/// Welcome is engine-authoritative and receives a startup retry after process
/// death without staging another invite commit. The process dies while the
/// Welcome's first publish is still in flight, so no attempt has failed and
/// the startup pass sends it at once; a relay that had refused it would be
/// asked again only after its backoff (mdk#3589).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmed_invite_welcome_resumes_after_restart() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let welcome_policy = BlockGiftWraps::new();
    let (_relay, url) = limited_relay::relay_publishing_with(
        app_relay_builder().write_policy(welcome_policy.clone()),
        Some(500),
    )
    .await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let InviteGroup {
        alice_id,
        bob_id,
        carol_id,
        group_id,
        ..
    } = InviteGroup::new(&runtime, &url, "resume confirmed invite welcome").await;

    welcome_policy.block();
    invite_member(&runtime, &alice_id, &group_id, &carol_id).await;
    // Also takes the relay's notice of this first attempt, so the wait after
    // the restart sees only the startup pass's.
    timeout(Duration::from_secs(5), welcome_policy.wait_until_blocked())
        .await
        .expect("the invite's first Welcome publish reaches the relay");
    // Owed, with no attempt finished. (The pending list answers only once
    // every earlier Welcome wave has settled, so it cannot be read here.)
    let invites = runtime
        .invite_deliveries(&alice_id, Some(&group_id))
        .await
        .unwrap();
    let carol_invite = invites
        .iter()
        .find(|invite| invite.recipient_hex == carol_id)
        .expect("carol's invite is listed");
    assert_eq!(
        carol_invite.state,
        marmot_app::WelcomeDeliveryState::Sending { last_problem: None },
        "in-flight confirmed-invite Welcome must remain owed"
    );
    runtime.shutdown().await;
    drop(runtime);
    drop(app);

    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app);
    let mut restarted_events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(15), welcome_policy.wait_until_blocked())
        .await
        .expect("startup recovery must begin the retained Welcome publish");
    let held = welcome_policy.held();
    assert_eq!(held.len(), 2, "{held:?}");
    assert_eq!(
        held[0], held[1],
        "startup recovery resends the exact Welcome"
    );

    runtime
        .send_message(
            &bob_id,
            &group_id,
            b"inbound while Welcome recovery is blocked".to_vec(),
        )
        .await
        .unwrap();
    timeout(
        Duration::from_secs(5),
        wait_for_event(&mut restarted_events, |event| {
            matches!(
                event,
                MarmotAppEvent::MessageReceived(message)
                    if message.account_id_hex == alice_id
                        && message.message.group_id == group_id
                        && message.message.plaintext
                            == "inbound while Welcome recovery is blocked"
            )
        }),
    )
    .await
    .expect("inbound processing must continue while startup Welcome relay I/O is blocked");

    timeout(
        Duration::from_secs(2),
        runtime.set_group_archived(&alice_id, &hex::encode(group_id.as_slice()), true),
    )
    .await
    .expect("unrelated mutation must not wait for recovered Welcome delivery")
    .unwrap();

    assert!(
        timeout(Duration::from_millis(250), runtime.drain_in_flight_work())
            .await
            .is_err(),
        "drain must wait for the blocked recovery fanout"
    );
    welcome_policy.release();
    timeout(Duration::from_secs(10), async {
        loop {
            match runtime.pending_welcome_deliveries(&alice_id).await {
                Ok(pending) if pending.is_empty() => break,
                Ok(_) | Err(AppError::AccountWorkerBusy) | Err(AppError::TransportClosed) => {
                    sleep(Duration::from_millis(25)).await;
                }
                Err(error) => panic!("pending Welcome query failed: {error}"),
            }
        }
    })
    .await
    .expect("startup must retry and retire the confirmed-invite Welcome");
    let members = runtime.group_members(&alice_id, &group_id).await.unwrap();
    assert_eq!(
        members
            .iter()
            .filter(|member| member.member_id_hex == carol_id)
            .count(),
        1,
        "Welcome recovery must not stage a duplicate invite"
    );
    runtime.shutdown().await;
}

/// mdk#1673: directory resolution persists the recipient's explicit inbox
/// route, and a later process can use that route to deliver one Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolved_inbox_route_survives_restart_and_delivers_exact_welcome() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let group = InviteGroup::new(&runtime, &url, "persisted invite route").await;
    assert_invite_after_restart(&dir, "resolved", url.clone(), url, app, runtime, group).await;
}

/// mdk#1703: the recipient's KeyPackage may be found on discovery while its
/// current inbox declaration lives only on the advertised outbox. The resolved
/// third-relay route must survive restart and deliver one Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_resolved_inbox_survives_restart_and_delivers_exact_welcome() {
    storage_sqlite::relax_storage_for_test_process();
    use nostr::prelude::ToBech32;

    let dir = tempfile::tempdir().unwrap();
    let (_discovery, discovery_url) = mock_relay().await;
    let (_outbox, outbox_url) = mock_relay().await;
    let (_inbox, inbox_url) = mock_relay().await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        discovery_url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let setup = AccountSetupRequest {
        default_relays: vec![endpoint(&discovery_url)],
        bootstrap_relays: vec![endpoint(&discovery_url)],
        inbox_relays: Vec::new(),
        discovery_relays: vec![endpoint(&discovery_url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let alice = create_network_ready_identity(&runtime, setup.relay_options_only()).await;
    let bob = create_network_ready_identity(&runtime, setup.relay_options_only()).await;
    let carol_keys = Keys::generate();
    let carol_nsec = carol_keys.secret_key().to_bech32().unwrap();
    let carol = runtime
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(zeroize::Zeroizing::new(carol_nsec.clone())),
            ..setup
        })
        .await
        .unwrap();
    let carol_id = &carol.account.account_id_hex;

    let home = AccountHome::open(dir.path());
    let created_at = test_unix_now_seconds() + 1;
    publish_nostr_event_at(
        &home,
        &carol.account.label,
        &discovery_url,
        10002,
        vec![vec!["r".into(), outbox_url.clone(), "write".into()]],
        String::new(),
        created_at,
    )
    .await;
    publish_nostr_event_at(
        &home,
        &carol.account.label,
        &outbox_url,
        10050,
        vec![vec!["relay".into(), inbox_url.clone()]],
        String::new(),
        created_at,
    )
    .await;

    runtime
        .sign_out(
            carol_id,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();
    runtime
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(zeroize::Zeroizing::new(carol_nsec)),
            default_relays: vec![endpoint(&discovery_url)],
            bootstrap_relays: vec![endpoint(&discovery_url)],
            inbox_relays: Vec::new(),
            discovery_relays: vec![endpoint(&discovery_url)],
            publish_missing_relay_lists: true,
            publish_initial_key_package: false,
            ..AccountSetupRequest::default()
        })
        .await
        .expect("reactivation must resolve kind 10050 from the advertised outbox");

    // Moving the advertised outbox requires publishing the public package
    // there as well. Invitation resolution must not rely on the local cache.
    runtime.publish_key_package(carol_id).await.unwrap();

    let group =
        InviteGroup::from_accounts(&runtime, "outbox persisted invite route", alice, bob, carol)
            .await;
    assert_invite_after_restart(
        &dir,
        "outbox-resolved",
        discovery_url,
        inbox_url,
        app,
        runtime,
        group,
    )
    .await;
}

async fn inbox_wrap_ids(url: &str, recipient: &str) -> Vec<nostr::prelude::EventId> {
    let client = NostrSdkClient::builder().build();
    client.add_relay(url).await.unwrap();
    client.connect().await;
    let wraps = client
        .fetch_events(nostr_sdk::prelude::ReqTarget::manual(vec![(
            nostr_sdk::prelude::RelayUrl::parse(url).unwrap(),
            vec![
                Filter::new()
                    .kind(Kind::GiftWrap)
                    .pubkey(nostr::prelude::PublicKey::parse(recipient).unwrap()),
            ],
        )]))
        .timeout(Duration::from_secs(3))
        .await
        .unwrap();
    client.shutdown().await;
    wraps.into_iter().map(|e| e.id).collect()
}

fn assert_invite_after_restart<'a>(
    dir: &'a tempfile::TempDir,
    route: &'static str,
    discovery_url: String,
    inbox_url: String,
    app: MarmotApp,
    runtime: MarmotAppRuntime,
    group: InviteGroup,
) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        let InviteGroup {
            alice_id,
            carol_id,
            group_id,
            ..
        } = group;
        test_resolve_member_key_packages(&app.directory(), &[carol_id.as_str()])
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "the {route} inbox route and KeyPackage must resolve before restart: {}",
                    error.privacy_safe_kind()
                )
            });
        assert!(
            app.directory()
                .directory_entry_for_account_id(&carol_id)
                .unwrap()
                .is_some_and(|entry| entry.relay_lists.inbox.relays.contains(&inbox_url)),
            "the {route} inbox route must be cached before restart"
        );
        runtime.shutdown().await;
        drop(runtime);
        drop(app);

        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            discovery_url,
            MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );
        assert!(
            app.directory()
                .directory_entry_for_account_id(&carol_id)
                .unwrap()
                .is_some_and(|entry| entry.relay_lists.inbox.relays.contains(&inbox_url)),
            "the {route} inbox route must survive process restart"
        );
        let runtime = MarmotAppRuntime::new(app);
        let mut restarted_events = runtime.subscribe();
        runtime.reconcile_accounts().await.unwrap();
        assert!(inbox_wrap_ids(&inbox_url, &carol_id).await.is_empty());
        invite_member(&runtime, &alice_id, &group_id, &carol_id).await;
        wait_for_group_join(&mut restarted_events, &carol_id, &group_id).await;
        runtime.drain_in_flight_work().await.unwrap();
        let wraps = inbox_wrap_ids(&inbox_url, &carol_id).await;
        assert_eq!(wraps.len(), 1, "one distinct Welcome on the {route} inbox");

        let invitations = runtime
            .invite_deliveries(&alice_id, Some(&group_id))
            .await
            .unwrap();
        let carol = invitations
            .iter()
            .find(|i| i.recipient_hex == carol_id)
            .expect("Carol's invitation");
        assert_eq!(carol.state, marmot_app::WelcomeDeliveryState::RelayAccepted);
        assert_eq!(carol.devices.len(), 1);
        assert_eq!(carol.devices[0].delivery_id_hex, wraps[0].to_hex());

        let members = runtime.group_members(&alice_id, &group_id).await.unwrap();
        assert_eq!(
            members.len(),
            3,
            "the {route} inbox route must yield three members after the invite"
        );
        assert_eq!(
            members
                .iter()
                .filter(|member| member.member_id_hex == carol_id)
                .count(),
            1,
            "the persisted {route} inbox route must deliver exactly one Welcome without staging a duplicate Add"
        );
        runtime.shutdown().await;
    })
}

async fn independent_sender_outbox_invite_survives_restart(stale_discovery: bool) {
    storage_sqlite::relax_storage_for_test_process();
    use nostr::prelude::ToBech32;

    let sender_dir = tempfile::tempdir().unwrap();
    let receiver_dir = tempfile::tempdir().unwrap();
    let (_discovery, discovery_url) = mock_relay().await;
    let (_outbox, outbox_url) = mock_relay().await;
    let (_inbox, inbox_url) = mock_relay().await;
    // R is receiver setup infrastructure, never a sender discovery source.
    // This keeps the missing-D case free of setup-created kind 10050 on D.
    let (_receiver_setup, receiver_setup_url) = mock_relay().await;
    let config = || MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let receiver =
        MarmotApp::with_relay_and_config(receiver_dir.path(), receiver_setup_url.clone(), config());
    let receiver_runtime = MarmotAppRuntime::new(receiver.clone());
    let carol_keys = Keys::generate();
    let carol_nsec = carol_keys.secret_key().to_bech32().unwrap();
    let carol = receiver_runtime
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(zeroize::Zeroizing::new(carol_nsec.clone())),
            default_relays: vec![endpoint(&receiver_setup_url)],
            bootstrap_relays: vec![endpoint(&receiver_setup_url)],
            inbox_relays: Vec::new(),
            discovery_relays: vec![endpoint(&receiver_setup_url)],
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
            ..AccountSetupRequest::default()
        })
        .await
        .unwrap();
    let carol_id = carol.account.account_id_hex.clone();
    let carol_label = carol.account.label.clone();

    // Publish metadata newer than the receiver's initial R-only setup.
    sleep(Duration::from_secs(1)).await;
    let created_at = test_unix_now_seconds();
    let receiver_home = AccountHome::open(receiver_dir.path());
    publish_nostr_event_at(
        &receiver_home,
        &carol_label,
        &discovery_url,
        10002,
        vec![vec!["r".into(), outbox_url.clone(), "write".into()]],
        String::new(),
        created_at,
    )
    .await;
    if stale_discovery {
        publish_nostr_event_at(
            &receiver_home,
            &carol_label,
            &discovery_url,
            10050,
            vec![vec!["relay".into(), receiver_setup_url]],
            String::new(),
            created_at.saturating_sub(60),
        )
        .await;
    }
    publish_nostr_event_at(
        &receiver_home,
        &carol_label,
        &outbox_url,
        10050,
        vec![vec!["relay".into(), inbox_url.clone()]],
        String::new(),
        created_at,
    )
    .await;
    receiver_runtime
        .sign_out(
            &carol_id,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();
    receiver_runtime
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(zeroize::Zeroizing::new(carol_nsec)),
            default_relays: vec![endpoint(&discovery_url)],
            bootstrap_relays: vec![endpoint(&discovery_url)],
            inbox_relays: Vec::new(),
            discovery_relays: vec![endpoint(&discovery_url)],
            publish_missing_relay_lists: true,
            publish_initial_key_package: false,
            ..AccountSetupRequest::default()
        })
        .await
        .unwrap();
    // Reuse the receiver-owned private MLS material and republish its public
    // KeyPackage to the now-known W route; no lost-device recovery assumption.
    receiver_runtime
        .publish_key_package(&carol_id)
        .await
        .unwrap();
    assert_eq!(
        receiver
            .account_relay_list_status(&carol_label)
            .unwrap()
            .inbox
            .relays,
        vec![inbox_url.clone()]
    );

    let sender =
        MarmotApp::with_relay_and_config(sender_dir.path(), discovery_url.clone(), config());
    let sender_runtime = MarmotAppRuntime::new(sender.clone());
    let sender_setup = AccountSetupRequest {
        default_relays: vec![endpoint(&discovery_url)],
        bootstrap_relays: vec![endpoint(&discovery_url)],
        inbox_relays: Vec::new(),
        discovery_relays: vec![endpoint(&discovery_url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let alice =
        create_network_ready_identity(&sender_runtime, sender_setup.relay_options_only()).await;
    let bob = create_network_ready_identity(&sender_runtime, sender_setup).await;
    let group_id = create_pair_group(
        &sender_runtime,
        "independent outbox invitation",
        &alice,
        &bob,
    )
    .await;
    let alice_id = alice.account.account_id_hex;
    assert!(
        sender
            .directory()
            .directory_entry_for_account_id(&carol_id)
            .unwrap()
            .is_none_or(|entry| entry.relay_lists.inbox.relays.is_empty()),
        "sender must not inherit the receiver's already-resolved inbox cache"
    );
    test_resolve_member_key_packages(&sender.directory(), &[carol_id.as_str()])
        .await
        .unwrap();
    assert_eq!(
        sender
            .directory()
            .directory_entry_for_account_id(&carol_id)
            .unwrap()
            .unwrap()
            .relay_lists
            .inbox
            .relays,
        vec![inbox_url.clone()],
        "fresh sender must resolve D -> W -> I before invitation"
    );
    sender_runtime.shutdown().await;
    receiver_runtime.shutdown().await;
    drop(sender_runtime);
    drop(receiver_runtime);
    drop(sender);
    drop(receiver);
    drop(receiver_home);

    let sender =
        MarmotApp::with_relay_and_config(sender_dir.path(), discovery_url.clone(), config());
    let receiver =
        MarmotApp::with_relay_and_config(receiver_dir.path(), discovery_url.clone(), config());
    assert_eq!(
        sender
            .directory()
            .directory_entry_for_account_id(&carol_id)
            .unwrap()
            .unwrap()
            .relay_lists
            .inbox
            .relays,
        vec![inbox_url.clone()]
    );
    assert_eq!(
        receiver
            .account_relay_list_status(&carol_label)
            .unwrap()
            .inbox
            .relays,
        vec![inbox_url]
    );
    let sender_runtime = MarmotAppRuntime::new(sender.clone());
    let receiver_runtime = MarmotAppRuntime::new(receiver.clone());
    let mut receiver_events = receiver_runtime.subscribe();
    receiver_runtime.reconcile_accounts().await.unwrap();
    sender_runtime.reconcile_accounts().await.unwrap();
    invite_member(&sender_runtime, &alice_id, &group_id, &carol_id).await;
    wait_for_group_join(&mut receiver_events, &carol_id, &group_id).await;
    let group_id_hex = hex::encode(group_id.as_slice());
    let pending = receiver
        .group(&carol_label, &group_id_hex)
        .unwrap()
        .unwrap();
    assert!(pending.pending_confirmation && !pending.archived);
    assert!(pending.via_welcome_message_id_hex.is_some());
    assert_eq!(
        pending.welcomer_account_id_hex.as_deref(),
        Some(alice_id.as_str())
    );
    let members = sender_runtime
        .group_members(&alice_id, &group_id)
        .await
        .unwrap();
    assert_eq!(
        members
            .iter()
            .filter(|member| member.member_id_hex == carol_id)
            .count(),
        1
    );
    sender_runtime.shutdown().await;
    receiver_runtime.shutdown().await;
    drop(sender_runtime);
    drop(receiver_runtime);
    drop(sender);
    drop(receiver);
    // The invite must still be visible in the persisted projection after a
    // second receiver restart, without an accept action or another Welcome.
    let reopened = MarmotApp::with_relay_and_config(receiver_dir.path(), discovery_url, config());
    let still_pending = reopened
        .group(&carol_label, &group_id_hex)
        .unwrap()
        .unwrap();
    assert!(still_pending.pending_confirmation && !still_pending.archived);
    assert_eq!(
        still_pending.via_welcome_message_id_hex,
        pending.via_welcome_message_id_hex
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_sender_outbox_only_inbox_invite_survives_restart() {
    independent_sender_outbox_invite_survives_restart(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn independent_sender_stale_discovery_inbox_invite_survives_restart() {
    independent_sender_outbox_invite_survives_restart(true).await;
}

/// mdk#352 review follow-up: the welcome re-delivery surface is reachable end
/// to end through the runtime worker. A create whose welcome delivered leaves
/// nothing pending, and re-delivering an unknown welcome id is a clean error
/// (the failure-record + successful-redeliver paths are covered by the
/// storage-sqlite round-trip and marmot-account runtime tests).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_runtime_exposes_welcome_redelivery_surface() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;

    let mut events = runtime.subscribe();
    let _group = create_pair_group(&runtime, "welcome redelivery surface", &alice, &bob).await;

    // The create's Welcome wave runs beside the worker (mdk#3466): until it
    // settles, its Welcome is still outstanding. Wait for it.
    timeout(Duration::from_secs(10), runtime.drain_in_flight_work())
        .await
        .expect("the create's Welcome wave settles")
        .unwrap();
    // The welcome delivered over the live relay, so nothing is queued...
    assert!(
        runtime
            .pending_welcome_deliveries(&alice.account.account_id_hex)
            .await
            .unwrap()
            .is_empty(),
        "a delivered welcome must not queue a pending re-delivery"
    );
    // ...and no WelcomeDeliveryPending event is emitted on the happy path (the
    // worker still drained the empty queue without spuriously signaling).
    loop {
        match events.try_recv() {
            Ok(MarmotAppEvent::WelcomeDeliveryPending { .. }) => {
                panic!("unexpected pending Welcome")
            }
            Ok(_) => {}
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
            Err(error) => panic!("missing runtime events: {error}"),
        }
    }

    // No welcome is stored under this id, so re-delivery is a clean error routed
    // through the worker command (not a panic or a lost request).
    let unknown_welcome_id = "ab".repeat(32);
    let error = runtime
        .redeliver_welcome(&alice.account.account_id_hex, &unknown_welcome_id)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.as_engine_error(),
            Some(cgka_traits::EngineError::Storage(
                cgka_traits::storage::StorageError::NotFound
            ))
        ),
        "{error:?}"
    );

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_leaves_report_already_requested_not_an_opaque_error() {
    // PR #1138 review (P1): `Marmot::leave_group` prechecks the pending flag, but
    // that read is not atomic with the send it guards. Two concurrent leaves — a
    // rapid double tap launching two async tasks — can both observe "not
    // pending". The account worker then serializes them, and the loser used to
    // receive `EngineError::InvalidTransition`, which flattens to an opaque error
    // at the UniFFI boundary: exactly what surfacing this state was meant to
    // remove. The classification is now made inside the engine, so the loser
    // learns the real reason by name no matter who wins the race.
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, _events) = create_joined_group(&runtime, "double tap", &alice, &bob).await;
    let alice_id = alice.account.account_id_hex;
    let bob_id = bob.account.account_id_hex;

    // Keep the only remaining committer offline while inspecting the pending
    // request. A live Alice can now apply SelfRemove before the command replies
    // are observed, legitimately clearing the request this test wants to inspect.
    // The separate peer-leave regression covers that automatic completion path.
    runtime
        .sign_out(
            &alice_id,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();

    // Both leaves are in flight before either worker command runs, so neither
    // can benefit from the other having recorded the request.
    let (first, second) = tokio::join!(
        runtime.leave_group(&bob_id, &group_id),
        runtime.leave_group(&bob_id, &group_id),
    );

    // Exactly one wins; the ordering is genuinely racy, so accept either.
    let (winner, loser) = match (&first, &second) {
        (Ok(_), Err(err)) => (&first, err),
        (Err(err), Ok(_)) => (&second, err),
        (a, b) => panic!("exactly one concurrent leave should succeed; got {a:?} and {b:?}"),
    };
    assert!(winner.is_ok());

    let engine_error = loser
        .as_engine_error()
        .unwrap_or_else(|| panic!("the losing leave should carry an engine error; got {loser:?}"));
    match engine_error {
        cgka_traits::error::EngineError::LeaveAlreadyRequested { group_id: refused } => {
            assert_eq!(
                *refused, group_id,
                "the error must name the group it refused"
            );
        }
        other => panic!(
            "the losing leave must be typed as already-requested, never an opaque \
             InvalidTransition; got {other:?}"
        ),
    }

    // The race resolved into one durable request, and it is visible to hosts.
    let group_id_hex = hex::encode(group_id.as_slice());
    assert!(
        app.chat_list_row(&bob.account.label, &group_id_hex)
            .unwrap()
            .expect("bob's row survives the leave")
            .leave_requested_at_ms
            .is_some(),
        "the winning leave leaves exactly one durable request behind"
    );
    runtime.shutdown().await;
}

/// Successive inbound commits and interleaved sends must settle through the
/// real worker scheduling path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn convergence_settles_across_generations_with_mid_window_queued_sends() {
    use std::io::BufRead;

    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let writes = ObservedWrites::new(Kind::MlsGroupMessage);
    let (_relay, url) = limited_relay::relay_publishing_with(
        app_relay_builder().write_policy(writes.clone()),
        Some(500),
    )
    .await;
    // The account-home constructor keeps production settlement in both builds.
    // The window closes only when the test advances this clock.
    let clock = marmot_app::ManualSessionClock::from_system_now();
    let app = MarmotApp::try_with_relays_and_account_home_and_config(
        dir.path(),
        vec![url.clone()],
        AccountHome::open(dir.path()),
        MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    )
    .unwrap()
    .with_session_clock_for_test(clock.clone());
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group_id, mut events) =
        create_joined_group(&runtime, "settling liveness", &alice, &bob).await;
    let alice_id = alice.account.account_id_hex;
    let bob_id = bob.account.account_id_hex;
    let group_id_hex = hex::encode(group_id.as_slice());

    runtime.drain_in_flight_work().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    let log = app
        .audit_log_files()
        .unwrap()
        .into_iter()
        .find(|f| f.account_ref == bob.account.label)
        .unwrap();
    let mut audit = std::io::BufReader::new(std::fs::File::open(log.path).unwrap());
    const ROUNDS: u32 = 3;
    for round in 0..ROUNDS {
        let renamed = format!("settling-round-{round}");
        let before = runtime
            .group_mls_state(&bob_id, &group_id)
            .await
            .unwrap()
            .epoch;
        writes.take();
        let rename = runtime
            .update_group_profile(&alice_id, &group_id, Some(renamed.clone()), None)
            .await
            .unwrap();
        let id = writes.take()[0].id;
        assert_eq!(rename.message_ids, [id.to_hex()]);
        let commit =
            marmot_forensics::v5::EngineMessageRef::from_message_id(id.as_bytes()).unwrap();
        timeout(Duration::from_secs(5), async {
            let mut line = Vec::new();
            loop {
                audit.read_until(b'\n', &mut line).unwrap();
                if !line.ends_with(b"\n") {
                    tokio::task::yield_now().await;
                    continue;
                }
                let row: serde_json::Value = serde_json::from_slice(&line).unwrap();
                if row["event"]["type"] == "ingest_outcome"
                    && row["event"]["message_ref"] == commit.as_str()
                {
                    break;
                }
                line.clear();
            }
        })
        .await
        .expect("Bob ingests this round's rename");
        assert_eq!(
            runtime
                .group_mls_state(&bob_id, &group_id)
                .await
                .unwrap()
                .epoch,
            before
        );
        let text = format!("bob mid-window {round}");
        let sent = runtime
            .send_message(&bob_id, &group_id, text.clone().into_bytes())
            .await
            .unwrap();
        assert_eq!(
            sent.accept_disposition,
            cgka_traits::SendAcceptDisposition::AcceptedPending
        );
        assert_eq!(sent.published, 0);
        clock.advance_ms(marmot_session::V1_SETTLEMENT_QUIESCENCE_MS + 1);

        // Wait on bob's *projection* (poll), not the group-state
        // subscription: the projection is the authoritative apply witness
        // here, and the subscription can stay silent for a rename when a
        // send interleaves (tracked separately; not this test's contract).
        timeout(Duration::from_secs(5), async {
            loop {
                let row = app
                    .chat_list_row(&bob.account.label, &group_id_hex)
                    .unwrap();
                if row.is_some_and(|row| row.title == renamed) {
                    return;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("bob applies the rename commit");
        wait_for_event(&mut events, |event| {
            matches!(
                event,
                MarmotAppEvent::MessageReceived(message)
                    if message.account_id_hex == alice_id
                        && message.message.group_id == group_id
                        && message.message.plaintext == text
            )
        })
        .await;
        // Fence through Bob's worker so its published read state catches up
        // with the settled rename before the next round reads `group_mls_state`.
        marmot_app::worker_fences::worker_round_trip(&runtime, &bob_id)
            .await
            .unwrap();
        assert_eq!(
            runtime
                .group_mls_state(&bob_id, &group_id)
                .await
                .unwrap()
                .epoch,
            before + 1,
            "bob's published read state advances to the rename's epoch"
        );
    }

    runtime.shutdown().await;
}

#[derive(Clone, Debug)]
struct CountUncertainSetupRelayListPublications(Arc<AtomicUsize>);

impl WritePolicy for CountUncertainSetupRelayListPublications {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _addr: &'a SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            if event.kind == Kind::from(10002) || event.kind == Kind::from(10050) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            WritePolicyResult::Accept
        })
    }
}

async fn assert_required_discovery_failure_does_not_publish_defaults(external_signer: bool) {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let publications = Arc::new(AtomicUsize::new(0));
    let bootstrap = app_relay_builder()
        .write_policy(CountUncertainSetupRelayListPublications(
            publications.clone(),
        ))
        .build();
    bootstrap.run().await.unwrap();
    let bootstrap_url = bootstrap.url().await.to_string();

    // D accepts TCP but never completes the websocket handshake or discovery.
    // B completes an empty query. Retrying B alone cannot settle what D knows.
    let discovery = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let discovery_url = format!("ws://{}", discovery.local_addr().unwrap());
    let connected = Arc::new(AtomicBool::new(false));
    let accepted = connected.clone();
    let held_discovery = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = discovery.accept().await {
            accepted.store(true, Ordering::SeqCst);
            held.push(socket);
        }
    });
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        bootstrap_url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app);
    let keys = Keys::generate();
    let request = AccountSetupRequest {
        default_relays: vec![endpoint(&bootstrap_url)],
        bootstrap_relays: vec![endpoint(&bootstrap_url)],
        inbox_relays: Vec::new(),
        discovery_relays: vec![endpoint(&discovery_url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: false,
        ..AccountSetupRequest::default()
    };
    let id = keys.public_key().to_hex();
    let result = timeout(Duration::from_secs(40), async {
        if external_signer {
            runtime
                .login_external_signer(
                    keys.public_key().to_hex(),
                    TestExternalAccountSigner { keys },
                    request,
                )
                .await
        } else {
            runtime
                .create_or_import_account(AccountSetupRequest {
                    import_nsec: Some(zeroize::Zeroizing::new(
                        keys.secret_key().to_bech32().unwrap(),
                    )),
                    ..request
                })
                .await
        }
    })
    .await;
    runtime.shutdown().await;
    held_discovery.abort();
    let _ = held_discovery.await;

    let result = result.expect("uncertain discovery must retain the bounded setup deadline");
    assert_eq!(
        publications.load(Ordering::SeqCst),
        0,
        "an incomplete required discovery read must not publish replacement relay lists"
    );
    assert!(connected.load(Ordering::SeqCst));
    let error = result.unwrap_err();
    assert!(
        matches!(&error, AppError::DirectoryLookupIncomplete(account) if account == &id),
        "{error:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_import_required_discovery_failure_does_not_publish_defaults() {
    assert_required_discovery_failure_does_not_publish_defaults(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_external_signer_required_discovery_failure_does_not_publish_defaults() {
    assert_required_discovery_failure_does_not_publish_defaults(true).await;
}

async fn partial_outbox_failure_does_not_publish_defaults(external_signer: bool) {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let publications = Arc::new(AtomicUsize::new(0));
    let discovery = app_relay_builder()
        .write_policy(CountUncertainSetupRelayListPublications(
            publications.clone(),
        ))
        .build();
    discovery.run().await.unwrap();
    let discovery_url = discovery.url().await.to_string();
    let healthy = app_relay_builder()
        .write_policy(CountUncertainSetupRelayListPublications(
            publications.clone(),
        ))
        .build();
    healthy.run().await.unwrap();
    let healthy_url = healthy.url().await.to_string();
    // W1 reaches EOSE with no inbox declaration. W2 never completes its
    // handshake: W1's absence cannot establish what W2 may hold.
    let unavailable = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unavailable_url = format!("ws://{}", unavailable.local_addr().unwrap());
    let held_outbox = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = unavailable.accept().await {
            held.push(socket);
        }
    });
    let keys = Keys::generate();
    let account_id = keys.public_key().to_hex();
    let publisher = signed_sdk_client(keys.clone());
    publisher
        .publish_event(
            &[endpoint(&discovery_url)],
            &NostrTransportEvent::new_unsigned(
                keys.public_key().to_hex(),
                10002,
                vec![
                    vec!["r".into(), healthy_url.clone(), "write".into()],
                    vec!["r".into(), unavailable_url, "write".into()],
                ],
                String::new(),
                &cgka_traits::SystemWallClock,
            ),
            1,
        )
        .await
        .unwrap();
    assert_eq!(publications.swap(0, Ordering::SeqCst), 1);
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay_and_config(
        dir.path(),
        discovery_url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    ));
    let request = AccountSetupRequest {
        default_relays: vec![endpoint(&healthy_url)],
        bootstrap_relays: vec![endpoint(&discovery_url)],
        inbox_relays: Vec::new(),
        discovery_relays: vec![endpoint(&discovery_url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: false,
        ..AccountSetupRequest::default()
    };
    let result = timeout(Duration::from_secs(40), async {
        if external_signer {
            runtime
                .login_external_signer(
                    keys.public_key().to_hex(),
                    TestExternalAccountSigner { keys },
                    request,
                )
                .await
        } else {
            runtime
                .create_or_import_account(AccountSetupRequest {
                    import_nsec: Some(zeroize::Zeroizing::new(
                        keys.secret_key().to_bech32().unwrap(),
                    )),
                    ..request
                })
                .await
        }
    })
    .await;
    runtime.shutdown().await;
    held_outbox.abort();
    let _ = held_outbox.await;
    assert!(matches!(
        result.expect("partial outbox discovery must remain bounded"),
        Err(AppError::DirectoryLookupIncomplete(account)) if account == account_id
    ));
    assert_eq!(
        publications.load(Ordering::SeqCst),
        0,
        "a healthy-empty outbox must not authorize overwriting an unavailable sibling's metadata"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_import_partial_outbox_failure_does_not_publish_defaults() {
    partial_outbox_failure_does_not_publish_defaults(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_external_signer_partial_outbox_failure_does_not_publish_defaults() {
    partial_outbox_failure_does_not_publish_defaults(true).await;
}

async fn newer_discovery_inbox_survives_older_outbox(external_signer: bool, empty_outbox: bool) {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let publisher_dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(publisher_dir.path());
    let keys = Keys::generate();
    home.import_account("publisher", &keys.secret_key().to_secret_hex())
        .unwrap();
    let (_discovery, discovery_url) = mock_relay().await;
    let (_outbox, outbox_url) = mock_relay().await;
    let (_inbox, inbox_url) = mock_relay().await;
    let created_at = test_unix_now_seconds().saturating_sub(60);
    publish_nostr_event_at(
        &home,
        "publisher",
        &discovery_url,
        10050,
        vec![vec!["relay".into(), inbox_url.clone()]],
        String::new(),
        created_at,
    )
    .await;
    publish_nostr_event_at(
        &home,
        "publisher",
        &discovery_url,
        10002,
        vec![vec!["r".into(), outbox_url.clone(), "write".into()]],
        String::new(),
        created_at,
    )
    .await;
    publish_nostr_event_at(
        &home,
        "publisher",
        &outbox_url,
        10050,
        if empty_outbox {
            Vec::new()
        } else {
            vec![vec!["relay".into(), outbox_url.clone()]]
        },
        String::new(),
        created_at.saturating_sub(60),
    )
    .await;

    let app_dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay_and_config(
        app_dir.path(),
        discovery_url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    let request = AccountSetupRequest {
        default_relays: vec![endpoint(&discovery_url)],
        bootstrap_relays: vec![endpoint(&discovery_url)],
        inbox_relays: Vec::new(),
        discovery_relays: vec![endpoint(&discovery_url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: false,
        ..AccountSetupRequest::default()
    };
    let result = if external_signer {
        runtime
            .login_external_signer(
                keys.public_key().to_hex(),
                TestExternalAccountSigner { keys },
                request,
            )
            .await
    } else {
        runtime
            .create_or_import_account(AccountSetupRequest {
                import_nsec: Some(zeroize::Zeroizing::new(
                    keys.secret_key().to_bech32().unwrap(),
                )),
                ..request
            })
            .await
    };
    runtime.shutdown().await;
    let result = result.expect("existing account setup must resolve its advertised inbox");
    assert_eq!(result.relay_lists.nip65.relays, vec![outbox_url]);
    assert_eq!(
        result.relay_lists.inbox.relays,
        vec![inbox_url],
        "an older outbox record, including explicit empty, must not replace the newer discovery inbox"
    );
    assert_eq!(
        result.relay_lists.inbox.created_at, created_at,
        "login must preserve the existing inbox advertisement timestamp"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_import_newer_discovery_inbox_survives_older_outbox() {
    newer_discovery_inbox_survives_older_outbox(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_import_newer_discovery_inbox_survives_older_empty_outbox() {
    newer_discovery_inbox_survives_older_outbox(false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_external_signer_newer_discovery_inbox_survives_older_outbox() {
    newer_discovery_inbox_survives_older_outbox(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_external_signer_newer_discovery_inbox_survives_older_empty_outbox() {
    newer_discovery_inbox_survives_older_outbox(true, true).await;
}

async fn explicit_empty_outbox_metadata_never_publishes_defaults(external_signer: bool) {
    use nostr::prelude::ToBech32;

    // A read-only NIP-65 declaration also must not be rewritten write-enabled.
    for (empty_kind, read_only) in [(10002, false), (10050, false), (10002, true)] {
        let dir = tempfile::tempdir().unwrap();
        let publications = Arc::new(AtomicUsize::new(0));
        let relay = app_relay_builder()
            .write_policy(CountUncertainSetupRelayListPublications(
                publications.clone(),
            ))
            .build();
        relay.run().await.unwrap();
        let url = relay.url().await.to_string();
        let keys = Keys::generate();
        let publisher = signed_sdk_client(keys.clone());
        for kind in [10002, 10050] {
            let tags = if kind == 10002 && read_only {
                vec![vec!["r".into(), url.clone(), "read".into()]]
            } else if kind == empty_kind {
                Vec::new()
            } else if kind == 10002 {
                vec![vec!["r".into(), url.clone(), "write".into()]]
            } else {
                vec![vec!["relay".into(), url.clone()]]
            };
            publisher
                .publish_event(
                    &[endpoint(&url)],
                    &NostrTransportEvent::new_unsigned(
                        keys.public_key().to_hex(),
                        kind,
                        tags,
                        String::new(),
                        &cgka_traits::SystemWallClock,
                    ),
                    1,
                )
                .await
                .unwrap();
        }
        assert_eq!(publications.swap(0, Ordering::SeqCst), 2);
        let runtime = MarmotAppRuntime::new(MarmotApp::with_relay_and_config(
            dir.path(),
            url.clone(),
            MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        ));
        let request = AccountSetupRequest {
            default_relays: vec![endpoint(&url)],
            bootstrap_relays: vec![endpoint(&url)],
            inbox_relays: Vec::new(),
            discovery_relays: vec![endpoint(&url)],
            publish_missing_relay_lists: true,
            publish_initial_key_package: false,
            ..AccountSetupRequest::default()
        };
        let result = timeout(Duration::from_secs(30), async {
            if external_signer {
                runtime
                    .login_external_signer(
                        keys.public_key().to_hex(),
                        TestExternalAccountSigner { keys },
                        request,
                    )
                    .await
            } else {
                runtime
                    .create_or_import_account(AccountSetupRequest {
                        import_nsec: Some(zeroize::Zeroizing::new(
                            keys.secret_key().to_bech32().unwrap(),
                        )),
                        ..request
                    })
                    .await
            }
        })
        .await
        .expect("explicit-empty setup must remain bounded");
        runtime.shutdown().await;
        assert!(
            matches!(result, Err(AppError::MissingRelayLists(_))),
            "an intentionally empty relay list cannot become network-ready using app defaults"
        );
        assert_eq!(
            publications.load(Ordering::SeqCst),
            0,
            "login must not replace a signed empty kind {empty_kind} list"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_import_preserves_explicit_empty_metadata() {
    explicit_empty_outbox_metadata_never_publishes_defaults(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_external_signer_preserves_explicit_empty_metadata() {
    explicit_empty_outbox_metadata_never_publishes_defaults(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_acceptance_closed_multi_author_queries_fall_back_per_member() {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let discovery_policy = RejectMultiAuthorQueries::default();
    let discovery = app_relay_builder()
        .query_policy(discovery_policy.clone())
        .build();
    discovery.run().await.unwrap();
    let discovery_url = discovery.url().await.to_string();
    let query_policy = RejectMultiAuthorQueries::default();
    let outbox = app_relay_builder()
        .query_policy(query_policy.clone())
        .build();
    outbox.run().await.unwrap();
    let outbox_url = outbox.url().await.to_string();

    let mut member_dirs = Vec::new();
    let mut member_ids = Vec::new();
    for _ in 0..2 {
        let member_dir = tempfile::tempdir().unwrap();
        let keys = Keys::generate();
        let runtime = MarmotAppRuntime::new(MarmotApp::with_relay_and_config(
            member_dir.path(),
            outbox_url.clone(),
            MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        ));
        let setup = runtime
            .create_or_import_account(AccountSetupRequest {
                import_nsec: Some(zeroize::Zeroizing::new(
                    keys.secret_key().to_bech32().unwrap(),
                )),
                default_relays: vec![endpoint(&outbox_url)],
                bootstrap_relays: vec![endpoint(&outbox_url)],
                inbox_relays: Vec::new(),
                discovery_relays: vec![endpoint(&outbox_url)],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..AccountSetupRequest::default()
            })
            .await
            .expect("member setup must publish relay metadata and a KeyPackage");
        runtime.shutdown().await;

        signed_sdk_client(keys.clone())
            .publish_event(
                &[endpoint(&discovery_url)],
                &NostrTransportEvent::new_unsigned(
                    keys.public_key().to_hex(),
                    KIND_NIP65_RELAY_LIST,
                    vec![vec!["r".into(), outbox_url.clone(), "write".into()]],
                    String::new(),
                    &cgka_traits::SystemWallClock,
                ),
                1,
            )
            .await
            .unwrap();
        member_ids.push(setup.account.account_id_hex);
        member_dirs.push(member_dir);
    }

    let reader_dir = tempfile::tempdir().unwrap();
    discovery_policy.accepted.store(0, Ordering::SeqCst);
    discovery_policy.rejected.store(0, Ordering::SeqCst);
    query_policy.accepted.store(0, Ordering::SeqCst);
    query_policy.rejected.store(0, Ordering::SeqCst);
    let reader = MarmotApp::with_relay_and_config(
        reader_dir.path(),
        discovery_url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let member_refs = member_ids.iter().map(String::as_str).collect::<Vec<_>>();
    let summary = reader
        .directory()
        .prewarm_group_member_key_packages(&member_refs)
        .await
        .expect("CLOSED multi-author batches must fall back to routable single-author reads");

    assert_eq!(summary.network_resolved_members, 2);
    assert_eq!(discovery_policy.rejected.load(Ordering::SeqCst), 1);
    assert_eq!(discovery_policy.accepted.load(Ordering::SeqCst), 4);
    assert!(
        query_policy.rejected.load(Ordering::SeqCst) >= 2,
        "the real relay must reject both a relay-list and KeyPackage multi-author query"
    );
    assert!(
        query_policy.accepted.load(Ordering::SeqCst) >= 6,
        "the resolver must issue accepted single-author fallbacks for both members"
    );
}

// Interactive onboarding must be tested against real EOSE and publication
// acknowledgements, not only directory-cache fixtures.
async fn onboarding_fixture() -> (
    tempfile::TempDir,
    TestRelay,
    MarmotApp,
    MarmotAppRuntime,
    Keys,
    String,
    String,
) {
    use nostr::prelude::ToBech32;
    let directory = tempfile::tempdir().unwrap();
    let (relay, app, url) = mock_app(&directory).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let keys = Keys::generate();
    let id = keys.public_key().to_hex();
    let snapshot = runtime
        .account_setup()
        .begin_onboarding(
            zeroize::Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            marmot_app::OnboardingOptions {
                default_relays: vec![url.clone()],
                inbox_relays: Vec::new(),
                discovery_relays: vec![url.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!snapshot.ready);
    (directory, relay, app, runtime, keys, id, url)
}
async fn seed_onboarding_records(home: &AccountHome, id: &str, url: &str) {
    let at = NostrTimestamp::now().as_secs() - 10;
    publish_nostr_event_at(
        home,
        id,
        url,
        0,
        vec![],
        "{\"name\":\"Alice\",\"custom\":{\"keep\":true}}".into(),
        at,
    )
    .await;
    publish_nostr_event_at(
        home,
        id,
        url,
        3,
        vec![],
        "legacy relay preferences".into(),
        at,
    )
    .await;
    publish_account_relay_lists_at(home, id, url, url, at).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_identity_only_is_durable_gated_and_never_publishes() {
    let (directory, _relay, app, runtime, _keys, id, url) = onboarding_fixture().await;
    runtime.reconcile_accounts().await.unwrap();
    assert!(
        !runtime
            .accounts()
            .managed_accounts()
            .unwrap()
            .iter()
            .find(|a| a.account_id_hex == id)
            .unwrap()
            .running
    );
    assert!(
        app.directory()
            .fetch_current_account_relay_list_status_for_account_id(&id, vec![endpoint(&url)], None)
            .await
            .unwrap()
            .is_none()
    );
    let mut subscription = runtime.account_setup().subscribe_onboarding(&id).unwrap();
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        snapshot.steps[0].status,
        marmot_app::OnboardingStatus::NeedsInput
    );
    assert_eq!(
        snapshot.steps[0].findings[0].issue,
        marmot_app::OnboardingIssue::Missing
    );
    assert!(subscription.recv().await.unwrap().revision > subscription.snapshot.revision);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = AccountHome::open(directory.path())
            .account_dir(&id)
            .join("onboarding.json");
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    runtime.shutdown_and_close().await.unwrap();
    let reopened = MarmotAppRuntime::new(MarmotApp::with_relay(directory.path(), url));
    assert_eq!(
        reopened.account_setup().onboarding_snapshot(&id).unwrap(),
        Some(snapshot)
    );
    reopened.reconcile_accounts().await.unwrap();
    assert!(!reopened.accounts().managed_accounts().unwrap()[0].running);
    reopened.shutdown_and_close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_valid_account_completes_all_checks_and_publishes_key_package() {
    let (directory, _relay, _app, runtime, _keys, id, url) = onboarding_fixture().await;
    seed_onboarding_records(&AccountHome::open(directory.path()), &id, &url).await;
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    let snapshot = acknowledge_single_device_notice(&runtime, snapshot).await;
    assert!(snapshot.ready, "{snapshot:?}");
    assert!(
        snapshot
            .steps
            .iter()
            .all(|s| s.status == marmot_app::OnboardingStatus::Passed)
    );
    assert_eq!(
        runtime.account_setup_readiness(&id).unwrap(),
        marmot_app::AccountSetupReadiness::NetworkReady
    );
    assert!(
        AccountHome::open(directory.path())
            .account_setup_state(&id)
            .unwrap()
            .is_none()
    );
    let inventory = runtime
        .accounts()
        .account_key_packages(&id, vec![endpoint(&url)])
        .await
        .unwrap();
    let wire = relay_events_of(&url, &id, Kind::Custom(KIND_MARMOT_KEY_PACKAGE as u16)).await;
    assert!(inventory.iter().any(|kp| {
        kp.relay
            && wire
                .iter()
                .any(|e| e.id.to_hex() == kp.key_package_event_id)
    }));
    runtime.shutdown_and_close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_relay_repair_requires_approval_and_preserves_unrelated_tags() {
    use marmot_app::OnboardingStep;
    let (directory, _relay, _app, runtime, _keys, id, url) = onboarding_fixture().await;
    seed_onboarding_records(&AccountHome::open(directory.path()), &id, &url).await;
    let tags = vec![
        vec!["r".into(), "not a relay".into()],
        vec!["client".into(), "preserve-me".into()],
    ];
    publish_nostr_event_at(
        &AccountHome::open(directory.path()),
        &id,
        &url,
        10002,
        tags.clone(),
        "preserve content".into(),
        NostrTimestamp::now().as_secs() - 5,
    )
    .await;
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        snapshot.steps[2].status,
        marmot_app::OnboardingStatus::NeedsInput
    );
    assert!(!snapshot.ready);
    let proposal = runtime
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    assert!(matches!(
        runtime
            .account_setup()
            .approve_onboarding_repair(&id, proposal.revision - 1)
            .await,
        Err(AppError::OnboardingActionUnavailable)
    ));
    let before = relay_events_of(&url, &id, Kind::RelayList).await;
    assert_eq!(before.len(), 1);
    assert_eq!(event_tags(&before[0]), tags);
    let snapshot = runtime
        .account_setup()
        .approve_onboarding_repair(&id, proposal.revision)
        .await
        .unwrap();
    let snapshot = acknowledge_single_device_notice(&runtime, snapshot).await;
    assert!(snapshot.ready, "{snapshot:?}");
    let events = relay_events_of(&url, &id, Kind::RelayList).await;
    let event = events.first().unwrap();
    assert_ne!(event.id, before[0].id);
    assert!(
        event
            .tags
            .iter()
            .any(|tag| tag.as_slice() == ["r", url.as_str()])
    );
    assert_eq!(event.content, "preserve content");
    assert!(
        event
            .tags
            .iter()
            .any(|tag| tag.as_slice() == ["r", "not a relay"])
    );
    assert!(
        event
            .tags
            .iter()
            .any(|tag| tag.as_slice() == ["client", "preserve-me"])
    );
    runtime.shutdown_and_close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_stale_repair_detects_a_new_remote_record() {
    use marmot_app::OnboardingStep;
    let (directory, _relay, _app, runtime, _keys, id, url) = onboarding_fixture().await;
    seed_onboarding_records(&AccountHome::open(directory.path()), &id, &url).await;
    publish_nostr_event_at(
        &AccountHome::open(directory.path()),
        &id,
        &url,
        10002,
        vec![],
        String::new(),
        NostrTimestamp::now().as_secs() - 5,
    )
    .await;
    runtime.account_setup().run_onboarding(&id).await.unwrap();
    let proposal = runtime
        .account_setup()
        .propose_onboarding_relays(&id, OnboardingStep::Relays, None)
        .await
        .unwrap();
    publish_account_relay_lists_at(
        &AccountHome::open(directory.path()),
        &id,
        &url,
        &url,
        NostrTimestamp::now().as_secs(),
    )
    .await;
    let snapshot = runtime
        .account_setup()
        .approve_onboarding_repair(&id, proposal.revision)
        .await
        .unwrap();
    assert!(!snapshot.ready);
    assert!(snapshot.proposal.is_none());
    assert_eq!(
        snapshot.steps[2].findings[0].issue,
        marmot_app::OnboardingIssue::RecordChanged
    );
    let snapshot = runtime
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::Relays)
        .await
        .unwrap();
    assert!(
        acknowledge_single_device_notice(&runtime, snapshot)
            .await
            .ready
    );
    runtime.shutdown_and_close().await.unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_external_signer_uses_the_same_gate_and_workflow() {
    let (directory, _relay, _app, runtime, keys, id, url) = onboarding_fixture().await;
    seed_onboarding_records(&AccountHome::open(directory.path()), &id, &url).await;
    runtime.shutdown_and_close().await.unwrap();
    let external_directory = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(
        external_directory.path(),
        url.clone(),
    ));
    let snapshot = runtime
        .account_setup()
        .begin_external_signer_onboarding(
            id.clone(),
            TestExternalAccountSigner { keys: keys.clone() },
            marmot_app::OnboardingOptions {
                default_relays: vec![url.clone()],
                inbox_relays: Vec::new(),
                discovery_relays: vec![url.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!snapshot.ready);
    assert!(!runtime.accounts().managed_accounts().unwrap()[0].running);
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    let snapshot = acknowledge_single_device_notice(&runtime, snapshot).await;
    assert!(snapshot.ready, "{snapshot:?}");
    runtime
        .sign_out(
            &id,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();
    let reentered = runtime
        .account_setup()
        .begin_external_signer_onboarding(
            id.clone(),
            TestExternalAccountSigner { keys },
            marmot_app::OnboardingOptions {
                default_relays: vec![url.clone()],
                inbox_relays: Vec::new(),
                discovery_relays: vec![url],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!reentered.ready);
    assert!(reentered.single_device_notice.is_none());
    assert!(!runtime.accounts().managed_accounts().unwrap()[0].running);
    runtime.shutdown_and_close().await.unwrap();
    drop(directory);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_cancellation_retains_external_signer_for_explicit_sign_in() {
    let (directory, _relay, _app, first, keys, id, url) = onboarding_fixture().await;
    seed_onboarding_records(&AccountHome::open(directory.path()), &id, &url).await;
    first.shutdown_and_close().await.unwrap();
    let external_directory = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(
        external_directory.path(),
        url.clone(),
    ));
    runtime
        .account_setup()
        .begin_external_signer_onboarding(
            id.clone(),
            TestExternalAccountSigner { keys },
            marmot_app::OnboardingOptions {
                default_relays: vec![url.clone()],
                inbox_relays: Vec::new(),
                discovery_relays: vec![url],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert!(!snapshot.ready);
    assert_eq!(
        snapshot.steps[4].status,
        marmot_app::OnboardingStatus::NeedsInput
    );

    runtime
        .account_setup()
        .cancel_onboarding(&id)
        .await
        .unwrap();
    assert!(
        runtime
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .is_none()
    );
    assert!(!runtime.accounts().managed_accounts().unwrap()[0].running);

    // The host has already attached this signer. An explicit sign-in after
    // reversible cancellation must be able to use it without registration.
    assert!(runtime.sign_in_account(&id).await.unwrap().running);
    assert!(runtime.publish_key_package(&id).await.unwrap() > 0);
    runtime.shutdown_and_close().await.unwrap();
}

#[derive(Debug)]
struct OnboardingPaymentRequired;
impl QueryPolicy for OnboardingPaymentRequired {
    fn admit_query<'a>(
        &'a self,
        _: &'a mut Filter,
        _: &'a SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        Box::pin(async {
            QueryPolicyResult::reject(
                MachineReadablePrefix::Error,
                "payment-required: subscription needed",
            )
        })
    }
}
// Some relays wrap payment-required in an `error: ` response (mdk#3439).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_payment_required_query_is_not_a_missing_record() {
    use nostr::prelude::ToBech32;
    let dir = tempfile::tempdir().unwrap();
    let relay = app_relay_builder()
        .query_policy(OnboardingPaymentRequired)
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(dir.path(), url.clone()));
    let keys = Keys::generate();
    let snapshot = runtime
        .account_setup()
        .begin_onboarding(
            zeroize::Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            marmot_app::OnboardingOptions {
                default_relays: vec![url.clone()],
                inbox_relays: Vec::new(),
                discovery_relays: vec![url],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let result = runtime
        .account_setup()
        .run_onboarding(&snapshot.account_id_hex)
        .await
        .unwrap();
    assert_eq!(
        result.steps[0].status,
        marmot_app::OnboardingStatus::RetryableFailure
    );
    assert_eq!(
        result.steps[0].findings[0].issue,
        marmot_app::OnboardingIssue::PaymentRequired
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_key_package_rejection_retains_identity_until_confirmed_retry() {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let directory = tempfile::tempdir().unwrap();
    let rejecting = Arc::new(AtomicBool::new(true));
    let relay = app_relay_builder()
        .write_policy(RejectKeyPackagesWhileArmed(rejecting.clone()))
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let app = MarmotApp::with_relay(directory.path(), url.clone());
    let runtime = MarmotAppRuntime::new(app);
    let keys = Keys::generate();
    let id = keys.public_key().to_hex();
    runtime
        .account_setup()
        .begin_onboarding(
            zeroize::Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            marmot_app::OnboardingOptions {
                default_relays: vec![url.clone()],
                inbox_relays: Vec::new(),
                discovery_relays: vec![url.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    seed_onboarding_records(&AccountHome::open(directory.path()), &id, &url).await;
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    let snapshot = acknowledge_single_device_notice(&runtime, snapshot).await;
    assert!(!snapshot.ready);
    assert_eq!(
        snapshot.steps[5].status,
        marmot_app::OnboardingStatus::RetryableFailure
    );
    assert!(matches!(
        runtime.accounts().publish_key_package(&id).await,
        Err(AppError::OnboardingRequired)
    ));
    assert!(
        AccountHome::open(directory.path())
            .account_setup_state(&id)
            .unwrap()
            .is_some()
    );
    let acknowledged_notice = snapshot.single_device_notice.clone();
    runtime.shutdown_and_close().await.unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(directory.path(), url.clone()));
    let resumed = runtime.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(resumed.single_device_notice, acknowledged_notice);
    assert_eq!(
        resumed.steps[4].status,
        marmot_app::OnboardingStatus::Passed
    );
    rejecting.store(false, Ordering::SeqCst);
    let snapshot = runtime
        .account_setup()
        .retry_onboarding_step(&id, marmot_app::OnboardingStep::KeyPackage)
        .await
        .unwrap();
    assert!(snapshot.ready, "{snapshot:?}");
    runtime.shutdown_and_close().await.unwrap();
}

async fn acknowledge_single_device_notice(
    runtime: &MarmotAppRuntime,
    snapshot: marmot_app::OnboardingSnapshot,
) -> marmot_app::OnboardingSnapshot {
    assert!(!snapshot.ready, "{snapshot:?}");
    assert_eq!(
        snapshot.steps[4].step,
        marmot_app::OnboardingStep::SingleDevice
    );
    assert_eq!(
        snapshot.steps[4].status,
        marmot_app::OnboardingStatus::NeedsInput,
        "{snapshot:?}"
    );
    assert!(
        snapshot.steps[4]
            .actions
            .contains(&marmot_app::OnboardingAction::ContinueAnyway)
    );
    assert!(!runtime.accounts().managed_accounts().unwrap()[0].running);
    assert!(matches!(
        runtime
            .accounts()
            .publish_key_package(&snapshot.account_id_hex)
            .await,
        Err(AppError::OnboardingRequired)
    ));
    runtime
        .account_setup()
        .acknowledge_onboarding_single_device(&snapshot.account_id_hex, snapshot.revision)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_single_device_detects_other_installation_and_retains_notice_across_restart() {
    use marmot_app::{OnboardingDeviceDiscovery, OnboardingOptions, OnboardingStep};
    use nostr::prelude::ToBech32;
    let (first_directory, _relay, first_app, first, keys, id, url) = onboarding_fixture().await;
    seed_onboarding_records(&AccountHome::open(first_directory.path()), &id, &url).await;
    let notice = first.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        notice.single_device_notice.as_ref().unwrap().discovery,
        OnboardingDeviceDiscovery::NoneFound
    );
    // Model an older retained discovery result without sleeping or changing
    // any approval identity, prior prerequisite or publication evidence.
    let home = AccountHome::open(first_directory.path());
    let mut checkpoint: serde_json::Value =
        serde_json::from_slice(&home.account_onboarding(&id).unwrap().unwrap()).unwrap();
    let discovered_at = notice.steps[4].checked_at.unwrap() - 60;
    checkpoint["snapshot"]["steps"][4]["checked_at"] = serde_json::json!(discovered_at);
    home.set_account_onboarding(&id, &serde_json::to_vec(&checkpoint).unwrap())
        .unwrap();
    let retained = first
        .account_setup()
        .onboarding_snapshot(&id)
        .unwrap()
        .unwrap();
    assert_eq!(retained.revision, notice.revision);
    assert_eq!(retained.recovery_epoch, notice.recovery_epoch);
    assert_eq!(retained.steps[4].checked_at, Some(discovered_at));
    let completed = acknowledge_single_device_notice(&first, retained).await;
    assert!(completed.ready);
    assert!(
        completed
            .single_device_notice
            .as_ref()
            .unwrap()
            .acknowledged_at
            .unwrap()
            > discovered_at
    );
    assert_eq!(
        completed.steps[4].checked_at,
        Some(discovered_at),
        "Continue must not refresh the discovery observation time"
    );

    // An older publication under another slot still carries usable material.
    // Its timestamp is not grounds for asserting that installation is inactive.
    let client = NostrSdkClient::builder().build();
    client.add_relay(&url).await.unwrap();
    client.connect().await;
    let events = client
        .fetch_events(nostr_sdk::prelude::ReqTarget::manual(vec![(
            nostr_sdk::prelude::RelayUrl::parse(&url).unwrap(),
            vec![
                nostr::prelude::Filter::new()
                    .author(keys.public_key())
                    .kind(Kind::from(30443)),
            ],
        )]))
        .timeout(Duration::from_secs(3))
        .await
        .unwrap();
    let event = events.first().unwrap();
    let mut tags = event
        .tags
        .iter()
        .map(|t| t.as_slice().to_vec())
        .collect::<Vec<_>>();
    tags.iter_mut().find(|t| t[0] == "d").unwrap()[1] = "older-installation-slot".into();
    let old_publication_time = NostrTimestamp::now().as_secs() - 30 * 24 * 60 * 60;
    publish_nostr_event_at(
        &AccountHome::open(first_directory.path()),
        &id,
        &url,
        30443,
        tags,
        event.content.clone(),
        old_publication_time,
    )
    .await;
    client.shutdown().await;

    // The same private package advertised under a different slot is still ours.
    let own_notice = first
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::SingleDevice)
        .await
        .unwrap();
    assert_eq!(
        own_notice.single_device_notice.as_ref().unwrap().discovery,
        OnboardingDeviceDiscovery::NoneFound
    );
    assert!(
        acknowledge_single_device_notice(&first, own_notice)
            .await
            .ready
    );
    first.publish_new_key_package(&id).await.unwrap();
    let rotated_notice = first
        .account_setup()
        .retry_onboarding_step(&id, OnboardingStep::SingleDevice)
        .await
        .unwrap();
    assert_eq!(
        rotated_notice
            .single_device_notice
            .as_ref()
            .unwrap()
            .discovery,
        OnboardingDeviceDiscovery::NoneFound
    );
    assert!(
        acknowledge_single_device_notice(&first, rotated_notice)
            .await
            .ready
    );

    let second_directory = tempfile::tempdir().unwrap();
    let make_second =
        || MarmotAppRuntime::new(MarmotApp::with_relay(second_directory.path(), url.clone()));
    let second = make_second();
    second
        .account_setup()
        .begin_onboarding(
            zeroize::Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                default_relays: vec![url.clone()],
                inbox_relays: Vec::new(),
                discovery_relays: vec![url.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let snapshot = second.account_setup().run_onboarding(&id).await.unwrap();
    let notice = snapshot.single_device_notice.as_ref().unwrap();
    assert_eq!(
        notice.discovery,
        OnboardingDeviceDiscovery::OtherInstallationPossible
    );
    assert!(
        notice
            .other_packages
            .iter()
            .any(|p| p.published_at == old_publication_time)
    );
    assert!(notice.acknowledged_at.is_none());
    assert!(matches!(
        second.durably_owned_key_packages(&id).await,
        Err(AppError::OnboardingRequired)
    ));
    // The first device's `0x0001` and `0x0020` slots (#3973), and the older
    // installation's.
    assert_eq!(
        first_app
            .account_key_package_records(&id, vec![endpoint(&url)], Vec::new())
            .await
            .unwrap()
            .len(),
        3
    );
    // Cancel means the host leaves this pause; simply resuming cannot publish.
    let resumed = second.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(resumed.single_device_notice, snapshot.single_device_notice);
    assert_eq!(resumed.steps, snapshot.steps);
    let snapshot = resumed;
    second.shutdown_and_close().await.unwrap();
    let second = make_second();
    assert_eq!(
        second
            .account_setup()
            .onboarding_snapshot(&id)
            .unwrap()
            .unwrap(),
        snapshot
    );
    assert!(matches!(
        second
            .account_setup()
            .acknowledge_onboarding_single_device(&id, snapshot.revision - 1)
            .await,
        Err(AppError::OnboardingActionUnavailable)
    ));
    let completed = acknowledge_single_device_notice(&second, snapshot).await;
    assert!(completed.ready);
    assert!(
        completed
            .single_device_notice
            .as_ref()
            .unwrap()
            .acknowledged_at
            .is_some()
    );
    second.shutdown_and_close().await.unwrap();
    let second = make_second();
    assert_eq!(
        second.account_setup().run_onboarding(&id).await.unwrap(),
        completed
    );
    // Continue never deletes the other installation's slots.
    let packages = first_app
        .account_key_package_records(&id, vec![endpoint(&url)], Vec::new())
        .await
        .unwrap();
    assert!(
        packages
            .iter()
            .any(|p| p.key_package_id == "older-installation-slot")
    );
    assert!(
        packages
            .iter()
            .map(|p| &p.key_package_id)
            .collect::<std::collections::HashSet<_>>()
            .len()
            >= 3
    );
    second
        .sign_out(
            &id,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();
    let next_sign_in = second
        .account_setup()
        .begin_onboarding(
            zeroize::Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            OnboardingOptions {
                default_relays: vec![url.clone()],
                inbox_relays: Vec::new(),
                discovery_relays: vec![url.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!next_sign_in.ready);
    assert!(next_sign_in.single_device_notice.is_none());
    let next_notice = second.account_setup().run_onboarding(&id).await.unwrap();
    assert_eq!(
        next_notice.steps[4].status,
        marmot_app::OnboardingStatus::NeedsInput
    );
    assert!(
        next_notice
            .single_device_notice
            .unwrap()
            .acknowledged_at
            .is_none()
    );
    second.shutdown_and_close().await.unwrap();
    first.shutdown_and_close().await.unwrap();
}

#[derive(Debug)]
struct OnboardingKeyPackageQueriesRestricted;
impl QueryPolicy for OnboardingKeyPackageQueriesRestricted {
    fn admit_query<'a>(
        &'a self,
        filter: &'a mut Filter,
        _: &'a SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        Box::pin(async move {
            if filter
                .kinds
                .as_ref()
                .is_some_and(|kinds| kinds.contains(&Kind::from(30443)))
            {
                QueryPolicyResult::reject(MachineReadablePrefix::Error, "restricted")
            } else {
                QueryPolicyResult::Accept
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_single_device_unknown_discovery_still_offers_explicit_continue() {
    use nostr::prelude::ToBech32;

    storage_sqlite::relax_storage_for_test_process();
    let directory = tempfile::tempdir().unwrap();
    let relay = app_relay_builder()
        .query_policy(OnboardingKeyPackageQueriesRestricted)
        .build();
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(directory.path(), url.clone()));
    let keys = Keys::generate();
    let id = keys.public_key().to_hex();
    runtime
        .account_setup()
        .begin_onboarding(
            zeroize::Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
            marmot_app::OnboardingOptions {
                default_relays: vec![url.clone()],
                inbox_relays: Vec::new(),
                discovery_relays: vec![url.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    seed_onboarding_records(&AccountHome::open(directory.path()), &id, &url).await;
    let snapshot = runtime.account_setup().run_onboarding(&id).await.unwrap();
    let notice = snapshot.single_device_notice.as_ref().unwrap();
    assert_eq!(
        notice.discovery,
        marmot_app::OnboardingDeviceDiscovery::Unknown
    );
    assert!(!notice.discovery_complete);
    assert!(
        snapshot.steps[4]
            .findings
            .iter()
            .any(|f| f.issue == marmot_app::OnboardingIssue::AccessRestricted)
    );
    assert!(
        acknowledge_single_device_notice(&runtime, snapshot)
            .await
            .ready
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_contains_corruption_and_preserves_legacy_account_and_cancel_exit() {
    use nostr::prelude::ToBech32;
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);
    let keys = Keys::generate();
    let secret = keys.secret_key().to_bech32().unwrap();
    let request = || AccountSetupRequest {
        import_nsec: Some(zeroize::Zeroizing::new(secret.clone())),
        default_relays: vec![endpoint(&url)],
        bootstrap_relays: vec![endpoint(&url)],
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let old = runtime
        .create_or_import_account(request())
        .await
        .unwrap()
        .account;
    let options = || marmot_app::OnboardingOptions {
        default_relays: vec![url.clone()],
        inbox_relays: Vec::new(),
        discovery_relays: vec![url.clone()],
        ..Default::default()
    };
    assert!(
        runtime
            .account_setup()
            .begin_onboarding(zeroize::Zeroizing::new(secret.clone()), options())
            .await
            .is_err()
    );
    assert!(
        runtime
            .account_setup()
            .onboarding_snapshot(&old.label)
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .accounts()
            .managed_accounts()
            .unwrap()
            .iter()
            .any(|a| a.account_id_hex == old.account_id_hex && a.running)
    );
    let bad = runtime
        .account_setup()
        .begin_onboarding(
            zeroize::Zeroizing::new(Keys::generate().secret_key().to_bech32().unwrap()),
            options(),
        )
        .await
        .unwrap();
    AccountHome::open(dir.path())
        .set_account_onboarding(&bad.account_id_hex, b"{")
        .unwrap();
    runtime.reconcile_accounts().await.unwrap();
    let managed = runtime.accounts().managed_accounts().unwrap();
    assert!(
        managed
            .iter()
            .any(|a| a.account_id_hex == old.account_id_hex && a.running)
    );
    assert!(
        managed
            .iter()
            .any(|a| a.account_id_hex == bad.account_id_hex && !a.running)
    );
    assert!(runtime.publish_key_package(&old.label).await.unwrap() > 0);
    runtime
        .sign_out(
            &old.label,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();
    runtime
        .account_setup()
        .begin_onboarding(zeroize::Zeroizing::new(secret.clone()), options())
        .await
        .unwrap();
    runtime
        .account_setup()
        .cancel_onboarding(&old.label)
        .await
        .unwrap();
    assert!(
        runtime
            .account_setup()
            .onboarding_snapshot(&old.label)
            .unwrap()
            .is_none()
    );
    assert!(
        AccountHome::open(dir.path())
            .account(&old.label)
            .unwrap()
            .signed_out
    );
    assert!(
        runtime
            .create_or_import_account(request())
            .await
            .unwrap()
            .key_package_bytes
            .is_some()
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onboarding_cancelled_new_identity_can_resume_through_legacy_login() {
    use nostr::prelude::ToBech32;
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app);
    let secret = Keys::generate().secret_key().to_bech32().unwrap();
    let snapshot = runtime
        .account_setup()
        .begin_onboarding(
            zeroize::Zeroizing::new(secret.clone()),
            marmot_app::OnboardingOptions {
                default_relays: vec![url.clone()],
                inbox_relays: Vec::new(),
                discovery_relays: vec![url.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    runtime
        .account_setup()
        .cancel_onboarding(&snapshot.account_id_hex)
        .await
        .unwrap();
    let outcome = runtime
        .create_or_import_account(AccountSetupRequest {
            import_nsec: Some(zeroize::Zeroizing::new(secret)),
            default_relays: vec![endpoint(&url)],
            bootstrap_relays: vec![endpoint(&url)],
            publish_missing_relay_lists: true,
            publish_initial_key_package: true,
            ..AccountSetupRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(outcome.account.account_id_hex, snapshot.account_id_hex);
    assert!(outcome.key_package_bytes.is_some());
    assert_eq!(
        runtime
            .account_setup_readiness(&outcome.account.label)
            .unwrap(),
        marmot_app::AccountSetupReadiness::NetworkReady
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// Two admins commit different profile fields at the same instant. The loser's
/// runtime already told its caller the edit saved, so once convergence parks
/// that commit the intent must be re-issued against the canonical state and
/// every member must end up with both fields; the runtime announces the
/// re-issue as a `GroupChangeSuperseded` event (mdk#1734).
async fn race_two_admin_profile_edits(
    alice_edit: (Option<&str>, Option<&str>),
    bob_edit: (Option<&str>, Option<&str>),
) -> (
    RaceFixture,
    MarmotAppRuntime,
    MarmotApp,
    tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    GroupId,
    Vec<(String, String)>,
) {
    // Both returned to the caller: dropping the account home mid-test makes
    // every later account-home read fail with `account_home_unknown_account`,
    // and dropping the relay handle stops the relay the loser still needs.
    let dir = tempfile::tempdir().unwrap();
    let (relay, gate, app, url) = blocking_app(&dir, Kind::MlsGroupMessage).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let carol = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let alice_id = alice.account.account_id_hex.clone();
    let bob_id = bob.account.account_id_hex.clone();
    let carol_id = carol.account.account_id_hex.clone();
    let mut events = runtime.subscribe();
    let group_id = create_runtime_group(
        &runtime,
        &alice_id,
        "before",
        &[bob_id.clone(), carol_id.clone()],
    )
    .await;
    // Both invitees join concurrently, in either order: waiting for one at a
    // time would consume and drop the other's `GroupJoined`.
    let mut awaiting_join: std::collections::HashSet<String> =
        [bob_id.clone(), carol_id.clone()].into_iter().collect();
    while !awaiting_join.is_empty() {
        let joined_event = wait_for_event_within(&mut events, Duration::from_secs(20), |event| {
            matches!(
                event,
                MarmotAppEvent::GroupJoined { account_id_hex, group_id: joined, .. }
                    if awaiting_join.contains(account_id_hex) && joined == &group_id
            )
        })
        .await;
        if let MarmotAppEvent::GroupJoined { account_id_hex, .. } = joined_event {
            awaiting_join.remove(&account_id_hex);
        }
    }
    for member in [&bob_id, &carol_id] {
        accept_group_invite_retrying_busy(&runtime, member, &group_id)
            .await
            .unwrap();
    }
    runtime
        .promote_admin(&alice_id, &group_id, &bob_id)
        .await
        .unwrap();
    // Let the promotion settle everywhere before racing, so both commits fork
    // from the same epoch.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let mut epochs = Vec::new();
        for id in [&alice_id, &bob_id, &carol_id] {
            epochs.push(runtime.group_mls_state(id, &group_id).await.unwrap().epoch);
        }
        if epochs.iter().all(|epoch| *epoch == epochs[0]) && epochs[0] >= 2 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "members did not settle after the admin promotion: {epochs:?}"
        );
        sleep(Duration::from_millis(100)).await;
    }

    // A fresh subscription for the race itself: the settle loop above does not
    // drain events, and a lagged receiver would drop the announcement.
    let events = runtime.subscribe();
    gate.arm(2);
    let (alice_runtime, bob_runtime) = (runtime.clone(), runtime.clone());
    let (alice_gid, bob_gid) = (group_id.clone(), group_id.clone());
    let (alice_for, bob_for) = (alice_id.clone(), bob_id.clone());
    let (alice_name, alice_description) = (
        alice_edit.0.map(str::to_owned),
        alice_edit.1.map(str::to_owned),
    );
    let (bob_name, bob_description) =
        (bob_edit.0.map(str::to_owned), bob_edit.1.map(str::to_owned));
    let alice_edit = tokio::spawn(async move {
        alice_runtime
            .update_group_profile(&alice_for, &alice_gid, alice_name, alice_description)
            .await
    });
    let bob_edit = tokio::spawn(async move {
        bob_runtime
            .update_group_profile(&bob_for, &bob_gid, bob_name, bob_description)
            .await
    });
    timeout(Duration::from_secs(10), gate.wait_for_blocked(2))
        .await
        .expect("both profile edits should overlap at commit publication");
    gate.release();
    alice_edit.await.unwrap().expect("alice's edit is accepted");
    bob_edit.await.unwrap().expect("bob's edit is accepted");

    let labels = vec![
        (alice.account.label.clone(), alice_id),
        (bob.account.label.clone(), bob_id),
        (carol.account.label.clone(), carol_id),
    ];
    (
        RaceFixture {
            _dir: dir,
            _relay: relay,
        },
        runtime,
        app,
        events,
        group_id,
        labels,
    )
}

/// Keeps the account home and the local relay alive for the whole test.
struct RaceFixture {
    _dir: tempfile::TempDir,
    _relay: LocalRelay,
}

async fn wait_for_profile_everywhere(
    app: &MarmotApp,
    labels: &[(String, String)],
    group_id: &GroupId,
    expected: (&str, &str),
) {
    let group_id_hex = hex::encode(group_id.as_slice());
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let profiles = labels
            .iter()
            .map(|(label, _)| {
                let group = app.group(label, &group_id_hex).unwrap().unwrap();
                (group.profile.name, group.profile.description)
            })
            .collect::<Vec<_>>();
        if profiles
            .iter()
            .all(|(name, description)| name == expected.0 && description == expected.1)
        {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "members did not converge on the expected profile {expected:?}; got {profiles:?}"
        );
        sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn superseded_profile_edit_on_a_different_field_is_reissued_and_announced() {
    let (_fixture, runtime, app, mut events, group_id, labels) = race_two_admin_profile_edits(
        (Some("alice renamed it"), None),
        (None, Some("bob described it")),
    )
    .await;
    // Whichever commit lost, its edit touched a field the winner left alone,
    // so the loser announces the re-issue and both fields land on every device.
    wait_for_event_within(&mut events, Duration::from_secs(30), |event| {
        matches!(
            event,
            MarmotAppEvent::GroupChangeSuperseded { group_id: changed, kind, outcome, .. }
                if changed == &group_id
                    && *kind == marmot_app::SupersededIntentKind::GroupProfile
                    && *outcome == marmot_app::SupersededIntentOutcome::Reissued
        )
    })
    .await;
    wait_for_profile_everywhere(
        &app,
        &labels,
        &group_id,
        ("alice renamed it", "bob described it"),
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn superseded_profile_edit_on_the_same_field_is_reported_as_a_conflict() {
    let (_fixture, runtime, app, mut events, group_id, labels) =
        race_two_admin_profile_edits((Some("alice's name"), None), (Some("bob's name"), None))
            .await;
    // The loser learns of the race only when the winning commit reaches it and
    // a convergence pass adjudicates, on real relay timing.
    let conflict = wait_for_event_within(&mut events, Duration::from_secs(30), |event| {
        matches!(
            event,
            MarmotAppEvent::GroupChangeSuperseded { group_id: changed, kind, outcome, .. }
                if changed == &group_id
                    && *kind == marmot_app::SupersededIntentKind::GroupProfile
                    && *outcome == marmot_app::SupersededIntentOutcome::Conflict
        )
    })
    .await;
    // The winner's name stands everywhere; the loser's is dropped, not replayed.
    let group_id_hex = hex::encode(group_id.as_slice());
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let winner_name = loop {
        let names = labels
            .iter()
            .map(|(label, _)| {
                app.group(label, &group_id_hex)
                    .unwrap()
                    .unwrap()
                    .profile
                    .name
            })
            .collect::<Vec<_>>();
        if names.iter().all(|name| name == &names[0]) && names[0] != "before" {
            break names[0].clone();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "members did not converge on one name; got {names:?}"
        );
        sleep(Duration::from_millis(100)).await;
    };
    assert!(
        winner_name == "alice's name" || winner_name == "bob's name",
        "{winner_name}"
    );
    drop(conflict);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_leave_is_committed_by_remaining_runtimes_without_manual_retry() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let carol = create_network_ready_identity(&runtime, relay_setup(&url)).await;
    let alice_id = alice.account.account_id_hex.clone();
    let bob_id = bob.account.account_id_hex.clone();
    let carol_id = carol.account.account_id_hex.clone();
    let mut events = runtime.subscribe();

    let group_id = create_runtime_group(
        &runtime,
        &alice_id,
        "departures without manual retry",
        &[bob_id.clone(), carol_id.clone()],
    )
    .await;
    // Either recipient can join first; do not discard the other recipient's event.
    let mut awaiting = std::collections::HashSet::from([bob_id.clone(), carol_id.clone()]);
    while !awaiting.is_empty() {
        let event = wait_for_event(&mut events, |event| {
            matches!(
                event,
                MarmotAppEvent::GroupJoined { account_id_hex, group_id: joined, .. }
                    if awaiting.contains(account_id_hex) && joined == &group_id
            )
        })
        .await;
        let MarmotAppEvent::GroupJoined { account_id_hex, .. } = event else {
            unreachable!("wait_for_event matched GroupJoined");
        };
        awaiting.remove(&account_id_hex);
        accept_group_invite_retrying_busy(&runtime, &account_id_hex, &group_id)
            .await
            .unwrap();
    }

    let has_members = |members: &[marmot_app::AppGroupMemberRecord], ids: &[&String]| {
        members.len() == ids.len()
            && ids
                .iter()
                .all(|id| members.iter().any(|member| &member.member_id_hex == *id))
    };
    let before = runtime
        .group_mls_state(&alice_id, &group_id)
        .await
        .unwrap()
        .epoch;
    for id in [&alice_id, &carol_id] {
        assert!(has_members(
            &runtime.group_members(id, &group_id).await.unwrap(),
            &[&alice_id, &bob_id, &carol_id]
        ));
        assert_eq!(
            runtime.group_mls_state(id, &group_id).await.unwrap().epoch,
            before
        );
    }
    runtime.leave_group(&bob_id, &group_id).await.unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let alice_members = runtime.group_members(&alice_id, &group_id).await.unwrap();
        let carol_members = runtime.group_members(&carol_id, &group_id).await.unwrap();
        let survivors = [&alice_id, &carol_id];
        if has_members(&alice_members, &survivors) && has_members(&carol_members, &survivors) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the remaining runtimes did not apply bob's leave within 20 seconds \
             (alice sees {} members, carol sees {})",
            alice_members.len(),
            carol_members.len()
        );
        sleep(Duration::from_millis(100)).await;
    }
    let alice_state = runtime.group_mls_state(&alice_id, &group_id).await.unwrap();
    let carol_state = runtime.group_mls_state(&carol_id, &group_id).await.unwrap();
    assert!(alice_state.epoch > before);
    assert_eq!(
        alice_state.epoch, carol_state.epoch,
        "the survivors converge on the epoch that applied the leave"
    );
    runtime.shutdown().await;
}

/// Published policy is account-scoped and follows the identity across independent databases.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_blocks_two_accounts_two_devices_sync_and_restart() {
    // Real relay publication can lose an acknowledgement. Exercise the public
    // explicit-retry contract; success and cross-device observation are still
    // required, and unavailable synchronization is not treated as success.
    async fn edit(runtime: &MarmotAppRuntime, target: &str, blocked: bool) {
        for attempt in 0..3 {
            let result = if blocked {
                runtime.block_user("alice", target).await
            } else {
                runtime.unblock_user("alice", target).await
            };
            match result {
                Ok(()) => return,
                Err(AppError::BlockPublicationUncertain) if attempt < 2 => {
                    sleep(Duration::from_millis(100)).await;
                }
                Err(error) => panic!("block-list operation failed: {error}"),
            }
        }
        unreachable!("last attempt must succeed or fail");
    }
    let first_dir = tempfile::tempdir().unwrap();
    let second_dir = tempfile::tempdir().unwrap();
    let (_relay, first_app, url) = mock_app(&first_dir).await;
    AccountHome::open(first_dir.path())
        .create_account("alice")
        .unwrap();
    let bob = AccountHome::open(first_dir.path())
        .create_account("bob")
        .unwrap();
    let second_app = MarmotApp::with_relay_and_config(
        second_dir.path(),
        url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    AccountHome::open(second_dir.path())
        .import_account(
            "alice",
            &AccountHome::open(first_dir.path())
                .reveal_nsec("alice")
                .unwrap(),
        )
        .unwrap();
    let first = first_app.runtime();
    let second = second_app.runtime();
    first.start().await.unwrap();
    second.start().await.unwrap();
    edit(&first, &bob.account_id_hex, true).await;
    timeout(Duration::from_secs(15), async {
        while !second
            .is_user_blocked("alice", &bob.account_id_hex)
            .unwrap()
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("second device learns private block");
    assert!(first.get_blocked_users("bob").unwrap().is_empty());
    edit(&second, &bob.account_id_hex, false).await;
    timeout(Duration::from_secs(15), async {
        while first.is_user_blocked("alice", &bob.account_id_hex).unwrap() {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("first device learns empty replacement");
    edit(&first, &bob.account_id_hex, true).await;
    second.shutdown().await;
    first.shutdown().await;
    drop(second);
    drop(first);
    drop(second_app);
    let restarted = MarmotApp::with_relay_and_config(
        second_dir.path(),
        url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
    .runtime();
    restarted.start().await.unwrap();
    timeout(Duration::from_secs(15), async {
        while !restarted
            .is_user_blocked("alice", &bob.account_id_hex)
            .unwrap()
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("startup reconciles latest replacement");
    restarted.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_blocks_dm_history_send_gate_and_invite_admission() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = app.runtime();
    let (alice, bob) = create_pair(&runtime, &url).await;
    let alice = alice.account.account_id_hex;
    let bob = bob.account.account_id_hex;
    let group = create_runtime_group(&runtime, &alice, "", std::slice::from_ref(&bob)).await;
    accept_group_invite_retrying_busy(&runtime, &bob, &group)
        .await
        .unwrap();
    let sent = runtime
        .send_message(&bob, &group, b"retained history".to_vec())
        .await
        .unwrap();
    let group_hex = hex::encode(group.as_slice());
    timeout(Duration::from_secs(15), async {
        while runtime
            .timeline_message(&alice, &group_hex, &sent.message_ids[0])
            .unwrap()
            .is_none()
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let pending = create_runtime_group(
        &runtime,
        &bob,
        "retained invitation",
        std::slice::from_ref(&alice),
    )
    .await;
    timeout(Duration::from_secs(5), async {
        while runtime
            .chat_list_row(&alice, &hex::encode(pending.as_slice()))
            .unwrap()
            .is_none()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let mut timeline = runtime
        .subscribe_timeline_messages(
            &alice,
            TimelineMessageQuery {
                group_id_hex: Some(group_hex.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    runtime.block_user(&alice, &bob).await.unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            timeline.recv().await.unwrap();
            if !timeline
                .take_snapshot()
                .messages
                .iter()
                .any(|m| m.message_id_hex == sent.message_ids[0])
            {
                break;
            }
        }
    })
    .await
    .expect("live window removes blocked history");
    assert!(
        runtime
            .chat_list_row(&alice, &hex::encode(pending.as_slice()))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        accept_group_invite_retrying_busy(&runtime, &alice, &pending).await,
        Err(AppError::UserBlocked)
    ));
    let mut events = runtime.subscribe();
    let hidden = runtime
        .send_message(&bob, &group, b"received while blocked".to_vec())
        .await
        .unwrap();
    wait_for_event(&mut events,|e| matches!(e,MarmotAppEvent::MessageReceived(m) if m.account_id_hex==alice && m.message.message_id_hex==hidden.message_ids[0])).await;
    assert!(
        runtime
            .timeline_message(&alice, &group_hex, &hidden.message_ids[0])
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .timeline_message(&alice, &group_hex, &sent.message_ids[0])
            .unwrap()
            .is_none()
    );
    let row = runtime.chat_list_row(&alice, &group_hex).unwrap().unwrap();
    assert!(row.last_message.is_none());
    assert!(matches!(
        runtime
            .send_message(&alice, &group, b"prohibited".to_vec())
            .await,
        Err(AppError::UserBlocked)
    ));
    assert!(matches!(
        runtime
            .create_group(&alice, "", std::slice::from_ref(&bob), None)
            .await,
        Err(AppError::UserBlocked)
    ));
    // A fresh authenticated gift-wrap uses a random outer key. Its real inviter
    // remains blocked and must never create an invitation or MLS group for Alice.
    let rejected = create_runtime_group(
        &runtime,
        &bob,
        "blocked invitation",
        std::slice::from_ref(&alice),
    )
    .await;
    // The create's Welcome wave runs beside the worker (mdk#3466): wait for
    // it to publish while Alice's block applies.
    timeout(Duration::from_secs(10), runtime.drain_in_flight_work())
        .await
        .expect("the create's Welcome wave settles")
        .unwrap();
    sleep(Duration::from_millis(500)).await;
    assert!(
        runtime
            .chat_list_row(&alice, &hex::encode(rejected.as_slice()))
            .unwrap()
            .is_none()
    );
    let alice_label = runtime.accounts().resolve(&alice).unwrap().label;
    assert!(
        app.group(&alice_label, &hex::encode(rejected.as_slice()))
            .unwrap()
            .is_none(),
        "blocked Welcome must not enter MLS state"
    );
    runtime.unblock_user(&alice, &bob).await.unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            timeline.recv().await.unwrap();
            if timeline
                .take_snapshot()
                .messages
                .iter()
                .any(|m| m.message_id_hex == hidden.message_ids[0])
            {
                break;
            }
        }
    })
    .await
    .expect("unblock refreshes the retained live window");
    assert!(
        runtime
            .chat_list_row(&alice, &hex::encode(pending.as_slice()))
            .unwrap()
            .is_some()
    );
    runtime.accept_group_invite(&alice, &pending).await.unwrap();
    assert!(
        runtime
            .timeline_message(&alice, &group_hex, &sent.message_ids[0])
            .unwrap()
            .is_some()
    );
    runtime
        .send_message(&alice, &group, b"restored composer".to_vec())
        .await
        .unwrap();
    // The dismissed invitation is not replayed when the block is lifted.
    sleep(Duration::from_millis(500)).await;
    assert!(
        runtime
            .chat_list_row(&alice, &hex::encode(rejected.as_slice()))
            .unwrap()
            .is_none()
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_blocks_shared_group_keeps_protocol_and_other_participants_live() {
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = app.runtime();
    let mut accounts = Vec::new();
    for _ in 0..3 {
        accounts.push(
            create_network_ready_identity(&runtime, relay_setup(&url))
                .await
                .account
                .account_id_hex,
        );
    }
    let (alice, bob, carol) = (&accounts[0], &accounts[1], &accounts[2]);
    let group = create_runtime_group(&runtime, alice, "shared group", &accounts[1..]).await;
    accept_group_invite_retrying_busy(&runtime, bob, &group)
        .await
        .unwrap();
    accept_group_invite_retrying_busy(&runtime, carol, &group)
        .await
        .unwrap();
    runtime.block_user(alice, bob).await.unwrap();
    let mut timeline = runtime
        .subscribe_timeline_messages(
            alice,
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group.as_slice())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mut events = runtime.subscribe();
    let hidden = runtime
        .send_message(bob, &group, b"hidden author".to_vec())
        .await
        .unwrap();
    wait_for_event(&mut events,|e|matches!(e,MarmotAppEvent::MessageReceived(m) if &m.account_id_hex==alice && m.message.message_id_hex==hidden.message_ids[0])).await;
    let visible = runtime
        .send_message(carol, &group, b"visible author".to_vec())
        .await
        .unwrap();
    wait_for_event(&mut events,|e|matches!(e,MarmotAppEvent::MessageReceived(m) if &m.account_id_hex==alice && m.message.message_id_hex==visible.message_ids[0])).await;
    timeout(Duration::from_secs(5), async {
        loop {
            let update = timeline.recv().await.unwrap();
            assert!(
                !timeline
                    .take_snapshot()
                    .messages
                    .iter()
                    .any(|m| m.message_id_hex == hidden.message_ids[0])
            );
            if let marmot_app::RuntimeTimelineMessageUpdate::Projection(update) = update
                && update
                    .update
                    .timeline_messages
                    .iter()
                    .any(|m| m.message_id_hex == visible.message_ids[0])
            {
                break;
            }
        }
    })
    .await
    .expect("blocking preserves incremental visible-author updates");
    let group_hex = hex::encode(group.as_slice());
    assert!(
        runtime
            .timeline_message(alice, &group_hex, &hidden.message_ids[0])
            .unwrap()
            .is_none()
    );
    assert!(
        runtime
            .timeline_message(alice, &group_hex, &visible.message_ids[0])
            .unwrap()
            .is_some()
    );
    runtime
        .send_message(alice, &group, b"shared composer remains enabled".to_vec())
        .await
        .unwrap();
    runtime.unblock_user(alice, bob).await.unwrap();
    assert!(
        runtime
            .timeline_message(alice, &group_hex, &hidden.message_ids[0])
            .unwrap()
            .is_some()
    );
    runtime.shutdown().await;
}

/// Private moderation reports are additive: they publish a NIP-59 wrap to the
/// configured reports relay only, and in-group reports behave exactly as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moderation_report_wraps_reach_only_the_reports_relay_and_leave_group_reports_unchanged() {
    use marmot_app::{
        ModerationReportConfig, ModerationReportOrigin, ModerationReportStatus, ReportReason,
    };
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let (_relay, app, url) = mock_app_with(&dir, |config| {
        config.with_deployment(marmot_app::MarmotDeployment {
            moderation_label_namespace: marmot_app::MarmotDeployment::white_noise()
                .moderation_label_namespace,
            ..marmot_app::MarmotDeployment::neutral()
        })
    })
    .await;
    let (_reports_relay, reports_url) = mock_relay().await;
    let moderation = Keys::generate();
    app.set_moderation_report_config(Some(ModerationReportConfig {
        recipient_pubkey: moderation.public_key().to_hex(),
        relays: vec![reports_url.clone()],
    }))
    .unwrap();

    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let group = create_client_group(&mut alice, "review room", &["bob"]).await;
    bob.sync().await.unwrap();
    let sent = bob.send(&group, b"content under review").await.unwrap();
    let target = &sent.message_ids[0];
    alice.sync().await.unwrap();
    let group_hex = hex::encode(group.as_slice());
    let runtime = MarmotAppRuntime::new(app.clone());

    let in_group = alice
        .report_message(&group, target, ReportReason::Spam, "in-group explanation")
        .await
        .unwrap();
    let outcome = runtime
        .submit_moderation_report(
            "alice",
            &bob_id,
            ReportReason::Spam,
            "private explanation",
            ModerationReportOrigin::BlockAndReport,
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, ModerationReportStatus::Published);
    bob.sync().await.unwrap();

    // In-group moderation is untouched by the private report.
    for account in ["alice", "bob"] {
        let page = runtime
            .content_reports(account, &group, Some(target), None, 10)
            .unwrap();
        assert_eq!(page.reports.len(), 1, "{account}");
        assert_eq!(page.reports[0].report_id_hex, in_group.message_ids[0]);
        assert_eq!(page.reports[0].explanation, "in-group explanation");
        assert_eq!(page.reports[0].reporter, alice_id);
        let messages = app
            .timeline_messages_with_query(
                account,
                TimelineMessageQuery {
                    group_id_hex: Some(group_hex.clone()),
                    ..Default::default()
                },
            )
            .unwrap()
            .messages;
        assert_eq!(messages.len(), 1, "{account}");
    }

    let wraps_on = |relay_url: String| {
        let moderation = moderation.public_key();
        async move {
            let client = NostrSdkClient::builder().build();
            client.add_relay(&relay_url).await.unwrap();
            client.connect().await;
            let events = client
                .fetch_events(nostr_sdk::prelude::ReqTarget::manual(vec![(
                    nostr_sdk::prelude::RelayUrl::parse(&relay_url).unwrap(),
                    vec![Filter::new().kind(Kind::GiftWrap).pubkey(moderation)],
                )]))
                .timeout(Duration::from_secs(3))
                .await
                .unwrap();
            client.shutdown().await;
            events.into_iter().collect::<Vec<_>>()
        }
    };
    let wraps = wraps_on(reports_url).await;
    assert_eq!(wraps.len(), 1);
    assert!(
        wraps_on(url).await.is_empty(),
        "never published to the app relay"
    );
    let gift = nostr::nips::nip59::UnwrappedGift::from_gift_wrap(&moderation, &wraps[0]).unwrap();
    assert_eq!(gift.sender.to_hex(), alice_id);
    assert_eq!(gift.rumor.kind, Kind::from(1984));
    assert_eq!(gift.rumor.content, "private explanation");
    assert_eq!(
        gift.rumor
            .tags
            .iter()
            .map(|tag| tag.as_slice().to_vec())
            .collect::<Vec<_>>(),
        vec![
            vec!["p".to_owned(), bob_id.clone(), "spam".to_owned()],
            vec!["L".to_owned(), "chat.whitenoise.report".to_owned()],
            vec![
                "l".to_owned(),
                "report".to_owned(),
                "chat.whitenoise.report".to_owned()
            ],
        ]
    );
    let rumor_json = serde_json::to_string(&gift.rumor).unwrap();
    assert!(!rumor_json.contains(&group_hex));
    assert!(!rumor_json.contains(target.as_str()));
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_reports_and_individual_dismissals_do_not_create_chat_rows() {
    use marmot_app::ReportReason;
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    let (_relay, app, _url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let group = create_client_group(&mut alice, "review room", &["bob"]).await;
    bob.sync().await.unwrap();
    let sent = bob.send(&group, b"content under review").await.unwrap();
    let target = &sent.message_ids[0];
    alice.sync().await.unwrap();
    let group_hex = hex::encode(group.as_slice());
    let runtime = MarmotAppRuntime::new(app.clone());
    let report = bob
        .report_message(&group, target, ReportReason::Spam, "quoted explanation")
        .await
        .unwrap();
    let other = bob
        .report_message(&group, target, ReportReason::Other, "")
        .await
        .unwrap();
    assert_ne!(report.message_ids, other.message_ids);
    alice.sync().await.unwrap();
    let assert_only_target = |account: &str| {
        let messages = app
            .timeline_messages_with_query(
                account,
                TimelineMessageQuery {
                    group_id_hex: Some(group_hex.clone()),
                    ..Default::default()
                },
            )
            .unwrap()
            .messages;
        assert_eq!(messages.len(), 1);
        assert!(messages[0].has_reports);
        assert_eq!(&messages[0].message_id_hex, target);
    };
    for account in ["alice", "bob"] {
        let page = runtime
            .content_reports(account, &group, Some(target), None, 10)
            .unwrap();
        assert_eq!(page.reports.len(), 2);
        assert!(page.reports.iter().all(|r| !r.dismissed));
        assert_only_target(account);
    }
    assert!(
        matches!(bob.dismiss_reports(&group, report.message_ids.clone(), "no authority").await,
        Err(AppError::InvalidAppMessagePayload(reason)) if reason == "group admin authority required")
    );
    let dismissal = alice
        .dismiss_reports(&group, report.message_ids.clone(), "reviewed")
        .await
        .unwrap();
    bob.sync().await.unwrap();
    for account in ["alice", "bob"] {
        assert_only_target(account);
        let page = runtime
            .content_reports(account, &group, Some(target), None, 10)
            .unwrap();
        assert_eq!(page.reports.iter().filter(|r| r.dismissed).count(), 1);
        assert!(
            page.reports
                .iter()
                .find(|r| r.report_id_hex == report.message_ids[0])
                .unwrap()
                .dismissed
        );
        let labels = runtime
            .report_dismissals(account, &group, &report.message_ids[0], None, 10)
            .unwrap();
        assert_eq!(labels.labels.len(), 1);
        assert_eq!(labels.labels[0].event_id_hex, dismissal.message_ids[0]);
        assert_eq!(labels.labels[0].explanation, "reviewed");
    }
    let ordinary = bob.send(&group, b"ordinary author deletion").await.unwrap();
    bob.delete_message(&group, &ordinary.message_ids[0])
        .await
        .unwrap();
    alice.sync().await.unwrap();
    for account in ["alice", "bob"] {
        let row = runtime
            .timeline_message(account, &group_hex, &ordinary.message_ids[0])
            .unwrap()
            .unwrap();
        assert!(row.deleted && row.plaintext.is_empty());
        assert_eq!(row.deletion_source, marmot_app::DeletionSource::Author);
    }
    // Admin removal is independent of reports. An admin's own chat is still
    // retracted as its author, so every client shows the author's deletion.
    let unreported = bob.send(&group, b"unreported").await.unwrap();
    alice.sync().await.unwrap();
    let own = alice.send(&group, b"admin message").await.unwrap();
    bob.sync().await.unwrap();
    assert!(
        bob.delete_message(&group, &own.message_ids[0])
            .await
            .is_err()
    );
    alice.sync().await.unwrap();
    for account in ["alice", "bob"] {
        let row = runtime
            .timeline_message(account, &group_hex, &own.message_ids[0])
            .unwrap()
            .unwrap();
        assert!(!row.deleted);
        assert_eq!(row.deletion_source, marmot_app::DeletionSource::Unknown);
    }
    for (id, kind) in [
        (target, 4891),
        (&unreported.message_ids[0], 4891),
        (&own.message_ids[0], 5),
    ] {
        let removed = alice.delete_message(&group, id).await.unwrap();
        assert_eq!(
            app.message_by_id("alice", &group_hex, &removed.message_ids[0])
                .unwrap()
                .unwrap()
                .kind,
            kind
        );
    }
    bob.sync().await.unwrap();
    for account in ["alice", "bob"] {
        for (id, source) in [
            (target, marmot_app::DeletionSource::Admin),
            (
                &unreported.message_ids[0],
                marmot_app::DeletionSource::Admin,
            ),
            (&own.message_ids[0], marmot_app::DeletionSource::Author),
        ] {
            let message = runtime
                .timeline_message(account, &group_hex, id)
                .unwrap()
                .unwrap();
            assert!(message.deleted && message.plaintext.is_empty());
            assert_eq!(message.deletion_source, source);
        }
        let reports = runtime
            .content_reports(account, &group, Some(target), None, 10)
            .unwrap();
        assert_eq!(reports.reports.len(), 2);
        assert!(
            reports
                .reports
                .iter()
                .any(|r| r.explanation == "quoted explanation")
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_report_indicator_uses_existing_timeline_subscription() {
    use marmot_app::ReportReason;
    let dir = tempfile::tempdir().unwrap();
    let (_relay, app, url) = mock_app(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let (alice, bob) = create_pair(&runtime, &url).await;
    let (group, mut events) = create_joined_group(&runtime, "reports", &alice, &bob).await;
    let a = alice.account.account_id_hex;
    let b = bob.account.account_id_hex;
    accept_group_invite_retrying_busy(&runtime, &b, &group)
        .await
        .unwrap();
    let sent = runtime
        .send_message(&b, &group, b"review this".to_vec())
        .await
        .unwrap();
    let target = &sent.message_ids[0];
    wait_for_event(&mut events,|e|matches!(e,MarmotAppEvent::MessageReceived(m) if m.account_id_hex==a && m.message.message_id_hex==*target)).await;
    let group_hex = hex::encode(group.as_slice());
    let before = runtime.chat_list_row(&a, &group_hex).unwrap().unwrap();
    let mut timeline = runtime
        .subscribe_timeline_messages(
            &a,
            TimelineMessageQuery {
                group_id_hex: Some(group_hex.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!timeline.take_snapshot().messages[0].has_reports);
    let _report = runtime
        .report_message(&b, &group, target, ReportReason::Spam, "")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            timeline.recv().await.unwrap();
            if timeline
                .take_snapshot()
                .messages
                .iter()
                .any(|m| m.message_id_hex == *target && m.has_reports)
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    let after = runtime.chat_list_row(&a, &group_hex).unwrap().unwrap();
    assert_eq!(before.unread_count, after.unread_count);
    assert_eq!(before.activity_sort_at, after.activity_sort_at);
    assert_eq!(before.last_message, after.last_message);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_member_recovers_dismissal_label_after_admin_demotion() {
    use marmot_app::ReportReason;

    storage_sqlite::relax_storage_for_test_process();
    let (_relay, url) = mock_relay().await;
    let dirs = [
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    ];
    let apps: Vec<_> = dirs
        .iter()
        .map(|dir| {
            MarmotApp::with_relay_and_config(
                dir.path(),
                url.clone(),
                MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
            )
        })
        .collect();
    let alice = MarmotAppRuntime::new(apps[0].clone());
    let bob = MarmotAppRuntime::new(apps[1].clone());
    let carol = MarmotAppRuntime::new(apps[2].clone());
    let a = create_network_ready_identity(&alice, relay_setup(&url))
        .await
        .account
        .account_id_hex;
    let b = create_network_ready_identity(&bob, relay_setup(&url))
        .await
        .account
        .account_id_hex;
    let c = create_network_ready_identity(&carol, relay_setup(&url))
        .await
        .account
        .account_id_hex;
    let mut bob_events = bob.subscribe();
    let mut carol_events = carol.subscribe();
    let group = create_runtime_group(&alice, &a, "review room", &[b.clone(), c.clone()]).await;
    wait_for_event(
        &mut bob_events,
        |event| matches!(event,MarmotAppEvent::GroupJoined{group_id,..} if group_id==&group),
    )
    .await;
    wait_for_event(
        &mut carol_events,
        |event| matches!(event,MarmotAppEvent::GroupJoined{group_id,..} if group_id==&group),
    )
    .await;
    accept_group_invite_retrying_busy(&bob, &b, &group)
        .await
        .unwrap();
    accept_group_invite_retrying_busy(&carol, &c, &group)
        .await
        .unwrap();
    carol.shutdown_and_close().await.unwrap();
    drop(carol);
    alice.promote_admin(&a, &group, &b).await.unwrap();
    timeout(Duration::from_secs(30), async {
        loop {
            if bob.group_mls_state(&b, &group).await.unwrap().epoch >= 2 {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let sent = bob
        .send_message(&b, &group, b"reported while carol is offline".to_vec())
        .await
        .unwrap();
    let target = &sent.message_ids[0];
    let report = bob
        .report_message(&b, &group, target, ReportReason::Spam, "")
        .await
        .unwrap();
    bob.dismiss_reports(&b, &group, report.message_ids, "reviewed before demotion")
        .await
        .unwrap();
    timeout(Duration::from_secs(30), async {
        loop {
            if alice
                .content_reports(&a, &group, None, None, 10)
                .unwrap()
                .reports
                .first()
                .is_some_and(|i| i.dismissed)
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    alice.demote_admin(&a, &group, &b).await.unwrap();
    timeout(Duration::from_secs(30), async {
        loop {
            if bob.group_mls_state(&b, &group).await.unwrap().epoch >= 3 {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let reopened_carol_app = MarmotApp::with_relay_and_config(
        dirs[2].path(),
        url.clone(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    let carol = MarmotAppRuntime::new(reopened_carol_app.clone());
    carol.reconcile_accounts().await.unwrap();
    let recovered = timeout(Duration::from_secs(30), async {
        loop {
            if carol
                .content_reports(&c, &group, None, None, 10)
                .unwrap()
                .reports
                .first()
                .is_some_and(|i| i.dismissed)
            {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        recovered.is_ok(),
        "offline state: epoch={:?}, reports={:?}, records={:?}",
        carol.group_mls_state(&c, &group).await.map(|s| s.epoch),
        carol.content_reports(&c, &group, None, None, 10),
        reopened_carol_app.messages(&c).map(|messages| messages
            .into_iter()
            .map(|m| (m.kind, m.source_epoch, m.invalidated, m.moderation_grant))
            .collect::<Vec<_>>())
    );
    for (runtime, account) in [(&alice, &a), (&bob, &b), (&carol, &c)] {
        let page = runtime
            .content_reports(account, &group, None, None, 10)
            .unwrap();
        assert_eq!(page.reports.len(), 1);
        assert!(page.reports[0].dismissed);
    }
    alice.shutdown().await;
    bob.shutdown().await;
    carol.shutdown().await;
}

/// Regression for #4433: a local user delete (`kind:5` or admin `kind:4891`)
/// scrubs the target's and its edits' `app_events` plaintext/tags immediately
/// on the deleter's device, while a peer receiving that delete preserves raw
/// `app_events` within the convergence rollback horizon (SC-083) and scrubs
/// eagerly once `max_rewind_commits + 1` epochs advance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_message_scrubs_locally_immediately_and_peer_scrubs_past_rollback_horizon() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let (_relay, app, _url) = mock_app(&dir).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let group_id = create_client_group(&mut alice, "delete scrub horizon", &["bob"]).await;
    bob.sync().await.unwrap();

    // Bob (non-admin) sends a chat and a tagged custom event carrying `imeta`,
    // then deletes both with kind:5.
    let bob_msg_id = bob
        .send(&group_id, b"bob secret original")
        .await
        .unwrap()
        .message_ids
        .into_iter()
        .next()
        .expect("bob chat accepted");
    let bob_tagged_id = bob
        .send_custom_event(
            &group_id,
            30_078,
            vec![vec![
                "imeta".to_owned(),
                "url https://blossom.example/bob-secret".to_owned(),
                "filename bob-secret.png".to_owned(),
                "m image/png".to_owned(),
                format!("x {}", "55".repeat(32)),
                "n 01020304".to_owned(),
                "v mip04-v2".to_owned(),
            ]],
            "bob tagged secret".to_owned(),
        )
        .await
        .unwrap()
        .message_ids
        .into_iter()
        .next()
        .expect("bob custom event accepted");

    let admin_target = bob
        .send(&group_id, b"admin-removed secret")
        .await
        .unwrap()
        .message_ids
        .remove(0);
    drop(bob);
    let runtime = MarmotAppRuntime::new(app.clone());
    let edit = runtime
        .edit_message("bob", &group_id, &bob_msg_id, "bob secret edit")
        .await
        .unwrap()
        .message_ids
        .remove(0);
    runtime.shutdown().await;
    let mut bob = app.client("bob").await.unwrap();
    alice.sync().await.unwrap();
    bob.sync().await.unwrap();
    let group_hex = hex::encode(group_id.as_slice());
    for account in ["alice", "bob"] {
        let row = app
            .message_by_id(account, &group_hex, &edit)
            .unwrap()
            .unwrap();
        assert_eq!(row.plaintext, "bob secret edit");
        assert!(
            row.tags
                .iter()
                .any(|tag| tag.as_slice() == ["e", &bob_msg_id])
        );
    }

    // Bob deletes both of his messages (kind:5): Bob's local app_events scrub immediately!
    let deletion = bob.delete_message(&group_id, &bob_msg_id).await.unwrap();
    assert_eq!(
        app.message_by_id("bob", &group_hex, &deletion.message_ids[0])
            .unwrap()
            .unwrap()
            .kind,
        5
    );
    bob.delete_message(&group_id, &bob_tagged_id).await.unwrap();
    let bob_rows = app.messages("bob").unwrap();
    let bob_local_msg = bob_rows
        .iter()
        .find(|m| m.message_id_hex == bob_msg_id)
        .expect("bob keeps deleted chat row tombstone");
    assert!(bob_local_msg.plaintext.is_empty());
    assert!(bob_local_msg.tags.is_empty());
    let local_edit = bob_rows.iter().find(|m| m.message_id_hex == edit).unwrap();
    assert!(local_edit.plaintext.is_empty() && local_edit.tags.is_empty());
    let bob_local_tagged = bob_rows
        .iter()
        .find(|m| m.message_id_hex == bob_tagged_id)
        .expect("bob keeps deleted tagged row tombstone");
    assert!(bob_local_tagged.plaintext.is_empty());
    assert!(bob_local_tagged.tags.is_empty());

    let removal = alice
        .delete_message(&group_id, &admin_target)
        .await
        .unwrap();
    assert_eq!(
        app.message_by_id("alice", &group_hex, &removal.message_ids[0])
            .unwrap()
            .unwrap()
            .kind,
        4891
    );
    let alice_rows = app.messages("alice").unwrap();
    let alice_local_msg = alice_rows
        .iter()
        .find(|m| m.message_id_hex == admin_target)
        .expect("alice keeps removed row tombstone");
    assert!(alice_local_msg.plaintext.is_empty());

    // Peer sync inside rollback horizon: Alice receives Bob's kind:5 deletes and
    // Bob receives Alice's kind:4891 removal; both retain raw app_events inside
    // the rollback horizon (SC-083).
    alice.sync().await.unwrap();
    bob.sync().await.unwrap();

    let alice_peer_view = app.messages("alice").unwrap();
    let alice_copy_of_bob = alice_peer_view
        .iter()
        .find(|m| m.message_id_hex == bob_msg_id)
        .expect("alice holds bob's chat");
    assert_eq!(
        alice_copy_of_bob.plaintext, "bob secret original",
        "within rollback horizon, peer retains raw plaintext for convergence withdrawal safety"
    );
    let alice_copy_of_tagged = alice_peer_view
        .iter()
        .find(|m| m.message_id_hex == bob_tagged_id)
        .expect("alice holds bob's tagged message");
    assert_eq!(alice_copy_of_tagged.plaintext, "bob tagged secret");
    assert!(
        !alice_copy_of_tagged.tags.is_empty(),
        "within rollback horizon, peer retains raw tags for convergence withdrawal safety"
    );
    let bob_peer_view = app.messages("bob").unwrap();
    let peer_edit = alice_peer_view
        .iter()
        .find(|m| m.message_id_hex == edit)
        .unwrap();
    assert_eq!(peer_edit.plaintext, "bob secret edit");
    assert!(!peer_edit.tags.is_empty());
    let removed = bob_peer_view
        .iter()
        .find(|m| m.message_id_hex == admin_target)
        .unwrap();
    assert_eq!(removed.plaintext, "admin-removed secret");

    // Advance max_rewind_commits + 1 (6) epochs so all deletes cross the rollback horizon.
    let max_rewind = marmot_session::CanonicalizationPolicy::default()
        .convergence
        .max_rewind_commits;
    for step in 0..=max_rewind {
        alice
            .update_group_profile(&group_id, Some(&format!("horizon-{step}")), None)
            .await
            .unwrap();
        let target_epoch = alice.group_mls_state(&group_id).unwrap().epoch;
        sync_to_epoch(&mut bob, &group_id, target_epoch).await;
    }

    // Both peers have now eagerly scrubbed raw app_events plaintext and tags!
    let alice_after = app.messages("alice").unwrap();
    let alice_bob_msg = alice_after
        .iter()
        .find(|m| m.message_id_hex == bob_msg_id)
        .expect("alice keeps bob chat tombstone");
    assert!(
        alice_bob_msg.plaintext.is_empty(),
        "settled peer kind:5 delete must scrub chat plaintext"
    );
    let alice_bob_tagged = alice_after
        .iter()
        .find(|m| m.message_id_hex == bob_tagged_id)
        .expect("alice keeps bob tagged tombstone");
    assert!(
        alice_bob_tagged.plaintext.is_empty(),
        "settled peer kind:5 delete must scrub tagged plaintext"
    );
    assert!(
        alice_bob_tagged.tags.is_empty(),
        "settled peer kind:5 delete must scrub imeta tags"
    );

    let settled_edit = alice_after
        .iter()
        .find(|m| m.message_id_hex == edit)
        .unwrap();
    assert!(settled_edit.plaintext.is_empty() && settled_edit.tags.is_empty());
    let bob_after = app.messages("bob").unwrap();
    let removed = bob_after
        .iter()
        .find(|m| m.message_id_hex == admin_target)
        .expect("bob keeps admin removal tombstone");
    assert!(
        removed.plaintext.is_empty(),
        "settled peer kind:4891 removal must scrub plaintext"
    );
}

/// End-to-end regression for losing-branch own application messages: when an
/// author sends a chat message and a reaction on a branch that later loses
/// convergence, the author's own timeline must withdraw/tombstone both just
/// like every peer that observed the losing branch, while keeping pre-fork own
/// messages live.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn losing_branch_withdraws_authors_own_chat_and_reaction_on_timeline() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    home.create_account("carol").unwrap();

    // Keep a non-zero quiescence window under `test-policy-overrides` too so
    // both commits of Branch B fold into the first convergence pass while
    // alice's own losing-branch messages are still `Sent` (not yet `Processed`).
    let (_relay, app, _url) =
        mock_app_with(&dir, |config| config.with_dev_settlement_quiescence_ms(100)).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut carol = app.client("carol").await.unwrap();
    carol.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();

    let group_id = create_client_group(&mut alice, "own losing branch", &["bob", "carol"]).await;
    let group_hex = hex::encode(group_id.as_slice());
    bob.sync().await.unwrap();
    carol.sync().await.unwrap();

    // Promote bob to co-admin and settle all three at epoch 2.
    alice.promote_admin(&group_id, "bob").await.unwrap();
    let shared_epoch = alice.group_mls_state(&group_id).unwrap().epoch;
    sync_to_epoch(&mut bob, &group_id, shared_epoch).await;
    sync_to_epoch(&mut carol, &group_id, shared_epoch).await;

    // Author a canonical pre-fork message on the shared epoch.
    let pre_fork_id = alice
        .send(&group_id, b"canonical before fork")
        .await
        .unwrap()
        .message_ids
        .remove(0);
    bob.sync().await.unwrap();
    carol.sync().await.unwrap();

    // Fork at `shared_epoch`: alice commits on Branch A and sends both a chat
    // message and a reaction to `pre_fork_id`; carol observes Branch A.
    alice
        .update_group_profile(&group_id, Some("alice losing branch"), None)
        .await
        .unwrap();
    let losing_epoch = alice.group_mls_state(&group_id).unwrap().epoch;
    let losing_msg_id = alice
        .send(&group_id, b"authored on losing branch")
        .await
        .unwrap()
        .message_ids
        .remove(0);
    alice
        .react_to_message(&group_id, &pre_fork_id, "🔥")
        .await
        .unwrap();
    sync_to_epoch(&mut carol, &group_id, losing_epoch).await;

    let timeline_row = |label: &str, msg_id: &str| {
        app.timeline_messages_with_query(
            label,
            storage_sqlite::TimelineMessageQuery {
                group_id_hex: Some(group_hex.clone()),
                ..storage_sqlite::TimelineMessageQuery::default()
            },
        )
        .unwrap()
        .messages
        .into_iter()
        .find(|row| row.message_id_hex == msg_id)
    };

    for label in ["alice", "carol"] {
        let losing_before = timeline_row(label, &losing_msg_id)
            .expect("losing-branch message is initially visible");
        assert_eq!(losing_before.invalidation_status, None);
        let pre_fork_before = timeline_row(label, &pre_fork_id).expect("pre-fork message visible");
        assert_eq!(
            pre_fork_before.reactions.by_emoji.get("🔥").map(Vec::len),
            Some(1)
        );
    }

    // Bob (still on `shared_epoch`) commits two epochs on Branch B so Branch B
    // deterministically wins convergence by commit depth.
    bob.update_group_profile(&group_id, Some("bob winning 1"), None)
        .await
        .unwrap();
    bob.update_group_profile(&group_id, Some("bob winning 2"), None)
        .await
        .unwrap();
    let winning_epoch = bob.group_mls_state(&group_id).unwrap().epoch;
    assert!(winning_epoch > losing_epoch);

    // Partition heals: both alice (the author) and carol (the peer) converge
    // onto Branch B.
    sync_to_epoch(&mut alice, &group_id, winning_epoch).await;
    sync_to_epoch(&mut carol, &group_id, winning_epoch).await;

    for label in ["alice", "carol"] {
        let losing_after = timeline_row(label, &losing_msg_id)
            .expect("withdrawn losing-branch row stays as a tombstone");
        assert_eq!(
            losing_after.invalidation_status.as_deref(),
            Some("LosingBranch"),
            "{label}'s timeline must withdraw the losing-branch chat message"
        );
        let pre_fork_after =
            timeline_row(label, &pre_fork_id).expect("pre-fork message must stay on timeline");
        assert_eq!(
            pre_fork_after.invalidation_status, None,
            "{label}'s pre-fork canonical message must stay live"
        );
        assert!(
            pre_fork_after.reactions.by_emoji.is_empty(),
            "{label}'s timeline must retract the losing-branch reaction: {:?}",
            pre_fork_after.reactions.by_emoji
        );
    }

    assert!(
        timeline_row("bob", &losing_msg_id).is_none(),
        "bob never observed the losing-branch message"
    );
    let bob_pre_fork = timeline_row("bob", &pre_fork_id).expect("bob has pre-fork message");
    assert_eq!(bob_pre_fork.invalidation_status, None);
    assert!(bob_pre_fork.reactions.by_emoji.is_empty());
}

/// End-to-end two-pass revival regression: when an author's branch loses
/// Pass 1 (provisionally withdrawing their own chat message and reaction on
/// their timeline while keeping them `ConvergenceDeferred` in the engine) and
/// a co-admin later extends that branch so it wins Pass 2, the author's
/// timeline must restore both the chat message and reaction alongside peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revived_branch_restores_authors_withdrawn_chat_and_reaction_on_timeline() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    home.create_account("carol").unwrap();
    home.create_account("dave").unwrap();

    let (_relay, app, _url) =
        mock_app_with(&dir, |config| config.with_dev_settlement_quiescence_ms(100)).await;
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut carol = app.client("carol").await.unwrap();
    carol.publish_key_package().await.unwrap();
    let mut dave = app.client("dave").await.unwrap();
    dave.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();

    let group_id =
        create_client_group(&mut alice, "own branch revival", &["bob", "carol", "dave"]).await;
    let group_hex = hex::encode(group_id.as_slice());
    bob.sync().await.unwrap();
    carol.sync().await.unwrap();
    dave.sync().await.unwrap();

    // Promote bob and dave to co-admins and settle all four on the shared epoch.
    alice.promote_admin(&group_id, "bob").await.unwrap();
    alice.promote_admin(&group_id, "dave").await.unwrap();
    let shared_epoch = alice.group_mls_state(&group_id).unwrap().epoch;
    sync_to_epoch(&mut bob, &group_id, shared_epoch).await;
    sync_to_epoch(&mut carol, &group_id, shared_epoch).await;
    sync_to_epoch(&mut dave, &group_id, shared_epoch).await;

    let pre_fork_id = alice
        .send(&group_id, b"canonical target before fork")
        .await
        .unwrap()
        .message_ids
        .remove(0);
    bob.sync().await.unwrap();
    carol.sync().await.unwrap();
    dave.sync().await.unwrap();

    // Fork: alice commits on Branch A and authors a chat + reaction; dave
    // catches up to Branch A (holding back its extension until Pass 2).
    alice
        .update_group_profile(&group_id, Some("branch-a-1"), None)
        .await
        .unwrap();
    let branch_a_epoch_1 = alice.group_mls_state(&group_id).unwrap().epoch;
    let own_msg_id = alice
        .send(&group_id, b"revivable own message")
        .await
        .unwrap()
        .message_ids
        .remove(0);
    alice
        .react_to_message(&group_id, &pre_fork_id, "🔥")
        .await
        .unwrap();
    sync_to_epoch(&mut dave, &group_id, branch_a_epoch_1).await;

    // Bob (still on `shared_epoch`) commits two epochs on Branch B so Branch B
    // wins Pass 1 by depth.
    bob.update_group_profile(&group_id, Some("branch-b-1"), None)
        .await
        .unwrap();
    bob.update_group_profile(&group_id, Some("branch-b-2"), None)
        .await
        .unwrap();
    let branch_b_epoch = bob.group_mls_state(&group_id).unwrap().epoch;
    assert!(branch_b_epoch > branch_a_epoch_1);

    let timeline_row = |label: &str, msg_id: &str| {
        app.timeline_messages_with_query(
            label,
            storage_sqlite::TimelineMessageQuery {
                group_id_hex: Some(group_hex.clone()),
                ..storage_sqlite::TimelineMessageQuery::default()
            },
        )
        .unwrap()
        .messages
        .into_iter()
        .find(|row| row.message_id_hex == msg_id)
    };

    // Pass 1: alice and carol settle on Branch B. Alice withdraws her own
    // losing-branch chat + reaction; carol parked them undelivered.
    sync_to_epoch(&mut alice, &group_id, branch_b_epoch).await;
    sync_to_epoch(&mut carol, &group_id, branch_b_epoch).await;
    assert_eq!(
        timeline_row("alice", &own_msg_id)
            .expect("tombstoned row stays on alice's timeline")
            .invalidation_status
            .as_deref(),
        Some("LosingBranch")
    );
    assert!(
        timeline_row("alice", &pre_fork_id)
            .unwrap()
            .reactions
            .by_emoji
            .is_empty(),
        "alice's losing-branch reaction must be retracted during Pass 1"
    );
    assert!(
        timeline_row("carol", &own_msg_id).is_none(),
        "carol parked alice's message undelivered during Pass 1"
    );

    // Pass 2: dave (still on Branch A) extends Branch A by two commits so
    // Branch A reaches depth 3 > depth 2 and wins revival!
    dave.update_group_profile(&group_id, Some("branch-a-2"), None)
        .await
        .unwrap();
    dave.update_group_profile(&group_id, Some("branch-a-3"), None)
        .await
        .unwrap();
    let revived_epoch = dave.group_mls_state(&group_id).unwrap().epoch;
    assert!(revived_epoch > branch_b_epoch);

    sync_to_epoch(&mut alice, &group_id, revived_epoch).await;
    sync_to_epoch(&mut bob, &group_id, revived_epoch).await;
    sync_to_epoch(&mut carol, &group_id, revived_epoch).await;

    for label in ["alice", "bob", "carol"] {
        let revived = timeline_row(label, &own_msg_id)
            .unwrap_or_else(|| panic!("{label} must show the revived message after Pass 2"));
        assert_eq!(
            revived.invalidation_status, None,
            "{label}'s revived message must be live (not tombstoned)"
        );
        let pre_fork = timeline_row(label, &pre_fork_id).unwrap();
        assert_eq!(
            pre_fork.reactions.by_emoji.get("🔥").map(Vec::len),
            Some(1),
            "{label} must show the revived losing-branch reaction after Pass 2"
        );
    }
}

#[path = "relay_runtime/attachment_retention.rs"]
mod attachment_retention;

#[path = "relay_runtime/offline_replay.rs"]
mod offline_replay;

async fn test_resolve_member_key_packages<
    R: nostr_directory::DirectoryResources + nostr_directory::DirectoryObserver,
>(
    directory: &nostr_directory::Directory<R>,
    member_refs: &[&str],
) -> Result<Vec<cgka_traits::engine::KeyPackage>, nostr_directory::error::DirectoryError> {
    let member_refs = member_refs
        .iter()
        .map(|member_ref| (*member_ref).to_owned())
        .collect();
    Ok(directory
        .resolve_member_key_packages_for_purpose_for_test(
            member_refs,
            nostr_directory::MemberResolutionPurpose::Commit,
            None,
        )
        .await?
        .key_packages)
}

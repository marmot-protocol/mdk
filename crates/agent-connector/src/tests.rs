//! White-box tests for the connector exercising private/`pub(crate)` internals across modules.

#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

mod media_replies;

use agent_control::{
    AgentControlAccountSelection, AgentControlEnvelope, AgentControlEvent,
    AgentControlInvitePolicy, AgentControlProfileLookupStatus, AgentControlRequest,
    AgentControlResponse, AgentControlSendMaintenanceDisposition, decode_frame, encode_frame,
    read_envelope, write_frame,
};
use cgka_traits::GroupId;
use cgka_traits::app_event::{
    MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_DELETE, MARMOT_APP_EVENT_KIND_EDIT,
    MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, MarmotAppEvent as MarmotInnerEvent,
};
use marmot_account::AccountHome;
use marmot_app::{
    AccountRelayListBootstrap, AccountSetupRequest, AppError, MarmotApp, MarmotAppEvent,
    MarmotAppRuntime, UserProfileMetadata,
};
use nostr_relay_builder::MockRelay;
use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::Ordering;
use tokio::io::BufReader;
use tokio::net::UnixStream;
use tokio::time::{Duration, sleep, timeout};

use crate::account::{GroupAdminChange, ProfileUpdateFields};
use crate::allowlist::{AllowlistRecord, AllowlistStore};
use crate::event_projection::{
    DeliveredInboundCursor, InboundCatchUpDriver, control_event_from_debug_event,
    inbound_message_event_from_record_with_runtime, media_refs_from_tags, message_mentions_account,
    reply_target_from_tags,
};
use crate::inbound::StoredPage;
use crate::inbound_marks::InboundMark;
use crate::{
    AgentConnector, AgentConnectorConfig, bind_connector_socket, bind_connector_socket_with_mode,
    serve_socket,
};
use marmot_app::AppMessageRecord;

#[test]
fn connector_media_limits_follow_the_marmot_app_blob_limit() {
    assert_eq!(
        crate::MAX_MEDIA_UPLOAD_ATTACHMENT_BYTES + 16,
        marmot_app::MAX_ENCRYPTED_MEDIA_BLOB_BYTES
    );
    assert_eq!(
        crate::MAX_MEDIA_UPLOAD_BATCH_BYTES,
        crate::MAX_MEDIA_UPLOAD_ATTACHMENT_BYTES
    );
}

const CONTROL_RESPONSE_TIMEOUT: Duration = Duration::from_secs(120);

async fn accept_group_invite_retrying_busy(
    runtime: &MarmotAppRuntime,
    account_ref: &str,
    group_id: &GroupId,
) {
    timeout(Duration::from_secs(5), async {
        loop {
            match runtime.accept_group_invite(account_ref, group_id).await {
                Ok(_) => return,
                Err(AppError::AccountWorkerBusy | AppError::UnknownGroup(_)) => {
                    sleep(Duration::from_millis(10)).await
                }
                Err(error) => panic!("invite acceptance failed: {error}"),
            }
        }
    })
    .await
    .expect("invite acceptance should outlive the startup catch-up window");
}

#[tokio::test]
async fn control_operation_timeout_bounds_a_stalled_whole_operation() {
    let started = tokio::time::Instant::now();
    let error = crate::with_control_operation_timeout_after(
        "test_stalled_operation",
        Duration::from_millis(10),
        std::future::pending::<()>(),
    )
    .await
    .expect_err("a stalled operation must time out");

    assert!(matches!(
        error,
        crate::ConnectorError::OperationTimedOut("test_stalled_operation")
    ));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn send_in_progress_has_a_distinct_retry_contract() {
    let error = crate::ConnectorError::SendInProgress;
    assert_eq!(error.code(), "send_in_progress");
    assert_eq!(
        error.client_message(),
        "matching send is still in progress; retry with the same idempotency key"
    );
    assert!(error.retryable());
}

#[test]
fn send_media_timeout_is_retryable_before_publication() {
    let error = crate::ConnectorError::App(marmot_app::AppError::MediaUploadTimedOut);
    assert_eq!(error.code(), "media_upload_timeout");
    assert_eq!(
        error.client_message(),
        "media upload timed out before publication"
    );
    assert!(error.retryable());
}

#[test]
fn reaction_not_found_has_a_distinct_idempotency_contract() {
    let error = crate::ConnectorError::App(marmot_app::AppError::ReactionNotFound);
    assert_eq!(error.code(), "reaction_not_found");
    assert_eq!(error.client_message(), "no matching reaction to remove");
}

#[tokio::test]
async fn control_frame_write_timeout_includes_flush() {
    struct FlushStallingWriter;

    impl tokio::io::AsyncWrite for FlushStallingWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    let response = AgentControlEnvelope::new(None, AgentControlResponse::Ack);
    let error = crate::connection::write_control_frame_with_timeout(
        &mut FlushStallingWriter,
        &response,
        Duration::from_millis(10),
    )
    .await
    .expect_err("a stalled flush must time out");

    assert!(matches!(
        error,
        crate::ConnectorError::OperationTimedOut("control_frame_write")
    ));
}

#[test]
fn inbound_subscription_quota_preserves_one_shot_capacity() {
    let limiter = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let subscription = AgentControlRequest::SubscribeInbound {
        account_id_hex: None,
        group_id_hex: None,
    };

    let first = crate::connection::try_acquire_inbound_subscription(&subscription, &limiter)
        .expect("first subscription should be admitted")
        .expect("subscription should hold a permit");
    assert!(
        crate::connection::try_acquire_inbound_subscription(&subscription, &limiter).is_err(),
        "a second subscription must hit the dedicated cap"
    );
    assert!(
        crate::connection::try_acquire_inbound_subscription(
            &AgentControlRequest::AccountList,
            &limiter,
        )
        .expect("one-shot requests bypass the subscription cap")
        .is_none()
    );

    drop(first);
    assert!(
        crate::connection::try_acquire_inbound_subscription(&subscription, &limiter)
            .expect("released subscription capacity should be reusable")
            .is_some()
    );
}

#[tokio::test]
async fn subscription_capacity_error_echoes_request_id_and_is_retryable() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let mut connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        Vec::new(),
        false,
        false,
    ))
    .unwrap();
    connector.subscription_limiter = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let listener = bind_connector_socket(&socket).unwrap();
    let server = tokio::spawn(async move { connector.serve_once(&listener).await });

    let client = UnixStream::connect(&socket).await.unwrap();
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut client_read = BufReader::new(client_read);
    let request = AgentControlEnvelope::request(
        Some("req-subscription-busy".to_owned()),
        AgentControlRequest::SubscribeInbound {
            account_id_hex: None,
            group_id_hex: None,
        },
    );
    write_frame(&mut client_write, &request).await.unwrap();

    let response: AgentControlEnvelope<AgentControlResponse> =
        read_envelope(&mut client_read).await.unwrap().unwrap();
    assert_eq!(response.id.as_deref(), Some("req-subscription-busy"));
    assert!(matches!(
        response.payload,
        AgentControlResponse::Error {
            ref code,
            retryable: true,
            ..
        } if code == "server_busy"
    ));
    server.await.unwrap().unwrap();
}

/// A first frame that cannot become a request gets an `error` response naming
/// the problem, with the request `id` when one could be read, instead of a
/// silent close (#2242). The cases are the ones the issue reported, plus a bad
/// field value and a repeated `id`, which the typed decode refuses.
#[tokio::test]
async fn rejected_control_frames_get_an_error_response() {
    let v2 = agent_control::AGENT_CONTROL_PROTOCOL_V2;
    let long_id = "x".repeat(300);
    // (frame, echoed id, code, text the message names)
    let cases: Vec<(String, Option<&str>, &str, &str)> = vec![
        (
            r#"{"marmot_agent_control":"v2","id":"b","type":"diagnostic_status"}"#.to_owned(),
            Some("b"),
            "unsupported_protocol",
            "marmot.agent-control.v2",
        ),
        (
            r#"{"id":"c","type":"diagnostic_status"}"#.to_owned(),
            Some("c"),
            "unsupported_protocol",
            "marmot.agent-control.v2",
        ),
        (
            format!(r#"{{"marmot_agent_control":"{v2}","id":"d","type":"no_such_request"}}"#),
            Some("d"),
            "unknown_request",
            "unknown request type",
        ),
        (
            format!(r#"{{"marmot_agent_control":"{v2}","id":"e","type":"timeline_list"}}"#),
            Some("e"),
            "invalid_request",
            "`account_id_hex`",
        ),
        (
            format!(r#"{{"marmot_agent_control":"{v2}","id":"f"}}"#),
            Some("f"),
            "invalid_request",
            "`type`",
        ),
        // A known type with a bad field value is invalid, not unknown.
        (
            format!(
                r#"{{"marmot_agent_control":"{v2}","id":"g","type":"invite_policy_set","account_id_hex":"{}","policy":"bogus"}}"#,
                "ab".repeat(32)
            ),
            Some("g"),
            "invalid_request",
            "value",
        ),
        // An otherwise valid request with a repeated `id` is refused, and
        // neither id is echoed.
        (
            format!(
                r#"{{"marmot_agent_control":"{v2}","id":"h","id":"i","type":"diagnostic_status"}}"#
            ),
            None,
            "invalid_request",
            "duplicate field `id`",
        ),
        // The typed decode reports the first duplicate it meets, here
        // `auth_token`; a repeated `id` is still not echoed.
        (
            format!(
                r#"{{"marmot_agent_control":"{v2}","auth_token":"t","auth_token":"u","id":"j","id":"k","type":"diagnostic_status"}}"#
            ),
            None,
            "invalid_request",
            "duplicate field `auth_token`",
        ),
        // A present `type` of the wrong JSON type is not reported missing.
        (
            format!(r#"{{"marmot_agent_control":"{v2}","id":"l","type":null}}"#),
            Some("l"),
            "invalid_request",
            "`type` must be a string",
        ),
        ("hello".to_owned(), None, "invalid_request", "JSON"),
        ("[1,2]".to_owned(), None, "invalid_request", "JSON object"),
        (
            format!(r#"{{"marmot_agent_control":"{v2}","id":"{long_id}","type":"nope"}}"#),
            None,
            "unknown_request",
            "unknown request type",
        ),
    ];
    for (frame, id, code, names) in cases {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("dev").join("wn-agent.sock");
        let connector = AgentConnector::open(test_config(
            dir.path(),
            socket.clone(),
            Vec::new(),
            false,
            false,
        ))
        .unwrap();
        let listener = bind_connector_socket(&socket).unwrap();
        let server = tokio::spawn(async move { connector.serve_once(&listener).await });

        let client = UnixStream::connect(&socket).await.unwrap();
        let (client_read, mut client_write) = tokio::io::split(client);
        let mut client_read = BufReader::new(client_read);
        tokio::io::AsyncWriteExt::write_all(&mut client_write, format!("{frame}\n").as_bytes())
            .await
            .unwrap();

        let response: AgentControlEnvelope<AgentControlResponse> = read_envelope(&mut client_read)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("no response to {frame:.60}"));
        assert_eq!(response.id.as_deref(), id, "{frame:.60}");
        let AgentControlResponse::Error {
            code: got,
            message,
            retryable,
        } = response.payload
        else {
            panic!(
                "expected an error for {frame:.60}, got {:?}",
                response.payload
            );
        };
        assert_eq!(got, code, "{frame:.60}");
        assert!(!retryable);
        assert!(message.contains(names), "{message:?} names {names:?}");
        for value in ["no_such_request", "hello", "bogus", "\"v2\""] {
            assert!(!message.contains(value), "{message:?} quotes the frame");
        }
        server.await.unwrap().unwrap();
    }
}

#[test]
fn poisoned_connector_store_mutex_recovers_inner_state() {
    let mutex = std::sync::Arc::new(std::sync::Mutex::new(vec![1]));
    let panic_mutex = std::sync::Arc::clone(&mutex);

    let panic_result = std::thread::spawn(move || {
        let mut values = panic_mutex.lock().expect("initial lock should succeed");
        values.push(2);
        panic!("poison test mutex");
    })
    .join();
    assert!(panic_result.is_err());

    crate::lock_recover(&mutex).push(3);
    assert_eq!(*crate::lock_recover(&mutex), vec![1, 2, 3]);
}

#[test]
fn profile_name_validation_rejects_non_whitespace_control_characters() {
    use crate::validation::validate_profile_name;

    assert_eq!(
        validate_profile_name("  Alice\nAgent  ".to_owned()).unwrap(),
        "Alice Agent"
    );
    for name in ["Alice\u{1b}[2J", "Alice\0Agent", "Alice\u{7}Agent"] {
        assert!(matches!(
            validate_profile_name(name.to_owned()),
            Err(crate::ConnectorError::InvalidProfileName(
                "control_characters"
            ))
        ));
    }
}

#[test]
fn profile_field_validation_bounds_free_text_and_rejects_control_characters() {
    use crate::validation::validate_profile_field;

    // An omitted field keeps the published value; an empty one clears it.
    assert_eq!(validate_profile_field("about", None).unwrap(), None);
    assert_eq!(
        validate_profile_field("about", Some(String::new())).unwrap(),
        Some(String::new())
    );
    assert_eq!(
        validate_profile_field("about", Some("Day family assistant.".to_owned())).unwrap(),
        Some("Day family assistant.".to_owned())
    );

    let longest = "a".repeat(crate::MAX_PROFILE_FIELD_CHARS);
    assert!(validate_profile_field("about", Some(longest)).is_ok());
    assert!(matches!(
        validate_profile_field(
            "about",
            Some("a".repeat(crate::MAX_PROFILE_FIELD_CHARS + 1))
        ),
        Err(crate::ConnectorError::InvalidProfileField(
            "about", "too_long"
        ))
    ));

    for (field, value) in [
        ("about", "Day\u{1b}[2Jfamily".to_owned()),
        ("picture", "https://example.com/\u{7}avatar.png".to_owned()),
        ("nip05", "holly\u{0}@example.com".to_owned()),
        ("lud16", "holly@example.com\u{b}".to_owned()),
    ] {
        assert!(matches!(
            validate_profile_field(field, Some(value)),
            Err(crate::ConnectorError::InvalidProfileField(
                _,
                "control_characters"
            ))
        ));
    }
}

#[tokio::test]
async fn connector_profile_publish_rejects_hostile_optional_fields_without_publishing() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url.clone()],
        false,
        false,
    ))
    .unwrap();

    // The name has its own validation; these four arrive straight from the socket
    // and would otherwise reach kind:0 unchecked.
    for fields in [
        ProfileUpdateFields {
            about: Some("a".repeat(crate::MAX_PROFILE_FIELD_CHARS + 1)),
            ..ProfileUpdateFields::default()
        },
        ProfileUpdateFields {
            picture: Some("https://example.com/\u{1b}avatar.png".to_owned()),
            ..ProfileUpdateFields::default()
        },
    ] {
        let error = connector
            .publish_profile_response(
                &account.account_id_hex,
                "Hermes Agent".to_owned(),
                Some("Hermes Agent".to_owned()),
                fields,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), "invalid_profile_field");
    }

    // A rejected publish must not leave a half-written profile on the relay.
    app.directory()
        .refresh_profile_for_account_id(
            &account.account_id_hex,
            vec![crate::validation::endpoint(&relay_url)],
        )
        .await
        .unwrap();
    assert!(
        app.directory()
            .directory_entry_for_account_id(&account.account_id_hex)
            .unwrap()
            .and_then(|entry| entry.profile)
            .is_none(),
        "a rejected profile must not publish anything"
    );
}

pub(crate) fn test_config(
    home: &Path,
    socket: impl Into<std::path::PathBuf>,
    relays: Vec<String>,
    dev_allow_any_invites: bool,
    debug_controls: bool,
) -> AgentConnectorConfig {
    let mut config = AgentConnectorConfig::new(home);
    config.socket = socket.into();
    config.relays = relays;
    config.dev_allow_any_invites = dev_allow_any_invites;
    config.debug_controls = debug_controls;
    config.media_allowed_roots = Vec::new();
    // The white-box suite connects to an in-process `MockRelay` at loopback;
    // production keeps this off (see `allow_loopback_relays`).
    config.allow_loopback_relays = true;
    config
}

#[test]
fn control_event_projects_imeta_tag_into_inbound_media_ref() {
    // A kind-9 chat carrying a structurally valid `imeta` tag must project a
    // single media reference onto the InboundMessage (the non-secret mirror: no
    // content key, just fetch + authentication metadata for download_media).
    // A blossom-v1 locator URL MUST carry the ciphertext hash so the fetched blob
    // matches the reference; the parser enforces this binding.
    let ciphertext_sha256 = "cd".repeat(32);
    let plaintext_sha256 = "ab".repeat(32);
    let nonce_hex = "0".repeat(24); // 12 bytes
    let locator_url = format!("https://blossom.example.com/{ciphertext_sha256}.bin");
    let imeta = vec![
        "imeta".to_owned(),
        "v encrypted-media-v1".to_owned(),
        format!("locator blossom-v1 {locator_url}"),
        format!("ciphertext_sha256 {ciphertext_sha256}"),
        format!("plaintext_sha256 {plaintext_sha256}"),
        format!("nonce {nonce_hex}"),
        "m image/png".to_owned(),
        "filename a.png".to_owned(),
    ];
    let media = media_refs_from_tags(&[imeta], 7);
    assert_eq!(media.len(), 1, "one imeta tag should project one media ref");
    let attachment = &media[0];
    assert_eq!(attachment.media_type, "image/png");
    assert_eq!(attachment.file_name, "a.png");
    assert_eq!(attachment.ciphertext_sha256, ciphertext_sha256);
    assert_eq!(attachment.source_epoch, 7); // received_message uses source_epoch 7
    assert_eq!(attachment.locators.len(), 1);
    assert_eq!(attachment.locators[0].kind, "blossom-v1");
    assert_eq!(attachment.locators[0].value, locator_url);
}

#[tokio::test]
async fn inbound_catch_up_driver_tracks_active_subscriptions() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relays(dir.path(), Vec::new()));
    let driver = InboundCatchUpDriver::new(
        runtime.clone(),
        std::sync::Arc::new(crate::reconcile_telemetry::ReconcileTelemetry::default()),
    );

    let (_first_events, first_subscription) = driver.subscribe();
    assert_eq!(driver.active.load(Ordering::Acquire), 1);
    assert!(driver.started.load(Ordering::Acquire));

    let (_second_events, second_subscription) = driver.subscribe();
    assert_eq!(driver.active.load(Ordering::Acquire), 2);

    drop(first_subscription);
    assert_eq!(driver.active.load(Ordering::Acquire), 1);

    drop(second_subscription);
    assert_eq!(driver.active.load(Ordering::Acquire), 0);

    runtime.shutdown().await;
}

#[tokio::test]
async fn inbound_catch_up_driver_failure_does_not_close_subscribers() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relays(dir.path(), Vec::new()));
    runtime.shutdown().await;
    let driver = InboundCatchUpDriver::new(
        runtime,
        std::sync::Arc::new(crate::reconcile_telemetry::ReconcileTelemetry::default()),
    );
    let (mut events, _subscription) = driver.subscribe();

    assert!(driver.request().await.is_err());
    assert!(matches!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert_eq!(driver.active.load(Ordering::Acquire), 1);
}

// ---- mdk#1380 regression harness: adaptive reconciliation scheduling ----
//
// These tests drive the shared catch-up driver and the invite-policy worker at
// compressed intervals and assert *deterministic operation counters* (passes,
// enumerations, candidate rows read) instead of wall-clock CPU. The window in
// every test spans many "former intervals" (the whole fixed 5s cadence the
// loops used to run at, compressed to milliseconds), so a regression to
// fixed-rate polling overshoots the asserted bounds by a wide margin.

const TEST_CATCH_UP_BASE: Duration = Duration::from_millis(150);
const TEST_CATCH_UP_MAX: Duration = Duration::from_millis(600);
const TEST_INVITE_BASE: Duration = Duration::from_millis(100);
const TEST_INVITE_MAX: Duration = Duration::from_millis(400);

fn adaptive_test_driver(
    runtime: MarmotAppRuntime,
) -> (
    std::sync::Arc<crate::reconcile_telemetry::ReconcileTelemetry>,
    InboundCatchUpDriver,
    tokio::sync::broadcast::Sender<MarmotAppEvent>,
) {
    let telemetry = std::sync::Arc::new(crate::reconcile_telemetry::ReconcileTelemetry::default());
    let (activity, _) = tokio::sync::broadcast::channel(16);
    let driver = crate::event_projection::InboundCatchUpDriver::with_schedule(
        runtime,
        telemetry.clone(),
        crate::event_projection::InboundCatchUpSchedule {
            base: TEST_CATCH_UP_BASE,
            max: TEST_CATCH_UP_MAX,
        },
    )
    .override_activity_for_test(activity.clone());
    (telemetry, driver, activity)
}

async fn wait_for_counter(counts: impl Fn() -> u64, expected: u64, within: Duration) {
    timeout(within, async move {
        loop {
            if counts() >= expected {
                return;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("counter should reach {expected} within {within:?}"));
}

#[tokio::test]
async fn inbound_catch_up_driver_backs_off_while_idle() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relays(dir.path(), Vec::new()));
    runtime.start().await.unwrap();
    let (telemetry, driver, _activity) = adaptive_test_driver(runtime.clone());
    let (mut events, subscription) = driver.subscribe();

    // A subscription's initial catch-up still runs promptly and out-of-band.
    driver.request().await.unwrap();
    assert_eq!(telemetry.snapshot().catch_up_explicit_requests, 1);

    // Span many former fixed intervals: at the old cadence this window would
    // see one pass per base interval (~16); the adaptive net must stay far
    // below that while still running periodically.
    sleep(Duration::from_millis(2_400)).await;
    let snapshot = telemetry.snapshot();
    assert!(
        snapshot.catch_up_passes_started >= 3,
        "the safety net must still run while quiet: {} passes",
        snapshot.catch_up_passes_started
    );
    assert!(
        snapshot.catch_up_passes_started <= 8,
        "idle safety net must back off: {} passes over ~16 base intervals",
        snapshot.catch_up_passes_started
    );
    assert_eq!(snapshot.catch_up_passes_failed, 0);
    // No accounts: passes ran but considered zero workers.
    assert_eq!(snapshot.catch_up_accounts_considered, 0);
    assert_eq!(snapshot.catch_up_passes_with_activity, 0);
    assert!(matches!(
        events.try_recv(),
        Ok(crate::event_projection::InboundCatchUpEvent::Completed)
    ));

    // Dropping the last subscription still quiesces the driver (mdk#574).
    drop(subscription);
    sleep(2 * TEST_CATCH_UP_MAX).await;
    let settled = telemetry.snapshot().catch_up_passes_started;
    sleep(3 * TEST_CATCH_UP_MAX).await;
    assert_eq!(
        telemetry.snapshot().catch_up_passes_started,
        settled,
        "driver must quiesce once no subscription remains"
    );
    runtime.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn inbound_catch_up_driver_backs_off_with_real_runtime_events() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relays(dir.path(), Vec::new()));
    runtime.start().await.unwrap();
    let telemetry = std::sync::Arc::new(crate::reconcile_telemetry::ReconcileTelemetry::default());
    // Do NOT override the activity channel: this exercises the real runtime
    // event broadcast where each pass emits `MarmotAppEvent::CatchUpCompleted`.
    let driver = crate::event_projection::InboundCatchUpDriver::with_schedule(
        runtime.clone(),
        telemetry.clone(),
        crate::event_projection::InboundCatchUpSchedule {
            base: TEST_CATCH_UP_BASE,
            max: TEST_CATCH_UP_MAX,
        },
    );
    let (_events, subscription) = driver.subscribe();

    driver.request().await.unwrap();
    assert_eq!(telemetry.snapshot().catch_up_explicit_requests, 1);

    // Advance across ~16 base intervals: if `CatchUpCompleted` were treated as
    // activity, each pass would reset the schedule to `base` and run ~16 times.
    sleep(Duration::from_millis(2_400)).await;
    let snapshot = telemetry.snapshot();
    assert!(
        snapshot.catch_up_passes_started >= 3,
        "safety net must still run while quiet: {} passes",
        snapshot.catch_up_passes_started
    );
    assert!(
        snapshot.catch_up_passes_started <= 8,
        "CatchUpCompleted must not pin the driver at base cadence: {} passes over ~16 base intervals",
        snapshot.catch_up_passes_started
    );
    assert_eq!(snapshot.catch_up_passes_failed, 0);
    assert_eq!(
        snapshot.catch_up_passes_with_activity, 0,
        "CatchUpCompleted must not be counted as qualifying runtime activity"
    );

    drop(subscription);
    runtime.shutdown().await;
}

#[tokio::test]
async fn inbound_catch_up_driver_resets_promptly_on_runtime_activity() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relays(dir.path(), Vec::new()));
    runtime.start().await.unwrap();
    let (telemetry, driver, activity) = adaptive_test_driver(runtime.clone());
    let (_events, _subscription) = driver.subscribe();

    // Let the schedule back off past the base interval (passes at ~150ms,
    // ~450ms, then the capped 600ms, ...).
    wait_for_counter(
        || telemetry.snapshot().catch_up_passes_started,
        2,
        Duration::from_secs(2),
    )
    .await;

    // AccountError events must NOT wake the net: they can be produced by the
    // driver's own failing passes and would pin the cadence during an outage.
    let filtered_base = telemetry.snapshot().catch_up_passes_started;
    let _ = activity.send(MarmotAppEvent::AccountError(
        marmot_app::RuntimeAccountError {
            account_id_hex: "self".repeat(16),
            account_label: "self".to_owned(),
            message: "synthetic outage marker".to_owned(),
        },
    ));
    sleep(Duration::from_millis(100)).await;
    assert_eq!(
        telemetry.snapshot().catch_up_passes_started,
        filtered_base,
        "account errors must not count as qualifying activity"
    );

    // Qualifying runtime activity wakes a pass promptly even though the net is
    // backed off to several base intervals.
    let _ = activity.send(MarmotAppEvent::GroupStateUpdated {
        account_id_hex: "ab".repeat(32),
        account_label: "agent".to_owned(),
        group_id: GroupId::new(vec![0x11; 32]),
    });
    let observed = telemetry.snapshot().catch_up_passes_started;
    wait_for_counter(
        || telemetry.snapshot().catch_up_passes_started,
        observed + 1,
        Duration::from_millis(250),
    )
    .await;
    wait_for_counter(
        || telemetry.snapshot().catch_up_passes_with_activity,
        1,
        Duration::from_millis(250),
    )
    .await;

    // With activity observed, the cadence resets toward the base interval:
    // another pass lands within roughly two base intervals.
    let after_reset = telemetry.snapshot().catch_up_passes_started;
    wait_for_counter(
        || telemetry.snapshot().catch_up_passes_started,
        after_reset + 1,
        3 * TEST_CATCH_UP_BASE,
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn invite_policy_worker_backs_off_with_zero_candidates() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let account_home = AccountHome::open(dir.path());
    account_home.create_account("agent").unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        Vec::new(),
        false,
        false,
    ))
    .unwrap();
    // The runtime only needs to be alive enough to broadcast events; no relays.
    connector.runtime.start().await.unwrap();
    let connector_worker = connector.clone();
    tokio::spawn(async move {
        connector_worker
            .run_invite_policy_worker(crate::invite_policy::InvitePolicySchedule {
                base: TEST_INVITE_BASE,
                max: TEST_INVITE_MAX,
                retry_base: TEST_INVITE_BASE,
                retry_max: TEST_INVITE_MAX,
            })
            .await;
    });

    // The startup enumeration always runs.
    wait_for_counter(
        || {
            connector
                .reconcile_telemetry
                .snapshot()
                .invite_enumerations_completed
        },
        1,
        Duration::from_secs(2),
    )
    .await;

    // The fixture has an account but zero pending invites. Over many former
    // fixed intervals the enumeration count must stay logarithmic, and the
    // read-amplification counter (candidate rows) must stay exactly zero
    // because no group is pending — even though the account has a projection.
    sleep(Duration::from_millis(2_000)).await;
    let snapshot = connector.reconcile_telemetry.snapshot();
    assert_eq!(
        snapshot.invite_enumerations_failed, 0,
        "idle enumerations must succeed"
    );
    assert!(
        snapshot.invite_enumerations_completed >= 2,
        "the safety net must still enumerate periodically: {}",
        snapshot.invite_enumerations_completed
    );
    assert!(
        snapshot.invite_enumerations_completed <= 7,
        "idle enumerations must back off: {} over ~20 base intervals",
        snapshot.invite_enumerations_completed
    );
    assert_eq!(
        snapshot.invite_candidate_rows_considered, 0,
        "an idle session must not surface candidate rows"
    );
    assert_eq!(snapshot.invite_policy_apply_failures, 0);
    assert!(
        snapshot.invite_accounts_considered >= snapshot.invite_enumerations_completed,
        "each enumeration accounted the single local account"
    );
    connector.runtime.shutdown().await;
}

#[tokio::test]
async fn inbound_catch_up_driver_preserves_delayed_cadence_after_a_slow_pass() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relays(dir.path(), Vec::new()));
    runtime.start().await.unwrap();
    let (telemetry, driver, _activity) = adaptive_test_driver(runtime.clone());

    // Hold the serialization lock well past the first scheduled pass's
    // deadline — long enough that even the doubled follow-up interval would
    // already be in the past if the deadline anchored at pass START. An
    // explicit subscription request queues the same way in production.
    let guard = driver.lock.lock().await;
    let (_events, _subscription) = driver.subscribe();
    sleep(4 * TEST_CATCH_UP_BASE).await;
    assert_eq!(
        telemetry.snapshot().catch_up_passes_started,
        0,
        "the queued pass must wait for the lock"
    );
    drop(guard);

    // The queued pass runs. With delayed cadence the next deadline is one
    // interval AFTER completion — not already-past — so there is no
    // back-to-back rerun of a full catch-up (mdk#1380 review).
    wait_for_counter(
        || telemetry.snapshot().catch_up_passes_started,
        1,
        Duration::from_millis(500),
    )
    .await;
    sleep(TEST_CATCH_UP_BASE / 2).await;
    assert_eq!(
        telemetry.snapshot().catch_up_passes_started,
        1,
        "a slow/queued pass must not trigger an immediate rerun"
    );
    // And the cadence resumes normally afterwards.
    wait_for_counter(
        || telemetry.snapshot().catch_up_passes_started,
        2,
        2 * TEST_CATCH_UP_BASE,
    )
    .await;
    runtime.shutdown().await;
}

#[tokio::test]
async fn invite_policy_worker_does_not_spin_when_enumeration_fails_with_a_due_retry() {
    storage_sqlite::relax_storage_for_test_process();
    let setup = setup_existing_pending_invite("retry enumeration failure").await;
    let connector = AgentConnector::open(test_config(
        setup.dir.path(),
        setup.dir.path().join("dev").join("wn-agent.sock"),
        vec![setup.relay_url.clone()],
        false,
        false,
    ))
    .unwrap();
    // Exactly one enumeration may succeed, then every later one fails (a
    // locked/closed account database in production).
    connector
        .test_hooks
        .invite_enumeration_successes_before_failure
        .store(1, Ordering::Relaxed);
    // Stop the runtime so the one successful enumeration's apply fails
    // deterministically and arms a retry that matures quickly.
    connector.runtime.shutdown().await;
    let worker = connector.clone();
    let handle = tokio::spawn(async move {
        worker
            .run_invite_policy_worker(crate::invite_policy::InvitePolicySchedule {
                base: TEST_INVITE_BASE,
                max: TEST_INVITE_MAX,
                retry_base: TEST_INVITE_BASE,
                retry_max: TEST_INVITE_MAX,
            })
            .await;
    });

    // Establish the causal preconditions before measuring the no-spin window.
    // On a saturated full-CI host, a fixed sleep can expire after the startup
    // apply failure but before Tokio schedules the first retry enumeration.
    wait_for_counter(
        || {
            connector
                .reconcile_telemetry
                .snapshot()
                .invite_policy_apply_failures
        },
        1,
        Duration::from_secs(4),
    )
    .await;
    wait_for_counter(
        || {
            connector
                .reconcile_telemetry
                .snapshot()
                .invite_enumerations_failed
        },
        1,
        Duration::from_secs(4),
    )
    .await;

    // Wait for the retry to remain matured several times over. Without the
    // enumeration-failure floor, its deadline stays in the past and the worker
    // would spin thousands of failing enumerations in this observation window.
    let baseline = connector
        .reconcile_telemetry
        .snapshot()
        .invite_enumerations_started;
    sleep(Duration::from_millis(1_600)).await;
    let attempts = connector
        .reconcile_telemetry
        .snapshot()
        .invite_enumerations_started
        .saturating_sub(baseline);
    assert!(
        attempts <= 14,
        "a failing enumeration with a matured retry must back off, not spin: {attempts} attempts"
    );
    handle.abort();
}

#[tokio::test]
async fn invite_policy_retry_delay_starts_after_the_failed_attempt_returns() {
    storage_sqlite::relax_storage_for_test_process();
    let setup = setup_existing_pending_invite("retry delay after completion").await;
    let connector = AgentConnector::open(test_config(
        setup.dir.path(),
        setup.dir.path().join("dev").join("wn-agent.sock"),
        vec![setup.relay_url.clone()],
        false,
        false,
    ))
    .unwrap();
    // Apply fails deterministically (stopped runtime), but only AFTER an
    // 800ms attempt — far longer than the 200ms initial retry delay. Only the
    // first attempt is stretched so the retry itself returns quickly.
    connector
        .test_hooks
        .invite_apply_delay_ms
        .store(800, Ordering::Relaxed);
    connector
        .test_hooks
        .invite_apply_delays_remaining
        .store(1, Ordering::Relaxed);
    connector.runtime.shutdown().await;
    let worker = connector.clone();
    let handle = tokio::spawn(async move {
        worker
            .run_invite_policy_worker(crate::invite_policy::InvitePolicySchedule {
                base: TEST_INVITE_BASE,
                max: TEST_INVITE_MAX,
                retry_base: Duration::from_millis(200),
                retry_max: TEST_INVITE_MAX,
            })
            .await;
    });

    wait_for_counter(
        || {
            connector
                .reconcile_telemetry
                .snapshot()
                .invite_policy_apply_failures
        },
        1,
        Duration::from_secs(4),
    )
    .await;
    let first_failure_at = std::time::Instant::now();
    wait_for_counter(
        || {
            connector
                .reconcile_telemetry
                .snapshot()
                .invite_policy_apply_failures
        },
        2,
        Duration::from_secs(4),
    )
    .await;
    let gap = first_failure_at.elapsed();
    assert!(
        gap >= Duration::from_millis(150),
        "the retry must wait the full delay after the attempt returns, gap was {gap:?} \
         (an attempt-start-anchored backoff would already have been in the past)"
    );
    handle.abort();
}

#[tokio::test]
async fn connector_socket_bind_removes_stale_socket() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let listener = bind_connector_socket(&socket).unwrap();
    drop(listener);

    let listener = bind_connector_socket(&socket).unwrap();

    assert!(
        listener.local_addr().is_ok(),
        "expected connector socket to rebind after stale socket cleanup"
    );
}

#[tokio::test]
async fn connector_socket_bind_preserves_existing_non_socket_path() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    // A private parent, so the bind reaches the path itself instead of
    // refusing a umask-default directory first.
    std::fs::set_permissions(
        socket.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(&socket, b"not a socket").unwrap();

    let error = bind_connector_socket(&socket).unwrap_err();

    assert_eq!(error.code(), "io_error");
    assert!(
        error
            .client_message()
            .starts_with("the control socket path exists and is not a Unix socket")
    );
    assert_eq!(std::fs::read(&socket).unwrap(), b"not a socket");
}

#[tokio::test]
async fn connector_socket_bind_names_a_live_socket_without_removing_it() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let _live = bind_connector_socket(&socket).unwrap();

    let error = bind_connector_socket(&socket).unwrap_err();

    assert_eq!(error.code(), "io_error");
    assert!(
        error
            .client_message()
            .starts_with("the control socket is already in use")
    );
    assert!(socket.exists());
}

#[tokio::test]
async fn connector_socket_bind_explains_a_world_accessible_directory_without_chmodding_it() {
    // A socket placed directly in a 0755 home: the home is not connector-owned,
    // so its mode is kept and the bind refuses it. A short base keeps the
    // socket path under the platform limit.
    let dir = tempfile::tempdir_in(std::fs::canonicalize("/tmp").unwrap()).unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();

    let error = bind_connector_socket(&home.join("wn-agent.sock")).unwrap_err();

    assert_eq!(error.code(), "io_error");
    let crate::ConnectorError::Io(io) = &error else {
        panic!("expected an I/O rejection: {error:?}");
    };
    assert_eq!(io.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        error
            .client_message()
            .starts_with("the control socket directory must not be world-accessible")
    );
    assert!(
        !error
            .client_message()
            .contains(dir.path().to_str().unwrap())
    );
    assert_eq!(home.metadata().unwrap().permissions().mode() & 0o777, 0o755);
    assert!(!home.join("wn-agent.sock").exists());
}

#[tokio::test]
async fn connector_socket_bind_reports_overlong_staging_path_before_creating_parent() {
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let probe = dir.path().join("x").join("wn-agent.sock");
    let limit = (1..=256)
        .take_while(|bytes| {
            std::os::unix::net::SocketAddr::from_pathname("x".repeat(*bytes)).is_ok()
        })
        .last()
        .unwrap();
    let parent_len = 1 + limit - probe.as_os_str().as_bytes().len();
    let socket = dir
        .path()
        .join("x".repeat(parent_len))
        .join("wn-agent.sock");
    assert_eq!(socket.as_os_str().as_bytes().len(), limit);
    assert!(fs_private::validate_private_unix_socket_path(&socket).is_err());
    let error = bind_connector_socket(&socket).unwrap_err();
    assert_eq!(error.code(), "socket_path_too_long");
    assert!(!error.retryable());
    assert!(
        error
            .client_message()
            .contains("shorten --home or --socket")
    );
    assert!(!error.to_string().contains(dir.path().to_str().unwrap()));
    assert!(!socket.parent().unwrap().exists());
    assert!(!fs_private::socket_staging_dir(&socket).exists());
}

#[tokio::test]
async fn management_socket_can_exceed_the_budget_while_regular_control_still_fits() {
    // macOS spells /tmp through a symlink to world-writable /private/tmp.
    // Use the real short base so the control bind tests socket length rather
    // than the production rejection of an untrusted directory alias.
    let short_temp_base = std::fs::canonicalize("/tmp").unwrap();
    let dir = tempfile::tempdir_in(short_temp_base).unwrap();
    let mut parent_len = 1usize;
    while fs_private::validate_private_unix_socket_path(
        &dir.path()
            .join("x".repeat(parent_len))
            .join("dev")
            .join("usage-diagnostics.sock"),
    )
    .is_ok()
    {
        parent_len += 1;
    }
    let home = dir.path().join("x".repeat(parent_len));
    let control = home.join("dev").join("wn-agent.sock");
    assert!(fs_private::validate_private_unix_socket_path(&control).is_ok());
    let error = crate::usage_diagnostics::bind(&home).unwrap_err();
    assert_eq!(error.code(), "socket_path_too_long");
    assert!(!home.exists());
    let listener = bind_connector_socket(&control).unwrap();
    assert!(listener.local_addr().is_ok());
}

#[tokio::test]
async fn connector_socket_bind_applies_configured_group_modes() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");

    let listener = bind_connector_socket_with_mode(&socket, 0o770, 0o660).unwrap();

    assert!(
        listener.local_addr().is_ok(),
        "expected connector socket to bind with configured permissions"
    );
    assert_eq!(
        socket
            .parent()
            .unwrap()
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o770
    );
    assert_eq!(
        socket.metadata().unwrap().permissions().mode() & 0o777,
        0o660
    );
    assert!(
        !fs_private::socket_staging_dir(&socket).exists(),
        "staging dir should be removed after bind"
    );
}

#[tokio::test]
async fn connector_socket_bind_preserves_preexisting_custom_parent_mode() {
    let dir = tempfile::tempdir().unwrap();
    let shared_parent = dir.path().join("s");
    std::fs::create_dir(&shared_parent).unwrap();
    std::fs::set_permissions(&shared_parent, std::fs::Permissions::from_mode(0o750)).unwrap();
    let socket = shared_parent.join("a");

    let listener = bind_connector_socket_with_mode(&socket, 0o700, 0o600).unwrap();

    assert!(listener.local_addr().is_ok());
    assert_eq!(
        shared_parent.metadata().unwrap().permissions().mode() & 0o777,
        0o750
    );
}

#[tokio::test]
async fn connector_socket_bind_rejects_symlinked_parent_without_chmodding_target() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    let link = dir.path().join("dev");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    symlink(&target, &link).unwrap();

    let error = bind_connector_socket_with_mode(&link.join("wn-agent.sock"), 0o700, 0o600)
        .expect_err("symlinked socket parent must be rejected");

    assert_eq!(error.code(), "io_error");
    assert_eq!(
        target.metadata().unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(!target.join("wn-agent.sock").exists());
}

#[tokio::test]
async fn connector_socket_bind_rejects_unconfigured_group_writable_parent() {
    let dir = tempfile::tempdir().unwrap();
    let shared_parent = dir.path().join("shared");
    std::fs::create_dir(&shared_parent).unwrap();
    std::fs::set_permissions(&shared_parent, std::fs::Permissions::from_mode(0o770)).unwrap();

    let error = bind_connector_socket_with_mode(&shared_parent.join("wn-agent.sock"), 0o700, 0o600)
        .expect_err("unexpected group write access must be rejected");

    assert_eq!(error.code(), "io_error");
    assert!(
        error
            .client_message()
            .starts_with("the control socket directory is group-writable")
    );
    assert!(!shared_parent.join("wn-agent.sock").exists());
}

#[tokio::test]
async fn connector_serve_fails_fast_when_control_socket_link_removed() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let config = test_config(dir.path(), socket.clone(), Vec::new(), false, false);
    let server = tokio::spawn(serve_socket(config));
    let response = send_control_request(
        &socket,
        "steady-state-before-unlink",
        AgentControlRequest::AccountList,
    )
    .await;
    assert!(matches!(
        response.payload,
        AgentControlResponse::AccountList { .. }
    ));
    std::fs::remove_file(&socket).expect("unlink final control socket path");
    let err = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("serve must fail fast after the control socket link is removed")
        .expect("serve task must not panic")
        .expect_err("serve must exit with an error");
    let crate::ConnectorError::Io(err) = err else {
        panic!("expected control-socket I/O error");
    };
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

#[tokio::test]
async fn connector_serve_fails_fast_when_control_socket_link_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let replacement_path = dir.path().join("dev").join("replacement.sock");
    let config = test_config(dir.path(), socket.clone(), Vec::new(), false, false);
    let server = tokio::spawn(serve_socket(config));
    let response = send_control_request(
        &socket,
        "steady-state-before-replacement",
        AgentControlRequest::AccountList,
    )
    .await;
    assert!(matches!(
        response.payload,
        AgentControlResponse::AccountList { .. }
    ));

    let _replacement = std::os::unix::net::UnixListener::bind(&replacement_path)
        .expect("bind replacement control socket");
    std::fs::rename(&replacement_path, &socket)
        .expect("atomically replace final control socket path");
    let err = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("serve must fail fast after the control socket link is replaced")
        .expect("serve task must not panic")
        .expect_err("serve must exit with an error");
    let crate::ConnectorError::Io(err) = err else {
        panic!("expected control-socket I/O error");
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn connector_control_plane_requires_token_for_group_shared_modes() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let mut config = test_config(dir.path(), socket, Vec::new(), false, false);
    config.socket_dir_mode = 0o770;
    config.socket_mode = 0o660;

    let error = serve_socket(config).await.unwrap_err();

    assert_eq!(error.code(), "unsafe_control_plane_config");
}

#[tokio::test]
async fn connector_control_plane_rejects_world_accessible_modes() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let mut config = test_config(dir.path(), socket, Vec::new(), false, false);
    config.auth_token = Some("shared-secret".to_owned());
    config.socket_mode = 0o666;

    let error = serve_socket(config).await.unwrap_err();

    assert_eq!(error.code(), "unsafe_control_plane_config");
}

#[tokio::test]
async fn connector_socket_serves_account_list() {
    let dir = tempfile::tempdir().unwrap();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        Vec::new(),
        false,
        false,
    ))
    .unwrap();
    let listener = bind_connector_socket(&socket).unwrap();
    assert_eq!(
        socket
            .parent()
            .unwrap()
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        socket.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    let server = tokio::spawn(async move { connector.serve_once(&listener).await });

    let client = UnixStream::connect(&socket).await.unwrap();
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut client_read = BufReader::new(client_read);
    let request = AgentControlEnvelope::request(
        Some("req-accounts".to_owned()),
        AgentControlRequest::AccountList,
    );
    write_frame(&mut client_write, &request).await.unwrap();

    let response: AgentControlEnvelope<AgentControlResponse> =
        read_envelope(&mut client_read).await.unwrap().unwrap();
    assert_eq!(response.id.as_deref(), Some("req-accounts"));
    let AgentControlResponse::AccountList { accounts } = response.payload else {
        panic!("expected account list response");
    };
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].account_id_hex, account.account_id_hex);
    assert_eq!(accounts[0].label, "agent");
    assert!(accounts[0].local_signing);

    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn diagnostic_status_reports_selection_and_omits_identifiers() {
    let empty_dir = tempfile::tempdir().unwrap();
    let empty = AgentConnector::open(test_config(
        empty_dir.path(),
        empty_dir.path().join("dev").join("wn-agent.sock"),
        Vec::new(),
        false,
        false,
    ))
    .unwrap();
    let AgentControlResponse::DiagnosticStatus { report } =
        empty.diagnostic_status_response(None, None).await.unwrap()
    else {
        panic!("expected diagnostic_status");
    };
    assert_eq!(report.selection, AgentControlAccountSelection::None);
    assert_eq!(report.account_count, 0);
    assert_eq!(report.local_signing_account_count, 0);
    assert_eq!(
        report.key_package.availability,
        agent_control::AgentControlKeyPackageAvailability::Unavailable
    );
    assert_eq!(
        report.replay.state,
        agent_control::AgentControlReplayState::Idle
    );

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let first = home.create_account("agent-a").unwrap();
    let second = home.create_account("agent-b").unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec!["ws://127.0.0.1:8080".to_owned()],
        true,
        true,
    ))
    .unwrap();
    connector
        .allowlists
        .add(&first.account_id_hex, &"cc".repeat(32))
        .unwrap();

    let AgentControlResponse::DiagnosticStatus { report } = connector
        .diagnostic_status_response(None, None)
        .await
        .unwrap()
    else {
        panic!("expected diagnostic_status");
    };
    assert_eq!(report.selection, AgentControlAccountSelection::Ambiguous);
    assert_eq!(report.local_signing_account_count, 2);
    assert!(report.allow_any);
    assert_eq!(report.relays.configured, 1);
    assert_eq!(report.welcomer_count, 0);

    let AgentControlResponse::DiagnosticStatus { report } = connector
        .diagnostic_status_response(Some(&first.account_id_hex), None)
        .await
        .unwrap()
    else {
        panic!("expected diagnostic_status");
    };
    assert_eq!(report.selection, AgentControlAccountSelection::Selected);
    assert_eq!(report.welcomer_count, 1);
    assert_eq!(
        report.key_package.availability,
        agent_control::AgentControlKeyPackageAvailability::Unavailable
    );
    assert!(!report.home.requested);

    let AgentControlResponse::DiagnosticStatus { report } = connector
        .diagnostic_status_response(Some(&"dd".repeat(32)), None)
        .await
        .unwrap()
    else {
        panic!("expected diagnostic_status");
    };
    assert_eq!(
        report.selection,
        AgentControlAccountSelection::ExplicitUnavailable
    );

    let AgentControlResponse::DiagnosticStatus { report } = connector
        .diagnostic_status_response(Some(&second.account_id_hex), Some(&"22".repeat(16)))
        .await
        .unwrap()
    else {
        panic!("expected diagnostic_status");
    };
    assert!(report.home.requested);
    assert!(!report.home.resolved);
    let encoded =
        serde_json::to_string(&AgentControlResponse::DiagnosticStatus { report }).unwrap();
    for forbidden in [
        &first.account_id_hex,
        &second.account_id_hex,
        "ws://127.0.0.1:8080",
        "agent-a",
        "agent-b",
    ] {
        assert!(
            !encoded.contains(forbidden),
            "diagnostic report leaked {forbidden}"
        );
    }
}

#[tokio::test]
async fn connector_socket_caps_concurrent_connections() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let mut config = test_config(dir.path(), socket.clone(), Vec::new(), false, false);
    config.max_connections = 1;
    let server = tokio::spawn(serve_socket(config));

    // A long-lived subscription holds the only permit for its whole session;
    // the ack proves it is accepted and served before the second connection.
    let held = connect_with_retry(&socket).await;
    let (held_read, mut held_write) = tokio::io::split(held);
    let mut held_read = BufReader::new(held_read);
    let request = AgentControlEnvelope::request(
        Some("req-held".to_owned()),
        AgentControlRequest::SubscribeInbound {
            account_id_hex: None,
            group_id_hex: None,
        },
    );
    write_frame(&mut held_write, &request).await.unwrap();
    let response: AgentControlEnvelope<AgentControlResponse> =
        timeout(CONTROL_RESPONSE_TIMEOUT, read_envelope(&mut held_read))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    assert_eq!(response.id.as_deref(), Some("req-held"));
    assert_eq!(response.payload, AgentControlResponse::Ack);

    // A second concurrent connection is over the global cap and receives a
    // typed busy response rather than an ambiguous empty close.
    let refused = UnixStream::connect(&socket).await.unwrap();
    let (refused_read, mut refused_write) = tokio::io::split(refused);
    let mut refused_read = BufReader::new(refused_read);
    let request = AgentControlEnvelope::request(
        Some("req-refused".to_owned()),
        AgentControlRequest::AccountList,
    );
    let _ = write_frame(&mut refused_write, &request).await;
    let refused_response: AgentControlEnvelope<AgentControlResponse> =
        timeout(CONTROL_RESPONSE_TIMEOUT, read_envelope(&mut refused_read))
            .await
            .expect("busy response should not time out")
            .expect("busy response should be a valid frame")
            .expect("busy response should not be empty");
    assert_eq!(refused_response.id, None);
    assert!(matches!(
        refused_response.payload,
        AgentControlResponse::Error {
            ref code,
            retryable: false,
            ..
        } if code == "server_busy"
    ));

    // Dropping the held connection frees the permit for a new connection.
    drop(held_read);
    drop(held_write);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let client = connect_with_retry(&socket).await;
        let (client_read, mut client_write) = tokio::io::split(client);
        let mut client_read = BufReader::new(client_read);
        let request = AgentControlEnvelope::request(
            Some("req-after-release".to_owned()),
            AgentControlRequest::AccountList,
        );
        if write_frame(&mut client_write, &request).await.is_ok()
            && let Ok(Ok(Some(response))) = timeout(
                Duration::from_secs(2),
                read_envelope::<_, AgentControlResponse>(&mut client_read),
            )
            .await
        {
            assert_eq!(response.id.as_deref(), Some("req-after-release"));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "released permit must allow a new connection to be served"
        );
        sleep(Duration::from_millis(50)).await;
    }

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn connector_control_plane_rejects_zero_connection_cap() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let mut config = test_config(dir.path(), socket, Vec::new(), false, false);
    config.max_connections = 0;

    let error = serve_socket(config).await.unwrap_err();

    assert_eq!(error.code(), "unsafe_control_plane_config");
}

#[tokio::test]
async fn connector_socket_requires_configured_auth_token() {
    let dir = tempfile::tempdir().unwrap();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let mut config = test_config(dir.path(), socket.clone(), Vec::new(), false, false);
    config.auth_token = Some("test-token".to_owned());
    let connector = AgentConnector::open(config).unwrap();
    let listener = bind_connector_socket(&socket).unwrap();

    let denied = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "req-no-token",
        AgentControlRequest::AccountList,
    )
    .await;

    let AgentControlResponse::Error { code, .. } = denied.payload else {
        panic!("expected unauthorized response without token");
    };
    assert_eq!(denied.id.as_deref(), Some("req-no-token"));
    assert_eq!(code, "unauthorized");

    let wrong = serve_control_request_once_with_auth(
        &connector,
        &listener,
        &socket,
        "req-wrong-token",
        AgentControlRequest::AccountList,
        Some("wrong-token"),
    )
    .await;

    let AgentControlResponse::Error { code, .. } = wrong.payload else {
        panic!("expected unauthorized response with wrong token");
    };
    assert_eq!(wrong.id.as_deref(), Some("req-wrong-token"));
    assert_eq!(code, "unauthorized");

    let allowed = serve_control_request_once_with_auth(
        &connector,
        &listener,
        &socket,
        "req-token",
        AgentControlRequest::AccountList,
        Some("test-token"),
    )
    .await;

    assert_eq!(allowed.id.as_deref(), Some("req-token"));
    let AgentControlResponse::AccountList { accounts } = allowed.payload else {
        panic!("expected account list response with correct token");
    };
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].account_id_hex, account.account_id_hex);
}

#[tokio::test]
async fn connector_edit_message_replaces_own_text_and_reports_refusals() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let setup_runtime = MarmotAppRuntime::new(MarmotApp::with_relay(dir.path(), relay_url.clone()));
    let agent = setup_runtime
        .create_identity(AccountSetupRequest {
            default_relays: vec![crate::validation::endpoint(&relay_url)],
            bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
            ..AccountSetupRequest::default()
        })
        .await
        .unwrap();
    let group_id = setup_runtime
        .create_group(&agent.account.account_id_hex, "agent status", &[], None)
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    setup_runtime.shutdown().await;

    let account_id_hex = agent.account.account_id_hex.clone();
    let group_id_hex = hex::encode(group_id.as_slice());
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let server = tokio::spawn(serve_socket(test_config(
        dir.path(),
        socket.clone(),
        vec![relay_url],
        false,
        false,
    )));
    let edit = |target: &str, text: &str| AgentControlRequest::EditMessage {
        account_id_hex: account_id_hex.clone(),
        group_id_hex: group_id_hex.clone(),
        target_message_id_hex: target.to_owned(),
        text: text.to_owned(),
    };

    connect_with_retry(&socket).await;
    let status = send_control_request(
        &socket,
        "req-status",
        AgentControlRequest::SendFinal {
            account_id_hex: account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            text: "status: starting".to_owned(),
            reply_to_message_id_hex: None,
            idempotency_key: None,
        },
    )
    .await;
    let AgentControlResponse::FinalSent {
        message_ids_hex, ..
    } = status.payload
    else {
        panic!("expected status send, got {:?}", status.payload);
    };
    let status_id = message_ids_hex[0].clone();

    let edited = send_control_request(&socket, "req-edit", edit(&status_id, "status: done")).await;
    let AgentControlResponse::FinalSent {
        message_ids_hex, ..
    } = edited.payload
    else {
        panic!("expected edit to publish, got {:?}", edited.payload);
    };
    assert_eq!(message_ids_hex.len(), 1);
    assert_ne!(message_ids_hex[0], status_id, "an edit is its own event");
    let read = send_control_request(
        &socket,
        "req-read",
        AgentControlRequest::TimelineMessageGet {
            account_id_hex: account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            message_id_hex: status_id.clone(),
        },
    )
    .await;
    let AgentControlResponse::TimelineMessage {
        message: Some(message),
        ..
    } = read.payload
    else {
        panic!("expected the status row, got {:?}", read.payload);
    };
    assert_eq!(message.text.as_deref(), Some("status: done"));

    let refused = send_control_request(
        &socket,
        "req-edit-unknown",
        edit(&"ab".repeat(32), "rewritten"),
    )
    .await;
    let AgentControlResponse::Error {
        code, retryable, ..
    } = refused.payload
    else {
        panic!("expected an edit refusal, got {:?}", refused.payload);
    };
    assert_eq!(code, "invalid_edit_target");
    assert!(!retryable);

    let malformed =
        send_control_request(&socket, "req-edit-bad-hex", edit("not-hex", "rewritten")).await;
    let AgentControlResponse::Error { code, .. } = malformed.payload else {
        panic!("expected a hex refusal, got {:?}", malformed.payload);
    };
    assert_eq!(code, "invalid_hex");
    server.abort();
}

#[test]
fn invalid_edit_target_is_a_final_connector_error() {
    let error = crate::ConnectorError::App(AppError::InvalidEditTarget);
    assert_eq!(error.code(), "invalid_edit_target");
    assert!(!error.retryable());
}

#[tokio::test]
async fn connector_socket_subscribes_to_inbound_messages() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let setup_runtime = MarmotAppRuntime::new(app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = setup_runtime.create_identity(setup).await.unwrap();
    let group_id = setup_runtime
        .create_group(
            &agent.account.account_id_hex,
            "agent inbound",
            std::slice::from_ref(&human.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    accept_group_invite_retrying_busy(&setup_runtime, &human.account.account_id_hex, &group_id)
        .await;
    setup_runtime.shutdown().await;

    let group_id_hex = hex::encode(group_id.as_slice());
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let server = tokio::spawn(serve_socket(test_config(
        dir.path(),
        socket.clone(),
        vec![relay_url],
        false,
        false,
    )));

    let subscriber = connect_with_retry(&socket).await;
    let (subscriber_read, mut subscriber_write) = tokio::io::split(subscriber);
    let mut subscriber_read = BufReader::new(subscriber_read);
    let subscribe = AgentControlEnvelope::request(
        Some("req-subscribe".to_owned()),
        AgentControlRequest::SubscribeInbound {
            account_id_hex: Some(agent.account.account_id_hex.clone()),
            group_id_hex: Some(group_id_hex.clone()),
        },
    );
    write_frame(&mut subscriber_write, &subscribe)
        .await
        .unwrap();
    let ack: AgentControlEnvelope<AgentControlResponse> = timeout(
        CONTROL_RESPONSE_TIMEOUT,
        read_envelope(&mut subscriber_read),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(ack.id.as_deref(), Some("req-subscribe"));
    assert_eq!(ack.payload, AgentControlResponse::Ack);

    let sender = connect_with_retry(&socket).await;
    let (sender_read, mut sender_write) = tokio::io::split(sender);
    let mut sender_read = BufReader::new(sender_read);
    let send = AgentControlEnvelope::request(
        Some("req-human-final".to_owned()),
        AgentControlRequest::SendFinal {
            account_id_hex: human.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            text: "hello agent".to_owned(),
            reply_to_message_id_hex: None,
            idempotency_key: None,
        },
    );
    write_frame(&mut sender_write, &send).await.unwrap();
    let sent: AgentControlEnvelope<AgentControlResponse> =
        timeout(CONTROL_RESPONSE_TIMEOUT, read_envelope(&mut sender_read))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    let AgentControlResponse::FinalSent {
        message_ids_hex, ..
    } = sent.payload
    else {
        panic!("expected human final send");
    };
    let human_message_id_hex = message_ids_hex[0].clone();

    let inbound = read_matching_inbound_message(&mut subscriber_read, "hello agent").await;
    assert_eq!(inbound.id.as_deref(), Some("req-subscribe"));
    let AgentControlEvent::InboundMessage {
        account_id_hex,
        group_id_hex: event_group_id_hex,
        message,
        ..
    } = inbound.payload
    else {
        panic!("expected inbound message event");
    };
    assert_eq!(account_id_hex, agent.account.account_id_hex);
    assert_eq!(event_group_id_hex, group_id_hex);
    assert_eq!(message.sender.account_id_hex, human.account.account_id_hex);
    assert_eq!(message.text, "hello agent");
    assert!(message.recorded_at > 0);

    // Let the agent reply, then have the human reply to that agent-authored
    // message. The next inbound event must hydrate the reference from durable
    // rows and attribute it as the subscribed account's own message.
    let agent_reply_sent = send_control_request(
        &socket,
        "req-agent-reply",
        AgentControlRequest::SendFinal {
            account_id_hex: agent.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            text: "agent answer".to_owned(),
            reply_to_message_id_hex: Some(human_message_id_hex.clone()),
            idempotency_key: None,
        },
    )
    .await;
    let AgentControlResponse::FinalSent {
        message_ids_hex, ..
    } = agent_reply_sent.payload
    else {
        panic!("expected agent reply send");
    };
    let agent_reply_message_id_hex = message_ids_hex[0].clone();

    let human_reply_sent = send_control_request(
        &socket,
        "req-human-reply",
        AgentControlRequest::SendFinal {
            account_id_hex: human.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            text: "reply with context".to_owned(),
            reply_to_message_id_hex: Some(agent_reply_message_id_hex.clone()),
            idempotency_key: None,
        },
    )
    .await;
    assert!(matches!(
        human_reply_sent.payload,
        AgentControlResponse::FinalSent { .. }
    ));

    let reply_inbound =
        read_matching_inbound_message(&mut subscriber_read, "reply with context").await;
    let AgentControlEvent::InboundMessage {
        message, reply_to, ..
    } = reply_inbound.payload
    else {
        panic!("expected rich inbound reply");
    };
    assert_eq!(message.sender.account_id_hex, human.account.account_id_hex);
    let reply_to = reply_to.expect("reply context");
    assert_eq!(reply_to.message_id_hex, agent_reply_message_id_hex);
    assert_eq!(
        reply_to.availability,
        agent_control::AgentControlReferencedMessageAvailability::Available
    );
    assert_eq!(
        reply_to
            .sender
            .as_ref()
            .map(|actor| actor.account_id_hex.as_str()),
        Some(agent.account.account_id_hex.as_str())
    );
    assert_eq!(
        reply_to.sender.as_ref().map(|actor| actor.is_self),
        Some(true)
    );
    assert_eq!(reply_to.text_excerpt.as_deref(), Some("agent answer"));
    assert!(!reply_to.text_truncated);
    assert!(reply_to.recorded_at.is_some());

    let reaction_added = send_control_request(
        &socket,
        "req-agent-reaction-add",
        AgentControlRequest::SendReaction {
            account_id_hex: agent.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            target_message_id_hex: human_message_id_hex.clone(),
            emoji: "👀".to_owned(),
        },
    )
    .await;
    let AgentControlResponse::AppEventSent {
        message_ids_hex: reaction_message_ids,
        ..
    } = reaction_added.payload
    else {
        panic!("expected reaction add response");
    };
    assert_eq!(reaction_message_ids.len(), 1);
    assert!(!reaction_message_ids[0].is_empty());

    let repeated_add = send_control_request(
        &socket,
        "req-agent-reaction-add-retry",
        AgentControlRequest::SendReaction {
            account_id_hex: agent.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            target_message_id_hex: human_message_id_hex.clone(),
            emoji: "👀".to_owned(),
        },
    )
    .await;
    let AgentControlResponse::AppEventSent {
        message_ids_hex: repeated_message_ids,
        ..
    } = repeated_add.payload
    else {
        panic!("expected idempotent reaction add response");
    };
    assert_eq!(repeated_message_ids, reaction_message_ids);

    let completion_added = send_control_request(
        &socket,
        "req-agent-reaction-add-completion",
        AgentControlRequest::SendReaction {
            account_id_hex: agent.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            target_message_id_hex: human_message_id_hex.clone(),
            emoji: "✅".to_owned(),
        },
    )
    .await;
    assert!(matches!(
        completion_added.payload,
        AgentControlResponse::AppEventSent { .. }
    ));

    let reaction_removed = send_control_request(
        &socket,
        "req-agent-reaction-remove-matching",
        AgentControlRequest::RemoveReaction {
            account_id_hex: agent.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            target_message_id_hex: human_message_id_hex.clone(),
            emoji: Some("👀".to_owned()),
        },
    )
    .await;
    let AgentControlResponse::AppEventSent {
        message_ids_hex: removal_message_ids,
        ..
    } = reaction_removed.payload
    else {
        panic!("expected reaction remove response");
    };
    assert_eq!(removal_message_ids.len(), 1);
    assert!(!removal_message_ids[0].is_empty());

    let repeated_removal = send_control_request(
        &socket,
        "req-agent-reaction-remove-matching-repeat",
        AgentControlRequest::RemoveReaction {
            account_id_hex: agent.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            target_message_id_hex: human_message_id_hex.clone(),
            emoji: Some("👀".to_owned()),
        },
    )
    .await;
    let AgentControlResponse::Error { code, .. } = repeated_removal.payload else {
        panic!("expected missing-reaction error on repeated removal");
    };
    assert_eq!(code, "reaction_not_found");

    let remaining_removed = send_control_request(
        &socket,
        "req-agent-reaction-remove-all",
        AgentControlRequest::RemoveReaction {
            account_id_hex: agent.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            target_message_id_hex: human_message_id_hex.clone(),
            emoji: None,
        },
    )
    .await;
    assert!(matches!(
        remaining_removed.payload,
        AgentControlResponse::AppEventSent { .. }
    ));

    let repeated_remove_all = send_control_request(
        &socket,
        "req-agent-reaction-remove-all-repeat",
        AgentControlRequest::RemoveReaction {
            account_id_hex: agent.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            target_message_id_hex: human_message_id_hex.clone(),
            emoji: None,
        },
    )
    .await;
    let AgentControlResponse::Error { code, .. } = repeated_remove_all.payload else {
        panic!("expected missing-reaction error after removing all reactions");
    };
    assert_eq!(code, "reaction_not_found");

    let deleted = send_control_request(
        &socket,
        "req-human-delete",
        AgentControlRequest::DeleteMessage {
            account_id_hex: human.account.account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            target_message_id_hex: human_message_id_hex.clone(),
        },
    )
    .await;
    assert!(matches!(
        deleted.payload,
        AgentControlResponse::FinalSent { .. }
    ));

    let deletion_event = loop {
        let event: AgentControlEnvelope<AgentControlEvent> = timeout(
            CONTROL_RESPONSE_TIMEOUT,
            read_envelope(&mut subscriber_read),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        if matches!(event.payload, AgentControlEvent::MessageDeleted { .. }) {
            break event;
        }
    };
    let AgentControlEvent::MessageDeleted {
        event_id_hex,
        target_message_id_hex,
        actor,
        recorded_at,
        target,
        ..
    } = deletion_event.payload
    else {
        unreachable!();
    };
    assert!(!event_id_hex.is_empty());
    assert_eq!(target_message_id_hex, human_message_id_hex);
    assert_eq!(actor.account_id_hex, human.account.account_id_hex);
    assert!(!actor.is_self);
    assert!(recorded_at > 0);
    assert_eq!(
        target.availability,
        agent_control::AgentControlReferencedMessageAvailability::Deleted
    );
    assert!(target.text_excerpt.is_none());
    assert!(target.attachments.is_empty());

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn connector_socket_subscribe_terminates_when_client_disconnects() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        Vec::new(),
        false,
        false,
    ))
    .unwrap();
    let listener = bind_connector_socket(&socket).unwrap();
    let server = tokio::spawn(async move { connector.serve_once(&listener).await });

    let subscriber = UnixStream::connect(&socket).await.unwrap();
    let (subscriber_read, mut subscriber_write) = tokio::io::split(subscriber);
    let mut subscriber_read = BufReader::new(subscriber_read);
    let subscribe = AgentControlEnvelope::request(
        Some("req-disconnect-subscribe".to_owned()),
        AgentControlRequest::SubscribeInbound {
            account_id_hex: None,
            group_id_hex: None,
        },
    );
    write_frame(&mut subscriber_write, &subscribe)
        .await
        .unwrap();
    let ack: AgentControlEnvelope<AgentControlResponse> = timeout(
        CONTROL_RESPONSE_TIMEOUT,
        read_envelope(&mut subscriber_read),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(ack.payload, AgentControlResponse::Ack);

    drop(subscriber_write);
    drop(subscriber_read);

    timeout(Duration::from_secs(1), server)
        .await
        .expect("subscribe connection should terminate promptly after client disconnect")
        .unwrap()
        .unwrap();
}

/// mdk#3551: a message stored while no subscriber is attached (for example during a gateway
/// restart) reaches the next subscriber exactly once, before what arrives live, with its
/// sender's name. What was stored before the first subscriber, and what an earlier subscriber
/// already received, is not handed out. When the saved marks cannot be parsed, the subscriber
/// starts at the newest row and is told with `resync_required`.
#[tokio::test]
async fn subscribe_inbound_delivers_messages_stored_while_no_subscriber_was_attached() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let setup_runtime = MarmotAppRuntime::new(app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = setup_runtime.create_identity(setup).await.unwrap();
    let group_id = setup_runtime
        .create_group(
            &agent.account.account_id_hex,
            "agent restart window",
            std::slice::from_ref(&human.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    accept_group_invite_retrying_busy(&setup_runtime, &human.account.account_id_hex, &group_id)
        .await;
    setup_runtime.drain_in_flight_work().await.unwrap();
    setup_runtime.shutdown().await;
    let group_id_hex = hex::encode(group_id.as_slice());
    let agent_id = agent.account.account_id_hex.as_str();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url],
        false,
        false,
    ))
    .unwrap();
    connector.runtime.catch_up_accounts().await.unwrap();
    let human_name = connector
        .runtime
        .display_name_for_account_id(&human.account.account_id_hex);
    assert!(human_name.is_some());

    let human_says = async |text: &str| {
        connector
            .send_final_response(
                &human.account.account_id_hex,
                &group_id_hex,
                text.to_owned(),
                None,
                None,
            )
            .await
            .unwrap();
    };
    // Sends as the human and waits until the agent account has stored the message.
    let human_says_and_agent_stores = async |text: &str| {
        human_says(text).await;
        assert!(
            catch_up_until(&connector, agent_id, &group_id_hex, |stored| {
                stored.iter().any(|message| message.plaintext == text)
            })
            .await,
            "the agent account never stored {text:?}"
        );
    };
    // Subscribes as the agent, reads until every `stored` text has arrived, then sends `live`
    // and reads until it arrives. Before closing, it lets the read save its mark past what it
    // sent, as a client that stays connected a moment would. Returns the inbound texts and how
    // many `resync_required` events came.
    let subscribe = async |stored: &[&str], live: &str| {
        let (client, server) = tokio::io::duplex(1 << 20);
        let (server_read, mut server_write) = tokio::io::split(server);
        let mut server_read = BufReader::new(server_read);
        let stream = connector.stream_inbound_events(
            Some("req-subscribe".to_owned()),
            Some(agent_id.to_owned()),
            None,
            &mut server_read,
            &mut server_write,
        );
        let client_side = async {
            let mut client = BufReader::new(client);
            let ack: AgentControlEnvelope<AgentControlResponse> =
                read_envelope(&mut client).await.unwrap().unwrap();
            assert_eq!(ack.payload, AgentControlResponse::Ack);
            let (mut texts, mut resyncs, mut live_sent) = (Vec::<String>::new(), 0, false);
            while !texts.iter().any(|text| text == live) {
                if !live_sent
                    && stored
                        .iter()
                        .all(|text| texts.iter().any(|seen| seen == text))
                {
                    human_says(live).await;
                    live_sent = true;
                }
                let event: AgentControlEnvelope<AgentControlEvent> =
                    timeout(CONTROL_RESPONSE_TIMEOUT, read_envelope(&mut client))
                        .await
                        .expect("the subscriber receives the stored and the live messages")
                        .unwrap()
                        .unwrap();
                match event.payload {
                    AgentControlEvent::InboundMessage { message, .. } => {
                        assert_eq!(
                            message.sender.display_name, human_name,
                            "{:?} reaches the agent with its sender's name",
                            message.text
                        );
                        texts.push(message.text);
                    }
                    AgentControlEvent::ResyncRequired { .. } => resyncs += 1,
                    _ => {}
                }
            }
            let newest = connector
                .runtime
                .latest_message_insert_order(agent_id, None)
                .unwrap();
            while connector.inbound_marks.get(agent_id, None).unwrap() != InboundMark::After(newest)
            {
                tokio::task::yield_now().await;
            }
            (texts, resyncs)
        };
        tokio::select! {
            result = stream => panic!("the subscription ended early: {result:?}"),
            read = client_side => read,
        }
    };

    human_says_and_agent_stores("history").await;
    assert_eq!(
        subscribe(&[], "before the restart").await,
        (vec!["before the restart".to_owned()], 0),
        "the first subscriber starts at the newest stored message"
    );

    // The agent runtime is away: the message is ingested and stored with nobody listening.
    human_says_and_agent_stores("while you were away").await;
    assert_eq!(
        subscribe(&["while you were away"], "after the restart").await,
        (
            vec![
                "while you were away".to_owned(),
                "after the restart".to_owned()
            ],
            0
        ),
        "the stored message is delivered once, and nothing the first subscriber had is repeated"
    );

    // The saved marks become unreadable while the agent is away. The next subscriber cannot know
    // what it missed: it starts at the newest row and is told to re-page the timeline.
    let marks_file = AccountHome::open(dir.path())
        .account_dir(&agent.account.label)
        .join("agent-inbound-marks.json");
    std::fs::write(&marks_file, b"not json").unwrap();
    human_says_and_agent_stores("while the marks were unreadable").await;
    assert_eq!(
        subscribe(&[], "after the lost marks").await,
        (vec!["after the lost marks".to_owned()], 1),
        "lost marks start at the newest row and say so"
    );
}

/// mdk#3551: a scope's delivery mark outlives the connector, never moves back, keeps each
/// subscription scope apart and is owner-only. It lives beside the account database, so wiping
/// the account removes it. A record that cannot be read is left alone; one that cannot be parsed
/// is reported as lost, for every scope it held, until each scope saves a mark again.
#[test]
fn inbound_marks_persist_per_scope_and_go_with_the_account() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("agent").unwrap();
    let group = "bb".repeat(32);
    let marks = crate::inbound_marks::InboundMarks::new(home.clone());
    assert_eq!(marks.get("agent", None).unwrap(), InboundMark::Missing);
    marks.advance("agent", None, 7).unwrap();
    marks.advance("agent", None, 3).unwrap();
    marks.advance("agent", Some(&group), 2).unwrap();

    let reopened = crate::inbound_marks::InboundMarks::new(AccountHome::open(dir.path()));
    assert_eq!(reopened.get("agent", None).unwrap(), InboundMark::After(7));
    assert_eq!(
        reopened.get("agent", Some(&group)).unwrap(),
        InboundMark::After(2)
    );
    assert_eq!(
        reopened.get("agent", Some(&"cc".repeat(32))).unwrap(),
        InboundMark::Missing
    );
    let file = home.account_dir("agent").join("agent-inbound-marks.json");
    let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "the marks name groups, so only the owner reads them"
    );

    // A read error changes nothing: the mark is still there once the file can be read again.
    // A directory in the file's place fails the read even for root.
    let aside = file.with_extension("aside");
    std::fs::rename(&file, &aside).unwrap();
    std::fs::create_dir(&file).unwrap();
    assert!(reopened.get("agent", None).is_err());
    assert!(reopened.advance("agent", None, 99).is_err());
    std::fs::remove_dir(&file).unwrap();
    std::fs::rename(&aside, &file).unwrap();
    assert_eq!(reopened.get("agent", None).unwrap(), InboundMark::After(7));

    std::fs::write(&file, b"not json").unwrap();
    assert_eq!(
        reopened.get("agent", None).unwrap(),
        InboundMark::Lost,
        "lost marks are not a first run"
    );
    reopened.advance("agent", None, 9).unwrap();
    assert_eq!(reopened.get("agent", None).unwrap(), InboundMark::After(9));
    assert_eq!(
        reopened.get("agent", Some(&group)).unwrap(),
        InboundMark::Lost,
        "replacing the record keeps the other scopes' loss"
    );

    home.remove_account("agent").unwrap();
    home.create_account("agent").unwrap();
    assert_eq!(
        reopened.get("agent", None).unwrap(),
        InboundMark::Missing,
        "a re-created account starts afresh"
    );
}

#[tokio::test]
async fn connector_debug_controls_inject_inbound_and_record_final_sends() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let account_id_hex = "11".repeat(32);
    let group_id_hex = "22".repeat(32);
    let message_id_hex = "33".repeat(32);
    let sender_account_id_hex = "44".repeat(32);
    let server = tokio::spawn(serve_socket(test_config(
        dir.path(),
        socket.clone(),
        Vec::new(),
        false,
        true,
    )));

    let subscriber = connect_with_retry(&socket).await;
    let (subscriber_read, mut subscriber_write) = tokio::io::split(subscriber);
    let mut subscriber_read = BufReader::new(subscriber_read);
    let subscribe = AgentControlEnvelope::request(
        Some("req-debug-subscribe".to_owned()),
        AgentControlRequest::SubscribeInbound {
            account_id_hex: Some(account_id_hex.clone()),
            group_id_hex: Some(group_id_hex.clone()),
        },
    );
    write_frame(&mut subscriber_write, &subscribe)
        .await
        .unwrap();
    let ack: AgentControlEnvelope<AgentControlResponse> = timeout(
        CONTROL_RESPONSE_TIMEOUT,
        read_envelope(&mut subscriber_read),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(ack.payload, AgentControlResponse::Ack);

    let injected = send_control_request(
        &socket,
        "req-debug-inject",
        AgentControlRequest::DebugInjectInbound {
            account_id_hex: account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            message_id_hex: message_id_hex.clone(),
            sender_account_id_hex: sender_account_id_hex.clone(),
            text: "ping from connector".to_owned(),
        },
    )
    .await;
    assert_eq!(injected.payload, AgentControlResponse::Ack);

    let inbound = read_matching_inbound_message(&mut subscriber_read, "ping from connector").await;
    let AgentControlEvent::InboundMessage {
        account_id_hex: event_account_id_hex,
        group_id_hex: event_group_id_hex,
        message,
        ..
    } = inbound.payload
    else {
        panic!("expected debug inbound message event");
    };
    assert_eq!(event_account_id_hex, account_id_hex);
    assert_eq!(event_group_id_hex, group_id_hex);
    assert_eq!(message.message_id_hex, message_id_hex);
    assert_eq!(message.sender.account_id_hex, sender_account_id_hex);
    assert_eq!(message.text, "ping from connector");

    let sent = send_control_request(
        &socket,
        "req-debug-final",
        AgentControlRequest::SendFinal {
            account_id_hex: account_id_hex.clone(),
            group_id_hex: group_id_hex.clone(),
            text: "marmot-e2e-ok: ping from connector".to_owned(),
            reply_to_message_id_hex: Some(message_id_hex.clone()),
            idempotency_key: None,
        },
    )
    .await;
    let AgentControlResponse::FinalSent {
        message_ids_hex, ..
    } = sent.payload
    else {
        panic!("expected debug final sent response");
    };
    assert_eq!(message_ids_hex, vec![format!("{:064x}", 1)]);

    let recorded = send_control_request(
        &socket,
        "req-debug-finals",
        AgentControlRequest::DebugRecordedFinals,
    )
    .await;
    let AgentControlResponse::DebugRecordedFinals { sends } = recorded.payload else {
        panic!("expected recorded debug finals");
    };
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].account_id_hex, account_id_hex);
    assert_eq!(sends[0].group_id_hex, group_id_hex);
    assert_eq!(
        sends[0].text,
        "marmot-e2e-ok: ping from connector".to_owned()
    );
    assert_eq!(
        sends[0].reply_to_message_id_hex.as_deref(),
        Some(message_id_hex.as_str())
    );
    assert_eq!(sends[0].message_ids_hex, vec![format!("{:064x}", 1)]);

    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn connector_debug_controls_are_disabled_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        Vec::new(),
        false,
        false,
    ))
    .unwrap();
    let listener = bind_connector_socket(&socket).unwrap();

    let response = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "req-debug-disabled",
        AgentControlRequest::DebugRecordedFinals,
    )
    .await;
    let AgentControlResponse::Error { code, .. } = response.payload else {
        panic!("expected debug controls disabled error");
    };
    assert_eq!(code, "debug_controls_disabled");
}

#[tokio::test]
async fn connector_socket_updates_allowlist() {
    let dir = tempfile::tempdir().unwrap();
    let account_home = AccountHome::open(dir.path());
    let agent = account_home.create_account("agent").unwrap();
    let welcomer = account_home.create_account("welcomer").unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        Vec::new(),
        false,
        false,
    ))
    .unwrap();
    let listener = bind_connector_socket(&socket).unwrap();

    let added = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "req-allow-add",
        AgentControlRequest::AllowlistAdd {
            account_id_hex: agent.account_id_hex.clone(),
            welcomer_account_id_hex: welcomer.account_id_hex.clone(),
        },
    )
    .await;
    assert_allowlist(
        added,
        "req-allow-add",
        &agent.account_id_hex,
        &[welcomer.account_id_hex.as_str()],
    );

    let listed = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "req-allow-list",
        AgentControlRequest::AllowlistList {
            account_id_hex: agent.account_id_hex.clone(),
        },
    )
    .await;
    assert_allowlist(
        listed,
        "req-allow-list",
        &agent.account_id_hex,
        &[welcomer.account_id_hex.as_str()],
    );

    let removed = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "req-allow-remove",
        AgentControlRequest::AllowlistRemove {
            account_id_hex: agent.account_id_hex.clone(),
            welcomer_account_id_hex: welcomer.account_id_hex.clone(),
        },
    )
    .await;
    assert_allowlist(removed, "req-allow-remove", &agent.account_id_hex, &[]);
}

#[test]
fn allowlist_store_treats_corrupt_record_as_empty_and_recovers_on_write() {
    let dir = tempfile::tempdir().unwrap();
    let store = AllowlistStore::new(dir.path());
    let account_id_hex = format!("{:064x}", 1);
    let welcomer_account_id_hex = format!("{:064x}", 2);
    std::fs::create_dir_all(&store.dir).unwrap();
    std::fs::write(store.record_path(&account_id_hex), b"{not valid json").unwrap();

    assert_eq!(store.list(&account_id_hex).unwrap(), Vec::<String>::new());
    assert!(
        !store
            .contains(&account_id_hex, &welcomer_account_id_hex)
            .unwrap()
    );

    assert_eq!(
        store
            .add(&account_id_hex, &welcomer_account_id_hex)
            .unwrap(),
        vec![welcomer_account_id_hex.clone()]
    );
    assert_eq!(
        store
            .read_record(&account_id_hex)
            .unwrap()
            .welcomer_account_ids_hex,
        vec![welcomer_account_id_hex]
    );
}

#[test]
fn allowlist_store_atomic_write_replaces_stale_temp_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = AllowlistStore::new(dir.path());
    let account_id_hex = format!("{:064x}", 1);
    let welcomer_account_id_hex = format!("{:064x}", 2);
    let temp_path = store.temp_record_path(&account_id_hex);
    std::fs::create_dir_all(&store.dir).unwrap();
    std::fs::write(&temp_path, b"partial write from crashed writer").unwrap();

    store
        .write_record(&AllowlistRecord {
            account_id_hex: account_id_hex.clone(),
            invite_policy: AgentControlInvitePolicy::Allowlist,
            welcomer_account_ids_hex: vec![welcomer_account_id_hex.clone()],
        })
        .unwrap();

    assert!(!temp_path.exists());
    assert_eq!(
        store
            .read_record(&account_id_hex)
            .unwrap()
            .welcomer_account_ids_hex,
        vec![welcomer_account_id_hex]
    );
    assert_eq!(
        store
            .record_path(&account_id_hex)
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn allowlist_store_ignores_record_whose_account_id_does_not_match_path() {
    let dir = tempfile::tempdir().unwrap();
    let store = AllowlistStore::new(dir.path());
    let requested_account_id_hex = format!("{:064x}", 1);
    let other_account_id_hex = format!("{:064x}", 99);
    let welcomer_account_id_hex = format!("{:064x}", 2);
    std::fs::create_dir_all(&store.dir).unwrap();

    // A well-formed record placed at account #1's path, but whose embedded
    // `account_id_hex` claims to belong to account #99 (tampered/relocated file).
    let forged = serde_json::to_vec(&AllowlistRecord {
        account_id_hex: other_account_id_hex.clone(),
        invite_policy: AgentControlInvitePolicy::Allowlist,
        welcomer_account_ids_hex: vec![welcomer_account_id_hex.clone()],
    })
    .unwrap();
    std::fs::write(store.record_path(&requested_account_id_hex), &forged).unwrap();

    // The mismatched record must not be served as account #1's allowlist: its
    // forged welcomer must not appear and the record reads back as empty.
    let record = store.read_record(&requested_account_id_hex).unwrap();
    assert_eq!(record.account_id_hex, requested_account_id_hex);
    assert_eq!(record.welcomer_account_ids_hex, Vec::<String>::new());
    assert_eq!(
        store.list(&requested_account_id_hex).unwrap(),
        Vec::<String>::new()
    );
    assert!(
        !store
            .contains(&requested_account_id_hex, &welcomer_account_id_hex)
            .unwrap()
    );

    // A subsequent write for account #1 must land at account #1's own path and
    // leave account #99's file untouched (no redirected write).
    store
        .add(&requested_account_id_hex, &welcomer_account_id_hex)
        .unwrap();
    assert_eq!(
        store
            .read_record(&requested_account_id_hex)
            .unwrap()
            .welcomer_account_ids_hex,
        vec![welcomer_account_id_hex]
    );
    assert!(!store.record_path(&other_account_id_hex).exists());
}

#[test]
fn invite_policy_defaults_to_allowlist_for_legacy_records_and_preserves_entries() {
    let dir = tempfile::tempdir().unwrap();
    let store = AllowlistStore::new(dir.path());
    let account_id_hex = format!("{:064x}", 1);
    let welcomer_account_id_hex = format!("{:064x}", 2);
    std::fs::create_dir_all(&store.dir).unwrap();
    std::fs::write(
        store.record_path(&account_id_hex),
        serde_json::to_vec(&serde_json::json!({
            "account_id_hex": account_id_hex.clone(),
            "welcomer_account_ids_hex": [welcomer_account_id_hex.clone()]
        }))
        .unwrap(),
    )
    .unwrap();

    assert_eq!(
        store.policy(&account_id_hex).unwrap(),
        AgentControlInvitePolicy::Allowlist
    );
    assert_eq!(
        store
            .set_policy(&account_id_hex, AgentControlInvitePolicy::Deny)
            .unwrap(),
        AgentControlInvitePolicy::Deny
    );
    let record = store.read_record(&account_id_hex).unwrap();
    assert_eq!(record.invite_policy, AgentControlInvitePolicy::Deny);
    assert_eq!(
        record.welcomer_account_ids_hex,
        vec![welcomer_account_id_hex]
    );
}

#[tokio::test]
async fn connector_policy_accepts_allowed_welcomer() {
    storage_sqlite::relax_storage_for_test_process();
    let agent_dir = tempfile::tempdir().unwrap();
    let human_dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let agent_app = MarmotApp::with_relay(agent_dir.path(), relay_url.clone());
    let human_app = MarmotApp::with_relay(human_dir.path(), relay_url.clone());
    let agent_setup_runtime = MarmotAppRuntime::new(agent_app.clone());
    let human_runtime = MarmotAppRuntime::new(human_app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = agent_setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = human_runtime.create_identity(setup).await.unwrap();
    agent_setup_runtime.shutdown().await;

    let socket = agent_dir.path().join("dev").join("wn-agent.sock");
    let server = tokio::spawn(serve_socket(test_config(
        agent_dir.path(),
        socket.clone(),
        vec![relay_url],
        false,
        false,
    )));
    let added = send_control_request(
        &socket,
        "req-allow-human",
        AgentControlRequest::AllowlistAdd {
            account_id_hex: agent.account.account_id_hex.clone(),
            welcomer_account_id_hex: human.account.account_id_hex.clone(),
        },
    )
    .await;
    assert_allowlist(
        added,
        "req-allow-human",
        &agent.account.account_id_hex,
        &[human.account.account_id_hex.as_str()],
    );

    let group_id = human_runtime
        .create_group(
            &human.account.account_id_hex,
            "allowed invite",
            std::slice::from_ref(&agent.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    let group_id_hex = hex::encode(group_id.as_slice());
    wait_for_group_state(&agent_app, &agent.account.label, &group_id_hex, |group| {
        !group.pending_confirmation && !group.archived
    })
    .await;

    human_runtime.shutdown().await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn connector_policy_declines_unlisted_welcomer() {
    storage_sqlite::relax_storage_for_test_process();
    let agent_dir = tempfile::tempdir().unwrap();
    let human_dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let agent_app = MarmotApp::with_relay(agent_dir.path(), relay_url.clone());
    let human_app = MarmotApp::with_relay(human_dir.path(), relay_url.clone());
    let agent_setup_runtime = MarmotAppRuntime::new(agent_app.clone());
    let human_runtime = MarmotAppRuntime::new(human_app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = agent_setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = human_runtime.create_identity(setup).await.unwrap();
    agent_setup_runtime.shutdown().await;

    let socket = agent_dir.path().join("dev").join("wn-agent.sock");
    let server = tokio::spawn(serve_socket(test_config(
        agent_dir.path(),
        socket.clone(),
        vec![relay_url],
        false,
        false,
    )));
    assert!(matches!(
        send_control_request(&socket, "req-ready", AgentControlRequest::AccountList)
            .await
            .payload,
        AgentControlResponse::AccountList { .. }
    ));

    let group_id = human_runtime
        .create_group(
            &human.account.account_id_hex,
            "unlisted invite",
            std::slice::from_ref(&agent.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    let group_id_hex = hex::encode(group_id.as_slice());
    wait_for_group_state(&agent_app, &agent.account.label, &group_id_hex, |group| {
        !group.pending_confirmation && group.archived
    })
    .await;

    human_runtime.shutdown().await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn connector_policy_any_authenticated_direct_accepts_unlisted_direct_welcomer() {
    storage_sqlite::relax_storage_for_test_process();
    let agent_dir = tempfile::tempdir().unwrap();
    let human_dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let agent_app = MarmotApp::with_relay(agent_dir.path(), relay_url.clone());
    let human_app = MarmotApp::with_relay(human_dir.path(), relay_url.clone());
    let agent_setup_runtime = MarmotAppRuntime::new(agent_app.clone());
    let human_runtime = MarmotAppRuntime::new(human_app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = agent_setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = human_runtime.create_identity(setup).await.unwrap();
    agent_setup_runtime.shutdown().await;

    let socket = agent_dir.path().join("dev").join("wn-agent.sock");
    let server = tokio::spawn(serve_socket(test_config(
        agent_dir.path(),
        socket.clone(),
        vec![relay_url],
        false,
        false,
    )));
    let policy_response = send_control_request(
        &socket,
        "req-direct-policy",
        AgentControlRequest::InvitePolicySet {
            account_id_hex: agent.account.account_id_hex.clone(),
            policy: AgentControlInvitePolicy::AnyAuthenticatedDirect,
        },
    )
    .await;
    assert!(matches!(
        policy_response.payload,
        AgentControlResponse::InvitePolicy {
            policy: AgentControlInvitePolicy::AnyAuthenticatedDirect,
            ..
        }
    ));

    let group_id = human_runtime
        .create_group(
            &human.account.account_id_hex,
            "allow authenticated direct invite",
            std::slice::from_ref(&agent.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    let group_id_hex = hex::encode(group_id.as_slice());
    wait_for_group_state(&agent_app, &agent.account.label, &group_id_hex, |group| {
        !group.pending_confirmation && !group.archived
    })
    .await;

    human_runtime.shutdown().await;
    server.abort();
    let _ = server.await;
}

async fn assert_multiparty_invite_policy(policy: AgentControlInvitePolicy, expect_archived: bool) {
    let agent_dir = tempfile::tempdir().unwrap();
    let human_dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let agent_app = MarmotApp::with_relay(agent_dir.path(), relay_url.clone());
    let human_app = MarmotApp::with_relay(human_dir.path(), relay_url.clone());
    let agent_setup_runtime = MarmotAppRuntime::new(agent_app.clone());
    let human_runtime = MarmotAppRuntime::new(human_app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let third_setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = agent_setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = human_runtime.create_identity(setup).await.unwrap();
    let third = human_runtime.create_identity(third_setup).await.unwrap();
    agent_setup_runtime.shutdown().await;

    let socket = agent_dir.path().join("dev").join("wn-agent.sock");
    let server = tokio::spawn(serve_socket(test_config(
        agent_dir.path(),
        socket.clone(),
        vec![relay_url],
        false,
        false,
    )));
    let policy_response = send_control_request(
        &socket,
        "req-multiparty-policy",
        AgentControlRequest::InvitePolicySet {
            account_id_hex: agent.account.account_id_hex.clone(),
            policy,
        },
    )
    .await;
    assert!(matches!(
        policy_response.payload,
        AgentControlResponse::InvitePolicy {
            policy: applied_policy,
            ..
        } if applied_policy == policy
    ));

    let group_id = human_runtime
        .create_group(
            &human.account.account_id_hex,
            "authenticated multiparty invite",
            &[
                agent.account.account_id_hex.clone(),
                third.account.account_id_hex.clone(),
            ],
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    let group_id_hex = hex::encode(group_id.as_slice());
    wait_for_group_state(&agent_app, &agent.account.label, &group_id_hex, |group| {
        !group.pending_confirmation && group.archived == expect_archived
    })
    .await;

    human_runtime.shutdown().await;
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn connector_policy_any_authenticated_direct_declines_multiparty_invite() {
    storage_sqlite::relax_storage_for_test_process();
    assert_multiparty_invite_policy(AgentControlInvitePolicy::AnyAuthenticatedDirect, true).await;
}

#[tokio::test]
async fn connector_policy_any_authenticated_accepts_multiparty_invite() {
    storage_sqlite::relax_storage_for_test_process();
    assert_multiparty_invite_policy(AgentControlInvitePolicy::AnyAuthenticated, false).await;
}

#[test]
fn invite_policies_require_an_authenticated_welcomer_and_enforce_scope() {
    assert!(crate::invite_policy::invite_policy_allows(
        AgentControlInvitePolicy::AnyAuthenticated,
        true,
        false,
        false,
    ));
    assert!(!crate::invite_policy::invite_policy_allows(
        AgentControlInvitePolicy::AnyAuthenticated,
        false,
        false,
        false,
    ));
    assert!(crate::invite_policy::invite_policy_allows(
        AgentControlInvitePolicy::AnyAuthenticatedDirect,
        true,
        false,
        true,
    ));
    assert!(!crate::invite_policy::invite_policy_allows(
        AgentControlInvitePolicy::AnyAuthenticatedDirect,
        true,
        false,
        false,
    ));
    assert!(crate::invite_policy::invite_policy_allows(
        AgentControlInvitePolicy::Allowlist,
        true,
        true,
        false,
    ));
    assert!(!crate::invite_policy::invite_policy_allows(
        AgentControlInvitePolicy::Deny,
        true,
        true,
        true,
    ));
}

#[test]
fn dev_allow_any_invites_requires_debug_controls() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        Vec::new(),
        true,
        false,
    );
    config.debug_controls = false;

    let error = crate::validation::validate_control_plane_config(&config)
        .expect_err("dev allow-any must require debug controls");
    assert_eq!(error.code(), "unsafe_control_plane_config");
}

#[test]
fn dev_and_debug_controls_require_loopback_or_no_relays() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");

    for (dev_allow_any_invites, debug_controls) in [(false, true), (true, true)] {
        for relays in [
            vec!["wss://relay.eu.whitenoise.chat".to_owned()],
            vec!["ws://nostr-rs-relay:8080".to_owned()],
            vec!["wss://localhost.evil.example".to_owned()],
            vec!["http://127.0.0.1:8080".to_owned()],
            vec!["not-a-url".to_owned()],
            vec![
                "ws://127.0.0.1:8080".to_owned(),
                "wss://relay.example".to_owned(),
            ],
        ] {
            let config = test_config(
                dir.path(),
                socket.clone(),
                relays.clone(),
                dev_allow_any_invites,
                debug_controls,
            );
            let error = crate::validation::validate_control_plane_config(&config)
                .expect_err("non-loopback or invalid relays must be rejected in dev/debug mode");
            assert_eq!(error.code(), "unsafe_control_plane_config");
            assert!(
                matches!(
                    error,
                    crate::ConnectorError::UnsafeControlPlaneConfig(
                        "dev and debug controls require loopback relays or --no-default-relays"
                    )
                ),
                "unexpected error for {relays:?}: {error:?}"
            );
        }

        for relays in [
            vec!["ws://127.0.0.1:8080".to_owned()],
            vec!["wss://localhost:8443".to_owned()],
        ] {
            let mut config = test_config(
                dir.path(),
                socket.clone(),
                relays.clone(),
                dev_allow_any_invites,
                debug_controls,
            );
            config.allow_loopback_relays = false;
            let error = crate::validation::validate_control_plane_config(&config)
                .expect_err("loopback relays in dev/debug mode must require allow_loopback_relays");
            assert_eq!(error.code(), "unsafe_control_plane_config");
            assert!(
                matches!(
                    error,
                    crate::ConnectorError::UnsafeControlPlaneConfig(
                        "dev and debug controls with relays require --allow-loopback-relays"
                    )
                ),
                "unexpected error for {relays:?}: {error:?}"
            );
        }

        for allow_loopback in [false, true] {
            let mut config = test_config(
                dir.path(),
                socket.clone(),
                Vec::new(),
                dev_allow_any_invites,
                debug_controls,
            );
            config.allow_loopback_relays = allow_loopback;
            crate::validation::validate_control_plane_config(&config).unwrap();
        }

        let valid_loopback = test_config(
            dir.path(),
            socket.clone(),
            vec![
                "ws://127.0.0.1:8080".to_owned(),
                "ws://localhost:8081".to_owned(),
                "ws://[::1]:8082".to_owned(),
                "wss://127.0.0.1:8443".to_owned(),
            ],
            dev_allow_any_invites,
            debug_controls,
        );
        crate::validation::validate_control_plane_config(&valid_loopback).unwrap();
    }
}

#[tokio::test]
async fn connector_open_and_serve_socket_enforce_dev_relay_guard() {
    for (dev_allow_any_invites, debug_controls) in [(false, true), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("dev").join("wn-agent.sock");
        let config = test_config(
            dir.path(),
            socket.clone(),
            vec!["wss://relay.eu.whitenoise.chat".to_owned()],
            dev_allow_any_invites,
            debug_controls,
        );

        let Err(open_err) = AgentConnector::open(config.clone()) else {
            panic!("AgentConnector::open must reject public relays in dev/debug mode");
        };
        assert!(matches!(
            open_err,
            crate::ConnectorError::UnsafeControlPlaneConfig(
                "dev and debug controls require loopback relays or --no-default-relays"
            )
        ));

        let serve_err = serve_socket(config)
            .await
            .expect_err("serve_socket must reject public relays in dev/debug mode");
        assert!(matches!(
            serve_err,
            crate::ConnectorError::UnsafeControlPlaneConfig(
                "dev and debug controls require loopback relays or --no-default-relays"
            )
        ));
        assert!(
            !socket.exists(),
            "serve_socket must fail before binding socket"
        );
    }

    let offline_dir = tempfile::tempdir().unwrap();
    let mut offline_config = test_config(
        offline_dir.path(),
        offline_dir.path().join("dev").join("wn-agent.sock"),
        Vec::new(),
        false,
        true,
    );
    offline_config.allow_loopback_relays = false;
    let offline_connector = AgentConnector::open(offline_config).unwrap();
    drop(offline_connector);

    let loopback_dir = tempfile::tempdir().unwrap();
    let loopback_config = test_config(
        loopback_dir.path(),
        loopback_dir.path().join("dev").join("wn-agent.sock"),
        vec!["ws://127.0.0.1:8080".to_owned()],
        true,
        true,
    );
    let loopback_connector = AgentConnector::open(loopback_config).unwrap();
    drop(loopback_connector);
}

#[tokio::test]
async fn connector_open_rejects_persisted_non_loopback_account_relays_under_dev_controls() {
    storage_sqlite::relax_storage_for_test_process();

    // Case 1: Persisted public relay in an existing home fails AgentConnector::open.
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let home = AccountHome::open(dir.path());
    let account = home.create_account("agent").unwrap();
    {
        let connector = AgentConnector::open(test_config(
            dir.path(),
            socket.clone(),
            Vec::new(),
            false,
            false,
        ))
        .unwrap();
        let mut lists = marmot_app::AccountRelayListStatus::empty();
        let public_relay = "wss://relay.eu.whitenoise.chat".to_owned();
        lists.nip65.relays = vec![public_relay.clone()];
        lists.nip65.read_relays = vec![public_relay.clone()];
        lists.nip65.write_relays = vec![public_relay.clone()];
        lists.inbox.relays = vec![public_relay];
        lists.refresh();
        connector
            .app
            .directory()
            .remember_directory_relay_lists(&account.account_id_hex, &lists)
            .unwrap();
    }

    for dev_allow_any in [false, true] {
        let Err(err) = AgentConnector::open(test_config(
            dir.path(),
            socket.clone(),
            Vec::new(),
            dev_allow_any,
            true,
        )) else {
            panic!("open must reject persisted public account relays in dev/debug mode");
        };
        assert!(matches!(
            err,
            crate::ConnectorError::UnsafeControlPlaneConfig(
                "dev and debug controls require loopback relays or --no-default-relays"
            )
        ));
    }

    // Case 2: Persisted loopback relay requires allow_loopback_relays=true.
    let loopback_dir = tempfile::tempdir().unwrap();
    let loopback_socket = loopback_dir.path().join("dev").join("wn-agent.sock");
    let loopback_home = AccountHome::open(loopback_dir.path());
    let loopback_account = loopback_home.create_account("agent").unwrap();
    {
        let connector = AgentConnector::open(test_config(
            loopback_dir.path(),
            loopback_socket.clone(),
            Vec::new(),
            false,
            false,
        ))
        .unwrap();
        let mut lists = marmot_app::AccountRelayListStatus::empty();
        let local_relay = "ws://127.0.0.1:28080".to_owned();
        lists.nip65.relays = vec![local_relay.clone()];
        lists.nip65.read_relays = vec![local_relay.clone()];
        lists.nip65.write_relays = vec![local_relay.clone()];
        lists.inbox.relays = vec![local_relay];
        lists.refresh();
        connector
            .app
            .directory()
            .remember_directory_relay_lists(&loopback_account.account_id_hex, &lists)
            .unwrap();
    }

    let mut disallowed_loopback = test_config(
        loopback_dir.path(),
        loopback_socket.clone(),
        Vec::new(),
        false,
        true,
    );
    disallowed_loopback.allow_loopback_relays = false;
    let Err(err) = AgentConnector::open(disallowed_loopback) else {
        panic!("open must require allow_loopback_relays for persisted loopback relays");
    };
    assert!(matches!(
        err,
        crate::ConnectorError::UnsafeControlPlaneConfig(
            "dev and debug controls with relays require --allow-loopback-relays"
        )
    ));

    let allowed_loopback = test_config(
        loopback_dir.path(),
        loopback_socket,
        Vec::new(),
        false,
        true,
    );
    let _connector = AgentConnector::open(allowed_loopback).unwrap();
}

#[tokio::test]
async fn connector_relay_list_add_rejects_non_loopback_under_dev_controls() {
    let dir = tempfile::tempdir().unwrap();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        Vec::new(),
        false,
        true,
    ))
    .unwrap();

    for relay_type in [
        agent_control::AgentControlRelayListType::Nip65,
        agent_control::AgentControlRelayListType::Inbox,
    ] {
        let error = connector
            .relay_list_edit_response(crate::relays::RelayListEdit {
                account_id_hex: account.account_id_hex.clone(),
                relay_type,
                url: "wss://relay.eu.whitenoise.chat".to_owned(),
                direction: agent_control::AgentControlRelayListDirection::Both,
                add: true,
            })
            .await
            .expect_err("adding a non-loopback relay in dev/debug mode must fail closed");
        assert!(matches!(
            error,
            crate::ConnectorError::UnsafeControlPlaneConfig(
                "dev and debug controls require loopback relays or --no-default-relays"
            )
        ));
    }

    let group_error = connector
        .create_group_response(
            &account.account_id_hex,
            "dev-group".to_owned(),
            Vec::new(),
            Vec::new(),
            None,
            Some(vec!["wss://relay.eu.whitenoise.chat".to_owned()]),
        )
        .await
        .expect_err("creating a group with public relays in dev/debug mode must fail closed");
    assert!(matches!(
        group_error,
        crate::ConnectorError::UnsafeControlPlaneConfig(
            "dev and debug controls require loopback relays or --no-default-relays"
        )
    ));
    drop(connector);

    let no_loopback_dir = tempfile::tempdir().unwrap();
    let no_loopback_home = AccountHome::open(no_loopback_dir.path());
    let no_loopback_account = no_loopback_home.create_account("agent").unwrap();
    let mut no_loopback_config = test_config(
        no_loopback_dir.path(),
        no_loopback_dir.path().join("dev").join("wn-agent.sock"),
        Vec::new(),
        false,
        true,
    );
    no_loopback_config.allow_loopback_relays = false;
    let no_loopback_connector = AgentConnector::open(no_loopback_config).unwrap();

    let error = no_loopback_connector
        .relay_list_edit_response(crate::relays::RelayListEdit {
            account_id_hex: no_loopback_account.account_id_hex.clone(),
            relay_type: agent_control::AgentControlRelayListType::Nip65,
            url: "wss://127.0.0.1:8443".to_owned(),
            direction: agent_control::AgentControlRelayListDirection::Both,
            add: true,
        })
        .await
        .expect_err("adding a loopback relay without allow_loopback_relays must fail closed");
    assert!(matches!(
        error,
        crate::ConnectorError::UnsafeControlPlaneConfig(
            "dev and debug controls with relays require --allow-loopback-relays"
        )
    ));

    let group_loopback_error = no_loopback_connector
        .create_group_response(
            &no_loopback_account.account_id_hex,
            "dev-group".to_owned(),
            Vec::new(),
            Vec::new(),
            None,
            Some(vec!["ws://127.0.0.1:8080".to_owned()]),
        )
        .await
        .expect_err(
            "creating a group with loopback relays without allow_loopback_relays must fail closed",
        );
    assert!(matches!(
        group_loopback_error,
        crate::ConnectorError::UnsafeControlPlaneConfig(
            "dev and debug controls with relays require --allow-loopback-relays"
        )
    ));
}

fn seed_persisted_group_routes_for_dev_guard_test(
    home_dir: &Path,
    account: &marmot_account::AccountSummary,
    current_relays: Vec<String>,
    prior_routes: Vec<storage_sqlite::StoredNostrRoute>,
) {
    use sha2::{Digest, Sha256};

    let keys = AccountHome::open(home_dir)
        .load_signing_keys(&account.label)
        .unwrap();
    let mut digest = Sha256::new();
    digest.update(b"marmot-app-sqlcipher-key-v1");
    digest.update(account.label.as_bytes());
    digest.update(keys.public_key().to_bytes());
    digest.update(zeroize::Zeroizing::new(keys.secret_key().to_secret_bytes()));
    let key = storage_sqlite::SqlCipherKey::new(hex::encode(digest.finalize())).unwrap();
    let handle = storage_sqlite::SqliteAccountStorage::open_encrypted(
        AccountHome::open(home_dir)
            .account_dir(&account.label)
            .join("session.sqlite"),
        &key,
    )
    .unwrap();
    let routing_bytes = cgka_traits::encode_nostr_routing_v1(
        &cgka_traits::NostrRoutingV1::new([0x11; 32], current_relays).unwrap(),
    )
    .unwrap();
    handle
        .app_storage()
        .save_account_projection_state(
            &storage_sqlite::StoredAccountState {
                label: account.label.clone(),
                groups: vec![storage_sqlite::StoredAccountGroup {
                    group_id_hex: "aa".repeat(16),
                    endpoint: String::new(),
                    profile_name: String::new(),
                    profile_description: String::new(),
                    image_hash_hex: String::new(),
                    image_key_hex: String::new(),
                    image_nonce_hex: String::new(),
                    image_upload_key_hex: String::new(),
                    image_media_type: None,
                    admin_keys_hex: String::new(),
                    archived: false,
                    pending_confirmation: false,
                    member_count: None,
                    direct_member_ids_hex: None,
                    presentation_member_ids_hex: None,
                    welcomer_account_id_hex: None,
                    via_welcome_message_id_hex: None,
                    nostr_routing_last_epoch: 1,
                    prior_nostr_routes: prior_routes,
                    self_membership: Default::default(),
                    reinitialized: false,
                    components: vec![storage_sqlite::StoredAccountGroupComponent {
                        component_id: cgka_traits::NOSTR_ROUTING_COMPONENT_ID,
                        component_name: cgka_traits::NOSTR_ROUTING_COMPONENT.to_owned(),
                        component_data_hex: hex::encode(routing_bytes),
                    }],
                }],
                ..Default::default()
            },
            100,
            300,
        )
        .unwrap();
    handle.close().unwrap();
}

#[tokio::test]
async fn connector_open_rejects_persisted_public_group_and_prior_routes_in_dev_mode() {
    storage_sqlite::relax_storage_for_test_process();

    // Case A: Account relay lists are loopback, but an active group has a public current route.
    let dir_current = tempfile::tempdir().unwrap();
    let socket_current = dir_current.path().join("dev").join("wn-agent.sock");
    let account_current = AccountHome::open(dir_current.path())
        .create_account("agent")
        .unwrap();
    {
        let connector = AgentConnector::open(test_config(
            dir_current.path(),
            socket_current.clone(),
            Vec::new(),
            false,
            false,
        ))
        .unwrap();
        let mut lists = marmot_app::AccountRelayListStatus::empty();
        let local_relay = "ws://127.0.0.1:28080".to_owned();
        lists.nip65.relays = vec![local_relay.clone()];
        lists.nip65.read_relays = vec![local_relay.clone()];
        lists.nip65.write_relays = vec![local_relay.clone()];
        lists.inbox.relays = vec![local_relay];
        lists.refresh();
        connector
            .app
            .directory()
            .remember_directory_relay_lists(&account_current.account_id_hex, &lists)
            .unwrap();
        connector.runtime.shutdown_and_close().await.unwrap();
    }
    seed_persisted_group_routes_for_dev_guard_test(
        dir_current.path(),
        &account_current,
        vec!["wss://relay.eu.whitenoise.chat".to_owned()],
        Vec::new(),
    );
    let Err(err) = AgentConnector::open(test_config(
        dir_current.path(),
        socket_current,
        Vec::new(),
        false,
        true,
    )) else {
        panic!("open must reject persisted public current group routes in dev/debug mode");
    };
    assert!(matches!(
        err,
        crate::ConnectorError::UnsafeControlPlaneConfig(
            "dev and debug controls require loopback relays or --no-default-relays"
        )
    ));

    // Case B: Account lists and current group route are loopback, but retained prior_nostr_routes has a public relay.
    let dir_prior = tempfile::tempdir().unwrap();
    let socket_prior = dir_prior.path().join("dev").join("wn-agent.sock");
    let account_prior = AccountHome::open(dir_prior.path())
        .create_account("agent")
        .unwrap();
    {
        let connector = AgentConnector::open(test_config(
            dir_prior.path(),
            socket_prior.clone(),
            Vec::new(),
            false,
            false,
        ))
        .unwrap();
        let mut lists = marmot_app::AccountRelayListStatus::empty();
        let local_relay = "ws://127.0.0.1:28080".to_owned();
        lists.nip65.relays = vec![local_relay.clone()];
        lists.nip65.read_relays = vec![local_relay.clone()];
        lists.nip65.write_relays = vec![local_relay.clone()];
        lists.inbox.relays = vec![local_relay];
        lists.refresh();
        connector
            .app
            .directory()
            .remember_directory_relay_lists(&account_prior.account_id_hex, &lists)
            .unwrap();
        connector.runtime.shutdown_and_close().await.unwrap();
    }
    seed_persisted_group_routes_for_dev_guard_test(
        dir_prior.path(),
        &account_prior,
        vec!["ws://127.0.0.1:28080".to_owned()],
        vec![storage_sqlite::StoredNostrRoute {
            nostr_group_id_hex: "22".repeat(32),
            relays: vec!["wss://relay.eu.whitenoise.chat".to_owned()],
            last_epoch: 1,
            replaced_at: Some(100),
        }],
    );
    let Err(err) = AgentConnector::open(test_config(
        dir_prior.path(),
        socket_prior,
        Vec::new(),
        false,
        true,
    )) else {
        panic!("open must reject persisted public prior_nostr_routes in dev/debug mode");
    };
    assert!(matches!(
        err,
        crate::ConnectorError::UnsafeControlPlaneConfig(
            "dev and debug controls require loopback relays or --no-default-relays"
        )
    ));
}

#[tokio::test]
async fn connector_start_rejects_discovered_public_outbox_in_dev_mode() {
    use nostr_relay_builder::prelude::{
        EventBuilder, Keys, Kind, MemoryDatabase, MemoryDatabaseOptions, NostrDatabase,
        RelayBuilder, Tag,
    };

    storage_sqlite::relax_storage_for_test_process();

    let keys = Keys::parse(IMPORTED_IDENTITY_SECRET_HEX).unwrap();
    let nip65 = EventBuilder::new(Kind::RelayList, "")
        .tags([Tag::parse(["r", "wss://relay.public.example"]).unwrap()])
        .sign_with_keys(&keys)
        .unwrap();
    let database = MemoryDatabase::with_opts(MemoryDatabaseOptions {
        events: true,
        max_events: Some(16),
    });
    database.save_event(&nip65).await.unwrap();
    let relay = nostr_relay_builder::LocalRelay::new(RelayBuilder::default().database(database));
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();

    let dir = tempfile::tempdir().unwrap();
    crate::identity::import_existing_identity_secret(
        dir.path(),
        "agent",
        IMPORTED_IDENTITY_SECRET_HEX,
        None,
    )
    .unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url],
        false,
        true,
    ))
    .unwrap();

    let result = timeout(Duration::from_secs(5), connector.start())
        .await
        .expect("discovered public outbox must not be dialed in loopback-only dev mode");
    assert!(
        matches!(
            result,
            Err(crate::ConnectorError::UnsafeControlPlaneConfig(
                "dev and debug controls require loopback relays or --no-default-relays"
            ))
        ),
        "unexpected start result: {result:?}"
    );
    connector.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test]
async fn connector_start_reconciles_existing_allowed_pending_invite() {
    storage_sqlite::relax_storage_for_test_process();
    let setup = setup_existing_pending_invite("existing pending invite").await;
    let connector = AgentConnector::open(test_config(
        setup.dir.path(),
        setup.dir.path().join("dev").join("wn-agent.sock"),
        vec![setup.relay_url.clone()],
        false,
        false,
    ))
    .unwrap();
    connector
        .allowlist_add_response(&setup.agent_account_id_hex, &setup.human_account_id_hex)
        .unwrap();

    connector.start().await.unwrap();

    wait_for_group_state(
        &setup.app,
        &setup.agent_label,
        &setup.group_id_hex,
        |group| !group.pending_confirmation && !group.archived,
    )
    .await;

    connector.runtime.shutdown().await;
}

#[tokio::test]
async fn connector_start_reconciles_existing_unlisted_pending_invite_by_declining() {
    storage_sqlite::relax_storage_for_test_process();
    let setup = setup_existing_pending_invite("existing unlisted pending invite").await;
    let connector = AgentConnector::open(test_config(
        setup.dir.path(),
        setup.dir.path().join("dev").join("wn-agent.sock"),
        vec![setup.relay_url.clone()],
        false,
        false,
    ))
    .unwrap();

    connector.start().await.unwrap();

    wait_for_group_state(
        &setup.app,
        &setup.agent_label,
        &setup.group_id_hex,
        |group| !group.pending_confirmation && group.archived,
    )
    .await;

    connector.runtime.shutdown().await;
}

#[test]
fn invite_policy_retry_state_uses_capped_backoff_and_prunes_non_pending() {
    let mut retry_state = crate::validation::InvitePolicyRetryState::default();
    let key = crate::validation::InvitePolicyKey::new("aa", "bb");
    let other_key = crate::validation::InvitePolicyKey::new("cc", "dd");
    let now = tokio::time::Instant::now();

    assert!(retry_state.is_due(&key, now));
    let (attempts, delay) = retry_state.record_failure_with(
        key.clone(),
        now,
        crate::INVITE_POLICY_RETRY_BASE,
        crate::INVITE_POLICY_RETRY_MAX,
    );
    assert_eq!(attempts, 1);
    assert_eq!(delay, crate::INVITE_POLICY_RETRY_BASE);
    assert!(!retry_state.is_due(&key, now + delay - Duration::from_millis(1)));
    assert!(retry_state.is_due(&key, now + delay));

    let (attempts, delay) = retry_state.record_failure_with(
        key.clone(),
        now + delay,
        crate::INVITE_POLICY_RETRY_BASE,
        crate::INVITE_POLICY_RETRY_MAX,
    );
    assert_eq!(attempts, 2);
    assert_eq!(delay, crate::INVITE_POLICY_RETRY_BASE * 2);

    let mut current = now;
    let mut capped_delay = delay;
    for expected_attempt in 3..=20 {
        current += capped_delay;
        let (attempts, delay) = retry_state.record_failure_with(
            key.clone(),
            current,
            crate::INVITE_POLICY_RETRY_BASE,
            crate::INVITE_POLICY_RETRY_MAX,
        );
        assert_eq!(attempts, expected_attempt);
        assert!(delay <= crate::INVITE_POLICY_RETRY_MAX);
        capped_delay = delay;
    }
    assert_eq!(capped_delay, crate::INVITE_POLICY_RETRY_MAX);

    retry_state.record_failure_with(
        other_key.clone(),
        now,
        crate::INVITE_POLICY_RETRY_BASE,
        crate::INVITE_POLICY_RETRY_MAX,
    );
    retry_state.retain_pending(&HashSet::from([key.clone()]));
    assert!(retry_state.failures.contains_key(&key));
    assert!(!retry_state.failures.contains_key(&other_key));

    retry_state.clear(&key);
    assert!(retry_state.is_due(&key, now));
}

#[test]
fn invite_policy_retry_state_reports_next_due_wake() {
    let mut retry_state = crate::validation::InvitePolicyRetryState::default();
    let key_a = crate::validation::InvitePolicyKey::new("aa", "11");
    let key_b = crate::validation::InvitePolicyKey::new("bb", "22");
    let now = tokio::time::Instant::now();

    assert!(!retry_state.has_pending());
    assert_eq!(retry_state.next_due(), None);

    retry_state.record_failure_with(
        key_a.clone(),
        now,
        crate::INVITE_POLICY_RETRY_BASE,
        crate::INVITE_POLICY_RETRY_MAX,
    );
    assert!(retry_state.has_pending());
    assert_eq!(
        retry_state.next_due(),
        Some(now + crate::INVITE_POLICY_RETRY_BASE)
    );

    // A second, later failure must not move the earliest wake earlier.
    retry_state.record_failure_with(
        key_b.clone(),
        now + Duration::from_millis(500),
        crate::INVITE_POLICY_RETRY_BASE,
        crate::INVITE_POLICY_RETRY_MAX,
    );
    assert_eq!(
        retry_state.next_due(),
        Some(now + crate::INVITE_POLICY_RETRY_BASE)
    );

    retry_state.record_failure_with(
        key_a.clone(),
        now + Duration::from_millis(500),
        crate::INVITE_POLICY_RETRY_BASE,
        crate::INVITE_POLICY_RETRY_MAX,
    );
    assert_eq!(
        retry_state.next_due(),
        Some(now + Duration::from_millis(500) + crate::INVITE_POLICY_RETRY_BASE)
    );

    retry_state.clear(&key_b);
    // key_a's second failure carries the doubled backoff.
    assert_eq!(
        retry_state.next_due(),
        Some(now + Duration::from_millis(500) + crate::INVITE_POLICY_RETRY_BASE * 2)
    );
    retry_state.clear(&key_a);
    assert!(!retry_state.has_pending());
    assert_eq!(retry_state.next_due(), None);
}

#[tokio::test]
async fn connector_socket_creates_local_account() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        Vec::new(),
        false,
        false,
    ))
    .unwrap();
    let listener = bind_connector_socket(&socket).unwrap();
    let server = tokio::spawn(async move { connector.serve_once(&listener).await });

    let client = UnixStream::connect(&socket).await.unwrap();
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut client_read = BufReader::new(client_read);
    let request = AgentControlEnvelope::request(
        Some("req-create".to_owned()),
        AgentControlRequest::AccountCreate {
            label: Some("agent".to_owned()),
            publish_key_package: false,
        },
    );
    write_frame(&mut client_write, &request).await.unwrap();

    let response: AgentControlEnvelope<AgentControlResponse> =
        read_envelope(&mut client_read).await.unwrap().unwrap();
    assert_eq!(response.id.as_deref(), Some("req-create"));
    let AgentControlResponse::AccountCreated { account } = response.payload else {
        panic!("expected account created response");
    };
    assert_eq!(account.label, "agent");
    assert!(account.local_signing);

    let stored = AccountHome::open(dir.path()).account("agent").unwrap();
    assert_eq!(stored.account_id_hex, account.account_id_hex);

    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn connector_socket_publishes_key_package() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        vec![relay_url.clone()],
        false,
        false,
    ))
    .unwrap();
    let listener = bind_connector_socket(&socket).unwrap();
    let server = tokio::spawn(async move { connector.serve_once(&listener).await });

    let client = UnixStream::connect(&socket).await.unwrap();
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut client_read = BufReader::new(client_read);
    let request = AgentControlEnvelope::request(
        Some("req-publish".to_owned()),
        AgentControlRequest::AccountPublishKeyPackage {
            account_id_hex: account.account_id_hex.clone(),
        },
    );
    write_frame(&mut client_write, &request).await.unwrap();

    let response: AgentControlEnvelope<AgentControlResponse> =
        read_envelope(&mut client_read).await.unwrap().unwrap();
    assert_eq!(response.id.as_deref(), Some("req-publish"));
    let AgentControlResponse::KeyPackagePublished {
        account_id_hex,
        key_package_bytes,
    } = response.payload.clone()
    else {
        panic!(
            "expected key package published response, got {:?}",
            response.payload
        );
    };
    assert_eq!(account_id_hex, account.account_id_hex);
    assert!(key_package_bytes > 0);
    let fetched = app
        .directory()
        .fetch_latest_key_package_for_account_id(
            &account.account_id_hex,
            vec![crate::validation::endpoint(&relay_url)],
        )
        .await
        .unwrap();
    assert_eq!(key_package_bytes, fetched.key_package.bytes().len());

    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn connector_socket_publishes_profile_metadata() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        vec![relay_url.clone()],
        false,
        false,
    ))
    .unwrap();
    let listener = bind_connector_socket(&socket).unwrap();
    let server = tokio::spawn(async move { connector.serve_once(&listener).await });

    let client = UnixStream::connect(&socket).await.unwrap();
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut client_read = BufReader::new(client_read);
    let request = AgentControlEnvelope::request(
        Some("req-profile".to_owned()),
        AgentControlRequest::AccountPublishProfile {
            account_id_hex: account.account_id_hex.clone(),
            name: "  Hermes Agent  ".to_owned(),
            display_name: None,
            about: None,
            picture: None,
            nip05: None,
            lud16: None,
        },
    );
    write_frame(&mut client_write, &request).await.unwrap();

    let response: AgentControlEnvelope<AgentControlResponse> =
        read_envelope(&mut client_read).await.unwrap().unwrap();
    assert_eq!(response.id.as_deref(), Some("req-profile"));
    let AgentControlResponse::ProfilePublished {
        account_id_hex,
        name,
        display_name,
    } = response.payload.clone()
    else {
        panic!(
            "expected profile published response, got {:?}",
            response.payload
        );
    };
    assert_eq!(account_id_hex, account.account_id_hex);
    assert_eq!(name, "Hermes Agent");
    assert_eq!(display_name.as_deref(), Some("Hermes Agent"));

    app.directory()
        .refresh_profile_for_account_id(
            &account.account_id_hex,
            vec![crate::validation::endpoint(&relay_url)],
        )
        .await
        .unwrap();
    let profile = app
        .directory()
        .directory_entry_for_account_id(&account.account_id_hex)
        .unwrap()
        .and_then(|entry| entry.profile)
        .expect("published profile");
    assert_eq!(profile.name.as_deref(), Some("Hermes Agent"));
    assert_eq!(profile.display_name.as_deref(), Some("Hermes Agent"));

    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn connector_profile_publish_preserves_fields_the_request_did_not_name() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url.clone()],
        false,
        false,
    ))
    .unwrap();

    connector
        .publish_profile_response(
            &account.account_id_hex,
            "Hermes Agent".to_owned(),
            Some("Hermes Agent".to_owned()),
            ProfileUpdateFields {
                about: Some("Day family assistant.".to_owned()),
                picture: Some("https://example.com/avatar.png".to_owned()),
                nip05: Some("holly@example.com".to_owned()),
                lud16: Some("holly@example.com".to_owned()),
            },
        )
        .await
        .unwrap();

    // kind:0 is replaceable, so a publish that names only the display name must
    // leave every other published field alone.
    connector
        .publish_profile_response(
            &account.account_id_hex,
            "Holly Day".to_owned(),
            Some("Holly Day".to_owned()),
            ProfileUpdateFields::default(),
        )
        .await
        .unwrap();

    app.directory()
        .refresh_profile_for_account_id(
            &account.account_id_hex,
            vec![crate::validation::endpoint(&relay_url)],
        )
        .await
        .unwrap();
    let profile = app
        .directory()
        .directory_entry_for_account_id(&account.account_id_hex)
        .unwrap()
        .and_then(|entry| entry.profile)
        .expect("published profile");
    assert_eq!(profile.name.as_deref(), Some("Holly Day"));
    assert_eq!(profile.display_name.as_deref(), Some("Holly Day"));
    assert_eq!(profile.about.as_deref(), Some("Day family assistant."));
    assert_eq!(
        profile.picture.as_deref(),
        Some("https://example.com/avatar.png")
    );
    assert_eq!(profile.nip05.as_deref(), Some("holly@example.com"));
    assert_eq!(profile.lud16.as_deref(), Some("holly@example.com"));
}

#[tokio::test]
async fn connector_profile_publish_falls_back_to_the_cached_profile_when_the_read_relays_hold_none()
{
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    // The account published through one relay; a later connector reads and
    // publishes through another. Re-bootstrapping with new `--relay` values is
    // exactly this shape (#1966): the profile exists, just not on the relays this
    // request reads.
    let published_relay = MockRelay::run().await.unwrap();
    let published_url = published_relay.url().await.to_string();
    let read_relay = MockRelay::run().await.unwrap();
    let read_url = read_relay.url().await.to_string();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let app = MarmotApp::with_relay(dir.path(), published_url.clone());
    let published_endpoint = crate::validation::endpoint(&published_url);

    app.publish_user_profile(
        &account.label,
        UserProfileMetadata {
            name: Some("Hermes Agent".to_owned()),
            display_name: Some("Hermes Agent".to_owned()),
            about: Some("Day family assistant.".to_owned()),
            picture: Some("https://example.com/avatar.png".to_owned()),
            created_at: 42,
            ..UserProfileMetadata::default()
        },
        AccountRelayListBootstrap::new(
            vec![published_endpoint.clone()],
            vec![published_endpoint.clone()],
        ),
    )
    .await
    .unwrap();
    // The published profile reaches the local cache the way it does on a real
    // device: a directory refresh remembers what the relay holds.
    app.directory()
        .refresh_profile_for_account_id(&account.account_id_hex, vec![published_endpoint.clone()])
        .await
        .unwrap();
    assert_eq!(
        app.directory()
            .directory_entry_for_account_id(&account.account_id_hex)
            .unwrap()
            .and_then(|entry| entry.profile)
            .and_then(|profile| profile.about),
        Some("Day family assistant.".to_owned()),
        "cached profile before the read that finds nothing"
    );

    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![read_url.clone()],
        false,
        false,
    ))
    .unwrap();

    // The read through the connector's relays finds no kind:0 for the account, so
    // the locally cached profile is the only thing that can keep `about` and
    // `picture` from being wiped by this publish.
    connector
        .publish_profile_response(
            &account.account_id_hex,
            "Holly Day".to_owned(),
            Some("Holly Day".to_owned()),
            ProfileUpdateFields::default(),
        )
        .await
        .unwrap();

    app.directory()
        .refresh_profile_for_account_id(
            &account.account_id_hex,
            vec![crate::validation::endpoint(&read_url)],
        )
        .await
        .unwrap();
    let profile = app
        .directory()
        .directory_entry_for_account_id(&account.account_id_hex)
        .unwrap()
        .and_then(|entry| entry.profile)
        .expect("published profile");
    assert_eq!(profile.name.as_deref(), Some("Holly Day"));
    assert_eq!(profile.display_name.as_deref(), Some("Holly Day"));
    assert_eq!(profile.about.as_deref(), Some("Day family assistant."));
    assert_eq!(
        profile.picture.as_deref(),
        Some("https://example.com/avatar.png")
    );
    // The values above come from the second publish, not from the seeded one.
    assert!(profile.created_at > 42);
}

#[tokio::test]
async fn connector_profile_publish_prefers_the_newer_cached_profile_over_a_lagging_relay() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    // A read relay can be *stale* rather than empty: it keeps serving the
    // pre-edit kind:0 while the newer edit is already in the local directory
    // cache. Starting from the relay's older copy republishes the fields it
    // holds over the local edit, which is the same erasure from the other side.
    let lagging_relay = MockRelay::run().await.unwrap();
    let lagging_url = lagging_relay.url().await.to_string();
    let current_relay = MockRelay::run().await.unwrap();
    let current_url = current_relay.url().await.to_string();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let app = MarmotApp::with_relay(dir.path(), lagging_url.clone());
    let lagging_endpoint = crate::validation::endpoint(&lagging_url);
    let current_endpoint = crate::validation::endpoint(&current_url);

    // What the lagging relay holds and will keep returning to the read below.
    app.publish_user_profile(
        &account.label,
        UserProfileMetadata {
            name: Some("Hermes Agent".to_owned()),
            display_name: Some("Hermes Agent".to_owned()),
            about: Some("Old about.".to_owned()),
            picture: Some("https://example.com/old.png".to_owned()),
            created_at: 42,
            ..UserProfileMetadata::default()
        },
        AccountRelayListBootstrap::new(
            vec![lagging_endpoint.clone()],
            vec![lagging_endpoint.clone()],
        ),
    )
    .await
    .unwrap();
    // The newer edit, published where the lagging relay cannot see it. A
    // profile's `created_at` is the event timestamp the relay hands back, so
    // the lagging copy is at best same-second and never strictly newer.
    app.publish_user_profile(
        &account.label,
        UserProfileMetadata {
            name: Some("Hermes Agent".to_owned()),
            display_name: Some("Hermes Agent".to_owned()),
            about: Some("Day family assistant.".to_owned()),
            picture: Some("https://example.com/new.png".to_owned()),
            created_at: 4242,
            ..UserProfileMetadata::default()
        },
        AccountRelayListBootstrap::new(
            vec![current_endpoint.clone()],
            vec![current_endpoint.clone()],
        ),
    )
    .await
    .unwrap();
    // The newer edit reaches the cache the way it does on a real device: a
    // directory refresh remembers what the current relay holds.
    app.directory()
        .refresh_profile_for_account_id(&account.account_id_hex, vec![current_endpoint.clone()])
        .await
        .unwrap();
    let cached = app
        .directory()
        .directory_entry_for_account_id(&account.account_id_hex)
        .unwrap()
        .and_then(|entry| entry.profile)
        .expect("cached profile before the stale read");
    assert_eq!(cached.about.as_deref(), Some("Day family assistant."));
    assert_eq!(
        cached.picture.as_deref(),
        Some("https://example.com/new.png"),
        "cached profile before the stale read"
    );

    // Pin the premise: the copy this publish reads is the older one, and the
    // cache is not older than it.
    let read_copy = app
        .directory()
        .fetch_current_user_profile_for_account_id(
            &account.account_id_hex,
            vec![lagging_endpoint.clone()],
        )
        .await
        .unwrap()
        .expect("lagging relay copy");
    assert_eq!(read_copy.about.as_deref(), Some("Old about."));
    assert_eq!(
        read_copy.picture.as_deref(),
        Some("https://example.com/old.png")
    );
    assert!(cached.created_at >= read_copy.created_at);

    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![lagging_url.clone()],
        false,
        false,
    ))
    .unwrap();

    // This publish names no optional field, so everything it does not name must
    // come from the newer cached edit and not from the older copy the read
    // relay returns.
    connector
        .publish_profile_response(
            &account.account_id_hex,
            "Holly Day".to_owned(),
            Some("Holly Day".to_owned()),
            ProfileUpdateFields::default(),
        )
        .await
        .unwrap();

    // Read what the lagging relay now holds, straight from the relay.
    let published = app
        .directory()
        .fetch_current_user_profile_for_account_id(
            &account.account_id_hex,
            vec![lagging_endpoint.clone()],
        )
        .await
        .unwrap()
        .expect("published profile");
    assert_eq!(published.name.as_deref(), Some("Holly Day"));
    assert_eq!(published.display_name.as_deref(), Some("Holly Day"));
    assert_eq!(published.about.as_deref(), Some("Day family assistant."));
    assert_eq!(
        published.picture.as_deref(),
        Some("https://example.com/new.png")
    );
    assert!(published.created_at >= read_copy.created_at);
}

#[tokio::test]
async fn connector_profile_lookup_distinguishes_existing_and_absent_profiles() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url],
        false,
        false,
    ))
    .unwrap();

    let absent = connector
        .profile_lookup_response(&account.account_id_hex)
        .await
        .unwrap();
    assert!(matches!(
        absent,
        AgentControlResponse::ProfileLookup {
            status: AgentControlProfileLookupStatus::ProfileNotFound,
            retryable: false,
            ..
        }
    ));

    connector
        .publish_profile_response(
            &account.account_id_hex,
            "Existing Agent".to_owned(),
            Some("Existing Agent".to_owned()),
            ProfileUpdateFields::default(),
        )
        .await
        .unwrap();

    let found = connector
        .profile_lookup_response(&account.account_id_hex)
        .await
        .unwrap();
    assert!(matches!(
        found,
        AgentControlResponse::ProfileLookup {
            status: AgentControlProfileLookupStatus::ProfileFound,
            retryable: false,
            ..
        }
    ));
}

#[tokio::test]
async fn connector_profile_lookup_without_relays_is_indeterminate() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("agent")
        .unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        Vec::new(),
        false,
        false,
    ))
    .unwrap();

    let response = connector
        .profile_lookup_response(&account.account_id_hex)
        .await
        .unwrap();
    assert!(matches!(
        response,
        AgentControlResponse::ProfileLookup {
            status: AgentControlProfileLookupStatus::Indeterminate,
            retryable: true,
            ..
        }
    ));
}

#[tokio::test]
async fn connector_start_publishes_key_package_for_existing_local_account() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url.clone()],
        false,
        false,
    ))
    .unwrap();

    connector.start().await.unwrap();

    let fetched = app
        .directory()
        .fetch_latest_key_package_for_account_id(
            &account.account_id_hex,
            vec![crate::validation::endpoint(&relay_url)],
        )
        .await
        .unwrap();
    assert!(!fetched.key_package.bytes().is_empty());

    connector.runtime.shutdown().await;
}

#[tokio::test]
async fn connector_socket_sends_final_message() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let setup_runtime = MarmotAppRuntime::new(app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = setup_runtime.create_identity(setup).await.unwrap();
    let group_id = setup_runtime
        .create_group(
            &agent.account.account_id_hex,
            "agent final",
            std::slice::from_ref(&human.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    setup_runtime.shutdown().await;

    let group_id_hex = hex::encode(group_id.as_slice());
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        vec![relay_url],
        false,
        false,
    ))
    .unwrap();
    let listener = bind_connector_socket(&socket).unwrap();
    let server = tokio::spawn(async move { connector.serve_once(&listener).await });

    let client = UnixStream::connect(&socket).await.unwrap();
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut client_read = BufReader::new(client_read);
    let request = AgentControlEnvelope::request(
        Some("req-final".to_owned()),
        AgentControlRequest::SendFinal {
            account_id_hex: agent.account.account_id_hex,
            group_id_hex,
            text: "final answer".to_owned(),
            reply_to_message_id_hex: None,
            idempotency_key: None,
        },
    );
    write_frame(&mut client_write, &request).await.unwrap();

    let response: AgentControlEnvelope<AgentControlResponse> =
        read_envelope(&mut client_read).await.unwrap().unwrap();
    assert_eq!(response.id.as_deref(), Some("req-final"));
    let AgentControlResponse::FinalSent {
        message_ids_hex, ..
    } = response.payload
    else {
        panic!("expected final sent response");
    };
    assert_eq!(message_ids_hex.len(), 1);
    assert!(!message_ids_hex[0].is_empty());

    server.await.unwrap().unwrap();
}

fn assert_group_info(
    response: AgentControlResponse,
    account_id_hex: &str,
    group_id_hex: &str,
    member_count: u32,
    is_direct: bool,
    subject: Option<&str>,
) {
    let AgentControlResponse::GroupInfo {
        account_id_hex: got_account,
        group_id_hex: got_group,
        member_count: got_members,
        is_direct: got_direct,
        subject: got_subject,
        ..
    } = response
    else {
        panic!("expected group_info response, got {response:?}");
    };
    assert_eq!(got_account, account_id_hex);
    assert_eq!(got_group, group_id_hex);
    assert_eq!(got_members, member_count);
    assert_eq!(got_direct, is_direct);
    assert_eq!(got_subject.as_deref(), subject);
}

fn round_trip_group_info(response: AgentControlResponse) -> AgentControlResponse {
    let encoded = encode_frame(&response).unwrap();
    decode_frame(&encoded).unwrap()
}

#[test]
fn group_info_subject_mapping_ignores_missing_blank_and_projection_errors() {
    assert_eq!(
        crate::messaging::group_info_subject_from_projection::<AppError>(Ok(Some("  Café ☕  "))),
        Some("Café ☕".to_owned())
    );
    assert_eq!(
        crate::messaging::group_info_subject_from_projection::<AppError>(Ok(Some("   \t"))),
        None
    );
    assert_eq!(
        crate::messaging::group_info_subject_from_projection::<AppError>(Ok(Some(""))),
        None
    );
    assert_eq!(
        crate::messaging::group_info_subject_from_projection::<AppError>(Ok(None::<String>)),
        None
    );
    assert_eq!(
        crate::messaging::group_info_subject_from_projection(Err::<Option<&str>, _>(
            AppError::UnknownGroup("missing-row".to_owned())
        )),
        None
    );
}

#[test]
fn group_info_framing_preserves_named_subject_and_omits_absent_subject() {
    let named = AgentControlResponse::GroupInfo {
        account_id_hex: "aa".repeat(32),
        group_id_hex: "bb".repeat(16),
        member_count: 3,
        is_direct: false,
        subject: Some("Café ☕".to_owned()),
        agent_created: false,
    };
    let decoded = round_trip_group_info(named.clone());
    assert_eq!(decoded, named);
    let named_json = String::from_utf8(encode_frame(&named).unwrap()).unwrap();
    assert!(named_json.contains("\"subject\":\"Café ☕\""));

    let absent = AgentControlResponse::GroupInfo {
        account_id_hex: "aa".repeat(32),
        group_id_hex: "bb".repeat(16),
        member_count: 2,
        is_direct: true,
        subject: None,
        agent_created: false,
    };
    let absent_json = String::from_utf8(encode_frame(&absent).unwrap()).unwrap();
    assert!(
        !absent_json.contains("subject"),
        "absent subject must stay omitted for backward compatibility: {absent_json}"
    );
    assert_eq!(round_trip_group_info(absent.clone()), absent);

    let legacy = format!(
        r#"{{"type":"group_info","account_id_hex":"{}","group_id_hex":"{}","member_count":2,"is_direct":true}}"#,
        "aa".repeat(32),
        "bb".repeat(16)
    );
    let decoded: AgentControlResponse = decode_frame(legacy.as_bytes()).unwrap();
    assert_group_info(decoded, &"aa".repeat(32), &"bb".repeat(16), 2, true, None);
}

#[tokio::test]
async fn group_info_reads_current_chat_list_group_name_without_using_title() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let setup_runtime = MarmotAppRuntime::new(app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let other_agent = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let other_human = setup_runtime.create_identity(setup).await.unwrap();
    let named_group = setup_runtime
        .create_group(
            &agent.account.account_id_hex,
            "  Café ☕  ",
            std::slice::from_ref(&human.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    let unnamed_group = setup_runtime
        .create_group(
            &agent.account.account_id_hex,
            "   ",
            std::slice::from_ref(&human.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    let other_group = setup_runtime
        .create_group(
            &other_agent.account.account_id_hex,
            "Other Room",
            std::slice::from_ref(&other_human.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    setup_runtime.shutdown().await;

    let named_group_hex = hex::encode(named_group.as_slice());
    let unnamed_group_hex = hex::encode(unnamed_group.as_slice());
    let other_group_hex = hex::encode(other_group.as_slice());
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket,
        vec![relay_url],
        false,
        false,
    ))
    .unwrap();

    let named = connector
        .group_info_response(&agent.account.account_id_hex, &named_group_hex)
        .await
        .unwrap();
    assert_group_info(
        named.clone(),
        &agent.account.account_id_hex,
        &named_group_hex,
        2,
        true,
        Some("Café ☕"),
    );
    assert_eq!(round_trip_group_info(named.clone()), named);

    let unnamed = connector
        .group_info_response(&agent.account.account_id_hex, &unnamed_group_hex)
        .await
        .unwrap();
    let unnamed_row = connector
        .runtime
        .chat_list_row(&agent.account.label, &unnamed_group_hex)
        .unwrap()
        .expect("unnamed chat-list row");
    assert_eq!(unnamed_row.title, unnamed_group_hex);
    assert!(unnamed_row.group_name.trim().is_empty());
    assert_group_info(
        unnamed.clone(),
        &agent.account.account_id_hex,
        &unnamed_group_hex,
        2,
        true,
        None,
    );
    assert_eq!(round_trip_group_info(unnamed.clone()), unnamed);

    let other = connector
        .group_info_response(&other_agent.account.account_id_hex, &other_group_hex)
        .await
        .unwrap();
    assert_group_info(
        other,
        &other_agent.account.account_id_hex,
        &other_group_hex,
        2,
        true,
        Some("Other Room"),
    );

    connector
        .runtime
        .update_group_profile(
            &agent.account.account_id_hex,
            &named_group,
            Some("Bridge".to_owned()),
            None,
        )
        .await
        .unwrap();
    let renamed = connector
        .group_info_response(&agent.account.account_id_hex, &named_group_hex)
        .await
        .unwrap();
    assert_group_info(
        renamed,
        &agent.account.account_id_hex,
        &named_group_hex,
        2,
        true,
        Some("Bridge"),
    );

    connector
        .runtime
        .update_group_profile(
            &agent.account.account_id_hex,
            &named_group,
            Some(String::new()),
            None,
        )
        .await
        .unwrap();
    let cleared = connector
        .group_info_response(&agent.account.account_id_hex, &named_group_hex)
        .await
        .unwrap();
    let cleared_row = connector
        .runtime
        .chat_list_row(&agent.account.label, &named_group_hex)
        .unwrap()
        .expect("cleared chat-list row");
    assert_eq!(cleared_row.title, named_group_hex);
    assert_group_info(
        cleared,
        &agent.account.account_id_hex,
        &named_group_hex,
        2,
        true,
        None,
    );

    let missing_group = hex::encode([0xab; 16]);
    let missing = connector
        .group_info_response(&agent.account.account_id_hex, &missing_group)
        .await;
    assert!(
        missing.is_err(),
        "unknown group must keep failing as a membership error"
    );
}

async fn connect_with_retry(socket: &Path) -> UnixStream {
    for _ in 0..100 {
        match UnixStream::connect(socket).await {
            Ok(stream) => return stream,
            Err(_) => sleep(Duration::from_millis(20)).await,
        }
    }
    UnixStream::connect(socket).await.unwrap()
}

async fn send_control_request(
    socket: &Path,
    id: &str,
    request: AgentControlRequest,
) -> AgentControlEnvelope<AgentControlResponse> {
    send_control_request_with_auth(socket, id, request, None).await
}

async fn send_control_request_with_auth(
    socket: &Path,
    id: &str,
    request: AgentControlRequest,
    auth_token: Option<&str>,
) -> AgentControlEnvelope<AgentControlResponse> {
    let client = connect_with_retry(socket).await;
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut client_read = BufReader::new(client_read);
    let mut request = AgentControlEnvelope::request(Some(id.to_owned()), request);
    if let Some(auth_token) = auth_token {
        request = request.with_auth_token(auth_token);
    }
    write_frame(&mut client_write, &request).await.unwrap();
    timeout(CONTROL_RESPONSE_TIMEOUT, read_envelope(&mut client_read))
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

async fn serve_control_request_once(
    connector: &AgentConnector,
    listener: &tokio::net::UnixListener,
    socket: &Path,
    id: &str,
    request: AgentControlRequest,
) -> AgentControlEnvelope<AgentControlResponse> {
    let (server, response) = tokio::join!(
        connector.serve_once(listener),
        send_control_request(socket, id, request)
    );
    server.unwrap();
    response
}

async fn serve_control_request_once_with_auth(
    connector: &AgentConnector,
    listener: &tokio::net::UnixListener,
    socket: &Path,
    id: &str,
    request: AgentControlRequest,
    auth_token: Option<&str>,
) -> AgentControlEnvelope<AgentControlResponse> {
    let (server, response) = tokio::join!(
        connector.serve_once(listener),
        send_control_request_with_auth(socket, id, request, auth_token)
    );
    server.unwrap();
    response
}

fn assert_allowlist(
    response: AgentControlEnvelope<AgentControlResponse>,
    expected_id: &str,
    expected_account_id_hex: &str,
    expected_welcomer_account_ids_hex: &[&str],
) {
    assert_eq!(response.id.as_deref(), Some(expected_id));
    let AgentControlResponse::Allowlist {
        account_id_hex,
        welcomer_account_ids_hex,
    } = response.payload
    else {
        panic!("expected allowlist response");
    };
    assert_eq!(account_id_hex, expected_account_id_hex);
    assert_eq!(
        welcomer_account_ids_hex,
        expected_welcomer_account_ids_hex
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
    );
}

struct ExistingPendingInviteSetup {
    dir: tempfile::TempDir,
    _relay: MockRelay,
    relay_url: String,
    app: MarmotApp,
    agent_label: String,
    agent_account_id_hex: String,
    human_account_id_hex: String,
    group_id_hex: String,
}

async fn setup_existing_pending_invite(group_name: &str) -> ExistingPendingInviteSetup {
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let setup_runtime = MarmotAppRuntime::new(app.clone());
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = setup_runtime.create_identity(setup).await.unwrap();

    let group_id = setup_runtime
        .create_group(
            &human.account.account_id_hex,
            group_name,
            std::slice::from_ref(&agent.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    let group_id_hex = hex::encode(group_id.as_slice());
    wait_for_group_state(&app, &agent.account.label, &group_id_hex, |group| {
        group.pending_confirmation && !group.archived
    })
    .await;
    setup_runtime.shutdown().await;

    ExistingPendingInviteSetup {
        dir,
        _relay: relay,
        relay_url,
        app,
        agent_label: agent.account.label,
        agent_account_id_hex: agent.account.account_id_hex,
        human_account_id_hex: human.account.account_id_hex,
        group_id_hex,
    }
}

async fn wait_for_group_state<F>(
    app: &MarmotApp,
    account_label: &str,
    group_id_hex: &str,
    mut predicate: F,
) where
    F: FnMut(&marmot_app::AppGroupRecord) -> bool,
{
    timeout(Duration::from_secs(30), async {
        loop {
            if let Some(group) = app.group(account_label, group_id_hex).unwrap()
                && predicate(&group)
            {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
}

async fn read_matching_inbound_message<R>(
    reader: &mut R,
    expected_text: &str,
) -> AgentControlEnvelope<AgentControlEvent>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    for _ in 0..10 {
        let event: AgentControlEnvelope<AgentControlEvent> =
            timeout(CONTROL_RESPONSE_TIMEOUT, read_envelope(reader))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        if matches!(
            &event.payload,
            AgentControlEvent::InboundMessage { message, .. } if message.text == expected_text
        ) {
            return event;
        }
    }
    panic!("expected inbound message event with text {expected_text:?}");
}

#[test]
fn control_event_from_debug_event_passes_resync_required_through_filters() {
    let resync = AgentControlEvent::ResyncRequired {
        account_id_hex: Some("aa".to_owned()),
        group_id_hex: Some("bb".to_owned()),
        dropped_events: 3,
    };

    // Matching filters keep the event.
    assert_eq!(
        control_event_from_debug_event(resync.clone(), Some("aa"), Some("bb")),
        Some(resync.clone())
    );
    // A non-matching account filter drops it.
    assert_eq!(
        control_event_from_debug_event(resync.clone(), Some("zz"), None),
        None
    );
    // No filters always keep it.
    assert_eq!(
        control_event_from_debug_event(resync.clone(), None, None),
        Some(resync)
    );
}

fn received_chat_record(
    message_id_hex: &str,
    group_id_hex: &str,
    sender: &str,
    text: &str,
) -> AppMessageRecord {
    AppMessageRecord {
        authority: None,
        message_id_hex: message_id_hex.to_owned(),
        direction: "received".to_owned(),
        group_id_hex: group_id_hex.to_owned(),
        sender: sender.to_owned(),
        plaintext: text.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        source_epoch: Some(1),
        retention: None,
        recorded_at: 100,
        received_at: 100,
        insert_order: 0,
        invalidated: false,
        moderation_grant: false,
    }
}

#[tokio::test]
async fn inbound_message_event_from_record_projects_group_system_row() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relays(dir.path(), Vec::new()));
    // Regression for mdk#505: durable kind-1210 group-system rows synthesized from
    // GroupStateChanged events must replay as group_state_changed control events after lag.
    let content = cgka_traits::app_event::GroupSystemEvent::new(
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_GROUP_RENAMED,
        "Group renamed",
        Some(serde_json::json!({
            cgka_traits::app_event::GROUP_SYSTEM_DATA_NAME: "Team",
            // Subject/actor-like data must not be surfaced in the control event.
            cgka_traits::app_event::GROUP_SYSTEM_DATA_SUBJECT: "99".repeat(32),
        })),
    )
    .to_content()
    .unwrap();
    let mut record = received_chat_record("ee", "bb", "", &content);
    record.direction = "system".to_owned();
    record.kind = MARMOT_APP_EVENT_KIND_GROUP_SYSTEM;

    let event = inbound_message_event_from_record_with_runtime(&runtime, "acct", "acct", record)
        .unwrap()
        .unwrap();
    assert_eq!(
        event,
        AgentControlEvent::GroupStateChanged {
            account_id_hex: "acct".to_owned(),
            group_id_hex: "bb".to_owned(),
            event_id_hex: Some("ee".to_owned()),
            change: "group_renamed".to_owned(),
            detail: Some("Team".to_owned()),
        }
    );
    runtime.shutdown().await;
}

#[test]
fn inbound_message_event_from_record_extracts_mention_and_reply() {
    // A `p`-tag for the receiving account marks a mention; the first `e`-tag is
    // the reply target. Both let a channel gate/thread without re-parsing tags.
    let parent_msg_id = "bb".repeat(32);
    let tags = vec![
        vec!["p".to_owned(), "acct".to_owned()],
        vec!["e".to_owned(), parent_msg_id.clone()],
    ];
    assert!(
        message_mentions_account(&tags, "hey there", "acct"),
        "p-tag for the account should mark a mention"
    );
    assert_eq!(
        reply_target_from_tags(&tags).as_deref(),
        Some(parent_msg_id.as_str())
    );
}

#[test]
fn inbound_message_event_detects_inline_nostr_mention() {
    // Marmot clients address a member with an inline `nostr:<pubkey-hex>` token
    // (no p-tag), and the account id IS the pubkey hex.
    assert!(
        message_mentions_account(&[], "hey nostr:acct can you help?", "acct"),
        "inline nostr:<pubkey> should mark a mention"
    );
}

#[test]
fn inbound_message_event_does_not_scan_for_hex_mentions_past_the_cap() {
    let account = "aa".repeat(32);
    let mut text = "x".repeat(crate::event_projection::MAX_MENTION_PLAINTEXT_SCAN_BYTES);
    text.push_str(&format!(" nostr:{account}"));

    assert!(
        !inbound_message_mentions_self_for_text(&account, &text),
        "nostr:<hex> mentions past the bounded scan window must be ignored"
    );
}

#[test]
fn inbound_message_event_detects_npub_bech32_mention() {
    // A p-tag-less mention whose inline text is the bech32 `nostr:npub1…` form
    // (what marmot-markdown renders) must still be detected.
    let account = "aa".repeat(32);
    let npub = marmot_app::npub_for_account_id(&account).unwrap();
    let text = format!("hey nostr:{npub} can you help?");
    assert!(
        message_mentions_account(&[], &text, &account),
        "inline nostr:<npub> bech32 mention should be detected"
    );
}

fn inbound_message_mentions_self_for_text(account: &str, text: &str) -> bool {
    message_mentions_account(&[], text, account)
}

#[test]
fn inbound_message_event_detects_bare_at_npub_mention() {
    // Clients can emit the visible bare `@npub1…` handle without a p-tag or
    // `nostr:` scheme; agent-control mention classification must still fire.
    let account = "aa".repeat(32);
    let npub = marmot_app::npub_for_account_id(&account).unwrap();

    assert!(
        inbound_message_mentions_self_for_text(&account, &format!("hey @{npub} can you help?")),
        "bare @npub bech32 mention should be detected"
    );
}

#[test]
fn inbound_message_event_uses_markdown_boundaries_for_bare_at_npub_mention() {
    let account = "aa".repeat(32);
    let npub = marmot_app::npub_for_account_id(&account).unwrap();

    for text in [
        format!("not-a-mention@{npub}"),
        format!("a_@{npub}"),
        format!("/@{npub}"),
        format!("@{npub}_tail"),
        format!("@{npub}/tail"),
    ] {
        assert!(
            !inbound_message_mentions_self_for_text(&account, &text),
            "non-visible markdown mention must not be detected: {text}"
        );
    }
}

#[test]
fn inbound_message_event_ignores_uppercase_bare_at_npub_mention() {
    let account = "aa".repeat(32);
    let npub = marmot_app::npub_for_account_id(&account).unwrap();
    let text = format!("@{}", npub.to_ascii_uppercase());

    assert!(
        !inbound_message_mentions_self_for_text(&account, &text),
        "uppercase @NPUB is not a visible marmot-markdown mention"
    );
}

#[test]
fn inbound_message_event_ignores_different_account_bare_at_npub_mention() {
    let account = "aa".repeat(32);
    let other_account = "bb".repeat(32);
    let other_npub = marmot_app::npub_for_account_id(&other_account).unwrap();
    let text = format!("hey @{other_npub}");

    assert!(
        !inbound_message_mentions_self_for_text(&account, &text),
        "visible mention for a different account must not mention this account"
    );
}

#[test]
fn inbound_message_event_ignores_bare_at_npub_in_image_alt_text() {
    let account = "aa".repeat(32);
    let npub = marmot_app::npub_for_account_id(&account).unwrap();
    let text = format!("![hey @{npub}](https://example.invalid/a.png)");

    assert!(
        !inbound_message_mentions_self_for_text(&account, &text),
        "image alt text should not count as a visible addressed mention"
    );
}

#[test]
fn inbound_message_mention_check_is_fast_on_hostile_markdown_without_npub() {
    // Regression for mdk#663: mention classification ran the unbounded
    // Markdown parser on attacker-controlled inbound plaintext. A bracket/image
    // emphasis bomb with no p-tag and no npub reference forced a super-linear
    // full parse on every kind-9 chat message (live projection and replay).
    // With no visible npub token present, classification must short-circuit
    // before parsing and stay fast.
    let account = "aa".repeat(32);
    // `![a](` repeated has known super-linear parse cost; 80 KB of it parses in
    // well over a second unbounded. It contains no npub and no p-tag, so the
    // correct answer is "not a mention" and the cheap path must reach it.
    let hostile = "![a](".repeat(16_000);

    let start = std::time::Instant::now();
    let mentions = inbound_message_mentions_self_for_text(&account, &hostile);
    let elapsed = start.elapsed();

    assert!(
        !mentions,
        "hostile markdown without an npub is not a mention"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "mention classification must not run the unbounded parser on hostile \
         markdown (took {elapsed:?})"
    );
}

#[test]
fn inbound_message_mention_check_is_fast_on_hostile_markdown_with_visible_npub() {
    // A visible candidate npub must not send the remaining hostile plaintext
    // through the Markdown parser. The parser path previously spent hundreds of
    // milliseconds on this capped prefix; the bounded token scanner should be
    // effectively linear and still detect the visible mention.
    let account = "aa".repeat(32);
    let npub = marmot_app::npub_for_account_id(&account).unwrap();
    let hostile = format!("hey @{npub} {}", "![a](".repeat(16_000));

    let start = std::time::Instant::now();
    let mentions = inbound_message_mentions_self_for_text(&account, &hostile);
    let elapsed = start.elapsed();

    assert!(mentions, "visible @npub mention should be detected");
    assert!(
        elapsed < Duration::from_millis(500),
        "visible-npub classification must not parse hostile markdown \
         (took {elapsed:?})"
    );
}

#[test]
fn inbound_message_mention_check_ignores_image_alt_npub_fast_on_hostile_markdown() {
    // Review regression for PR #677: putting the target npub in image alt text
    // made the old pre-filter call the Markdown parser on the hostile capped
    // prefix even though image alt text is not an addressed visible mention.
    let account = "aa".repeat(32);
    let npub = marmot_app::npub_for_account_id(&account).unwrap();
    let hostile = format!("![hey @{npub}]({}", "![a](".repeat(16_000));

    let start = std::time::Instant::now();
    let mentions = inbound_message_mentions_self_for_text(&account, &hostile);
    let elapsed = start.elapsed();

    assert!(
        !mentions,
        "npub in image alt text should not count as a visible addressed mention"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "image-alt npub classification must not parse hostile markdown \
         (took {elapsed:?})"
    );
}

#[test]
fn inbound_message_event_detects_p_tag_mention_without_inline_text() {
    // The p-tag is authoritative: a mention with only the structured tag (no
    // inline nostr: reference in the body) is still detected.
    let account = "aa".repeat(32);
    assert!(
        message_mentions_account(
            &[vec!["p".to_owned(), account.clone()]],
            "please take a look",
            &account,
        ),
        "p-tag mention should be detected without inline text"
    );
}

#[test]
fn media_download_subdir_is_stable_and_content_derived() {
    use crate::messaging::media_download_subdir;

    let a = media_download_subdir(b"plaintext-a");
    let b = media_download_subdir(b"plaintext-b");
    assert_eq!(a, media_download_subdir(b"plaintext-a"), "stable per blob");
    assert_ne!(a, b, "distinct content must not share a subdir");
    // Lowercase hex: always a single safe path component.
    assert_eq!(a.len(), 64);
    assert!(
        a.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
}

#[test]
fn safe_media_filename_strips_path_traversal() {
    use crate::messaging::safe_media_filename;
    assert_eq!(safe_media_filename("a.png"), "a.png");
    assert_eq!(safe_media_filename("../../etc/passwd"), "passwd");
    assert_eq!(safe_media_filename("dir/b.jpg"), "b.jpg");
    assert_eq!(safe_media_filename(".."), "media");
    assert_eq!(safe_media_filename(""), "media");
}

#[tokio::test]
async fn inbound_message_event_from_record_skips_non_inbound_and_own() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relays(dir.path(), Vec::new()));
    let project = |record| {
        inbound_message_event_from_record_with_runtime(&runtime, "acct", "acct", record).unwrap()
    };
    // Outbound (own) messages are never re-delivered as inbound.
    let mut own = received_chat_record("aa", "bb", "acct", "mine");
    own.direction = "sent".to_owned();
    assert!(project(own).is_none());

    // A received message authored by the subscribed account itself is skipped (mirrors live).
    let self_authored = received_chat_record("aa", "bb", "acct", "loopback");
    assert!(project(self_authored).is_none());

    // A group-system row that was received as an app message, rather than synthesized locally,
    // is not treated as a durable GroupStateChanged replay event.
    let mut received_system = received_chat_record("aa", "bb", "cc", "{}");
    received_system.kind = MARMOT_APP_EVENT_KIND_GROUP_SYSTEM;
    assert!(project(received_system).is_none());
    runtime.shutdown().await;
}

#[test]
fn delivered_inbound_cursor_dedups_and_evicts_oldest() {
    let mut cursor = DeliveredInboundCursor::new(3);
    assert!(!cursor.contains("a"));
    cursor.record("a".to_owned());
    cursor.record("b".to_owned());
    cursor.record("c".to_owned());
    assert!(cursor.contains("a"));
    assert!(cursor.contains("c"));

    // Re-recording an existing id is a no-op and does not evict anything.
    cursor.record("a".to_owned());
    assert!(cursor.contains("b"));

    // Exceeding capacity evicts the oldest id ("a"), keeping the most recent three.
    cursor.record("d".to_owned());
    assert!(
        !cursor.contains("a"),
        "oldest id should be evicted at capacity"
    );
    assert!(cursor.contains("b"));
    assert!(cursor.contains("c"));
    assert!(cursor.contains("d"));
}

/// Catch up until `ready` holds for the account's stored rows in the group,
/// giving up after about two seconds. Returns whether it held.
async fn catch_up_until(
    connector: &AgentConnector,
    account_id_hex: &str,
    group_id_hex: &str,
    ready: impl Fn(&[AppMessageRecord]) -> bool,
) -> bool {
    for _ in 0..40 {
        connector.runtime.catch_up_accounts().await.unwrap();
        let stored = connector
            .runtime
            .messages_with_query(
                account_id_hex,
                crate::AppMessageQuery {
                    group_id_hex: Some(group_id_hex.to_owned()),
                    kinds: None,
                    limit: None,
                },
            )
            .unwrap();
        if ready(&stored) {
            return true;
        }
        sleep(Duration::from_millis(50)).await;
    }
    false
}

/// Whether a stored delete (kind 5) names `target`.
fn deletes(stored: &[AppMessageRecord], target: &str) -> bool {
    stored.iter().any(|message| {
        message.kind == MARMOT_APP_EVENT_KIND_DELETE
            && message
                .tags
                .iter()
                .any(|tag| tag.get(1).map(String::as_str) == Some(target))
    })
}

/// Read the account's stored rows from `position` the way the inbound stream does, page by page
/// with one projection per row, moving `position` past every row read.
fn replay_missed(
    connector: &AgentConnector,
    account_id_hex: &str,
    group_filter: Option<&str>,
    position: &mut i64,
) -> Result<Vec<AgentControlEvent>, crate::error::ConnectorError> {
    let mut events = Vec::new();
    loop {
        let page_rows = crate::inbound::INBOUND_PAGE_ROWS;
        let rows = connector.stored_rows(account_id_hex, group_filter, *position, page_rows)?;
        let more = rows.len() >= page_rows;
        *position = rows.last().map_or(*position, |row| row.insert_order);
        let mut page = StoredPage::new(account_id_hex, account_id_hex, rows);
        while let Some(event) = page.next_event(connector)? {
            events.push(event);
        }
        if !more {
            return Ok(events);
        }
    }
}

#[tokio::test]
async fn replay_missed_inbound_recovers_dropped_messages_and_dedups() {
    storage_sqlite::relax_storage_for_test_process();
    // End-to-end regression for mdk#210: when the inbound broadcast lags, the
    // connector re-queries storage and re-delivers the genuinely-missed inbound messages on
    // the existing InboundMessage path the consumer already handles. A real send populates
    // storage; replay must surface it, and a second replay (with the id already delivered)
    // must not re-deliver it.
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let setup_runtime = MarmotAppRuntime::new(app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = setup_runtime.create_identity(setup).await.unwrap();
    let group_id = setup_runtime
        .create_group(
            &agent.account.account_id_hex,
            "agent inbound replay",
            std::slice::from_ref(&human.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    // Shutdown cancels a Welcome wave still in flight, as a host's exit does
    // (mdk#3466); the next start would retry it, after this test sends.
    setup_runtime.drain_in_flight_work().await.unwrap();
    setup_runtime.shutdown().await;
    let group_id_hex = hex::encode(group_id.as_slice());
    let agent_id = agent.account.account_id_hex.as_str();

    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url],
        false,
        false,
    ))
    .unwrap();

    // Deliver a real inbound message into storage via a normal send + catch-up.
    connector.runtime.catch_up_accounts().await.unwrap();
    let sent = connector
        .send_final_response(
            &human.account.account_id_hex,
            &group_id_hex,
            "missed while lagging".to_owned(),
            None,
            None,
        )
        .await
        .unwrap();
    let AgentControlResponse::FinalSent {
        message_ids_hex, ..
    } = sent
    else {
        panic!("expected final send");
    };
    let target_message_id_hex = message_ids_hex[0].clone();
    // Let the agent account observe the message so it lands in its storage projection.
    assert!(
        catch_up_until(&connector, agent_id, &group_id_hex, |stored| stored
            .iter()
            .any(|m| m.plaintext == "missed while lagging"),)
        .await,
        "the missed message did not arrive"
    );

    // First replay surfaces the missed inbound message as an InboundMessage event.
    let mut position = 0;
    let replayed = replay_missed(
        &connector,
        &agent.account.account_id_hex,
        Some(&group_id_hex),
        &mut position,
    )
    .unwrap();
    // Replay emits exactly the InboundMessage the live path emits.
    let stored_target = connector
        .runtime
        .message_by_id(
            &agent.account.account_id_hex,
            &group_id_hex,
            &target_message_id_hex,
        )
        .unwrap()
        .expect("the agent stored the missed message");
    // A stored message names its sender as the local directory does, like a live notice.
    let human_name = connector
        .runtime
        .display_name_for_account_id(&human.account.account_id_hex);
    assert!(human_name.is_some());
    let expected = AgentControlEvent::InboundMessage {
        account_id_hex: agent.account.account_id_hex.clone(),
        group_id_hex: group_id_hex.clone(),
        message: agent_control::AgentControlMessage {
            message_id_hex: target_message_id_hex.clone(),
            sender: agent_control::AgentControlActor {
                account_id_hex: human.account.account_id_hex.clone(),
                display_name: human_name,
                is_self: false,
            },
            text: "missed while lagging".to_owned(),
            recorded_at: stored_target.recorded_at,
            media: Vec::new(),
        },
        mentions_self: false,
        reply_to: None,
    };
    assert!(
        replayed.contains(&expected),
        "replay should recover the missed inbound message, got {replayed:?}"
    );

    // Exercise every durable mutation through the same production projection
    // used by live delivery and replay.
    connector
        .runtime
        .edit_message(
            &human.account.account_id_hex,
            &group_id,
            &target_message_id_hex,
            "edited while lagging",
        )
        .await
        .unwrap();
    // A thread message answering the agent is chat, as is its author's edit.
    let thread_message_id_hex = connector
        .runtime
        .send_thread_message(
            &human.account.account_id_hex,
            &group_id,
            &target_message_id_hex,
            "in a thread".to_owned(),
            Vec::new(),
            Vec::new(),
        )
        .await
        .unwrap()
        .message_ids[0]
        .clone();
    connector
        .runtime
        .edit_message(
            &human.account.account_id_hex,
            &group_id,
            &thread_message_id_hex,
            "edited in a thread",
        )
        .await
        .unwrap();
    // A thread message deleted before the agent sees it must never reach the
    // agent; only its deletion does.
    let deleted_thread_message_id_hex = connector
        .runtime
        .send_thread_message(
            &human.account.account_id_hex,
            &group_id,
            &target_message_id_hex,
            "deleted in a thread".to_owned(),
            Vec::new(),
            Vec::new(),
        )
        .await
        .unwrap()
        .message_ids[0]
        .clone();
    connector
        .runtime
        .delete_message(
            &human.account.account_id_hex,
            &group_id,
            &deleted_thread_message_id_hex,
        )
        .await
        .unwrap();
    let reaction = connector
        .runtime
        .react_to_message(
            &human.account.account_id_hex,
            &group_id,
            &target_message_id_hex,
            "👍",
        )
        .await
        .unwrap();
    let expected_reaction_event_id_hex = reaction.message_ids[0].clone();
    connector
        .runtime
        .unreact_from_message(
            &human.account.account_id_hex,
            &group_id,
            &target_message_id_hex,
        )
        .await
        .unwrap();

    assert!(
        catch_up_until(&connector, agent_id, &group_id_hex, |stored| {
            deletes(stored, &expected_reaction_event_id_hex)
                && deletes(stored, &deleted_thread_message_id_hex)
        },)
        .await,
        "the deletions did not arrive"
    );

    let mutation_replay = replay_missed(
        &connector,
        &agent.account.account_id_hex,
        Some(&group_id_hex),
        &mut position,
    )
    .unwrap();
    assert!(
        mutation_replay.iter().any(|event| matches!(
            event,
            AgentControlEvent::MessageEdited {
                target_message_id_hex: target,
                replacement_text,
                ..
            } if target == &target_message_id_hex && replacement_text == "edited while lagging"
        )),
        "accepted edit must replay through the production projector: {mutation_replay:?}"
    );
    assert!(
        mutation_replay.iter().any(|event| matches!(
            event,
            AgentControlEvent::InboundMessage {
                message,
                reply_to: Some(parent),
                ..
            } if message.message_id_hex == thread_message_id_hex
                && parent.message_id_hex == target_message_id_hex
        )),
        "a thread message reaches the agent as a reply to its parent: {mutation_replay:?}"
    );
    assert!(
        mutation_replay.iter().any(|event| matches!(
            event,
            AgentControlEvent::MessageEdited {
                target_message_id_hex: target,
                replacement_text,
                ..
            } if target == &thread_message_id_hex && replacement_text == "edited in a thread"
        )),
        "a thread message's edit reaches the agent: {mutation_replay:?}"
    );
    assert!(
        !mutation_replay.iter().any(|event| matches!(
            event,
            AgentControlEvent::InboundMessage { message, .. }
                if message.message_id_hex == deleted_thread_message_id_hex
        )),
        "a message deleted before delivery must not reach the agent: {mutation_replay:?}"
    );
    assert!(
        mutation_replay.iter().any(|event| matches!(
            event,
            AgentControlEvent::MessageDeleted { target_message_id_hex: target, .. }
                if target == &deleted_thread_message_id_hex
        )),
        "the deletion itself still reaches the agent: {mutation_replay:?}"
    );
    assert!(
        mutation_replay.iter().any(|event| matches!(
            event,
            AgentControlEvent::ReactionAdded {
                target_message_id_hex: target,
                emoji,
                ..
            } if target == &target_message_id_hex && emoji == "👍"
        )),
        "accepted reaction must replay through the production projector: {mutation_replay:?}"
    );
    assert!(
        mutation_replay.iter().any(|event| matches!(
            event,
            AgentControlEvent::ReactionRemoved {
                target_message_id_hex: target,
                reaction_event_id_hex,
                emoji,
                ..
            } if target == &target_message_id_hex
                && reaction_event_id_hex == &expected_reaction_event_id_hex
                && emoji == "👍"
        )),
        "accepted reaction removal must replay through the production projector: {mutation_replay:?}"
    );

    // A subsequent replay must not re-deliver either the message or mutations.
    let replayed_again = replay_missed(
        &connector,
        &agent.account.account_id_hex,
        Some(&group_id_hex),
        &mut position,
    )
    .unwrap();
    assert!(
        replayed_again.is_empty(),
        "subsequent replay must not duplicate delivered durable events: {replayed_again:?}"
    );

    // Replay projects each row only when it is about to be written, so a
    // message deleted after replay began (while earlier frames were still
    // going out to a slow reader) reaches the agent only as its deletion.
    let thread_reply = |text: &str| {
        let text = text.to_owned();
        let runtime = &connector.runtime;
        let human = &human.account.account_id_hex;
        let group_id = &group_id;
        let parent = &target_message_id_hex;
        async move {
            runtime
                .send_thread_message(human, group_id, parent, text, Vec::new(), Vec::new())
                .await
                .unwrap()
                .message_ids[0]
                .clone()
        }
    };
    let kept_id_hex = thread_reply("kept").await;
    let late_deleted_id_hex = thread_reply("deleted mid-replay").await;
    assert!(
        catch_up_until(&connector, agent_id, &group_id_hex, |stored| {
            [&kept_id_hex, &late_deleted_id_hex]
                .iter()
                .all(|id| stored.iter().any(|message| &&message.message_id_hex == id))
        },)
        .await,
        "both replies did not arrive"
    );
    let rows = connector
        .stored_rows(
            agent_id,
            Some(&group_id_hex),
            position,
            crate::inbound::INBOUND_PAGE_ROWS,
        )
        .unwrap();
    position = rows.last().map_or(position, |row| row.insert_order);
    let mut missed = StoredPage::new(agent_id, agent_id, rows);
    connector
        .runtime
        .delete_message(
            &human.account.account_id_hex,
            &group_id,
            &late_deleted_id_hex,
        )
        .await
        .unwrap();
    assert!(
        catch_up_until(&connector, agent_id, &group_id_hex, |_| {
            connector
                .runtime
                .message_target(agent_id, &group_id_hex, &late_deleted_id_hex)
                .unwrap()
                .is_some_and(|target| target.deleted)
        },)
        .await,
        "the mid-replay deletion did not arrive"
    );
    let mut in_flight = Vec::new();
    while let Some(event) = missed.next_event(&connector).unwrap() {
        in_flight.push(event);
    }
    let inbound_ids: Vec<_> = in_flight
        .iter()
        .filter_map(|event| match event {
            AgentControlEvent::InboundMessage { message, .. } => Some(&message.message_id_hex),
            _ => None,
        })
        .collect();
    assert!(
        inbound_ids.contains(&&kept_id_hex) && !inbound_ids.contains(&&late_deleted_id_hex),
        "a message deleted mid-replay must not reach the agent: {in_flight:?}"
    );
    let after = replay_missed(
        &connector,
        &agent.account.account_id_hex,
        Some(&group_id_hex),
        &mut position,
    )
    .unwrap();
    assert!(
        after.iter().any(|event| matches!(
            event,
            AgentControlEvent::MessageDeleted { target_message_id_hex: target, .. }
                if target == &late_deleted_id_hex
        )),
        "the next replay delivers the deletion: {after:?}"
    );

    // Raw modifiers that the materialized timeline rejects must also stay out
    // of the agent feed. Send them as valid MLS application messages to bypass
    // the local convenience APIs' authorship checks.
    let forged_edit = MarmotInnerEvent::new(
        agent.account.account_id_hex.clone(),
        1_785_200_100,
        MARMOT_APP_EVENT_KIND_EDIT,
        vec![vec!["e".to_owned(), target_message_id_hex.clone()]],
        "forged replacement",
    )
    .encode()
    .unwrap();
    connector
        .runtime
        .send_message(&agent.account.account_id_hex, &group_id, forged_edit)
        .await
        .unwrap();

    let retained_reaction = connector
        .runtime
        .react_to_message(
            &human.account.account_id_hex,
            &group_id,
            &target_message_id_hex,
            "🔥",
        )
        .await
        .unwrap();
    let retained_reaction_id_hex = retained_reaction.message_ids[0].clone();
    let forged_reaction_removal = MarmotInnerEvent::new(
        agent.account.account_id_hex.clone(),
        1_785_200_101,
        MARMOT_APP_EVENT_KIND_DELETE,
        vec![vec!["e".to_owned(), retained_reaction_id_hex.clone()]],
        "",
    )
    .encode()
    .unwrap();
    connector
        .runtime
        .send_message(
            &agent.account.account_id_hex,
            &group_id,
            forged_reaction_removal,
        )
        .await
        .unwrap();

    catch_up_until(
        &connector,
        &human.account.account_id_hex,
        &group_id_hex,
        |stored| deletes(stored, &retained_reaction_id_hex),
    )
    .await;

    let mut human_position = 0;
    let rejected = replay_missed(
        &connector,
        &human.account.account_id_hex,
        Some(&group_id_hex),
        &mut human_position,
    )
    .unwrap();
    assert!(
        !rejected.iter().any(|event| matches!(
            event,
            AgentControlEvent::MessageEdited {
                target_message_id_hex: projected_target,
                ..
            } if projected_target == &target_message_id_hex
        )),
        "wrong-author edit must not enter the agent feed: {rejected:?}"
    );
    assert!(
        !rejected.iter().any(|event| matches!(
            event,
            AgentControlEvent::ReactionRemoved {
                reaction_event_id_hex,
                ..
            } if reaction_event_id_hex == &retained_reaction_id_hex
        )),
        "wrong-author reaction removal must not enter the agent feed: {rejected:?}"
    );

    // Each row is read again just before it is projected, with the page read's visibility
    // rules: a row that stops being visible after the page was read (here its sender is
    // blocked; retention expiry and pruning work the same way) never goes out from the copy
    // the page holds.
    let hidden_id_hex = thread_reply("hidden mid-replay").await;
    assert!(
        catch_up_until(&connector, agent_id, &group_id_hex, |stored| {
            stored
                .iter()
                .any(|message| message.message_id_hex == hidden_id_hex)
        })
        .await,
        "the reply did not arrive"
    );
    let rows = connector
        .stored_rows(
            agent_id,
            Some(&group_id_hex),
            position,
            crate::inbound::INBOUND_PAGE_ROWS,
        )
        .unwrap();
    let mut page = StoredPage::new(agent_id, agent_id, rows);
    connector
        .runtime
        .block_user(agent_id, &human.account.account_id_hex)
        .await
        .unwrap();
    let mut in_flight = Vec::new();
    while let Some(event) = page.next_event(&connector).unwrap() {
        in_flight.push(event);
    }
    assert!(
        !in_flight.iter().any(|event| matches!(
            event,
            AgentControlEvent::InboundMessage { message, .. }
                if message.message_id_hex == hidden_id_hex
        )),
        "a row hidden after the page was read must not reach the agent: {in_flight:?}"
    );
}

/// mdk#3551: a backlog longer than one page reaches the next subscriber in full and in storage
/// order: the read pages on, saving the scope's mark after each page, instead of cutting the
/// backlog off. A mark that cannot be saved stops the read where the last one was saved, so no
/// later page saves past rows the client may not have, and the client is told. A row stored
/// after a subscription began is delivered to it. Two-row pages stand in for the production
/// page size.
#[tokio::test]
async fn stored_backlog_longer_than_a_page_reaches_the_next_subscriber_in_order() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let setup_runtime = MarmotAppRuntime::new(app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = setup_runtime.create_identity(setup).await.unwrap();
    let group_id = setup_runtime
        .create_group(
            &agent.account.account_id_hex,
            "agent backlog",
            std::slice::from_ref(&human.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    setup_runtime.drain_in_flight_work().await.unwrap();
    setup_runtime.shutdown().await;
    let group_id_hex = hex::encode(group_id.as_slice());
    let agent_id = agent.account.account_id_hex.as_str();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url],
        false,
        false,
    ))
    .unwrap();
    connector.runtime.catch_up_accounts().await.unwrap();

    // Reads the agent's stored rows for a subscription, returning whether the read completed,
    // the inbound texts it sent and how many `resync_required` events.
    let deliver = async |read: &mut crate::inbound::StoredRead, group: Option<&str>| {
        let mut frames = Vec::new();
        let read_ok = connector
            .deliver_stored_inbound(&None, agent_id, agent_id, group, read, &mut frames)
            .await
            .unwrap();
        let mut frames = frames.as_slice();
        let (mut texts, mut resyncs) = (Vec::new(), 0);
        while let Some(event) = read_envelope::<_, AgentControlEvent>(&mut frames)
            .await
            .unwrap()
        {
            match event.payload {
                AgentControlEvent::InboundMessage { message, .. } => texts.push(message.text),
                AgentControlEvent::ResyncRequired { .. } => resyncs += 1,
                _ => {}
            }
        }
        (read_ok, texts, resyncs)
    };
    // The first subscription to every group only sets the account's mark.
    let mut first = connector.stored_read(Some(agent_id), None, 2);
    assert_eq!(deliver(&mut first, None).await, (true, Vec::new(), 0));
    // A first subscription to the one group begins now, before the backlog is stored.
    let group = Some(group_id_hex.as_str());
    let mut group_first = connector.stored_read(Some(agent_id), group, 2);

    let backlog = (0..5)
        .map(|index| format!("backlog {index}"))
        .collect::<Vec<_>>();
    for text in &backlog {
        connector
            .send_final_response(
                &human.account.account_id_hex,
                &group_id_hex,
                text.clone(),
                None,
                None,
            )
            .await
            .unwrap();
    }
    assert!(
        catch_up_until(&connector, agent_id, &group_id_hex, |stored| {
            stored
                .iter()
                .any(|message| message.plaintext == backlog[backlog.len() - 1])
        })
        .await,
        "the backlog did not arrive"
    );

    // Its start was read before the backlog was stored, so all of it is new to it.
    assert_eq!(
        deliver(&mut group_first, group).await,
        (true, backlog.clone(), 0)
    );

    // The next subscription to every group cannot save its mark after the first page: the read
    // stops there and says so, and its next read resumes from the last saved mark.
    let mut subscription = connector.stored_read(Some(agent_id), None, 2);
    let saved = connector.inbound_marks.get(agent_id, None).unwrap();
    // A directory where the save stages its file fails the save even for root.
    let staging = connector
        .account_home
        .account_dir(agent_id)
        .join(".agent-inbound-marks.json.tmp");
    std::fs::create_dir(&staging).unwrap();
    let failed = deliver(&mut subscription, None).await;
    std::fs::remove_dir(&staging).unwrap();
    assert_eq!(failed, (false, backlog[..2].to_vec(), 1));
    assert_eq!(connector.inbound_marks.get(agent_id, None).unwrap(), saved);
    assert_eq!(
        deliver(&mut subscription, None).await,
        (true, backlog.clone(), 0)
    );
    let newest = connector
        .runtime
        .latest_message_insert_order(agent_id, None)
        .unwrap();
    assert_eq!(
        connector.inbound_marks.get(agent_id, None).unwrap(),
        InboundMark::After(newest),
        "the mark is saved through the last page"
    );
    let mut next = connector.stored_read(Some(agent_id), None, 2);
    assert_eq!(
        deliver(&mut next, None).await,
        (true, Vec::new(), 0),
        "nothing is sent twice"
    );
}

#[tokio::test]
async fn concurrent_send_final_with_repeated_idempotency_key_sends_once() {
    storage_sqlite::relax_storage_for_test_process();
    // GAP-06: a retry that reuses the same idempotency key must return the
    // ORIGINAL durable message ids without re-sending, so a post-write-timeout
    // retry can never double-post an unrecallable encrypted message. Observable
    // proof of "no second send": only one copy of the text lands in storage.
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let setup_runtime = MarmotAppRuntime::new(app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = setup_runtime.create_identity(setup).await.unwrap();
    let group_id = setup_runtime
        .create_group(
            &agent.account.account_id_hex,
            "agent idempotent send",
            std::slice::from_ref(&human.account.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    setup_runtime.shutdown().await;
    let group_id_hex = hex::encode(group_id.as_slice());

    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url],
        false,
        false,
    ))
    .unwrap();
    connector.runtime.catch_up_accounts().await.unwrap();

    let key = "retry-key-1".to_owned();
    let start = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let first_start = std::sync::Arc::clone(&start);
    let second_start = std::sync::Arc::clone(&start);
    let first_send = async {
        first_start.wait().await;
        connector
            .send_final_response(
                &agent.account.account_id_hex,
                &group_id_hex.to_uppercase(),
                "idempotent reply".to_owned(),
                None,
                Some(key.clone()),
            )
            .await
    };
    let second_send = async {
        second_start.wait().await;
        connector
            .send_final_response(
                &agent.account.account_id_hex,
                &group_id_hex,
                "idempotent reply".to_owned(),
                None,
                Some(key.clone()),
            )
            .await
    };
    let (first_result, second_result) = tokio::join!(first_send, second_send);

    let AgentControlResponse::FinalSent {
        message_ids_hex: first_ids,
        ..
    } = first_result.unwrap()
    else {
        panic!("expected first send to return FinalSent");
    };
    assert!(!first_ids.is_empty(), "a real send returns message ids");

    let AgentControlResponse::FinalSent {
        message_ids_hex: second_ids,
        ..
    } = second_result.unwrap()
    else {
        panic!("expected concurrent retry to return FinalSent");
    };
    assert_eq!(
        second_ids, first_ids,
        "a concurrent retry must return the leader ids across equivalent hex casing"
    );

    // Observable proof there was no second underlying send: exactly one copy of
    // the text exists in the agent's own group storage projection.
    let stored = connector
        .runtime
        .messages_with_query(
            &agent.account.account_id_hex,
            crate::AppMessageQuery {
                group_id_hex: Some(group_id_hex.clone()),
                kinds: None,
                limit: None,
            },
        )
        .unwrap();
    let copies = stored
        .iter()
        .filter(|m| m.plaintext == "idempotent reply")
        .count();
    assert_eq!(copies, 1, "a deduped retry must not re-post the message");
}

fn recorded_ids(
    store: &crate::send_idempotency::SendIdempotencyStore,
    key: &str,
    fingerprint: &str,
) -> Option<Vec<String>> {
    store
        .get_with_disposition(key, fingerprint)
        .map(|(ids, _)| ids)
}

fn record_ready(
    store: &crate::send_idempotency::SendIdempotencyStore,
    key: String,
    fingerprint: String,
    message_ids: Vec<String>,
) {
    store.record_with_disposition(
        key,
        fingerprint,
        message_ids,
        AgentControlSendMaintenanceDisposition::Ready,
    );
}

#[test]
fn send_idempotency_store_returns_recorded_ids_for_a_key() {
    use crate::send_idempotency::SendIdempotencyStore;

    let dir = tempfile::tempdir().unwrap();
    let store = SendIdempotencyStore::new(dir.path());
    let fingerprint = "fp-k1".to_owned();
    assert_eq!(
        recorded_ids(&store, "k1", &fingerprint),
        None,
        "an unseen key has no cached ids"
    );

    let ids = vec!["aa".repeat(32), "bb".repeat(32)];
    record_ready(&store, "k1".to_owned(), fingerprint.clone(), ids.clone());
    assert_eq!(
        recorded_ids(&store, "k1", &fingerprint),
        Some(ids),
        "a recorded key returns its message ids for a matching fingerprint"
    );
    assert_eq!(
        recorded_ids(&store, "k1", "fp-other"),
        None,
        "a recorded key with a non-matching fingerprint is a cache miss"
    );
    assert_eq!(
        recorded_ids(&store, "k2", &fingerprint),
        None,
        "an unrelated key stays absent"
    );

    let pending_ids = vec!["cc".repeat(32)];
    store.record_with_disposition(
        "k-pending".to_owned(),
        "fp-pending".to_owned(),
        pending_ids.clone(),
        AgentControlSendMaintenanceDisposition::PostJoinRotationPendingRetryable,
    );
    assert_eq!(
        store.get_with_disposition("k-pending", "fp-pending"),
        Some((
            pending_ids,
            AgentControlSendMaintenanceDisposition::PostJoinRotationPendingRetryable,
        )),
        "a retry must preserve the original machine-readable send disposition"
    );
}

async fn wait_for_idempotency_follower(
    store: &crate::send_idempotency::SendIdempotencyStore,
    key: &str,
    fingerprint: &str,
) {
    timeout(Duration::from_secs(1), async {
        while store.in_flight_participant_count(key, fingerprint) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the follower must join the leader's in-flight gate");
}

#[tokio::test]
async fn send_idempotency_store_same_request_waits_for_leader_result() {
    use crate::send_idempotency::{SendIdempotencyAcquisition, SendIdempotencyStore};

    let dir = tempfile::tempdir().unwrap();
    let store = SendIdempotencyStore::new(dir.path());
    let leader = match store.acquire("same-key", "same-fingerprint").await.unwrap() {
        SendIdempotencyAcquisition::Leader(leader) => leader,
        SendIdempotencyAcquisition::Completed(_) => panic!("first caller must lead"),
    };

    let follower_store = store.clone();
    let follower = tokio::spawn(async move {
        follower_store
            .acquire("same-key", "same-fingerprint")
            .await
            .unwrap()
    });
    wait_for_idempotency_follower(&store, "same-key", "same-fingerprint").await;
    assert!(!follower.is_finished());

    let ids = vec!["aa".repeat(32)];
    record_ready(
        &store,
        "same-key".to_owned(),
        "same-fingerprint".to_owned(),
        ids.clone(),
    );
    leader.complete(ids.clone(), AgentControlSendMaintenanceDisposition::Ready);
    drop(leader);

    match follower.await.unwrap() {
        SendIdempotencyAcquisition::Completed((recorded, disposition)) => {
            assert_eq!(recorded, ids);
            assert_eq!(disposition, AgentControlSendMaintenanceDisposition::Ready);
        }
        SendIdempotencyAcquisition::Leader(_) => {
            panic!("a follower must reuse the leader's committed result")
        }
    }
}

#[tokio::test]
async fn send_idempotency_store_failed_leader_leaves_request_retryable() {
    use crate::send_idempotency::{SendIdempotencyAcquisition, SendIdempotencyStore};

    let dir = tempfile::tempdir().unwrap();
    let store = SendIdempotencyStore::new(dir.path());
    let leader = match store
        .acquire("retry-key", "retry-fingerprint")
        .await
        .unwrap()
    {
        SendIdempotencyAcquisition::Leader(leader) => leader,
        SendIdempotencyAcquisition::Completed(_) => panic!("first caller must lead"),
    };

    let follower_store = store.clone();
    let follower = tokio::spawn(async move {
        follower_store
            .acquire("retry-key", "retry-fingerprint")
            .await
            .unwrap()
    });
    wait_for_idempotency_follower(&store, "retry-key", "retry-fingerprint").await;
    assert!(!follower.is_finished());
    drop(leader);

    match follower.await.unwrap() {
        SendIdempotencyAcquisition::Leader(_) => {}
        SendIdempotencyAcquisition::Completed(_) => {
            panic!("a failed leader has no committed result")
        }
    }
}

#[tokio::test]
async fn concurrent_new_fingerprint_reuses_transient_leader_result() {
    use crate::send_idempotency::{SendIdempotencyAcquisition, SendIdempotencyStore};

    let dir = tempfile::tempdir().unwrap();
    let store = SendIdempotencyStore::new(dir.path());
    record_ready(
        &store,
        "shared-key".to_owned(),
        "first-fingerprint".to_owned(),
        vec!["aa".repeat(32)],
    );
    let leader = match store
        .acquire("shared-key", "second-fingerprint")
        .await
        .unwrap()
    {
        SendIdempotencyAcquisition::Leader(leader) => leader,
        SendIdempotencyAcquisition::Completed(_) => {
            panic!("a new request body must remain a cache miss")
        }
    };

    let follower_store = store.clone();
    let follower = tokio::spawn(async move {
        follower_store
            .acquire("shared-key", "second-fingerprint")
            .await
            .unwrap()
    });
    wait_for_idempotency_follower(&store, "shared-key", "second-fingerprint").await;
    assert!(!follower.is_finished());

    let ids = vec!["bb".repeat(32)];
    record_ready(
        &store,
        "shared-key".to_owned(),
        "second-fingerprint".to_owned(),
        ids.clone(),
    );
    assert_eq!(
        recorded_ids(&store, "shared-key", "second-fingerprint"),
        None,
        "the original durable key binding remains first-write-wins"
    );
    leader.complete(
        ids.clone(),
        AgentControlSendMaintenanceDisposition::PostJoinRotationPendingRetryable,
    );
    drop(leader);

    match follower.await.unwrap() {
        SendIdempotencyAcquisition::Completed((recorded, disposition)) => {
            assert_eq!(recorded, ids);
            assert_eq!(
                disposition,
                AgentControlSendMaintenanceDisposition::PostJoinRotationPendingRetryable
            );
        }
        SendIdempotencyAcquisition::Leader(_) => {
            panic!("a concurrent follower must reuse the transient leader result")
        }
    }
    assert!(matches!(
        store
            .acquire("shared-key", "second-fingerprint")
            .await
            .unwrap(),
        SendIdempotencyAcquisition::Leader(_)
    ));
}

#[test]
fn send_idempotency_persist_preserves_existing_socket_directory_mode() {
    use crate::send_idempotency::SendIdempotencyStore;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let dev = dir.path().join("dev");
    std::fs::create_dir(&dev).unwrap();
    std::fs::set_permissions(&dev, std::fs::Permissions::from_mode(0o750)).unwrap();

    let store = SendIdempotencyStore::new(dir.path());
    record_ready(
        &store,
        "key".to_owned(),
        "fingerprint".to_owned(),
        vec!["aa".repeat(32)],
    );

    assert_eq!(
        std::fs::metadata(dev).unwrap().permissions().mode() & 0o777,
        0o750
    );
}

#[test]
fn send_idempotency_store_keeps_first_recorded_ids_for_a_key() {
    use crate::send_idempotency::SendIdempotencyStore;

    let dir = tempfile::tempdir().unwrap();
    let store = SendIdempotencyStore::new(dir.path());
    let first = vec!["11".repeat(32)];
    let second = vec!["22".repeat(32)];
    record_ready(
        &store,
        "dup".to_owned(),
        "fp-first".to_owned(),
        first.clone(),
    );
    // A repeat record (e.g. a racing duplicate) must not overwrite the original
    // committed entry: the first successful send for a key always wins, even if
    // the later record carries a different fingerprint.
    record_ready(&store, "dup".to_owned(), "fp-second".to_owned(), second);
    assert_eq!(recorded_ids(&store, "dup", "fp-first"), Some(first));
}

#[test]
fn send_idempotency_store_evicts_oldest_keys_past_capacity() {
    use crate::send_idempotency::SendIdempotencyStore;

    // Cap is 1024; fill past it and assert the oldest key is evicted FIFO while
    // the newest remain. This bounds memory for a long-lived connector.
    let dir = tempfile::tempdir().unwrap();
    let store = SendIdempotencyStore::new(dir.path());
    for n in 0..1100u32 {
        record_ready(
            &store,
            format!("key-{n}"),
            format!("fp-{n}"),
            vec![format!("{n:064x}")],
        );
    }
    assert_eq!(
        recorded_ids(&store, "key-0", "fp-0"),
        None,
        "oldest key must be evicted"
    );
    assert_eq!(
        recorded_ids(&store, "key-75", "fp-75"),
        None,
        "early keys must be evicted"
    );
    assert_eq!(
        recorded_ids(&store, "key-1099", "fp-1099"),
        Some(vec![format!("{:064x}", 1099)]),
        "the newest key must still be cached"
    );
    assert_eq!(
        recorded_ids(&store, "key-200", "fp-200"),
        Some(vec![format!("{:064x}", 200)]),
        "a key within the retained window must still be cached"
    );
}

#[test]
fn send_idempotency_store_survives_connector_restart() {
    use crate::messaging::send_final_fingerprint;
    use crate::send_idempotency::SendIdempotencyStore;

    let dir = tempfile::tempdir().unwrap();
    let fingerprint = send_final_fingerprint("aa", "bb", "hello", Some("cc"));
    let ids = vec!["aa".repeat(32)];
    {
        let store = SendIdempotencyStore::new(dir.path());
        record_ready(
            &store,
            "retry-key".to_owned(),
            fingerprint.clone(),
            ids.clone(),
        );
    }
    let reloaded = SendIdempotencyStore::new(dir.path());
    assert_eq!(
        recorded_ids(&reloaded, "retry-key", &fingerprint),
        Some(ids),
        "a persisted idempotency record must survive restart"
    );
    assert_eq!(
        recorded_ids(
            &reloaded,
            "retry-key",
            &send_final_fingerprint("aa", "bb", "hello", None)
        ),
        None,
        "a mismatched fingerprint must remain a cache miss after restart"
    );
}

#[test]
fn send_idempotency_store_persists_fifo_eviction() {
    use crate::send_idempotency::SendIdempotencyStore;

    let dir = tempfile::tempdir().unwrap();
    {
        let store = SendIdempotencyStore::new(dir.path());
        for n in 0..1100u32 {
            record_ready(
                &store,
                format!("key-{n}"),
                format!("fp-{n}"),
                vec![format!("{n:064x}")],
            );
        }
    }
    let reloaded = SendIdempotencyStore::new(dir.path());
    assert_eq!(
        recorded_ids(&reloaded, "key-0", "fp-0"),
        None,
        "oldest key must stay evicted"
    );
    assert_eq!(
        recorded_ids(&reloaded, "key-1099", "fp-1099"),
        Some(vec![format!("{:064x}", 1099)]),
        "newest retained key must reload from disk"
    );
}

#[test]
fn send_idempotency_store_ignores_corrupt_on_disk_file() {
    use crate::send_idempotency::SendIdempotencyStore;

    let dir = tempfile::tempdir().unwrap();
    let store = SendIdempotencyStore::new(dir.path());
    std::fs::create_dir_all(store.file_path().parent().unwrap()).unwrap();
    std::fs::write(store.file_path(), b"{not valid json").unwrap();

    let reloaded = SendIdempotencyStore::new(dir.path());
    assert_eq!(recorded_ids(&reloaded, "missing", "fp-missing"), None);
    record_ready(
        &reloaded,
        "fresh".to_owned(),
        "fp-fresh".to_owned(),
        vec!["cc".repeat(32)],
    );
    assert_eq!(
        recorded_ids(&reloaded, "fresh", "fp-fresh"),
        Some(vec!["cc".repeat(32)])
    );
}

#[test]
fn send_idempotency_store_atomic_write_replaces_stale_temp_file() {
    use crate::send_idempotency::SendIdempotencyStore;

    let dir = tempfile::tempdir().unwrap();
    let store = SendIdempotencyStore::new(dir.path());
    let temp_path = store.temp_path();
    std::fs::create_dir_all(store.file_path().parent().unwrap()).unwrap();
    std::fs::write(&temp_path, b"partial write from crashed writer").unwrap();

    record_ready(
        &store,
        "k1".to_owned(),
        "fp-k1".to_owned(),
        vec!["aa".repeat(32)],
    );

    assert!(!temp_path.exists());
    assert!(store.file_path().exists());
    assert_eq!(
        store.file_path().metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    let reloaded = SendIdempotencyStore::new(dir.path());
    assert_eq!(
        recorded_ids(&reloaded, "k1", "fp-k1"),
        Some(vec!["aa".repeat(32)])
    );
}

#[test]
fn send_final_fingerprint_pins_stable_digests() {
    use crate::messaging::send_final_fingerprint;

    assert_eq!(
        send_final_fingerprint("aa", "bb", "hello", None),
        "e252cba2c8a1728d36a0cc74a06b00502113fb22cdf10076dd73f5aa88d60f27"
    );
    assert_eq!(
        send_final_fingerprint("aa", "bb", "hello", Some("cc")),
        "f44ab9cc17e0db7571b1e6b1d76b12f09346ea94a576a2a8711272e2caaa6588"
    );
}

#[test]
fn send_final_fingerprint_includes_reply_to_target() {
    use crate::messaging::send_final_fingerprint;

    let without_reply = send_final_fingerprint("aa", "bb", "hello", None);
    let with_reply = send_final_fingerprint("aa", "bb", "hello", Some("cc"));
    assert_ne!(
        without_reply, with_reply,
        "reply target must participate in the request fingerprint"
    );
    assert_eq!(
        send_final_fingerprint("aa", "bb", "hello", Some("cc")),
        with_reply,
        "the same reply target must hash consistently"
    );
    assert_ne!(
        send_final_fingerprint("aa", "bb", "hello", None),
        send_final_fingerprint("aa", "bb", "hello", Some("")),
        "missing reply target must not collide with an empty reply target"
    );
}

#[test]
fn send_media_fingerprint_is_content_bound() {
    use crate::messaging::send_media_fingerprint;
    use marmot_app::MediaUploadAttachmentRequest;

    let attachment = |plaintext: &[u8]| MediaUploadAttachmentRequest {
        file_name: "a.png".to_owned(),
        media_type: "image/png".to_owned(),
        plaintext: plaintext.to_vec(),
        dim: None,
        thumbhash: None,
    };
    let first = send_media_fingerprint(
        "aa",
        "bb",
        Some("caption"),
        &[attachment(b"same bytes")],
        None,
    );
    assert_eq!(
        first, "9a0352dc88b6b8244b4ebd1863b2ddc73773eeb43adbcef368a4e1f0902a1d5e",
        "persisted plain-send retries must retain their pre-reply fingerprint"
    );
    assert_ne!(
        first,
        send_media_fingerprint(
            "aa",
            "bb",
            Some("caption"),
            &[attachment(b"different bytes")],
            None,
        )
    );
    assert_ne!(
        first,
        send_media_fingerprint("aa", "bb", None, &[attachment(b"same bytes")], None)
    );
    let ordered = send_media_fingerprint(
        "aa",
        "bb",
        Some("caption"),
        &[attachment(b"one"), attachment(b"two")],
        None,
    );
    assert_ne!(
        ordered,
        send_media_fingerprint(
            "aa",
            "bb",
            Some("caption"),
            &[attachment(b"two"), attachment(b"one")],
            None,
        ),
        "attachment order must change the fingerprint"
    );
    assert_ne!(
        first,
        send_media_fingerprint(
            "aa",
            "cc",
            Some("caption"),
            &[attachment(b"same bytes")],
            None
        ),
        "destination group must change the fingerprint"
    );
    let reply = send_media_fingerprint(
        "aa",
        "bb",
        Some("caption"),
        &[attachment(b"same bytes")],
        Some("cc"),
    );
    assert_ne!(first, reply, "adding a reply must change the fingerprint");
    assert_ne!(
        reply,
        send_media_fingerprint(
            "aa",
            "bb",
            Some("caption"),
            &[attachment(b"same bytes")],
            Some("dd")
        ),
        "a different reply target must change the fingerprint"
    );
}

#[tokio::test]
async fn media_upload_reader_enforces_connector_count_and_byte_limits() {
    use crate::media_roots::MediaAllowedRoots;
    use crate::messaging::{MediaUploadLimits, read_media_upload_attachments_with_limits};
    use agent_control::AgentControlMediaUpload;

    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("first.bin");
    let second = root.path().join("second.bin");
    let third = root.path().join("third.bin");
    let oversize = root.path().join("oversize.bin");
    std::fs::write(&first, b"1234").unwrap();
    std::fs::write(&second, b"12").unwrap();
    std::fs::write(&third, b"123").unwrap();
    std::fs::write(&oversize, b"12345").unwrap();
    let roots = MediaAllowedRoots::prepare(&[root.path().to_owned()]).unwrap();
    let limits = MediaUploadLimits {
        max_attachments: 2,
        max_attachment_bytes: 4,
        max_batch_bytes: 6,
    };
    let attachment = |path: &std::path::Path| AgentControlMediaUpload {
        path: path.to_string_lossy().into_owned(),
        media_type: "application/octet-stream".to_owned(),
        file_name: path.file_name().unwrap().to_string_lossy().into_owned(),
        dim: None,
        thumbhash: None,
    };

    let accepted = read_media_upload_attachments_with_limits(
        &roots,
        vec![attachment(&first), attachment(&second)],
        limits,
    )
    .await
    .unwrap();
    assert_eq!(
        accepted
            .iter()
            .map(|item| item.plaintext.as_slice())
            .collect::<Vec<_>>(),
        vec![b"1234".as_slice(), b"12".as_slice()]
    );

    for (attachments, reason) in [
        (
            vec![attachment(&first), attachment(&second), attachment(&third)],
            "attachment_count",
        ),
        (vec![attachment(&oversize)], "attachment_bytes"),
        (
            vec![attachment(&first), attachment(&third)],
            "aggregate_bytes",
        ),
    ] {
        assert!(matches!(
            read_media_upload_attachments_with_limits(&roots, attachments, limits).await,
            Err(crate::ConnectorError::MediaLimitsExceeded(actual)) if actual == reason
        ));
    }
}

#[tokio::test]
async fn media_temp_sweeper_removes_directories_older_than_cutoff() {
    use std::time::{Duration, SystemTime};

    use crate::media_temp::sweep_media_dirs_modified_before;

    let tmp = tempfile::tempdir().unwrap();
    let stale = tmp.path().join("stale-blob");
    tokio::fs::create_dir_all(&stale).await.unwrap();
    let cutoff = SystemTime::now() + Duration::from_secs(3600);
    let swept = sweep_media_dirs_modified_before(tmp.path(), cutoff)
        .await
        .unwrap();
    assert_eq!(
        swept, 1,
        "directories older than the cutoff must be removed"
    );
    assert!(!stale.exists(), "stale media dir must be deleted");
}

#[tokio::test]
async fn media_temp_sweeper_spares_dirs_with_recently_rewritten_files() {
    use std::time::{Duration, SystemTime};

    use crate::media_temp::sweep_media_dirs_modified_before;

    let tmp = tempfile::tempdir().unwrap();
    let blob_dir = tmp.path().join("blob");
    tokio::fs::create_dir_all(&blob_dir).await.unwrap();
    let file_path = blob_dir.join("media.bin");
    tokio::fs::write(&file_path, b"first download")
        .await
        .unwrap();

    // Pick a cutoff after the dir was created, then mimic a re-download of
    // the same blob: an in-place truncating overwrite updates the file mtime
    // but not the parent dir mtime.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let cutoff = SystemTime::now();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&file_path)
        .await
        .unwrap();
    use tokio::io::AsyncWriteExt as _;
    file.write_all(b"second download").await.unwrap();
    drop(file);

    let swept = sweep_media_dirs_modified_before(tmp.path(), cutoff)
        .await
        .unwrap();
    assert_eq!(
        swept, 0,
        "a dir whose file was re-downloaded after the cutoff must not be swept"
    );
    assert!(
        file_path.exists(),
        "recently re-downloaded media must survive the sweep"
    );

    // Once nothing inside the dir is newer than the cutoff, it is reclaimed.
    let late_cutoff = SystemTime::now() + Duration::from_secs(3600);
    let swept = sweep_media_dirs_modified_before(tmp.path(), late_cutoff)
        .await
        .unwrap();
    assert_eq!(swept, 1, "fully stale dirs are still reclaimed");
    assert!(!blob_dir.exists());
}

#[tokio::test]
async fn create_media_download_dir_hardens_root_and_blob_dir_to_0700() {
    use std::os::unix::fs::PermissionsExt as _;

    use crate::media_temp::create_media_download_dir_in;

    // Drive an isolated root directly so we never touch the process-global
    // `$TMPDIR` (which would race the rest of the suite under parallel load).
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("marmot-media");

    let subdir = "deadbeefcafef00d";
    let dir = create_media_download_dir_in(&root, subdir).await.unwrap();

    assert!(dir.is_dir(), "per-blob dir must be created");
    assert_eq!(
        dir,
        root.join(subdir),
        "per-blob dir must live under the marmot-media root"
    );

    let root_mode = std::fs::metadata(&root).unwrap().permissions().mode() & 0o777;
    let blob_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        root_mode, 0o700,
        "marmot-media root must be owner-only (0700), not world-traversable"
    );
    assert_eq!(
        blob_mode, 0o700,
        "per-blob dir must be owner-only (0700), not world-traversable"
    );

    // A repeat download must repair the modes left by an older client.
    for path in [&root, &dir] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let dir_again = create_media_download_dir_in(&root, subdir).await.unwrap();
    assert_eq!(dir, dir_again);
    for path in [&root, &dir] {
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{path:?} must be restored to mode 0700");
    }
}

#[tokio::test]
async fn create_media_download_dir_rejects_symlink_root_without_creating_child() {
    use crate::media_temp::create_media_download_dir_in;

    // A local attacker pre-creates `marmot-media` as a symlink to a directory
    // they control. We must refuse to use it and must NOT create the
    // secret-named `<ciphertext_sha256>` child (which would leak the hash into
    // the attacker's tree).
    let tmp = tempfile::tempdir().unwrap();
    let attacker_dir = tmp.path().join("attacker-owned");
    std::fs::create_dir(&attacker_dir).unwrap();
    let root = tmp.path().join("marmot-media");
    std::os::unix::fs::symlink(&attacker_dir, &root).unwrap();

    let subdir = "deadbeefcafef00d";
    let err = create_media_download_dir_in(&root, subdir)
        .await
        .expect_err("symlink root must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

    // The ciphertext-hash child must not have been materialized anywhere.
    assert!(
        !attacker_dir.join(subdir).exists(),
        "secret-named child must NOT be created inside the attacker-controlled symlink target"
    );
    assert!(
        std::fs::symlink_metadata(&root)
            .unwrap()
            .file_type()
            .is_symlink(),
        "we must not have replaced or followed the attacker's symlink"
    );
}

#[tokio::test]
async fn create_media_download_dir_rejects_non_directory_root_without_creating_child() {
    use crate::media_temp::create_media_download_dir_in;

    // If `marmot-media` already exists as a plain file (pre-created by another
    // user), refuse to use it and never derive the secret-named child.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("marmot-media");
    std::fs::write(&root, b"not a directory").unwrap();

    let subdir = "deadbeefcafef00d";
    let err = create_media_download_dir_in(&root, subdir)
        .await
        .expect_err("non-directory root must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

    assert!(
        root.is_file(),
        "the pre-existing file root must be left untouched"
    );
    assert!(
        !root.join(subdir).exists(),
        "no secret-named child may be created under a non-directory root"
    );
}

#[tokio::test]
async fn create_media_download_dir_rejects_symlink_per_blob_child() {
    use std::os::unix::fs::PermissionsExt as _;

    use crate::media_temp::create_media_download_dir_in;

    // The root itself is a valid owner-only directory, but a `<ciphertext_sha256>`
    // child was pre-planted as a symlink to an attacker-controlled directory
    // (the window a legacy/loose root leaves open). We must refuse to follow it,
    // so neither the 0700 chmod nor the later 0600 plaintext write lands in the
    // attacker's tree.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("marmot-media");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let attacker_dir = tmp.path().join("attacker-owned");
    std::fs::create_dir(&attacker_dir).unwrap();
    let subdir = "deadbeefcafef00d";
    std::os::unix::fs::symlink(&attacker_dir, root.join(subdir)).unwrap();

    let err = create_media_download_dir_in(&root, subdir)
        .await
        .expect_err("symlink per-blob child must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

    // The symlink must be left as-is (not followed) and the attacker's target
    // must not have been chmodded to 0700 by `harden_media_dir`.
    assert!(
        std::fs::symlink_metadata(root.join(subdir))
            .unwrap()
            .file_type()
            .is_symlink(),
        "we must not have replaced or followed the attacker's child symlink"
    );
    let attacker_mode = std::fs::metadata(&attacker_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_ne!(
        attacker_mode, 0o700,
        "the attacker-controlled target must not be hardened through the symlink"
    );
}

#[tokio::test]
async fn create_media_download_dir_rejects_non_directory_per_blob_child() {
    use std::os::unix::fs::PermissionsExt as _;

    use crate::media_temp::create_media_download_dir_in;

    // A `<ciphertext_sha256>` child pre-planted as a plain file under an
    // otherwise valid root must be rejected rather than written through.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("marmot-media");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let subdir = "deadbeefcafef00d";
    std::fs::write(root.join(subdir), b"not a directory").unwrap();

    let err = create_media_download_dir_in(&root, subdir)
        .await
        .expect_err("non-directory per-blob child must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

    assert!(
        root.join(subdir).is_file(),
        "the pre-existing file child must be left untouched"
    );
}

// ---- mdk#1380 opt-in large-session reconciliation benchmark ----
//
// `just bench-idle-reconciliation` runs this ignored test (release profile).
// It builds one agent account with several joined groups, lets one long-lived
// inbound subscription idle over many compressed former-intervals, then proves
// with deterministic counters that (a) steady-state idle reconciliation no
// longer scales as repeated full-state scans and (b) a real state change still
// triggers a prompt pass. The MDK_BENCH lines are the recorded profile result.

#[tokio::test]
#[ignore = "opt-in reconciliation benchmark; run via just bench-idle-reconciliation"]
async fn bench_idle_reconciliation_scaling() {
    const BENCH_BASE: Duration = Duration::from_millis(250);
    const BENCH_MAX: Duration = Duration::from_millis(2_000);
    let group_total: usize = std::env::var("MDK_IDLE_RECONCILE_GROUPS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(8);

    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let setup_runtime = MarmotAppRuntime::new(app);
    let setup = AccountSetupRequest {
        default_relays: vec![crate::validation::endpoint(&relay_url)],
        bootstrap_relays: vec![crate::validation::endpoint(&relay_url)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let agent = setup_runtime
        .create_identity(setup.relay_options_only())
        .await
        .unwrap();
    let human = setup_runtime.create_identity(setup).await.unwrap();
    let mut group_ids = Vec::new();
    for index in 0..group_total {
        let group_id = setup_runtime
            .create_group(
                &human.account.account_id_hex,
                &format!("idle reconcile bench {index}"),
                std::slice::from_ref(&agent.account.account_id_hex),
                None,
            )
            .await
            .unwrap()
            .operation
            .expect("fixture group is created");
        accept_group_invite_retrying_busy(&setup_runtime, &agent.account.account_id_hex, &group_id)
            .await;
        group_ids.push(group_id);
    }
    setup_runtime.shutdown().await;

    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url],
        false,
        false,
    ))
    .unwrap();
    connector.start().await.unwrap();

    // Drive the shared catch-up driver and the invite-policy worker over the
    // connector's real runtime at compressed intervals, on the connector's own
    // telemetry so the counters attribute both sources in one process.
    let driver = crate::event_projection::InboundCatchUpDriver::with_schedule(
        connector.runtime.clone(),
        connector.reconcile_telemetry.clone(),
        crate::event_projection::InboundCatchUpSchedule {
            base: BENCH_BASE,
            max: BENCH_MAX,
        },
    );
    let (_catch_up_events, _catch_up_subscription) = driver.subscribe();
    let invite_connector = connector.clone();
    let invite_worker = tokio::spawn(async move {
        invite_connector
            .run_invite_policy_worker(crate::invite_policy::InvitePolicySchedule {
                base: BENCH_BASE,
                max: BENCH_MAX,
                retry_base: BENCH_BASE,
                retry_max: BENCH_MAX,
            })
            .await;
    });

    // One long-lived, otherwise-idle subscription: initial catch-up plus the
    // safety net over ~10 seconds (40 former base intervals at fixed rate).
    driver.request().await.unwrap();
    sleep(Duration::from_millis(10_000)).await;

    let snapshot = connector.reconcile_telemetry.snapshot();
    let performance = connector
        .runtime
        .shared_services()
        .app_performance_telemetry()
        .snapshot();
    assert_eq!(snapshot.catch_up_passes_failed, 0);
    assert_eq!(snapshot.invite_enumerations_failed, 0);
    assert!(
        snapshot.catch_up_passes_started >= 3,
        "safety net must still run while quiet"
    );
    assert!(
        snapshot.catch_up_passes_started <= 10,
        "idle passes must back off, got {}",
        snapshot.catch_up_passes_started
    );
    assert!(
        snapshot.invite_enumerations_completed <= 12,
        "idle enumerations must back off, got {}",
        snapshot.invite_enumerations_completed
    );
    assert_eq!(
        snapshot.invite_candidate_rows_considered, 0,
        "no pending invites: the enumeration must read zero candidate rows"
    );
    let catch_up_avg_ms = performance
        .account_catch_up
        .duration_ms
        .sum_ms
        .checked_div(performance.account_catch_up.attempts.max(1))
        .unwrap_or(0);
    let sync_avg_ms = performance
        .account_sync
        .duration_ms
        .sum_ms
        .checked_div(performance.account_sync.attempts.max(1))
        .unwrap_or(0);
    crate::test_support::emit_benchmark_line(format!(
        "MDK_BENCH idle groups={group_total} scheduled_passes={} pass_avg_ms={catch_up_avg_ms} sync_avg_ms={sync_avg_ms}",
        snapshot.catch_up_passes_started,
    ));
    crate::test_support::emit_benchmark_line(format!(
        "MDK_BENCH idle invite_enumerations={} candidate_rows={} accounts={}",
        snapshot.invite_enumerations_completed,
        snapshot.invite_candidate_rows_considered,
        snapshot.invite_accounts_considered,
    ));

    // A real state change must pull the net back promptly: send a live message
    // and measure the gap until the next scheduled pass starts.
    let before = connector
        .reconcile_telemetry
        .snapshot()
        .catch_up_passes_started;
    connector
        .runtime
        .send_message(
            &agent.account.label,
            &group_ids[0],
            b"bench activity marker".to_vec(),
        )
        .await
        .unwrap();
    let sent_at = std::time::Instant::now();
    wait_for_counter(
        || {
            connector
                .reconcile_telemetry
                .snapshot()
                .catch_up_passes_started
        },
        before + 1,
        4 * BENCH_BASE,
    )
    .await;
    let wake_gap_ms = sent_at.elapsed().as_millis();
    crate::test_support::emit_benchmark_line(format!(
        "MDK_BENCH activity wake_gap_ms={wake_gap_ms} base_ms=250"
    ));
    assert!(
        wake_gap_ms <= 2 * BENCH_BASE.as_millis() + 250,
        "activity must reset the net promptly, took {wake_gap_ms}ms"
    );

    let session_db = dir
        .path()
        .join("accounts")
        .join(&agent.account.label)
        .join("session.sqlite");
    if let Ok(metadata) = std::fs::metadata(&session_db) {
        crate::test_support::emit_benchmark_line(format!(
            "MDK_BENCH session_db_bytes={}",
            metadata.len()
        ));
    }
    invite_worker.abort();
    connector.runtime.shutdown().await;
}

#[tokio::test]
async fn optional_management_socket_cannot_interrupt_regular_control() {
    for blocked_bind in [true, false] {
        let dir = tempfile::Builder::new()
            .prefix(".mdk-mgmt-")
            .tempdir_in(std::env::var_os("HOME").unwrap())
            .unwrap();
        let socket = dir.path().join("dev/wn-agent.sock");
        let management = dir.path().join("dev/usage-diagnostics.sock");
        if blocked_bind {
            fs_private::create_dir_all_private(&management).unwrap();
        }
        let config = test_config(dir.path(), socket.clone(), Vec::new(), false, false);
        let server = tokio::spawn(serve_socket(config));
        let response = send_control_request(
            &socket,
            "management-start",
            AgentControlRequest::AccountList,
        )
        .await;
        assert!(matches!(
            response.payload,
            AgentControlResponse::AccountList { .. }
        ));
        let _stalled = if !blocked_bind {
            let mut malformed = tokio::net::UnixStream::connect(&management).await.unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut malformed, &[255])
                .await
                .unwrap();
            let stalled = tokio::net::UnixStream::connect(&management).await.unwrap();
            Some(stalled)
        } else {
            None
        };
        let response = timeout(
            Duration::from_secs(1),
            send_control_request(
                &socket,
                "management-stalled",
                AgentControlRequest::AccountList,
            ),
        )
        .await
        .expect("management peers must not consume the normal control loop's two-second budget");
        assert!(matches!(
            response.payload,
            AgentControlResponse::AccountList { .. }
        ));
        assert!(!server.is_finished());
        server.abort();
        let _ = server.await;
    }
}

/// Verify co-admin validation, alias deduplication, and rights in the initial Welcome.
#[tokio::test]
async fn connector_creates_admin_in_founding_state() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let socket = dir.path().join("dev/wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        vec![relay.url().await.to_string()],
        false,
        false,
    ))
    .unwrap();
    let agent = connector.account_home.create_account("agent").unwrap();
    let owner = connector.account_home.create_account("owner").unwrap();
    let outsider = connector.account_home.create_account("outsider").unwrap();
    connector
        .runtime
        .publish_key_package(&owner.label)
        .await
        .unwrap();
    let listener = bind_connector_socket(&socket).unwrap();
    let capabilities = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "capabilities",
        AgentControlRequest::GroupCreateCapabilities,
    )
    .await;
    assert!(matches!(
        capabilities.payload,
        AgentControlResponse::GroupCreateCapabilities {
            initial_admins: true
        }
    ));
    assert!(connector.app.groups(&agent.label).unwrap().is_empty());
    for (error_code, admins) in [
        (
            Some("invalid_group_create"),
            vec![outsider.account_id_hex.clone()],
        ),
        (Some("app_error"), vec!["invalid".to_owned()]),
        (Some("app_error"), vec![String::new()]),
        (
            None,
            vec![
                marmot_app::npub_for_account_id(&owner.account_id_hex).unwrap(),
                owner.account_id_hex.clone(),
            ],
        ),
    ] {
        let response = serve_control_request_once(
            &connector,
            &listener,
            &socket,
            "create",
            AgentControlRequest::GroupCreateWithAdmins {
                account_id_hex: agent.account_id_hex.clone(),
                name: "Team".into(),
                members: vec![owner.account_id_hex.clone()],
                admins,
                description: None,
                relays: None,
            },
        )
        .await;
        if let Some(expected_code) = error_code {
            assert!(
                matches!(response.payload, AgentControlResponse::Error { code, .. } if code == expected_code)
            );
            assert!(connector.app.groups(&agent.label).unwrap().is_empty());
            continue;
        }
        let AgentControlResponse::GroupCreated { group_id_hex, .. } = response.payload else {
            panic!("Expected founding-admin creation");
        };
        let group = connector
            .app
            .group(&agent.label, &group_id_hex)
            .unwrap()
            .unwrap();
        assert_eq!(
            group
                .admin_policy
                .admins
                .into_iter()
                .collect::<HashSet<_>>(),
            HashSet::from([agent.account_id_hex.clone(), owner.account_id_hex.clone()])
        );
        let group_id = GroupId::new(hex::decode(&group_id_hex).unwrap());
        timeout(Duration::from_secs(10), async {
            while connector
                .app
                .group(&owner.label, &group_id_hex)
                .unwrap()
                .is_none()
            {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        accept_group_invite_retrying_busy(&connector.runtime, &owner.label, &group_id).await;
        let joined = connector
            .app
            .group(&owner.label, &group_id_hex)
            .unwrap()
            .unwrap();
        assert!(joined.admin_policy.admins.contains(&owner.account_id_hex));
    }
    connector.runtime.shutdown().await;
}

#[tokio::test]
async fn connector_socket_creates_group_with_member_refs_and_relay_override() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let alternate = MockRelay::run().await.unwrap();
    let alternate_url = alternate.url().await.to_string();
    let socket = dir.path().join("dev/wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        vec![relay_url.clone()],
        false,
        false,
    ))
    .unwrap();
    let agent = connector.account_home.create_account("agent").unwrap();
    let peer = connector.account_home.create_account("peer").unwrap();
    connector
        .runtime
        .publish_key_package(&peer.label)
        .await
        .unwrap();
    let listener = bind_connector_socket(&socket).unwrap();
    let member_refs = [
        peer.label.clone(),
        peer.account_id_hex.clone(),
        marmot_app::npub_for_account_id(&peer.account_id_hex).unwrap(),
    ];
    let unavailable = connector
        .account_home
        .create_account("unavailable")
        .unwrap();
    let rejected = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "atomic-create",
        AgentControlRequest::GroupCreate {
            account_id_hex: agent.account_id_hex.clone(),
            name: "Atomic control request".into(),
            members: vec![peer.label.clone(), unavailable.label],
            description: None,
            relays: None,
        },
    )
    .await;
    assert!(matches!(
        rejected.payload,
        AgentControlResponse::Error { code, .. } if code == "app_error"
    ));
    assert!(connector.app.groups(&agent.label).unwrap().is_empty());
    for (index, member_ref) in member_refs.into_iter().enumerate() {
        let relays = (index == 1).then(|| vec![alternate_url.clone()]);
        let response = serve_control_request_once(
            &connector,
            &listener,
            &socket,
            "create-group",
            AgentControlRequest::GroupCreate {
                account_id_hex: agent.account_id_hex.to_uppercase(),
                name: "Agent group".into(),
                members: vec![member_ref],
                description: Some("Created through the control socket".into()),
                relays,
            },
        )
        .await;
        assert_eq!(response.id.as_deref(), Some("create-group"));
        let AgentControlResponse::GroupCreated {
            group_id_hex,
            pending_welcome_count,
            agent_created,
        } = response.payload
        else {
            panic!("expected group_created, got {:?}", response.payload);
        };
        assert!(
            crate::agent_created_groups::AgentCreatedGroupsStore::new(dir.path())
                .contains(&agent.account_id_hex, &group_id_hex)
                .unwrap()
        );
        assert!(
            !connector
                .allowlists
                .contains(&agent.account_id_hex, &peer.account_id_hex)
                .unwrap()
        );
        assert_eq!(hex::decode(&group_id_hex).unwrap().len(), 16);
        assert_eq!(pending_welcome_count, Some(0));
        assert!(agent_created);
        let groups = connector.app.groups(&agent.label).unwrap();
        let group = groups
            .iter()
            .find(|group| group.group_id_hex == group_id_hex)
            .unwrap();
        assert_eq!(group.profile.name, "Agent group");
        assert_eq!(
            group.admin_policy.admins,
            vec![agent.account_id_hex.clone()],
            "Legacy creation keeps creator-only admins"
        );
        assert_eq!(
            group.profile.description,
            "Created through the control socket"
        );
        assert_eq!(
            group.nostr_routing.relays,
            vec![if index == 1 {
                alternate_url.clone()
            } else {
                relay_url.clone()
            }]
        );
        let info = connector
            .group_info_response(&agent.account_id_hex, &group_id_hex)
            .await
            .unwrap();
        assert!(matches!(
            info,
            AgentControlResponse::GroupInfo {
                member_count: 2,
                agent_created: true,
                ..
            }
        ));
    }
    // A group created outside the control op has no activation provenance.
    let other = connector
        .runtime
        .create_group(
            &agent.label,
            "External group",
            std::slice::from_ref(&peer.label),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    assert!(matches!(
        connector
            .group_info_response(&agent.account_id_hex, &hex::encode(other.as_slice()))
            .await
            .unwrap(),
        AgentControlResponse::GroupInfo {
            agent_created: false,
            ..
        }
    ));
    // Persistence failure must not disguise a canonical create as a retryable
    // failure or enable activation without a durable provenance record.
    std::fs::rename(
        &connector.agent_created_groups.dir,
        dir.path().join("saved-provenance"),
    )
    .unwrap();
    std::fs::write(&connector.agent_created_groups.dir, b"blocked directory").unwrap();
    let response = connector
        .create_group_response(
            &agent.account_id_hex,
            "Untracked group".into(),
            vec![peer.label.clone()],
            Vec::new(),
            None,
            None,
        )
        .await
        .unwrap();
    let AgentControlResponse::GroupCreated {
        group_id_hex,
        agent_created: false,
        ..
    } = response
    else {
        panic!("expected canonical create with unavailable provenance");
    };
    assert!(matches!(
        connector
            .group_info_response(&agent.account_id_hex, &group_id_hex)
            .await
            .expect("unavailable provenance must not suppress valid group info"),
        AgentControlResponse::GroupInfo {
            member_count: 2,
            is_direct: true,
            agent_created: false,
            ..
        }
    ));
    assert!(
        connector
            .app
            .groups(&agent.label)
            .unwrap()
            .iter()
            .any(|group| group.group_id_hex == group_id_hex)
    );
    connector.runtime.shutdown().await;
}

#[tokio::test]
async fn connector_group_profile_update_preserves_fields_and_requires_current_admin() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let socket = dir.path().join("dev/wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        vec![relay.url().await.to_string()],
        false,
        false,
    ))
    .unwrap();
    let agent = connector.account_home.create_account("agent").unwrap();
    let peer = connector.account_home.create_account("peer").unwrap();
    connector
        .runtime
        .publish_key_package(&peer.label)
        .await
        .unwrap();
    let group_id = connector
        .runtime
        .create_group(
            &agent.label,
            "Original",
            std::slice::from_ref(&peer.label),
            Some("Keep this description".into()),
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    let group_id_hex = hex::encode(group_id.as_slice());
    let listener = bind_connector_socket(&socket).unwrap();

    let update = |name, description| AgentControlRequest::GroupProfileUpdate {
        account_id_hex: agent.account_id_hex.clone(),
        group_id_hex: group_id_hex.clone(),
        name,
        description,
    };
    let renamed = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "rename",
        update(Some("Renamed".into()), None),
    )
    .await;
    assert!(matches!(
        renamed.payload,
        AgentControlResponse::GroupProfileUpdated {
            ref group_id_hex,
            ref message_ids_hex,
        } if group_id_hex == &hex::encode(group_id.as_slice()) && !message_ids_hex.is_empty()
    ));
    let changed = connector
        .app
        .groups(&agent.label)
        .unwrap()
        .into_iter()
        .find(|group| group.group_id_hex == group_id_hex)
        .unwrap();
    assert_eq!(changed.profile.name, "Renamed");
    assert_eq!(changed.profile.description, "Keep this description");

    let cleared = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "clear-description",
        update(None, Some(String::new())),
    )
    .await;
    assert!(matches!(
        cleared.payload,
        AgentControlResponse::GroupProfileUpdated { .. }
    ));
    let changed = connector
        .app
        .groups(&agent.label)
        .unwrap()
        .into_iter()
        .find(|group| group.group_id_hex == group_id_hex)
        .unwrap();
    assert_eq!(changed.profile.name, "Renamed");
    assert_eq!(changed.profile.description, "");

    let oversized = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "oversized-name",
        update(Some("é".repeat(129)), None),
    )
    .await;
    assert!(matches!(
        oversized.payload,
        AgentControlResponse::Error { ref code, retryable: false, .. } if code == "invalid_group_profile"
    ));

    connector
        .runtime
        .promote_admin(&agent.label, &group_id, &peer.account_id_hex)
        .await
        .unwrap();
    connector
        .runtime
        .self_demote_admin(&agent.label, &group_id)
        .await
        .unwrap();
    let denied = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "not-admin",
        update(Some("Forbidden".into()), None),
    )
    .await;
    assert!(matches!(
        denied.payload,
        AgentControlResponse::Error { ref code, retryable: false, .. } if code == "not_group_admin"
    ));
    let invalid = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "no-fields",
        update(None, None),
    )
    .await;
    assert!(matches!(
        invalid.payload,
        AgentControlResponse::Error { ref code, retryable: false, .. } if code == "invalid_group_profile"
    ));
    connector.runtime.shutdown().await;
}

#[tokio::test]
async fn connector_group_create_rejects_invalid_inputs_without_creating_groups() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev/wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        vec!["wss://relay.example.com".into()],
        false,
        false,
    ))
    .unwrap();
    let agent = connector.account_home.create_account("agent").unwrap();
    let listener = bind_connector_socket(&socket).unwrap();
    let cases = [
        (
            "not-hex".into(),
            "Group".into(),
            vec![],
            None,
            None,
            "invalid_hex",
        ),
        (
            "11".repeat(32),
            "Group".into(),
            vec![],
            None,
            None,
            "account_home_error",
        ),
        (
            agent.account_id_hex.clone(),
            " ".into(),
            vec![],
            None,
            None,
            "invalid_group_create",
        ),
        (
            agent.account_id_hex.clone(),
            "é".repeat(129),
            vec![],
            None,
            None,
            "invalid_group_create",
        ),
        (
            agent.account_id_hex.clone(),
            "Group".into(),
            vec![" ".into()],
            None,
            None,
            "invalid_group_create",
        ),
        (
            agent.account_id_hex.clone(),
            "Group".into(),
            vec![],
            Some("x".repeat(4097)),
            None,
            "invalid_group_create",
        ),
        (
            agent.account_id_hex.clone(),
            "Group".into(),
            vec!["invalid-member".into()],
            None,
            None,
            "app_error",
        ),
        (
            agent.account_id_hex.clone(),
            "Group".into(),
            vec![],
            None,
            Some(vec![]),
            "app_error",
        ),
        (
            agent.account_id_hex.clone(),
            "Group".into(),
            vec![],
            None,
            Some(vec!["https://relay.example.com".into()]),
            "app_error",
        ),
        (
            agent.account_id_hex.clone(),
            "Group".into(),
            vec![],
            None,
            Some(vec!["wss://192.168.1.1".into()]),
            "app_error",
        ),
    ];
    for (account_id_hex, name, members, description, relays, expected_code) in cases {
        let response = serve_control_request_once(
            &connector,
            &listener,
            &socket,
            "invalid-create",
            AgentControlRequest::GroupCreate {
                account_id_hex,
                name,
                members,
                description,
                relays,
            },
        )
        .await;
        let AgentControlResponse::Error {
            code,
            message,
            retryable,
        } = response.payload
        else {
            panic!("expected error");
        };
        assert_eq!(code, expected_code);
        assert!(!retryable);
        assert!(!message.contains(&agent.account_id_hex));
        assert!(connector.app.groups(&agent.label).unwrap().is_empty());
    }
    connector.runtime.shutdown().await;
}

#[test]
fn agent_created_groups_store_round_trip_is_private_and_account_scoped() {
    use crate::agent_created_groups::AgentCreatedGroupsStore;
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let store = AgentCreatedGroupsStore::new(dir.path());
    let account = "ab".repeat(32);
    let other_account = "cd".repeat(32);
    let group = "ef".repeat(16);
    assert!(!store.contains(&account, &group).unwrap());
    store
        .add(&account.to_uppercase(), &group.to_uppercase())
        .unwrap();
    store.add(&account, &group).unwrap();
    // MLS group ids are variable length, not Nostr routing handles.
    store.add(&account, "123456").unwrap();
    let reopened = AgentCreatedGroupsStore::new(dir.path());
    assert!(reopened.contains(&account, &group).unwrap());
    assert!(reopened.contains(&account, "123456").unwrap());
    assert!(!reopened.contains(&other_account, &group).unwrap());
    let path = store.dir.join(format!("{account}.json"));
    let record: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(record["group_ids_hex"].as_array().unwrap().len(), 2);
    assert_eq!(
        std::fs::metadata(&store.dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(std::fs::read_dir(&store.dir).unwrap().count(), 1);
    assert!(store.add("../escape", &group).is_err());
    // A relocated record cannot activate a different account or redirect writes.
    let other_path = store.dir.join(format!("{other_account}.json"));
    std::fs::copy(&path, &other_path).unwrap();
    assert!(!store.contains(&other_account, &group).unwrap());
    std::fs::write(&path, b"invalid json").unwrap();
    assert!(!store.contains(&account, &group).unwrap());
    store.add(&account, &group).unwrap();
    assert!(reopened.contains(&account, &group).unwrap());
}

#[test]
fn agent_created_groups_store_removal_is_durable_and_scoped() {
    use crate::agent_created_groups::AgentCreatedGroupsStore;
    let dir = tempfile::tempdir().unwrap();
    let store = AgentCreatedGroupsStore::new(dir.path());
    let account = "ab".repeat(32);
    let other_account = "cd".repeat(32);
    let group = "ef".repeat(16);
    store.remove(&account, &group).unwrap();
    assert!(!store.dir.exists(), "missing records need no write");
    store.add(&account, &group).unwrap();
    store.add(&account, "123456").unwrap();
    store.add(&other_account, &group).unwrap();
    store
        .remove(&account.to_uppercase(), &group.to_uppercase())
        .unwrap();
    store.remove(&account, &group).unwrap();
    let reopened = AgentCreatedGroupsStore::new(dir.path());
    assert!(!reopened.contains(&account, &group).unwrap());
    assert!(reopened.contains(&account, "123456").unwrap());
    assert!(reopened.contains(&other_account, &group).unwrap());
    let path = store.dir.join(format!("{account}.json"));
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[tokio::test]
async fn connector_socket_leaves_group_and_removes_activation_provenance() {
    storage_sqlite::relax_storage_for_test_process();
    connector_leave_group_case(false).await;
}

#[tokio::test]
async fn connector_leave_acknowledges_success_when_provenance_cleanup_fails() {
    storage_sqlite::relax_storage_for_test_process();
    connector_leave_group_case(true).await;
}

async fn connector_leave_group_case(block_cleanup: bool) {
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let socket = dir.path().join("dev/wn-agent.sock");
    let connector = AgentConnector::open(test_config(
        dir.path(),
        socket.clone(),
        vec![relay.url().await.to_string()],
        false,
        false,
    ))
    .unwrap();
    let agent = connector.account_home.create_account("agent").unwrap();
    let peer = connector.account_home.create_account("peer").unwrap();
    connector
        .runtime
        .publish_key_package(&peer.label)
        .await
        .unwrap();
    let AgentControlResponse::GroupCreated { group_id_hex, .. } = connector
        .create_group_response(
            &agent.account_id_hex,
            "Leave test".into(),
            vec![peer.label.clone()],
            Vec::new(),
            None,
            None,
        )
        .await
        .unwrap()
    else {
        panic!("expected created group")
    };
    let listener = bind_connector_socket(&socket).unwrap();
    let missing = "ab".repeat(16);
    connector
        .agent_created_groups
        .add(&agent.account_id_hex, &missing)
        .unwrap();
    for (account, group, expected_code) in [
        (
            agent.account_id_hex.clone(),
            "not-hex".into(),
            "invalid_hex",
        ),
        ("not-hex".into(), group_id_hex.clone(), "invalid_hex"),
        (agent.account_id_hex.clone(), missing.clone(), "app_error"),
    ] {
        let response = serve_control_request_once(
            &connector,
            &listener,
            &socket,
            "leave-invalid",
            AgentControlRequest::GroupLeave {
                account_id_hex: account,
                group_id_hex: group,
            },
        )
        .await;
        let AgentControlResponse::Error {
            code, retryable, ..
        } = response.payload
        else {
            panic!("expected leave error");
        };
        assert_eq!(code, expected_code);
        assert!(!retryable);
        assert!(
            connector
                .agent_created_groups
                .contains(&agent.account_id_hex, &group_id_hex)
                .unwrap()
        );
        assert!(
            connector
                .agent_created_groups
                .contains(&agent.account_id_hex, &missing)
                .unwrap()
        );
    }
    let admin_error = connector
        .leave_group_response(&agent.account_id_hex, &group_id_hex)
        .await
        .unwrap_err();
    assert_eq!(admin_error.code(), "app_error");
    assert!(!admin_error.retryable());
    assert!(
        connector
            .agent_created_groups
            .contains(&agent.account_id_hex, &group_id_hex)
            .unwrap()
    );
    let group_id = GroupId::new(hex::decode(&group_id_hex).unwrap());
    connector
        .runtime
        .promote_admin(&agent.label, &group_id, &peer.account_id_hex)
        .await
        .unwrap();
    connector
        .runtime
        .self_demote_admin(&agent.label, &group_id)
        .await
        .unwrap();
    // A directory at the atomic-write staging path reliably fails writes,
    // including when tests run as root, without damaging the durable record.
    let blocked_temp = connector
        .agent_created_groups
        .dir
        .join(format!(".{}.json.tmp", agent.account_id_hex));
    if block_cleanup {
        std::fs::create_dir(&blocked_temp).unwrap();
    }
    let response = serve_control_request_once(
        &connector,
        &listener,
        &socket,
        "leave-1",
        AgentControlRequest::GroupLeave {
            account_id_hex: agent.account_id_hex.to_uppercase(),
            group_id_hex: group_id_hex.to_uppercase(),
        },
    )
    .await;
    assert_eq!(response.id.as_deref(), Some("leave-1"));
    assert_eq!(response.payload, AgentControlResponse::Ack);
    let reopened = crate::agent_created_groups::AgentCreatedGroupsStore::new(dir.path());
    if block_cleanup {
        assert!(
            reopened
                .contains(&agent.account_id_hex, &group_id_hex)
                .unwrap()
        );
        std::fs::remove_dir(&blocked_temp).unwrap();
        // Repair only the idempotent metadata operation, never repeat the leave.
        reopened
            .remove(&agent.account_id_hex, &group_id_hex)
            .unwrap();
        reopened
            .remove(&agent.account_id_hex, &group_id_hex)
            .unwrap();
    }
    assert!(
        !reopened
            .contains(&agent.account_id_hex, &group_id_hex)
            .unwrap()
    );
    assert!(matches!(
        connector
            .group_info_response(&agent.account_id_hex, &group_id_hex)
            .await
            .unwrap(),
        AgentControlResponse::GroupInfo {
            agent_created: false,
            ..
        }
    ));
    assert!(reopened.contains(&agent.account_id_hex, &missing).unwrap());
    connector.runtime.shutdown().await;
}
async fn mock_relay_url() -> (MockRelay, String) {
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    (relay, relay_url)
}

/// Publish one NIP-65 and one inbox list, each naming a second relay, so every
/// entry a later edit must preserve is a real reachable endpoint.
async fn publish_nip65_and_inbox(
    app: &MarmotApp,
    account: &marmot_account::AccountSummary,
    relay_endpoint: cgka_traits::TransportEndpoint,
    read_only_endpoint: cgka_traits::TransportEndpoint,
    write_only_endpoint: cgka_traits::TransportEndpoint,
    inbox_endpoint: cgka_traits::TransportEndpoint,
) {
    app.publish_account_nip65_relay_set(
        &account.label,
        vec![relay_endpoint.clone(), read_only_endpoint],
        vec![relay_endpoint.clone(), write_only_endpoint],
        vec![relay_endpoint.clone()],
    )
    .await
    .unwrap();
    app.publish_account_relay_list_kind(
        &account.label,
        "inbox",
        vec![relay_endpoint.clone(), inbox_endpoint],
        vec![relay_endpoint],
    )
    .await
    .unwrap();
}

/// Deterministic publication targets for the relay-list preservation test.
/// `None` refuses all writes; `Some(url)` refuses NIP-65 declarations adopting
/// that URL while accepting seeds and removals. Reads remain available.
#[derive(Debug)]
struct RelayListTestWritePolicy(Option<String>);

impl nostr_relay_builder::builder::WritePolicy for RelayListTestWritePolicy {
    fn admit_event<'a>(
        &'a self,
        event: &'a nostr_relay_builder::prelude::Event,
        _addr: &'a std::net::SocketAddr,
    ) -> nostr_relay_builder::prelude::BoxedFuture<'a, nostr_relay_builder::builder::PolicyResult>
    {
        Box::pin(async move {
            let reject = match &self.0 {
                None => true,
                Some(url) => {
                    event.kind.as_u16() == 10002
                        && event.tags.iter().any(|tag| {
                            let tag = tag.as_slice();
                            tag.first().is_some_and(|name| name == "r") && tag.get(1) == Some(url)
                        })
                }
            };
            if reject {
                nostr_relay_builder::builder::PolicyResult::Reject("fixture write refusal".into())
            } else {
                nostr_relay_builder::builder::PolicyResult::Accept
            }
        })
    }
}

async fn relay_list_test_relay(
    rejected_nip65_url: Option<String>,
) -> (nostr_relay_builder::LocalRelay, String) {
    let relay = nostr_relay_builder::LocalRelay::new(
        nostr_relay_builder::RelayBuilder::default()
            .write_policy(RelayListTestWritePolicy(rejected_nip65_url)),
    );
    relay.run().await.unwrap();
    let url = relay.url().await.to_string();
    (relay, url)
}

#[tokio::test]
async fn connector_relay_list_edit_preserves_entries_the_request_did_not_name() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (_added_relay, added_url) = mock_relay_url().await;
    // Seed on the primary relay. For the NIP-65 add, both old outbox relays
    // refuse that declaration, so only the newly adopted relay can acknowledge
    // it. This makes the route assertion below independent of quorum races.
    let (_relay, relay_url) = relay_list_test_relay(Some(added_url.clone())).await;
    let (_write_relay, write_url) = relay_list_test_relay(None).await;
    let (_read_relay, read_url) = mock_relay_url().await;
    let (_inbox_relay, inbox_url) = mock_relay_url().await;
    let (_inbox_added_relay, inbox_added_url) = mock_relay_url().await;
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    let relay_endpoint = crate::validation::endpoint(&relay_url);
    publish_nip65_and_inbox(
        &app,
        &account,
        relay_endpoint.clone(),
        crate::validation::endpoint(&read_url),
        crate::validation::endpoint(&write_url),
        crate::validation::endpoint(&inbox_url),
    )
    .await;

    let seeded = app.account_relay_list_status(&account.label).unwrap();
    assert!(
        seeded.inbox.relays.contains(&inbox_url),
        "seeded local inbox list must contain the untouched entry: {:?}",
        seeded.inbox
    );
    // Give both seeded replaceable kinds an older timestamp than their first
    // edit. Same-second event-id ordering could otherwise keep the seed on
    // the relay, just as the removal below needs a newer second than the add.
    sleep(Duration::from_millis(1_100)).await;

    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url.clone()],
        false,
        false,
    ))
    .unwrap();

    // kind 10002 is replaceable: adding one relay must keep the read-only,
    // write-only and inbox entries the request never named.
    connector
        .relay_list_edit_response(crate::relays::RelayListEdit {
            account_id_hex: account.account_id_hex.clone(),
            relay_type: agent_control::AgentControlRelayListType::Nip65,
            url: added_url.clone(),
            direction: agent_control::AgentControlRelayListDirection::Both,
            add: true,
        })
        .await
        .unwrap();
    let inbox_edit = connector
        .relay_list_edit_response(crate::relays::RelayListEdit {
            account_id_hex: account.account_id_hex.clone(),
            relay_type: agent_control::AgentControlRelayListType::Inbox,
            url: inbox_added_url.clone(),
            direction: agent_control::AgentControlRelayListDirection::Both,
            add: true,
        })
        .await
        .unwrap();

    let AgentControlResponse::RelayLists { relay_lists, .. } = inbox_edit else {
        panic!("expected inbox edit response: {inbox_edit:?}");
    };
    assert!(
        relay_lists.inbox.relays.contains(&inbox_url),
        "edit response must preserve the untouched inbox entry: {:?}",
        relay_lists.inbox
    );
    assert!(
        relay_lists.inbox.relays.contains(&inbox_added_url),
        "edit response must include the added inbox entry: {:?}",
        relay_lists.inbox
    );

    // Publications require one acknowledgement, not an acknowledgement from
    // every endpoint. Read all possible accepting relays: querying only the
    // primary relay can legitimately return its older replaceable event.
    let publication_route = vec![
        relay_endpoint.clone(),
        crate::validation::endpoint(&write_url),
        crate::validation::endpoint(&added_url),
        crate::validation::endpoint(&inbox_added_url),
    ];

    // Publication requires one acknowledgement, not every routed relay's ACK.
    // Also, an overlapping directory read can share a pre-edit query. Wait for
    // this relay to expose the acknowledged revision before checking its tags.
    let published = timeout(Duration::from_secs(15), async {
        loop {
            let status = app
                .directory()
                .fetch_current_account_relay_list_status_for_account_id(
                    &account.account_id_hex,
                    publication_route.clone(),
                    Some("nip65"),
                )
                .await
                .unwrap()
                .expect("published relay lists");
            if status.inbox.created_at >= relay_lists.inbox.created_at {
                break status;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the routed relay must expose the acknowledged inbox revision");
    for expected in [&added_url, &read_url, &relay_url] {
        assert!(
            published
                .nip65
                .read_relays
                .iter()
                .any(|relay| relay == expected),
            "read set should still hold {expected}"
        );
    }
    for expected in [&relay_url, &write_url] {
        assert!(
            published
                .nip65
                .write_relays
                .iter()
                .any(|relay| relay == expected),
            "write set should still hold {expected}"
        );
    }
    for expected in [&inbox_url, &inbox_added_url] {
        assert!(
            published.inbox.relays.iter().any(|relay| relay == expected),
            "inbox list should still hold {expected}; readback={:?}, edit={:?}",
            published.inbox,
            relay_lists.inbox
        );
    }

    // The relay being adopted must actually receive the event that names it: it
    // is not in the account's pre-edit outbox, so the route has to include it.
    let added_copy = app
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &account.account_id_hex,
            vec![crate::validation::endpoint(&added_url)],
            Some("nip65"),
        )
        .await
        .unwrap()
        .expect("the added relay received the list naming it");
    assert!(
        added_copy
            .nip65
            .read_relays
            .iter()
            .any(|relay| relay == &added_url)
    );

    // Removing one entry keeps the rest, in both list kinds. Replaceable events
    // are second-resolution: a removal published in the same second as the
    // addition cannot supersede it, so the removal waits for the next second.
    sleep(Duration::from_millis(1_100)).await;
    connector
        .relay_list_edit_response(crate::relays::RelayListEdit {
            account_id_hex: account.account_id_hex.clone(),
            relay_type: agent_control::AgentControlRelayListType::Nip65,
            url: added_url.clone(),
            direction: agent_control::AgentControlRelayListDirection::Both,
            add: false,
        })
        .await
        .unwrap();
    let published = app
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &account.account_id_hex,
            publication_route,
            Some("nip65"),
        )
        .await
        .unwrap()
        .expect("published relay lists");
    assert!(
        !published
            .nip65
            .read_relays
            .iter()
            .any(|relay| relay == &added_url)
    );
    assert!(
        published
            .nip65
            .read_relays
            .iter()
            .any(|relay| relay == &read_url)
    );
}

#[tokio::test]
async fn connector_relay_lists_reports_the_cached_lists() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (_relay, relay_url) = mock_relay_url().await;
    let (_read_relay, read_url) = mock_relay_url().await;
    let (_write_relay, write_url) = mock_relay_url().await;
    let (_inbox_relay, inbox_url) = mock_relay_url().await;
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let app = MarmotApp::with_relay(dir.path(), relay_url.clone());
    publish_nip65_and_inbox(
        &app,
        &account,
        crate::validation::endpoint(&relay_url),
        crate::validation::endpoint(&read_url),
        crate::validation::endpoint(&write_url),
        crate::validation::endpoint(&inbox_url),
    )
    .await;

    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url],
        false,
        false,
    ))
    .unwrap();

    let response = connector
        .relay_lists_response(&account.account_id_hex)
        .unwrap();
    let AgentControlResponse::RelayLists {
        account_id_hex,
        relay_lists,
    } = response
    else {
        panic!("expected relay lists response, got {response:?}");
    };
    assert_eq!(account_id_hex, account.account_id_hex);
    assert!(
        relay_lists
            .nip65
            .write_relays
            .iter()
            .any(|relay| relay == &write_url)
    );
    assert!(
        relay_lists
            .inbox
            .relays
            .iter()
            .any(|relay| relay == &inbox_url)
    );
    assert!(relay_lists.nip65.created_at > 0);
    assert!(relay_lists.inbox.created_at > 0);
}

#[tokio::test]
async fn connector_relay_list_edit_refuses_an_unconfirmed_published_list() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    // The relay the connector reads through holds no relay-list event, and the
    // account has never published one: the read is unconfirmed, so the edit must
    // refuse rather than publish a list built from nothing.
    let (_relay, relay_url) = mock_relay_url().await;
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url.clone()],
        false,
        false,
    ))
    .unwrap();

    let error = connector
        .relay_list_edit_response(crate::relays::RelayListEdit {
            account_id_hex: account.account_id_hex.clone(),
            relay_type: agent_control::AgentControlRelayListType::Nip65,
            url: relay_url,
            direction: agent_control::AgentControlRelayListDirection::Both,
            add: true,
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "relay_list_inconclusive");
    assert!(error.retryable());
}

#[tokio::test]
async fn connector_relay_list_edit_rejects_invalid_inputs_before_reading() {
    let dir = tempfile::tempdir().unwrap();
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    // Loopback relays stay a dev-only gate: this connector does not set it, so a
    // `ws://` loopback entry is refused even though a local agent may well reach
    // one. No relay is configured: validation precedes any relay read.
    let mut config = test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        Vec::new(),
        false,
        false,
    );
    config.allow_loopback_relays = false;
    let connector = AgentConnector::open(config).unwrap();

    for url in [
        "",
        "not-a-relay",
        "http://relay.example",
        "wss://relay.example\u{1b}]8;;https://evil.example\u{7}",
    ] {
        let error = connector
            .relay_list_edit_response(crate::relays::RelayListEdit {
                account_id_hex: account.account_id_hex.clone(),
                relay_type: agent_control::AgentControlRelayListType::Nip65,
                url: url.to_owned(),
                direction: agent_control::AgentControlRelayListDirection::Both,
                add: true,
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "invalid_relay_url", "url {url:?}");
    }

    let error = connector
        .relay_list_edit_response(crate::relays::RelayListEdit {
            account_id_hex: account.account_id_hex.clone(),
            relay_type: agent_control::AgentControlRelayListType::Nip65,
            url: "ws://127.0.0.1:8080".to_owned(),
            direction: agent_control::AgentControlRelayListDirection::Both,
            add: true,
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "invalid_relay_url");

    // The inbox list has no read/write roles, so a named direction is refused
    // rather than silently ignored.
    let error = connector
        .relay_list_edit_response(crate::relays::RelayListEdit {
            account_id_hex: account.account_id_hex.clone(),
            relay_type: agent_control::AgentControlRelayListType::Inbox,
            url: "wss://inbox.example".to_owned(),
            direction: agent_control::AgentControlRelayListDirection::Read,
            add: true,
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), "invalid_relay_list_edit");
}

#[tokio::test]
async fn connector_relay_list_edit_starts_from_the_newer_cached_list() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let (_lagging_relay, lagging_url) = mock_relay_url().await;
    let (_current_relay, current_url) = mock_relay_url().await;
    let (_old_entry_relay, old_entry_url) = mock_relay_url().await;
    let (_current_entry_relay, current_entry_url) = mock_relay_url().await;
    let (_added_relay, added_url) = mock_relay_url().await;
    let account_home = AccountHome::open(dir.path());
    let account = account_home.create_account("agent").unwrap();
    let app = MarmotApp::with_relay(dir.path(), lagging_url.clone());
    let lagging_endpoint = crate::validation::endpoint(&lagging_url);
    let current_endpoint = crate::validation::endpoint(&current_url);

    // The pre-edit list: read-only entries routed through the relay the
    // connector will read through, and no write relay. That empty write set is
    // what keeps the next publication off this relay, so it goes on serving this
    // copy after the account has moved on.
    app.publish_account_nip65_relay_set(
        &account.label,
        vec![
            lagging_endpoint.clone(),
            crate::validation::endpoint(&old_entry_url),
        ],
        Vec::new(),
        vec![lagging_endpoint.clone()],
    )
    .await
    .unwrap();

    // Replaceable-event timestamps are second-resolution, so the newer list has
    // to be published in a later second to supersede the cached copy anywhere.
    sleep(Duration::from_millis(1_100)).await;

    // The newer local edit, published where the lagging relay cannot see it.
    app.publish_account_nip65_relay_set(
        &account.label,
        vec![
            current_endpoint.clone(),
            crate::validation::endpoint(&current_entry_url),
        ],
        vec![current_endpoint.clone()],
        vec![current_endpoint.clone()],
    )
    .await
    .unwrap();
    let cached = app.account_relay_list_status(&account.label).unwrap();
    assert!(
        cached
            .nip65
            .read_relays
            .iter()
            .any(|relay| relay == &current_entry_url),
        "cached list before the stale read"
    );

    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![lagging_url.clone()],
        false,
        false,
    ))
    .unwrap();
    // Pin the premise: the read this publish makes returns the pre-edit copy,
    // and the cache is not older than it.
    let read_copy = app
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &account.account_id_hex,
            vec![lagging_endpoint.clone()],
            Some("nip65"),
        )
        .await
        .unwrap()
        .expect("lagging relay copy");
    assert!(
        read_copy
            .nip65
            .read_relays
            .iter()
            .any(|relay| relay == &old_entry_url)
    );
    assert!(cached.nip65.created_at >= read_copy.nip65.created_at);

    connector
        .relay_list_edit_response(crate::relays::RelayListEdit {
            account_id_hex: account.account_id_hex.clone(),
            relay_type: agent_control::AgentControlRelayListType::Nip65,
            url: added_url.clone(),
            direction: agent_control::AgentControlRelayListDirection::Both,
            add: true,
        })
        .await
        .unwrap();

    // What the lagging relay now holds is the newer list plus the edit, not the
    // pre-edit entries that same relay was still serving.
    let published = app
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &account.account_id_hex,
            vec![lagging_endpoint.clone()],
            Some("nip65"),
        )
        .await
        .unwrap()
        .expect("published relay list");
    for expected in [&added_url, &current_entry_url] {
        assert!(
            published
                .nip65
                .read_relays
                .iter()
                .any(|relay| relay == expected),
            "published list should hold {expected}"
        );
    }
    assert!(
        !published
            .nip65
            .read_relays
            .iter()
            .any(|relay| relay == &old_entry_url),
        "the pre-edit entries the lagging relay served must not come back"
    );
}

/// Hex secret for an identity that already exists elsewhere: a fixed scalar
/// keeps the import path (`wn-agent import-identity`) deterministic.
const IMPORTED_IDENTITY_SECRET_HEX: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";

#[tokio::test]
async fn connector_start_adopts_relay_lists_an_imported_identity_already_published() {
    storage_sqlite::relax_storage_for_test_process();
    // The identity published its lists from another device. The import runs
    // offline, so the agent home has no cached copy of either list.
    let (_relay, relay_url) = mock_relay_url().await;
    let (_read_relay, read_url) = mock_relay_url().await;
    let (_write_relay, write_url) = mock_relay_url().await;
    let (_inbox_relay, inbox_url) = mock_relay_url().await;
    let relay_endpoint = crate::validation::endpoint(&relay_url);
    let source = tempfile::tempdir().unwrap();
    let source_account = AccountHome::open(source.path())
        .import_account_idempotent("source", IMPORTED_IDENTITY_SECRET_HEX)
        .unwrap();
    let source_app = MarmotApp::with_relay(source.path(), relay_url.clone());
    publish_nip65_and_inbox(
        &source_app,
        &source_account,
        relay_endpoint.clone(),
        crate::validation::endpoint(&read_url),
        crate::validation::endpoint(&write_url),
        crate::validation::endpoint(&inbox_url),
    )
    .await;
    let published = source_app
        .account_relay_list_status(&source_account.label)
        .unwrap();
    // A replacement published by the start below must land in a later second,
    // or same-second ordering could hide it.
    sleep(Duration::from_millis(1_100)).await;

    let dir = tempfile::tempdir().unwrap();
    let imported = crate::identity::import_existing_identity_secret(
        dir.path(),
        "agent",
        IMPORTED_IDENTITY_SECRET_HEX,
        None,
    )
    .unwrap();
    assert_eq!(imported.account_id_hex, source_account.account_id_hex);
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url.clone()],
        false,
        false,
    ))
    .unwrap();
    assert!(
        !connector
            .app
            .account_relay_list_status(&imported.label)
            .unwrap()
            .complete,
        "the offline import must start without cached relay lists"
    );

    connector.start().await.unwrap();

    // The relay still serves the lists the identity published, not a
    // replacement naming only the connector's relay.
    let on_relay = source_app
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &source_account.account_id_hex,
            vec![relay_endpoint],
            None,
        )
        .await
        .unwrap()
        .expect("published relay lists");
    assert_eq!(on_relay.nip65.created_at, published.nip65.created_at);
    assert_eq!(on_relay.inbox.created_at, published.inbox.created_at);
    assert!(on_relay.nip65.read_relays.contains(&read_url));
    assert!(on_relay.nip65.write_relays.contains(&write_url));
    assert!(on_relay.inbox.relays.contains(&inbox_url));

    // The agent home adopted them.
    let adopted = connector
        .app
        .account_relay_list_status(&imported.label)
        .unwrap();
    assert!(adopted.complete);
    assert_eq!(adopted.nip65.created_at, published.nip65.created_at);
    assert!(adopted.inbox.relays.contains(&inbox_url));

    connector.runtime.shutdown().await;
}

#[tokio::test]
async fn connector_start_publishes_configured_relay_lists_once_their_absence_is_read() {
    storage_sqlite::relax_storage_for_test_process();
    let (_relay, relay_url) = mock_relay_url().await;
    let relay_endpoint = crate::validation::endpoint(&relay_url);
    let dir = tempfile::tempdir().unwrap();
    let imported = crate::identity::import_existing_identity_secret(
        dir.path(),
        "agent",
        IMPORTED_IDENTITY_SECRET_HEX,
        None,
    )
    .unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url.clone()],
        false,
        false,
    ))
    .unwrap();

    // Every configured relay answered and none holds a list: absence is
    // established, so the connector publishes its own relays.
    connector.start().await.unwrap();

    let reader = tempfile::tempdir().unwrap();
    let published = MarmotApp::with_relay(reader.path(), relay_url.clone())
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &imported.account_id_hex,
            vec![relay_endpoint],
            None,
        )
        .await
        .unwrap()
        .expect("published relay lists");
    assert_eq!(published.nip65.relays, vec![relay_url.clone()]);
    assert_eq!(published.inbox.relays, vec![relay_url]);

    connector.runtime.shutdown().await;
}

#[tokio::test]
async fn connector_start_publishes_no_relay_list_when_a_configured_relay_cannot_answer() {
    storage_sqlite::relax_storage_for_test_process();
    let (_relay, relay_url) = mock_relay_url().await;
    // A loopback port nothing listens on: that relay cannot confirm absence.
    let unreachable_url = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("ws://{}", listener.local_addr().unwrap())
    };
    let dir = tempfile::tempdir().unwrap();
    let imported = crate::identity::import_existing_identity_secret(
        dir.path(),
        "agent",
        IMPORTED_IDENTITY_SECRET_HEX,
        None,
    )
    .unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        vec![relay_url.clone(), unreachable_url],
        false,
        false,
    ))
    .unwrap();

    let error = connector.start().await.unwrap_err();
    assert_eq!(error.code(), "relay_list_inconclusive");
    assert!(error.retryable());

    // The reachable relay received no list: an unconfirmed read never turns
    // into a replacement.
    let reader = tempfile::tempdir().unwrap();
    let published = MarmotApp::with_relay(reader.path(), relay_url.clone())
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &imported.account_id_hex,
            vec![crate::validation::endpoint(&relay_url)],
            None,
        )
        .await
        .unwrap();
    assert!(published.is_none(), "{published:?}");
    assert!(
        !connector
            .app
            .account_relay_list_status(&imported.label)
            .unwrap()
            .complete
    );

    connector.runtime.shutdown().await;
}

#[tokio::test]
async fn connector_start_without_relays_reports_missing_relay_lists() {
    storage_sqlite::relax_storage_for_test_process();
    // An imported identity on a daemon run with no relays: nothing can read or
    // publish its lists, so startup names that instead of `app_error`.
    let dir = tempfile::tempdir().unwrap();
    crate::identity::import_existing_identity_secret(
        dir.path(),
        "agent",
        IMPORTED_IDENTITY_SECRET_HEX,
        None,
    )
    .unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev").join("wn-agent.sock"),
        Vec::new(),
        false,
        false,
    ))
    .unwrap();

    let error = connector.start().await.unwrap_err();

    assert_eq!(error.code(), "missing_relay_lists");
    assert!(error.client_message().contains("--relay or MARMOT_RELAYS"));
    connector.runtime.shutdown().await;
}

#[test]
fn missing_relay_configuration_errors_share_one_code() {
    for error in [
        AppError::MissingRelayLists(vec![marmot_app::MissingRelayListKind::Inbox]),
        AppError::MissingDefaultRelays,
    ] {
        let error = crate::ConnectorError::App(error);
        assert_eq!(error.code(), "missing_relay_lists");
        assert_eq!(error.privacy_safe_code(), "missing_relay_lists");
        assert!(error.client_message().contains("--relay or MARMOT_RELAYS"));
        assert!(!error.retryable());
    }
}

#[tokio::test]
async fn serve_socket_rejects_an_unusable_relay_url_before_binding() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("dev").join("wn-agent.sock");
    let mut config = test_config(
        dir.path(),
        socket.clone(),
        vec!["ws://relay.example".to_owned()],
        false,
        false,
    );
    config.allow_loopback_relays = false;

    let error = serve_socket(config).await.unwrap_err();

    assert_eq!(error.code(), "invalid_relay_url");
    assert!(!socket.exists());
}

#[tokio::test]
async fn connector_restarts_keep_an_imported_read_only_relay_list() {
    storage_sqlite::relax_storage_for_test_process();
    // A kind 10002 with only a read relay has no write route, so MDK counts it
    // as missing. The first start caches it and stops; a restart must not then
    // treat the cached read entry as a list and let the KeyPackage publish
    // replace it with the daemon's relays.
    let (_relay, relay_url) = mock_relay_url().await;
    let (_read_relay, read_url) = mock_relay_url().await;
    let (_inbox_relay, inbox_url) = mock_relay_url().await;
    let relay_endpoint = crate::validation::endpoint(&relay_url);
    let source = tempfile::tempdir().unwrap();
    let source_account = AccountHome::open(source.path())
        .import_account_idempotent("source", IMPORTED_IDENTITY_SECRET_HEX)
        .unwrap();
    let source_app = MarmotApp::with_relay(source.path(), relay_url.clone());
    source_app
        .publish_account_nip65_relay_set(
            &source_account.label,
            vec![crate::validation::endpoint(&read_url)],
            Vec::new(),
            vec![relay_endpoint.clone()],
        )
        .await
        .unwrap();
    source_app
        .publish_account_relay_list_kind(
            &source_account.label,
            "inbox",
            vec![crate::validation::endpoint(&inbox_url)],
            vec![relay_endpoint.clone()],
        )
        .await
        .unwrap();
    let published = source_app
        .account_relay_list_status(&source_account.label)
        .unwrap();
    assert_eq!(published.nip65.read_relays, vec![read_url.clone()]);
    assert!(published.nip65.write_relays.is_empty());
    sleep(Duration::from_millis(1_100)).await;

    let dir = tempfile::tempdir().unwrap();
    crate::identity::import_existing_identity_secret(
        dir.path(),
        "agent",
        IMPORTED_IDENTITY_SECRET_HEX,
        None,
    )
    .unwrap();
    for start in ["first", "restart"] {
        let connector = AgentConnector::open(test_config(
            dir.path(),
            dir.path().join("dev").join("wn-agent.sock"),
            vec![relay_url.clone()],
            false,
            false,
        ))
        .unwrap();
        let error = connector.start().await.unwrap_err();
        assert_eq!(error.code(), "missing_relay_lists", "{start} start");
        connector.runtime.shutdown_and_close().await.unwrap();
    }

    let on_relay = source_app
        .directory()
        .fetch_current_account_relay_list_status_for_account_id(
            &source_account.account_id_hex,
            vec![relay_endpoint],
            None,
        )
        .await
        .unwrap()
        .expect("published relay lists");
    assert_eq!(on_relay.nip65.created_at, published.nip65.created_at);
    assert_eq!(on_relay.nip65.read_relays, vec![read_url]);
    assert!(on_relay.nip65.write_relays.is_empty());
    assert_eq!(on_relay.inbox.created_at, published.inbox.created_at);
}

#[tokio::test]
async fn group_admin_checks_authority_changes_membership_and_reads_back() {
    storage_sqlite::relax_storage_for_test_process();
    let dir = tempfile::tempdir().unwrap();
    let relay = MockRelay::run().await.unwrap();
    let connector = AgentConnector::open(test_config(
        dir.path(),
        dir.path().join("dev/admin.sock"),
        vec![relay.url().await.to_string()],
        false,
        false,
    ))
    .unwrap();
    // First opens of encrypted account databases stay sequential so the
    // fixture does not compete for the startup budget.
    let mut accounts = Vec::new();
    for label in ["admin-agent", "admin-peer", "admin-new"] {
        let account = connector.account_home.create_account(label).unwrap();
        connector
            .runtime
            .publish_key_package(&account.label)
            .await
            .unwrap();
        accounts.push(account);
    }
    let [agent, peer, newcomer] = accounts.try_into().ok().unwrap();
    let id = connector
        .runtime
        .create_group(
            &agent.label,
            "Admin test",
            std::slice::from_ref(&peer.label),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("fixture group is created");
    let group = hex::encode(id.as_slice());
    let change = |promote, add, remove| GroupAdminChange {
        promote,
        add,
        remove,
    };
    let status = |actor: &str, member: &str, change| {
        let connector = &connector;
        let group = &group;
        let (actor, member) = (actor.to_owned(), member.to_owned());
        async move {
            match connector
                .group_admin_response(&actor, group, &member, change)
                .await?
            {
                AgentControlResponse::GroupAdminStatus {
                    is_member,
                    is_admin,
                    message_ids_hex,
                    accept_disposition,
                } => {
                    // The mock relay acknowledges at once, so every sent change
                    // is published and a request that sends nothing has no
                    // disposition.
                    assert_eq!(
                        accept_disposition,
                        (!message_ids_hex.is_empty())
                            .then_some(agent_control::AgentControlSendAcceptDisposition::Published)
                    );
                    Ok::<_, crate::ConnectorError>((is_member, is_admin, message_ids_hex.len()))
                }
                other => panic!("unexpected response {other:?}"),
            }
        }
    };
    let (agent_id, peer_id, new_id) = (
        agent.account_id_hex.as_str(),
        peer.account_id_hex.as_str(),
        newcomer.account_id_hex.as_str(),
    );

    // The peer joins, then as a non-admin cannot promote itself, invite or remove.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while connector
            .runtime
            .accept_group_invite(&peer.label, &id)
            .await
            .is_err()
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("peer joins the group");
    for (member, change) in [
        (peer_id, change(true, false, false)),
        (new_id, change(false, true, false)),
        (agent_id, change(false, false, true)),
    ] {
        let error = status(peer_id, member, change).await.unwrap_err();
        assert_eq!(error.code(), "not_group_admin", "{error}");
    }
    let short_id = &agent_id[2..];
    let error = status(agent_id, short_id, change(false, false, false))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "invalid_hex");
    let unavailable_home = tempfile::tempdir().unwrap();
    let unavailable = marmot_account::AccountHome::open(unavailable_home.path())
        .create_account("unpublished")
        .unwrap()
        .account_id_hex;
    let error = status(agent_id, &unavailable, change(false, true, false))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "app_error");
    assert_eq!(
        status(agent_id, &unavailable, change(false, false, false))
            .await
            .unwrap(),
        (false, false, 0)
    );
    // Read-only query, promotion, and an idempotent repeat.
    assert_eq!(
        status(agent_id, peer_id, change(false, false, false))
            .await
            .unwrap(),
        (true, false, 0)
    );
    let (member, admin, commits) = status(agent_id, peer_id, change(true, false, false))
        .await
        .unwrap();
    assert!(member && admin && commits > 0);
    assert_eq!(
        status(agent_id, peer_id, change(true, false, false))
            .await
            .unwrap(),
        (true, true, 0)
    );
    // Promote alone never invites a non-member.
    assert_eq!(
        status(agent_id, new_id, change(true, false, false))
            .await
            .unwrap(),
        (false, false, 0)
    );
    // Add with promote invites as an initial admin, once.
    let (member, admin, commits) = status(agent_id, new_id, change(true, true, false))
        .await
        .unwrap();
    assert!(member && admin && commits > 0);
    assert_eq!(
        status(agent_id, new_id, change(true, true, false))
            .await
            .unwrap(),
        (true, true, 0)
    );
    // Removing an admin publishes one commit that also drops its admin key;
    // remove wins over add and promote and is idempotent.
    assert_eq!(
        status(agent_id, new_id, change(true, true, true))
            .await
            .unwrap(),
        (false, false, 1)
    );
    assert_eq!(
        status(agent_id, new_id, change(false, false, true))
            .await
            .unwrap(),
        (false, false, 0)
    );
    // Add alone invites a plain member.
    let (member, admin, commits) = status(agent_id, new_id, change(false, true, false))
        .await
        .unwrap();
    assert!(member && !admin && commits > 0);
    connector.runtime.shutdown().await;
}

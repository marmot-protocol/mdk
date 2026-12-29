#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use super::*;
use cgka_traits::GroupId;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use tokio::sync::oneshot;

#[tokio::test]
async fn daemon_stream_response_write_times_out_when_flush_stalls() {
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

    let started = Instant::now();
    let written = write_stream_response_within(
        &mut FlushStallingWriter,
        &DaemonStreamResponse::ok(serde_json::json!({"type": "test"})),
        Duration::from_millis(10),
    )
    .await;

    assert!(!written, "a stalled flush must fail the stream write");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn daemon_one_shot_response_timeout_includes_shutdown() {
    struct ShutdownStallingWriter;

    impl tokio::io::AsyncWrite for ShutdownStallingWriter {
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
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    let started = Instant::now();
    let written = write_daemon_output_within(
        &mut ShutdownStallingWriter,
        &CliOutput {
            code: 0,
            stdout: "test".to_owned(),
            stderr: String::new(),
        },
        Duration::from_millis(10),
    )
    .await;

    assert!(!written, "a stalled shutdown must fail the one-shot write");
    assert!(started.elapsed() < Duration::from_secs(1));
}

/// mdk#2628 (D66): a daemon answers as soon as it has read a request's
/// newline, and may close before the client does anything more. On macOS such
/// a socket still yields the buffered answer, but rejects a half-close with
/// `ENOTCONN`.
#[tokio::test]
async fn daemon_request_returns_the_answer_of_a_daemon_that_already_closed() {
    struct ClosedDaemonSocket {
        received: Vec<u8>,
        answer: std::io::Cursor<Vec<u8>>,
    }

    impl tokio::io::AsyncWrite for ClosedDaemonSocket {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.received.extend_from_slice(bytes);
            std::task::Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::ErrorKind::NotConnected.into()))
        }
    }

    impl tokio::io::AsyncRead for ClosedDaemonSocket {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.answer).poll_read(cx, buf)
        }
    }

    let ack = CliOutput {
        code: 0,
        stdout: serde_json::to_string(&DaemonShutdownAck { pid: 4242 }).expect("ack json"),
        stderr: String::new(),
    };
    let mut answer = Vec::new();
    assert!(write_daemon_output_within(&mut answer, &ack, Duration::from_secs(1)).await);
    let mut daemon = ClosedDaemonSocket {
        received: Vec::new(),
        answer: std::io::Cursor::new(answer),
    };
    let frame = encode_daemon_request(&DaemonRequest::Shutdown).expect("encode stop request");

    let output = exchange_daemon_request(&mut daemon, &frame)
        .await
        .expect("the daemon's answer is the result");

    assert_eq!(daemon.received, *frame);
    assert_eq!(output.code, 0);
    let ack: DaemonShutdownAck = serde_json::from_str(&output.stdout).expect("stop ack");
    assert_eq!(ack.pid, 4242);
}

#[tokio::test]
async fn run_server_validates_relays_before_creating_runtime_artifacts() {
    let home = tempfile::tempdir().expect("tempdir");
    let home_path = home.path().to_path_buf();
    let socket = default_socket_path(&home_path);
    let pid_path = default_pid_path(&home_path);
    let args = DaemonArgs {
        home: Some(home_path),
        data_dir: None,
        logs_dir: None,
        socket: None,
        relay: None,
        discovery_relays: vec!["not a relay URL".to_owned()],
        default_account_relays: Vec::new(),
        secret_store: None,
        keychain_service: None,
    };

    let error = run_server(args)
        .await
        .expect_err("invalid relay configuration should fail startup");
    assert!(matches!(
        error.downcast_ref::<crate::WnError>(),
        Some(crate::WnError::InvalidRelayUrl(value)) if value == "not a relay URL"
    ));

    assert!(!socket.exists(), "failed startup must not leave a socket");
    assert!(
        !pid_path.exists(),
        "failed startup must not leave a pid file"
    );
}

#[tokio::test]
async fn daemon_cannot_open_a_root_during_exclusive_maintenance() {
    let home = tempfile::tempdir().unwrap();
    let _owner = marmot_app::MarmotRootRuntimeLease::try_acquire(home.path()).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        run_server(DaemonArgs {
            home: Some(home.path().to_path_buf()),
            data_dir: None,
            logs_dir: None,
            socket: None,
            relay: Some("wss://relay.example".into()),
            discovery_relays: Vec::new(),
            default_account_relays: Vec::new(),
            secret_store: Some(crate::SecretStoreKind::File),
            keychain_service: None,
        }),
    )
    .await
    .expect("daemon should refuse an exclusively owned root without waiting")
    .expect_err("daemon accepted an exclusively owned root");
    assert!(matches!(
        result.downcast_ref::<marmot_app::AppError>(),
        Some(marmot_app::AppError::RuntimeBusy)
    ));
    assert!(!default_socket_path(home.path()).exists());
}

#[tokio::test]
async fn daemon_rejects_unreadable_policy_before_advertising_readiness() {
    let home = tempfile::tempdir().unwrap();
    fs_private::write_private(&home.path().join("shared.sqlite3"), b"not sqlite").unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        run_server(DaemonArgs {
            home: Some(home.path().to_path_buf()),
            data_dir: None,
            logs_dir: None,
            socket: None,
            relay: Some("wss://relay.example".into()),
            discovery_relays: Vec::new(),
            default_account_relays: Vec::new(),
            secret_store: Some(crate::SecretStoreKind::File),
            keychain_service: None,
        }),
    )
    .await
    .expect("invalid policy must stop startup rather than leave the daemon serving")
    .expect_err("invalid policy must not start the daemon");
    assert!(matches!(
        result.downcast_ref::<marmot_app::AppError>(),
        Some(marmot_app::AppError::NetworkPolicyUnavailable { .. })
    ));
    assert!(!default_socket_path(home.path()).exists());
    assert!(!default_pid_path(home.path()).exists());
}

const HOSTILE_INVALID_RELAY: &str = "not-a-relay\u{1b}]52;c;YXR0YWNr\u{7}\u{202e}";
const SANITIZED_INVALID_RELAY: &str = "not-a-relay]52;c;YXR0YWNr";

#[test]
fn daemon_error_sanitizes_human_message_and_keeps_json_lossless() {
    let message = format!("invalid relay URL: {HOSTILE_INVALID_RELAY}");
    let plain = daemon_error(false, "invalid_relay_url", message.clone());
    assert_eq!(plain.code, 1);
    assert!(plain.stdout.is_empty());
    assert_eq!(
        plain.stderr,
        format!("error: invalid relay URL: {SANITIZED_INVALID_RELAY}\n")
    );
    assert!(!plain.stderr.contains('\u{1b}'));
    assert!(!plain.stderr.contains('\u{7}'));
    assert!(!plain.stderr.contains('\u{202e}'));

    let json = daemon_error(true, "invalid_relay_url", message.clone());
    assert_eq!(json.code, 1);
    assert!(json.stderr.is_empty());
    let value: serde_json::Value =
        serde_json::from_str(json.stdout.trim()).expect("daemon_error JSON");
    assert_eq!(value["ok"], false);
    assert_eq!(
        value["error"],
        serde_json::json!({
            "code": "invalid_relay_url",
            "message": message,
        })
    );
    assert!(
        value["error"]["message"]
            .as_str()
            .expect("message")
            .contains(HOSTILE_INVALID_RELAY)
    );
}

#[tokio::test]
async fn wnd_startup_sanitizes_hostile_invalid_relay_errors() {
    let home = tempfile::tempdir().expect("tempdir");
    let output = run_server_from([
        "wnd",
        "--home",
        home.path().to_str().expect("home utf8"),
        "--discovery-relays",
        HOSTILE_INVALID_RELAY,
    ])
    .await;
    assert_eq!(output.code, 1);
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        format!("wnd: invalid relay URL: {SANITIZED_INVALID_RELAY}\n")
    );
    assert!(!output.stderr.contains('\u{1b}'));
    assert!(!output.stderr.contains('\u{7}'));
    assert!(!output.stderr.contains('\u{202e}'));
}

#[test]
#[cfg(unix)]
fn daemon_pid_and_log_writers_create_private_files() {
    let home = tempfile::tempdir().expect("tempdir");
    let pid_path = home.path().join("dev").join("wnd.pid");
    let log_path = home.path().join("logs").join("wnd.log");

    write_pid_file(&pid_path).expect("write pid file");
    drop(open_daemon_log(&log_path).expect("open daemon log"));

    assert_eq!(
        pid_path
            .parent()
            .expect("pid parent")
            .metadata()
            .expect("pid parent metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        pid_path
            .metadata()
            .expect("pid metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        log_path
            .parent()
            .expect("log parent")
            .metadata()
            .expect("log parent metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        log_path
            .metadata()
            .expect("log metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
#[cfg(unix)]
fn open_daemon_log_refuses_a_symlinked_log_file() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let home = tempfile::tempdir().expect("tempdir");
    let target = home.path().join("victim.log");
    std::fs::write(&target, b"keep\n").expect("write target");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("set mode");

    let logs_dir = home.path().join("logs");
    std::fs::create_dir(&logs_dir).expect("create logs dir");
    let log_path = logs_dir.join("wnd.log");
    symlink(&target, &log_path).expect("symlink log");

    assert!(open_daemon_log(&log_path).is_err());
    assert_eq!(std::fs::read(&target).expect("read target"), b"keep\n");
    assert_eq!(
        target
            .metadata()
            .expect("target metadata")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
}

#[test]
#[cfg(unix)]
fn daemon_socket_parent_rejects_symlink_without_chmodding_target() {
    use std::os::unix::fs::symlink;

    let home = tempfile::tempdir().expect("tempdir");
    let target = home.path().join("target");
    let dev = home.path().join("dev");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    symlink(&target, &dev).unwrap();

    let error = prepare_socket_dir(&dev, home.path())
        .expect_err("symlinked daemon parent must be rejected");
    // The no-follow directory open may preserve errno or wrap it with the
    // failing operation. Unix platforms use one of these symlink refusals.
    assert!(
        [libc::ELOOP, libc::EMLINK, libc::ENOTDIR]
            .iter()
            .any(|code| {
                error.raw_os_error() == Some(*code)
                    || error.to_string().ends_with(&format!("(os error {code})"))
            }),
        "expected a no-follow symlink refusal, got {error}"
    );

    assert_eq!(
        target.metadata().unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[test]
#[cfg(unix)]
fn daemon_socket_parent_rejects_group_writable_custom_directory() {
    let home = tempfile::tempdir().expect("home");
    let custom_root = tempfile::tempdir().expect("custom root");
    let parent = custom_root.path().join("shared");
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o770)).unwrap();

    let error = prepare_socket_dir(&parent, home.path())
        .expect_err("same-UID daemon must reject group-writable custom parent");
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    assert_eq!(
        error.to_string(),
        "daemon socket directory has unsafe on-disk permissions"
    );
}

#[tokio::test]
#[cfg(unix)]
async fn daemon_socket_is_owner_only_after_bind() {
    let home = tempfile::tempdir().expect("tempdir");
    let (socket, server) = start_test_server(home.path()).await;

    assert_eq!(
        socket
            .metadata()
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(
        !fs_private::socket_staging_dir(&socket).exists(),
        "staging dir should be removed after bind"
    );

    stop_test_server(&socket, server).await;
}

fn test_defaults() -> DaemonDefaults {
    DaemonDefaults {
        // A private temporary home: root preparation refuses `/tmp`, whose
        // macOS alias is not trusted-owned. These tests never touch its files.
        root: PreparedMarmotRoot::prepare(
            &tempfile::Builder::new()
                .prefix("wn-daemon-home")
                .tempdir()
                .unwrap()
                .keep(),
        )
        .unwrap(),
        socket: PathBuf::from("/tmp/wn-daemon.sock"),
        pid_path: PathBuf::from("/tmp/wn-daemon.pid"),
        log_path: PathBuf::from("/tmp/wn-daemon.log"),
        relay: "wss://daemon.example".to_owned(),
        discovery_relays: Vec::new(),
        default_account_relays: Vec::new(),
        secret_store: Some(crate::SecretStoreKind::File),
        keychain_service: Some("daemon-keychain".to_owned()),
    }
}

/// A client's `--relay` sets up its account, and changes no other command.
#[tokio::test]
async fn hosted_commands_use_the_relays_of_the_daemon() {
    let home = tempfile::tempdir().expect("tempdir");
    let defaults = DaemonDefaults {
        discovery_relays: vec!["wss://discovery.example".to_owned()],
        default_account_relays: vec!["wss://account.example".to_owned()],
        ..gated_daemon(home.path()).0
    };
    let hosted = open_app_runtime(&defaults).expect("open the runtime");
    let relays_for = |relay: Option<&str>| {
        let mut cli = daemon_test_cli(crate::Command::CreateIdentity);
        cli.relay = relay.map(str::to_owned);
        let context = hosted_context(&cli, &hosted, &defaults, None);
        let setup = context.setup_relays;
        (context.relay.unwrap(), setup.account, setup.discovery)
    };
    let own = "wss://relay.example".to_owned();
    let relay = |url: &str| vec![url.to_owned()];

    let (account, discovery) = ("wss://account.example", "wss://discovery.example");
    let without = (own.clone(), relay(account), relay(discovery));
    assert_eq!(relays_for(None), without);
    let named = "wss://client.example";
    assert_eq!(relays_for(Some(named)), (own, relay(named), relay(named)));
    hosted.runtime.shutdown().await;
}

#[test]
fn apply_defaults_overwrites_client_storage_scope_with_daemon_defaults() {
    let defaults = test_defaults();
    let mut cli = Cli {
        home: Some(PathBuf::from("/tmp/client-selected-home")),
        socket: Some(PathBuf::from("/tmp/forwarded.sock")),
        secret_store: Some(crate::SecretStoreKind::Keychain),
        keychain_service: Some("client-keychain".to_owned()),
        ..daemon_test_cli(crate::Command::Sync)
    };

    apply_defaults(&mut cli, &defaults);

    assert_eq!(cli.home.as_deref(), Some(defaults.root.as_path()));
    assert_eq!(cli.socket, None);
    assert_eq!(cli.secret_store, Some(crate::SecretStoreKind::File));
    assert_eq!(cli.keychain_service.as_deref(), Some("daemon-keychain"));
}

#[test]
fn reset_is_refused_over_daemon() {
    let reset =
        blocked_daemon_execute_output(&daemon_test_cli(crate::Command::Reset { confirm: true }))
            .expect("reset should be blocked");
    let reset_json: serde_json::Value =
        serde_json::from_str(reset.stdout.trim()).expect("reset error JSON");
    assert_eq!(reset.code, 1);
    assert_eq!(reset_json["error"]["code"], "daemon_forbidden");
    assert_eq!(reset_json["error"]["command"], "reset");
}

#[tokio::test]
async fn daemon_peer_authorization_accepts_current_uid() {
    let (stream, _peer) = UnixStream::pair().expect("unix stream pair");

    authorize_daemon_peer(&stream).expect("same-uid peer should be authorized");
}

#[test]
fn daemon_peer_authorization_rejects_mismatched_uid_value() {
    let current_uid = current_effective_uid();
    // Lazily compute the fallback: `unwrap_or` would eagerly evaluate
    // `current_uid - 1`, which underflows when running as uid 0 (root).
    let other_uid = current_uid
        .checked_add(1)
        .unwrap_or_else(|| current_uid - 1);

    assert!(!daemon_peer_uid_authorized(other_uid, current_uid));
}

#[test]
fn daemon_subscription_quota_reserves_capacity_for_one_shot_requests() {
    let limiter = Arc::new(tokio::sync::Semaphore::new(1));
    let subscription = DaemonRequest::MessagesSubscribe {
        cli: Box::new(daemon_test_cli(crate::Command::Whoami)),
    };

    let first = try_acquire_daemon_subscription(&subscription, &limiter)
        .expect("first subscription should be admitted")
        .expect("subscription should hold a permit");
    assert!(
        try_acquire_daemon_subscription(&subscription, &limiter).is_err(),
        "a second subscription must hit the dedicated cap"
    );
    assert!(
        try_acquire_daemon_subscription(&DaemonRequest::Status, &limiter)
            .expect("one-shot requests bypass the subscription cap")
            .is_none()
    );

    drop(first);
    assert!(
        try_acquire_daemon_subscription(&subscription, &limiter)
            .expect("released subscription capacity should be reusable")
            .is_some()
    );
}

#[test]
fn daemon_busy_frame_is_typed_for_one_shot_and_streaming_clients() {
    let frame = daemon_server_busy_frame();

    assert!(matches!(
        decode_daemon_output(&frame),
        Err(DaemonClientError::ServerBusy)
    ));
    let streaming: DaemonStreamResponse =
        serde_json::from_slice(&frame).expect("busy frame should decode for stream clients");
    let error = streaming.error.expect("busy frame should carry an error");
    assert_eq!(error.code, DAEMON_SERVER_BUSY_CODE);
    assert_eq!(error.message, DAEMON_SERVER_BUSY_MESSAGE);

    let legacy: DaemonStreamResponse = serde_json::from_value(serde_json::json!({
        "error": {"message": "legacy daemon error"},
        "stream_end": false,
    }))
    .expect("new clients should accept pre-code daemon errors");
    assert_eq!(legacy.error.expect("legacy error").code, "stream_error");
}

#[tokio::test]
async fn daemon_request_reader_rejects_oversized_requests() {
    let (mut server, mut client) = UnixStream::pair().expect("unix stream pair");
    let writer = tokio::spawn(async move {
        let oversized = vec![b'{'; MAX_DAEMON_REQUEST_BYTES + 1];
        client
            .write_all(&oversized)
            .await
            .expect("write oversized request");
        client.shutdown().await.expect("shutdown client");
    });

    let err = read_daemon_request(&mut server)
        .await
        .expect_err("oversized request should fail");

    assert!(
        err.to_string().contains("daemon request exceeds"),
        "unexpected error: {err}"
    );
    writer.await.expect("writer task");
}

#[tokio::test]
async fn daemon_request_reader_size_cap_excludes_the_framing_newline() {
    // A frame whose payload is exactly MAX_DAEMON_REQUEST_BYTES, followed by the
    // framing newline (MAX + 1 bytes on the wire), is within the cap: the size
    // check counts payload bytes only. It must get past the size gate and fail
    // at JSON parsing instead of being rejected as oversized. This guards the
    // BufReader + take().read_until() rewrite, which now strips the trailing
    // newline before the cap check.
    let (mut server, mut client) = UnixStream::pair().expect("unix stream pair");
    let writer = tokio::spawn(async move {
        let mut frame = vec![b'a'; MAX_DAEMON_REQUEST_BYTES];
        frame.push(b'\n');
        client
            .write_all(&frame)
            .await
            .expect("write max-size frame");
        client.shutdown().await.expect("shutdown client");
    });

    let err = read_daemon_request(&mut server)
        .await
        .expect_err("a non-JSON payload at the cap should fail to parse");

    assert!(
        !err.to_string().contains("daemon request exceeds"),
        "max-size payload must clear the size cap, got: {err}"
    );
    assert!(
        err.downcast_ref::<serde_json::Error>().is_some(),
        "expected a JSON parse error, got: {err}"
    );
    writer.await.expect("writer task");
}

#[tokio::test]
async fn daemon_request_reader_times_out_on_stalled_client() {
    // A same-UID client that connects but never sends a newline-terminated
    // frame must not wedge the accept loop. The bounded read returns a
    // TimedOut error so the loop reports and continues instead of blocking
    // every other client indefinitely (regression for #190).
    let (mut server, _client) = UnixStream::pair().expect("unix stream pair");

    let err = read_daemon_request_within(&mut server, Duration::from_millis(50))
        .await
        .expect_err("stalled client should time out");

    let io_err = err
        .downcast_ref::<std::io::Error>()
        .expect("timeout should surface as an io::Error");
    assert_eq!(
        io_err.kind(),
        ErrorKind::TimedOut,
        "unexpected error kind: {io_err:?}"
    );
    // `_client` is held open for the duration: the timeout fires precisely
    // because the peer is connected but silent.
}

type ServerTask = JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>;

fn test_server_args(home: &Path, socket: &Path) -> DaemonArgs {
    DaemonArgs {
        home: Some(home.to_path_buf()),
        data_dir: None,
        logs_dir: None,
        socket: Some(socket.to_path_buf()),
        relay: Some("wss://relay.example".to_owned()),
        discovery_relays: Vec::new(),
        default_account_relays: Vec::new(),
        secret_store: Some(crate::SecretStoreKind::File),
        keychain_service: Some("wn-test-keychain".to_owned()),
    }
}

async fn start_test_server(home: &Path) -> (PathBuf, ServerTask) {
    let socket = home.join("dev").join("wnd.sock");
    let server = tokio::spawn(run_server(test_server_args(home, &socket)));
    for _ in 0..50 {
        if socket.try_exists().expect("socket existence check") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(socket.try_exists().expect("socket existence check"));
    (socket, server)
}

async fn stop_test_server(socket: &Path, server: ServerTask) {
    let shutdown_output =
        tokio::time::timeout(Duration::from_secs(5), DaemonClient::new(socket).shutdown())
            .await
            .expect("shutdown request should not time out")
            .expect("shutdown request should succeed");
    assert_eq!(shutdown_output.code, 0);

    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server task should not time out")
        .expect("server task should not panic")
        .expect("server should shut down cleanly");
}

/// Two daemons would both run the home's accounts. The second one is refused
/// on any socket, and leaves the first one's record and pid file alone.
#[tokio::test]
async fn a_second_daemon_for_a_home_is_refused_on_any_socket() {
    let home = tempfile::tempdir().expect("tempdir");
    let (socket, server) = start_test_server(home.path()).await;
    let first = DaemonClient::new(&socket)
        .status()
        .await
        .expect("the first daemon answers");
    let other_socket = home.path().join("dev").join("other.sock");

    let error = tokio::time::timeout(
        Duration::from_secs(5),
        run_server(test_server_args(home.path(), &other_socket)),
    )
    .await
    .expect("a second daemon is refused at once")
    .expect_err("a second daemon must not serve the home");
    let message = error.to_string();
    assert!(
        message.starts_with("another daemon already serves"),
        "{message}"
    );
    assert!(!other_socket.exists());
    assert_eq!(recorded_socket(home.path()).unwrap(), Some(socket.clone()));
    assert_eq!(
        read_pid_file(&default_pid_path(home.path())).unwrap(),
        first.pid
    );

    stop_test_server(&socket, server).await;
    drop(claim_daemon_home(home.path()).expect("a stopped daemon frees its home"));
}

#[tokio::test]
async fn daemon_ping_is_not_blocked_by_stalled_request_reader() {
    // Regression for #191: accepting one same-UID client that writes a partial
    // frame and then stalls must not keep the accept loop from serving another
    // client's Ping/Status/Shutdown request.
    let home = tempfile::tempdir().expect("tempdir");
    let (socket, server) = start_test_server(home.path()).await;

    let mut stalled = UnixStream::connect(&socket)
        .await
        .expect("connect stalled client");
    stalled
        .write_all(b"{\"Ping\"")
        .await
        .expect("write partial request");

    let ping = tokio::time::timeout(
        Duration::from_millis(250),
        send_request(&DaemonClient::new(&socket), &DaemonRequest::Ping),
    )
    .await;
    drop(stalled);

    stop_test_server(&socket, server).await;

    let output = ping
        .expect("ping should not wait behind stalled request reader")
        .expect("ping request should succeed");
    assert_eq!(output.code, 0);
}

#[tokio::test]
async fn daemon_status_response_does_not_wait_for_busy_workers() {
    // Execute requests run outside the accept loop but may still own the shared
    // worker mutex while a long command is in flight. Status must use a
    // best-effort worker snapshot instead of waiting on that mutex; otherwise a
    // long Execute still starves daemon status/stop at the next request.
    let defaults = test_defaults();
    let state = test_state(42, 7, false);
    let workers = SharedDaemonWorkers::default();
    let _busy = workers.lock().await;

    let output = tokio::time::timeout(
        Duration::from_millis(50),
        daemon_status_output(&defaults, state, workers.clone()),
    )
    .await
    .expect("status should not wait behind a busy Execute worker");

    assert_eq!(output.code, 0);
    let status: DaemonStatus = serde_json::from_str(output.stdout.trim()).expect("status JSON");
    assert!(status.running);
    assert_eq!(status.pid, Some(42));
}

#[tokio::test]
async fn daemon_execute_local_command_runs_without_holding_worker_lock() {
    // A local command takes the `run_cli_local` path, which opens its own
    // account/session and touches no shared daemon state. It must run WITHOUT acquiring the
    // workers lock, so a concurrent lock holder (e.g. another command mid-reconcile against a
    // slow relay) cannot head-of-line block it (#633). We hold the workers lock for the entire
    // call: if the handler tried to lock it, this would deadlock and hit the timeout.
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let account = marmot_account::AccountHome::open(home)
        .create_account("alice")
        .unwrap();
    let defaults = DaemonDefaults {
        root: PreparedMarmotRoot::prepare(home).unwrap(),
        socket: home.join("wnd.sock"),
        pid_path: home.join("wnd.pid"),
        log_path: home.join("wnd.log"),
        relay: "wss://daemon.example".to_owned(),
        discovery_relays: Vec::new(),
        default_account_relays: Vec::new(),
        secret_store: Some(crate::SecretStoreKind::File),
        keychain_service: Some("daemon-keychain".to_owned()),
    };
    let state = Arc::new(Mutex::new(DaemonState {
        pid: 1,
        started_at: 0,
        starting: false,
        last_runtime_activity: None,
    }));
    let workers = SharedDaemonWorkers::default();

    // Hold the workers lock for the whole Execute.
    let busy = workers.lock().await;

    let (mut server, client) = UnixStream::pair().expect("unix stream pair");
    let cli = Box::new(daemon_test_cli(crate::Command::Whoami));

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        handle_execute_connection(cli, None, None, &mut server, &defaults, state, &workers),
    )
    .await
    .expect("a local Execute must not block on the held workers lock");
    result.expect("handle_execute_connection should succeed off the lock");

    let mut client = client;
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut bytes))
        .await
        .expect("Execute reply closes under the held lock")
        .unwrap();
    let reply: CliOutput = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(reply.code, 0, "{}", reply.stderr);
    let body: serde_json::Value = serde_json::from_str(&reply.stdout).unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(
        body["result"]["accounts"][0]["account_id"],
        account.account_id_hex
    );
    drop(busy);
}

#[tokio::test]
async fn send_execute_connect_failure_recovers_cli_and_import_nsec() {
    use crate::daemon::protocol::send_execute;

    let temp = tempfile::tempdir().expect("tempdir");
    let socket = temp.path().join("missing.sock");
    let cli = login_cli();
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";
    let import_nsec = Some(crate::ImportNsec::new(zeroize::Zeroizing::new(
        nsec.to_owned(),
    )));

    let recover = send_execute(&DaemonClient::new(&socket), cli, import_nsec, None)
        .await
        .expect_err("connect to missing socket must be recoverable");

    assert!(matches!(recover.err, DaemonClientError::Connect { .. }));
    let cli = *recover.cli;
    assert!(cli.json);
    let recovered = recover
        .import_nsec
        .expect("import_nsec sidecar")
        .into_inner();
    assert_eq!(recovered.as_str(), nsec);
}

#[tokio::test]
async fn daemon_request_reader_within_returns_request_before_timeout() {
    let (mut server, mut client) = UnixStream::pair().expect("unix stream pair");
    let writer = tokio::spawn(async move {
        let request = DaemonRequest::Ping;
        let bytes = encode_daemon_request(&request).expect("encode ping");
        client.write_all(&bytes).await.expect("write ping request");
        client.shutdown().await.expect("shutdown client");
    });

    let request = read_daemon_request_within(&mut server, Duration::from_secs(5))
        .await
        .expect("a prompt request should be read before the timeout");
    assert!(
        matches!(request, DaemonRequest::Ping),
        "unexpected request variant"
    );
    writer.await.expect("writer task");
}

#[test]
fn execute_request_roundtrip_carries_import_nsec_sidecar_not_cli_identity() {
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";
    let request = DaemonRequest::Execute {
        cli: Box::new(login_cli()),
        import_nsec: Some(crate::ImportNsec::new(zeroize::Zeroizing::new(
            nsec.to_owned(),
        ))),
        import_bunker: None,
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("nsec1j4"));
    let bytes = encode_daemon_request(&request).expect("encode execute request");
    let payload = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let decoded: DaemonRequest = serde_json::from_slice(payload).expect("decode execute request");
    match decoded {
        DaemonRequest::Execute {
            cli,
            import_nsec,
            import_bunker: _,
        } => {
            let import_nsec = import_nsec.expect("import_nsec sidecar");
            assert_eq!(import_nsec.into_inner().as_str(), nsec);
            match cli.command {
                crate::Command::Login { identity: None, .. } => {}
                other => panic!("expected login without identity, got {other:?}"),
            }
        }
        other => panic!("expected Execute, got {other:?}"),
    }
}

#[test]
fn encode_daemon_request_rejects_oversized_payloads() {
    // Build an Execute request whose serialized form exceeds the limit by
    // stuffing a huge relay string into the Cli. This mirrors the real
    // benign trigger: `messages send` with a body over ~1 MiB.
    let huge = "a".repeat(MAX_DAEMON_REQUEST_BYTES + 1);
    let mut cli = daemon_test_cli(crate::Command::Whoami);
    cli.relay = Some(huge);
    let request = DaemonRequest::Execute {
        cli: Box::new(cli),
        import_nsec: None,
        import_bunker: None,
    };

    let err = encode_daemon_request(&request)
        .expect_err("oversized request should be rejected before sending");

    match err {
        DaemonClientError::RequestTooLarge { size, limit } => {
            assert_eq!(limit, MAX_DAEMON_REQUEST_BYTES);
            assert!(
                size > MAX_DAEMON_REQUEST_BYTES,
                "reported size {size} should exceed the limit"
            );
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[test]
fn encode_daemon_request_accepts_normal_payloads() {
    let request = DaemonRequest::Status;
    let bytes = encode_daemon_request(&request).expect("status request should encode");
    assert!(
        bytes.ends_with(b"\n"),
        "encoded request must be newline-terminated"
    );
    assert!(bytes.len() <= MAX_DAEMON_REQUEST_BYTES + 1);
}

fn test_state(pid: u32, started_at: u64, starting: bool) -> Arc<Mutex<DaemonState>> {
    Arc::new(Mutex::new(DaemonState {
        pid,
        started_at,
        starting,
        last_runtime_activity: None,
    }))
}

fn login_cli() -> Cli {
    daemon_test_cli(crate::Command::Login {
        identity: None,
        nsec_stdin: true,
        nip46: crate::args::Nip46PairArgs::default(),
        relay: Some("wss://relay.example".to_owned()),
        default_relays: Vec::new(),
        bootstrap_relays: Vec::new(),
    })
}

fn daemon_test_cli(command: crate::Command) -> Cli {
    Cli {
        home: None,
        socket: None,
        relay: None,
        secret_store: None,
        keychain_service: None,
        account: None,
        json: true,
        command,
    }
}

const ALICE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOB: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn runtime_message(
    id: &str,
    sender: &str,
    name: &str,
    group: u8,
    text: &str,
    recorded_at: u64,
    received_at: u64,
) -> serde_json::Value {
    let message = marmot_app::ReceivedMessage {
        authority: None,
        message_id_hex: id.to_owned(),
        source_message_id_hex: format!("source-{id}"),
        sender: sender.to_owned(),
        sender_display_name: Some(name.to_owned()),
        group_id: GroupId::new(vec![group; 32]),
        source_epoch: 0,
        retention: None,
        plaintext: text.to_owned(),
        kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        recorded_at,
        received_at,
    };
    runtime_message_json(&message, ALICE, "Alice Example")
}

#[test]
fn runtime_message_json_marks_account_id_sender_as_me() {
    let value = runtime_message("01", ALICE, "Alice Example", 0xab, "hello", 0, 0);

    assert_eq!(value["direction"], "sent");
    assert_eq!(value["from"], ALICE);
    assert_eq!(value["account_id"], ALICE);
    assert_eq!(value["from_display_name"], serde_json::Value::Null);
}

#[test]
fn runtime_message_json_carries_named_peer_display_name() {
    let value = runtime_message("02", BOB, "Bob Example", 0xcd, "hello back", 0, 0);

    assert_eq!(value["direction"], "received");
    assert_eq!(value["from"], BOB);
    assert_eq!(value["account_id"], ALICE);
    assert_eq!(value["from_display_name"], "Bob Example");
}

#[test]
fn runtime_message_json_keeps_source_recorded_at_and_live_received_at() {
    // Live payloads preserve both timestamps assigned during authenticated
    // ingest rather than replacing observation time during JSON rendering.
    let source_recorded_at = 1_700_000_000;
    let source_received_at = 1_700_000_123;
    let value = runtime_message(
        "03",
        BOB,
        "Bob Example",
        0xcd,
        "hello back",
        source_recorded_at,
        source_received_at,
    );
    assert_eq!(value["recorded_at"], source_recorded_at);
    assert_eq!(value["received_at"], source_received_at);
    assert_ne!(
        value["recorded_at"], value["received_at"],
        "recorded_at must track source time, not the live received_at"
    );
}

#[test]
fn account_error_activity_message_excludes_account_identity() {
    let account_id_hex =
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned();
    let account_label = "Dana Example".to_owned();
    let error = marmot_app::RuntimeAccountError {
        account_id_hex: account_id_hex.clone(),
        account_label: account_label.clone(),
        message: "relay handshake timed out".to_owned(),
    };

    let recorded = account_error_activity_message(&error);

    assert!(
        recorded.contains("relay handshake timed out"),
        "the upstream error message should be preserved: {recorded}"
    );
    assert!(
        !recorded.contains(&account_id_hex),
        "the stored error string must not expose the account id: {recorded}"
    );
    assert!(
        !recorded.contains(&account_label),
        "the stored error string must not expose the account label: {recorded}"
    );

    // The recorded string is stored verbatim into the report exposed via
    // `wn daemon status --json`, so the privacy guarantee carries
    // through to the surfaced `errors` field.
    let state = test_state(0, 0, false);
    record_runtime_activity_error(&state, recorded.clone());
    let exposed = state
        .lock()
        .expect("state lock")
        .last_runtime_activity
        .clone()
        .expect("activity recorded");
    assert_eq!(exposed.errors, vec![recorded]);
    assert!(!exposed.errors[0].contains(&account_id_hex));
    assert!(!exposed.errors[0].contains(&account_label));
}

#[test]
fn messages_subscribe_args_allow_all_groups() {
    let cli = daemon_test_cli(crate::Command::Messages {
        command: crate::MessageCommand::Subscribe {
            group: None,
            kinds: Vec::new(),
            limit: Some(250),
        },
    });

    assert_eq!(messages_subscribe_args(&cli), Ok((None, None, Some(200))));
}

#[test]
fn messages_subscribe_args_passes_kind_filters_through() {
    let cli = daemon_test_cli(crate::Command::Messages {
        command: crate::MessageCommand::Subscribe {
            group: None,
            kinds: vec![30078, 30079],
            limit: None,
        },
    });

    assert_eq!(
        messages_subscribe_args(&cli),
        Ok((None, Some(vec![30078, 30079]), Some(50)))
    );
}

async fn read_subscription_frames(mut client: UnixStream) -> Vec<serde_json::Value> {
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut bytes))
        .await
        .expect("subscription writer closes")
        .expect("read subscription frames");
    assert!(bytes.ends_with(b"\n"), "each frame is newline terminated");
    bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).expect("valid stream frame"))
        .collect()
}

#[tokio::test]
async fn daemon_subscription_guard_errors_are_followed_by_stream_end() {
    let home = tempfile::tempdir().expect("tempdir");
    let (defaults, _) = gated_daemon(home.path());
    let account = marmot_account::AccountHome::open(home.path())
        .add_public_account(&"aa".repeat(32))
        .expect("public account");
    let cli = |command| {
        let mut cli = daemon_test_cli(command);
        cli.account = Some(account.account_id_hex.clone());
        Box::new(cli)
    };
    let messages = |group| crate::Command::Messages {
        command: crate::MessageCommand::Subscribe {
            group,
            kinds: Vec::new(),
            limit: None,
        },
    };
    let timeline = |group| crate::Command::Message {
        command: crate::MessageCommand::Timeline {
            command: crate::MessageTimelineCommand::Subscribe { group, limit: None },
        },
    };
    let groups = |group_id| crate::Command::Groups {
        command: crate::GroupsCommand::SubscribeState { group_id },
        accept_stale: false,
        accept_undelivered: false,
    };
    let signing_error = format!(
        "account {} is not a signing-capable account",
        account.account_id_hex
    );
    let workers = SharedDaemonWorkers::default();
    let state = test_state(1, 0, false);
    // The public account is a supported login mode. Runtime reconciliation
    // opens no signing worker for it; the subscription must refuse it itself.
    // Malformed wire requests are accepted by the deserializer and must reach
    // their specific command/group guard before account lookup.
    for (request, expected_error) in [
        (
            DaemonRequest::MessagesSubscribe {
                cli: cli(crate::Command::Whoami),
            },
            "messages subscribe requires wn messages subscribe",
        ),
        (
            DaemonRequest::MessagesSubscribe {
                cli: cli(messages(Some("a".to_owned()))),
            },
            "Odd number of digits",
        ),
        (
            DaemonRequest::MessagesSubscribe {
                cli: cli(timeline(Some("a".to_owned()))),
            },
            "Odd number of digits",
        ),
        (
            DaemonRequest::ChatsSubscribe {
                cli: cli(crate::Command::Whoami),
            },
            "chats subscribe requires wn chats subscribe",
        ),
        (
            DaemonRequest::GroupStateSubscribe {
                cli: cli(crate::Command::Whoami),
            },
            "groups subscribe-state requires wn groups subscribe-state",
        ),
        (
            DaemonRequest::GroupStateSubscribe {
                cli: cli(groups("a".to_owned())),
            },
            "Odd number of digits",
        ),
        (
            DaemonRequest::NotificationsSubscribe {
                cli: cli(crate::Command::Whoami),
            },
            "notifications subscribe requires wn notifications subscribe",
        ),
        (
            DaemonRequest::MessagesSubscribe {
                cli: cli(messages(Some("abcd".to_owned()))),
            },
            signing_error.as_str(),
        ),
        (
            DaemonRequest::MessagesSubscribe {
                cli: cli(timeline(Some("abcd".to_owned()))),
            },
            signing_error.as_str(),
        ),
        (
            DaemonRequest::ChatsSubscribe {
                cli: cli(crate::Command::Chats {
                    command: crate::ChatsCommand::Subscribe,
                }),
            },
            signing_error.as_str(),
        ),
        (
            DaemonRequest::GroupStateSubscribe {
                cli: cli(groups("abcd".to_owned())),
            },
            signing_error.as_str(),
        ),
    ] {
        let (server, mut client) = UnixStream::pair().expect("unix stream pair");
        let (shutdown, _shutdown_rx) = mpsc::unbounded_channel();
        let connection: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
            Box::pin(handle_daemon_connection(
                server,
                defaults.clone(),
                state.clone(),
                workers.clone(),
                shutdown,
                Arc::new(tokio::sync::Semaphore::new(1)),
            ));
        let handler = tokio::spawn(connection);
        client
            .write_all(&encode_daemon_request(&request).unwrap())
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let frames = read_subscription_frames(client).await;
        tokio::time::timeout(Duration::from_secs(5), handler)
            .await
            .expect("guard handler completes")
            .expect("handler does not panic");
        assert_eq!(
            frames,
            vec![
                serde_json::json!({"error": {"code": "stream_error", "message": expected_error}}),
                serde_json::json!({"stream_end": true}),
            ],
            "request {request:?}"
        );
    }
    workers.lock().await.abort_all().await;
}

#[test]
fn timeline_messages_subscribe_is_routed_by_command_shape() {
    let subscribe = |group: &str| {
        daemon_test_cli(crate::Command::Messages {
            command: crate::MessageCommand::Timeline {
                command: crate::MessageTimelineCommand::Subscribe {
                    group: Some(group.to_owned()),
                    limit: Some(25),
                },
            },
        })
    };
    let cli = subscribe("not-hex");
    assert!(is_timeline_messages_subscribe(&cli));
    assert_eq!(
        timeline_messages_subscribe_args(&cli).unwrap_err(),
        "Odd number of digits"
    );
    let valid = subscribe("AB12");
    assert!(is_timeline_messages_subscribe(&valid));
    assert_eq!(
        timeline_messages_subscribe_args(&valid),
        Ok((Some("ab12".to_owned()), Some(25)))
    );
}

#[test]
fn notifications_subscribe_args_accept_only_notifications_subscribe() {
    let cli = daemon_test_cli(crate::Command::Notifications {
        command: crate::NotificationsCommand::Subscribe,
    });

    assert_eq!(notifications_subscribe_args(&cli), Ok(()));

    let wrong = Cli {
        command: crate::Command::Chats {
            command: crate::ChatsCommand::Subscribe,
        },
        ..cli
    };
    assert!(notifications_subscribe_args(&wrong).is_err());
}

#[test]
fn timeline_stream_plain_output_is_human_readable() {
    let ready = serde_json::json!({
        "type": "timeline_subscription_ready",
        "group_id": "aa"
    });
    assert_eq!(
        stream_result_plain(&ready),
        "timeline subscription ready group=aa"
    );

    let notification_ready = serde_json::json!({
        "type": "notification_subscription_ready"
    });
    assert_eq!(
        stream_result_plain(&notification_ready),
        "notification subscription ready"
    );

    let notification = serde_json::json!({
        "type": "notification",
        "notification": {
            "trigger": "NewMessage",
            "group_id_hex": "aa",
            "preview_text": "hello",
            "sender": {
                "display_name": "Alice Example",
                "account_id_hex": "bb"
            }
        }
    });
    assert_eq!(
        stream_result_plain(&notification),
        "notification NewMessage group=aa from=Alice Example: hello"
    );

    let page = serde_json::json!({
        "type": "initial_timeline_page",
        "has_more_before": true,
        "has_more_after": false,
        "messages": [
            {
                "group_id": "aa",
                "from": "alice",
                "plaintext": "hello",
                "deleted": false
            }
        ]
    });

    assert_eq!(
        stream_result_plain(&page),
        "initial timeline page has_more_before=true has_more_after=false\ngroup=aa from=alice: hello"
    );

    let projection = serde_json::json!({
        "type": "timeline_projection_updated",
        "group_id": "aa",
        "chat_list_trigger": "NewLastMessage",
        "changes": [
            {
                "type": "upsert",
                "trigger": "NewMessage",
                "message": {
                    "message_id": "01",
                    "group_id": "aa",
                    "from": "alice",
                    "plaintext": "hello"
                }
            }
        ]
    });
    assert_eq!(
        stream_result_plain(&projection),
        "timeline projection updated group=aa changes=1 chat_list_trigger=NewLastMessage"
    );
}

#[test]
fn stream_plain_output_sanitizes_hostile_remote_fields() {
    let message = serde_json::json!({
        "type": "message",
        "message": {
            "group_id": "aa\u{1b}[H",
            "from": "alice\u{9b}31m",
            "plaintext": "hi\u{1b}[2J\nbob"
        }
    });
    assert_eq!(
        stream_result_plain(&message),
        "message group=aa[H from=alice31m: hi[2Jbob"
    );

    let reaction = serde_json::json!({
        "type": "reaction",
        "message": {
            "group_id": "aa",
            "from": "bob",
            "plaintext": "+\u{1b}]52;c;YXR0YWNr\u{7}"
        }
    });
    assert_eq!(
        stream_result_plain(&reaction),
        "reaction group=aa from=bob: +]52;c;YXR0YWNr"
    );

    let page = serde_json::json!({
        "type": "initial_timeline_page",
        "has_more_before": true,
        "has_more_after": false,
        "messages": [
            {
                "kind": 9,
                "group_id": "aa\r",
                "from": "alice",
                "plaintext": "hello\nworld",
                "deleted": false
            },
            {
                "kind": 1210,
                "group_id": "aa",
                "from": "bob",
                "plaintext": "fallback",
                "group_system": { "summary": "bob\u{1b}[2J renamed" },
                "deleted": false
            }
        ]
    });
    assert_eq!(
        stream_result_plain(&page),
        "initial timeline page has_more_before=true has_more_after=false\ngroup=aa from=alice: helloworld\ngroup=aa from=bob: bob[2J renamed"
    );

    let updated = serde_json::json!({
        "type": "timeline_updated",
        "has_more_before": false,
        "has_more_after": true,
        "messages": []
    });
    assert_eq!(
        stream_result_plain(&updated),
        "timeline updated has_more_before=false has_more_after=true: no timeline messages"
    );

    let notification = serde_json::json!({
        "type": "notification",
        "notification": {
            "trigger": "NewMessage",
            "group_id_hex": "aa",
            "preview_text": "hi\u{1b}]8;;https://evil.example\u{7}",
            "sender": {
                "display_name": "Ali\u{202e}ce",
                "account_id_hex": "bb"
            }
        }
    });
    assert_eq!(
        stream_result_plain(&notification),
        "notification NewMessage group=aa from=Alice: hi]8;;https://evil.example"
    );

    let fallback = serde_json::json!({
        "type": "unknown_event",
        "text": "a\u{1b}b\u{202e}c"
    });
    let rendered = stream_result_plain(&fallback);
    let serialized = fallback.to_string();
    assert_eq!(
        rendered,
        "{\"text\":\"a\\u001bbc\",\"type\":\"unknown_event\"}"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&serialized).unwrap(),
        fallback
    );

    let error = DaemonStreamError {
        code: "command_failed".to_owned(),
        message: "boom\u{1b}[2J".to_owned(),
    };
    assert_eq!(crate::terminal_safe_text(&error.message), "boom[2J");
}

fn gated_daemon(home: &Path) -> (DaemonDefaults, Arc<StartGate>) {
    let defaults = DaemonDefaults {
        root: PreparedMarmotRoot::prepare(home).unwrap(),
        socket: home.join("wnd.sock"),
        pid_path: home.join("wnd.pid"),
        log_path: home.join("wnd.log"),
        relay: "wss://relay.example".to_owned(),
        discovery_relays: Vec::new(),
        default_account_relays: Vec::new(),
        secret_store: Some(crate::SecretStoreKind::File),
        keychain_service: Some("wn-test-keychain".to_owned()),
    };
    (defaults, Arc::new(StartGate::default()))
}

async fn serve_gated_daemon(
    defaults: &DaemonDefaults,
    gate: &Arc<StartGate>,
) -> (ServerTask, SharedDaemonWorkers) {
    let listener = UnixListener::bind(&defaults.socket).expect("bind daemon socket");
    write_pid_file(&defaults.pid_path).expect("write pid file");
    let workers = SharedDaemonWorkers::default();
    workers.lock().await.runtime.start_gate = Some(gate.clone());
    let state = test_state(std::process::id(), 0, true);
    let server = tokio::spawn(serve_daemon(
        listener,
        defaults.clone(),
        state,
        workers.clone(),
    ));
    tokio::time::timeout(Duration::from_secs(10), gate.entered.acquire())
        .await
        .expect("runtime start reaches the gate")
        .expect("gate open")
        .forget();
    (server, workers)
}

async fn status_of(socket: &Path) -> DaemonStatus {
    tokio::time::timeout(Duration::from_secs(5), DaemonClient::new(socket).status())
        .await
        .expect("status answers while the runtime starts")
        .expect("status request succeeds")
}

#[tokio::test]
async fn daemon_status_reports_starting_until_its_runtime_has_started() {
    let home = tempfile::tempdir().expect("tempdir");
    let (defaults, gate) = gated_daemon(home.path());
    let (server, _workers) = serve_gated_daemon(&defaults, &gate).await;

    let status = status_of(&defaults.socket).await;
    assert!(status.running);
    assert!(status.starting);

    gate.release.add_permits(1);
    let deadline = Instant::now() + Duration::from_secs(10);
    while status_of(&defaults.socket).await.starting {
        assert!(Instant::now() < deadline, "daemon never finished starting");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    DaemonClient::new(&defaults.socket)
        .shutdown()
        .await
        .expect("shutdown request succeeds");
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("daemon stops")
        .expect("server task does not panic")
        .expect("server shuts down cleanly");
}

#[tokio::test]
async fn daemon_stop_during_startup_shuts_down_the_runtime_it_was_starting() {
    let home = tempfile::tempdir().expect("tempdir");
    let (defaults, gate) = gated_daemon(home.path());
    let (server, workers) = serve_gated_daemon(&defaults, &gate).await;

    let output = tokio::time::timeout(
        Duration::from_secs(5),
        DaemonClient::new(&defaults.socket).shutdown(),
    )
    .await
    .expect("stop answers while the runtime starts")
    .expect("shutdown request succeeds");
    assert_eq!(output.code, 0);
    tokio::time::timeout(Duration::from_secs(15), server)
        .await
        .expect("a stop during startup does not wait for the start")
        .expect("server task does not panic")
        .expect("server shuts down cleanly");

    assert!(!defaults.socket.exists(), "socket removed");
    assert!(!defaults.pid_path.exists(), "pid file removed");
    let workers = workers.lock().await;
    assert!(workers.runtime.runtime.is_none());
}

#[tokio::test]
async fn daemon_exits_with_an_error_when_its_runtime_startup_panics() {
    let home = tempfile::tempdir().expect("tempdir");
    let (defaults, gate) = gated_daemon(home.path());
    gate.panic.store(true, std::sync::atomic::Ordering::SeqCst);
    let (server, workers) = serve_gated_daemon(&defaults, &gate).await;
    assert!(status_of(&defaults.socket).await.starting);

    gate.release.add_permits(1);
    let err = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("daemon exits after its startup panics")
        .expect("server task does not panic")
        .expect_err("a startup panic is an error");
    assert_eq!(err.to_string(), "app runtime startup panicked");
    assert!(!defaults.socket.exists(), "socket removed");
    assert!(!defaults.pid_path.exists(), "pid file removed");
    assert!(workers.lock().await.runtime.runtime.is_none());
}

#[tokio::test]
async fn abort_all_shuts_down_a_runtime_whose_start_was_cancelled() {
    let home = tempfile::tempdir().expect("tempdir");
    let (defaults, gate) = gated_daemon(home.path());
    let workers = SharedDaemonWorkers::default();
    workers.lock().await.runtime.start_gate = Some(gate.clone());
    let state = test_state(0, 0, true);
    let start = tokio::spawn(start_app_runtime(
        defaults.clone(),
        state.clone(),
        workers.clone(),
    ));
    tokio::time::timeout(Duration::from_secs(10), gate.entered.acquire())
        .await
        .expect("runtime start reaches the gate")
        .expect("gate open")
        .forget();
    start.abort();
    let _ = start.await;

    let mut workers = workers.lock().await;
    let runtime = workers
        .runtime
        .runtime
        .clone()
        .expect("a cancelled start leaves its runtime for abort_all")
        .runtime;
    workers.abort_all().await;
    assert!(runtime.is_stopping());
    assert!(workers.runtime.runtime.is_none());
    assert!(
        state.lock().unwrap().starting,
        "a cancelled start never finished"
    );
}

#[tokio::test]
async fn a_start_that_one_account_fails_serves_the_others_and_completes_without_it() {
    let home = tempfile::tempdir().expect("tempdir");
    let (defaults, _) = gated_daemon(home.path());
    let accounts = defaults.account_home().expect("account home");
    let healthy = accounts.create_nostr_account().expect("healthy account");
    let damaged = accounts.create_nostr_account().expect("damaged account");
    let folder = home.path().join("accounts").join(&damaged.account_id_hex);
    std::fs::write(folder.join("session.sqlite"), [7; 8192]).expect("damage the database");
    let state = test_state(0, 0, true);
    let recorded_errors = || {
        let state = state.lock().unwrap();
        state.last_runtime_activity.clone().expect("failure").errors
    };
    let mut host = AppRuntimeHost::default();

    let runtime = reconcile_app_runtime(&defaults, state.clone(), &mut host)
        .await
        .expect("the runtime stays")
        .runtime;
    assert_eq!(
        recorded_errors(),
        ["backend failure: file is not a database"]
    );
    let managed = runtime.accounts().managed_accounts().expect("accounts");
    let running = managed.iter().filter(|account| account.running);
    let running: Vec<_> = running.map(|account| &account.account_id_hex).collect();
    assert_eq!(running, [&healthy.account_id_hex]);

    // The runtime puts off the account's next try, which says nothing new.
    reconcile_app_runtime(&defaults, state.clone(), &mut host)
        .await
        .expect("the runtime stays");
    let errors = recorded_errors();
    assert!(!errors.concat().contains("deferred"), "{errors:?}");
    assert!(!host.started);

    let accounts = runtime.accounts();
    let removed = accounts.remove_account(&damaged.account_id_hex).await;
    removed.expect("remove the damaged account");
    reconcile_app_runtime(&defaults, state.clone(), &mut host)
        .await
        .expect("the runtime stays");
    assert!(host.started);
    host.abort_all().await;
}

/// The daemon on record can be this home's, so no command may run beside it.
#[tokio::test]
async fn a_recorded_daemon_that_is_busy_or_silent_is_an_error() {
    let cli = Cli::try_parse_from(["wn", "--json", "whoami"]).expect("command");
    for code in [DAEMON_SERVER_BUSY_CODE, "daemon_unavailable"] {
        let busy = code == DAEMON_SERVER_BUSY_CODE;
        let home = tempfile::tempdir().expect("tempdir");
        let socket = home.path().join("custom.sock");
        let listener = UnixListener::bind(&socket).expect("bind the socket");
        record_socket(home.path(), &socket).expect("record the socket");
        let daemon = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("client");
            read_daemon_request(&mut stream).await.expect("request");
            if busy {
                write_daemon_server_busy(stream).await;
            } else {
                tokio::time::pause();
                std::future::pending::<()>().await;
            }
        });

        let output = find_daemon(&cli, home.path())
            .await
            .expect_err("no daemon to use");

        let error: serde_json::Value = serde_json::from_str(&output.stdout).expect("JSON");
        assert_eq!(error["error"]["code"], code);
        daemon.abort();
    }
}

/// Any other failure than an unused socket can hide a daemon that is alive.
#[tokio::test]
async fn daemon_status_says_not_running_only_when_nobody_listens() {
    let home = tempfile::tempdir().expect("tempdir");
    let elsewhere = tempfile::tempdir().expect("tempdir");
    let socket = elsewhere.path().join("wnd.sock");
    let pid_path = default_pid_path(home.path());
    std::fs::create_dir(pid_path.parent().expect("dev")).expect("create the dev directory");
    write_pid_file(&pid_path).expect("write the pid file");
    let mut cli = daemon_test_cli(crate::Command::Daemon {
        command: DaemonCommand::Status,
    });
    cli.home = Some(home.path().to_owned());
    cli.socket = Some(socket.clone());
    let status = || run_daemon_command(cli.clone(), DaemonCommand::Status);
    let listener = UnixListener::bind(&socket).expect("bind the socket");
    let daemon = tokio::spawn(async move {
        listener.accept().await.expect("a client to hang up on");
        let (mut stream, _) = listener.accept().await.expect("a client to keep");
        read_daemon_request(&mut stream).await.expect("request");
        tokio::time::pause();
        std::future::pending::<()>().await;
    });

    let hung_up = status().await;
    let silent = status().await;
    tokio::time::resume();
    daemon.abort();
    assert!(daemon.await.expect_err("the daemon is gone").is_cancelled());
    let gone = status().await;

    for alive in [hung_up, silent] {
        let alive: serde_json::Value = serde_json::from_str(&alive.stdout).expect("JSON");
        assert_eq!(alive["error"]["code"], "daemon_unavailable", "{alive}");
    }
    assert_eq!(gone.code, 0);
    let gone: serde_json::Value = serde_json::from_str(&gone.stdout).expect("JSON");
    let gone = &gone["result"];
    assert_eq!(gone["running"], false, "{gone}");
    assert_eq!(gone["home"], serde_json::json!(home.path()));
    assert_eq!(gone["pid_file"], serde_json::json!(pid_path));
    assert_eq!(gone["stale_pid"], std::process::id());
    let denied = DaemonClientError::Connect {
        socket,
        source: ErrorKind::PermissionDenied.into(),
    };
    assert!(!denied.to_string().contains("not running"), "{denied}");
}

/// A daemon at its connection limit answers and hangs up without reading the
/// request. These requests are too long to be written before it does.
#[tokio::test]
async fn a_busy_daemon_is_heard_although_it_never_reads_the_request() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("wnd.sock");
    let listener = UnixListener::bind(&socket).expect("bind the socket");
    let daemon = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("client");
            write_daemon_server_busy(stream).await;
        }
    });
    let _daemon_guard = AbortDaemonTaskOnDrop(daemon.abort_handle());
    let daemon = DaemonClient::new(&socket);
    let cli = || {
        let mut cli = daemon_test_cli(crate::Command::Daemon {
            command: DaemonCommand::Status,
        });
        cli.account = Some("a".repeat(MAX_DAEMON_REQUEST_BYTES / 2));
        cli
    };

    let executed = send_execute(&daemon, cli(), None, None).await;
    let paired = send_nip46_pair(&daemon, cli()).await;
    let subscription = DaemonRequest::MessagesSubscribe {
        cli: Box::new(cli()),
    };
    let subscribed = stream_request(&daemon, &subscription, true).await;

    for refused in [executed, paired] {
        let err = refused.expect_err("the daemon is busy").err;
        assert!(matches!(err, DaemonClientError::ServerBusy), "{err}");
    }
    assert_eq!(subscribed.expect("the daemon answers").code, 1);
}

struct AbortDaemonTaskOnDrop(tokio::task::AbortHandle);

impl Drop for AbortDaemonTaskOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Retain an accepted connection after decoding its request. The test decides
/// when the peer releases it, independently of the client's readiness budget.
fn unresponsive_daemon_peer(
    socket: &Path,
) -> (
    JoinHandle<()>,
    oneshot::Receiver<DaemonRequest>,
    oneshot::Sender<()>,
) {
    let listener = fs_private::bind_unix_listener_private(socket, DAEMON_SOCKET_MODE)
        .expect("bind private peer socket");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let listener = UnixListener::from_std(listener).expect("async peer listener");
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept readiness probe");
        let request = read_daemon_request(&mut stream)
            .await
            .expect("decode readiness request");
        entered_tx.send(request).expect("acknowledge request entry");
        release_rx.await.expect("test releases peer");
        drop(stream);
        drop(listener);
    });
    (peer, entered_rx, release_tx)
}

/// Pause only after the peer has acknowledged real request entry. Starting
/// paused could advance a client deadline before the socket I/O is scheduled.
async fn observe_readiness_deadline<T>(probe: &mut JoinHandle<T>) -> Option<T> {
    tokio::time::pause();
    tokio::time::advance(DAEMON_START_TIMEOUT + Duration::from_secs(1)).await;
    match tokio::time::timeout(Duration::from_secs(1), &mut *probe).await {
        Ok(result) => Some(result.expect("readiness probe task does not panic")),
        Err(_) => {
            // Cancel before releasing the peer: on the original source a
            // released Status could otherwise continue into daemon spawning.
            probe.abort();
            let _ = probe.await;
            None
        }
    }
}

async fn start_daemon_on(socket: &Path, home: &Path) -> CliOutput {
    let relays = vec!["wss://relay.example".to_owned()];
    let cli = daemon_test_cli(crate::Command::Daemon {
        command: DaemonCommand::Start {
            data_dir: None,
            discovery_relays: relays.clone(),
            default_account_relays: Vec::new(),
            logs_dir: None,
        },
    });
    let root = PreparedMarmotRoot::prepare(home).unwrap();
    let daemon = DaemonClient::new(socket);
    start_daemon(&cli, &root, &daemon, relays, Vec::new(), None).await
}

/// Without a clear answer a daemon can be alive on the socket.
#[tokio::test]
async fn daemon_start_spawns_nothing_beside_a_daemon_that_is_busy_or_hangs_up() {
    for code in [DAEMON_SERVER_BUSY_CODE, "daemon_unavailable"] {
        let home = tempfile::tempdir().expect("tempdir");
        let socket = home.path().join("wnd.sock");
        let listener = UnixListener::bind(&socket).expect("bind the socket");
        let daemon = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.expect("client");
                read_daemon_request(&mut stream).await.expect("request");
                if code == DAEMON_SERVER_BUSY_CODE {
                    write_daemon_server_busy(stream).await;
                }
            }
        });
        let _daemon_guard = AbortDaemonTaskOnDrop(daemon.abort_handle());

        let output = start_daemon_on(&socket, home.path()).await;

        let error: serde_json::Value = serde_json::from_str(&output.stdout).expect("JSON");
        assert_eq!(error["error"]["code"], code);
        assert!(!default_log_path(home.path()).exists());
    }
}

#[tokio::test]
async fn daemon_start_bounds_an_existing_unresponsive_peer_without_spawning() {
    use std::os::unix::fs::MetadataExt;

    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("wnd.sock");
    let (peer, entered, release) = unresponsive_daemon_peer(&socket);
    let _peer_guard = AbortDaemonTaskOnDrop(peer.abort_handle());
    let original_socket = std::fs::symlink_metadata(&socket).expect("peer socket metadata");
    let mut start = {
        let home = home.path().to_owned();
        let socket = socket.clone();
        tokio::spawn(async move { start_daemon_on(&socket, &home).await })
    };
    let _start_guard = AbortDaemonTaskOnDrop(start.abort_handle());
    let request = tokio::time::timeout(Duration::from_secs(5), entered)
        .await
        .expect("start reaches the existing peer")
        .expect("peer acknowledges the request");
    assert!(matches!(request, DaemonRequest::Status), "{request:?}");

    let output = observe_readiness_deadline(&mut start).await;
    let retained_socket = std::fs::symlink_metadata(&socket).expect("existing socket retained");
    let no_spawn_artifacts =
        !default_log_path(home.path()).exists() && !default_pid_path(home.path()).exists();
    assert!(!peer.is_finished(), "peer remains open until released");
    release.send(()).expect("release peer");
    peer.await.expect("peer task does not panic");

    assert_eq!(retained_socket.ino(), original_socket.ino());
    assert_eq!(retained_socket.dev(), original_socket.dev());
    assert!(
        no_spawn_artifacts,
        "start must not spawn a competing daemon"
    );
    let output = output.expect(
        "start must report an unresponsive existing peer within its readiness budget (mdk#2957)",
    );
    assert_eq!(output.code, 1, "{output:?}");
    let value: serde_json::Value = serde_json::from_str(output.stdout.trim()).expect("start JSON");
    assert_eq!(value["error"]["code"], "daemon_unavailable", "{value}");
    assert!(
        value["error"]["message"]
            .as_str()
            .expect("error message")
            .contains("did not respond"),
        "{value}"
    );
}

#[tokio::test]
async fn daemon_stale_socket_probe_times_out_without_unlinking_a_live_peer() {
    use std::os::unix::fs::MetadataExt;

    let home = tempfile::tempdir().expect("tempdir");
    let socket_dir = home.path().join("dev");
    let directory = prepare_socket_dir(&socket_dir, home.path()).expect("socket directory");
    let socket = socket_dir.join("wnd.sock");
    let (peer, entered, release) = unresponsive_daemon_peer(&socket);
    let _peer_guard = AbortDaemonTaskOnDrop(peer.abort_handle());
    let original_socket = std::fs::symlink_metadata(&socket).expect("peer socket metadata");
    let mut probe = {
        let socket = socket.clone();
        tokio::spawn(async move { claim_daemon_socket(&socket, &directory).await })
    };
    let _probe_guard = AbortDaemonTaskOnDrop(probe.abort_handle());
    let request = tokio::time::timeout(Duration::from_secs(5), entered)
        .await
        .expect("stale check reaches the existing peer")
        .expect("peer acknowledges the request");
    assert!(matches!(request, DaemonRequest::Ping), "{request:?}");

    let result = observe_readiness_deadline(&mut probe).await;
    let retained_socket = std::fs::symlink_metadata(&socket).expect("existing socket retained");
    assert!(!peer.is_finished(), "peer remains open until released");
    release.send(()).expect("release peer");
    peer.await.expect("peer task does not panic");

    assert_eq!(retained_socket.ino(), original_socket.ino());
    assert_eq!(retained_socket.dev(), original_socket.dev());
    let error = result
        .expect("stale check must finish within the readiness budget (mdk#2957)")
        .expect_err("an unresponsive peer must block socket replacement");
    assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
    assert!(error.to_string().contains("did not respond"), "{error}");
}

#[tokio::test(start_paused = true)]
async fn daemon_recovers_a_stale_socket_only_after_the_lease_is_released() {
    use std::os::unix::fs::MetadataExt;

    let home = tempfile::tempdir().expect("tempdir");
    let socket_dir = home.path().join("dev");
    let directory = prepare_socket_dir(&socket_dir, home.path()).expect("socket directory");
    let socket = socket_dir.join("wnd.sock");
    drop(
        fs_private::bind_unix_listener_private(&socket, DAEMON_SOCKET_MODE)
            .expect("closed listener leaves a stale socket"),
    );
    let original = socket.symlink_metadata().expect("stale socket metadata");
    let owner = directory
        .try_acquire_private_exclusive_file_lease(std::ffi::OsStr::new("wnd.sock.lock"))
        .expect("first starter owns the socket lease");

    let error = claim_daemon_socket(&socket, &directory)
        .await
        .expect_err("a second starter cannot claim an owned socket");
    assert_eq!(error.kind(), ErrorKind::TimedOut, "{error}");
    assert_eq!(
        socket
            .symlink_metadata()
            .expect("stale socket retained")
            .ino(),
        original.ino()
    );

    drop(owner);
    let _lease = claim_daemon_socket(&socket, &directory)
        .await
        .expect("the next starter can recover the stale socket");
    assert!(!socket.exists(), "stale socket was removed");
}

#[tokio::test]
async fn daemon_rejects_and_preserves_a_regular_file_at_the_socket_path() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket_dir = home.path().join("dev");
    let directory = prepare_socket_dir(&socket_dir, home.path()).expect("socket directory");
    let socket = socket_dir.join("wnd.sock");
    write_private_file(&socket, b"keep").expect("write regular file");

    let error = claim_daemon_socket(&socket, &directory)
        .await
        .expect_err("a regular file is not a stale socket");
    assert_eq!(error.kind(), ErrorKind::AddrInUse, "{error}");
    assert!(
        error.to_string().contains("is not a Unix socket"),
        "{error}"
    );
    assert_eq!(
        std::fs::read(&socket).expect("regular file retained"),
        b"keep"
    );
}

#[tokio::test]
async fn daemon_existing_socket_checks_distinguish_ready_refused_and_absent() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket_dir = home.path().join("dev");
    let directory = prepare_socket_dir(&socket_dir, home.path()).expect("socket directory");
    for stale in [false, true] {
        let socket = socket_dir.join(if stale { "stale.sock" } else { "absent.sock" });
        if stale {
            drop(
                fs_private::bind_unix_listener_private(&socket, DAEMON_SOCKET_MODE)
                    .expect("create refused socket"),
            );
            assert!(socket.exists(), "closed listener leaves its socket file");
        }
        let _lease = claim_daemon_socket(&socket, &directory)
            .await
            .expect("stale or absent socket is safe");
        assert!(!socket.exists(), "stale socket is removed");
    }

    let socket = socket_dir.join("ready.sock");
    let peer = fake_daemon_status(&socket, Some(std::process::id()), 0);
    let _peer_guard = AbortDaemonTaskOnDrop(peer.abort_handle());
    let output = start_daemon_on(&socket, home.path()).await;
    assert_eq!(output.code, 0, "{output:?}");
    let value: serde_json::Value = serde_json::from_str(output.stdout.trim()).expect("start JSON");
    assert_eq!(value["result"]["running"], true, "{value}");
    assert_eq!(value["result"]["pid"], std::process::id(), "{value}");

    let error = claim_daemon_socket(&socket, &directory)
        .await
        .expect_err("ready socket remains occupied");
    assert_eq!(error.kind(), ErrorKind::AddrInUse, "{error}");
    assert!(
        error.to_string().contains("daemon already running"),
        "{error}"
    );
    assert!(socket.exists());
    assert!(!default_log_path(home.path()).exists());
    assert!(!default_pid_path(home.path()).exists());
    peer.abort();
    let _ = peer.await;
}

#[test]
fn daemon_start_timeout_override_is_available_in_explicit_test_builds() {
    assert_eq!(
        resolve_daemon_start_timeout(Some("250"), true).unwrap(),
        Duration::from_millis(250)
    );
    assert_eq!(
        resolve_daemon_start_timeout(None, true).unwrap(),
        DAEMON_START_TIMEOUT
    );
}

#[test]
fn daemon_start_timeout_override_is_rejected_without_test_feature() {
    let message = resolve_daemon_start_timeout(Some("0"), false).expect_err("feature rejection");
    assert!(
        message.contains("WN_DEV_DAEMON_START_TIMEOUT_MS"),
        "{message}"
    );
    assert_eq!(
        resolve_daemon_start_timeout(None, false).unwrap(),
        DAEMON_START_TIMEOUT
    );
}

/// Answer status and stop requests on `socket` as a daemon with `pid`, after
/// dropping the first `unanswered` requests without a reply.
fn fake_daemon_status(socket: &Path, pid: Option<u32>, unanswered: usize) -> JoinHandle<()> {
    fake_starting_daemon_status(socket, pid, unanswered, 0)
}

/// [`fake_daemon_status`] whose first `starting` status answers report that it
/// is still opening its accounts.
fn fake_starting_daemon_status(
    socket: &Path,
    pid: Option<u32>,
    unanswered: usize,
    starting: usize,
) -> JoinHandle<()> {
    let listener = UnixListener::bind(socket).expect("bind fake daemon socket");
    let socket = socket.to_owned();
    tokio::spawn(async move {
        let mut unanswered = unanswered;
        let mut starting = starting;
        while let Ok((mut stream, _)) = listener.accept().await {
            let request = read_daemon_request(&mut stream).await;
            if unanswered > 0 {
                unanswered -= 1;
                continue;
            }
            if let (Ok(DaemonRequest::Shutdown), Some(pid)) = (&request, pid) {
                let output = CliOutput {
                    code: 0,
                    stdout: serde_json::to_string(&DaemonShutdownAck { pid }).expect("ack json"),
                    stderr: String::new(),
                };
                write_daemon_output(&mut stream, &output).await;
                continue;
            }
            let status = DaemonStatus {
                running: true,
                starting: starting > 0,
                socket: socket.clone(),
                pid,
                pid_file: None,
                stale_pid: None,
                started_at: None,
                home: None,
                log: None,
                last_runtime_activity: None,
                relay_health: None,
                device_groups: false,
                client_token_send: false,
            };
            starting = starting.saturating_sub(1);
            let output = CliOutput {
                code: 0,
                stdout: serde_json::to_string(&status).expect("status json"),
                stderr: String::new(),
            };
            write_daemon_output(&mut stream, &output).await;
        }
    })
}

/// A stand-in for a spawned `wnd` that is still starting.
fn still_starting_child() -> std::process::Child {
    Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep")
}

/// A stand-in for a spawned `wnd` that has already exited with `code`.
fn exited_child(code: i32) -> std::process::Child {
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(format!("exit {code}"))
        .spawn()
        .expect("spawn sh");
    child.wait().expect("wait for sh");
    child
}

fn stop_child(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test]
async fn spawned_daemon_is_ready_once_it_answers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");
    let mut child = still_starting_child();
    let pid = Some(child.id());
    let server = fake_daemon_status(&socket, pid, 1);

    let outcome = wait_for_spawned_daemon(
        &socket,
        &mut child,
        Duration::from_secs(30),
        std::future::pending(),
    )
    .await;

    server.abort();
    stop_child(&mut child);
    assert!(
        matches!(&outcome, SpawnedDaemon::Ready(status) if status.pid == pid),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn spawned_daemon_is_ready_only_once_it_has_opened_its_accounts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");
    let mut child = still_starting_child();
    let pid = Some(child.id());
    let server = fake_starting_daemon_status(&socket, pid, 0, 3);

    let outcome = wait_for_spawned_daemon(
        &socket,
        &mut child,
        Duration::from_secs(30),
        std::future::pending(),
    )
    .await;

    server.abort();
    stop_child(&mut child);
    assert!(
        matches!(&outcome, SpawnedDaemon::Ready(status) if status.pid == pid && !status.starting),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn spawned_daemon_is_stopped_when_the_start_is_interrupted() {
    use std::os::unix::process::ExitStatusExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");
    let mut child = still_starting_child();
    let server = fake_starting_daemon_status(&socket, Some(child.id()), 0, usize::MAX);

    let outcome = wait_for_spawned_daemon(
        &socket,
        &mut child,
        Duration::from_secs(30),
        tokio::time::sleep(Duration::from_millis(300)),
    )
    .await;

    server.abort();
    assert!(matches!(outcome, SpawnedDaemon::Interrupted), "{outcome:?}");
    let exit = child
        .try_wait()
        .expect("try_wait")
        .expect("the interrupted daemon was reaped");
    assert_eq!(exit.signal(), Some(libc::SIGKILL));
}

#[tokio::test]
async fn spawned_daemon_that_exits_before_answering_fails_at_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");
    let mut child = exited_child(3);

    let started = Instant::now();
    let outcome = wait_for_spawned_daemon(
        &socket,
        &mut child,
        Duration::from_secs(30),
        std::future::pending(),
    )
    .await;

    assert!(
        matches!(&outcome, SpawnedDaemon::Exited(exit) if exit.code() == Some(3)),
        "{outcome:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "an exited daemon must not wait for the timeout: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn spawned_daemon_still_starting_at_the_timeout_is_stopped() {
    use std::os::unix::process::ExitStatusExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");
    let mut child = still_starting_child();
    let server = fake_starting_daemon_status(&socket, Some(child.id()), 0, usize::MAX);

    let outcome = wait_for_spawned_daemon(
        &socket,
        &mut child,
        Duration::from_millis(300),
        std::future::pending(),
    )
    .await;

    server.abort();
    assert!(matches!(outcome, SpawnedDaemon::Stopped), "{outcome:?}");
    let exit = child
        .try_wait()
        .expect("try_wait")
        .expect("the stopped daemon was reaped");
    assert_eq!(exit.signal(), Some(libc::SIGKILL));

    // A daemon from before status answered during startup binds its socket and
    // accepts nothing until its accounts are open. The status probe hangs,
    // and the timeout must apply anyway.
    std::fs::remove_file(&socket).expect("remove fake socket");
    let _listener = UnixListener::bind(&socket).expect("bind");
    let mut child = still_starting_child();

    let outcome = wait_for_spawned_daemon(
        &socket,
        &mut child,
        Duration::from_millis(300),
        std::future::pending(),
    )
    .await;

    assert!(matches!(outcome, SpawnedDaemon::Stopped), "{outcome:?}");
    let exit = child
        .try_wait()
        .expect("try_wait")
        .expect("the stopped daemon was reaped");
    assert_eq!(exit.signal(), Some(libc::SIGKILL));
}

#[tokio::test]
async fn spawned_daemon_reports_another_daemon_that_holds_the_socket() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");
    let other = Some(std::process::id());

    // The other daemon answers while the spawned one is still starting, so the
    // spawned one is stopped before it can take the socket over later.
    let server = fake_daemon_status(&socket, other, 0);
    let mut child = still_starting_child();
    let outcome = wait_for_spawned_daemon(
        &socket,
        &mut child,
        Duration::from_secs(30),
        std::future::pending(),
    )
    .await;
    server.abort();
    let exit = child.try_wait().expect("try_wait");
    stop_child(&mut child);
    assert!(
        matches!(&outcome, SpawnedDaemon::AlreadyRunning(status) if status.pid == other),
        "{outcome:?}"
    );
    assert_eq!(
        exit.and_then(|exit| std::os::unix::process::ExitStatusExt::signal(&exit)),
        Some(libc::SIGKILL),
        "the spawned daemon was stopped and reaped"
    );

    // The spawned one saw the other daemon and exited before the other daemon
    // answered a probe.
    std::fs::remove_file(&socket).expect("remove fake socket");
    let server = fake_daemon_status(&socket, other, 1);
    let mut child = exited_child(1);
    let outcome = wait_for_spawned_daemon(
        &socket,
        &mut child,
        Duration::from_secs(30),
        std::future::pending(),
    )
    .await;
    server.abort();
    assert!(
        matches!(&outcome, SpawnedDaemon::AlreadyRunning(status) if status.pid == other),
        "{outcome:?}"
    );
}

/// An older daemon, which does not claim the home, can start beside this one. The record then names that one.
#[tokio::test]
async fn a_daemon_that_stops_leaves_the_record_of_a_later_one() {
    for later in [false, true] {
        let home = tempfile::tempdir().expect("tempdir");
        let (defaults, gate) = gated_daemon(home.path());
        let (server, _workers) = serve_gated_daemon(&defaults, &gate).await;
        record_socket(home.path(), &defaults.socket).expect("record the socket");
        let later_socket = later.then(|| home.path().join("later.sock"));
        if let Some(socket) = &later_socket {
            record_socket(home.path(), socket).expect("record the later socket");
        }

        DaemonClient::new(&defaults.socket)
            .shutdown()
            .await
            .expect("shutdown request succeeds");
        server
            .await
            .expect("server task does not panic")
            .expect("server shuts down cleanly");

        let recorded = recorded_socket(home.path()).expect("read the record");
        assert_eq!(recorded, later_socket);
    }
}

fn stop_output_json(output: &CliOutput) -> serde_json::Value {
    serde_json::from_str(output.stdout.trim()).expect("stop output JSON")
}

#[tokio::test]
async fn daemon_stop_reports_stopped_once_the_daemon_exits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");
    let child = Command::new("sleep")
        .arg("0.3")
        .spawn()
        .expect("spawn sleep");
    let server = fake_daemon_status(&socket, Some(child.id()), 0);
    // Reap the stand-in as soon as it exits; a zombie still counts as running.
    let mut child = child;
    let reaper = std::thread::spawn(move || child.wait());

    let output =
        stop_daemon_within(true, &DaemonClient::new(&socket), Duration::from_secs(30)).await;

    server.abort();
    let exit = reaper.join().expect("reaper").expect("wait for sleep");
    assert!(exit.success());
    assert_eq!(output.code, 0, "{output:?}");
    assert_eq!(stop_output_json(&output)["result"]["running"], false);
}

#[tokio::test]
async fn daemon_stop_counts_an_exited_daemon_its_parent_has_not_reaped_as_stopped() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");
    // Not reaped until the stop returns, so it is a zombie once it exits.
    let mut child = Command::new("sh")
        .args(["-c", "exit 0"])
        .spawn()
        .expect("spawn sh");
    let server = fake_daemon_status(&socket, Some(child.id()), 0);

    let output =
        stop_daemon_within(true, &DaemonClient::new(&socket), Duration::from_secs(20)).await;

    server.abort();
    child.wait().expect("reap sh");
    assert_eq!(output.code, 0, "{output:?}");
    assert_eq!(stop_output_json(&output)["result"]["running"], false);
}

#[tokio::test]
async fn daemon_stop_reports_a_daemon_still_running_after_the_timeout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");
    let mut child = still_starting_child();
    // The stop request is the only one answered; the pid comes from its answer.
    let server = fake_daemon_status(&socket, Some(child.id()), 0);

    let output = stop_daemon_within(
        true,
        &DaemonClient::new(&socket),
        Duration::from_millis(300),
    )
    .await;

    server.abort();
    let still_running = child.try_wait().expect("try_wait").is_none();
    stop_child(&mut child);
    assert!(still_running, "stop must not kill the daemon");
    assert_eq!(output.code, 1, "{output:?}");
    let value = stop_output_json(&output);
    assert_eq!(value["error"]["code"], "daemon_stop_timeout");
    assert!(
        value["error"]["message"]
            .as_str()
            .expect("message")
            .contains("still running"),
        "{value}"
    );
}

/// A daemon from before its stop answer carried a pid: it answers one stop
/// request with no output and accepts nothing after it, like a daemon whose
/// shutdown is under way. When `finishes`, it then removes its socket, as a
/// daemon does at the end of its shutdown.
fn fake_daemon_without_stop_pid(socket: &Path, finishes: bool) -> JoinHandle<()> {
    let listener = UnixListener::bind(socket).expect("bind fake daemon socket");
    let socket = socket.to_owned();
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let _ = read_daemon_request(&mut stream).await;
        let output = CliOutput {
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
        };
        write_daemon_output(&mut stream, &output).await;
        if finishes {
            let _ = std::fs::remove_file(&socket);
        }
        // Keep the listener open without accepting until the test aborts us.
        std::future::pending::<()>().await;
    })
}

#[tokio::test]
async fn daemon_stop_without_a_pid_waits_for_the_socket_to_be_removed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");

    let server = fake_daemon_without_stop_pid(&socket, true);
    let output =
        stop_daemon_within(true, &DaemonClient::new(&socket), Duration::from_secs(20)).await;
    server.abort();
    assert_eq!(output.code, 0, "{output:?}");

    let server = fake_daemon_without_stop_pid(&socket, false);
    let output = stop_daemon_within(
        true,
        &DaemonClient::new(&socket),
        Duration::from_millis(300),
    )
    .await;
    server.abort();
    assert_eq!(output.code, 1, "{output:?}");
    assert_eq!(
        stop_output_json(&output)["error"]["code"],
        "daemon_stop_timeout"
    );
}

#[test]
fn execute_request_roundtrip_carries_import_bunker_sidecar_and_redacts_secret() {
    let secret = "bunker-one-use-secret-4242";
    let bunker_uri = format!(
        "bunker://{}?relay=wss%3A%2F%2Frelay.example&secret={secret}",
        "bb".repeat(32)
    );
    let cli = daemon_test_cli(crate::Command::Login {
        identity: None,
        nsec_stdin: false,
        nip46: crate::args::Nip46PairArgs {
            bunker_stdin: true,
            approve_permissions: true,
            ..Default::default()
        },
        relay: Some("wss://relay.example".to_owned()),
        default_relays: Vec::new(),
        bootstrap_relays: Vec::new(),
    });
    let request = DaemonRequest::Execute {
        cli: Box::new(cli),
        import_nsec: None,
        import_bunker: Some(crate::ImportBunkerUri::new(zeroize::Zeroizing::new(
            bunker_uri.clone(),
        ))),
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains(secret));
    assert!(!debug.contains("bunker://"));
    let bytes = encode_daemon_request(&request).expect("encode execute request");
    let payload = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let decoded: DaemonRequest = serde_json::from_slice(payload).expect("decode execute request");
    match decoded {
        DaemonRequest::Execute { import_bunker, .. } => {
            let recovered = import_bunker.expect("import_bunker sidecar").into_inner();
            assert_eq!(recovered.as_str(), bunker_uri);
        }
        other => panic!("expected Execute, got {other:?}"),
    }
}

/// Only a pairing request has a line back for the offer, and it is for nothing else.
#[tokio::test]
async fn a_signer_is_paired_by_a_pairing_request_only() {
    let home = tempfile::tempdir().expect("tempdir");
    let (socket, server) = start_test_server(home.path()).await;
    let daemon = DaemonClient::new(&socket);
    let command = |line: &str| Cli::parse_from(["wn", "--json"].into_iter().chain(line.split(' ')));
    let pairing = "login --nostrconnect --approve-permissions";

    for sent in [
        send_nip46_pair(&daemon, command("accounts nip46 status")).await,
        send_execute(&daemon, command(pairing), None, None).await,
    ] {
        let output = match sent {
            Ok(output) => output,
            Err(failed) => panic!("the daemon hung up: {}", failed.err),
        };
        let answer: serde_json::Value = serde_json::from_str(&output.stdout).expect("JSON answer");
        assert_eq!(answer["error"]["code"], "missing_nip46_mode", "{answer}");
    }
    stop_test_server(&socket, server).await;
}

#[test]
fn daemon_account_accepts_external_signing_account() {
    let home = tempfile::tempdir().expect("tempdir");
    let (defaults, _) = gated_daemon(home.path());
    let external = marmot_account::AccountHome::open(home.path())
        .add_external_signer_account(&"cc".repeat(32))
        .expect("external account");
    let mut cli = daemon_test_cli(crate::Command::Chats {
        command: crate::ChatsCommand::Subscribe,
    });
    cli.account = Some(external.account_id_hex.clone());
    let resolved = daemon_account(&defaults, &cli)
        .expect("external signing accounts must be accepted by streaming subscriptions");
    assert_eq!(resolved.account_id_hex, external.account_id_hex);
}

#[test]
fn execute_request_deserializes_previous_message_send_wire_shape() {
    // A `wn` binary built before `--client-token` and `--text-stdin` sends a
    // `MessageCommand::Send` without those fields. A newer `wnd` must still
    // decode it cleanly.
    let cli = daemon_test_cli(crate::Command::Messages {
        command: crate::MessageCommand::Send {
            group_flag: Some("aa".repeat(16)),
            reply_to: None,
            client_token: None,
            text_stdin: false,
            stdin_text: None,
            args: vec!["hello".to_owned()],
        },
    });
    let mut value = serde_json::to_value(DaemonRequest::Execute {
        cli: Box::new(cli),
        import_nsec: None,
        import_bunker: None,
    })
    .expect("serialize execute request");
    let send_fields = value["Execute"]["cli"]["command"]["Messages"]["command"]["Send"]
        .as_object_mut()
        .expect("Send variant object");
    send_fields.remove("client_token");
    send_fields.remove("text_stdin");
    send_fields.remove("stdin_text");

    let decoded: DaemonRequest =
        serde_json::from_value(value).expect("previous client Send shape must deserialize");
    match decoded {
        DaemonRequest::Execute { cli, .. } => match cli.command {
            crate::Command::Messages {
                command:
                    crate::MessageCommand::Send {
                        client_token,
                        text_stdin,
                        stdin_text,
                        args,
                        ..
                    },
            } => {
                assert_eq!(client_token, None);
                assert!(!text_stdin);
                assert_eq!(stdin_text, None);
                assert_eq!(args, ["hello"]);
            }
            other => panic!("expected Messages::Send, got {other:?}"),
        },
        other => panic!("expected Execute, got {other:?}"),
    }
}

#[tokio::test]
async fn client_token_send_refuses_older_daemon_without_forwarding_execute() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("wnd.sock");
    let listener = UnixListener::bind(&socket).expect("bind mock old daemon");
    let saw_execute = Arc::new(AtomicBool::new(false));
    let saw_execute_server = Arc::clone(&saw_execute);
    let socket_for_status = socket.clone();
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut line = Vec::new();
            let mut reader = tokio::io::BufReader::new(&mut stream);
            if reader.read_until(b'\n', &mut line).await.unwrap_or(0) == 0 {
                break;
            }
            let request: serde_json::Value =
                serde_json::from_slice(&line).expect("valid daemon request json");
            if request.get("Execute").is_some() {
                saw_execute_server.store(true, Ordering::SeqCst);
                break;
            }
            assert_eq!(request, serde_json::json!("Status"));
            // Base daemon status shape: omits `client_token_send`.
            let old_status = serde_json::json!({
                "running": true,
                "starting": false,
                "socket": socket_for_status,
                "pid": 12345,
                "pid_file": null,
                "stale_pid": null,
                "started_at": null,
                "home": null,
                "log": null,
                "last_runtime_activity": null,
                "relay_health": null,
                "device_groups": false,
            });
            let output = CliOutput {
                code: 0,
                stdout: serde_json::to_string(&old_status).expect("old status json"),
                stderr: String::new(),
            };
            write_daemon_output(&mut stream, &output).await;
        }
    });

    let out = crate::run_from([
        "wn",
        "--json",
        "--home",
        dir.path().to_str().expect("utf8 path"),
        "--socket",
        socket.to_str().expect("utf8 path"),
        "messages",
        "send",
        "--group",
        &"aa".repeat(16),
        "--client-token",
        "tok-1",
        "hello",
    ])
    .await;
    server.abort();

    assert_ne!(out.code, 0);
    let json: serde_json::Value = serde_json::from_str(&out.stdout).expect("json error output");
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], "daemon_unsupported_client_token");
    assert!(
        !saw_execute.load(Ordering::SeqCst),
        "must refuse older daemon before forwarding Execute"
    );
}

#[tokio::test]
async fn daemon_relays_repair_preview_does_not_reconcile_stopped_worker_or_dial_relays() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use clap::Parser;
    use nostr::prelude::Keys;

    let home = tempfile::tempdir().expect("tempdir");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local tcp listener");
    let relay_url = format!("ws://{}", listener.local_addr().expect("listener addr"));
    let dial_count = Arc::new(AtomicUsize::new(0));
    let dial_counter = dial_count.clone();
    let listener_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            dial_counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    let (mut defaults, _gate) = gated_daemon(home.path());
    defaults.relay = relay_url.clone();

    let secret_store = crate::resolve_secret_store(defaults.secret_store).expect("secret store");
    let keychain_service = crate::resolve_keychain_service(defaults.keychain_service.clone());
    let account_home =
        crate::open_account_home(defaults.root.as_path(), secret_store, &keychain_service)
            .expect("open account home");
    let keys = Keys::generate();
    let account = account_home
        .import_nostr_account(&keys.secret_key().to_secret_hex())
        .expect("import account");

    let app = marmot_app::MarmotApp::with_relays_and_config(
        defaults.root.as_path(),
        vec![relay_url.clone()],
        marmot_app::MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_deployment(marmot_app::MarmotDeployment::neutral()),
    );
    let retired = format!(
        "wss://{}",
        marmot_app::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let mut lists = marmot_app::AccountRelayListStatus::empty();
    lists.inbox = marmot_app::AccountRelayListState {
        kind: 10_050,
        created_at: now.saturating_sub(60),
        relays: vec![
            relay_url.clone(),
            "wss://second-valid.example".to_owned(),
            retired.clone(),
        ],
        read_relays: Vec::new(),
        write_relays: Vec::new(),
        event_id: Some("11".repeat(32)),
        raw_tags: Some(vec![
            vec!["relay".to_owned(), relay_url.clone()],
            vec!["relay".to_owned(), "wss://second-valid.example".to_owned()],
            vec!["relay".to_owned(), retired],
        ]),
        content: Some(String::new()),
        raw_event_truncated: false,
    };
    lists.bootstrap_relays = vec![relay_url];
    lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &lists)
        .expect("seed relay lists");

    // Install an existing runtime whose eligible account worker is stopped
    // (never started / reconciled). Preview must dispatch directly against it
    // without reconciling workers or dialing any relay.
    let runtime = app.runtime();
    let workers = SharedDaemonWorkers::default();
    workers.lock().await.runtime.runtime = Some(HostedRuntime {
        account_home,
        app,
        runtime: runtime.clone(),
        relay_list_edits: Arc::default(),
    });
    let state = Arc::new(Mutex::new(DaemonState {
        pid: std::process::id(),
        started_at: 0,
        starting: false,
        last_runtime_activity: None,
    }));

    let cli = crate::Cli::try_parse_from([
        "wn",
        "--json",
        "--account",
        &account.label,
        "relays",
        "repair",
        "--scope",
        "inbox",
    ])
    .expect("parse relays repair preview cli");

    let output = handle_app_runtime_command_request(&cli, None, None, &defaults, state, &workers)
        .await
        .expect("hosted daemon dispatch should handle relays repair preview");
    assert_eq!(output.code, 0, "stderr: {}", output.stderr);
    let payload: serde_json::Value =
        serde_json::from_str(&output.stdout).expect("valid repair preview json");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["result"]["proposal"]["mode"], "applicable");
    assert!(
        payload["result"]["proposal"]["proposal_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "preview must emit a non-empty proposal_id"
    );

    // Give any accidental background task scheduling turns before asserting.
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "daemon relays repair preview must not dial relays"
    );
    // Confirm the stopped account worker was never reconciled/started:
    // `check_account_relays` fails without a running worker and dials nothing.
    let check_err = runtime
        .check_account_relays(&account.label)
        .await
        .expect_err("account worker must remain stopped after preview");
    assert!(
        matches!(
            check_err,
            marmot_app::AppError::Transport(cgka_traits::TransportAdapterError::AccountNotActive(
                _
            ))
        ),
        "expected AccountNotActive for stopped worker, got {check_err:?}"
    );
    assert_eq!(
        dial_count.load(Ordering::SeqCst),
        0,
        "relay dial count must remain zero"
    );

    runtime.shutdown().await;
    listener_task.abort();
}

/// The URL of `relay` behind an information page that lists NIP-77, as the one
/// of strfry does: only such a relay is asked again for what it said before.
async fn announce_comparisons(relay: String) -> String {
    use tokio::net::{TcpListener, TcpStream};

    let relay = relay
        .trim_start_matches("ws://")
        .trim_end_matches('/')
        .to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let relay = relay.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(client.read_u8().await?);
                }
                if String::from_utf8_lossy(&request).contains("application/nostr+json") {
                    let page = r#"{"supported_nips":[77]}"#;
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json";
                    let length = page.len();
                    let reply = format!(
                        "{head}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{page}"
                    );
                    client.write_all(reply.as_bytes()).await
                } else {
                    let mut relay = TcpStream::connect(relay).await?;
                    relay.write_all(&request).await?;
                    tokio::io::copy_bidirectional(&mut client, &mut relay)
                        .await
                        .map(drop)
                }
            });
        }
    });
    url
}

/// Under `wnd`, `sync` is work of the worker that already runs, so what it
/// finds reaches the daemon's subscribers. A second session for the account
/// would keep it to itself (mdk#4936).
#[tokio::test]
async fn daemon_sync_tells_subscribers_what_it_finds() {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};

    use marmot_app::{MarmotApp, MarmotAppConfig, MarmotAppEvent, MarmotDeployment};
    use nostr::prelude::{EventId, Filter, Kind};
    use nostr_sdk::local_relay::{LocalRelay, QueryPolicy, QueryPolicyResult};

    /// Finds no stored Welcome until it is opened.
    #[derive(Clone, Debug, Default)]
    struct WelcomeGate(Arc<AtomicBool>);

    impl QueryPolicy for WelcomeGate {
        fn admit_query<'a>(
            &'a self,
            query: &'a mut Filter,
            _addr: &'a std::net::SocketAddr,
        ) -> Pin<Box<dyn Future<Output = QueryPolicyResult> + Send + 'a>> {
            let asks_for_welcomes = query
                .kinds
                .as_ref()
                .is_some_and(|kinds| kinds.contains(&Kind::GiftWrap));
            if asks_for_welcomes && !self.0.load(Ordering::SeqCst) {
                query.ids = Some([EventId::from_byte_array([0; 32])].into());
            }
            Box::pin(async { QueryPolicyResult::Accept })
        }
    }

    let gate = WelcomeGate::default();
    let relay = LocalRelay::builder()
        .max_event_size(2 * 1024 * 1024)
        .query_policy(gate.clone())
        .build();
    relay.run().await.unwrap();
    let url = announce_comparisons(relay.url().await.to_string()).await;
    let config = MarmotAppConfig::white_noise()
        .with_deployment(MarmotDeployment::neutral())
        .with_allow_loopback_relay_endpoints(true);

    let home = tempfile::tempdir().unwrap();
    let (mut defaults, _start_gate) = gated_daemon(home.path());
    defaults.relay = url.clone();
    let account_home = defaults.account_home().unwrap();
    let bob = account_home.create_account("bob").unwrap().account_id_hex;
    let app = MarmotApp::with_prepared_root(
        &defaults.root,
        vec![url.clone()],
        account_home.clone(),
        config.clone(),
    )
    .unwrap();
    let mut client = app.client("bob").await.unwrap();
    client.publish_key_package().await.unwrap();
    drop(client);

    // The Welcome is on the relay, but Bob's worker starts without finding it.
    let alice_home = tempfile::tempdir().unwrap();
    marmot_account::AccountHome::open(alice_home.path())
        .create_account("alice")
        .unwrap();
    let alice = MarmotApp::with_relay_and_config(alice_home.path(), url, config);
    let created = alice.client("alice").await.unwrap();
    let group = { created }
        .create_group("found by sync", &[&bob])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let runtime = app.runtime();
    let mut events = runtime.subscribe();
    runtime.start().await.unwrap();
    marmot_app::worker_fences::worker_startup_finished(&runtime, "bob")
        .await
        .unwrap();
    let group_hex = hex::encode(group.as_slice());
    assert!(app.group("bob", &group_hex).unwrap().is_none());
    gate.0.store(true, Ordering::SeqCst);

    let workers = SharedDaemonWorkers::default();
    workers.lock().await.runtime = AppRuntimeHost {
        runtime: Some(HostedRuntime {
            account_home,
            app,
            runtime: runtime.clone(),
            relay_list_edits: Arc::default(),
        }),
        started: true,
        ..Default::default()
    };
    let (mut server, mut wn) = UnixStream::pair().unwrap();
    handle_execute_connection(
        Box::new(daemon_test_cli(crate::Command::Sync)),
        None,
        None,
        &mut server,
        &defaults,
        test_state(1, 0, false),
        &workers,
    )
    .await
    .unwrap();
    let mut reply = Vec::new();
    wn.read_to_end(&mut reply).await.unwrap();
    let reply: CliOutput = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply.code, 0, "{}{}", reply.stdout, reply.stderr);
    let body: serde_json::Value = serde_json::from_str(&reply.stdout).unwrap();
    assert_eq!(
        body["result"]["joined_groups"],
        serde_json::json!([group_hex])
    );

    let mut joined = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let MarmotAppEvent::GroupJoined { group_id, .. } = event {
            joined.push(group_id);
        }
    }
    assert_eq!(joined, [group]);

    runtime.shutdown().await;
    relay.shutdown();
}

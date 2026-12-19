#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
#![expect(
    deprecated,
    reason = "reads stored relay events with nostr-sdk's deprecated `fetch_events`"
)]
use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock, mpsc as std_mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cgka_traits::transport_adapter::TransportEndpoint;
use marmot_account::AccountHome;
use marmot_app::{
    AccountRelayListBootstrap, AccountRelayListStatus, MarmotApp, UserProfileMetadata,
};
use nostr::nips::nip19::ToBech32;
use nostr_sdk::local_relay::LocalRelay;
use nostr_sdk::local_relay::{LocalRelayBuilder, WritePolicy, WritePolicyResult};
use serde_json::Value;

const POLL_TIMEOUT: Duration = Duration::from_secs(8);
const POLL_INTERVAL: Duration = Duration::from_millis(250);

struct TestRelay {
    _runtime: tokio::runtime::Runtime,
    _relay: LocalRelay,
    url: String,
}

/// The filter limit every test relay enforces and publishes on its
/// information page, as White Noise's relays do.
const RELAY_FILTER_LIMIT: usize = 500;

#[derive(Default)]
struct RecordingKind5State {
    rejected_targets: BTreeSet<String>,
    attempts: Vec<(String, String, bool)>,
}

#[derive(Clone)]
struct RecordingKind5WritePolicy {
    relay: &'static str,
    state: Arc<Mutex<RecordingKind5State>>,
}

impl RecordingKind5WritePolicy {
    fn pair() -> (Self, Self) {
        let state = Arc::new(Mutex::new(RecordingKind5State::default()));
        (
            Self {
                relay: "current",
                state: state.clone(),
            },
            Self {
                relay: "lagging",
                state,
            },
        )
    }

    fn reject_target(&self, event_id: &str) {
        self.state
            .lock()
            .expect("kind5 policy")
            .rejected_targets
            .insert(event_id.to_owned());
    }

    fn attempt_count(&self) -> usize {
        self.state.lock().expect("kind5 policy").attempts.len()
    }

    fn attempts_since(&self, baseline_len: usize) -> Vec<(String, String, bool)> {
        self.state
            .lock()
            .expect("kind5 policy")
            .attempts
            .iter()
            .skip(baseline_len)
            .cloned()
            .collect()
    }
}

impl fmt::Debug for RecordingKind5WritePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordingKind5WritePolicy")
            .field("relay", &self.relay)
            .finish()
    }
}

impl WritePolicy for RecordingKind5WritePolicy {
    fn admit_event<'a>(
        &'a self,
        event: &'a nostr::prelude::Event,
        _addr: &'a std::net::SocketAddr,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = WritePolicyResult> + Send + 'a>> {
        Box::pin(async move {
            if event.kind.as_u16() != 5 {
                return WritePolicyResult::Accept;
            }
            let targets = kind5_event_targets(event);
            let mut state = self.state.lock().expect("kind5 policy");
            // A single ACK can finish publication. Only the current relay may
            // accept deletions, so a lagging ACK cannot win that race.
            let reject = self.relay == "lagging"
                || targets
                    .iter()
                    .any(|target| state.rejected_targets.contains(target));
            for target in targets {
                state
                    .attempts
                    .push((self.relay.to_owned(), target, !reject));
            }
            if reject {
                WritePolicyResult::reject(
                    nostr::prelude::MachineReadablePrefix::Blocked,
                    "kind-5 target rejected",
                )
            } else {
                WritePolicyResult::Accept
            }
        })
    }
}

fn kind5_event_targets(event: &nostr::prelude::Event) -> Vec<String> {
    event
        .tags
        .iter()
        .map(|tag| tag.as_slice())
        .filter_map(|tag| {
            (tag.first().map(String::as_str) == Some("e"))
                .then(|| tag.get(1).cloned())
                .flatten()
        })
        .collect()
}

impl TestRelay {
    fn new() -> Self {
        Self::from_local_builder(LocalRelay::builder())
    }

    fn with_write_policy(policy: impl WritePolicy + 'static) -> Self {
        Self::from_local_builder(LocalRelay::builder().write_policy(policy))
    }

    fn from_local_builder(builder: LocalRelayBuilder) -> Self {
        let runtime = tokio::runtime::Runtime::new().expect("test relay runtime");
        let relay = builder
            .max_filter_limit(RELAY_FILTER_LIMIT)
            .max_event_size(2 * 1024 * 1024)
            .build();
        runtime.block_on(relay.run()).expect("start local relay");
        let url = publish_relay_information(&runtime, &runtime.block_on(relay.url()).to_string());
        Self {
            _runtime: runtime,
            _relay: relay,
            url,
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn event_count(&self, kind: u16) -> usize {
        self.fetch_events(nostr::prelude::Filter::new().kind(nostr::prelude::Kind::Custom(kind)))
            .len()
    }

    fn fetch_events(&self, filter: nostr::prelude::Filter) -> Vec<nostr::prelude::Event> {
        self._runtime.block_on(async {
            let client = nostr_sdk::prelude::Client::default();
            client.add_relay(&self.url).await.expect("add mock relay");
            client.connect().await;
            client
                .fetch_events(filter)
                .timeout(Duration::from_secs(2))
                .await
                .expect("query mock relay")
                .into_iter()
                .collect()
        })
    }

    fn key_package_events(&self, author_hex: &str) -> Vec<nostr::prelude::Event> {
        let author = nostr::prelude::PublicKey::from_hex(author_hex).expect("account pubkey");
        self.fetch_events(
            nostr::prelude::Filter::new()
                .kind(nostr::prelude::Kind::Custom(30_443))
                .author(author),
        )
    }

    fn send_event(&self, event: &nostr::prelude::Event) {
        self._runtime.block_on(async {
            let client = nostr_sdk::prelude::Client::default();
            client.add_relay(&self.url).await.expect("add mock relay");
            client.connect().await;
            client
                .send_event(event)
                .to([&self.url])
                .await
                .expect("republish event to mock relay");
        });
    }

    fn kind5_targets(&self) -> Vec<String> {
        self.fetch_events(nostr::prelude::Filter::new().kind(nostr::prelude::Kind::EventDeletion))
            .into_iter()
            .flat_map(|event| kind5_event_targets(&event))
            .collect()
    }
}

/// Serve a relay information page (NIP-11) in front of the relay at
/// `upstream`, as deployed relays do, and return the front's URL: the page
/// publishes [`RELAY_FILTER_LIMIT`], which the relay enforces, and claims no
/// NIPs. The account's recovery runner proves history against the caps a
/// relay publishes; a relay whose caps it cannot read never lets a group's
/// held live input past a second it cannot prove.
fn publish_relay_information(runtime: &tokio::runtime::Runtime, upstream: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let upstream = upstream
        .trim_start_matches("ws://")
        .trim_end_matches('/')
        .to_owned();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .expect("bind relay information front");
    let url = format!(
        "ws://{}",
        listener
            .local_addr()
            .expect("relay information front address")
    );
    runtime.spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let mut header = Vec::new();
                while !header.windows(4).any(|end| end == b"\r\n\r\n") {
                    let mut bytes = [0; 1024];
                    match client.read(&mut bytes).await {
                        Ok(read) if read > 0 && header.len() + read <= 8192 => {
                            header.extend_from_slice(&bytes[..read]);
                        }
                        _ => return,
                    }
                }
                let information = String::from_utf8_lossy(&header).lines().any(|line| {
                    line.split_once(':').is_some_and(|(name, value)| {
                        name.eq_ignore_ascii_case("accept")
                            && value.contains("application/nostr+json")
                    })
                });
                if information {
                    let body = format!(
                        r#"{{"supported_nips":[],"limitation":{{"max_limit":{RELAY_FILTER_LIMIT}}}}}"#
                    );
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = client.write_all(reply.as_bytes()).await;
                } else if let Ok(mut server) = tokio::net::TcpStream::connect(&upstream).await
                    && server.write_all(&header).await.is_ok()
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                }
            });
        }
    });
    url
}

struct TestBlossom {
    url: String,
    blobs: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    shutdown: Option<std_mpsc::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl TestBlossom {
    fn new() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind blossom");
        listener
            .set_nonblocking(true)
            .expect("nonblocking blossom listener");
        let addr = listener.local_addr().expect("blossom addr");
        let url = format!("http://{addr}");
        let blobs = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
        let server_blobs = blobs.clone();
        let server_url = url.clone();
        let (shutdown_tx, shutdown_rx) = std_mpsc::channel();
        let handle = std::thread::spawn(move || {
            loop {
                if shutdown_rx.try_recv().is_ok() {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        stream
                            .set_nonblocking(false)
                            .expect("blocking blossom stream");
                        handle_blossom_connection(stream, &server_url, &server_blobs)
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            blobs,
            shutdown: Some(shutdown_tx),
            handle: Some(handle),
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn blob(&self, hash_hex: &str) -> Option<Vec<u8>> {
        self.blobs
            .lock()
            .expect("blossom blobs")
            .get(hash_hex)
            .cloned()
    }
}

impl Drop for TestBlossom {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_blossom_connection(
    mut stream: TcpStream,
    server_url: &str,
    blobs: &Arc<Mutex<HashMap<String, Vec<u8>>>>,
) {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut buffer).expect("read blossom request");
        if read == 0 {
            return;
        }
        request.extend_from_slice(&buffer[..read]);
        if let Some(offset) = request.windows(4).position(|window| window == b"\r\n\r\n") {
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
            "content-length" => content_length = value.trim().parse().unwrap_or_default(),
            "x-sha-256" => x_sha256 = Some(value.trim().to_owned()),
            "authorization" => authorization = Some(value.trim().to_owned()),
            _ => {}
        }
    }
    while request.len() < header_end + content_length {
        let read = stream.read(&mut buffer).expect("read blossom body");
        if read == 0 {
            return;
        }
        request.extend_from_slice(&buffer[..read]);
    }
    let body = request[header_end..header_end + content_length].to_vec();
    match (method.as_str(), path.as_str()) {
        ("PUT", "/upload") => {
            assert!(
                authorization
                    .as_deref()
                    .is_some_and(|value| value.starts_with("Nostr "))
            );
            let encrypted_hash = x_sha256.expect("upload should include X-SHA-256");
            blobs
                .lock()
                .expect("blossom blobs")
                .insert(encrypted_hash.clone(), body.clone());
            let descriptor = serde_json::json!({
                "url": format!("{server_url}/{encrypted_hash}.bin"),
                "sha256": encrypted_hash,
                "size": body.len(),
                "type": "application/octet-stream",
                "uploaded": 1_u64,
            })
            .to_string();
            write_blossom_response(&mut stream, 201, "application/json", descriptor.as_bytes());
        }
        ("GET", blob_path) => {
            let hash = blob_path
                .trim_start_matches('/')
                .split_once('.')
                .map(|(hash, _)| hash)
                .unwrap_or_else(|| blob_path.trim_start_matches('/'));
            let blob = blobs.lock().expect("blossom blobs").get(hash).cloned();
            if let Some(blob) = blob {
                write_blossom_response(&mut stream, 200, "application/octet-stream", &blob);
            } else {
                write_blossom_response(&mut stream, 404, "text/plain", b"not found");
            }
        }
        _ => write_blossom_response(&mut stream, 404, "text/plain", b"not found"),
    }
}

fn write_blossom_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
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
    stream
        .write_all(head.as_bytes())
        .expect("write response head");
    stream.write_all(body).expect("write response body");
}

fn test_relay_url() -> &'static str {
    static RELAY: OnceLock<TestRelay> = OnceLock::new();
    RELAY.get_or_init(TestRelay::new).url()
}

fn two_default_relays() -> (TestRelay, TestRelay, String) {
    let first = TestRelay::new();
    let second = TestRelay::new();
    let relays = format!("{},{}", first.url(), second.url());
    (first, second, relays)
}

fn relay_pair_json(first: &TestRelay, second: &TestRelay) -> Value {
    serde_json::json!([first.url(), second.url()])
}

/// A `wn` or `wnd` process with device groups at their default (on) unless the
/// test turns them off: it never inherits `WN_DEVICE_GROUPS` from the
/// developer's shell.
fn cli_binary(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env_remove("WN_DEVICE_GROUPS");
    command
}

fn wn(home: &std::path::Path) -> Command {
    let mut command = wn_plain(home);
    command.arg("--json");
    command
}

fn wn_plain(home: &std::path::Path) -> Command {
    let mut command = cli_binary(env!("CARGO_BIN_EXE_wn"));
    command.arg("--home").arg(home);
    command.env("WN_SECRET_STORE", "file");
    command.env("WN_RELAY", test_relay_url());
    // CLI tests exercise encrypted media against a loopback Blossom server,
    // which is the dev/test scenario the loopback-HTTP gate is for.
    command.env("WN_ALLOW_LOOPBACK_BLOB_ENDPOINTS", "1");
    // CLI tests connect to an in-process test relay at loopback, which is the
    // dev/test scenario the loopback-relay gate is for.
    command.env("WN_ALLOW_LOOPBACK_RELAYS", "1");
    // Feature-gated instant settlement for the explicit test build only.
    if cfg!(feature = "test-policy-overrides") {
        command.env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0");
    }
    command
}

fn run_plain(home: &std::path::Path, args: &[&str]) -> String {
    let output = wn_plain(home)
        .args(args)
        .output()
        .expect("wn command should start");
    assert!(
        output.status.success(),
        "wn failed\nargs={args:?}\n{}",
        command_output_summary(&output)
    );
    String::from_utf8(output.stdout).expect("plain stdout should be UTF-8")
}

fn wn_without_relay(home: &std::path::Path) -> Command {
    let mut command = wn(home);
    command.env_remove("WN_RELAY");
    command
}

fn wn_with_relay(home: &std::path::Path, relay: &str) -> Command {
    let mut command = wn(home);
    command.arg("--relay").arg(relay);
    command
}

fn command_output_summary(output: &Output) -> String {
    format!(
        "status={}\nstdout_len={}\nstderr_len={}\nstdout={}\nstderr={}",
        output.status,
        output.stdout.len(),
        output.stderr.len(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn json_value_summary(label: &str, value: &Value) -> String {
    format!("{label}_json_len={}", value.to_string().len())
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

fn run_json(home: &std::path::Path, args: &[&str]) -> Value {
    try_run_json(home, args).unwrap_or_else(|failure| panic!("wn failed\n{failure}"))
}

fn run_json_with_stdin(home: &std::path::Path, args: &[&str], stdin: &str) -> Value {
    run_json_with_stdin_command(wn(home), args, stdin)
}

fn run_json_with_stdin_without_relay(home: &std::path::Path, args: &[&str], stdin: &str) -> Value {
    run_json_with_stdin_command(wn_without_relay(home), args, stdin)
}

fn run_json_with_stdin_command(mut command: Command, args: &[&str], stdin: &str) -> Value {
    let mut child = command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("wn command should start");
    child
        .stdin
        .take()
        .expect("stdin should be piped")
        .write_all(stdin.as_bytes())
        .expect("stdin should accept nsec input");
    let output = child.wait_with_output().expect("wn command should finish");
    assert!(
        output.status.success(),
        "wn failed\nargs={args:?}\n{}",
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["ok"], true);
    value["result"].clone()
}

fn run_json_without_relay(home: &std::path::Path, args: &[&str]) -> Value {
    try_run_json_without_relay(home, args).unwrap_or_else(|failure| panic!("wn failed\n{failure}"))
}

fn try_run_json(home: &std::path::Path, args: &[&str]) -> Result<Value, String> {
    let output = wn(home)
        .args(args)
        .output()
        .expect("wn command should start");
    if !output.status.success() {
        return Err(format!(
            "wn failed\nargs={args:?}\n{}",
            command_output_summary(&output)
        ));
    }
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    if value["ok"] != true {
        return Err(format!("unexpected json response: {value}"));
    }
    Ok(value["result"].clone())
}

fn try_run_json_without_relay(home: &std::path::Path, args: &[&str]) -> Result<Value, String> {
    let output = wn_without_relay(home)
        .args(args)
        .output()
        .expect("wn command should start");
    if !output.status.success() {
        return Err(format!(
            "wn failed\nargs={args:?}\n{}",
            command_output_summary(&output)
        ));
    }
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    if value["ok"] != true {
        return Err(format!("unexpected json response: {value}"));
    }
    Ok(value["result"].clone())
}

/// Run `wn --json` with the process working directory set to `dir`, for
/// commands whose relative file arguments must resolve against the caller.
fn run_json_in_dir(home: &std::path::Path, dir: &std::path::Path, args: &[&str]) -> Value {
    let output = wn(home)
        .current_dir(dir)
        .args(args)
        .output()
        .expect("wn command should start");
    assert!(
        output.status.success(),
        "wn failed\ndir={}\nargs={args:?}\n{}",
        dir.display(),
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["ok"], true);
    value["result"].clone()
}

fn run_json_with_relay(home: &std::path::Path, relay: &str, args: &[&str]) -> Value {
    let output = wn_with_relay(home, relay)
        .args(args)
        .output()
        .expect("wn command should start");
    assert!(
        output.status.success(),
        "wn failed\nrelay=<REDACTED_RELAY>\nargs={args:?}\n{}",
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["ok"], true);
    value["result"].clone()
}

/// Wait until the daemon's worker for `account` has finished startup.
///
/// The daemon's surface for `marmot_app::worker_fences::worker_startup_finished`
/// and the same call: a hosted read every startup phase defers until startup
/// ends, today the pending Welcome deliveries. A read answered from the
/// published read state answers at once and fences nothing (mdk#3273), and
/// `wn sync` restarts the worker. Change this with that helper.
fn wait_for_daemon_worker_startup(home: &std::path::Path, socket: &str, account: &str) {
    let pending = run_json(
        home,
        &[
            "--socket",
            socket,
            "--account",
            account,
            "groups",
            "pending-welcomes",
        ],
    );
    assert!(pending["pending_welcome_deliveries"].is_array());
}

fn run_json_error(home: &std::path::Path, args: &[&str]) -> Value {
    let output = wn(home)
        .args(args)
        .output()
        .expect("wn command should start");
    assert!(
        !output.status.success(),
        "wn unexpectedly succeeded\nargs={args:?}\n{}",
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["ok"], false);
    value["error"].clone()
}

fn run_json_error_with_relay(home: &std::path::Path, relay: &str, args: &[&str]) -> Value {
    let output = wn_with_relay(home, relay)
        .args(args)
        .output()
        .expect("wn command should start");
    assert!(
        !output.status.success(),
        "wn unexpectedly succeeded\nrelay=<REDACTED_RELAY>\nargs={args:?}\n{}",
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["ok"], false);
    value["error"].clone()
}

fn run_json_error_with_stdin(home: &std::path::Path, args: &[&str], stdin: &str) -> Value {
    let mut child = wn(home)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("wn command should start");
    child
        .stdin
        .take()
        .expect("stdin should be piped")
        .write_all(stdin.as_bytes())
        .expect("stdin should accept nsec input");
    let output = child.wait_with_output().expect("wn command should finish");
    assert!(
        !output.status.success(),
        "wn unexpectedly succeeded\nargs={args:?}\n{}",
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["ok"], false);
    value["error"].clone()
}

fn run_json_with_env(home: &std::path::Path, args: &[&str], envs: &[(&str, &str)]) -> Value {
    let mut command = wn(home);
    command.args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command.output().expect("wn command should start");
    assert!(
        output.status.success(),
        "wn failed\nargs={args:?}\n{}",
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["ok"], true);
    value["result"].clone()
}

#[test]
fn whitenoise_command_surface_names_are_present() {
    let wn_help = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--help")
        .output()
        .expect("wn help should run");
    assert!(
        wn_help.status.success(),
        "{}",
        command_output_summary(&wn_help)
    );
    let wn_help = format!(
        "{}{}",
        String::from_utf8_lossy(&wn_help.stdout),
        String::from_utf8_lossy(&wn_help.stderr)
    );
    for (command, description) in [
        ("daemon", "Start, stop, and inspect"),
        ("debug", "Inspect local runtime diagnostics"),
        ("create-identity", "Create a new local signing identity"),
        ("login", "Import an nsec from stdin"),
        ("logout", "Log out and remove a local account"),
        ("whoami", "Show current account identities"),
        ("export-nsec", "Exporting private keys is disabled"),
        ("accounts", "Manage local account identities"),
        ("chats", "List chats and subscribe"),
        ("groups", "Create groups and manage membership"),
        ("media", "List media references"),
        ("messages", "Send, list, search"),
        ("follows", "Manage the local account follow list"),
        ("profile", "Show or publish"),
        ("relays", "Inspect and update account relay lists"),
        ("settings", "Read and update local CLI preferences"),
        ("users", "Look up known Nostr users"),
        ("notifications", "Subscribe to local notification updates"),
        ("keys", "Inspect and repair MLS KeyPackage"),
        ("sync", "Process relay events for the selected account"),
        ("reset", "Delete all local White Noise CLI data"),
    ] {
        assert!(wn_help.contains(command), "wn --help missing {command}");
        assert!(
            wn_help.contains(description),
            "wn --help missing description for {command}: {description}"
        );
    }
    assert!(
        !wn_help.contains("--relay"),
        "wn --help should not expose a global relay flag"
    );
    let login_help = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .args(["login", "--help"])
        .output()
        .expect("wn login help should run");
    assert!(
        login_help.status.success(),
        "{}",
        command_output_summary(&login_help)
    );
    let login_help = format!(
        "{}{}",
        String::from_utf8_lossy(&login_help.stdout),
        String::from_utf8_lossy(&login_help.stderr)
    );
    assert!(
        login_help.contains("--relay"),
        "wn login --help should expose the command-local relay override"
    );
    assert!(
        login_help.contains("--nsec-stdin"),
        "wn login --help should expose stdin-based nsec import"
    );

    let wnd_help = cli_binary(env!("CARGO_BIN_EXE_wnd"))
        .arg("--help")
        .output()
        .expect("wnd help should run");
    assert!(
        wnd_help.status.success(),
        "{}",
        command_output_summary(&wnd_help)
    );
    let wnd_help = format!(
        "{}{}",
        String::from_utf8_lossy(&wnd_help.stdout),
        String::from_utf8_lossy(&wnd_help.stderr)
    );
    for flag in [
        "--data-dir",
        "--logs-dir",
        "--discovery-relays",
        "--default-account-relays",
    ] {
        assert!(wnd_help.contains(flag), "wnd --help missing {flag}");
    }
    assert!(
        !wnd_help.contains("--relay"),
        "wnd --help should match wnd-style relay defaults instead of singular --relay"
    );

    let daemon_help = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .args(["daemon", "--help"])
        .output()
        .expect("wn daemon help should run");
    assert!(
        daemon_help.status.success(),
        "{}",
        command_output_summary(&daemon_help)
    );
    let daemon_help = format!(
        "{}{}",
        String::from_utf8_lossy(&daemon_help.stdout),
        String::from_utf8_lossy(&daemon_help.stderr)
    );
    assert!(
        !daemon_help.contains("sync-now"),
        "daemon sync-now should not be a user-facing command"
    );

    let daemon_start_help = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .args(["daemon", "start", "--help"])
        .output()
        .expect("wn daemon start help should run");
    assert!(
        daemon_start_help.status.success(),
        "{}",
        command_output_summary(&daemon_start_help)
    );
    let daemon_start_help = format!(
        "{}{}",
        String::from_utf8_lossy(&daemon_start_help.stdout),
        String::from_utf8_lossy(&daemon_start_help.stderr)
    );
    for flag in [
        "--data-dir",
        "--discovery-relays",
        "--default-account-relays",
        "--logs-dir",
    ] {
        assert!(
            daemon_start_help.contains(flag),
            "wn daemon start --help missing {flag}"
        );
    }

    let messages_list_help = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .args(["messages", "list", "--help"])
        .output()
        .expect("messages list help should run");
    assert!(
        messages_list_help.status.success(),
        "{}",
        command_output_summary(&messages_list_help)
    );
    let messages_list_help = format!(
        "{}{}",
        String::from_utf8_lossy(&messages_list_help.stdout),
        String::from_utf8_lossy(&messages_list_help.stderr)
    );
    for flag in [
        "--before",
        "--before-message-id",
        "--after",
        "--after-message-id",
    ] {
        assert!(
            messages_list_help.contains(flag),
            "wn messages list --help missing {flag}"
        );
    }

    let keys_help = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .args(["keys", "--help"])
        .output()
        .expect("keys help should run");
    assert!(
        keys_help.status.success(),
        "{}",
        command_output_summary(&keys_help)
    );
    let keys_help = format!(
        "{}{}",
        String::from_utf8_lossy(&keys_help.stdout),
        String::from_utf8_lossy(&keys_help.stderr)
    );
    for expected in [
        "Publish or retry the durable stable-slot KeyPackage replacement",
        "Force mint and publish a fresh replacement KeyPackage",
        "Publish a Nostr deletion for one KeyPackage event",
        "Publish Nostr deletions for all relay-published KeyPackage events",
        "Check whether a user has relay lists",
        "Fetch and cache another user's KeyPackage",
    ] {
        assert!(
            keys_help.contains(expected),
            "wn keys --help missing {expected}"
        );
    }

    let groups_help = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .args(["groups", "--help"])
        .output()
        .expect("groups help should run");
    assert!(
        groups_help.status.success(),
        "{}",
        command_output_summary(&groups_help)
    );
    let groups_help = format!(
        "{}{}",
        String::from_utf8_lossy(&groups_help.stdout),
        String::from_utf8_lossy(&groups_help.stderr)
    );
    for expected in ["invites", "accept", "decline"] {
        assert!(
            groups_help.contains(expected),
            "wn groups --help should expose invite command {expected}"
        );
    }
    for expected in [
        "update",
        "retention",
        "enable-disbanding",
        "disband",
        "disband-status",
        "acknowledge-disband-failure",
        "management",
        "recovery-status",
        "confirm-rejoin",
        "decline-rejoin",
        "quarantined",
        "retry-hydrate",
        "delete-local",
        "set-image",
        "clear-image",
        "download-image",
        "pending-welcomes",
        "redeliver-welcome",
    ] {
        assert!(
            groups_help.contains(expected),
            "wn groups --help should expose runtime parity command {expected}"
        );
    }

    let messages_help = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .args(["messages", "--help"])
        .output()
        .expect("messages help should run");
    assert!(
        messages_help.status.success(),
        "{}",
        command_output_summary(&messages_help)
    );
    let messages_help = format!(
        "{}{}",
        String::from_utf8_lossy(&messages_help.stdout),
        String::from_utf8_lossy(&messages_help.stderr)
    );
    for (command, description) in [
        ("edit", "Edit one of your own messages"),
        ("delete", "Publish an authenticated delete tombstone"),
        ("retry", "Retry pending group convergence"),
        (
            "sweep-expired",
            "Run the disappearing-message retention sweep",
        ),
    ] {
        assert!(
            messages_help.contains(command),
            "wn messages --help should expose {command}"
        );
        assert!(
            messages_help.contains(description),
            "wn messages --help should describe {command} as: {description}"
        );
    }

    let chats_help = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .args(["chats", "--help"])
        .output()
        .expect("chats help should run");
    assert!(
        chats_help.status.success(),
        "{}",
        command_output_summary(&chats_help)
    );
    let chats_help = format!(
        "{}{}",
        String::from_utf8_lossy(&chats_help.stdout),
        String::from_utf8_lossy(&chats_help.stderr)
    );
    for expected in ["mute", "unmute"] {
        assert!(
            chats_help.contains(expected),
            "wn chats --help should expose notification command {expected}"
        );
    }

    let media_help = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .args(["media", "--help"])
        .output()
        .expect("media help should run");
    assert!(
        media_help.status.success(),
        "{}",
        command_output_summary(&media_help)
    );
    let media_help = format!(
        "{}{}",
        String::from_utf8_lossy(&media_help.stdout),
        String::from_utf8_lossy(&media_help.stderr)
    );
    for command in ["upload", "download", "list", "send", "set-endpoints"] {
        assert!(
            media_help.contains(command),
            "media help should expose real {command}"
        );
    }
}

fn create_account(home: &std::path::Path) -> String {
    run_json(home, &["account", "create"])["account_id"]
        .as_str()
        .expect("account id")
        .to_owned()
}

/// The account's `0x0001` KeyPackage slot, from `keys maintenance-status`:
/// the lifecycle `keys publish` and `keys rotate` report on. A device on the
/// shipped post-quantum default also keeps a `0x0020` KeyPackage in a slot
/// of its own (#3973).
fn primary_key_package_slot(maintenance_status: &Value) -> String {
    maintenance_status["key_package_maintenance"]["stable_slot_id"]
        .as_str()
        .expect("primary key package slot")
        .to_owned()
}

/// The relay-visible current `keys list` row in `slot`.
fn current_relay_row(listed: &Value, slot: &str) -> Value {
    let rows = listed["keys"]
        .as_array()
        .expect("keys array")
        .iter()
        .filter(|key| key["relay"] == true && key["key_package_id"] == slot)
        .collect::<Vec<_>>();
    assert_eq!(
        rows.len(),
        1,
        "one current relay row in slot {slot}: {listed}"
    );
    rows[0].clone()
}

fn create_account_with_relays(
    home: &std::path::Path,
    default_relays: &str,
    bootstrap_relays: &str,
) -> Value {
    run_json(
        home,
        &[
            "account",
            "create",
            "--default-relays",
            default_relays,
            "--bootstrap-relays",
            bootstrap_relays,
        ],
    )
}

fn generated_nsec() -> String {
    nostr::prelude::Keys::generate()
        .secret_key()
        .to_bech32()
        .expect("nsec")
}

fn create_local_account_id(home: &std::path::Path) -> String {
    AccountHome::open(home)
        .create_nostr_account()
        .expect("create local account")
        .account_id_hex
}

fn import_nsec_account_with_relays(home: &std::path::Path, nsec: &str, relay: &str) -> String {
    let imported = run_json_with_stdin_without_relay(
        home,
        &[
            "account",
            "create",
            "--nsec-stdin",
            "--default-relays",
            relay,
            "--bootstrap-relays",
            relay,
            "--publish-missing-relay-lists",
        ],
        &format!("{nsec}\n"),
    );
    imported["account_id"]
        .as_str()
        .expect("imported account id")
        .to_owned()
}

// Replaceable events with equal timestamps compete by ID. Separate the two
// CLI processes at the wall-clock boundary so the second edit is newer.
fn next_event_second() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    std::thread::sleep(
        Duration::from_secs(1) - Duration::from_nanos(u64::from(now.subsec_nanos())),
    );
}

fn publish_follow_list(home: &std::path::Path, account_id: &str, relay: &str, follows: &[&str]) {
    let account_home = AccountHome::open(home);
    let account = account_home.account(account_id).expect("account");
    let app = MarmotApp::with_relay(home, relay.to_owned());
    let endpoint = TransportEndpoint(relay.to_owned());
    let runtime = tokio::runtime::Runtime::new().expect("test runtime");
    runtime
        .block_on(app.publish_account_follow_list(
            &account.label,
            follows,
            AccountRelayListBootstrap::new(vec![endpoint.clone()], vec![endpoint]),
        ))
        .expect("publish follow list");
}

fn fetch_remote_follow_list(home: &std::path::Path, account_id: &str, relay: &str) -> Vec<String> {
    let app = MarmotApp::with_relay(home, relay.to_owned());
    let runtime = tokio::runtime::Runtime::new().expect("test runtime");
    runtime
        .block_on(
            app.directory()
                .fetch_current_follow_list_event_for_account_id(
                    account_id,
                    vec![TransportEndpoint(relay.to_owned())],
                ),
        )
        .expect("fetch follow list")
        .expect("current follow list")
        .follow_list
        .follows
}

fn fetch_remote_relay_status(
    home: &std::path::Path,
    account_id: &str,
    relay: &str,
    relay_type: &str,
) -> AccountRelayListStatus {
    let app = MarmotApp::with_relay(home, relay.to_owned());
    let runtime = tokio::runtime::Runtime::new().expect("test runtime");
    runtime
        .block_on(
            app.directory()
                .fetch_current_account_relay_list_status_for_account_id(
                    account_id,
                    vec![TransportEndpoint(relay.to_owned())],
                    Some(relay_type),
                ),
        )
        .expect("fetch relay status")
        .expect("current relay status")
}

fn fetch_remote_profile(
    home: &std::path::Path,
    account_id: &str,
    relay: &str,
) -> UserProfileMetadata {
    let app = MarmotApp::with_relay(home, relay.to_owned());
    let runtime = tokio::runtime::Runtime::new().expect("test runtime");
    runtime
        .block_on(app.directory().fetch_current_user_profile_for_account_id(
            account_id,
            vec![TransportEndpoint(relay.to_owned())],
        ))
        .expect("fetch profile")
        .expect("current profile")
}

fn assert_string_list(mut actual: Vec<String>, expected: &[&str]) {
    let mut expected = expected
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
}

fn follow_account_ids(value: &Value) -> Vec<String> {
    let mut follows = value["follows"]
        .as_array()
        .expect("follows array")
        .iter()
        .filter_map(|follow| follow["account_id"].as_str().map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    follows.sort();
    follows
}

fn assert_follow_account_ids(value: &Value, expected: &[&str]) {
    let mut expected = expected
        .iter()
        .map(|account_id| (*account_id).to_owned())
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(follow_account_ids(value), expected);
}

fn relay_urls(value: &Value) -> Vec<String> {
    let mut relays = value["relays"]
        .as_array()
        .expect("relays array")
        .iter()
        .filter_map(|relay| relay.as_str().map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    relays.sort();
    relays
}

fn assert_relay_urls(value: &Value, expected: &[&str]) {
    let mut expected = expected
        .iter()
        .map(|relay| (*relay).to_owned())
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(relay_urls(value), expected);
}

fn member_accounts(value: &Value) -> Vec<String> {
    let mut accounts = value["members"]
        .as_array()
        .expect("members array")
        .iter()
        .filter_map(|member| member["member_id"].as_str().map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    accounts.sort();
    accounts
}

fn admin_accounts(value: &Value) -> Vec<String> {
    let mut accounts = value["admins"]
        .as_array()
        .expect("admins array")
        .iter()
        .filter_map(|admin| admin["admin_id"].as_str().map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    accounts.sort();
    accounts
}

fn sorted_accounts<const N: usize>(accounts: [&str; N]) -> Vec<String> {
    let mut accounts = accounts
        .into_iter()
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    accounts.sort();
    accounts
}

fn message_plaintexts(value: &Value) -> Vec<String> {
    value["messages"]
        .as_array()
        .expect("messages array")
        .iter()
        .map(|message| {
            message["plaintext"]
                .as_str()
                .expect("message plaintext")
                .to_owned()
        })
        .collect()
}

fn assert_message_plaintexts(value: &Value, expected: &[&str]) {
    let actual = message_plaintexts(value);
    for expected in expected {
        assert!(
            actual.iter().any(|plaintext| plaintext == expected),
            "expected message {expected:?} in {actual:?}"
        );
    }
}

fn assert_no_message_plaintext(value: &Value, unexpected: &str) {
    let actual = message_plaintexts(value);
    assert!(
        actual.iter().all(|plaintext| plaintext != unexpected),
        "did not expect message {unexpected:?} in {actual:?}"
    );
}

fn run_json_until_child_exits(
    home: &std::path::Path,
    mut child: KillOnDrop,
    timeout: Duration,
    mut run_command: impl FnMut(&std::path::Path) -> Result<Value, String>,
) -> (Value, Output) {
    let deadline = Instant::now() + timeout;
    let mut last_error = None;
    let mut command_value = None;
    while Instant::now() < deadline {
        if command_value.is_none() {
            match run_command(home) {
                Ok(value) => command_value = Some(value),
                Err(error) => last_error = Some(error),
            }
        }
        if let Some(value) = command_value.take() {
            if child.child().try_wait().expect("child status").is_some() {
                return (value, child.output());
            }
            command_value = Some(value);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.child().kill();
    let output = child.output();
    panic!(
        "child did not finish after retried command\n{}\nlast_command_error={}",
        command_output_summary(&output),
        last_error.as_deref().unwrap_or("<none>")
    );
}

#[test]
fn run_json_until_child_exits_does_not_repeat_successful_command() {
    let home = tempfile::tempdir().expect("tempdir");
    let child = KillOnDrop::spawn(
        Command::new("sh")
            .args(["-c", "sleep 0.2"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    let calls = std::cell::Cell::new(0);

    let (value, output) =
        run_json_until_child_exits(home.path(), child, Duration::from_secs(2), |_| {
            let next = calls.get() + 1;
            calls.set(next);
            assert_eq!(next, 1, "successful command must not be repeated");
            Ok(serde_json::json!({ "sent": true }))
        });

    assert_eq!(calls.get(), 1);
    assert!(output.status.success());
    assert_eq!(value["sent"], true);
}

fn poll_json_without_relay_until(
    home: &std::path::Path,
    args: &[&str],
    timeout: Duration,
    predicate: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = Instant::now() + timeout;
    let mut last_value = None;
    let mut last_error = None;
    while Instant::now() < deadline {
        match try_run_json_without_relay(home, args) {
            Ok(value) if predicate(&value) => return value,
            Ok(value) => last_value = Some(value),
            Err(error) => last_error = Some(error),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "wn did not reach expected JSON state\nlast_value={}\nlast_error={}",
        last_value
            .map(|value| value.to_string())
            .unwrap_or_else(|| "<none>".to_owned()),
        last_error.as_deref().unwrap_or("<none>")
    );
}

fn real_relay_urls() -> Vec<String> {
    env::var("MDK_E2E_RELAYS")
        .ok()
        .map(|relays| {
            relays
                .split(',')
                .map(str::trim)
                .filter(|relay| !relay.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|relays| !relays.is_empty())
        .unwrap_or_else(|| vec!["ws://127.0.0.1:27777".to_owned()])
}

fn require_real_relays() -> bool {
    env::var("MDK_E2E_REQUIRE_RELAYS")
        .ok()
        .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

fn local_relay_available(relay: &str) -> bool {
    let Some(address) = relay
        .strip_prefix("wss://")
        .or_else(|| relay.strip_prefix("ws://"))
    else {
        return false;
    };
    let address = address.split('/').next().expect("relay authority");
    let Ok(addresses) = address.to_socket_addrs() else {
        return false;
    };
    addresses.into_iter().any(|socket_address| {
        TcpStream::connect_timeout(&socket_address, Duration::from_millis(200)).is_ok()
    })
}

fn create_account_with_real_relay(home: &std::path::Path, relay: &str) -> String {
    run_json_with_relay(
        home,
        relay,
        &[
            "account",
            "create",
            "--default-relays",
            relay,
            "--bootstrap-relays",
            relay,
        ],
    )["account_id"]
        .as_str()
        .expect("account id")
        .to_owned()
}

fn sync_until_joined(home: &std::path::Path, relay: &str, account: &str, group_id: &str) -> Value {
    let deadline = Instant::now() + POLL_TIMEOUT;
    let mut last = Value::Null;
    while Instant::now() < deadline {
        let mut sync = run_json_with_relay(home, relay, &["--account", account, "sync"]);
        if sync["joined_groups"]
            .as_array()
            .is_some_and(|groups| groups.iter().any(|group| group == group_id))
        {
            return sync;
        }
        let chats = run_json_with_relay(home, relay, &["--account", account, "chats", "list"]);
        if chats["chats"]
            .as_array()
            .is_some_and(|chats| chats.iter().any(|chat| chat["group_id"] == group_id))
        {
            sync["joined_groups"] = serde_json::json!([group_id]);
            return sync;
        }
        last = sync;
        std::thread::sleep(POLL_INTERVAL);
    }
    panic!(
        "account <REDACTED_ACCOUNT> did not join <REDACTED_GROUP> via <REDACTED_RELAY>; {}",
        json_value_summary("last_sync", &last)
    );
}

fn sync_until_message(
    home: &std::path::Path,
    relay: &str,
    account: &str,
    plaintext: &str,
) -> Value {
    let deadline = Instant::now() + POLL_TIMEOUT;
    let mut last = Value::Null;
    while Instant::now() < deadline {
        let sync = run_json_with_relay(home, relay, &["--account", account, "sync"]);
        if message_plaintexts(&sync)
            .iter()
            .any(|message| message == plaintext)
        {
            return sync;
        }
        let messages = run_json_with_relay(home, relay, &["--account", account, "message", "list"]);
        if message_plaintexts(&messages)
            .iter()
            .any(|message| message == plaintext)
        {
            if let Some(message) = messages["messages"].as_array().and_then(|messages| {
                messages
                    .iter()
                    .find(|message| message["plaintext"] == plaintext)
            }) {
                let mut projected = messages.clone();
                projected["messages"] = serde_json::json!([message.clone()]);
                return projected;
            }
            return messages;
        }
        last = messages;
        std::thread::sleep(POLL_INTERVAL);
    }
    panic!(
        "account <REDACTED_ACCOUNT> did not receive <REDACTED_MESSAGE> via <REDACTED_RELAY>; {}",
        json_value_summary("last_sync", &last)
    );
}

/// Poll `sync`/`message list` until a projected message of `kind` referencing
/// `target` via an `e` tag arrives (used for reactions/deletes whose content is
/// empty or just an emoji, so plaintext matching doesn't apply).
fn sync_until_message_with_kind(
    home: &std::path::Path,
    relay: &str,
    account: &str,
    kind: u64,
    target: &str,
) -> Value {
    let deadline = Instant::now() + POLL_TIMEOUT;
    let mut last = Value::Null;
    while Instant::now() < deadline {
        let sync = run_json_with_relay(home, relay, &["--account", account, "sync"]);
        if first_message_with_kind_and_target(&sync, kind, target).is_some() {
            return sync;
        }
        let messages = run_json_with_relay(home, relay, &["--account", account, "message", "list"]);
        if first_message_with_kind_and_target(&messages, kind, target).is_some() {
            return messages;
        }
        last = messages;
        std::thread::sleep(POLL_INTERVAL);
    }
    panic!(
        "account <REDACTED_ACCOUNT> did not receive a kind-{kind} message; {}",
        json_value_summary("last_sync", &last)
    );
}

fn first_message_with_kind(value: &Value, kind: u64) -> Option<&Value> {
    value["messages"]
        .as_array()?
        .iter()
        .find(|message| message["kind"].as_u64() == Some(kind))
}

fn first_message_with_kind_and_target<'a>(
    value: &'a Value,
    kind: u64,
    target: &str,
) -> Option<&'a Value> {
    value["messages"].as_array()?.iter().find(|message| {
        message["kind"].as_u64() == Some(kind) && message_e_tag(message) == Some(target)
    })
}

/// First `e` tag value on a projected message's `tags` array.
fn message_e_tag(message: &Value) -> Option<&str> {
    message_tag_value(message, "e")
}

/// First `q` (quote/reply) tag value on a projected message's `tags` array.
fn message_q_tag(message: &Value) -> Option<&str> {
    message_tag_value(message, "q")
}

fn message_tag_value<'a>(message: &'a Value, name: &str) -> Option<&'a str> {
    message["tags"].as_array()?.iter().find_map(|tag| {
        let tag = tag.as_array()?;
        if tag.first()?.as_str()? == name {
            tag.get(1)?.as_str()
        } else {
            None
        }
    })
}

fn sync_until_member(home: &std::path::Path, account: &str, group_id: &str, member: &str) -> Value {
    let deadline = Instant::now() + POLL_TIMEOUT;
    let mut last = Value::Null;
    while Instant::now() < deadline {
        let _ = run_json(home, &["--account", account, "sync"]);
        let members = run_json(home, &["--account", account, "group", "members", group_id]);
        if member_accounts(&members)
            .iter()
            .any(|candidate| candidate == member)
        {
            return members;
        }
        last = members;
        std::thread::sleep(POLL_INTERVAL);
    }
    panic!(
        "account <REDACTED_ACCOUNT> did not see expected member in <REDACTED_GROUP>; {}",
        json_value_summary("last_members", &last)
    );
}

fn sync_until_admins<const N: usize>(
    home: &std::path::Path,
    account: &str,
    group_id: &str,
    expected: [&str; N],
    phase: &'static str,
) -> Value {
    let expected = sorted_accounts(expected);
    let deadline = Instant::now() + POLL_TIMEOUT;
    let mut last = Value::Null;
    let mut last_sync_counts = Value::Null;
    let mut cumulative_sync_counts = [0_u64; 5];
    let mut observed_admins = 0;
    let mut polls = 0;
    while Instant::now() < deadline {
        let sync = run_json(home, &["--account", account, "sync"]);
        polls += 1;
        let sync_counts = [
            sync["joined_groups"].as_array().map_or(0, Vec::len) as u64,
            sync["messages"].as_array().map_or(0, Vec::len) as u64,
            sync["events"].as_u64().unwrap_or(0),
            sync["projection_updates"].as_u64().unwrap_or(0),
            sync["epoch_stall_escalations"].as_u64().unwrap_or(0),
        ];
        for (total, count) in cumulative_sync_counts.iter_mut().zip(sync_counts) {
            *total = total.saturating_add(count);
        }
        last_sync_counts = serde_json::json!({
            "joined": sync_counts[0],
            "messages": sync_counts[1],
            "events": sync_counts[2],
            "projection_updates": sync_counts[3],
            "epoch_escalations": sync_counts[4],
        });
        let admins = run_json(home, &["--account", account, "groups", "admins", group_id]);
        let observed = admin_accounts(&admins);
        if observed == expected {
            return admins;
        }
        observed_admins = observed.len();
        last = admins;
        std::thread::sleep(POLL_INTERVAL);
    }
    let cumulative_sync_counts = serde_json::json!({
        "joined": cumulative_sync_counts[0],
        "messages": cumulative_sync_counts[1],
        "events": cumulative_sync_counts[2],
        "projection_updates": cumulative_sync_counts[3],
        "epoch_escalations": cumulative_sync_counts[4],
    });
    panic!(
        "account <REDACTED_ACCOUNT> did not see expected admins in <REDACTED_GROUP>; phase={phase} polls={polls} expected_admins={} observed_admins={observed_admins} last_sync_counts={last_sync_counts} cumulative_sync_counts={cumulative_sync_counts} {}",
        expected.len(),
        json_value_summary("last_admins", &last)
    );
}

fn wait_until_chat_visible(
    home: &std::path::Path,
    relay: &str,
    account: &str,
    group_id: &str,
) -> Value {
    let deadline = Instant::now() + POLL_TIMEOUT;
    let mut last = Value::Null;
    while Instant::now() < deadline {
        let chats = run_json_with_relay(home, relay, &["--account", account, "chats", "list"]);
        if chats["chats"]
            .as_array()
            .is_some_and(|chats| chats.iter().any(|chat| chat["group_id"] == group_id))
        {
            return chats;
        }
        last = chats;
        std::thread::sleep(POLL_INTERVAL);
    }
    panic!(
        "account <REDACTED_ACCOUNT> did not project <REDACTED_GROUP> via daemon; {}",
        json_value_summary("last_chats", &last)
    );
}

fn wait_until_projected_message(
    home: &std::path::Path,
    relay: &str,
    account: &str,
    group_id: &str,
    plaintext: &str,
) -> Value {
    let deadline = Instant::now() + POLL_TIMEOUT;
    let mut last = Value::Null;
    while Instant::now() < deadline {
        let messages = run_json_with_relay(
            home,
            relay,
            &["--account", account, "message", "list", "--group", group_id],
        );
        if message_plaintexts(&messages)
            .iter()
            .any(|message| message == plaintext)
        {
            return messages;
        }
        last = messages;
        std::thread::sleep(POLL_INTERVAL);
    }
    panic!(
        "account <REDACTED_ACCOUNT> did not project <REDACTED_MESSAGE> via daemon; {}",
        json_value_summary("last_messages", &last)
    );
}

/// How long a test daemon may stay up without answering before the test gives
/// up on it, matching `wn daemon start`. A daemon the test spawned that exits
/// fails at once; this bounds only one that never answers. The first launch of
/// a freshly linked `wnd` on a loaded macOS machine can wait several seconds
/// before it runs (mdk#2696).
const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(60);

fn daemon_answers(socket: &std::path::Path) -> bool {
    let output = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(socket)
        .arg("--json")
        .args(["daemon", "status"])
        .output()
        .expect("wn daemon status should start");
    output.status.success()
        && serde_json::from_slice::<Value>(&output.stdout)
            .expect("status stdout should be JSON")["result"]["running"]
            .as_bool()
            == Some(true)
}

fn wait_for_daemon(socket: &std::path::Path) {
    let deadline = Instant::now() + DAEMON_START_TIMEOUT;
    while !daemon_answers(socket) {
        assert!(
            Instant::now() < deadline,
            "daemon did not become ready at {}",
            socket.display()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// How long a test daemon gets to exit after `wn daemon stop` before its guard
/// kills it.
const DAEMON_STOP_GRACE: Duration = Duration::from_secs(5);

/// Owns one `wnd` a test started, so the daemon cannot outlive the test.
///
/// `std::process::Child` does not kill on drop. A test that panicked before
/// stopping a bare child left `wnd` running, reparented to init and retrying
/// the test's dead loopback relay (mdk#2690). Every test daemon goes through
/// this guard instead. Dropping it, at the end of the test or during a panic's
/// unwind, asks the daemon to stop over its socket as `wn daemon stop` does,
/// then kills it once [`DAEMON_STOP_GRACE`] runs out. Drop never panics, so a
/// failing test cannot turn into an abort.
struct DaemonGuard {
    socket: std::path::PathBuf,
    process: DaemonProcess,
}

enum DaemonProcess {
    /// A `wnd` the test spawned itself.
    Child(Child),
    /// The detached `wnd` that `wn daemon start` spawns, filled in when the
    /// guard drops. It is not the test's child, and under load it may not have
    /// bound its socket or written its pid file yet, so the guard looks it up
    /// in the process table by the socket it was started for.
    Detached { pids: Vec<libc::pid_t> },
}

impl DaemonGuard {
    /// Spawn `wnd --socket <socket>` with the arguments `configure` adds, and
    /// wait until it answers on that socket.
    #[track_caller]
    fn start(
        socket: &std::path::Path,
        configure: impl FnOnce(&mut Command) -> &mut Command,
    ) -> Self {
        let mut command = cli_binary(env!("CARGO_BIN_EXE_wnd"));
        command.arg("--socket").arg(socket);
        let child = configure(&mut command).spawn().expect("wnd should start");
        let mut guard = Self {
            socket: socket.to_owned(),
            process: DaemonProcess::Child(child),
        };
        let deadline = Instant::now() + DAEMON_START_TIMEOUT;
        while !daemon_answers(socket) {
            if let DaemonProcess::Child(child) = &mut guard.process
                && let Ok(Some(exit)) = child.try_wait()
            {
                panic!(
                    "wnd exited before it answered at {} ({exit})",
                    socket.display()
                );
            }
            assert!(
                Instant::now() < deadline,
                "daemon did not become ready at {}",
                socket.display()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        guard
    }

    /// Guard the daemon a `wn daemon start` for `socket` spawns. Take it
    /// before running the start: the test can fail, or the start can be
    /// killed, while that daemon is still coming up.
    fn detached(socket: &std::path::Path) -> Self {
        Self {
            socket: socket.to_owned(),
            process: DaemonProcess::Detached { pids: Vec::new() },
        }
    }

    /// Stop the daemon now, before later assertions, instead of at the end of
    /// the test.
    fn stop(self) {
        drop(self);
    }

    fn running(&mut self) -> bool {
        match &mut self.process {
            DaemonProcess::Child(child) => matches!(child.try_wait(), Ok(None)),
            DaemonProcess::Detached { pids } => pids.iter().any(|pid| process_alive(*pid)),
        }
    }

    fn kill(&mut self) {
        match &mut self.process {
            DaemonProcess::Child(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            DaemonProcess::Detached { .. } => {
                // Look the daemon up again instead of reusing the pids found
                // before the grace period, so only a process that is still
                // this socket's `wnd` is killed.
                for pid in wnd_pids_for_socket(&self.socket) {
                    // SAFETY: `kill` has no memory-safety preconditions, and
                    // `pid` is a positive pid of a `wnd` the test started.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let DaemonProcess::Detached { pids } = &mut self.process {
            *pids = wnd_pids_for_socket(&self.socket);
        }
        if self.running() {
            // `wn daemon stop` has no read timeout, so a daemon that is still
            // starting up could hold it forever; bound it with the daemon.
            let mut stop = cli_binary(env!("CARGO_BIN_EXE_wn"))
                .arg("--socket")
                .arg(&self.socket)
                .arg("--json")
                .args(["daemon", "stop"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok();
            let deadline = Instant::now() + DAEMON_STOP_GRACE;
            while self.running() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            if let Some(stop) = stop.as_mut() {
                let _ = stop.kill();
                let _ = stop.wait();
            }
        }
        self.kill();
    }
}

/// Finish a newly added direct-child daemon phase without interrupting either
/// process's normal exit; the guard still owns bounded failure cleanup.
fn stop_owned_test_daemon(mut daemon: DaemonGuard) {
    let mut stop = KillOnDrop::spawn(
        cli_binary(env!("CARGO_BIN_EXE_wn"))
            .arg("--socket")
            .arg(&daemon.socket)
            .arg("--json")
            .args(["daemon", "stop"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    let deadline = Instant::now() + DAEMON_STOP_GRACE;
    loop {
        // wn stop waits for the daemon pid to disappear, so reap our child
        // while waiting for the stop client rather than leaving a zombie.
        let daemon_exited = !daemon.running();
        let stop_exited = stop
            .child()
            .try_wait()
            .expect("stop client status")
            .is_some();
        if daemon_exited && stop_exited {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "owned daemon and stop client did not exit"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let stopped = stop.output();
    assert!(
        stopped.status.success(),
        "{}",
        command_output_summary(&stopped)
    );
    daemon.stop();
}

/// The pids of running `wnd` processes started with `--socket <socket>`. A
/// zombie has no arguments left to match, so it is never returned.
fn wnd_pids_for_socket(socket: &std::path::Path) -> Vec<libc::pid_t> {
    // `ucomm` is the bare executable name, so the match does not depend on
    // how the path to `wnd` is spelled.
    let Ok(ps) = Command::new("ps")
        .args(["-A", "-ww", "-o", "pid=", "-o", "ucomm=", "-o", "command="])
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    wnd_pids_in_ps_output(&String::from_utf8_lossy(&ps.stdout), socket)
}

/// Pick the `wnd` processes serving `socket` out of `ps -o pid= -o ucomm=
/// -o command=` output.
fn wnd_pids_in_ps_output(ps: &str, socket: &std::path::Path) -> Vec<libc::pid_t> {
    let socket_arg = format!(" --socket {}", socket.display());
    ps.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?.parse::<libc::pid_t>().ok()?;
            if pid <= 0 || fields.next()? != "wnd" {
                return None;
            }
            line.match_indices(&socket_arg)
                .any(|(at, arg)| {
                    let rest = &line[at + arg.len()..];
                    rest.is_empty() || rest.starts_with(' ')
                })
                .then_some(pid)
        })
        .collect()
}

#[test]
fn wnd_pids_in_ps_output_matches_only_wnd_serving_the_socket() {
    let socket = std::path::Path::new("/tmp/with space/dev/wnd.sock");
    let ps = "\
  101 wnd      /work tree/target/debug/wnd --home /tmp/with space --socket /tmp/with space/dev/wnd.sock --secret-store file
  102 wnd      /work tree/target/debug/wnd --socket /tmp/with space/dev/wnd.sock
  103 wn       /work tree/target/debug/wn --socket /tmp/with space/dev/wnd.sock daemon stop
  104 wnd      /work tree/target/debug/wnd --socket /tmp/with space/dev/wnd.sock.other
  105 wnd      /work tree/target/debug/wnd --socket /tmp/other/dev/wnd.sock
  106 wnd      <defunct>
";
    assert_eq!(wnd_pids_in_ps_output(ps, socket), vec![101, 102]);
}

/// Whether `pid` names a live process (a zombie still counts).
fn process_alive(pid: libc::pid_t) -> bool {
    // SAFETY: signal 0 only checks that `pid` exists and may be signalled.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// A long-lived `wn` child (a stream receiver or watcher, a plain
/// subscription) that is killed and reaped if the test panics before it
/// collects the child's output.
struct KillOnDrop(Option<Child>);

impl KillOnDrop {
    #[track_caller]
    fn spawn(command: &mut Command) -> Self {
        Self(Some(command.spawn().expect("child should start")))
    }

    fn child(&mut self) -> &mut Child {
        self.0.as_mut().expect("child not yet collected")
    }

    /// Collect the output of a child that has exited or been killed.
    fn output(mut self) -> Output {
        self.0
            .take()
            .expect("child not yet collected")
            .wait_with_output()
            .expect("child output")
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Run a test body that starts a daemon with `start` and then panics with the
/// daemon still up. Returns the daemon's pid once the panic has unwound.
fn pid_after_panicking_with(start: impl FnOnce() -> (DaemonGuard, libc::pid_t)) -> libc::pid_t {
    const FAILURE: &str = "simulated test failure with a live daemon";
    let pid = std::cell::Cell::new(None);
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (_daemon, daemon_pid) = start();
        assert!(process_alive(daemon_pid), "daemon should be running");
        pid.set(Some(daemon_pid));
        std::panic::panic_any(FAILURE);
    }))
    .expect_err("the test body should panic");
    if unwound.downcast_ref::<&str>() != Some(&FAILURE) {
        std::panic::resume_unwind(unwound);
    }
    pid.get().expect("daemon pid")
}

#[test]
fn daemon_guard_stops_wnd_when_its_test_panics() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");

    let pid = pid_after_panicking_with(|| {
        let daemon = DaemonGuard::start(&socket, |wnd| {
            wnd.arg("--home")
                .arg(home.path())
                .arg("--discovery-relays")
                .arg(test_relay_url())
                .arg("--default-account-relays")
                .arg(test_relay_url())
                .arg("--secret-store")
                .arg("file")
                .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
        });
        let DaemonProcess::Child(child) = &daemon.process else {
            unreachable!("a started daemon is the test's child");
        };
        let pid = libc::pid_t::try_from(child.id()).expect("pid fits pid_t");
        (daemon, pid)
    });

    // The guard reaps its child before the unwind leaves the test body.
    assert!(!process_alive(pid), "wnd outlived the panicking test");
}

#[test]
fn daemon_guard_stops_a_detached_wnd_when_its_test_panics() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");

    let pid = pid_after_panicking_with(|| {
        let daemon = DaemonGuard::detached(&socket);
        let start = cli_binary(env!("CARGO_BIN_EXE_wn"))
            .arg("--home")
            .arg(home.path())
            .arg("--socket")
            .arg(&socket)
            .arg("--secret-store")
            .arg("file")
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            .arg("--json")
            .args([
                "daemon",
                "start",
                "--discovery-relays",
                test_relay_url(),
                "--default-account-relays",
                test_relay_url(),
            ])
            .output()
            .expect("wn daemon start should run");
        assert!(
            start.status.success(),
            "daemon start failed\n{}",
            command_output_summary(&start)
        );
        let start: Value = serde_json::from_slice(&start.stdout).expect("start stdout JSON");
        let pid = start["result"]["pid"]
            .as_i64()
            .and_then(|pid| libc::pid_t::try_from(pid).ok())
            .expect("daemon pid");
        // Make it look like a daemon still starting up under load: it has no
        // pid file and does not answer `wn daemon stop`.
        // SAFETY: `kill` has no memory-safety preconditions.
        unsafe { libc::kill(pid, libc::SIGSTOP) };
        std::fs::remove_file(wn_cli::daemon::default_pid_path(home.path()))
            .expect("remove daemon pid file");
        (daemon, pid)
    });

    // `wn daemon start` detaches the daemon, so init reaps it after it exits,
    // not this test.
    let deadline = Instant::now() + DAEMON_STOP_GRACE;
    while process_alive(pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !process_alive(pid),
        "detached wnd outlived the panicking test"
    );
}

struct JsonLineSubscription {
    child: Child,
    lines: std_mpsc::Receiver<Value>,
    reader: Option<JoinHandle<()>>,
}

impl JsonLineSubscription {
    #[track_caller]
    fn wait_for(&self, timeout: Duration, predicate: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + timeout;
        let mut last = None;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait = remaining.min(Duration::from_millis(100));
            match self.lines.recv_timeout(wait) {
                Ok(value) if predicate(&value) => return value,
                Ok(value) => last = Some(value),
                Err(std_mpsc::RecvTimeoutError::Timeout) => {}
                Err(std_mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        panic!(
            "subscription did not emit expected line\nlast_line={}",
            last.map(|value| value.to_string())
                .unwrap_or_else(|| "<none>".to_owned())
        );
    }

    #[track_caller]
    fn assert_no_line_for(&self, timeout: Duration, predicate: impl Fn(&Value) -> bool) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait = remaining.min(Duration::from_millis(100));
            match self.lines.recv_timeout(wait) {
                Ok(value) if predicate(&value) => {
                    panic!("subscription emitted unexpected line\nline={}", value);
                }
                Ok(_) => {}
                Err(std_mpsc::RecvTimeoutError::Timeout) => {}
                Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                    panic!("subscription disconnected during absence assertion");
                }
            }
        }
    }
}

impl Drop for JsonLineSubscription {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn spawn_json_subscription(home: &std::path::Path, args: &[&str]) -> JsonLineSubscription {
    spawn_json_subscription_with_command(wn(home), args)
}

fn spawn_json_subscription_without_relay(
    home: &std::path::Path,
    args: &[&str],
) -> JsonLineSubscription {
    spawn_json_subscription_with_command(wn_without_relay(home), args)
}

fn spawn_json_subscription_with_command(
    mut command: Command,
    args: &[&str],
) -> JsonLineSubscription {
    let mut child = command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("subscription should start");
    let stdout = child.stdout.take().expect("subscription stdout");
    let (tx, rx) = std_mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                break;
            };
            if line.trim().is_empty() {
                continue;
            }
            let value = serde_json::from_str::<Value>(&line)
                .unwrap_or_else(|err| panic!("subscription line should be JSON: {err}; {line}"));
            if tx.send(value).is_err() {
                break;
            }
        }
    });
    JsonLineSubscription {
        child,
        lines: rx,
        reader: Some(reader),
    }
}

#[test]
fn account_create_list_and_status_are_json_addressable() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();

    let created = run_json(home.path(), &["account", "create"]);
    let account_id = created["account_id"].as_str().expect("account id");
    assert_eq!(created["local_signing"], true);
    assert!(created["npub"].as_str().expect("npub").starts_with("npub1"));

    let listed = run_json(home.path(), &["account", "list"]);
    assert_eq!(listed["accounts"][0]["account_id"], account_id);
    assert_eq!(listed["accounts"][0]["npub"], created["npub"]);
    assert_eq!(listed["accounts"][0]["profile"], created["profile"]);
    assert_eq!(
        listed["accounts"][0]["display_name"],
        created["profile"]["display_name"]
    );

    let status = run_json(home.path(), &["account", "status", account_id]);
    assert_eq!(status["account_id"], account_id);
    assert_eq!(status["npub"], created["npub"]);
    assert_eq!(status["relay_lists"]["complete"], true);
    assert_eq!(
        status["relay_lists"]["default_relays"],
        serde_json::json!([relay])
    );
}

#[test]
fn account_create_accepts_nsec_without_echoing_it() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let imported = run_json_with_stdin(
        home.path(),
        &[
            "account",
            "create",
            "--nsec-stdin",
            "--default-relays",
            "wss://relay.example",
            "--bootstrap-relays",
            relay,
            "--publish-missing-relay-lists",
        ],
        &format!("{nsec}\n"),
    );
    assert!(!imported.to_string().contains(nsec));

    let account_id = imported["account_id"].as_str().expect("account id");
    assert_eq!(account_id.len(), 64);
    assert_eq!(imported["local_signing"], true);

    let status = run_json(home.path(), &["account", "status", account_id]);
    assert_eq!(status["account_id"], account_id);
}

#[test]
fn account_create_rejects_nsec_argv_and_accepts_stdin_secret() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let error = run_json_error(
        home.path(),
        &[
            "account",
            "create",
            nsec,
            "--default-relays",
            "wss://relay.example",
            "--bootstrap-relays",
            relay,
        ],
    );
    assert_eq!(error["code"], "secret_argument_rejected");
    assert!(!error.to_string().contains(nsec));

    let imported = run_json_with_stdin(
        home.path(),
        &[
            "account",
            "create",
            "--nsec-stdin",
            "--default-relays",
            "wss://relay.example",
            "--bootstrap-relays",
            relay,
            "--publish-missing-relay-lists",
        ],
        &format!("{nsec}\n"),
    );
    assert_eq!(imported["local_signing"], true);
    assert_eq!(
        imported["account_id"].as_str().expect("account id").len(),
        64
    );
}

#[test]
fn whitenoise_identity_commands_create_login_and_show_accounts() {
    // This test exercises the full create-identity + login + KeyPackage publish
    // flow, which is publish-heavy. Use a DEDICATED relay rather than the shared
    // process-wide `test_relay_url()` relay: under parallel test load, many
    // subprocesses connecting to one shared relay race, and the login publish
    // intermittently fails with "publish failed: relay not connected". A private
    // relay removes the cross-test connection contention without serializing the
    // whole relay-backed suite. (Fixes flaky CI; see issue #463.)
    let home = tempfile::tempdir().expect("tempdir");
    let dedicated_relay = TestRelay::new();
    let relay = dedicated_relay.url();
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let created = run_json_with_relay(home.path(), relay, &["create-identity"]);
    assert_eq!(created["local_signing"], true);
    assert!(created["npub"].as_str().expect("npub").starts_with("npub1"));
    assert_eq!(created["key_package"]["published"], true);
    assert!(created["key_package"]["bytes"].as_u64().expect("bytes") > 0);
    let created_id = created["account_id"].as_str().expect("created account id");
    let profile_name = created["profile"]["name"].as_str().expect("profile name");
    let display_name = created["profile"]["display_name"]
        .as_str()
        .expect("display name");
    assert_eq!(display_name, profile_name);
    assert_two_word_pseudonym(profile_name);

    let shown_profile = run_json_with_relay(
        home.path(),
        relay,
        &["--account", created_id, "profile", "show"],
    );
    assert_eq!(shown_profile["profile"], created["profile"]);

    let positional_error = run_json_error(home.path(), &["login", nsec, "--relay", relay]);
    assert_eq!(positional_error["code"], "secret_argument_rejected");
    assert!(!positional_error.to_string().contains(nsec));

    let logged_in = run_json_with_stdin_command(
        wn_with_relay(home.path(), relay),
        &["login", "--nsec-stdin", "--relay", relay],
        &format!("{nsec}\n"),
    );
    assert!(!logged_in.to_string().contains(nsec));
    assert_eq!(logged_in["local_signing"], true);
    assert_eq!(logged_in["key_package"]["published"], true);
    assert!(logged_in["key_package"]["bytes"].as_u64().expect("bytes") > 0);

    let whoami = run_json_with_relay(home.path(), relay, &["whoami"]);
    let accounts = whoami["accounts"].as_array().expect("accounts");
    assert_eq!(accounts.len(), 2);
    assert!(
        accounts
            .iter()
            .all(|account| account["local_signing"] == true)
    );

    let accounts_list = run_json_with_relay(home.path(), relay, &["accounts", "list"]);
    assert_eq!(
        accounts_list["accounts"]
            .as_array()
            .expect("accounts")
            .len(),
        2
    );
    let created_account = accounts_list["accounts"]
        .as_array()
        .expect("accounts")
        .iter()
        .find(|account| account["account_id"] == created_id)
        .expect("created account in list");
    assert_eq!(created_account["profile"], created["profile"]);
    assert_eq!(
        created_account["display_name"],
        created["profile"]["display_name"]
    );
}

#[test]
fn create_identity_publishes_key_package_for_direct_invites() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = run_json(home.path(), &["create-identity"]);
    let bob = run_json(home.path(), &["create-identity"]);
    let alice_id = alice["account_id"].as_str().expect("alice account id");
    let bob_id = bob["account_id"].as_str().expect("bob account id");

    let created_group = run_json(
        home.path(),
        &["--account", alice_id, "groups", "create", "general", bob_id],
    );
    assert!(created_group["group_id"].as_str().is_some());

    // Regression: `groups create` must report persisted membership, not the raw
    // request input. The `members` field is now the same member-record shape as
    // `groups members` (objects with `member_id`/`npub`/`local`), and reflects
    // the creator plus the invited member rather than echoing the argv pubkey.
    assert_eq!(
        member_accounts(&created_group),
        sorted_accounts([alice_id, bob_id]),
        "create output members should come from persisted group state"
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    let members = run_json(
        home.path(),
        &["--account", alice_id, "groups", "members", group_id],
    );
    assert_eq!(
        member_accounts(&created_group),
        member_accounts(&members),
        "create output members should match the groups members projection"
    );
}

#[test]
fn whitenoise_parity_commands_have_real_or_explicit_contracts() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let settings = run_json(home.path(), &["settings", "show"]);
    assert_eq!(settings["language"], "system");
    let settings = run_json(home.path(), &["settings", "language", "en"]);
    assert_eq!(settings["language"], "en");
    // A settings file written while `settings theme` existed still loads, and
    // its theme is no longer reported.
    let legacy_home = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(legacy_home.path().join("dev")).expect("legacy dev dir");
    std::fs::write(
        legacy_home.path().join("dev").join("settings.json"),
        r#"{"theme":"dark","language":"de"}"#,
    )
    .expect("legacy settings file");
    let settings = run_json(legacy_home.path(), &["settings", "show"]);
    assert_eq!(settings["language"], "de");
    assert!(settings.get("theme").is_none(), "{settings}");
    #[cfg(unix)]
    {
        let dev_dir = home.path().join("dev");
        let settings_path = dev_dir.join("settings.json");
        assert_eq!(
            dev_dir
                .metadata()
                .expect("settings dir metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            settings_path
                .metadata()
                .expect("settings file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let health = run_json(home.path(), &["--account", &alice, "debug", "health"]);
    assert_eq!(health["healthy"], true);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "parity", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    let admins = run_json(
        home.path(),
        &["--account", &alice, "groups", "admins", group_id],
    );
    assert_eq!(admins["admins"][0]["admin_id"], alice);
    let relays = run_json(
        home.path(),
        &["--account", &alice, "groups", "relays", group_id],
    );
    assert!(!relays["relays"].as_array().expect("relays").is_empty());

    let export_error = run_json_error(home.path(), &["export-nsec", &alice]);
    assert_eq!(export_error["code"], "private_key_export_disabled");
    let media = run_json(
        home.path(),
        &["--account", &alice, "media", "list", group_id],
    );
    assert_eq!(media["media"], serde_json::json!([]));

    let logout = run_json(home.path(), &["logout", &bob]);
    assert_eq!(logout["logged_out"], true);
    let accounts = run_json(home.path(), &["accounts", "list"]);
    assert_eq!(accounts["accounts"].as_array().expect("accounts").len(), 1);
}

#[test]
fn media_upload_and_download_round_trip_through_blossom() {
    let home = tempfile::tempdir().expect("tempdir");
    let blossom = TestBlossom::new();

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "media", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    run_json(home.path(), &["--account", &bob, "sync"]);

    let source_path = home.path().join("note.txt");
    let plaintext = b"hello encrypted cli media";
    std::fs::write(&source_path, plaintext).expect("write source media");
    let source_path = source_path.to_string_lossy().to_string();
    let upload = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "media",
            "upload",
            group_id,
            &source_path,
            "--send",
            "--message",
            "caption",
            "--server",
            blossom.url(),
        ],
    );
    let uploaded_attachment = &upload["attachments"][0];
    let encrypted_hash = uploaded_attachment["media"]["ciphertext_sha256"]
        .as_str()
        .expect("encrypted hash");
    let stored = blossom.blob(encrypted_hash).expect("stored encrypted blob");
    assert_ne!(stored, plaintext);
    let file_hash = uploaded_attachment["media"]["plaintext_sha256"]
        .as_str()
        .expect("plaintext hash")
        .to_owned();

    run_json(home.path(), &["--account", &bob, "sync"]);
    let listed = run_json(home.path(), &["--account", &bob, "media", "list", group_id]);
    assert_eq!(listed["media"][0]["caption"], "caption");
    assert_eq!(listed["media"][0]["plaintext_sha256"], file_hash);

    let output_path = home.path().join("downloaded-note.txt");
    let output_path_string = output_path.to_string_lossy().to_string();
    let download = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "media",
            "download",
            group_id,
            &file_hash,
            "--output",
            &output_path_string,
        ],
    );
    assert_eq!(download["output_path"], output_path_string);
    assert_eq!(
        std::fs::read(&output_path).expect("downloaded file"),
        plaintext
    );

    // A bare `--output` file name has an empty parent directory; it must land
    // in the caller's working directory, not fail before the file is opened.
    let bare_dir = home.path().join("bare-output");
    std::fs::create_dir_all(&bare_dir).expect("bare output dir");
    #[cfg(unix)]
    {
        std::fs::set_permissions(&bare_dir, std::fs::Permissions::from_mode(0o755))
            .expect("shared output dir mode");
    }
    let bare = run_json_in_dir(
        home.path(),
        &bare_dir,
        &[
            "--account",
            &bob,
            "media",
            "download",
            group_id,
            &file_hash,
            "--output",
            "bare-note.txt",
        ],
    );
    assert_eq!(
        std::fs::read(bare_dir.join("bare-note.txt")).expect("bare download"),
        plaintext
    );
    assert!(
        bare["output_path"]
            .as_str()
            .is_some_and(|path| path.ends_with("bare-note.txt")),
        "{bare}"
    );
    // A directory `--output` receives the attachment's own file name.
    let dir_out = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "media",
            "download",
            group_id,
            &file_hash,
            "--output",
            bare_dir.to_str().expect("utf-8 path"),
        ],
    );
    assert_eq!(
        std::fs::read(bare_dir.join("note.txt")).expect("directory download"),
        plaintext
    );
    assert!(
        dir_out["output_path"]
            .as_str()
            .is_some_and(|path| path.ends_with("note.txt")),
        "{dir_out}"
    );
    // The destination is the caller's directory, not wn's: two downloads into
    // a shared 0755 directory must not tighten it to 0700. Only the plaintext
    // file itself is private.
    #[cfg(unix)]
    {
        let mode = |path: &std::path::Path| {
            std::fs::metadata(path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(
            mode(&bare_dir),
            0o755,
            "an existing --output directory keeps its mode"
        );
        assert_eq!(mode(&bare_dir.join("bare-note.txt")), 0o600);
        assert_eq!(mode(&bare_dir.join("note.txt")), 0o600);
    }
    // Without `--output` the file lands in the caller's current directory,
    // which is likewise left exactly as found.
    let default_dir = home.path().join("default-output");
    std::fs::create_dir_all(&default_dir).expect("default output dir");
    #[cfg(unix)]
    {
        std::fs::set_permissions(&default_dir, std::fs::Permissions::from_mode(0o755))
            .expect("shared cwd mode");
    }
    let defaulted = run_json_in_dir(
        home.path(),
        &default_dir,
        &["--account", &bob, "media", "download", group_id, &file_hash],
    );
    assert_eq!(
        std::fs::read(default_dir.join("note.txt")).expect("default download"),
        plaintext
    );
    assert!(
        defaulted["output_path"]
            .as_str()
            .is_some_and(|path| path.ends_with("note.txt")),
        "{defaulted}"
    );
    #[cfg(unix)]
    {
        assert_eq!(
            std::fs::metadata(&default_dir)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "the caller's working directory keeps its mode"
        );
    }
}

#[test]
fn account_create_uses_global_relay_for_required_relay_lists() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();

    let created = run_json_with_relay(home.path(), relay, &["account", "create"]);

    assert_eq!(created["relay_lists"]["complete"], true);
    assert_eq!(
        created["relay_lists"]["default_relays"],
        serde_json::json!([relay])
    );
    assert_eq!(
        created["relay_lists"]["bootstrap_relays"],
        serde_json::json!([relay])
    );
    assert_eq!(created["relay_lists"]["nip65"]["kind"], 10002);
    assert_eq!(created["relay_lists"]["inbox"]["kind"], 10050);
    assert!(created["relay_lists"]["key_package"].is_null());
}

#[test]
fn account_create_requires_relay_setup() {
    let home = tempfile::tempdir().expect("tempdir");
    let output = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--home")
        .arg(home.path())
        .arg("--json")
        .arg("--secret-store")
        .arg("file")
        // Daemon tests drive an in-process test relay at loopback; production
        // rejects non-public relay hosts unless this dev gate is set.
        .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
        .env_remove("WN_RELAY")
        .env_remove("WN_SOCKET")
        .env_remove("WN_DEV_SETTLEMENT_QUIESCENCE_MS")
        .args(["account", "create"])
        .output()
        .expect("wn command should start");

    assert!(
        !output.status.success(),
        "wn unexpectedly succeeded\n{}",
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["error"]["code"], "missing_relay_url");
}

#[test]
fn account_create_accepts_public_nostr_identity_without_signing() {
    let home = tempfile::tempdir().expect("tempdir");
    let public_key = "npub14f8usejl26twx0dhuxjh9cas7keav9vr0v8nvtwtrjqx3vycc76qqh9nsy";
    let account_id = "aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4";

    let created = run_json(home.path(), &["account", "create", public_key]);

    assert_eq!(created["account_id"], account_id);
    assert_eq!(created["local_signing"], false);
    assert!(created["npub"].as_str().unwrap().starts_with("npub1"));

    let status = run_json(home.path(), &["account", "status", public_key]);
    assert_eq!(status["account_id"], account_id);
    assert_eq!(status["local_signing"], false);

    let error = run_json_error(home.path(), &["--account", public_key, "keys", "publish"]);
    assert_eq!(error["code"], "public_account_cannot_sign");
}

#[test]
fn account_create_publishes_required_relay_lists_from_default_relays() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();
    let (default_relay_a, default_relay_b, default_relays) = two_default_relays();

    let created = create_account_with_relays(home.path(), &default_relays, relay);
    assert_eq!(created["relay_lists"]["complete"], true);
    assert_eq!(
        created["relay_lists"]["default_relays"],
        relay_pair_json(&default_relay_a, &default_relay_b)
    );
    assert_eq!(
        created["relay_lists"]["bootstrap_relays"],
        serde_json::json!([relay])
    );
    assert_eq!(created["relay_lists"]["nip65"]["kind"], 10002);
    assert_eq!(created["relay_lists"]["inbox"]["kind"], 10050);
    assert!(created["relay_lists"]["key_package"].is_null());

    let account_id = created["account_id"].as_str().expect("account id");
    let status = run_json(home.path(), &["account", "status", account_id]);
    assert_eq!(status["relay_lists"], created["relay_lists"]);
}

#[test]
fn account_create_reports_missing_relay_lists_without_storing_the_nsec() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = TestRelay::new();
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let error = run_json_error_with_stdin(
        home.path(),
        &[
            "account",
            "create",
            "--nsec-stdin",
            "--bootstrap-relays",
            relay.url(),
        ],
        &format!("{nsec}\n"),
    );
    assert_eq!(error["code"], "missing_relay_lists");
    assert_eq!(error["missing"], serde_json::json!(["nip65", "inbox"]));
    assert_eq!(error["repair"]["requires"], "--default-relays");
    assert!(!error.to_string().contains(nsec));

    let listed = run_json(home.path(), &["account", "list"]);
    assert_eq!(listed["accounts"], serde_json::json!([]));
}

#[test]
fn account_create_rejects_invalid_relay_before_creating_account() {
    let home = tempfile::tempdir().expect("tempdir");

    let error = run_json_error(
        home.path(),
        &["account", "create", "--default-relays", "not-a-relay-url"],
    );
    assert_eq!(error["code"], "invalid_relay_url");

    let listed = run_json(home.path(), &["account", "list"]);
    assert_eq!(listed["accounts"], serde_json::json!([]));
}

#[test]
fn account_create_can_publish_missing_relay_lists_from_default_relays() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = TestRelay::new();
    let (default_relay_a, default_relay_b, default_relays) = two_default_relays();
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let imported = run_json_with_stdin(
        home.path(),
        &[
            "account",
            "create",
            "--nsec-stdin",
            "--default-relays",
            &default_relays,
            "--bootstrap-relays",
            relay.url(),
            "--publish-missing-relay-lists",
        ],
        &format!("{nsec}\n"),
    );

    assert_eq!(imported["relay_lists"]["complete"], true);
    assert_eq!(
        imported["relay_lists"]["default_relays"],
        relay_pair_json(&default_relay_a, &default_relay_b)
    );
    let listed = run_json(home.path(), &["account", "list"]);
    assert_eq!(listed["accounts"][0]["account_id"], imported["account_id"]);
}

#[test]
fn follows_add_fetches_remote_list_before_publishing_replaceable_event() {
    let relay = TestRelay::new();
    let stale_home = tempfile::tempdir().expect("stale tempdir");
    let fresh_home = tempfile::tempdir().expect("fresh tempdir");
    let targets_home = tempfile::tempdir().expect("targets tempdir");
    let nsec = generated_nsec();

    let bob = create_local_account_id(targets_home.path());
    let carol = create_local_account_id(targets_home.path());
    let stale_account = import_nsec_account_with_relays(stale_home.path(), &nsec, relay.url());
    let fresh_account = import_nsec_account_with_relays(fresh_home.path(), &nsec, relay.url());
    assert_eq!(stale_account, fresh_account);

    publish_follow_list(fresh_home.path(), &fresh_account, relay.url(), &[&bob]);
    next_event_second();

    let stale_update =
        run_json_with_relay(stale_home.path(), relay.url(), &["follows", "add", &carol]);
    assert_follow_account_ids(&stale_update, &[&bob, &carol]);

    let verify_home = tempfile::tempdir().expect("verify tempdir");
    assert_string_list(
        fetch_remote_follow_list(verify_home.path(), &stale_account, relay.url()),
        &[&bob, &carol],
    );
}

#[test]
fn follows_add_refuses_when_selected_relay_has_no_current_list_event() {
    let list_relay = TestRelay::new();
    let empty_relay = TestRelay::new();
    let stale_home = tempfile::tempdir().expect("stale tempdir");
    let fresh_home = tempfile::tempdir().expect("fresh tempdir");
    let targets_home = tempfile::tempdir().expect("targets tempdir");
    let nsec = generated_nsec();

    let bob = create_local_account_id(targets_home.path());
    let carol = create_local_account_id(targets_home.path());
    let stale_account = import_nsec_account_with_relays(stale_home.path(), &nsec, list_relay.url());
    let fresh_account = import_nsec_account_with_relays(fresh_home.path(), &nsec, list_relay.url());
    assert_eq!(stale_account, fresh_account);
    publish_follow_list(fresh_home.path(), &fresh_account, list_relay.url(), &[&bob]);
    next_event_second();

    let error = run_json_error_with_relay(
        stale_home.path(),
        empty_relay.url(),
        &["follows", "add", &carol],
    );
    assert_eq!(error["code"], "replaceable_list_inconclusive");
    assert_eq!(error["list"], "follows");

    let safe_update = run_json_with_relay(
        stale_home.path(),
        list_relay.url(),
        &["follows", "add", &carol],
    );
    assert_follow_account_ids(&safe_update, &[&bob, &carol]);

    let verify_home = tempfile::tempdir().expect("verify tempdir");
    assert_string_list(
        fetch_remote_follow_list(verify_home.path(), &stale_account, list_relay.url()),
        &[&bob, &carol],
    );
}

#[test]
fn users_search_finds_a_followed_stranger_whose_profile_only_lives_on_the_relay() {
    let relay = TestRelay::new();
    let alice_home = tempfile::tempdir().expect("alice tempdir");
    let bob_home = tempfile::tempdir().expect("bob tempdir");

    // Bob publishes a distinctive profile from his own home, so nothing about
    // him was ever cached in Alice's directory.
    let bob = create_account_on_relay(bob_home.path(), relay.url());
    run_json_with_relay(
        bob_home.path(),
        relay.url(),
        &["profile", "update", "--about", "marmotneedle"],
    );

    // Alice's follow list reaches the relay without going through her own
    // cache, so her only route to Bob is traversing the live graph.
    let alice = create_account_on_relay(alice_home.path(), relay.url());
    publish_follow_list(alice_home.path(), &alice, relay.url(), &[&bob]);

    let found = run_json_with_relay(
        alice_home.path(),
        relay.url(),
        &["users", "search", "marmotneedle"],
    );

    let users = found["users"].as_array().expect("users array");
    assert_eq!(users.len(), 1, "expected exactly Bob: {found}");

    // Scripts read every field here. The row shape is a contract, not an
    // implementation detail.
    let row = &users[0];
    assert_eq!(row["account_id_hex"], bob);
    assert_eq!(row["radius"], 1);
    assert_eq!(row["matched_field"], "about");
    assert_eq!(row["match_quality"], "exact");
    assert!(
        row["npub"]
            .as_str()
            .is_some_and(|npub| npub.starts_with("npub1")),
        "row must carry a renderable npub: {row}"
    );
    assert_eq!(row["profile"]["about"], "marmotneedle");
    assert!(
        row["profile"]["name"]
            .as_str()
            .is_some_and(|name| !name.is_empty()),
        "row must carry a renderable display name: {row}"
    );
}

#[test]
fn users_search_does_not_promote_a_discovered_stranger_into_the_directory() {
    let relay = TestRelay::new();
    let alice_home = tempfile::tempdir().expect("alice tempdir");
    let bob_home = tempfile::tempdir().expect("bob tempdir");

    let bob = create_account_on_relay(bob_home.path(), relay.url());
    run_json_with_relay(
        bob_home.path(),
        relay.url(),
        &["profile", "update", "--about", "marmotstranger"],
    );

    let alice = create_account_on_relay(alice_home.path(), relay.url());
    publish_follow_list(alice_home.path(), &alice, relay.url(), &[&bob]);

    let found = run_json_with_relay(
        alice_home.path(),
        relay.url(),
        &["users", "search", "marmotstranger"],
    );
    assert_eq!(
        found["users"][0]["profile"]["about"], "marmotstranger",
        "the search must have resolved Bob's profile: {found}"
    );

    // Resolving a stranger's profile to answer a search must not persist it:
    // a promoted directory entry becomes a live per-author subscription, which
    // is exactly the unbounded social-graph crawl the directory forbids.
    let shown = run_json_error_with_relay(alice_home.path(), relay.url(), &["users", "show", &bob]);
    assert_eq!(shown["code"], "missing_directory_entry", "got: {shown}");

    // Positive control: `users show` does resolve a genuinely promoted entry,
    // so the assertion above is about Bob being absent, not about the command
    // always failing.
    let alice_entry =
        run_json_with_relay(alice_home.path(), relay.url(), &["users", "show", &alice]);
    assert_eq!(alice_entry["user"]["account_id_hex"], alice);
}

fn create_account_on_relay(home: &std::path::Path, relay: &str) -> String {
    run_json_with_relay(home, relay, &["account", "create"])["account_id"]
        .as_str()
        .expect("account id")
        .to_owned()
}

#[test]
fn relays_add_fetches_remote_list_before_publishing_replaceable_event() {
    let seed_relay = TestRelay::new();
    let existing_relay = TestRelay::new();
    let added_relay = TestRelay::new();
    let stale_home = tempfile::tempdir().expect("stale tempdir");
    let fresh_home = tempfile::tempdir().expect("fresh tempdir");
    let nsec = generated_nsec();

    let stale_account = import_nsec_account_with_relays(stale_home.path(), &nsec, seed_relay.url());
    let fresh_account = import_nsec_account_with_relays(fresh_home.path(), &nsec, seed_relay.url());
    assert_eq!(stale_account, fresh_account);

    next_event_second();
    let remote_update = run_json_with_relay(
        fresh_home.path(),
        seed_relay.url(),
        &["relays", "add", existing_relay.url(), "--type", "nip65"],
    );
    assert_relay_urls(&remote_update, &[seed_relay.url(), existing_relay.url()]);
    next_event_second();

    let stale_update = run_json_with_relay(
        stale_home.path(),
        seed_relay.url(),
        &["relays", "add", added_relay.url(), "--type", "nip65"],
    );
    assert_relay_urls(
        &stale_update,
        &[seed_relay.url(), existing_relay.url(), added_relay.url()],
    );

    let verify_home = tempfile::tempdir().expect("verify tempdir");
    let persisted = fetch_remote_relay_status(
        verify_home.path(),
        &stale_account,
        seed_relay.url(),
        "nip65",
    );
    assert_string_list(
        persisted.nip65.relays,
        &[seed_relay.url(), existing_relay.url(), added_relay.url()],
    );
}

#[test]
fn daemon_relay_edits_preserve_the_previous_edit_on_a_lagging_relay() {
    #[derive(Debug)]
    struct PublishGate {
        entered: tokio::sync::Notify,
        release: tokio::sync::Semaphore,
    }

    #[derive(Debug)]
    struct FirstEditPolicy(Option<Arc<PublishGate>>);

    impl WritePolicy for FirstEditPolicy {
        fn admit_event<'a>(
            &'a self,
            event: &'a nostr::prelude::Event,
            _addr: &'a std::net::SocketAddr,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = WritePolicyResult> + Send + 'a>>
        {
            Box::pin(async move {
                let has_edit = |suffix| {
                    event.tags.iter().any(|tag| {
                        matches!(tag.as_slice(), [name, url] if name == "relay" && url.ends_with(suffix))
                    })
                };
                if event.kind.as_u16() == 10_050
                    && has_edit("/first-edit")
                    && !has_edit("/second-edit")
                {
                    let Some(gate) = &self.0 else {
                        return WritePolicyResult::reject(
                            nostr::prelude::MachineReadablePrefix::Blocked,
                            "lagging replica",
                        );
                    };
                    gate.entered.notify_one();
                    let _permit = gate.release.acquire().await.unwrap();
                }
                WritePolicyResult::Accept
            })
        }
    }

    let gate = Arc::new(PublishGate {
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Semaphore::new(0),
    });
    let current = TestRelay::with_write_policy(FirstEditPolicy(Some(gate.clone())));
    let lagging = TestRelay::with_write_policy(FirstEditPolicy(None));
    let home = tempfile::tempdir().unwrap();
    let alice = create_account_on_relay(home.path(), current.url());
    let bob = create_account_on_relay(home.path(), current.url());
    for kind in [10_002, 10_050] {
        let events = current
            .fetch_events(nostr::prelude::Filter::new().kind(nostr::prelude::Kind::Custom(kind)));
        assert_eq!(events.len(), 2);
        for event in &events {
            lagging.send_event(event);
        }
    }

    let socket = home.path().join("dev").join("wnd.sock");
    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--relay")
            .arg(lagging.url())
            .arg("--secret-store")
            .arg("file")
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            .env("WN_DEV_DISCOVERY_INDEXERS", lagging.url())
    });
    let socket = socket.to_str().unwrap();
    let run = |account: &str, args: &[&str]| {
        let args = [
            "wn",
            "--socket",
            socket,
            "--json",
            "--account",
            account,
            "relays",
        ]
        .into_iter()
        .chain(args.iter().copied())
        .map(std::ffi::OsString::from)
        .collect::<Vec<_>>();
        async move {
            let output = wn_cli::run_from(args).await;
            assert_eq!(output.code, 0, "{} {}", output.stdout, output.stderr);
            serde_json::from_str::<Value>(&output.stdout).unwrap()["result"].clone()
        }
    };
    let first_url = format!("{}/first-edit", current.url());
    let second_url = format!("{}/second-edit", current.url());
    let bob_url = format!("{}/bob-edit", current.url());
    let (first, second, during, unrelated, final_list) = current._runtime.block_on(async {
        tokio::time::timeout(POLL_TIMEOUT, async {
            let mut first = Box::pin(run(&alice, &["add", &first_url, "--type", "inbox"]));
            tokio::select! {
                () = gate.entered.notified() => {}
                output = &mut first => panic!("first edit bypassed the held publication: {output}"),
            }
            let mut second = Box::pin(run(&alice, &["add", &second_url, "--type", "inbox"]));
            let (during, unrelated) = tokio::select! {
                biased;
                output = &mut second => panic!("second edit finished before the first: {output}"),
                results = async {
                    tokio::join!(
                        run(&alice, &["list", "--type", "inbox"]),
                        run(&bob, &["add", &bob_url, "--type", "inbox"]),
                    )
                } => results,
            };
            gate.release.add_permits(1);
            let (first, second) = tokio::join!(first, second);
            let final_list = run(&alice, &["list", "--type", "inbox"]).await;
            (first, second, during, unrelated, final_list)
        })
        .await
        .expect("both relay-list edits and the independent paths finish")
    });
    daemon.stop();
    assert_relay_urls(&during, &[current.url()]);
    assert_relay_urls(&unrelated, &[current.url(), &bob_url]);
    assert_relay_urls(&first, &[current.url(), &first_url]);
    assert_relay_urls(&second, &[current.url(), &first_url, &second_url]);
    assert_relay_urls(&final_list, &[current.url(), &first_url, &second_url]);

    let filter = nostr::prelude::Filter::new()
        .author(nostr::prelude::PublicKey::from_hex(&alice).unwrap())
        .kind(nostr::prelude::Kind::Custom(10_050));
    let published = current
        .fetch_events(filter.clone())
        .into_iter()
        .chain(lagging.fetch_events(filter))
        .max_by_key(|event| event.created_at)
        .expect("at least one relay acknowledged the edited list");
    let relays = published
        .tags
        .iter()
        .filter_map(|tag| match tag.as_slice() {
            [name, relay] if name == "relay" => Some(relay.clone()),
            _ => None,
        })
        .collect();
    assert_string_list(relays, &[current.url(), &first_url, &second_url]);
}

#[test]
fn relays_add_refuses_when_selected_relay_has_no_current_list_event() {
    let seed_relay = TestRelay::new();
    let empty_relay = TestRelay::new();
    let existing_relay = TestRelay::new();
    let added_relay = TestRelay::new();
    let stale_home = tempfile::tempdir().expect("stale tempdir");
    let fresh_home = tempfile::tempdir().expect("fresh tempdir");
    let nsec = generated_nsec();

    let stale_account = import_nsec_account_with_relays(stale_home.path(), &nsec, seed_relay.url());
    let fresh_account = import_nsec_account_with_relays(fresh_home.path(), &nsec, seed_relay.url());
    assert_eq!(stale_account, fresh_account);

    next_event_second();
    let remote_update = run_json_with_relay(
        fresh_home.path(),
        seed_relay.url(),
        &["relays", "add", existing_relay.url(), "--type", "nip65"],
    );
    assert_relay_urls(&remote_update, &[seed_relay.url(), existing_relay.url()]);
    next_event_second();

    let error = run_json_error_with_relay(
        stale_home.path(),
        empty_relay.url(),
        &["relays", "add", added_relay.url(), "--type", "nip65"],
    );
    assert_eq!(error["code"], "replaceable_list_inconclusive");
    assert_eq!(error["list"], "relays:nip65");

    let safe_update = run_json_with_relay(
        stale_home.path(),
        seed_relay.url(),
        &["relays", "add", added_relay.url(), "--type", "nip65"],
    );
    assert_relay_urls(
        &safe_update,
        &[seed_relay.url(), existing_relay.url(), added_relay.url()],
    );

    let verify_home = tempfile::tempdir().expect("verify tempdir");
    let persisted = fetch_remote_relay_status(
        verify_home.path(),
        &stale_account,
        seed_relay.url(),
        "nip65",
    );
    assert_string_list(
        persisted.nip65.relays,
        &[seed_relay.url(), existing_relay.url(), added_relay.url()],
    );
}

#[test]
fn relay_health_local_read_reports_healthy_and_warning_setups_without_dialing() {
    let (relay_a, relay_b, default_relays) = two_default_relays();
    let home = tempfile::tempdir().expect("tempdir");
    let created = create_account_with_relays(home.path(), &default_relays, relay_a.url());
    let account_id = created["account_id"]
        .as_str()
        .expect("account id")
        .to_owned();

    // Healthy two-relay inbox setup via both singular (`relay`) and plural (`relays`) spellings.
    let healthy_json =
        run_json_without_relay(home.path(), &["--account", &account_id, "relay", "health"]);
    assert_eq!(healthy_json["account_id"], account_id);
    assert_eq!(healthy_json["inbox_list"], "published");
    assert_eq!(healthy_json["falls_back_to_defaults"], false);
    assert_eq!(healthy_json["highest_severity"], Value::Null);
    assert_eq!(healthy_json["warnings"], serde_json::json!([]));
    let rows = healthy_json["rows"].as_array().expect("health rows");
    assert_eq!(rows.len(), 2, "{healthy_json}");
    for row in rows {
        assert_eq!(row["state"], "unchecked");
        assert_eq!(row["fault"], Value::Null);
        assert_eq!(row["liveness"], "unknown");
        assert_eq!(row["checked_at_unix"], Value::Null);
        assert_eq!(row["checking"], false);
        let roles = row["roles"].as_array().expect("roles");
        assert!(roles.iter().any(|r| r == "inbox"), "{row}");
    }

    let healthy_plain = run_plain(home.path(), &["--account", &account_id, "relays", "health"]);
    assert!(
        healthy_plain.contains(
            "relay health: inbox_list=published severity=none falls_back_to_defaults=false"
        ),
        "{healthy_plain}"
    );
    assert!(healthy_plain.contains("warnings: none"), "{healthy_plain}");
    assert!(healthy_plain.contains(relay_a.url()), "{healthy_plain}");
    assert!(healthy_plain.contains(relay_b.url()), "{healthy_plain}");

    // Replace the cached inbox list with one allowed relay plus one retired relay:
    // local read must surface both `inbox_relays_not_allowed` (warning) and
    // `single_inbox_relay` (notice) without dialing.
    let retired = format!(
        "wss://{}",
        marmot_app::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );
    {
        let account_home = AccountHome::open(home.path());
        let app = MarmotApp::with_relays_and_account_home_and_config(
            home.path(),
            Vec::new(),
            account_home,
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );
        let next_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_secs()
            + 60;
        let mut lists = AccountRelayListStatus::empty();
        lists.nip65.created_at = next_ts;
        lists.nip65.relays = vec![relay_a.url().to_owned()];
        lists.nip65.write_relays = vec![relay_a.url().to_owned()];
        lists.inbox.created_at = next_ts;
        lists.inbox.relays = vec![relay_a.url().to_owned(), retired.clone()];
        lists.refresh();
        app.directory()
            .remember_directory_relay_lists(&account_id, &lists)
            .expect("store relay lists");
    }

    let warned_json =
        run_json_without_relay(home.path(), &["--account", &account_id, "relays", "health"]);
    assert_eq!(warned_json["inbox_list"], "published");
    assert_eq!(warned_json["falls_back_to_defaults"], false);
    assert_eq!(warned_json["highest_severity"], "warning");
    let retired_row = warned_json["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|row| row["url"] == retired)
        .expect("retired row");
    assert_eq!(retired_row["state"], "not_allowed");
    assert_eq!(retired_row["fault"], "retired");
    let warnings = warned_json["warnings"].as_array().expect("warnings");
    assert_eq!(warnings.len(), 2, "{warned_json}");
    assert_eq!(warnings[0]["kind"], "inbox_relays_not_allowed");
    assert_eq!(warnings[0]["severity"], "warning");
    assert_eq!(warnings[0]["relays"], serde_json::json!([retired]));
    assert_eq!(
        warnings[0]["actions"],
        serde_json::json!(["remove_inbox_relay"])
    );
    assert_eq!(warnings[1]["kind"], "single_inbox_relay");
    assert_eq!(warnings[1]["severity"], "notice");
    assert_eq!(warnings[1]["relays"], serde_json::json!([relay_a.url()]));
    assert_eq!(
        warnings[1]["actions"],
        serde_json::json!(["add_inbox_relay"])
    );

    let warned_plain = run_plain(home.path(), &["--account", &account_id, "relay", "health"]);
    assert!(warned_plain.contains("severity=warning"), "{warned_plain}");
    assert!(
        warned_plain.contains("not allowed (fault=retired, liveness=unknown)"),
        "{warned_plain}"
    );
    assert!(
        warned_plain.contains("[warning] inbox_relays_not_allowed"),
        "{warned_plain}"
    );
    assert!(
        warned_plain.contains("actions=remove_inbox_relay"),
        "{warned_plain}"
    );
    assert!(
        warned_plain.contains("[notice] single_inbox_relay"),
        "{warned_plain}"
    );
    assert!(
        warned_plain.contains("actions=add_inbox_relay"),
        "{warned_plain}"
    );

    // Public-only account: local read works, active `--check` refuses cleanly.
    let public_home = tempfile::tempdir().expect("public tempdir");
    let pub_keys = nostr::prelude::Keys::generate();
    let pub_hex = pub_keys.public_key().to_hex();
    let _ = run_json_with_relay(public_home.path(), relay_a.url(), &["login", &pub_hex]);
    let public_health = run_json_without_relay(
        public_home.path(),
        &["--account", &pub_hex, "relay", "health"],
    );
    assert_eq!(public_health["account_id"], pub_hex);
    assert_eq!(public_health["inbox_list"], "unknown");
    let check_err = run_json_error(
        public_home.path(),
        &["--account", &pub_hex, "relay", "health", "--check"],
    );
    assert_eq!(check_err["code"], "public_account_cannot_sign");
}

#[test]
fn relay_health_check_probes_one_shot_and_through_daemon() {
    let (relay_a, relay_b, default_relays) = two_default_relays();
    let home = tempfile::tempdir().expect("tempdir");
    let created = create_account_with_relays(home.path(), &default_relays, relay_a.url());
    let account_id = created["account_id"]
        .as_str()
        .expect("account id")
        .to_owned();

    // One-shot active probe (no daemon running).
    let checked_json = run_json_without_relay(
        home.path(),
        &["--account", &account_id, "relay", "health", "--check"],
    );
    assert_eq!(checked_json["inbox_list"], "published");
    assert_eq!(checked_json["highest_severity"], Value::Null);
    assert_eq!(checked_json["warnings"], serde_json::json!([]));
    let rows = checked_json["rows"].as_array().expect("checked rows");
    assert_eq!(rows.len(), 2, "{checked_json}");
    for row in rows {
        assert_eq!(row["state"], "healthy", "{row}");
        assert_eq!(row["fault"], Value::Null, "{row}");
        assert!(row["checked_at_unix"].as_u64().is_some(), "{row}");
        assert_eq!(row["checking"], false, "{row}");
    }

    let checked_plain = run_plain(
        home.path(),
        &["--account", &account_id, "relays", "health", "--check"],
    );
    assert!(checked_plain.contains("healthy ("), "{checked_plain}");
    assert!(checked_plain.contains("checked_at="), "{checked_plain}");
    assert!(checked_plain.contains(relay_a.url()), "{checked_plain}");
    assert!(checked_plain.contains(relay_b.url()), "{checked_plain}");

    // Daemon-hosted probe + subsequent daemon local read.
    let socket = home.path().join("dev").join("wnd.sock");
    let socket_str = socket.to_string_lossy().into_owned();
    let _daemon = DaemonGuard::detached(&socket);
    start_daemon_on_relay(home.path(), &socket, relay_a.url());
    wait_for_daemon_worker_startup(home.path(), &socket_str, &account_id);

    // Wait for the daemon worker's own startup inbox check to finish before issuing `--check`.
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        let current = run_json(
            home.path(),
            &[
                "--socket",
                &socket_str,
                "--account",
                &account_id,
                "relays",
                "health",
            ],
        );
        let still_checking = current["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .any(|row| row["checking"] == true);
        if !still_checking {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon startup relay check did not settle: {current}"
        );
        std::thread::sleep(POLL_INTERVAL);
    }

    let daemon_checked = run_json(
        home.path(),
        &[
            "--socket",
            &socket_str,
            "--account",
            &account_id,
            "relay",
            "health",
            "--check",
        ],
    );
    let daemon_rows = daemon_checked["rows"].as_array().expect("daemon rows");
    assert_eq!(daemon_rows.len(), 2, "{daemon_checked}");
    for row in daemon_rows {
        assert_eq!(row["state"], "healthy", "{row}");
        assert!(row["checked_at_unix"].as_u64().is_some(), "{row}");
        assert_eq!(row["checking"], false, "{row}");
    }

    // Subsequent local read through the daemon preserves the worker's cached check results.
    let daemon_local = run_json(
        home.path(),
        &[
            "--socket",
            &socket_str,
            "--account",
            &account_id,
            "relays",
            "health",
        ],
    );
    for row in daemon_local["rows"].as_array().expect("daemon local rows") {
        assert_eq!(row["state"], "healthy", "{row}");
        assert!(row["checked_at_unix"].as_u64().is_some(), "{row}");
    }

    stop_daemon_cleanly(&socket);
}

#[test]
fn daemon_relay_health_check_reports_relay_check_running_while_probe_in_flight() {
    let relay = TestRelay::new();
    let home = tempfile::tempdir().expect("tempdir");
    let created = create_account_with_relays(home.path(), relay.url(), relay.url());
    let account_id = created["account_id"]
        .as_str()
        .expect("account id")
        .to_owned();

    // A silent TCP listener accepts connections and holds them open so the
    // daemon worker's inbox probe remains in flight long enough to assert
    // `checking: true` and `AppError::RelayCheckRunning`.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind holding listener");
    listener
        .set_nonblocking(true)
        .expect("nonblocking holding listener");
    let holder_url = format!(
        "ws://{}",
        listener.local_addr().expect("holding listener addr")
    );
    let (stop_tx, stop_rx) = std_mpsc::channel::<()>();
    let holder_thread = std::thread::spawn(move || {
        let mut held = Vec::new();
        while stop_rx.try_recv().is_err() {
            match listener.accept() {
                Ok((stream, _)) => held.push(stream),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        drop(held);
    });

    {
        let account_home = AccountHome::open(home.path());
        let app = MarmotApp::with_relays_and_account_home_and_config(
            home.path(),
            vec![relay.url().to_owned()],
            account_home,
            marmot_app::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );
        let next_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_secs()
            + 60;
        let mut lists = AccountRelayListStatus::empty();
        lists.nip65.created_at = next_ts;
        lists.nip65.relays = vec![relay.url().to_owned()];
        lists.nip65.write_relays = vec![relay.url().to_owned()];
        lists.inbox.created_at = next_ts;
        lists.inbox.relays = vec![holder_url.clone()];
        lists.refresh();
        app.directory()
            .remember_directory_relay_lists(&account_id, &lists)
            .expect("store holding inbox relay");
    }

    let socket = home.path().join("dev").join("wnd.sock");
    let socket_str = socket.to_string_lossy().into_owned();
    let _daemon = DaemonGuard::detached(&socket);
    start_daemon_on_relay(home.path(), &socket, relay.url());

    // Wait until the daemon reports the holding inbox relay as actively checking.
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        let snapshot = run_json(
            home.path(),
            &[
                "--socket",
                &socket_str,
                "--account",
                &account_id,
                "relays",
                "health",
            ],
        );
        let checking = snapshot["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .any(|row| row["url"] == holder_url && row["checking"] == true);
        if checking {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon never reported holding relay as checking: {snapshot}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let err = run_json_error(
        home.path(),
        &[
            "--socket",
            &socket_str,
            "--account",
            &account_id,
            "relay",
            "health",
            "--check",
        ],
    );
    assert_eq!(err["code"], "relay_check_running", "{err}");
    assert_eq!(err["safe_to_retry"], true, "{err}");
    assert_eq!(err["repair"]["status"], "wn relays health", "{err}");

    stop_daemon_cleanly(&socket);
    let _ = stop_tx.send(());
    holder_thread.join().expect("join holding listener thread");
}

#[test]
fn profile_update_merges_provided_flags_with_current_published_profile() {
    let relay = TestRelay::new();
    let home = tempfile::tempdir().expect("tempdir");

    // Account creation with a fresh key publishes a default pseudonym profile
    // (name + display_name). A partial `profile update` must preserve those
    // fields while setting only the flag the caller passed.
    let created = create_account_with_relays(home.path(), relay.url(), relay.url());
    let account = created["account_id"]
        .as_str()
        .expect("created account id")
        .to_owned();
    let original_name = created["profile"]["name"]
        .as_str()
        .expect("seeded profile name")
        .to_owned();
    let original_display_name = created["profile"]["display_name"]
        .as_str()
        .expect("seeded display name")
        .to_owned();

    let updated = run_json_with_relay(
        home.path(),
        relay.url(),
        &["profile", "update", "--about", "hello world"],
    );
    assert_eq!(updated["profile"]["about"], "hello world");
    assert_eq!(updated["profile"]["name"], original_name);
    assert_eq!(updated["profile"]["display_name"], original_display_name);

    // The merged result is what actually lands on the relay, not a profile
    // containing only the --about field.
    let verify_home = tempfile::tempdir().expect("verify tempdir");
    let persisted = fetch_remote_profile(verify_home.path(), &account, relay.url());
    assert_eq!(persisted.about.as_deref(), Some("hello world"));
    assert_eq!(persisted.name.as_deref(), Some(original_name.as_str()));
    assert_eq!(
        persisted.display_name.as_deref(),
        Some(original_display_name.as_str())
    );
}

#[test]
fn profile_update_rejects_when_no_field_flags_are_provided() {
    let relay = TestRelay::new();
    let home = tempfile::tempdir().expect("tempdir");

    let created = create_account_with_relays(home.path(), relay.url(), relay.url());
    let account = created["account_id"]
        .as_str()
        .expect("created account id")
        .to_owned();
    let original_name = created["profile"]["name"]
        .as_str()
        .expect("seeded profile name")
        .to_owned();

    // A no-flags `profile update` would otherwise publish an empty {} and wipe
    // the profile. It must be rejected without publishing anything.
    let error = run_json_error_with_relay(home.path(), relay.url(), &["profile", "update"]);
    assert_eq!(error["code"], "empty_profile_update");

    // The published profile is untouched.
    let verify_home = tempfile::tempdir().expect("verify tempdir");
    let persisted = fetch_remote_profile(verify_home.path(), &account, relay.url());
    assert_eq!(persisted.name.as_deref(), Some(original_name.as_str()));
}

#[test]
fn profile_update_refuses_when_selected_relay_has_no_current_profile() {
    let seed_relay = TestRelay::new();
    let empty_relay = TestRelay::new();
    let home = tempfile::tempdir().expect("tempdir");

    // The default profile is published to seed_relay during account creation.
    let created = create_account_with_relays(home.path(), seed_relay.url(), seed_relay.url());
    let account = created["account_id"]
        .as_str()
        .expect("created account id")
        .to_owned();
    let original_name = created["profile"]["name"]
        .as_str()
        .expect("seeded profile name")
        .to_owned();

    // Updating against a relay that has no current profile event must refuse
    // rather than clobber the profile with a partial replacement.
    let error = run_json_error_with_relay(
        home.path(),
        empty_relay.url(),
        &["profile", "update", "--about", "from empty relay"],
    );
    assert_eq!(error["code"], "profile_update_inconclusive");

    // Retrying against the relay that holds the current profile succeeds and
    // merges correctly.
    let safe_update = run_json_with_relay(
        home.path(),
        seed_relay.url(),
        &["profile", "update", "--about", "from seed relay"],
    );
    assert_eq!(safe_update["profile"]["about"], "from seed relay");
    assert_eq!(safe_update["profile"]["name"], original_name);

    let verify_home = tempfile::tempdir().expect("verify tempdir");
    let persisted = fetch_remote_profile(verify_home.path(), &account, seed_relay.url());
    assert_eq!(persisted.about.as_deref(), Some("from seed relay"));
    assert_eq!(persisted.name.as_deref(), Some(original_name.as_str()));
}

#[test]
fn account_import_requires_explicit_repair_before_publishing_missing_relay_lists() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = TestRelay::new();
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let error = run_json_error_with_stdin(
        home.path(),
        &[
            "account",
            "create",
            "--nsec-stdin",
            "--default-relays",
            relay.url(),
            "--bootstrap-relays",
            relay.url(),
        ],
        &format!("{nsec}\n"),
    );

    assert_eq!(error["code"], "missing_relay_lists");
    assert_eq!(error["missing"], serde_json::json!(["nip65", "inbox"]));
    assert_eq!(
        error["repair"]["publish_missing"],
        "--publish-missing-relay-lists"
    );
    assert!(!error.to_string().contains(nsec));

    let listed = run_json(home.path(), &["account", "list"]);
    assert_eq!(listed["accounts"], serde_json::json!([]));
}

#[test]
fn account_import_rejects_invalid_relay_before_creating_account() {
    let home = tempfile::tempdir().expect("tempdir");
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let error = run_json_error_with_stdin(
        home.path(),
        &[
            "account",
            "create",
            "--nsec-stdin",
            "--default-relays",
            "not-a-relay-url",
        ],
        &format!("{nsec}\n"),
    );
    assert_eq!(error["code"], "invalid_relay_url");
    assert!(!error.to_string().contains(nsec));

    let listed = run_json(home.path(), &["account", "list"]);
    assert_eq!(listed["accounts"], serde_json::json!([]));
}

#[test]
fn account_relay_lists_checks_a_pubkey_from_bootstrap_relays() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();
    let (_default_relay_a, _default_relay_b, default_relays) = two_default_relays();

    let created = create_account_with_relays(home.path(), &default_relays, relay);
    let account_id = created["account_id"].as_str().expect("account id");

    let checked = run_json(
        home.path(),
        &[
            "account",
            "relay-lists",
            account_id,
            "--bootstrap-relays",
            relay,
        ],
    );

    assert_eq!(checked["account_id"], account_id);
    assert_eq!(checked["relay_lists"]["complete"], true);
    assert_eq!(
        checked["relay_lists"]["bootstrap_relays"],
        serde_json::json!([relay])
    );
}

#[test]
fn key_package_fetches_latest_package_via_relay_list_discovery() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();

    let created = create_account_with_relays(home.path(), relay, relay);
    let account_id = created["account_id"].as_str().expect("account id");

    let published = run_json(home.path(), &["--account", account_id, "keys", "publish"]);
    let published_bytes = published["key_package_bytes"].as_u64().expect("bytes");
    assert!(published_bytes > 0);

    let fetched = run_json(
        home.path(),
        &["keys", "fetch", account_id, "--bootstrap-relays", relay],
    );

    assert_eq!(fetched["account_id"], account_id);
    // `keys publish` reports the `0x0001` KeyPackage and `keys fetch` the
    // account's latest, its `0x0020` one on the shipped default (#3973):
    // each matches the current row of its own slot.
    let listed = run_json(home.path(), &["--account", account_id, "keys", "list"]);
    let primary_slot = primary_key_package_slot(&run_json(
        home.path(),
        &["--account", account_id, "keys", "maintenance-status"],
    ));
    assert_eq!(
        current_relay_row(&listed, &primary_slot)["key_package_bytes"].as_u64(),
        Some(published_bytes)
    );
    assert_eq!(
        current_relay_row(
            &listed,
            fetched["key_package_id"].as_str().expect("fetched slot")
        )["key_package_bytes"],
        fetched["key_package_bytes"]
    );
    assert_eq!(
        fetched["relay_lists"]["nip65"]["relays"],
        serde_json::json!([relay])
    );
    assert_eq!(fetched["source_relays"], serde_json::json!([relay]));
}

#[test]
fn keys_publish_republishes_create_identity_key_package_under_stable_slot() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();

    let created = run_json_with_relay(home.path(), relay, &["create-identity"]);
    let account_id = created["account_id"].as_str().expect("account id");
    let first = run_json(
        home.path(),
        &["keys", "fetch", account_id, "--bootstrap-relays", relay],
    );
    // `keys publish` republishes the `0x0001` KeyPackage, while `keys fetch`
    // reports the account's latest, its `0x0020` one on the shipped default
    // (#3973): compare the republished one with its own slot's current row.
    let primary_slot = primary_key_package_slot(&run_json(
        home.path(),
        &["--account", account_id, "keys", "maintenance-status"],
    ));
    let primary_before = current_relay_row(
        &run_json(home.path(), &["--account", account_id, "keys", "list"]),
        &primary_slot,
    );

    let republished = run_json(home.path(), &["--account", account_id, "keys", "publish"]);
    let second = run_json(
        home.path(),
        &["keys", "fetch", account_id, "--bootstrap-relays", relay],
    );
    let primary_after = current_relay_row(
        &run_json(home.path(), &["--account", account_id, "keys", "list"]),
        &primary_slot,
    );

    assert_eq!(
        republished["key_package_bytes"],
        primary_before["key_package_bytes"]
    );
    assert_eq!(
        primary_after["key_package_event_id"],
        primary_before["key_package_event_id"]
    );
    assert_eq!(
        primary_after["key_package_ref"],
        primary_before["key_package_ref"]
    );
    assert_eq!(second["key_package_bytes"], first["key_package_bytes"]);
    assert_eq!(second["key_package_id"], first["key_package_id"]);
    assert_eq!(second["key_package_ref"], first["key_package_ref"]);
    assert_eq!(
        second["key_package_event_id"],
        first["key_package_event_id"]
    );
    assert!(
        first["key_package_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
    assert!(
        second["key_package_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
}

#[test]
fn keys_rotate_changes_ref_and_publish_republishes_current_ref() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();

    let created = run_json_with_relay(home.path(), relay, &["create-identity"]);
    let account_id = created["account_id"].as_str().expect("account id");
    // `keys rotate` and `keys publish` report on the `0x0001` KeyPackage;
    // `keys fetch` reports the account's latest, its `0x0020` one on the
    // shipped default (#3973). Follow the `0x0001` slot's current row.
    let primary_slot = primary_key_package_slot(&run_json(
        home.path(),
        &["--account", account_id, "keys", "maintenance-status"],
    ));
    let primary_row = || {
        current_relay_row(
            &run_json(home.path(), &["--account", account_id, "keys", "list"]),
            &primary_slot,
        )
    };
    let first = primary_row();

    let rotated = run_json(home.path(), &["--account", account_id, "keys", "rotate"]);
    assert_eq!(rotated["rotated"], true);
    let second = primary_row();
    run_json(home.path(), &["--account", account_id, "keys", "publish"]);
    let third = primary_row();
    // The relay fetch reports the current KeyPackage of the slot it names.
    let fetched = run_json(
        home.path(),
        &["keys", "fetch", account_id, "--bootstrap-relays", relay],
    );
    let fetched_slot = fetched["key_package_id"].as_str().expect("fetched slot");
    assert_eq!(
        fetched["key_package_event_id"],
        current_relay_row(
            &run_json(home.path(), &["--account", account_id, "keys", "list"]),
            fetched_slot,
        )["key_package_event_id"]
    );

    assert_eq!(second["key_package_id"], first["key_package_id"]);
    assert_ne!(second["key_package_ref"], first["key_package_ref"]);
    assert_ne!(
        second["key_package_event_id"],
        first["key_package_event_id"]
    );
    assert_eq!(second["key_package_bytes"], rotated["key_package_bytes"]);
    assert_eq!(third["key_package_bytes"], second["key_package_bytes"]);
    assert_eq!(third["key_package_id"], second["key_package_id"]);
    assert_eq!(third["key_package_ref"], second["key_package_ref"]);
    assert_eq!(
        third["key_package_event_id"],
        second["key_package_event_id"]
    );
    assert!(
        third["key_package_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
}

#[test]
fn global_account_selects_subject_for_keys_fetch_and_relay_lists() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();

    let created = create_account_with_relays(home.path(), relay, relay);
    let account_id = created["account_id"].as_str().expect("account id");

    let relay_lists = run_json(
        home.path(),
        &[
            "--account",
            account_id,
            "account",
            "relay-lists",
            "--bootstrap-relays",
            relay,
        ],
    );
    assert_eq!(relay_lists["account_id"], account_id);
    assert_eq!(relay_lists["relay_lists"]["complete"], true);

    let published = run_json(home.path(), &["--account", account_id, "keys", "publish"]);
    let fetched = run_json(home.path(), &["--account", account_id, "keys", "fetch"]);
    assert_eq!(fetched["account_id"], account_id);
    // `keys publish` reports the `0x0001` KeyPackage and `keys fetch` the
    // account's latest, its `0x0020` one on the shipped default (#3973):
    // each matches the current row of its own slot.
    let listed = run_json(home.path(), &["--account", account_id, "keys", "list"]);
    let primary_slot = primary_key_package_slot(&run_json(
        home.path(),
        &["--account", account_id, "keys", "maintenance-status"],
    ));
    assert_eq!(
        current_relay_row(&listed, &primary_slot)["key_package_bytes"],
        published["key_package_bytes"]
    );
    assert_eq!(
        current_relay_row(
            &listed,
            fetched["key_package_id"].as_str().expect("fetched slot")
        )["key_package_bytes"],
        fetched["key_package_bytes"]
    );
}

#[test]
fn keys_namespace_uses_account_resolution() {
    let home = tempfile::tempdir().expect("tempdir");

    let account_id = create_account(home.path());

    let published = run_json(home.path(), &["keys", "publish"]);
    assert_eq!(published["account_id"], account_id);
    assert!(published["key_package_bytes"].as_u64().unwrap() > 0);
}

#[test]
fn keys_list_reports_startup_published_key_package() {
    let home = tempfile::tempdir().expect("tempdir");

    let account_id = create_account(home.path());

    let listed = run_json(home.path(), &["--account", &account_id, "keys", "list"]);
    assert_eq!(listed["account_id"], account_id);
    let keys = listed["keys"].as_array().expect("keys array");
    // One startup-published KeyPackage per suite the device operates, each in
    // its own slot: `0x0001` and `0x0020` on the shipped default (#3973).
    assert_eq!(
        keys.len(),
        2,
        "expected the startup-published key packages, got {keys:?}"
    );
    assert_ne!(keys[0]["key_package_id"], keys[1]["key_package_id"]);
    for key in keys {
        assert_eq!(key["account_id"], account_id);
        assert!(
            key["key_package_event_id"]
                .as_str()
                .is_some_and(|event_id| !event_id.is_empty())
        );
        assert_eq!(key["local"], true);
        assert_eq!(
            key["relay"], true,
            "expected startup-published key package to remain relay-visible: {keys:?}"
        );
    }
}

#[test]
fn keys_list_reports_published_key_package() {
    let home = tempfile::tempdir().expect("tempdir");

    let account_id = create_account(home.path());
    run_json(home.path(), &["--account", &account_id, "keys", "publish"]);

    // With a published KeyPackage on the reachable relay, `keys list` must
    // surface the merged local+relay row for the current package rather than
    // returning an empty list or a separate retained duplicate.
    let listed = run_json(home.path(), &["--account", &account_id, "keys", "list"]);
    assert_eq!(listed["account_id"], account_id);
    let keys = listed["keys"].as_array().expect("keys array");
    // One merged row per slot: `0x0001` and `0x0020` on the shipped default
    // (#3973).
    assert_eq!(
        keys.len(),
        2,
        "expected one merged current key package inventory row per slot, got {keys:?}"
    );
    assert_ne!(keys[0]["key_package_id"], keys[1]["key_package_id"]);
    for published in keys {
        assert_eq!(published["account_id"], account_id);
        assert!(
            published["key_package_event_id"]
                .as_str()
                .is_some_and(|event_id| !event_id.is_empty())
        );
        assert_eq!(published["local"], true);
        assert_eq!(published["relay"], true);
    }
}

#[test]
fn keys_list_after_rotate_keeps_one_current_row() {
    let home = tempfile::tempdir().expect("tempdir");
    let account_id = create_account(home.path());
    run_json(home.path(), &["--account", &account_id, "keys", "publish"]);
    run_json(home.path(), &["--account", &account_id, "keys", "rotate"]);

    let listed = run_json(home.path(), &["--account", &account_id, "keys", "list"]);
    let keys = listed["keys"].as_array().expect("keys array");
    let relay_rows = keys
        .iter()
        .filter(|key| key["relay"] == true)
        .collect::<Vec<_>>();
    // One current row per slot: `0x0001` and `0x0020` on the shipped
    // default, both rotated (#3973).
    assert_eq!(
        relay_rows.len(),
        2,
        "rotate must keep one current relay inventory row per slot"
    );
    assert_ne!(
        relay_rows[0]["key_package_id"],
        relay_rows[1]["key_package_id"]
    );
    for row in &relay_rows {
        assert!(
            row["key_package_event_id"]
                .as_str()
                .is_some_and(|event_id| !event_id.is_empty())
        );
    }

    let delete_all = run_json(
        home.path(),
        &["--account", &account_id, "keys", "delete-all", "--confirm"],
    );
    assert!(
        delete_all["deleted_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert_eq!(delete_all["failed_count"], 0);
}

#[test]
fn keys_delete_and_delete_all_use_runtime_relay_deletion() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = TestRelay::new();
    let relay_url = relay.url();

    let account_id = create_account_with_real_relay(home.path(), relay_url);
    run_json(home.path(), &["--account", &account_id, "keys", "publish"]);
    let listed = run_json(home.path(), &["--account", &account_id, "keys", "list"]);
    let event_id = listed["keys"]
        .as_array()
        .expect("keys array")
        .iter()
        .find(|key| key["relay"] == true)
        .expect("relay-visible key package")["key_package_event_id"]
        .as_str()
        .expect("key package event id")
        .to_owned();

    let deleted = run_json(
        home.path(),
        &["--account", &account_id, "keys", "delete", &event_id],
    );
    assert_eq!(deleted["event_id"], event_id);
    assert_eq!(deleted["deleted"], true);
    assert!(
        deleted["accepted_relays"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );

    // NIP-09 prevents republishing the deleted authored event. Mint the
    // explicit replacement before exercising delete-all.
    run_json(home.path(), &["--account", &account_id, "keys", "rotate"]);
    let delete_all = run_json(
        home.path(),
        &["--account", &account_id, "keys", "delete-all", "--confirm"],
    );
    assert!(
        delete_all["deleted_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert!(
        delete_all["accepted_relays"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert_eq!(delete_all["failed"], serde_json::json!([]));
    assert_eq!(delete_all["failed_count"], 0);
}

#[test]
fn keys_delete_all_attempts_current_and_superseded_same_slot_events() {
    let (current_policy, lagging_policy) = RecordingKind5WritePolicy::pair();
    let current = TestRelay::with_write_policy(current_policy.clone());
    let lagging = TestRelay::with_write_policy(lagging_policy.clone());
    let home = tempfile::tempdir().expect("tempdir");
    let account_id = create_account_with_real_relay(home.path(), current.url());

    let listed = run_json_with_relay(
        home.path(),
        current.url(),
        &["--account", &account_id, "keys", "list"],
    );
    // The `0x0001` slot's key. `keys rotate` also replaces the `0x0020` one
    // in its own slot on the shipped default, which the lagging relay never
    // sees: this test follows the `0x0001` slot (#3973).
    let primary_slot = primary_key_package_slot(&run_json_with_relay(
        home.path(),
        current.url(),
        &["--account", &account_id, "keys", "maintenance-status"],
    ));
    let older = current_relay_row(&listed, &primary_slot);
    let older_id = older["key_package_event_id"]
        .as_str()
        .expect("older event id")
        .to_owned();
    let older_events = current.key_package_events(&account_id);
    let older_event = older_events
        .iter()
        .find(|event| event.id.to_hex() == older_id)
        .expect("current relay still holds the older event")
        .clone();
    lagging.send_event(&older_event);

    run_json_with_relay(
        home.path(),
        current.url(),
        &["--account", &account_id, "keys", "rotate"],
    );
    // Evict the superseded event from the current relay only. The lagging copy
    // remains so delete-all can still observe both IDs while the current
    // listing has a single winner.
    run_json_with_relay(
        home.path(),
        current.url(),
        &["--account", &account_id, "keys", "delete", &older_id],
    );
    run_json_with_relay(
        home.path(),
        current.url(),
        &[
            "--account",
            &account_id,
            "relays",
            "add",
            lagging.url(),
            "--type",
            "nip65",
        ],
    );

    let listed = run_json_with_relay(
        home.path(),
        current.url(),
        &["--account", &account_id, "keys", "list"],
    );
    let keys = listed["keys"].as_array().expect("keys array");
    let relay_rows = keys
        .iter()
        .filter(|key| key["relay"] == true && key["key_package_id"] == older["key_package_id"])
        .collect::<Vec<_>>();
    assert_eq!(
        relay_rows.len(),
        1,
        "Published listing must keep one current same-slot row"
    );
    let newer_id = relay_rows[0]["key_package_event_id"]
        .as_str()
        .expect("newer event id")
        .to_owned();
    assert_ne!(
        newer_id, older_id,
        "rotate must mint a distinct current event id"
    );
    let local_only_ids = keys
        .iter()
        .filter(|key| key["relay"] != true)
        .filter_map(|key| key["key_package_event_id"].as_str())
        .filter(|event_id| event_id.is_empty() || (*event_id != older_id && *event_id != newer_id))
        .map(ToOwned::to_owned)
        .collect::<BTreeSet<_>>();

    assert_eq!(
        current
            .key_package_events(&account_id)
            .iter()
            .filter(|event| event.tags.identifier().as_deref() == Some(primary_slot.as_str()))
            .map(|event| event.id.to_hex())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([newer_id.clone()]),
        "current relay must keep only the rotated winner after the superseded id is evicted"
    );
    assert_eq!(
        lagging
            .key_package_events(&account_id)
            .iter()
            .map(|event| event.id.to_hex())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([older_id.clone()]),
        "lagging relay must keep the superseded same-slot event"
    );
    let history = {
        let app = MarmotApp::with_relays(
            home.path(),
            vec![current.url().to_owned(), lagging.url().to_owned()],
        );
        let runtime = tokio::runtime::Runtime::new().expect("history runtime");
        runtime
            .block_on(app.account_key_package_relay_events(
                &account_id,
                vec![
                    TransportEndpoint(current.url().to_owned()),
                    TransportEndpoint(lagging.url().to_owned()),
                ],
            ))
            .expect("observe current and superseded relay history")
    };
    let (primary_history, other_slots): (Vec<_>, Vec<_>) = history
        .iter()
        .partition(|event| event.key_package_id == primary_slot);
    assert_eq!(
        primary_history
            .iter()
            .map(|event| event.key_package_event_id.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([older_id.as_str(), newer_id.as_str()]),
        "history must expose both same-slot event ids"
    );
    assert_eq!(
        primary_history
            .iter()
            .filter(|event| event.is_current)
            .map(|event| event.key_package_event_id.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([newer_id.as_str()]),
        "only the rotated winner is current in the observed window"
    );
    // The `0x0020` slot's current event, which delete-all deletes as well.
    let other_slot_ids = other_slots
        .iter()
        .map(|event| event.key_package_event_id.clone())
        .collect::<BTreeSet<_>>();
    assert!(
        other_slots.iter().all(|event| event.is_current),
        "the other slot's event was replaced in place on the current relay"
    );

    // Reject the superseded id on every deletion endpoint after setup so a
    // later current-relay ACK cannot hide the required failed-event case.
    current_policy.reject_target(&older_id);
    let baseline_attempts = current_policy.attempt_count();

    let unconfirmed = run_json_error_with_relay(
        home.path(),
        current.url(),
        &["--account", &account_id, "keys", "delete-all"],
    );
    assert_eq!(unconfirmed["code"], "confirmation_required");
    assert_eq!(unconfirmed["flag"], "--confirm");
    assert_eq!(
        current_policy.attempt_count(),
        baseline_attempts,
        "confirmation must fail before any delete-all publication"
    );

    let delete_all = run_json_with_relay(
        home.path(),
        current.url(),
        &["--account", &account_id, "keys", "delete-all", "--confirm"],
    );
    let deleted_ids = delete_all["deleted"]
        .as_array()
        .expect("deleted array")
        .iter()
        .map(|row| {
            row["event_id"]
                .as_str()
                .expect("deleted event id")
                .to_owned()
        })
        .collect::<Vec<_>>();
    let failed_ids = delete_all["failed"]
        .as_array()
        .expect("failed array")
        .iter()
        .map(|row| {
            row["event_id"]
                .as_str()
                .expect("failed event id")
                .to_owned()
        })
        .collect::<Vec<_>>();
    let attempted_ids = deleted_ids
        .iter()
        .chain(failed_ids.iter())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut expected_attempts = BTreeSet::from([older_id.clone(), newer_id.clone()]);
    expected_attempts.extend(other_slot_ids.iter().cloned());
    assert_eq!(
        attempted_ids, expected_attempts,
        "delete-all must attempt the current and superseded ids exactly once: {delete_all}"
    );
    let mut expected_deleted = BTreeSet::from([newer_id.clone()]);
    expected_deleted.extend(other_slot_ids.iter().cloned());
    assert_eq!(
        deleted_ids.iter().cloned().collect::<BTreeSet<_>>(),
        expected_deleted,
        "the current winners must be the only successful delete-all targets: {delete_all}"
    );
    assert_eq!(
        failed_ids.iter().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([older_id.clone()]),
        "the superseded id must be reported failed, not falsely successful: {delete_all}"
    );
    assert_eq!(
        deleted_ids.len(),
        expected_deleted.len(),
        "each current event deleted once: {delete_all}"
    );
    assert_eq!(
        failed_ids.len(),
        1,
        "exactly one failed event: {delete_all}"
    );
    assert_eq!(delete_all["deleted_count"], expected_deleted.len());
    assert_eq!(delete_all["failed_count"], 1);
    assert!(
        delete_all["failed"][0]["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty()),
        "failed-event attribution must include a nonempty error: {delete_all}"
    );
    assert!(
        delete_all["accepted_relays"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    for local_only_id in &local_only_ids {
        assert!(
            !deleted_ids.contains(local_only_id) && !failed_ids.contains(local_only_id),
            "local-only rows must not become delete-all targets"
        );
    }

    let fresh_attempts = current_policy.attempts_since(baseline_attempts);
    let fresh_targets = fresh_attempts
        .iter()
        .map(|(_, target, _)| target.clone())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        fresh_targets, expected_attempts,
        "delete-all must publish every id after the pre-delete-all baseline"
    );
    assert!(
        fresh_attempts
            .iter()
            .any(|(relay, target, accepted)| relay == "current"
                && target == &newer_id
                && *accepted),
        "the current target must be accepted on its supplied endpoint"
    );
    assert!(
        fresh_attempts
            .iter()
            .any(|(_, target, accepted)| target == &older_id && !*accepted),
        "the superseded target must be rejected on a supplied deletion endpoint"
    );
    assert!(
        current
            .kind5_targets()
            .iter()
            .any(|target| target == &newer_id),
        "the accepted current deletion must be stored on the current relay"
    );
}

#[test]
fn legacy_or_duplicate_command_shapes_are_not_supported() {
    let home = tempfile::tempdir().expect("tempdir");

    assert_eq!(
        run_json_error(home.path(), &["key-package", "publish"])["code"],
        "usage"
    );
    assert_eq!(
        run_json_error(home.path(), &["directory", "get", "--pubkey", "00"])["code"],
        "usage"
    );
    assert_eq!(
        run_json_error(
            home.path(),
            &["account", "import", "alice", "--nsec", "nsec1"]
        )["code"],
        "usage"
    );
    assert_eq!(
        run_json_error(home.path(), &["group", "list"])["code"],
        "usage"
    );
    assert_eq!(
        run_json_error(home.path(), &["group", "show", "00"])["code"],
        "usage"
    );
    assert_eq!(
        run_json_error(home.path(), &["keys", "publish", "--account", "bob"])["code"],
        "usage"
    );
    assert_eq!(
        run_json_error(home.path(), &["group", "create", "--name", "general"])["code"],
        "usage"
    );
    assert_eq!(
        run_json_error(home.path(), &["group", "invite", "00", "--member", "bob"])["code"],
        "usage"
    );
}

#[test]
fn account_resolution_errors_are_stable_json_contracts() {
    let home = tempfile::tempdir().expect("tempdir");

    let missing = run_json_error(home.path(), &["keys", "publish"]);
    assert_eq!(missing["code"], "missing_account");
    assert_eq!(missing["repair"]["select"], "--account <npub-or-hex>");

    create_account(home.path());
    create_account(home.path());

    let multiple = run_json_error(home.path(), &["keys", "publish"]);
    assert_eq!(multiple["code"], "multiple_accounts");
    assert_eq!(multiple["repair"]["env"], "WN_ACCOUNT");

    let unknown = run_json_error(
        home.path(),
        &["--account", "not-a-pubkey", "keys", "publish"],
    );
    assert_eq!(unknown["code"], "invalid_public_key");
}

#[test]
fn positional_group_and_message_commands_use_global_or_env_account() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");

    let bob_join = run_json_with_env(home.path(), &["sync"], &[("WN_ACCOUNT", &bob)]);
    if bob_join["joined_groups"][0].is_null() {
        let chats = run_json_with_env(home.path(), &["chats", "list"], &[("WN_ACCOUNT", &bob)]);
        assert!(
            chats["chats"]
                .as_array()
                .is_some_and(|chats| chats.iter().any(|chat| chat["group_id"] == group_id))
        );
    } else {
        assert_eq!(bob_join["joined_groups"][0], group_id);
    }

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            group_id,
            "hello bob",
        ],
    );

    let bob_sync = run_json_with_env(home.path(), &["sync"], &[("WN_ACCOUNT", &bob)]);
    if bob_sync["messages"][0]["plaintext"].is_null() {
        let messages =
            run_json_with_env(home.path(), &["message", "list"], &[("WN_ACCOUNT", &bob)]);
        assert!(
            message_plaintexts(&messages)
                .iter()
                .any(|message| message == "hello bob")
        );
    } else {
        assert_eq!(bob_sync["messages"][0]["plaintext"], "hello bob");
    }
}

#[test]
fn messages_subscribe_streams_initial_messages_from_daemon() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "agent", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    run_json(home.path(), &["--account", &bob, "sync"]);

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            group_id,
            "hello",
            "bob",
        ],
    );
    run_json(home.path(), &["--account", &bob, "sync"]);

    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            // Daemon tests drive an in-process test relay at loopback; production
            // rejects non-public relay hosts unless this dev gate is set.
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            // Instant convergence settlement (dev/test) so the daemon surfaces
            // synced state without waiting on the pinned quiescence window.
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });

    let subscription = spawn_json_subscription(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "subscribe",
            group_id,
            "--limit",
            "20",
        ],
    );
    let initial = subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "InitialMessage"
            && line["result"]["type"] == "message"
            && line["result"]["message"]["plaintext"] == "hello bob"
    });
    assert_eq!(initial["result"]["message"]["group_id"], group_id);

    drop(subscription);
    daemon.stop();
}

#[test]
fn daemon_defaults_create_identities_and_deliver_messages_without_manual_sync_or_relay_env() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");

    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            // Daemon tests drive an in-process test relay at loopback; production
            // rejects non-public relay hosts unless this dev gate is set.
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            // Instant convergence settlement (dev/test) so the daemon surfaces
            // synced state without waiting on the pinned quiescence window.
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });

    let alice_created = run_json_without_relay(home.path(), &["create-identity"]);
    let bob_created = run_json_without_relay(home.path(), &["create-identity"]);
    assert_eq!(alice_created["relay_lists"]["complete"], true);
    assert_eq!(bob_created["relay_lists"]["complete"], true);
    assert_eq!(alice_created["key_package"]["published"], true);
    assert_eq!(bob_created["key_package"]["published"], true);
    assert!(
        alice_created["key_package"]["bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0)
    );
    assert!(
        bob_created["key_package"]["bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0)
    );
    let alice = alice_created["account_id"].as_str().expect("alice id");
    let bob = bob_created["account_id"].as_str().expect("bob id");

    let created_group = run_json_without_relay(
        home.path(),
        &["--account", alice, "groups", "create", "agent", bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");

    poll_json_without_relay_until(
        home.path(),
        &["--account", bob, "chats", "list"],
        Duration::from_secs(20),
        |chats| {
            chats
                .get("chats")
                .and_then(Value::as_array)
                .is_some_and(|chats| chats.iter().any(|chat| chat["group_id"] == group_id))
        },
    );

    let subscription = spawn_json_subscription_without_relay(
        home.path(),
        &[
            "--account",
            bob,
            "messages",
            "subscribe",
            group_id,
            "--limit",
            "20",
        ],
    );
    run_json_without_relay(
        home.path(),
        &[
            "--account",
            alice,
            "messages",
            "send",
            group_id,
            "readiness",
            "probe",
        ],
    );
    subscription.wait_for(Duration::from_secs(15), |line| {
        matches!(
            line["result"]["trigger"].as_str(),
            Some("MessageReceived" | "InitialMessage")
        ) && line["result"]["type"] == "message"
            && line["result"]["message"]["plaintext"] == "readiness probe"
    });

    drop(subscription);
    daemon.stop();
}

#[test]
fn message_send_accepts_hyphen_leading_text_after_group_flag() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            "--starts-with-dash",
        ],
    );

    let bob_sync = sync_until_message(home.path(), test_relay_url(), &bob, "--starts-with-dash");
    assert_eq!(bob_sync["messages"][0]["plaintext"], "--starts-with-dash");
}

#[test]
fn messages_plural_send_and_list_are_the_canonical_message_surface() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            "plural",
            "surface",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &bob, "plural surface");

    let listed = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "list",
            group_id,
            "--limit",
            "20",
        ],
    );
    assert_message_plaintexts(&listed, &["plural surface"]);

    let timeline_listed = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "timeline",
            "list",
            group_id,
            "--limit",
            "20",
        ],
    );
    assert_message_plaintexts(&timeline_listed, &["plural surface"]);

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            "another searchable line",
        ],
    );
    sync_until_message(
        home.path(),
        test_relay_url(),
        &bob,
        "another searchable line",
    );

    let search = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "search",
            group_id,
            "searchable",
        ],
    );
    assert_message_plaintexts(&search, &["another searchable line"]);
    assert_no_message_plaintext(&search, "plural surface");

    let timeline_search = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "timeline",
            "search",
            "searchable",
            group_id,
        ],
    );
    assert_message_plaintexts(&timeline_search, &["another searchable line"]);
    assert_no_message_plaintext(&timeline_search, "plural surface");

    let hit = &timeline_search["messages"][0];
    let at = hit["timeline_at"].as_u64().expect("timeline timestamp");
    let since = at.to_string();
    let until = (at + 1).to_string();
    let filtered = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "timeline",
            "search",
            "searchable",
            "--sender",
            &alice,
            "--since",
            &since,
            "--until",
            &until,
            "--attachment-type",
            "any",
            "--limit",
            "1",
        ],
    );
    assert_eq!(filtered["messages"], timeline_search["messages"]);

    let older = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "timeline",
            "search",
            "searchable",
            "--before",
            &since,
            "--before-message-id",
            hit["message_id"].as_str().expect("message id"),
            "--cursor-group-id",
            group_id,
        ],
    );
    assert_eq!(older["messages"], serde_json::json!([]));

    let wrong_sender = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "timeline",
            "search",
            "searchable",
            "--sender",
            &bob,
        ],
    );
    assert_eq!(wrong_sender["messages"], serde_json::json!([]));

    let attachments = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "timeline",
            "search",
            "searchable",
            "--attachment-type",
            "image",
        ],
    );
    assert_eq!(attachments["messages"], serde_json::json!([]));

    let search_all = run_json(
        home.path(),
        &["--account", &bob, "messages", "search-all", "plural"],
    );
    assert_message_plaintexts(&search_all, &["plural surface"]);
}

#[test]
fn messages_react_unreact_and_delete_are_typed_app_messages() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "lifecycle", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    let sent = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            "needs",
            "a",
            "reaction",
        ],
    );
    let target_message_id = sent["message_ids"][0].as_str().expect("message id");
    sync_until_message(home.path(), test_relay_url(), &bob, "needs a reaction");

    run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "react",
            group_id,
            target_message_id,
            "+",
        ],
    );
    // A reaction is now an inner kind-7 Nostr event: content is the emoji and an
    // `e` tag references the reacted-to message.
    let reaction_sync =
        sync_until_message_with_kind(home.path(), test_relay_url(), &alice, 7, target_message_id);
    let reaction = first_message_with_kind(&reaction_sync, 7).expect("reaction message");
    let reaction_message_id = reaction["message_id"]
        .as_str()
        .expect("reaction message id")
        .to_owned();
    assert_eq!(reaction["plaintext"], "+");
    assert_eq!(message_e_tag(reaction), Some(target_message_id));

    run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "unreact",
            group_id,
            target_message_id,
        ],
    );
    // Un-react is a NIP-25-style kind-5 delete of the reaction event id, so its
    // `e` tag points at the kind-7 reaction, not the original message.
    let unreact_sync = sync_until_message_with_kind(
        home.path(),
        test_relay_url(),
        &alice,
        5,
        &reaction_message_id,
    );
    let unreact = first_message_with_kind_and_target(&unreact_sync, 5, &reaction_message_id)
        .expect("unreact delete message");
    assert_eq!(message_e_tag(unreact), Some(reaction_message_id.as_str()));

    let rejected = run_json_error(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "delete",
            group_id,
            target_message_id,
        ],
    );
    assert_eq!(rejected["code"], "invalid_app_message_payload");
    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "delete",
            group_id,
            target_message_id,
        ],
    );
    // An admin retracts their own chat as its author, with kind 5.
    let delete_sync =
        sync_until_message_with_kind(home.path(), test_relay_url(), &bob, 5, target_message_id);
    let delete = first_message_with_kind_and_target(&delete_sync, 5, target_message_id)
        .expect("delete message");
    assert_eq!(delete["plaintext"], "");
    assert_eq!(message_e_tag(delete), Some(target_message_id));

    // A non-admin's own chat uses author-only kind 5 too, independently of
    // the kind-5 reaction retraction above.
    let own = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "send",
            group_id,
            "ordinary retraction",
        ],
    );
    let own_id = own["message_ids"][0].as_str().expect("own message id");
    sync_until_message(home.path(), test_relay_url(), &alice, "ordinary retraction");
    run_json(
        home.path(),
        &["--account", &bob, "messages", "delete", group_id, own_id],
    );
    let retraction_sync =
        sync_until_message_with_kind(home.path(), test_relay_url(), &alice, 5, own_id);
    let retraction =
        first_message_with_kind_and_target(&retraction_sync, 5, own_id).expect("author retraction");
    assert_eq!(retraction["plaintext"], "");
    assert_eq!(message_e_tag(retraction), Some(own_id));

    let retry = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "retry",
            group_id,
            target_message_id,
        ],
    );
    assert_eq!(retry["target_event_id"], target_message_id);
    assert_eq!(retry["retry_scope"], "group_convergence");
}

#[test]
fn messages_send_reply_to_round_trips_into_timeline_reply_preview() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "replies", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    // Alice sends the message Bob will reply to.
    let parent = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            "original from alice",
        ],
    );
    let parent_id = parent["message_ids"][0]
        .as_str()
        .expect("parent message id")
        .to_owned();
    sync_until_message(home.path(), test_relay_url(), &bob, "original from alice");

    // Bob replies to Alice's message. `--reply-to` is additive input; the JSON
    // response shape matches a plain send.
    let reply = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "send",
            "--group",
            group_id,
            "--reply-to",
            &parent_id,
            "reply from bob",
        ],
    );
    assert!(
        reply["published"]
            .as_u64()
            .is_some_and(|published| published >= 1),
        "reply should publish to at least one relay, got {reply}"
    );
    assert!(
        reply["message_ids"][0].as_str().is_some(),
        "reply response keeps the plain-send shape with message_ids, got {reply}"
    );
    sync_until_message(home.path(), test_relay_url(), &alice, "reply from bob");

    // Alice's materialized timeline shows Bob's reply row with the reply
    // reference and a hydrated preview of Alice's original text. This proves the
    // send-side wire format (`q`/`e` tags on a kind-9 chat) matches the
    // ingest-side reply parser.
    let timeline = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "timeline",
            "list",
            group_id,
            "--limit",
            "20",
        ],
    );
    let bob_reply = timeline["messages"]
        .as_array()
        .expect("timeline messages")
        .iter()
        .find(|message| message["plaintext"] == "reply from bob")
        .expect("bob reply row");
    assert_eq!(
        bob_reply["reply_to_message_id"].as_str(),
        Some(parent_id.as_str())
    );
    assert_eq!(
        bob_reply["reply_preview"]["plaintext"].as_str(),
        Some("original from alice")
    );
    // The authoritative wire contract: the reply carries a `q` (quote) tag with
    // the parent id, which timeline ingest reads into `reply_to_message_id`.
    assert_eq!(message_q_tag(bob_reply), Some(parent_id.as_str()));
}

#[test]
fn messages_send_reply_to_unknown_parent_still_sends() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "dangling", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");

    // A well-formed but locally-unknown parent id: replies to messages that have
    // not synced yet are legitimate (the preview hydrates lazily on arrival), so
    // the send must succeed rather than be rejected.
    let unknown_parent = "ab".repeat(32);
    let reply = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            "--group",
            group_id,
            "--reply-to",
            &unknown_parent,
            "reply to a ghost",
        ],
    );
    assert!(
        reply["published"]
            .as_u64()
            .is_some_and(|published| published >= 1),
        "reply to an unknown parent should still publish, got {reply}"
    );

    // The sender's own timeline carries the reply reference but no hydrated
    // preview, because the parent is not present locally.
    let timeline = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "timeline",
            "list",
            group_id,
            "--limit",
            "20",
        ],
    );
    let reply_row = timeline["messages"]
        .as_array()
        .expect("timeline messages")
        .iter()
        .find(|message| message["plaintext"] == "reply to a ghost")
        .expect("reply row");
    assert_eq!(
        reply_row["reply_to_message_id"].as_str(),
        Some(unknown_parent.as_str())
    );
    assert!(
        reply_row["reply_preview"].is_null(),
        "an unknown parent hydrates no preview, got {}",
        reply_row["reply_preview"]
    );
}

#[test]
fn messages_send_reply_to_after_text_errors_loudly_on_both_surfaces() {
    let home = tempfile::tempdir().expect("tempdir");

    // A `--reply-to` placed *after* the message text parses as literal text
    // (allow_hyphen_values), so the reply target is silently dropped. The send
    // handler must reject that loudly instead of publishing a message whose body
    // carries a stray `--reply-to <id>`. The guard sits on the shared `Send` arm
    // before any account/relay work, so the plural `messages send` and the older
    // singular `message send` fail identically.
    for namespace in ["messages", "message"] {
        let error = run_json_error(
            home.path(),
            &[
                namespace,
                "send",
                "--group",
                "GROUP",
                "hello",
                "--reply-to",
                "PARENT",
            ],
        );
        assert_eq!(
            error["code"], "reply_to_after_message_text",
            "namespace={namespace}: {error}"
        );
        assert_eq!(
            error["message"],
            "--reply-to must come before the message text; it was read as literal text here",
            "namespace={namespace}"
        );
    }
}

#[test]
fn whitenoise_groups_commands_cover_core_group_workflows() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    let carol = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    run_json(home.path(), &["--account", &carol, "keys", "publish"]);

    let created = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "create",
            "general",
            &bob,
            "--description",
            "launch room",
        ],
    );
    let group_id = created["group_id"].as_str().expect("group id");
    assert_eq!(created["profile"]["description"], "launch room");

    let shown = run_json(
        home.path(),
        &["--account", &alice, "groups", "show", group_id],
    );
    assert_eq!(shown["group"]["group_id"], group_id);

    let listed = run_json(home.path(), &["--account", &alice, "groups", "list"]);
    assert!(
        listed["groups"]
            .as_array()
            .is_some_and(|groups| groups.iter().any(|group| group["group_id"] == group_id))
    );

    let renamed = run_json(
        home.path(),
        &["--account", &alice, "groups", "rename", group_id, "ops"],
    );
    assert_eq!(renamed["group"]["profile"]["name"], "ops");

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "add-members",
            group_id,
            &carol,
        ],
    );
    let members = run_json(
        home.path(),
        &["--account", &alice, "groups", "members", group_id],
    );
    assert_eq!(
        member_accounts(&members),
        sorted_accounts([&alice, &bob, &carol])
    );
}

#[test]
fn groups_leave_publishes_self_remove() {
    // Alice lives in her own home: every runtime starts workers for all local
    // accounts, so a shared home would let Bob's one-shot leave also host
    // Alice, whose SelfRemove auto-commit can then resolve the leave before the
    // pending-request read below.
    let alice_home = tempfile::tempdir().expect("alice tempdir");
    let bob_home = tempfile::tempdir().expect("bob tempdir");
    let relay = TestRelay::new();
    let relay_url = relay.url();

    let alice = create_account_with_real_relay(alice_home.path(), relay_url);
    let bob = create_account_with_real_relay(bob_home.path(), relay_url);
    run_json_with_relay(
        bob_home.path(),
        relay_url,
        &["--account", &bob, "keys", "publish"],
    );

    let created = run_json_with_relay(
        alice_home.path(),
        relay_url,
        &["--account", &alice, "groups", "create", "departures", &bob],
    );
    let group_id = created["group_id"].as_str().expect("group id");
    sync_until_joined(bob_home.path(), relay_url, &bob, group_id);
    let group_events_before_leave = relay.event_count(445);

    let leave = run_json_with_relay(
        bob_home.path(),
        relay_url,
        &["--account", &bob, "groups", "leave", group_id],
    );
    assert_eq!(leave["group_id"], group_id);
    assert_eq!(leave["published"], 1);
    assert!(
        relay.event_count(445) > group_events_before_leave,
        "leave must add a group event to the selected relay"
    );
    let local = run_json_with_relay(
        bob_home.path(),
        relay_url,
        &["--account", &bob, "chats", "show", group_id],
    );
    assert_eq!(local["group"]["self_membership"], "left");
    assert!(
        local["group"]["leave_requested_at_ms"]
            .as_u64()
            .is_some_and(|at| at > 0)
    );

    // The peer's SelfRemove timer belongs to a live runtime. Keep that runtime
    // alive after the cold local-intent read, through normal daemon scheduling.
    let socket = alice_home.path().join("dev/wnd.sock");
    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(alice_home.path())
            .arg("--discovery-relays")
            .arg(relay_url)
            .arg("--default-account-relays")
            .arg(relay_url)
            .args(["--secret-store", "file"])
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        let members = run_json_with_relay(
            alice_home.path(),
            relay_url,
            &["--account", &alice, "groups", "members", group_id],
        );
        if member_accounts(&members) == sorted_accounts([&alice]) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "peer did not commit the voluntary departure"
        );
        std::thread::sleep(POLL_INTERVAL);
    }
    stop_owned_test_daemon(daemon);
    run_json_with_relay(bob_home.path(), relay_url, &["--account", &bob, "sync"]);
    let retained = run_json_with_relay(
        bob_home.path(),
        relay_url,
        &["--account", &bob, "chats", "show", group_id],
    );
    assert_eq!(retained["group"]["self_membership"], "left");
    assert_eq!(retained["group"]["leave_requested_at_ms"], Value::Null);
}

#[test]
fn groups_invites_accept_and_decline_use_pending_invite_state() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = TestRelay::new();
    let relay_url = relay.url();

    let alice = create_account_with_real_relay(home.path(), relay_url);
    let bob = create_account_with_real_relay(home.path(), relay_url);
    let carol = create_account_with_real_relay(home.path(), relay_url);
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    run_json(home.path(), &["--account", &carol, "keys", "publish"]);

    let accept_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "accept-me", &bob],
    );
    let accept_group_id = accept_group["group_id"].as_str().expect("accept group id");
    sync_until_joined(home.path(), relay_url, &bob, accept_group_id);

    let bob_invites = run_json(home.path(), &["--account", &bob, "groups", "invites"]);
    assert_eq!(bob_invites["invites"][0]["group_id"], accept_group_id);
    assert_eq!(bob_invites["invites"][0]["pending_confirmation"], true);
    assert_eq!(bob_invites["invites"][0]["welcomer_account_id"], alice);

    let accepted = run_json(
        home.path(),
        &["--account", &bob, "groups", "accept", accept_group_id],
    );
    assert_eq!(accepted["accepted"], true);
    assert_eq!(accepted["group"]["group_id"], accept_group_id);
    assert_eq!(accepted["group"]["pending_confirmation"], false);
    assert_eq!(accepted["group"]["archived"], false);
    let bob_invites = run_json(home.path(), &["--account", &bob, "groups", "invites"]);
    assert_eq!(bob_invites["invites"], serde_json::json!([]));

    let decline_group = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "create",
            "decline-me",
            &carol,
        ],
    );
    let decline_group_id = decline_group["group_id"]
        .as_str()
        .expect("decline group id");
    sync_until_joined(home.path(), relay_url, &carol, decline_group_id);

    let carol_invites = run_json(home.path(), &["--account", &carol, "groups", "invites"]);
    assert_eq!(carol_invites["invites"][0]["group_id"], decline_group_id);
    assert_eq!(carol_invites["invites"][0]["pending_confirmation"], true);

    let declined = run_json(
        home.path(),
        &["--account", &carol, "groups", "decline", decline_group_id],
    );
    assert_eq!(declined["declined"], true);
    assert_eq!(declined["published"], 1);
    assert_eq!(declined["group"]["group_id"], decline_group_id);
    assert_eq!(declined["group"]["pending_confirmation"], false);
    assert_eq!(declined["group"]["archived"], true);
    let carol_visible = run_json(home.path(), &["--account", &carol, "groups", "list"]);
    assert!(
        !carol_visible["groups"]
            .as_array()
            .expect("groups")
            .iter()
            .any(|group| group["group_id"] == decline_group_id)
    );
}

#[test]
fn chats_subscribe_streams_initial_chat_rows_from_daemon() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            // Daemon tests drive an in-process test relay at loopback; production
            // rejects non-public relay hosts unless this dev gate is set.
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            // Instant convergence settlement (dev/test) so the daemon surfaces
            // synced state without waiting on the pinned quiescence window.
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });

    let subscription =
        spawn_json_subscription(home.path(), &["--account", &bob, "chats", "subscribe"]);
    let initial = subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "InitialChat"
            && line["result"]["type"] == "chat"
            && line["result"]["chat"]["group_id"] == group_id
    });
    let initial_chat = &initial["result"]["chat"];
    assert_eq!(initial_chat["profile"]["name"], "general");
    // The streamed chat row carries the same additive projection keys as
    // `chats list`, so a client can bootstrap unread badges from either feed.
    assert_eq!(initial_chat["unread_count"], 0);
    assert_eq!(initial_chat["has_unread"], false);
    assert!(initial_chat["last_message"].is_null());
    assert!(initial_chat.get("last_read_message_id_hex").is_some());
    assert!(initial_chat.get("last_read_timeline_at").is_some());

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "rename",
            group_id,
            "general-renamed",
        ],
    );
    let updated = subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "ChatUpdated"
            && line["result"]["type"] == "chat"
            && line["result"]["chat"]["group_id"] == group_id
            && line["result"]["chat"]["profile"]["name"] == "general-renamed"
    });
    assert_eq!(updated["result"]["group_id"], group_id);

    // The archived feed carries the same additive projection keys. Archive the
    // chat and open `chats subscribe-archived` against the same running daemon:
    // its initial snapshot row must expose the projection keys too.
    run_json(
        home.path(),
        &["--account", &bob, "chats", "archive", group_id],
    );
    let archived_subscription = spawn_json_subscription(
        home.path(),
        &["--account", &bob, "chats", "subscribe-archived"],
    );
    let archived_initial = archived_subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "InitialChat"
            && line["result"]["type"] == "chat"
            && line["result"]["chat"]["group_id"] == group_id
    });
    let archived_chat = &archived_initial["result"]["chat"];
    assert_eq!(archived_chat["archived"], true);
    assert_eq!(archived_chat["unread_count"], 0);
    assert_eq!(archived_chat["has_unread"], false);
    assert!(archived_chat.get("last_message").is_some());
    assert!(archived_chat.get("last_read_message_id_hex").is_some());
    assert!(archived_chat.get("last_read_timeline_at").is_some());

    drop(archived_subscription);
    drop(subscription);
    daemon.stop();
}

/// A home set up by a host that names its account keeps the record under that
/// name, not under the account id. `wnd` streams must find it all the same.
#[test]
fn subscriptions_reach_an_account_stored_under_a_label() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let bot = AccountHome::open(home.path())
        .create_account("bot")
        .expect("labelled account")
        .account_id_hex;
    let created_group = run_json(
        home.path(),
        &["--account", &bot, "groups", "create", "solo"],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    run_json(
        home.path(),
        &["--account", &bot, "messages", "send", group_id, "to myself"],
    );

    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });

    let chats = spawn_json_subscription(home.path(), &["--account", &bot, "chats", "subscribe"]);
    chats.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "InitialChat" && line["result"]["chat"]["group_id"] == group_id
    });
    let messages = spawn_json_subscription(
        home.path(),
        &["--account", &bot, "messages", "subscribe", group_id],
    );
    let message = messages.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "InitialMessage"
    });
    assert_eq!(message["result"]["message"]["plaintext"], "to myself");
    let state = spawn_json_subscription(
        home.path(),
        &["--account", &bot, "groups", "subscribe-state", group_id],
    );
    state.wait_for(Duration::from_secs(20), |line| {
        line["result"]["group"].is_object()
    });

    drop((chats, messages, state));
    daemon.stop();
}

#[test]
fn daemon_forwarded_send_supports_text_stdin_and_client_token() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let alice = create_account(home.path());
    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "stdin-token"],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");

    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });

    let body = "--reply-to=literal --client-token=literal\nsecond line";
    let send_args = [
        "--account",
        &alice,
        "messages",
        "send",
        "--text-stdin",
        "--group",
        group_id,
        "--client-token",
        "daemon-tok-1",
    ];
    let first = run_json_with_stdin(home.path(), &send_args, &format!("{body}\n"));
    assert_eq!(first["status"], "completed");
    assert_eq!(first["client_token"], "daemon-tok-1");
    assert_eq!(
        first["message_ids"],
        serde_json::json!([first["message_id"]])
    );

    let repeated = run_json_with_stdin(home.path(), &send_args, &format!("{body}\n"));
    assert_eq!(repeated, first);

    let status = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send-status",
            group_id,
            "daemon-tok-1",
        ],
    );
    assert_eq!(status["status"], "completed");
    assert_eq!(status["message_id"], first["message_id"]);

    let listed = run_json(
        home.path(),
        &["--account", &alice, "messages", "list", group_id],
    );
    let texts: Vec<&str> = listed["messages"]
        .as_array()
        .expect("messages array")
        .iter()
        .filter_map(|m| m["plaintext"].as_str())
        .collect();
    assert_eq!(texts, [body]);

    daemon.stop();
}

#[test]
fn notifications_subscribe_streams_runtime_notifications_from_daemon() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "notify", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);
    run_json(
        home.path(),
        &["--account", &bob, "groups", "accept", group_id],
    );

    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            // Daemon tests drive an in-process test relay at loopback; production
            // rejects non-public relay hosts unless this dev gate is set.
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            // Instant convergence settlement (dev/test) so the daemon surfaces
            // synced state without waiting on the pinned quiescence window.
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });

    let subscription = spawn_json_subscription(home.path(), &["notifications", "subscribe"]);
    let ready = subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "SubscriptionReady"
            && line["result"]["type"] == "notification_subscription_ready"
    });
    assert_eq!(ready["result"]["type"], "notification_subscription_ready");

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            "hello notification",
        ],
    );
    let notification = subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "Notification"
            && line["result"]["type"] == "notification"
            && line["result"]["group_id"] == group_id
            && line["result"]["notification"]["trigger"] == "NewMessage"
            && line["result"]["notification"]["preview_text"] == "hello notification"
    });
    assert_eq!(
        notification["result"]["notification"]["account_id_hex"],
        bob
    );
    assert_eq!(
        notification["result"]["notification"]["group_id_hex"],
        group_id
    );

    drop(subscription);
    daemon.stop();
}

#[test]
fn chats_mute_suppresses_and_unmute_restores_notifications() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "muted", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);
    run_json(
        home.path(),
        &["--account", &bob, "groups", "accept", group_id],
    );

    let muted = run_json(
        home.path(),
        &["--account", &bob, "chats", "mute", group_id, "1h"],
    );
    assert_eq!(muted["group_id"], group_id);
    assert_eq!(muted["muted"], true);
    assert!(muted["muted_until_ms"].as_i64().is_some());

    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });

    let subscription = spawn_json_subscription(home.path(), &["notifications", "subscribe"]);
    subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "SubscriptionReady"
            && line["result"]["type"] == "notification_subscription_ready"
    });

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            "quiet while muted",
        ],
    );
    // Await Bob's live projection without a separate sync consuming the message.
    wait_until_projected_message(
        home.path(),
        test_relay_url(),
        &bob,
        group_id,
        "quiet while muted",
    );
    subscription.assert_no_line_for(Duration::from_secs(2), |line| {
        line["result"]["trigger"] == "Notification"
            && line["result"]["type"] == "notification"
            && line["result"]["group_id"] == group_id
            && line["result"]["notification"]["preview_text"] == "quiet while muted"
    });

    let unmuted = run_json(
        home.path(),
        &["--account", &bob, "chats", "unmute", group_id],
    );
    assert_eq!(unmuted["group_id"], group_id);
    assert_eq!(unmuted["muted"], false);

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            "loud after unmute",
        ],
    );
    let notification = subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "Notification"
            && line["result"]["type"] == "notification"
            && line["result"]["group_id"] == group_id
            && line["result"]["notification"]["preview_text"] == "loud after unmute"
    });
    assert_eq!(
        notification["result"]["notification"]["account_id_hex"],
        bob
    );

    drop(subscription);
    stop_owned_test_daemon(daemon);
}

#[test]
fn groups_subscribe_state_streams_initial_group_state_from_daemon() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");

    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            // Daemon tests drive an in-process test relay at loopback; production
            // rejects non-public relay hosts unless this dev gate is set.
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            // Instant convergence settlement (dev/test) so the daemon surfaces
            // synced state without waiting on the pinned quiescence window.
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });

    let subscription = spawn_json_subscription(
        home.path(),
        &["--account", &alice, "groups", "subscribe-state", group_id],
    );
    let initial = subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "InitialGroupState"
            && line["result"]["type"] == "group_state"
            && line["result"]["group"]["group_id"] == group_id
    });
    assert_eq!(initial["result"]["group"]["profile"]["name"], "general");
    assert_eq!(initial["result"]["mls"]["group_id"], group_id);
    assert_eq!(initial["result"]["mls"]["member_count"], 2);

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "rename",
            group_id,
            "general-renamed",
        ],
    );
    let updated = subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["trigger"] == "GroupStateUpdated"
            && line["result"]["type"] == "group_state"
            && line["result"]["group"]["group_id"] == group_id
            && line["result"]["group"]["profile"]["name"] == "general-renamed"
    });
    assert_eq!(updated["result"]["group_id"], group_id);
    assert_eq!(updated["result"]["mls"]["group_id"], group_id);
    assert_eq!(updated["result"]["mls"]["member_count"], 2);

    drop(subscription);
    daemon.stop();
}

#[test]
fn chats_list_projects_unread_and_last_message() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    // A freshly joined chat with no messages still carries the additive
    // projection keys, as empty defaults (never absent), alongside the existing
    // group-record keys.
    let bob_chats = run_json(home.path(), &["--account", &bob, "chats", "list"]);
    let bob_row = &bob_chats["chats"][0];
    assert_eq!(bob_row["group_id"], group_id);
    assert_eq!(bob_row["profile"]["name"], "general");
    assert_eq!(bob_row["archived"], false);
    assert_eq!(bob_row["unread_count"], 0);
    assert_eq!(bob_row["has_unread"], false);
    assert!(bob_row["last_message"].is_null());
    assert!(bob_row["last_read_message_id_hex"].is_null());
    assert!(bob_row["last_read_timeline_at"].is_null());

    // Alice sends first: a local send advances the sender's own read marker, so
    // this establishes Alice's read state. Bob receives it.
    let seed = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            "seed",
            "from",
            "alice",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &bob, "seed from alice");
    let seed_id = seed["message_ids"][0].as_str().expect("seed message id");
    let seed_read = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    assert_eq!(seed_read["chats"][0]["last_read_message_id_hex"], seed_id);

    // Accepted history sorts by source epoch before timestamp/id. A real
    // profile commit puts Bob's reply after Alice's read marker regardless of
    // whether these fast CLI processes publish within the same second.
    let before = run_json(
        home.path(),
        &["--account", &bob, "groups", "show", group_id],
    );
    let seed_epoch = before["mls"]["epoch"].as_u64().expect("seed epoch");
    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "rename",
            group_id,
            "general-updated",
        ],
    );
    run_json(home.path(), &["--account", &bob, "sync"]);
    let advanced = run_json(
        home.path(),
        &["--account", &bob, "groups", "show", group_id],
    );
    assert_eq!(advanced["mls"]["epoch"], seed_epoch + 1);

    // Bob replies in the new epoch; Alice now has an unread message from Bob.
    run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "message",
            "send",
            "--group",
            group_id,
            "reply",
            "from",
            "bob",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &alice, "reply from bob");

    let alice_chats = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    let alice_row = &alice_chats["chats"][0];
    assert_eq!(alice_row["group_id"], group_id);
    assert!(
        alice_row["unread_count"]
            .as_u64()
            .expect("unread_count is a number")
            >= 1,
        "alice should carry at least one unread message: {alice_row}"
    );
    assert_eq!(alice_row["has_unread"], true);
    // The last-message preview mirrors the timeline feed's `chat_list_row`
    // `last_message` shape key-for-key.
    assert_eq!(alice_row["last_message"]["sender"], bob);
    assert_eq!(alice_row["last_message"]["plaintext"], "reply from bob");
    assert_eq!(alice_row["last_message"]["deleted"], false);
    assert!(
        alice_row["last_message"]["timeline_at"].is_u64(),
        "last_message.timeline_at should be a timestamp: {alice_row}"
    );
    assert!(
        alice_row["last_message"]["message_id_hex"].is_string(),
        "last_message.message_id_hex should be present: {alice_row}"
    );
    // Alice's own seed advanced her last-read marker.
    assert!(
        alice_row["last_read_message_id_hex"].is_string(),
        "alice's read marker should point at her own seed message: {alice_row}"
    );

    // The CLI exposes no read-marker command today, so unread does not clear on
    // re-list: the projection is durable, not a per-invocation tally.
    let alice_again = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    assert!(
        alice_again["chats"][0]["unread_count"]
            .as_u64()
            .expect("unread_count is a number")
            >= 1
    );
}

#[test]
fn chats_mark_read_clears_unread_and_persists() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    // Alice sends first (establishing her own read marker), then Bob replies so
    // Alice accrues one unread message from Bob.
    let seed = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            "seed",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &bob, "seed");
    let seed_id = seed["message_ids"][0].as_str().expect("seed message id");
    let seed_read = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    assert_eq!(seed_read["chats"][0]["last_read_message_id_hex"], seed_id);

    // The unread prerequisite needs a reply after the seed's canonical key.
    // Observe a real epoch advance instead of relying on process wall clocks.
    let before_commit = run_json(
        home.path(),
        &["--account", &bob, "groups", "show", group_id],
    );
    let seed_epoch = before_commit["mls"]["epoch"].as_u64().expect("seed epoch");
    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "rename",
            group_id,
            "general-mark-read",
        ],
    );
    run_json(home.path(), &["--account", &bob, "sync"]);
    let advanced = run_json(
        home.path(),
        &["--account", &bob, "groups", "show", group_id],
    );
    assert_eq!(advanced["mls"]["epoch"], seed_epoch + 1);
    let ping = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "message",
            "send",
            "--group",
            group_id,
            "ping",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &alice, "ping");

    let before = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    assert!(
        before["chats"][0]["unread_count"]
            .as_u64()
            .expect("unread_count is a number")
            >= 1,
        "alice should have an unread message before mark-read: {before}"
    );
    assert_eq!(
        before["chats"][0]["last_message"]["message_id_hex"],
        ping["message_ids"][0]
    );
    let newest_id = before["chats"][0]["last_message"]["message_id_hex"]
        .as_str()
        .expect("last_message id")
        .to_owned();

    // `chats mark-read <group>` with no explicit id marks the newest timeline
    // message read (chat-open semantics), clearing the unread count.
    let marked = run_json(
        home.path(),
        &["--account", &alice, "chats", "mark-read", group_id],
    );
    assert_eq!(marked["group_id"], group_id);
    assert_eq!(marked["account_id"], alice);
    assert!(marked["npub"].is_string(), "npub present: {marked}");
    assert_eq!(marked["unread_count"], 0);
    assert_eq!(marked["has_unread"], false);
    // The read marker now points at the newest message and carries a timestamp.
    assert_eq!(marked["last_read_message_id_hex"], newest_id);
    assert!(
        marked["last_read_timeline_at"].is_u64(),
        "last_read_timeline_at should be a timestamp: {marked}"
    );

    // Durable: a fresh `chats list` agrees the chat is now read.
    let after = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    let after_row = &after["chats"][0];
    assert_eq!(after_row["group_id"], group_id);
    assert_eq!(after_row["unread_count"], 0);
    assert_eq!(after_row["has_unread"], false);
    assert_eq!(after_row["last_read_message_id_hex"], newest_id);
}

#[test]
fn chats_mark_read_at_older_message_leaves_newer_unread() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    // Alice seeds (establishing her own marker), then Bob sends two messages
    // Alice syncs one at a time so she can capture each id from the projection's
    // last-message preview.
    let seed = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            "seed",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &bob, "seed");
    let seed_id = seed["message_ids"][0].as_str().expect("seed message id");
    let seed_read = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    assert_eq!(seed_read["chats"][0]["last_read_message_id_hex"], seed_id);
    // Separate accepted source epochs establish the two unread positions.
    // A profile commit does not mark a chat message read.
    let advance_peer_epoch = |name: &str| {
        let before = run_json(
            home.path(),
            &["--account", &bob, "groups", "show", group_id],
        );
        let epoch = before["mls"]["epoch"].as_u64().expect("epoch");
        run_json(
            home.path(),
            &["--account", &alice, "groups", "rename", group_id, name],
        );
        run_json(home.path(), &["--account", &bob, "sync"]);
        let after = run_json(
            home.path(),
            &["--account", &bob, "groups", "show", group_id],
        );
        assert_eq!(after["mls"]["epoch"], epoch + 1);
    };
    advance_peer_epoch("general-older");

    let older = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "message",
            "send",
            "--group",
            group_id,
            "older",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &alice, "older");
    let older_id = older["message_ids"][0]
        .as_str()
        .expect("older message id")
        .to_owned();
    let after_older = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    assert_eq!(
        after_older["chats"][0]["last_message"]["message_id_hex"],
        older_id
    );
    assert_eq!(after_older["chats"][0]["unread_count"], 1);
    advance_peer_epoch("general-newer");

    let newer = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "message",
            "send",
            "--group",
            group_id,
            "newer",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &alice, "newer");
    let newer_id = newer["message_ids"][0]
        .as_str()
        .expect("newer message id")
        .to_owned();
    let before_partial = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    assert_eq!(
        before_partial["chats"][0]["last_message"]["message_id_hex"],
        newer_id
    );
    assert_eq!(before_partial["chats"][0]["unread_count"], 2);
    assert_eq!(
        before_partial["chats"][0]["last_read_message_id_hex"],
        seed_id
    );
    assert_ne!(older_id, newer_id);

    // Marking read at the older message advances the forward-only marker only up
    // to it: the newer message stays unread.
    let partial = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "chats",
            "mark-read",
            group_id,
            &older_id,
        ],
    );
    assert_eq!(partial["unread_count"], 1);
    assert_eq!(partial["has_unread"], true);
    assert_eq!(partial["last_read_message_id_hex"], older_id);

    // Marking the newest read clears the rest.
    let cleared = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "chats",
            "mark-read",
            group_id,
            &newer_id,
        ],
    );
    assert_eq!(cleared["unread_count"], 0);
    assert_eq!(cleared["has_unread"], false);
    assert_eq!(cleared["last_read_message_id_hex"], newer_id);

    // Re-marking the older message never moves the marker backward (monotonic):
    // the chat stays fully read and the marker stays at the newest message.
    let monotonic = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "chats",
            "mark-read",
            group_id,
            &older_id,
        ],
    );
    assert_eq!(monotonic["unread_count"], 0);
    assert_eq!(monotonic["last_read_message_id_hex"], newer_id);
}

#[test]
fn chats_mark_read_empty_chat_is_noop_success() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    // A chat with no messages has nothing to mark; mark-read succeeds as a no-op
    // and reports the empty projection rather than erroring.
    let marked = run_json(
        home.path(),
        &["--account", &bob, "chats", "mark-read", group_id],
    );
    assert_eq!(marked["group_id"], group_id);
    assert_eq!(marked["account_id"], bob);
    assert_eq!(marked["unread_count"], 0);
    assert_eq!(marked["has_unread"], false);
    assert!(marked["last_message"].is_null());
    assert!(marked["last_read_message_id_hex"].is_null());
    assert!(marked["last_read_timeline_at"].is_null());
}

#[test]
fn chats_mark_read_unknown_message_id_is_silent_noop() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    // Alice seeds (establishing her own read marker at "seed"); Bob syncs it and
    // reacts to it, producing a real kind-7 (reaction) event id — a valid event
    // that is not a kind-9 chat message.
    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            "seed",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &bob, "seed");
    let seed_id = run_json(home.path(), &["--account", &bob, "chats", "list"])["chats"][0]
        ["last_message"]["message_id_hex"]
        .as_str()
        .expect("seed message id")
        .to_owned();
    run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "react",
            group_id,
            &seed_id,
            "+",
        ],
    );

    // Bob then sends a chat message so Alice accrues a genuine unread.
    run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "message",
            "send",
            "--group",
            group_id,
            "ping",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &alice, "ping");
    let reaction_sync =
        sync_until_message_with_kind(home.path(), test_relay_url(), &alice, 7, &seed_id);
    let reaction_id =
        first_message_with_kind(&reaction_sync, 7).expect("reaction message")["message_id"]
            .as_str()
            .expect("reaction message id")
            .to_owned();

    // Baseline: Alice has an unread and her marker sits at her own seed.
    let before = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    let before_row = &before["chats"][0];
    let before_unread = before_row["unread_count"]
        .as_u64()
        .expect("unread_count is a number");
    assert!(before_unread >= 1, "alice should have an unread: {before}");
    let before_marker = before_row["last_read_message_id_hex"].clone();
    assert!(before_marker.is_string(), "marker present: {before}");

    // An id that is not a kind-9 chat message in this chat is not a markable
    // target: `chats mark-read` leaves the marker untouched and returns the
    // current projection as success — the same silent contract as
    // `messages react`/`delete` with unknown ids (and, by forward-only
    // semantics, the same observable outcome as re-marking an already-read older
    // id). Pinned for both a bogus (non-existent) id and a real event of the
    // wrong kind (a kind-7 reaction).
    let bogus = "f".repeat(64);
    for unknown in [bogus.as_str(), reaction_id.as_str()] {
        let marked = run_json(
            home.path(),
            &["--account", &alice, "chats", "mark-read", group_id, unknown],
        );
        assert_eq!(
            marked["unread_count"].as_u64(),
            Some(before_unread),
            "unknown id must not clear unread: {marked}"
        );
        assert_eq!(marked["has_unread"], true);
        assert_eq!(marked["last_read_message_id_hex"], before_marker);
    }

    // Durable: a fresh list agrees the unread state never moved.
    let after = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    assert_eq!(
        after["chats"][0]["unread_count"].as_u64(),
        Some(before_unread)
    );
    assert_eq!(after["chats"][0]["last_read_message_id_hex"], before_marker);
}

#[test]
fn chats_list_archived_rows_carry_projection_keys() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    let archived = run_json(
        home.path(),
        &["--account", &bob, "chats", "archive", group_id],
    );
    assert_eq!(archived["group"]["archived"], true);

    // `chats list-archived` goes through the same batched projection read as
    // `chats list`, so its rows carry the same five additive projection keys
    // (empty defaults for a chat with no messages or reads).
    let listed = run_json(home.path(), &["--account", &bob, "chats", "list-archived"]);
    let row = &listed["chats"][0];
    assert_eq!(row["group_id"], group_id);
    assert_eq!(row["archived"], true);
    assert_eq!(row["unread_count"], 0);
    assert_eq!(row["has_unread"], false);
    assert!(row["last_message"].is_null());
    assert!(row["last_read_message_id_hex"].is_null());
    assert!(row["last_read_timeline_at"].is_null());
}

#[test]
fn daemon_executes_cli_commands_over_socket() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            // Daemon tests drive an in-process test relay at loopback; production
            // rejects non-public relay hosts unless this dev gate is set.
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            // The forwarded media upload below targets a loopback Blossom server.
            .env("WN_ALLOW_LOOPBACK_BLOB_ENDPOINTS", "1")
    });

    let output = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(&socket)
        .arg("--json")
        .args(["account", "create"])
        .output()
        .expect("wn should start");
    assert!(
        output.status.success(),
        "wn failed\n{}",
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["result"]["local_signing"], true);
    assert!(
        value["result"]["npub"]
            .as_str()
            .unwrap()
            .starts_with("npub1")
    );
    let account_id = value["result"]["account_id"]
        .as_str()
        .expect("account id")
        .to_owned();

    // Runtime-hosted inspection commands execute through the forwarded `wnd`
    // path with the selected account preserved.
    for (args, key) in [
        (["groups", "quarantined"], "quarantined"),
        (["groups", "pending-welcomes"], "pending_welcome_deliveries"),
    ] {
        let output = cli_binary(env!("CARGO_BIN_EXE_wn"))
            .arg("--socket")
            .arg(&socket)
            .arg("--json")
            .args(["--account", &account_id])
            .args(args)
            .output()
            .expect("wn should start");
        assert!(
            output.status.success(),
            "wn {args:?} failed\n{}",
            command_output_summary(&output)
        );
        let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
        assert_eq!(value["ok"], true, "{value}");
        assert_eq!(value["result"]["account_id"], account_id);
        assert_eq!(value["result"][key], serde_json::json!([]));
    }

    // A forwarded command runs inside `wnd`, whose working directory is this
    // test process's, not the caller's. Relative file arguments must still
    // mean the caller's files: run the client from an unrelated directory
    // holding `note.txt` and upload through the daemon.
    let blossom = TestBlossom::new();
    let created = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(&socket)
        .arg("--json")
        .args([
            "--account",
            &account_id,
            "groups",
            "create",
            "forwarded-media",
        ])
        .output()
        .expect("wn should start");
    assert!(
        created.status.success(),
        "group create over socket failed\n{}",
        command_output_summary(&created)
    );
    let created: Value = serde_json::from_slice(&created.stdout).expect("stdout should be JSON");
    let group_id = created["result"]["group_id"]
        .as_str()
        .expect("group id")
        .to_owned();
    let caller_dir = tempfile::tempdir().expect("caller dir");
    std::fs::write(
        caller_dir.path().join("note.txt"),
        b"forwarded from the caller directory",
    )
    .expect("write caller file");
    let upload = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .current_dir(caller_dir.path())
        .arg("--socket")
        .arg(&socket)
        .arg("--json")
        .args([
            "--account",
            &account_id,
            "media",
            "upload",
            &group_id,
            "note.txt",
            "--server",
            blossom.url(),
        ])
        .output()
        .expect("wn should start");
    assert!(
        upload.status.success(),
        "forwarded media upload failed\n{}",
        command_output_summary(&upload)
    );
    let upload: Value = serde_json::from_slice(&upload.stdout).expect("stdout should be JSON");
    assert_eq!(upload["ok"], true, "{upload}");
    assert_eq!(
        upload["result"]["attachments"][0]["media"]["file_name"],
        "note.txt"
    );
    assert!(
        std::fs::read_dir(std::env::current_dir().expect("cwd"))
            .expect("cwd listing")
            .filter_map(Result::ok)
            .all(|entry| entry.file_name() != "note.txt"),
        "the daemon must not have looked for note.txt in its own directory"
    );

    daemon.stop();
}

#[test]
fn daemon_uses_discovery_relays_independently_from_operational_relays() {
    let discovery_relay = TestRelay::new();
    let operational_relay = TestRelay::new();
    let bob_home = tempfile::tempdir().expect("bob tempdir");
    let bob = create_account_with_real_relay(bob_home.path(), discovery_relay.url());
    run_json_with_relay(
        bob_home.path(),
        discovery_relay.url(),
        &["--account", &bob, "keys", "rotate"],
    );

    let alice_home = tempfile::tempdir().expect("alice tempdir");
    let alice = create_account_with_real_relay(alice_home.path(), discovery_relay.url());
    let socket = alice_home.path().join("dev").join("wnd.sock");
    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(alice_home.path())
            .arg("--relay")
            .arg(operational_relay.url())
            .arg("--discovery-relays")
            .arg(discovery_relay.url())
            .arg("--default-account-relays")
            .arg(operational_relay.url())
            .arg("--secret-store")
            .arg("file")
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
    });

    let output = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(&socket)
        .arg("--account")
        .arg(&alice)
        .arg("--json")
        .args(["keys", "fetch", &bob])
        .output()
        .expect("wn keys fetch should run through daemon");

    daemon.stop();
    assert!(
        output.status.success(),
        "daemon-hosted discovery failed\n{}",
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["result"]["account_id"], bob);
    assert_eq!(
        value["result"]["source_relays"],
        serde_json::json!([discovery_relay.url()]),
        "KeyPackage discovery must not fall back to the operational relay"
    );
}

#[test]
#[cfg(unix)]
fn daemon_socket_path_is_private() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            // Daemon tests drive an in-process test relay at loopback; production
            // rejects non-public relay hosts unless this dev gate is set.
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
    });

    let socket_mode = socket
        .metadata()
        .expect("daemon socket metadata")
        .permissions()
        .mode()
        & 0o777;
    let socket_dir_mode = socket
        .parent()
        .expect("socket parent")
        .metadata()
        .expect("daemon socket dir metadata")
        .permissions()
        .mode()
        & 0o777;
    let pid_mode = home
        .path()
        .join("dev")
        .join("wnd.pid")
        .metadata()
        .expect("daemon pid metadata")
        .permissions()
        .mode()
        & 0o777;

    daemon.stop();

    assert_eq!(socket_dir_mode, 0o700);
    assert_eq!(socket_mode, 0o600);
    assert_eq!(pid_mode, 0o600);
}

#[test]
fn daemon_refuses_reset_over_socket() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            // Daemon tests drive an in-process test relay at loopback; production
            // rejects non-public relay hosts unless this dev gate is set.
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
    });

    let output = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(&socket)
        .arg("--json")
        .args(["reset", "--confirm"])
        .output()
        .expect("wn reset should start");
    assert!(
        !output.status.success(),
        "daemon reset unexpectedly succeeded\n{}",
        command_output_summary(&output)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
    assert_eq!(value["error"]["code"], "daemon_forbidden");
    assert_eq!(value["error"]["command"], "reset");
    assert!(home.path().exists(), "daemon home should not be deleted");

    daemon.stop();
}

#[test]
fn daemon_running_does_not_auto_forward_logout() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let account = create_local_account_id(home.path());
    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            // Daemon tests drive an in-process test relay at loopback; production
            // rejects non-public relay hosts unless this dev gate is set.
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
    });

    let mut logout_command = wn_without_relay(home.path());
    logout_command.env_remove("WN_SOCKET");
    let logout = logout_command
        .args(["logout", &account])
        .output()
        .expect("wn logout should start");

    daemon.stop();

    assert!(
        logout.status.success(),
        "implicit logout should run locally while daemon is running\n{}",
        command_output_summary(&logout)
    );
    let logout_json: Value = serde_json::from_slice(&logout.stdout).expect("logout stdout JSON");
    assert_eq!(logout_json["result"]["logged_out"], true);
    assert_eq!(logout_json["result"]["account_id"], account);

    let accounts = AccountHome::open(home.path()).accounts().expect("accounts");
    assert_eq!(accounts.len(), 0);
}

#[cfg(unix)]
#[test]
fn daemon_execute_failures_preserve_admission_state_and_output_channels() {
    for json in [false, true] {
        for failure in ["connect", "busy", "eof"] {
            let home = tempfile::tempdir().expect("temp home");
            let socket = home.path().join("dev/wnd.sock");
            let server = if failure == "connect" {
                None
            } else {
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(socket.parent().unwrap())
                    .expect("private socket directory");
                let listener =
                    std::os::unix::net::UnixListener::bind(&socket).expect("bind socket");
                std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
                listener.set_nonblocking(true).unwrap();
                Some(std::thread::spawn(move || {
                    let deadline = Instant::now() + POLL_TIMEOUT;
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                assert!(
                                    Instant::now() < deadline,
                                    "CLI never sent a daemon request"
                                );
                                std::thread::sleep(Duration::from_millis(10));
                            }
                            Err(error) => panic!("accept daemon request: {error}"),
                        }
                    };
                    stream
                        .set_nonblocking(false)
                        .expect("blocking daemon fixture stream");
                    stream.set_read_timeout(Some(POLL_TIMEOUT)).unwrap();
                    // Read one newline-terminated frame, as wnd does; the
                    // client does not half-close after sending it.
                    let mut request = Vec::new();
                    BufReader::new(&stream)
                        .read_until(b'\n', &mut request)
                        .expect("read complete execute request");
                    assert!(request.ends_with(b"\n"));
                    if failure == "busy" {
                        stream.write_all(b"{\"error\":{\"code\":\"server_busy\",\"message\":\"daemon connection capacity is busy\"}}\n").expect("busy frame");
                    }
                }))
            };
            let mut command = cli_binary(env!("CARGO_BIN_EXE_wn"));
            command
                .arg("--home")
                .arg(home.path())
                .args(["--secret-store", "file"]);
            for variable in [
                "WN_SOCKET",
                "WN_RELAY",
                "WN_ACCOUNT",
                "WN_DEV_SETTLEMENT_QUIESCENCE_MS",
            ] {
                command.env_remove(variable);
            }
            if json {
                command.arg("--json");
            }
            if failure == "connect" {
                command.arg("--socket").arg(&socket);
            }
            let output = command.args(["account", "list"]).output().expect("run wn");
            if let Some(server) = server {
                server.join().expect("daemon fixture");
            }
            assert_eq!(
                output.status.code(),
                Some(1),
                "local account list would succeed, so daemon failure must never replay it"
            );
            let expected = match failure {
                "connect" => ("daemon_unavailable", "daemon not running at"),
                "busy" => ("server_busy", "daemon connection capacity is busy"),
                _ => (
                    "daemon_state_unknown",
                    "command state is unknown: daemon closed the connection without responding",
                ),
            };
            if json {
                assert!(output.stderr.is_empty());
                let value: Value = serde_json::from_slice(&output.stdout).expect("JSON error");
                assert_eq!(value["ok"], false);
                assert_eq!(value["error"]["code"], expected.0);
                assert!(
                    value["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains(expected.1)
                );
            } else {
                assert!(output.stdout.is_empty());
                let stderr = String::from_utf8(output.stderr).expect("plain error");
                assert!(stderr.starts_with("error: "));
                assert!(stderr.contains(expected.1), "{stderr}");
            }
        }
    }
}

#[test]
fn daemon_start_status_execute_and_stop_are_user_facing_commands() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");

    let _daemon = DaemonGuard::detached(&socket);
    let start = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--home")
        .arg(home.path())
        .arg("--socket")
        .arg(&socket)
        .arg("--secret-store")
        .arg("file")
        // Daemon tests drive an in-process test relay at loopback; production
        // rejects non-public relay hosts unless this dev gate is set.
        .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
        .arg("--json")
        .args([
            "daemon",
            "start",
            "--discovery-relays",
            test_relay_url(),
            "--default-account-relays",
            test_relay_url(),
        ])
        .output()
        .expect("wn daemon start should run");
    assert!(
        start.status.success(),
        "daemon start failed\n{}",
        command_output_summary(&start)
    );

    let status = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(&socket)
        .arg("--json")
        .args(["daemon", "status"])
        .output()
        .expect("wn daemon status should run");
    assert!(
        status.status.success(),
        "daemon status failed\n{}",
        command_output_summary(&status)
    );
    let status_json: Value =
        serde_json::from_slice(&status.stdout).expect("status stdout should be JSON");
    assert_eq!(status_json["result"]["running"], true);
    assert!(status_json["result"]["pid"].as_u64().is_some());
    assert!(status_json["result"]["pid_file"].as_str().is_some());
    assert!(status_json["result"].get("sync_interval_ms").is_none());
    assert!(status_json["result"].get("last_sync").is_none());
    assert!(status_json["result"].get("last_runtime_activity").is_some());

    let alice_created = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(&socket)
        .arg("--json")
        .args(["create-identity"])
        .output()
        .expect("wn create-identity should run through daemon");
    assert!(
        alice_created.status.success(),
        "daemon execute failed\n{}",
        command_output_summary(&alice_created)
    );
    let created_json: Value =
        serde_json::from_slice(&alice_created.stdout).expect("created stdout should be JSON");
    assert_eq!(created_json["result"]["local_signing"], true);
    assert_eq!(created_json["result"]["key_package"]["published"], true);
    let alice = created_json["result"]["account_id"]
        .as_str()
        .expect("alice account id");

    let bob_created = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(&socket)
        .arg("--json")
        .args(["create-identity"])
        .output()
        .expect("wn second create-identity should run through daemon");
    assert!(
        bob_created.status.success(),
        "daemon second create failed\n{}",
        command_output_summary(&bob_created)
    );
    let bob_created_json: Value =
        serde_json::from_slice(&bob_created.stdout).expect("bob created stdout should be JSON");
    let bob = bob_created_json["result"]["account_id"]
        .as_str()
        .expect("bob account id");

    let group_created = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(&socket)
        .arg("--account")
        .arg(alice)
        .arg("--json")
        .args(["groups", "create", "agent", bob])
        .output()
        .expect("wn groups create should run through daemon");
    assert!(
        group_created.status.success(),
        "daemon group create failed\n{}",
        command_output_summary(&group_created)
    );

    let whoami = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(&socket)
        .arg("--json")
        .args(["whoami"])
        .output()
        .expect("wn whoami should run through daemon");
    assert!(
        whoami.status.success(),
        "daemon whoami failed\n{}",
        command_output_summary(&whoami)
    );
    let whoami_json: Value = serde_json::from_slice(&whoami.stdout).expect("whoami stdout JSON");
    assert_eq!(
        whoami_json["result"]["accounts"]
            .as_array()
            .expect("accounts")
            .len(),
        2
    );

    let stop = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(&socket)
        .arg("--json")
        .args(["daemon", "stop"])
        .output()
        .expect("wn daemon stop should run");
    assert!(
        stop.status.success(),
        "daemon stop failed\n{}",
        command_output_summary(&stop)
    );
    // `daemon stop` reports success only once the daemon has exited, so a
    // passing run leaves nothing for the guard to clean up.
    assert_eq!(wnd_pids_for_socket(&socket), Vec::<libc::pid_t>::new());
}

/// `wn --json daemon start` for `home` on `socket`, against the test relay.
fn daemon_start_command(home: &std::path::Path, socket: &std::path::Path) -> Command {
    let mut command = cli_binary(env!("CARGO_BIN_EXE_wn"));
    command
        .arg("--home")
        .arg(home)
        .arg("--socket")
        .arg(socket)
        .arg("--secret-store")
        .arg("file")
        .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
        .arg("--json")
        .args([
            "daemon",
            "start",
            "--discovery-relays",
            test_relay_url(),
            "--default-account-relays",
            test_relay_url(),
        ]);
    command
}

#[cfg(feature = "test-policy-overrides")]
fn daemon_start_error(start: &Output) -> (String, String) {
    assert!(
        !start.status.success(),
        "daemon start unexpectedly succeeded\n{}",
        command_output_summary(start)
    );
    let value: Value = serde_json::from_slice(&start.stdout).expect("start stdout should be JSON");
    let field = |name: &str| {
        value["error"][name]
            .as_str()
            .unwrap_or_else(|| panic!("error {name}\n{}", command_output_summary(start)))
            .to_owned()
    };
    (field("code"), field("message"))
}

#[test]
fn daemon_start_reports_the_daemon_it_spawned_once_it_answers() {
    use std::os::unix::fs::MetadataExt;

    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let _daemon = DaemonGuard::detached(&socket);
    fs_private::create_dir_all_private(socket.parent().unwrap()).expect("socket directory");
    drop(fs_private::bind_unix_listener_private(&socket, 0o600).expect("leave a stale socket"));

    let start = daemon_start_command(home.path(), &socket)
        .output()
        .expect("wn daemon start should run");

    assert!(
        start.status.success(),
        "daemon start failed\n{}",
        command_output_summary(&start)
    );
    let value: Value = serde_json::from_slice(&start.stdout).expect("start stdout should be JSON");
    assert_eq!(value["result"]["running"], true);
    let pid = value["result"]["pid"]
        .as_i64()
        .and_then(|pid| libc::pid_t::try_from(pid).ok())
        .expect("started daemon pid");
    let original = socket.symlink_metadata().expect("live socket metadata");
    let lock_mode = socket
        .with_extension("sock.lock")
        .metadata()
        .expect("daemon socket lease metadata")
        .permissions()
        .mode();
    assert_eq!(lock_mode & 0o777, 0o600);

    let other_home = tempfile::tempdir().expect("other home");
    let competing_wnd = cli_binary(env!("CARGO_BIN_EXE_wnd"))
        .arg("--home")
        .arg(other_home.path())
        .arg("--socket")
        .arg(&socket)
        .arg("--discovery-relays")
        .arg(test_relay_url())
        .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
        .output()
        .expect("competing wnd should run");
    assert_eq!(competing_wnd.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&competing_wnd.stderr).contains("daemon already running"),
        "{}",
        command_output_summary(&competing_wnd)
    );

    let competing_wn = daemon_start_command(other_home.path(), &socket)
        .output()
        .expect("competing wn daemon start should run");
    assert!(
        competing_wn.status.success(),
        "{}",
        command_output_summary(&competing_wn)
    );
    let value: Value = serde_json::from_slice(&competing_wn.stdout).expect("start JSON");
    assert_eq!(value["result"]["pid"], pid, "{value}");
    assert_eq!(
        socket
            .symlink_metadata()
            .expect("live socket retained")
            .ino(),
        original.ino()
    );
    assert_eq!(wnd_pids_for_socket(&socket), vec![pid]);
}

#[cfg(feature = "test-policy-overrides")]
#[test]
fn daemon_start_fails_at_once_when_the_daemon_it_spawned_exits() {
    let home = tempfile::tempdir().expect("tempdir");
    // wnd cannot make its socket under a regular file, so it exits at startup.
    let not_a_dir = home.path().join("not-a-dir");
    std::fs::write(&not_a_dir, b"").expect("write file");
    let socket = not_a_dir.join("wnd.sock");
    let _daemon = DaemonGuard::detached(&socket);

    let started = Instant::now();
    let start = daemon_start_command(home.path(), &socket)
        // A cap long enough that waiting for it would fail the test.
        .env("WN_DEV_DAEMON_START_TIMEOUT_MS", "600000")
        .output()
        .expect("wn daemon start should run");
    let elapsed = started.elapsed();

    let (code, message) = daemon_start_error(&start);
    assert_eq!(code, "daemon_start_failed");
    assert!(
        message.contains("exited before it became ready"),
        "{message}"
    );
    assert!(message.contains("Not a directory"), "{message}");
    assert!(
        elapsed < Duration::from_secs(120),
        "an exited daemon must not wait for the cap: {elapsed:?}"
    );
}

#[cfg(feature = "test-policy-overrides")]
#[test]
fn daemon_start_stops_the_daemon_it_spawned_at_the_cap() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let _daemon = DaemonGuard::detached(&socket);

    let start = daemon_start_command(home.path(), &socket)
        // Reach the cap before the spawned daemon can answer.
        .env("WN_DEV_DAEMON_START_TIMEOUT_MS", "0")
        .output()
        .expect("wn daemon start should run");

    let (code, message) = daemon_start_error(&start);
    assert_eq!(code, "daemon_start_timeout");
    assert!(message.contains("so it was stopped"), "{message}");
    assert_eq!(wnd_pids_for_socket(&socket), Vec::<libc::pid_t>::new());

    // Whatever the stopped daemon left behind does not block the next start.
    let restart = daemon_start_command(home.path(), &socket)
        .output()
        .expect("wn daemon start should run");
    assert!(
        restart.status.success(),
        "daemon restart failed\n{}",
        command_output_summary(&restart)
    );
}

#[test]
fn daemon_runtime_subscriptions_update_local_accounts_without_manual_sync() {
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");

    let daemon = DaemonGuard::detached(&socket);
    let start = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--home")
        .arg(home.path())
        .arg("--socket")
        .arg(&socket)
        .arg("--secret-store")
        .arg("file")
        // Daemon tests drive an in-process test relay at loopback; production
        // rejects non-public relay hosts unless this dev gate is set.
        .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
        .arg("--json")
        .args([
            "daemon",
            "start",
            "--discovery-relays",
            test_relay_url(),
            "--default-account-relays",
            test_relay_url(),
        ])
        .output()
        .expect("wn daemon start should run");
    assert!(
        start.status.success(),
        "daemon start failed\n{}",
        command_output_summary(&start)
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut saw_group = false;
    while Instant::now() < deadline {
        let output = cli_binary(env!("CARGO_BIN_EXE_wn"))
            .arg("--socket")
            .arg(&socket)
            .arg("--account")
            .arg(&bob)
            .arg("--json")
            .args(["chats", "list"])
            .output()
            .expect("wn chats list should run through daemon");
        if output.status.success() {
            let value: Value =
                serde_json::from_slice(&output.stdout).expect("stdout should be JSON");
            if value["result"]["chats"]
                .as_array()
                .is_some_and(|chats| chats.iter().any(|chat| chat["group_id"] == group_id))
            {
                saw_group = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    daemon.stop();

    assert!(
        saw_group,
        "daemon runtime subscriptions did not join Bob to the group"
    );
}

#[test]
fn group_create_can_invite_a_member_by_fetched_pubkey() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();

    let alice = create_account(home.path());
    let bob = create_account_with_relays(home.path(), relay, relay);
    let bob_account_id = bob["account_id"].as_str().expect("bob account id");

    run_json(
        home.path(),
        &["--account", bob_account_id, "keys", "publish"],
    );
    run_json(
        home.path(),
        &["keys", "fetch", bob_account_id, "--bootstrap-relays", relay],
    );

    let created_group = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "group",
            "create",
            "pubkey",
            bob_account_id,
        ],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");

    let bob_join = sync_until_joined(home.path(), test_relay_url(), bob_account_id, group_id);
    assert_eq!(bob_join["joined_groups"][0], group_id);
}

#[test]
fn group_create_fetches_missing_key_package_for_pubkey_members() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = test_relay_url();

    let alice = create_account(home.path());
    let bob = create_account_with_relays(home.path(), relay, relay);
    let bob_account_id = bob["account_id"].as_str().expect("bob account id");

    run_json(
        home.path(),
        &["--account", bob_account_id, "keys", "publish"],
    );

    let created_group = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "group",
            "create",
            "pubkey",
            bob_account_id,
        ],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");

    let bob_join = sync_until_joined(home.path(), test_relay_url(), bob_account_id, group_id);
    assert_eq!(bob_join["joined_groups"][0], group_id);
}

#[test]
fn unavailable_create_is_noop() {
    let alice_home = tempfile::tempdir().expect("alice tempdir");
    let bob_home = tempfile::tempdir().expect("bob tempdir");
    let relay = TestRelay::new();
    let relay_url = relay.url();

    let bob = create_account_with_real_relay(bob_home.path(), relay_url);
    let listed = run_json_with_relay(
        bob_home.path(),
        relay_url,
        &["--account", &bob, "keys", "list"],
    );
    // Both of Bob's KeyPackages: the classical and the post-quantum one.
    for key in listed["keys"]
        .as_array()
        .expect("Bob's published KeyPackages")
    {
        let event_id = key["key_package_event_id"]
            .as_str()
            .expect("Bob's published KeyPackage event id");
        let deleted = run_json_with_relay(
            bob_home.path(),
            relay_url,
            &["--account", &bob, "keys", "delete", event_id],
        );
        assert_eq!(deleted["deleted"], true);
    }

    let alice = create_account_with_real_relay(alice_home.path(), relay_url);
    let result = run_json_with_relay(
        alice_home.path(),
        relay_url,
        &["--account", &alice, "group", "create", "general", &bob],
    );

    assert!(result["group_id"].is_null());
    assert_eq!(
        result["member_outcomes"],
        serde_json::json!([{
            "account_id_hex": bob,
            "status": "missing_key_package",
            "selected_device_count": 0
        }])
    );
    let chats = run_json_with_relay(
        alice_home.path(),
        relay_url,
        &["--account", &alice, "chats", "list"],
    );
    assert_eq!(chats["chats"], serde_json::json!([]));
}

#[test]
fn group_create_fetches_rotated_remote_key_package_via_discovery_relays() {
    let alice_home = tempfile::tempdir().expect("alice tempdir");
    let bob_home = tempfile::tempdir().expect("bob tempdir");
    let relay = test_relay_url();

    let bob_created = run_json_with_relay(bob_home.path(), relay, &["create-identity"]);
    let bob = bob_created["account_id"].as_str().expect("bob account id");
    run_json_with_relay(
        bob_home.path(),
        relay,
        &["--account", bob, "keys", "rotate"],
    );

    let alice_created = run_json_with_relay(alice_home.path(), relay, &["create-identity"]);
    let alice = alice_created["account_id"]
        .as_str()
        .expect("alice account id");

    let created_group = run_json_with_relay(
        alice_home.path(),
        relay,
        &["--account", alice, "groups", "create", "remote", bob],
    );

    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(bob_home.path(), relay, bob, group_id);
    let members = run_json_with_relay(
        bob_home.path(),
        relay,
        &["--account", bob, "groups", "members", group_id],
    );
    assert_eq!(member_accounts(&members), sorted_accounts([alice, bob]));
}

#[test]
fn group_archive_is_local_state_not_membership_state() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    run_json(home.path(), &["--account", &bob, "sync"]);

    let archived = run_json(
        home.path(),
        &["--account", &bob, "chats", "archive", group_id],
    );
    assert_eq!(archived["group"]["archived"], true);

    let visible = run_json(home.path(), &["--account", &bob, "chats", "list"]);
    assert_eq!(visible["chats"], serde_json::json!([]));

    let included = run_json(
        home.path(),
        &["--account", &bob, "chats", "list", "--include-archived"],
    );
    assert_eq!(included["chats"][0]["group_id"], group_id);
    assert_eq!(included["chats"][0]["archived"], true);

    let bob_members = run_json(
        home.path(),
        &["--account", &bob, "group", "members", group_id],
    );
    assert_eq!(
        member_accounts(&bob_members),
        sorted_accounts([&alice, &bob])
    );

    let alice_chats = run_json(home.path(), &["--account", &alice, "chats", "list"]);
    assert_eq!(alice_chats["chats"][0]["archived"], false);

    let unarchived = run_json(
        home.path(),
        &["--account", &bob, "chats", "unarchive", group_id],
    );
    assert_eq!(unarchived["group"]["archived"], false);
    let visible = run_json(home.path(), &["--account", &bob, "chats", "list"]);
    assert_eq!(visible["chats"][0]["group_id"], group_id);
}

#[test]
fn local_group_message_workflow_runs_through_the_dm_contract() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let alice_profile = run_json(home.path(), &["--account", &alice, "profile", "show"]);
    let alice_display_name = alice_profile["profile"]["display_name"]
        .as_str()
        .expect("alice display name")
        .to_owned();
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let unpublished_home = tempfile::tempdir().expect("unpublished peer tempdir");
    let unavailable = marmot_account::AccountHome::open(unpublished_home.path())
        .create_account("unpublished")
        .unwrap()
        .account_id_hex;

    let created_group = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "group",
            "create",
            "general",
            &bob,
            &unavailable,
        ],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    assert_eq!(
        created_group["member_outcomes"],
        serde_json::json!([
            {"account_id_hex": bob, "status": "selected", "selected_device_count": 1},
            {"account_id_hex": unavailable, "status": "missing_key_package", "selected_device_count": 0}
        ])
    );
    assert_eq!(
        member_accounts(&created_group),
        sorted_accounts([alice.as_str(), bob.as_str()])
    );

    let bob_join = sync_until_joined(home.path(), test_relay_url(), &bob, group_id);
    assert_eq!(bob_join["joined_groups"][0], group_id);

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            "hello",
            "bob",
        ],
    );

    let bob_sync = sync_until_message(home.path(), test_relay_url(), &bob, "hello bob");
    assert_eq!(bob_sync["messages"][0]["from"], alice);
    assert_eq!(
        bob_sync["messages"][0]["from_display_name"],
        alice_display_name
    );
    assert_eq!(bob_sync["messages"][0]["group_id"], group_id);
    assert_eq!(bob_sync["messages"][0]["plaintext"], "hello bob");

    let bob_messages = run_json(home.path(), &["--account", &bob, "message", "list"]);
    assert_eq!(bob_messages["messages"][0]["from"], alice);
    assert_eq!(
        bob_messages["messages"][0]["from_display_name"],
        alice_display_name
    );
    assert_eq!(bob_messages["messages"][0]["group_id"], group_id);
    assert_eq!(bob_messages["messages"][0]["plaintext"], "hello bob");
}

#[test]
fn cli_can_inspect_projected_groups_messages_and_status() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    assert_eq!(created_group["profile"]["component_id"], 0x8001);
    assert_eq!(
        created_group["profile"]["component"],
        "marmot.group.profile.v1"
    );
    assert_eq!(created_group["profile"]["name"], "general");
    assert_eq!(
        created_group["image"]["component"],
        "marmot.group.blossom.image.v1"
    );
    assert_eq!(created_group["image"]["present"], false);
    assert_eq!(created_group["admin_policy"]["component_id"], 0x8003);
    assert_eq!(
        created_group["admin_policy"]["component"],
        "marmot.group.admin-policy.v1"
    );
    assert_eq!(
        created_group["admin_policy"]["admins"],
        serde_json::json!([alice])
    );
    run_json(home.path(), &["--account", &bob, "sync"]);

    let chats = run_json(home.path(), &["--account", &bob, "chats", "list"]);
    assert_eq!(chats["chats"][0]["group_id"], group_id);
    assert_eq!(chats["chats"][0]["profile"]["name"], "general");
    assert_eq!(
        chats["chats"][0]["admin_policy"]["admins"],
        serde_json::json!([alice])
    );

    let group = run_json(home.path(), &["--account", &bob, "chats", "show", group_id]);
    assert_eq!(group["group"]["group_id"], group_id);
    assert_eq!(group["group"]["profile"]["name"], "general");

    let group = run_json(
        home.path(),
        &["--account", &bob, "groups", "show", group_id],
    );
    assert_eq!(group["group"]["group_id"], group_id);
    assert_eq!(group["group"]["profile"]["name"], "general");
    assert_eq!(
        group["group"]["nostr_routing"]["component"],
        "marmot.transport.nostr.routing.v1"
    );
    assert_eq!(group["mls"]["epoch"], 1);
    assert_eq!(group["mls"]["member_count"], 2);

    let first_send = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            "first",
        ],
    );
    let first_message_id = first_send["message_ids"][0].as_str().expect("message id");
    let alice_messages = run_json(home.path(), &["--account", &alice, "message", "list"]);
    assert_eq!(alice_messages["messages"].as_array().unwrap().len(), 1);
    assert_eq!(alice_messages["messages"][0]["direction"], "sent");
    assert_eq!(
        alice_messages["messages"][0]["message_id"],
        first_message_id
    );
    assert_eq!(alice_messages["messages"][0]["from"], alice);
    assert_eq!(alice_messages["messages"][0]["plaintext"], "first");

    run_json(home.path(), &["--account", &alice, "sync"]);
    let alice_messages_after_echo =
        run_json(home.path(), &["--account", &alice, "message", "list"]);
    assert_eq!(
        alice_messages_after_echo["messages"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "author relay echoes should not duplicate a published outbound message"
    );

    let second_send = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            "second",
        ],
    );
    assert!(second_send["message_ids"][0].as_str().is_some());
    sync_until_message(home.path(), test_relay_url(), &bob, "second");

    let messages = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "message",
            "list",
            "--group",
            group_id,
            "--limit",
            "2",
        ],
    );
    assert_eq!(messages["messages"].as_array().unwrap().len(), 2);
    assert_message_plaintexts(&messages, &["first", "second"]);
    assert!(
        messages["messages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|message| message["direction"] == "received")
    );

    let status = run_json(home.path(), &["account", "status", &bob]);
    assert_eq!(status["counts"]["groups"], 1);
    assert_eq!(status["counts"]["messages"], 2);
    assert_eq!(status["secret_store"]["backend"], "file");
    assert_eq!(status["projections"]["account"]["exists"], true);
    assert_eq!(status["projections"]["account"]["encrypted"], true);
}

#[test]
fn group_update_publishes_profile_component_changes() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    run_json(home.path(), &["--account", &bob, "sync"]);

    let updated = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "group",
            "update",
            group_id,
            "--name",
            "team room",
            "--description",
            "daily coordination",
        ],
    );
    assert_eq!(updated["group"]["profile"]["name"], "team room");
    assert_eq!(
        updated["group"]["profile"]["description"],
        "daily coordination"
    );
    assert_eq!(updated["published"], 1);

    run_json(home.path(), &["--account", &bob, "sync"]);
    let bob_group = run_json(home.path(), &["--account", &bob, "chats", "show", group_id]);
    assert_eq!(bob_group["group"]["profile"]["name"], "team room");
    assert_eq!(
        bob_group["group"]["profile"]["description"],
        "daily coordination"
    );
}

#[test]
fn groups_set_avatar_url_round_trips_through_sync_and_show() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    run_json(home.path(), &["--account", &bob, "sync"]);

    // Set the URL avatar on alice.
    let set = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "set-avatar-url",
            group_id,
            "--url",
            "https://cdn.example.com/a.png",
            "--dim",
            "512x512",
        ],
    );
    assert_eq!(set["group"]["avatar_url"]["present"], true);
    assert_eq!(
        set["group"]["avatar_url"]["url"],
        "https://cdn.example.com/a.png"
    );
    assert_eq!(set["group"]["avatar_url"]["dim"], "512x512");
    assert_eq!(set["published"], 1);

    // alice's own show renders it (human + JSON).
    let alice_show = run_json(
        home.path(),
        &["--account", &alice, "groups", "show", group_id],
    );
    assert_eq!(
        alice_show["group"]["avatar_url"]["url"],
        "https://cdn.example.com/a.png"
    );

    // bob syncs and sees the avatar in the projection.
    run_json(home.path(), &["--account", &bob, "sync"]);
    let bob_group = run_json(home.path(), &["--account", &bob, "chats", "show", group_id]);
    assert_eq!(bob_group["group"]["avatar_url"]["present"], true);
    assert_eq!(
        bob_group["group"]["avatar_url"]["url"],
        "https://cdn.example.com/a.png"
    );

    // Updating to a new URL replaces the previous one.
    let updated = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "set-avatar-url",
            group_id,
            "--url",
            "https://cdn.example.com/b.png",
        ],
    );
    assert_eq!(
        updated["group"]["avatar_url"]["url"],
        "https://cdn.example.com/b.png"
    );

    // Clearing removes the avatar.
    let cleared = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "set-avatar-url",
            group_id,
            "--clear",
        ],
    );
    assert_eq!(cleared["group"]["avatar_url"]["present"], false);

    run_json(home.path(), &["--account", &bob, "sync"]);
    let bob_cleared = run_json(home.path(), &["--account", &bob, "chats", "show", group_id]);
    assert_eq!(bob_cleared["group"]["avatar_url"]["present"], false);

    // A non-HTTPS URL surfaces the stable typed error code.
    let err = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "set-avatar-url",
            group_id,
            "--url",
            "http://cdn.example.com/a.png",
        ],
    );
    assert_eq!(err["code"], "invalid_group_avatar_url");

    // An explicitly empty `--url ""` is rejected as a malformed URL rather than
    // silently clearing the avatar.
    let empty_err = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "set-avatar-url",
            group_id,
            "--url",
            "",
        ],
    );
    assert_eq!(empty_err["code"], "invalid_group_avatar_url");

    for args in [
        vec!["--account", &alice, "groups", "set-avatar-url", group_id],
        vec![
            "--account",
            &alice,
            "groups",
            "set-avatar-url",
            group_id,
            "--dim",
            "512x512",
        ],
    ] {
        let error = run_json_error(home.path(), &args);
        assert_eq!(error["code"], "usage");
        assert!(error["message"].as_str().unwrap().contains("--url"));
    }
}

#[test]
fn non_admin_group_mutations_return_admin_policy_errors() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    let carol = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    run_json(home.path(), &["--account", &carol, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    run_json(home.path(), &["--account", &bob, "sync"]);

    let invite_error = run_json_error(
        home.path(),
        &["--account", &bob, "group", "invite", group_id, &carol],
    );
    assert_eq!(invite_error["code"], "not_group_admin");

    let update_error = run_json_error(
        home.path(),
        &[
            "--account",
            &bob,
            "group",
            "update",
            group_id,
            "--name",
            "nope",
        ],
    );
    assert_eq!(update_error["code"], "not_group_admin");
}

#[test]
fn groups_promote_and_demote_update_admin_policy_authorization() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "admins", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    let initial_admins = run_json(
        home.path(),
        &["--account", &alice, "groups", "admins", group_id],
    );
    assert_eq!(admin_accounts(&initial_admins), sorted_accounts([&alice]));

    let promoted = run_json(
        home.path(),
        &["--account", &alice, "groups", "promote", group_id, &bob],
    );
    assert_eq!(promoted["published"], 1);
    assert_eq!(
        promoted["group"]["admin_policy"]["admins"],
        serde_json::json!(sorted_accounts([&alice, &bob]))
    );

    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);
    sync_until_admins(
        home.path(),
        &bob,
        group_id,
        [&alice, &bob],
        "first-promotion",
    );
    let bob_rename = run_json(
        home.path(),
        &["--account", &bob, "groups", "rename", group_id, "bob-led"],
    );
    assert_eq!(bob_rename["published"], 1);
    assert_eq!(bob_rename["group"]["profile"]["name"], "bob-led");

    let self_demoted = run_json(
        home.path(),
        &["--account", &bob, "groups", "self-demote", group_id],
    );
    assert_eq!(self_demoted["published"], 1);
    assert_eq!(
        self_demoted["group"]["admin_policy"]["admins"],
        serde_json::json!(sorted_accounts([&alice]))
    );
    let self_demoted_error = run_json_error(
        home.path(),
        &["--account", &bob, "groups", "rename", group_id, "nope"],
    );
    assert_eq!(self_demoted_error["code"], "not_group_admin");

    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let demote_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "demotions", &bob],
    );
    let demote_group_id = demote_group["group_id"].as_str().expect("group id");
    let second_promoted = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "promote",
            demote_group_id,
            &bob,
        ],
    );
    sync_until_joined(home.path(), test_relay_url(), &bob, demote_group_id);
    let observed = std::panic::catch_unwind(|| {
        sync_until_admins(
            home.path(),
            &bob,
            demote_group_id,
            [&alice, &bob],
            "second-promotion",
        );
    });
    if let Err(failure) = observed {
        // Returned counts describe this send pass and local projection only.
        eprintln!(
            "second_promotion_observation published={:?} message_count={:?} sender_admin_count={:?}",
            second_promoted["published"].as_u64(),
            second_promoted["message_ids"].as_array().map(Vec::len),
            second_promoted["group"]["admin_policy"]["admins"]
                .as_array()
                .map(Vec::len),
        );
        std::panic::resume_unwind(failure);
    }

    let demoted = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "demote",
            demote_group_id,
            &bob,
        ],
    );
    assert_eq!(demoted["published"], 1);
    assert_eq!(
        demoted["group"]["admin_policy"]["admins"],
        serde_json::json!(sorted_accounts([&alice]))
    );

    sync_until_admins(
        home.path(),
        &bob,
        demote_group_id,
        [&alice],
        "second-demotion",
    );
    let demoted_error = run_json_error(
        home.path(),
        &[
            "--account",
            &bob,
            "groups",
            "rename",
            demote_group_id,
            "nope",
        ],
    );
    assert_eq!(demoted_error["code"], "not_group_admin");
}

#[test]
fn group_members_invite_and_remove_flow_updates_projected_members() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    let carol = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    run_json(home.path(), &["--account", &carol, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "general", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    run_json(home.path(), &["--account", &bob, "sync"]);

    let initial_members = run_json(
        home.path(),
        &["--account", &alice, "group", "members", group_id],
    );
    assert_eq!(
        member_accounts(&initial_members),
        sorted_accounts([&alice, &bob])
    );

    let invite = run_json(
        home.path(),
        &["--account", &alice, "group", "invite", group_id, &carol],
    );
    assert_eq!(invite["published"], 1);
    sync_until_member(home.path(), &bob, group_id, &carol);
    sync_until_joined(home.path(), test_relay_url(), &carol, group_id);

    let invited_members = run_json(
        home.path(),
        &["--account", &alice, "group", "members", group_id],
    );
    assert_eq!(
        member_accounts(&invited_members),
        sorted_accounts([&alice, &bob, &carol])
    );

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            "history",
            "stays",
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &bob, "history stays");
    sync_until_message(home.path(), test_relay_url(), &carol, "history stays");

    let remove = run_json(
        home.path(),
        &["--account", &alice, "group", "remove", group_id, &bob],
    );
    assert_eq!(remove["published"], 1);
    run_json(home.path(), &["--account", &bob, "sync"]);
    run_json(home.path(), &["--account", &carol, "sync"]);

    let alice_members = run_json(
        home.path(),
        &["--account", &alice, "group", "members", group_id],
    );
    assert_eq!(
        member_accounts(&alice_members),
        sorted_accounts([&alice, &carol])
    );

    let carol_members = run_json(
        home.path(),
        &["--account", &carol, "group", "members", group_id],
    );
    assert_eq!(
        member_accounts(&carol_members),
        sorted_accounts([&alice, &carol])
    );

    let bob_group = run_json(home.path(), &["--account", &bob, "chats", "show", group_id]);
    assert_eq!(bob_group["group"]["profile"]["name"], "general");
    let bob_members = run_json(
        home.path(),
        &["--account", &bob, "group", "members", group_id],
    );
    assert_eq!(
        member_accounts(&bob_members),
        sorted_accounts([&alice, &carol])
    );
    let bob_history = run_json(
        home.path(),
        &["--account", &bob, "message", "list", "--group", group_id],
    );
    // bob retains chat history after removal. The list now also carries a
    // kind-1210 group system row for his removal, so assert by content rather
    // than position.
    let bob_messages = bob_history["messages"]
        .as_array()
        .expect("messages should be an array");
    assert!(
        bob_messages
            .iter()
            .any(|message| message["plaintext"] == "history stays"),
        "bob should retain the chat after removal; got {bob_messages:?}"
    );
}

#[test]
fn three_user_message_lifecycle_covers_invite_remove_and_later_delivery() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    let carol = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    run_json(home.path(), &["--account", &carol, "keys", "publish"]);

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", "three-way", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    run_json(home.path(), &["--account", &bob, "sync"]);

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            "before",
            "carol",
        ],
    );
    let bob_sync = sync_until_message(home.path(), test_relay_url(), &bob, "before carol");
    assert_message_plaintexts(&bob_sync, &["before carol"]);

    let invite = run_json(
        home.path(),
        &["--account", &alice, "group", "invite", group_id, &carol],
    );
    assert_eq!(invite["published"], 1);
    run_json(home.path(), &["--account", &bob, "sync"]);
    let carol_join = sync_until_joined(home.path(), test_relay_url(), &carol, group_id);
    assert_eq!(carol_join["joined_groups"][0], group_id);

    run_json(
        home.path(),
        &[
            "--account",
            &carol,
            "message",
            "send",
            "--group",
            group_id,
            "carol",
            "joined",
        ],
    );
    let alice_after_carol =
        sync_until_message(home.path(), test_relay_url(), &alice, "carol joined");
    assert_message_plaintexts(&alice_after_carol, &["carol joined"]);
    let bob_after_carol = sync_until_message(home.path(), test_relay_url(), &bob, "carol joined");
    assert_message_plaintexts(&bob_after_carol, &["carol joined"]);

    let remove = run_json(
        home.path(),
        &["--account", &alice, "group", "remove", group_id, &bob],
    );
    assert_eq!(remove["published"], 1);
    run_json(home.path(), &["--account", &bob, "sync"]);
    run_json(home.path(), &["--account", &carol, "sync"]);

    run_json(
        home.path(),
        &[
            "--account",
            &carol,
            "message",
            "send",
            "--group",
            group_id,
            "after",
            "bob",
            "removed",
        ],
    );
    let alice_after_remove =
        sync_until_message(home.path(), test_relay_url(), &alice, "after bob removed");
    assert_message_plaintexts(&alice_after_remove, &["after bob removed"]);
    let bob_after_remove = run_json(home.path(), &["--account", &bob, "sync"]);
    assert_no_message_plaintext(&bob_after_remove, "after bob removed");

    let bob_messages = run_json(
        home.path(),
        &["--account", &bob, "message", "list", "--group", group_id],
    );
    assert_message_plaintexts(&bob_messages, &["before carol", "carol joined"]);
    assert_no_message_plaintext(&bob_messages, "after bob removed");

    let bob_send_error = run_json_error(
        home.path(),
        &[
            "--account",
            &bob,
            "message",
            "send",
            "--group",
            group_id,
            "removed",
            "sender",
        ],
    );
    // A copy whose canonical state records our own removal is terminal for
    // outbound work (#376 realization semantics). The app-layer send preflight
    // now refuses it before any optimistic projection, so the deterministic
    // contract is the typed `group_removed` code rather than the engine's
    // untyped `invalid_transition` from its own gate behind it.
    assert_eq!(bob_send_error["code"], "group_removed");
    assert_eq!(bob_send_error["group_id"], group_id);
    let message = bob_send_error["message"].as_str().expect("error message");
    assert!(
        message.contains("removed from the group"),
        "removed-copy send should explain the terminal state; got {message}"
    );
    // Refused before projection: the failed send left no optimistic row behind.
    let bob_messages = run_json(
        home.path(),
        &["--account", &bob, "message", "list", "--group", group_id],
    );
    assert_no_message_plaintext(&bob_messages, "removed sender");
}

#[test]
fn real_local_relays_deliver_cli_messages_over_sdk_path() {
    let relays = real_relay_urls();
    let available_relays = relays
        .iter()
        .filter(|relay| local_relay_available(relay))
        .collect::<Vec<_>>();
    if available_relays.is_empty() {
        assert!(
            !require_real_relays(),
            "real relay CLI E2E requires one of these relays to be reachable: {relays:?}"
        );
        eprintln!("skipping real relay CLI E2E: no local relay ports are reachable");
        return;
    }

    for relay in available_relays {
        let relay = relay.as_str();
        let home = tempfile::tempdir().expect("tempdir");
        let alice = create_account_with_real_relay(home.path(), relay);
        let bob = create_account_with_real_relay(home.path(), relay);
        run_json_with_relay(home.path(), relay, &["--account", &bob, "keys", "publish"]);

        let group_name = format!(
            "real-relay-{}",
            relay.rsplit(':').next().unwrap_or("unknown")
        );
        let created_group = run_json_with_relay(
            home.path(),
            relay,
            &["--account", &alice, "group", "create", &group_name, &bob],
        );
        let group_id = created_group["group_id"].as_str().expect("group id");

        let bob_join = sync_until_joined(home.path(), relay, &bob, group_id);
        assert_eq!(bob_join["joined_groups"][0], group_id);

        let body = format!("hello over {relay}");
        run_json_with_relay(
            home.path(),
            relay,
            &[
                "--account",
                &alice,
                "message",
                "send",
                "--group",
                group_id,
                &body,
            ],
        );
        let bob_sync = sync_until_message(home.path(), relay, &bob, &body);
        assert_message_plaintexts(&bob_sync, &[&body]);

        let bob_messages = run_json_with_relay(
            home.path(),
            relay,
            &["--account", &bob, "message", "list", "--group", group_id],
        );
        assert_message_plaintexts(&bob_messages, &[&body]);
    }
}

#[test]
fn daemon_real_relay_keeps_live_subscriptions_without_polling_knobs() {
    let relays = real_relay_urls();
    let Some(relay) = relays.iter().find(|relay| local_relay_available(relay)) else {
        assert!(
            !require_real_relays(),
            "live daemon relay E2E requires one of these relays to be reachable: {relays:?}"
        );
        eprintln!("skipping live daemon relay E2E: no local relay ports are reachable");
        return;
    };
    let relay = relay.as_str();
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");

    let alice = create_account_with_real_relay(home.path(), relay);
    let bob = create_account_with_real_relay(home.path(), relay);
    run_json_with_relay(home.path(), relay, &["--account", &bob, "keys", "publish"]);

    let daemon = DaemonGuard::detached(&socket);
    let start = wn_with_relay(home.path(), relay)
        .args(["daemon", "start"])
        .output()
        .expect("wn daemon start should run");
    assert!(
        start.status.success(),
        "daemon start failed\n{}",
        command_output_summary(&start)
    );
    wait_for_daemon(&socket);

    let group_name = format!(
        "live-daemon-{}",
        relay.rsplit(':').next().unwrap_or("unknown")
    );
    let created_group = run_json_with_relay(
        home.path(),
        relay,
        &["--account", &alice, "group", "create", &group_name, &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");

    wait_until_chat_visible(home.path(), relay, &bob, group_id);

    let body = format!("daemon live hello over {relay}");
    run_json_with_relay(
        home.path(),
        relay,
        &[
            "--account",
            &alice,
            "message",
            "send",
            "--group",
            group_id,
            &body,
        ],
    );

    let messages = wait_until_projected_message(home.path(), relay, &bob, group_id, &body);
    assert_message_plaintexts(&messages, &[&body]);

    daemon.stop();
}

#[test]
fn usage_diagnostics_show_preserves_saved_permission_without_export_configuration() {
    let home = tempfile::tempdir().unwrap();
    let execute = |action: &str, configured: bool| {
        let mut command = wn_without_relay(home.path());
        for name in [
            "MARMOT_PRODUCT_ANALYTICS_EVENTS_ENDPOINT",
            "MARMOT_PRODUCT_ANALYTICS_APP_KEY",
            "MARMOT_PRODUCT_ANALYTICS_OPERATOR",
            "MARMOT_PRODUCT_ANALYTICS_ENVIRONMENT",
            "MARMOT_PRODUCT_ANALYTICS_ALLOW_LOOPBACK",
        ] {
            command.env_remove(name);
        }
        if configured {
            command
                .env(
                    "MARMOT_PRODUCT_ANALYTICS_EVENTS_ENDPOINT",
                    "https://analytics.example/api/v0/events",
                )
                .env("MARMOT_PRODUCT_ANALYTICS_APP_KEY", "A-SH-synthetic")
                .env("MARMOT_PRODUCT_ANALYTICS_OPERATOR", "test_operator")
                .env("MARMOT_PRODUCT_ANALYTICS_ENVIRONMENT", "staging");
        }
        let output = command
            .args(["usage-diagnostics", action])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            command_output_summary(&output)
        );
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["ok"], true);
        response["result"].clone()
    };
    let granted = execute("enable", true);
    assert_eq!(granted["settings"]["decision"], "Granted");
    let shown = execute("show", false);
    assert_eq!(shown["settings"], granted["settings"]);
    assert_eq!(shown["status"]["telemetry"], "Disabled");
    assert_eq!(shown["status"]["product_analytics"], "Disabled");
    let declined = execute("disable", false);
    assert_eq!(declined["settings"]["decision"], "Declined");
    assert_eq!(execute("show", false)["settings"], declined["settings"]);
}

#[test]
fn plain_human_output_sanitizes_untrusted_remote_text_without_mutating_json_or_storage() {
    let home = tempfile::tempdir().expect("tempdir");
    const HOSTILE_TEXT: &str = "hello\u{1b}]52;c;YXR0YWNr\u{7}world\u{1b}[2J";
    const SANITIZED_TEXT: &str = "hello]52;c;YXR0YWNrworld[2J";
    const HOSTILE_NAME: &str = "ops\u{202e}chat";
    const SANITIZED_NAME: &str = "opschat";
    const HOSTILE_DISPLAY: &str = "Ali\u{202e}ce";
    const SANITIZED_DISPLAY: &str = "Alice";

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    run_json_with_relay(
        home.path(),
        test_relay_url(),
        &[
            "--account",
            &alice,
            "profile",
            "update",
            "--display-name",
            HOSTILE_DISPLAY,
        ],
    );

    let created_group = run_json(
        home.path(),
        &["--account", &alice, "group", "create", HOSTILE_NAME, &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    assert_eq!(created_group["name"], HOSTILE_NAME);
    assert_eq!(created_group["profile"]["name"], HOSTILE_NAME);
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    let invites_json = run_json(home.path(), &["--account", &bob, "groups", "invites"]);
    assert_eq!(invites_json["invites"][0]["profile"]["name"], HOSTILE_NAME);
    let invites_plain = run_plain(home.path(), &["--account", &bob, "groups", "invites"]);
    assert!(
        invites_plain.contains(SANITIZED_NAME),
        "pending invite plain output should sanitize the group name: {invites_plain:?}"
    );
    assert!(
        !invites_plain.contains('\u{202e}'),
        "pending invite plain output must drop BiDi controls: {invites_plain:?}"
    );

    run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            HOSTILE_TEXT,
        ],
    );
    sync_until_message(home.path(), test_relay_url(), &bob, HOSTILE_TEXT);

    let listed_plain = run_plain(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "list",
            group_id,
            "--limit",
            "20",
        ],
    );
    assert!(
        listed_plain.contains(SANITIZED_TEXT),
        "message list plain output should sanitize the body: {listed_plain:?}"
    );
    assert!(
        !listed_plain.contains('\u{1b}'),
        "message list plain output must drop ESC: {listed_plain:?}"
    );
    assert!(
        listed_plain.ends_with('\n'),
        "formatter-owned trailing newline must remain: {listed_plain:?}"
    );
    assert_eq!(
        listed_plain.matches('\n').count(),
        listed_plain.trim_end_matches('\n').matches('\n').count() + 1,
        "formatter-owned trailing newline must remain"
    );

    let timeline_plain = run_plain(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "timeline",
            "list",
            group_id,
            "--limit",
            "20",
        ],
    );
    assert!(timeline_plain.contains(SANITIZED_TEXT));
    assert!(!timeline_plain.contains('\u{1b}'));

    let search_plain = run_plain(
        home.path(),
        &["--account", &bob, "messages", "search", group_id, "hello"],
    );
    assert!(search_plain.contains(SANITIZED_TEXT));

    let groups_plain = run_plain(home.path(), &["--account", &alice, "groups", "list"]);
    assert!(
        groups_plain.contains(SANITIZED_NAME),
        "groups list should sanitize the profile name: {groups_plain:?}"
    );
    assert!(!groups_plain.contains('\u{202e}'));

    let chats_plain = run_plain(home.path(), &["--account", &alice, "chats", "list"]);
    assert!(chats_plain.contains(SANITIZED_NAME));

    let accounts_plain = run_plain(home.path(), &["account", "list"]);
    assert!(
        accounts_plain.contains(SANITIZED_DISPLAY),
        "accounts list should sanitize the display name: {accounts_plain:?}"
    );
    assert!(!accounts_plain.contains('\u{1b}'));
    let whoami_plain = run_plain(home.path(), &["--account", &alice, "whoami"]);
    let whoami_json = run_json(home.path(), &["--account", &alice, "whoami"]);
    assert!(
        !whoami_plain.contains('\u{1b}'),
        "whoami pretty dump must not emit raw ESC: {whoami_plain:?}"
    );
    assert_eq!(whoami_json["account_id"], alice);

    let listed_json = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "list",
            group_id,
            "--limit",
            "20",
        ],
    );
    assert_message_plaintexts(&listed_json, &[HOSTILE_TEXT]);
    let reread = run_json(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "list",
            group_id,
            "--limit",
            "20",
        ],
    );
    assert_eq!(reread, listed_json);

    let groups_json = run_json(home.path(), &["--account", &alice, "groups", "list"]);
    assert_eq!(groups_json["groups"][0]["profile"]["name"], HOSTILE_NAME);

    let socket = home.path().join("dev").join("wnd.sock");
    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .arg("--secret-store")
            .arg("file")
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });

    let daemon_list = {
        let output = wn_plain(home.path())
            .arg("--socket")
            .arg(&socket)
            .args([
                "--account",
                &bob,
                "messages",
                "list",
                group_id,
                "--limit",
                "20",
            ])
            .output()
            .expect("daemon-backed list should start");
        assert!(
            output.status.success(),
            "daemon-backed list failed\n{}",
            command_output_summary(&output)
        );
        String::from_utf8(output.stdout).expect("plain stdout")
    };
    assert!(daemon_list.contains(SANITIZED_TEXT));
    assert!(!daemon_list.contains('\u{1b}'));

    let json_subscription = spawn_json_subscription(
        home.path(),
        &[
            "--socket",
            socket.to_str().expect("socket utf8"),
            "--account",
            &bob,
            "messages",
            "subscribe",
            group_id,
            "--limit",
            "20",
        ],
    );
    let json_event = json_subscription.wait_for(Duration::from_secs(20), |line| {
        line["result"]["type"] == "message"
            && line["result"]["message"]["plaintext"] == HOSTILE_TEXT
    });
    assert_eq!(json_event["result"]["message"]["plaintext"], HOSTILE_TEXT);

    let mut plain_child = KillOnDrop::spawn(
        wn_plain(home.path())
            .arg("--socket")
            .arg(&socket)
            .args([
                "--account",
                &bob,
                "messages",
                "subscribe",
                group_id,
                "--limit",
                "20",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    );
    let stdout = plain_child
        .child()
        .stdout
        .take()
        .expect("subscription stdout");
    let (tx, rx) = std_mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                break;
            };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut saw_sanitized = false;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(line) if line.contains(SANITIZED_TEXT) => {
                saw_sanitized = true;
                assert!(!line.contains('\u{1b}'));
                break;
            }
            Ok(_) => {}
            Err(std_mpsc::RecvTimeoutError::Timeout | std_mpsc::RecvTimeoutError::Disconnected) => {
                break;
            }
        }
    }
    drop(plain_child);
    let _ = reader.join();
    assert!(
        saw_sanitized,
        "plain subscription should emit sanitized text"
    );

    drop(json_subscription);
    daemon.stop();
}

#[test]
fn daemon_human_startup_errors_sanitize_hostile_relays_without_changing_json() {
    let home = tempfile::tempdir().expect("tempdir");
    const HOSTILE_RELAY: &str = "not-a-relay\u{1b}]52;c;YXR0YWNr\u{7}\u{202e}";
    const SANITIZED_WN: &str = "error: invalid relay URL: not-a-relay]52;c;YXR0YWNr\n";
    const SANITIZED_WND: &str = "wnd: invalid relay URL: not-a-relay]52;c;YXR0YWNr\n";
    // Every start below must fail validation; the guard only matters if one
    // regresses into spawning a daemon.
    let _daemon = DaemonGuard::detached(&wn_cli::daemon::default_socket_path(home.path()));

    let ordinary = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--home")
        .arg(home.path())
        .arg("--relay")
        .arg(HOSTILE_RELAY)
        .arg("--secret-store")
        .arg("file")
        .env_remove("WN_RELAY")
        .args(["account", "list"])
        .output()
        .expect("ordinary wn should run");
    assert_eq!(ordinary.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&ordinary.stderr),
        SANITIZED_WN,
        "ordinary wn errors must stay sanitized"
    );

    let start = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--home")
        .arg(home.path())
        .arg("--secret-store")
        .arg("file")
        .env_remove("WN_RELAY")
        .args(["daemon", "start", "--discovery-relays", HOSTILE_RELAY])
        .output()
        .expect("wn daemon start should run");
    assert_eq!(
        start.status.code(),
        Some(1),
        "{}",
        command_output_summary(&start)
    );
    assert_eq!(String::from_utf8_lossy(&start.stderr), SANITIZED_WN);
    assert!(!String::from_utf8_lossy(&start.stderr).contains('\u{1b}'));
    assert!(!String::from_utf8_lossy(&start.stderr).contains('\u{7}'));
    assert!(!String::from_utf8_lossy(&start.stderr).contains('\u{202e}'));
    assert!(start.stdout.is_empty());

    let wnd = cli_binary(env!("CARGO_BIN_EXE_wnd"))
        .arg("--home")
        .arg(home.path())
        .arg("--discovery-relays")
        .arg(HOSTILE_RELAY)
        .env_remove("WN_RELAY")
        .output()
        .expect("wnd should run");
    assert_eq!(
        wnd.status.code(),
        Some(1),
        "{}",
        command_output_summary(&wnd)
    );
    assert_eq!(String::from_utf8_lossy(&wnd.stderr), SANITIZED_WND);
    assert!(!String::from_utf8_lossy(&wnd.stderr).contains('\u{1b}'));
    assert!(!String::from_utf8_lossy(&wnd.stderr).contains('\u{7}'));
    assert!(!String::from_utf8_lossy(&wnd.stderr).contains('\u{202e}'));
    assert!(wnd.stdout.is_empty());

    let start_json = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--home")
        .arg(home.path())
        .arg("--secret-store")
        .arg("file")
        .arg("--json")
        .env_remove("WN_RELAY")
        .args(["daemon", "start", "--discovery-relays", HOSTILE_RELAY])
        .output()
        .expect("wn daemon start --json should run");
    assert_eq!(
        start_json.status.code(),
        Some(1),
        "{}",
        command_output_summary(&start_json)
    );
    assert!(start_json.stderr.is_empty());
    let value: Value =
        serde_json::from_slice(&start_json.stdout).expect("daemon start JSON should parse");
    assert_eq!(value["ok"], false);
    assert_eq!(
        value["error"],
        serde_json::json!({
            "code": "invalid_relay_url",
            "message": format!("invalid relay URL: {HOSTILE_RELAY}"),
        })
    );
    let message = value["error"]["message"].as_str().expect("error message");
    assert!(message.contains(HOSTILE_RELAY));
    assert!(message.contains('\u{1b}'));
    assert!(message.contains('\u{7}'));
    assert!(message.contains('\u{202e}'));
}

// ---------------------------------------------------------------------------
// Runtime parity: message edits, retention, disbanding, recovery, media (#1788)
// ---------------------------------------------------------------------------

/// Poll `sync` then `predicate(command output)` until it holds or the bounded
/// deadline passes. Returns the last command output that satisfied the check.
fn poll_after_sync_until(
    home: &std::path::Path,
    account: &str,
    args: &[&str],
    timeout: Duration,
    mut predicate: impl FnMut(&Value) -> bool,
) -> Value {
    let deadline = Instant::now() + timeout;
    let mut last = Value::Null;
    while Instant::now() < deadline {
        let _ = try_run_json(home, &["--account", account, "sync"]);
        let mut full = vec!["--account", account];
        full.extend_from_slice(args);
        match try_run_json(home, &full) {
            Ok(value) if predicate(&value) => return value,
            Ok(value) => last = value,
            Err(_) => {}
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    panic!(
        "account <REDACTED_ACCOUNT> never satisfied {args:?}; {}",
        json_value_summary("last", &last)
    );
}

#[test]
fn messages_edit_publishes_replacement_and_enforces_local_authorship() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "edits", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    let sent = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            "orignal",
            "text",
        ],
    );
    let target_message_id = sent["message_ids"][0].as_str().expect("message id");
    sync_until_message(home.path(), test_relay_url(), &bob, "orignal text");

    // Authorship is enforced before anything is published: Bob cannot edit
    // Alice's message, and an unknown target is rejected rather than sent.
    let foreign = run_json_error(
        home.path(),
        &[
            "--account",
            &bob,
            "messages",
            "edit",
            group_id,
            target_message_id,
            "hijacked",
        ],
    );
    assert_eq!(foreign["code"], "not_message_author");
    assert_eq!(foreign["target_message_id"], target_message_id);
    let unknown_id = "ab".repeat(32);
    let unknown = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "edit",
            group_id,
            &unknown_id,
            "nothing",
        ],
    );
    assert_eq!(unknown["code"], "unknown_message");

    let edited = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "edit",
            group_id,
            target_message_id,
            "original",
            "--text",
        ],
    );
    assert_eq!(edited["target_message_id"], target_message_id);
    assert_eq!(edited["published"], 1);
    assert_eq!(edited["kind"], 1009);
    let edit_message_id = edited["message_ids"][0]
        .as_str()
        .expect("edit message id")
        .to_owned();

    // The edit is an inner kind-1009 event: `e` references the target and the
    // content is the replacement text (hyphen-leading tokens are literal text).
    let edit_sync =
        sync_until_message_with_kind(home.path(), test_relay_url(), &bob, 1009, target_message_id);
    let edit = first_message_with_kind_and_target(&edit_sync, 1009, target_message_id)
        .expect("edit message");
    assert_eq!(edit["plaintext"], "original --text");
    assert_eq!(edit["message_id"], edit_message_id);
    assert_eq!(edit["from"], alice);

    // Raw edits stay available above; the transcript exposes the original row
    // with effective content and metadata instead of a separate modifier row.
    let timeline = run_json(
        home.path(),
        &["--account", &bob, "messages", "timeline", "list", group_id],
    );
    let rows = timeline["messages"].as_array().expect("timeline rows");
    assert!(rows.iter().all(|row| row["kind"] != 1009));
    let target = rows
        .iter()
        .find(|row| row["message_id"] == target_message_id)
        .expect("original row");
    assert_eq!(target["kind"], 9);
    assert_eq!(target["plaintext"], "original --text");
    assert_eq!(target["edit"]["edit_count"], 1);
    assert_eq!(
        target["edit"]["latest_edit_message_id_hex"],
        edit_message_id
    );

    // Kind 1009 stays reserved on the custom-event path.
    let reserved = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send-event",
            group_id,
            "1009",
            "forged",
        ],
    );
    assert_eq!(reserved["code"], "reserved_app_event_kind");

    // `messages retry` is a group-scoped convergence retry; the event id is
    // optional context and never scopes the action.
    let retry = run_json(
        home.path(),
        &["--account", &alice, "messages", "retry", group_id],
    );
    assert_eq!(retry["retry_scope"], "group_convergence");
    assert_eq!(retry["group_id"], group_id);
    assert_eq!(retry["target_event_id"], Value::Null);
}

#[test]
fn groups_retention_is_inspectable_settable_and_founding() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);

    let created = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "create",
            "ephemeral",
            &bob,
            "--description",
            "founding options description",
            "--retention",
            "1h",
        ],
    );
    let group_id = created["group_id"].as_str().expect("group id");
    assert_eq!(
        created["message_retention"]["disappearing_message_secs"],
        3600
    );
    assert_eq!(
        created["profile"]["description"],
        "founding options description"
    );
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    let shown = run_json(
        home.path(),
        &["--account", &alice, "groups", "retention", group_id],
    );
    assert_eq!(shown["group_id"], group_id);
    assert_eq!(shown["disappearing_message_secs"], 3600);
    assert_eq!(shown["enabled"], true);
    assert_eq!(
        shown["message_retention"]["component"],
        "marmot.group.message-retention.v1"
    );

    // A message sent under the founding policy carries that policy durably.
    let sent = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            "expires",
            "later",
        ],
    );
    let message_id = sent["message_ids"][0].as_str().expect("message id");
    let listed = run_json(
        home.path(),
        &["--account", &alice, "messages", "list", group_id],
    );
    let message = listed["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .find(|message| message["message_id"] == message_id)
        .expect("sent message");
    assert_eq!(message["retention"]["retention_seconds"], 3600);
    assert!(message["retention"]["expires_at"].as_u64().is_some());

    // Only admins change the policy, and the duration must parse.
    let denied = run_json_error(
        home.path(),
        &[
            "--account",
            &bob,
            "groups",
            "retention",
            group_id,
            "--set",
            "1d",
        ],
    );
    assert_eq!(denied["code"], "not_group_admin");
    let invalid = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "retention",
            group_id,
            "--set",
            "soon",
        ],
    );
    assert_eq!(invalid["code"], "invalid_retention_duration");

    // Explicit zero disables retention through a real component update.
    let disabled = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "retention",
            group_id,
            "--set",
            "0",
        ],
    );
    assert_eq!(disabled["disappearing_message_secs"], 0);
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["published"], 1);

    // Bob observes the new policy, while the older message keeps the policy
    // of the epoch that delivered it.
    sync_until_message(home.path(), test_relay_url(), &bob, "expires later");
    let bob_policy = poll_after_sync_until(
        home.path(),
        &bob,
        &["groups", "retention", group_id],
        POLL_TIMEOUT,
        |value| value["disappearing_message_secs"] == 0,
    );
    assert_eq!(bob_policy["enabled"], false);
    let bob_messages = run_json(
        home.path(),
        &["--account", &bob, "messages", "list", group_id],
    );
    let bob_message = bob_messages["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .find(|message| message["message_id"] == message_id)
        .expect("received message");
    assert_eq!(bob_message["retention"]["retention_seconds"], 3600);

    let sent_after = run_json(
        home.path(),
        &["--account", &alice, "messages", "send", group_id, "stays"],
    );
    let after_id = sent_after["message_ids"][0].as_str().expect("message id");
    sync_until_message(home.path(), test_relay_url(), &bob, "stays");
    let bob_messages = run_json(
        home.path(),
        &["--account", &bob, "messages", "list", group_id],
    );
    let bob_after = bob_messages["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .find(|message| message["message_id"] == after_id)
        .expect("received message");
    assert_eq!(
        bob_after["retention"]["retention_seconds"]
            .as_u64()
            .unwrap_or(0),
        0
    );

    // The sweep runs on the production clock and reports per-group outcomes.
    let sweep = run_json(
        home.path(),
        &["--account", &alice, "messages", "sweep-expired"],
    );
    assert!(sweep["now_ms"].as_u64().is_some());
    assert!(sweep["groups"].is_array());
    assert_eq!(sweep["pruned_messages"], 0);
}

#[test]
fn groups_disband_lifecycle_exposes_pending_and_terminal_state() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "farewell", &bob],
    );
    let group_id = created["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    let status = run_json(
        home.path(),
        &["--account", &alice, "groups", "disband-status", group_id],
    );
    assert_eq!(status["group_id"], group_id);
    assert_eq!(status["lifecycle_state"], "stable");
    assert_eq!(status["disbanding"], false);
    assert_eq!(status["disbanded"], false);
    assert_eq!(status["disband_request"], Value::Null);

    // Non-admins can neither enable disbanding nor disband.
    let denied = run_json_error(
        home.path(),
        &["--account", &bob, "groups", "enable-disbanding", group_id],
    );
    assert_eq!(denied["code"], "not_group_admin");
    let denied = run_json_error(
        home.path(),
        &[
            "--account",
            &bob,
            "groups",
            "disband",
            group_id,
            "--confirm",
        ],
    );
    assert_eq!(denied["code"], "not_group_admin");

    let enabled = run_json(
        home.path(),
        &["--account", &alice, "groups", "enable-disbanding", group_id],
    );
    assert_eq!(enabled["disbanding_enabled"], true);
    assert_eq!(enabled["group_id"], group_id);

    // Disbanding is irreversible and requires explicit confirmation.
    let unconfirmed = run_json_error(
        home.path(),
        &["--account", &alice, "groups", "disband", group_id],
    );
    assert_eq!(unconfirmed["code"], "confirmation_required");

    let requested = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "disband",
            group_id,
            "--confirm",
        ],
    );
    // The response echoes the durable request that was recorded, while
    // `state` is the freshest observation at return time. The runtime's
    // post-request catch-up may already have published the terminal commit,
    // so the request is `pending` and the state is `pending` or `disbanded`.
    assert!(
        requested["disband_request"]["pending"]["requested_at_ms"]
            .as_u64()
            .is_some(),
        "{requested}"
    );
    assert!(
        ["pending", "disbanded"].contains(&requested["state"].as_str().unwrap_or("")),
        "{requested}"
    );

    // Every `wn` invocation is a fresh process and runtime, so this read is
    // also the restart case: the durable outcome survived the process that
    // recorded the request. Either way the group is gated: a pending request
    // blocks ordinary outbound work, and a terminal copy refuses it.
    let after_request = run_json(
        home.path(),
        &["--account", &alice, "groups", "disband-status", group_id],
    );
    assert!(
        ["pending", "disbanded"].contains(&after_request["state"].as_str().unwrap_or("")),
        "{after_request}"
    );
    if after_request["state"] == "pending" {
        assert_eq!(after_request["disbanding"], true);
        assert_eq!(after_request["disbanded"], false);
    } else {
        assert_eq!(after_request["disbanded"], true);
    }
    let blocked = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "messages",
            "send",
            group_id,
            "too",
            "late",
        ],
    );
    assert_eq!(blocked["code"], "group_disbanding");

    // Driving the group's convergence pass publishes the terminal commit.
    let deadline = Instant::now() + POLL_TIMEOUT * 3;
    let terminal = loop {
        let _ = try_run_json(
            home.path(),
            &["--account", &alice, "messages", "retry", group_id],
        );
        let status = run_json(
            home.path(),
            &["--account", &alice, "groups", "disband-status", group_id],
        );
        if status["disbanded"] == true {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "disband never reached terminal state; {}",
            json_value_summary("last_status", &status)
        );
        std::thread::sleep(POLL_INTERVAL);
    };
    assert_eq!(terminal["state"], "disbanded");
    assert_eq!(terminal["lifecycle_state"], "disbanded");
    assert_eq!(terminal["disband_request"], Value::Null);

    // The other member observes the end of the group from their own copy
    // through ordinary sync. The terminal commit removes every other leaf, so
    // today a removed member's engine records its own removal
    // (`self_membership: removed`) rather than the Disbanded lifecycle; the
    // status surface reports both so scripts can tell either apart from a
    // live group. A returned request was never proof of this observation.
    let bob_end = poll_after_sync_until(
        home.path(),
        &bob,
        &["groups", "disband-status", group_id],
        POLL_TIMEOUT * 3,
        |value| value["disbanded"] == true || value["self_membership"] == "removed",
    );
    assert!(
        bob_end["disbanded"] == true || bob_end["self_membership"] == "removed",
        "{bob_end}"
    );
    let bob_blocked = run_json_error(
        home.path(),
        &["--account", &bob, "messages", "send", group_id, "gone"],
    );
    assert!(
        ["group_disbanding", "group_removed"].contains(&bob_blocked["code"].as_str().unwrap_or("")),
        "{bob_blocked}"
    );

    // Acknowledging a failure is a no-op when no failed request exists.
    let acknowledged = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "acknowledge-disband-failure",
            group_id,
        ],
    );
    assert_eq!(acknowledged["acknowledged"], false);
}

#[test]
fn groups_update_is_canonical_and_legacy_group_update_still_works() {
    let home = tempfile::tempdir().expect("tempdir");
    let alice = create_account(home.path());
    let created = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "docs"],
    );
    let group_id = created["group_id"].as_str().expect("group id");

    let described = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "update",
            group_id,
            "--description",
            "canonical description",
        ],
    );
    assert_eq!(
        described["group"]["profile"]["description"],
        "canonical description"
    );
    assert_eq!(described["group"]["profile"]["name"], "docs");
    assert_eq!(described["published"], 1);

    let both = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "update",
            group_id,
            "--name",
            "docs-2",
            "--description",
            "second",
        ],
    );
    assert_eq!(both["group"]["profile"]["name"], "docs-2");
    assert_eq!(both["group"]["profile"]["description"], "second");

    let legacy = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "group",
            "update",
            group_id,
            "--description",
            "legacy",
        ],
    );
    assert_eq!(legacy["group"]["profile"]["description"], "legacy");

    assert_eq!(
        run_json_error(
            home.path(),
            &["--account", &alice, "groups", "update", group_id]
        )["code"],
        "usage"
    );
}

#[test]
fn groups_recovery_quarantine_welcome_and_management_inspection_have_stable_contracts() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "recovery", &bob],
    );
    let group_id = created["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);
    // Management checks an active member, not an auto-joined invitation that
    // still awaits this device's consent under the shared capability selector.
    run_json(
        home.path(),
        &["--account", &bob, "groups", "accept", group_id],
    );

    let recovery = run_json(
        home.path(),
        &["--account", &alice, "groups", "recovery-status", group_id],
    );
    assert_eq!(recovery["group_id"], group_id);
    assert_eq!(recovery["automatic_recovery_failed"], false);
    assert_eq!(recovery["pending_reinvites"], 0);
    assert_eq!(recovery["failed_reinvites"], 0);
    assert_eq!(recovery["rejoin_invitations"], serde_json::json!([]));

    let quarantined = run_json(home.path(), &["--account", &alice, "groups", "quarantined"]);
    assert_eq!(quarantined["quarantined"], serde_json::json!([]));
    let not_quarantined = run_json_error(
        home.path(),
        &["--account", &alice, "groups", "retry-hydrate", group_id],
    );
    assert_eq!(not_quarantined["code"], "unknown_group");

    // Rejoin consent is branch-bound: it needs the exact offer id and token
    // from a reviewed recovery snapshot plus an explicit confirmation.
    let welcome_id = "cd".repeat(32);
    let token = "ef".repeat(32);
    let unconfirmed = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "confirm-rejoin",
            &welcome_id,
            "--local-state-token",
            &token,
        ],
    );
    assert_eq!(unconfirmed["code"], "confirmation_required");
    let bad_token = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "confirm-rejoin",
            &welcome_id,
            "--local-state-token",
            "zz",
            "--confirm",
        ],
    );
    assert_eq!(bad_token["code"], "invalid_rejoin_token");
    // Decline rejects startup catch-up as busy before it validates the offer.
    // Keep one real actor and wait for its startup to end; a CLI sync would
    // restart the actor.
    let socket = wn_cli::daemon::default_socket_path(home.path());
    let socket_arg = socket.to_str().expect("socket path");
    let daemon = DaemonGuard::start(&socket, |wnd| {
        wnd.arg("--home")
            .arg(home.path())
            .arg("--discovery-relays")
            .arg(test_relay_url())
            .arg("--default-account-relays")
            .arg(test_relay_url())
            .args(["--secret-store", "file"])
            .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
            .env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    });
    wait_for_daemon_worker_startup(home.path(), socket_arg, &alice);
    let declined = run_json_error(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &alice,
            "groups",
            "decline-rejoin",
            &welcome_id,
        ],
    );
    stop_owned_test_daemon(daemon);
    assert_eq!(declined["code"], "engine_error");
    assert_eq!(declined["message"], "invalid welcome");

    // Create/invite already drained their Welcomes, so nothing is pending;
    // re-delivering an unknown Welcome is a typed error, not a silent success.
    let pending = run_json(
        home.path(),
        &["--account", &alice, "groups", "pending-welcomes"],
    );
    assert_eq!(pending["pending_welcome_deliveries"], serde_json::json!([]));
    let redeliver = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "redeliver-welcome",
            &welcome_id,
        ],
    );
    assert_eq!(redeliver["code"], "engine_error");
    assert_eq!(redeliver["message"], "record not found");

    let alice_management = run_json(
        home.path(),
        &["--account", &alice, "groups", "management", group_id],
    );
    assert_eq!(alice_management["is_self_admin"], true);
    assert_eq!(alice_management["is_last_admin"], true);
    assert_eq!(alice_management["can_invite"], true);
    assert_eq!(alice_management["can_leave"], false);
    // Leave steps an admin down itself with device groups on (the default,
    // mdk#3014), so the host need not demote first.
    assert_eq!(alice_management["requires_self_demote_before_leave"], false);
    assert_eq!(alice_management["lifecycle_state"], "stable");
    assert_eq!(alice_management["disbanding"], false);
    assert_eq!(
        alice_management["member_actions"]
            .as_array()
            .expect("member actions")
            .len(),
        2
    );
    let bob_management = run_json(
        home.path(),
        &["--account", &bob, "groups", "management", group_id],
    );
    assert_eq!(bob_management["is_self_admin"], false);
    assert_eq!(bob_management["can_invite"], false);
    assert_eq!(bob_management["can_leave"], true);
    assert_eq!(bob_management["requires_self_demote_before_leave"], false);
    assert_eq!(bob_management["can_disband"], false);
}

#[test]
fn groups_delete_local_removes_the_local_copy_without_leaving() {
    let home = tempfile::tempdir().expect("tempdir");
    let relay = TestRelay::new();
    let relay_url = relay.url();

    let alice = create_account_with_real_relay(home.path(), relay_url);
    let bob = create_account_with_real_relay(home.path(), relay_url);
    run_json_with_relay(
        home.path(),
        relay_url,
        &["--account", &bob, "keys", "publish"],
    );
    let created = run_json_with_relay(
        home.path(),
        relay_url,
        &["--account", &alice, "groups", "create", "local-only", &bob],
    );
    let group_id = created["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), relay_url, &bob, group_id);

    let unconfirmed = run_json_error_with_relay(
        home.path(),
        relay_url,
        &["--account", &bob, "groups", "delete-local", group_id],
    );
    assert_eq!(unconfirmed["code"], "confirmation_required");

    let group_events_before_delete = relay.event_count(445);
    let deleted = run_json_with_relay(
        home.path(),
        relay_url,
        &[
            "--account",
            &bob,
            "groups",
            "delete-local",
            group_id,
            "--confirm",
        ],
    );
    assert_eq!(deleted["group_id"], group_id);
    assert_eq!(deleted["deleted"], true);
    let bob_groups = run_json_with_relay(
        home.path(),
        relay_url,
        &["--account", &bob, "groups", "list"],
    );
    assert!(
        !bob_groups["groups"]
            .as_array()
            .expect("groups")
            .iter()
            .any(|group| group["group_id"] == group_id)
    );

    assert_eq!(
        relay.event_count(445),
        group_events_before_delete,
        "local deletion must publish no group event, including SelfRemove"
    );
    run_json_with_relay(home.path(), relay_url, &["--account", &alice, "sync"]);
    // Alice has processed the relay before the fresh roster read.
    let members = run_json_with_relay(
        home.path(),
        relay_url,
        &["--account", &alice, "groups", "members", group_id],
    );
    assert_eq!(member_accounts(&members), sorted_accounts([&alice, &bob]));
}

#[test]
fn groups_image_commands_clear_validate_and_redact_capability_keys() {
    let home = tempfile::tempdir().expect("tempdir");
    let alice = create_account(home.path());
    let created = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "pictures"],
    );
    let group_id = created["group_id"].as_str().expect("group id");

    let empty_path = home.path().join("empty.png");
    std::fs::write(&empty_path, b"").expect("write empty image");
    let empty = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "set-image",
            group_id,
            empty_path.to_str().expect("utf-8 path"),
        ],
    );
    assert_eq!(empty["code"], "empty_group_image");

    let absent = run_json_error(
        home.path(),
        &["--account", &alice, "groups", "download-image", group_id],
    );
    assert_eq!(absent["code"], "group_image_absent");

    let cleared = run_json(
        home.path(),
        &["--account", &alice, "groups", "clear-image", group_id],
    );
    assert_eq!(cleared["group_id"], group_id);
    assert_eq!(cleared["image"]["present"], false);
    // Every surface that renders the image component uses the redacted
    // summary: the image commands, the create response, and the shared group
    // JSON behind `groups show` / `groups list` / `chats`. Uploading a real
    // image needs the public Blossom server, so the sentinel-key coverage that
    // proves populated keys stay out of the output lives in the crate unit
    // test `group_json_surfaces_redact_image_capability_keys`.
    let shown = run_json(
        home.path(),
        &["--account", &alice, "groups", "show", group_id],
    );
    for value in [
        &cleared["image"],
        &created["image"],
        &shown["group"]["image"],
    ] {
        for secret in [
            "image_key_hex",
            "image_upload_key_hex",
            "image_nonce_hex",
            "data_hex",
        ] {
            assert!(
                value.get(secret).is_none(),
                "image output must not carry {secret}: {value}"
            );
        }
        assert!(value.get("present").is_some());
        assert!(value.get("image_hash_hex").is_some());
    }
}

#[test]
fn media_upload_many_and_send_existing_references_preserve_order_and_source_epoch() {
    let home = tempfile::tempdir().expect("tempdir");
    let blossom = TestBlossom::new();

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    let created_group = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "albums", &bob],
    );
    let group_id = created_group["group_id"].as_str().expect("group id");
    sync_until_joined(home.path(), test_relay_url(), &bob, group_id);

    let first_path = home.path().join("first.txt");
    let second_path = home.path().join("second.txt");
    std::fs::write(&first_path, b"first attachment").expect("write first");
    std::fs::write(&second_path, b"second attachment").expect("write second");
    let upload = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "media",
            "upload",
            group_id,
            first_path.to_str().expect("utf-8 path"),
            second_path.to_str().expect("utf-8 path"),
            "--server",
            blossom.url(),
        ],
    );
    let attachments = upload["attachments"].as_array().expect("attachments");
    assert_eq!(attachments.len(), 2);
    assert_eq!(upload["sent"], Value::Null);
    let first_reference = attachments[0]["media"].to_string();
    let second_reference = attachments[1]["media"].to_string();
    let source_epoch = attachments[0]["media"]["source_epoch"]
        .as_u64()
        .expect("source epoch");
    let first_hash = attachments[0]["media"]["plaintext_sha256"]
        .as_str()
        .expect("plaintext hash")
        .to_owned();

    // Already-uploaded references are sent as one ordered message.
    let sent = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "media",
            "send",
            group_id,
            &first_reference,
            &second_reference,
            "--message",
            "two files",
        ],
    );
    assert_eq!(sent["published"], 1);
    assert_eq!(sent["attachments"].as_array().expect("sent refs").len(), 2);
    let message_id = sent["message_ids"][0].as_str().expect("message id");

    let listed = poll_after_sync_until(
        home.path(),
        &bob,
        &["media", "list", group_id],
        POLL_TIMEOUT,
        |value| {
            value["media"].as_array().is_some_and(|rows| {
                rows.iter()
                    .filter(|row| row["message_id"] == message_id)
                    .count()
                    == 2
            })
        },
    );
    let rows = listed["media"]
        .as_array()
        .expect("media rows")
        .iter()
        .filter(|row| row["message_id"] == message_id)
        .collect::<Vec<_>>();
    assert_eq!(rows[0]["attachment_index"], 0);
    assert_eq!(rows[0]["file_name"], "first.txt");
    assert_eq!(rows[0]["caption"], "two files");
    assert_eq!(rows[0]["source_epoch"], source_epoch);
    assert_eq!(rows[1]["attachment_index"], 1);
    assert_eq!(rows[1]["file_name"], "second.txt");
    assert_eq!(rows[1]["source_epoch"], source_epoch);

    // Projected wire metadata has no upload provenance even at the same epoch.
    // Retaining the original upload JSON preserves that local identity.
    let unknown_by_hash = run_json_error(
        home.path(),
        &["--account", &alice, "media", "send", group_id, &first_hash],
    );
    assert_eq!(unknown_by_hash["code"], "media_reference_stale_epoch");
    assert_eq!(unknown_by_hash["source_epoch"], source_epoch);
    assert_eq!(unknown_by_hash["current_epoch"], source_epoch);
    let forwarded = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "media",
            "send",
            group_id,
            &first_reference,
        ],
    );
    assert_eq!(forwarded["published"], 1);
    assert_eq!(forwarded["attachments"][0]["plaintext_sha256"], first_hash);

    // The `imeta` tag carries no epoch: recipients derive the media key from
    // the delivering message's epoch. Once a commit advances the group, a
    // reference encrypted under the old epoch must be refused, not published
    // as undecryptable ciphertext. Both input forms are covered.
    let renamed = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "rename",
            group_id,
            "albums-2",
        ],
    );
    assert_eq!(renamed["published"], 1);
    let stale_by_hash = run_json_error(
        home.path(),
        &["--account", &alice, "media", "send", group_id, &first_hash],
    );
    assert_eq!(stale_by_hash["code"], "media_reference_stale_epoch");
    assert_eq!(stale_by_hash["source_epoch"], source_epoch);
    assert_eq!(stale_by_hash["current_epoch"], source_epoch + 1);
    let stale_by_json = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "media",
            "send",
            group_id,
            &second_reference,
        ],
    );
    assert_eq!(stale_by_json["code"], "media_reference_stale_epoch");
    // Nothing was published for either refusal: Bob's projection still holds
    // exactly the two media messages from before the rename.
    let _ = try_run_json(home.path(), &["--account", &bob, "sync"]);
    let after = run_json(home.path(), &["--account", &bob, "media", "list", group_id]);
    let media_message_ids = after["media"]
        .as_array()
        .expect("media rows")
        .iter()
        .filter_map(|row| row["message_id"].as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(media_message_ids.len(), 2, "{after}");

    // The documented repair: upload the same file again at the current epoch
    // and send its complete JSON reference, preserving the new local identity.
    let reupload = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "media",
            "upload",
            group_id,
            first_path.to_str().expect("utf-8 path"),
            "--server",
            blossom.url(),
        ],
    );
    let reuploaded = &reupload["attachments"][0]["media"];
    assert_eq!(reuploaded["plaintext_sha256"], first_hash);
    assert_eq!(reuploaded["source_epoch"], source_epoch + 1);
    let repaired = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "media",
            "send",
            group_id,
            &reuploaded.to_string(),
        ],
    );
    assert_eq!(repaired["published"], 1);
    assert_eq!(repaired["attachments"][0]["source_epoch"], source_epoch + 1);
    // The plaintext hash finds the newest projected epoch but still carries no
    // upload identity. The saved upload JSON remains reusable on its exact branch.
    let unknown_after_reupload = run_json_error(
        home.path(),
        &["--account", &alice, "media", "send", group_id, &first_hash],
    );
    assert_eq!(
        unknown_after_reupload["code"],
        "media_reference_stale_epoch"
    );
    assert_eq!(unknown_after_reupload["source_epoch"], source_epoch + 1);
    assert_eq!(unknown_after_reupload["current_epoch"], source_epoch + 1);
    let forwarded_again = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "media",
            "send",
            group_id,
            &reuploaded.to_string(),
            "--message",
            "reused current upload",
        ],
    );
    assert_eq!(forwarded_again["published"], 1);
    assert_eq!(
        forwarded_again["attachments"][0]["plaintext_sha256"],
        first_hash
    );
    assert_eq!(
        forwarded_again["attachments"][0]["source_epoch"],
        source_epoch + 1
    );

    // Endpoint policy is signed group state: admins replace it, others cannot.
    let denied = run_json_error(
        home.path(),
        &[
            "--account",
            &bob,
            "media",
            "set-endpoints",
            group_id,
            blossom.url(),
        ],
    );
    assert_eq!(denied["code"], "not_group_admin");
    let replaced = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "media",
            "set-endpoints",
            group_id,
            blossom.url(),
        ],
    );
    assert_eq!(replaced["published"], 1);
    let endpoints = replaced["encrypted_media"]["default_blob_endpoints"]
        .as_array()
        .expect("endpoints");
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0]["locator_kind"], "blossom-v1");
    assert!(
        endpoints[0]["base_url"]
            .as_str()
            .is_some_and(|url| url.trim_end_matches('/') == blossom.url().trim_end_matches('/'))
    );
}

#[test]
fn groups_add_members_can_assign_initial_admins_in_one_commit() {
    let home = tempfile::tempdir().expect("tempdir");

    let alice = create_account(home.path());
    let bob = create_account(home.path());
    let carol = create_account(home.path());
    run_json(home.path(), &["--account", &bob, "keys", "publish"]);
    run_json(home.path(), &["--account", &carol, "keys", "publish"]);
    let created = run_json(
        home.path(),
        &["--account", &alice, "groups", "create", "staff", &bob],
    );
    let group_id = created["group_id"].as_str().expect("group id");

    let before = run_json(
        home.path(),
        &["--account", &alice, "groups", "show", group_id],
    );
    let epoch_before = before["mls"]["epoch"]
        .as_u64()
        .expect("epoch before invite");

    // An initial admin must be one of the invitees.
    let not_invited = run_json_error(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "add-members",
            group_id,
            &carol,
            "--admin",
            &bob,
        ],
    );
    assert_eq!(not_invited["code"], "initial_admin_not_invited");

    let added = run_json(
        home.path(),
        &[
            "--account",
            &alice,
            "groups",
            "add-members",
            group_id,
            &carol,
            "--admin",
            &carol,
        ],
    );
    assert_eq!(added["published"], 1);
    assert_eq!(added["initial_admins"], serde_json::json!([carol]));
    let admins = run_json(
        home.path(),
        &["--account", &alice, "groups", "admins", group_id],
    );
    assert_eq!(admin_accounts(&admins), sorted_accounts([&alice, &carol]));
    let after = run_json(
        home.path(),
        &["--account", &alice, "groups", "show", group_id],
    );
    assert_eq!(after["mls"]["epoch"], epoch_before + 1);
    sync_until_joined(home.path(), test_relay_url(), &carol, group_id);
    let recipient = run_json(
        home.path(),
        &["--account", &carol, "groups", "show", group_id],
    );
    assert_eq!(recipient["mls"]["epoch"], epoch_before + 1);
    let mut recipient_admins = recipient["group"]["admin_policy"]["admins"]
        .as_array()
        .expect("recipient admin policy")
        .iter()
        .map(|admin| admin.as_str().expect("admin identity").to_owned())
        .collect::<Vec<_>>();
    recipient_admins.sort();
    assert_eq!(recipient_admins, sorted_accounts([&alice, &carol]));
}

/// A local CLI/daemon regression, not D66's separate VM/device acceptance.
/// Compile this owner without policy overrides so default device groups and
/// production settlement, persistent SAS session and two confirmations run.
#[cfg(not(feature = "test-policy-overrides"))]
#[test]
fn devices_link_across_daemon_commands_at_production_timing() {
    /// The command words of `args` for a failure message. Only known command
    /// words are printed, never an argument: no account id, prompt id or label.
    fn command_name(args: &[&str]) -> String {
        const COMMAND_WORDS: &[&str] = &[
            "devices",
            "link",
            "list",
            "start",
            "status",
            "approve",
            "confirm-match",
            "reset",
            "keys",
            "maintenance-status",
        ];
        args.iter()
            .skip_while(|arg| !COMMAND_WORDS.contains(arg))
            .take_while(|arg| COMMAND_WORDS.contains(arg))
            .copied()
            .collect::<Vec<_>>()
            .join(" ")
    }
    /// The result, or the error object of a refused command.
    fn try_invoke(
        home: &std::path::Path,
        socket: &std::path::Path,
        args: &[&str],
    ) -> Result<Value, Value> {
        let output = wn(home)
            .arg("--socket")
            .arg(socket)
            .env_remove("WN_DEV_SETTLEMENT_QUIESCENCE_MS")
            .args(args)
            .output()
            .unwrap();
        let mut value: Value = serde_json::from_slice(&output.stdout).unwrap();
        if output.status.success() {
            Ok(value["result"].take())
        } else {
            Err(value["error"].take())
        }
    }
    fn invoke(home: &std::path::Path, socket: &std::path::Path, args: &[&str]) -> Value {
        try_invoke(home, socket, args).unwrap_or_else(|error| {
            panic!(
                "`{}` failed: {}: {}",
                command_name(args),
                error["code"],
                error["message"]
            )
        })
    }
    fn wait(what: &str, mut read: impl FnMut() -> Option<Value>) -> Value {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(value) = read() {
                return value;
            }
            assert!(Instant::now() < deadline, "{what} did not advance");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    // Both defaults and opt-outs must survive CLI -> daemon -> actual roster.
    // This hostile UTF-8 label is under 64 bytes and accepted by the real link API.
    for (flags, expected_settings, label, safe_label) in [
        (&[][..], true, "dogfood laptop", "dogfood laptop"),
        (
            &["--no-add-to-all-chats", "--no-bring-history"][..],
            false,
            "Laptop\x1b[2J\x1b]0;spoof\x07\u{202e}\nrow",
            "Laptop[2J]0;spoofrow",
        ),
    ] {
        let homes = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let sockets = homes
            .each_ref()
            .map(|home| home.path().join("dev").join("wnd.sock"));
        let absent = run_json_error(homes[0].path(), &["devices", "link", "start"]);
        assert_eq!(absent["code"], "daemon_required");
        assert!(
            absent["repair"]["start"]
                .as_str()
                .unwrap()
                .contains("daemon start")
        );

        let relay = TestRelay::new();
        let daemons: Vec<_> = homes
            .iter()
            .zip(&sockets)
            .map(|(home, socket)| {
                DaemonGuard::start(socket, |wnd| {
                    wnd.arg("--home")
                        .arg(home.path())
                        .arg("--secret-store")
                        .arg("file")
                        .arg("--discovery-relays")
                        .arg(relay.url())
                        .arg("--default-account-relays")
                        .arg(relay.url())
                        .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
                        .env_remove("WN_DEV_SETTLEMENT_QUIESCENCE_MS")
                })
            })
            .collect();
        let keys = nostr::prelude::Keys::generate();
        let nsec = zeroize::Zeroizing::new(keys.secret_key().to_bech32().unwrap());
        let mut accounts = Vec::new();
        for (home, socket) in homes.iter().zip(&sockets) {
            let mut command = wn(home.path());
            command
                .arg("--socket")
                .arg(socket)
                .env_remove("WN_DEV_SETTLEMENT_QUIESCENCE_MS");
            let account = run_json_with_stdin_command(command, &["login", "--nsec-stdin"], &nsec);
            accounts.push(account["account_id"].as_str().unwrap().to_owned());
        }
        assert_eq!(accounts[0], accounts[1]);
        let selected = |index: usize, suffix: &[&str]| {
            let mut args = vec!["--account", accounts[index].as_str(), "devices"];
            args.extend_from_slice(suffix);
            invoke(homes[index].path(), &sockets[index], &args)
        };
        assert!(
            selected(0, &["list"])["devices"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let started = selected(1, &["link", "start"]);
        assert_eq!(started["new_device"]["state"], "waiting_for_answer");
        // This is another process/RPC. A one-shot runtime would lose the session.
        assert!(!selected(1, &["link", "status"])["new_device"].is_null());
        let prompt = wait("existing-device prompt", || {
            selected(0, &["link", "status"])["prompts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|prompt| prompt["state"] == "comparing")
                .cloned()
        });
        let new = wait("new-device comparison", || {
            let snapshot = selected(1, &["link", "status"]);
            (snapshot["new_device"]["state"] == "comparing").then(|| snapshot["new_device"].clone())
        });
        assert_eq!(new["code"].as_array().unwrap().len(), 7);
        assert!(
            new["code"] == prompt["code"],
            "the two authenticated screens must match"
        );
        let plain_comparing = wn_plain(homes[1].path())
            .arg("--socket")
            .arg(&sockets[1])
            .args([
                "--account",
                accounts[1].as_str(),
                "devices",
                "link",
                "status",
            ])
            .env_remove("WN_DEV_SETTLEMENT_QUIESCENCE_MS")
            .output()
            .unwrap();
        assert!(
            plain_comparing.status.success(),
            "plain status should succeed"
        );
        let plain_comparing = String::from_utf8(plain_comparing.stdout).unwrap();
        assert!(plain_comparing.contains("new device: comparing"));
        let code_line = plain_comparing
            .lines()
            .find_map(|line| line.strip_prefix("code: "))
            .unwrap();
        assert_eq!(code_line.split_whitespace().count(), 7);
        assert!(
            plain_comparing.contains("Compare all seven emoji on both devices before confirming.")
        );
        let prompt_id = prompt["prompt_id"].as_str().unwrap();
        let mut approval = vec!["link", "approve", prompt_id, "--label", label];
        approval.extend_from_slice(flags);
        selected(0, &approval);
        let waiting = selected(1, &["link", "status"]);
        assert_eq!(
            waiting["new_device"]["state"], "comparing",
            "approving on the existing device does not confirm the new device"
        );
        assert!(
            selected(0, &["list"])["devices"]
                .as_array()
                .unwrap()
                .is_empty(),
            "one confirmation cannot create the device group"
        );
        selected(1, &["link", "confirm-match"]);
        wait("device link", || {
            let new = selected(1, &["link", "status"]);
            let existing = selected(0, &["link", "status"]);
            (new["new_device"]["state"] == "linked"
                && existing["prompts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["prompt_id"] == prompt_id && p["state"] == "linked"))
            .then_some(new)
        });
        let lists = [selected(0, &["list"]), selected(1, &["list"])];
        let own_slots: Vec<_> = lists
            .iter()
            .map(|list| {
                let devices = list["devices"].as_array().unwrap();
                assert_eq!(devices.len(), 2);
                let own = devices
                    .iter()
                    .find(|d| d["is_this_device"] == true)
                    .unwrap();
                own["slot_id_hex"].as_str().unwrap().to_owned()
            })
            .collect();
        assert_ne!(own_slots[0], own_slots[1]);
        // Both devices name the same device group, suite and roster, and
        // their own primary slot first.
        let statuses = [selected(0, &["status"]), selected(1, &["status"])];
        for (status, own_slot) in statuses.iter().zip(&own_slots) {
            let group = &status["device_group"];
            assert!(group["group_id_hex"].is_string());
            assert_eq!(
                group["group_id_hex"],
                statuses[0]["device_group"]["group_id_hex"]
            );
            assert_eq!(
                group["ciphersuite"],
                statuses[0]["device_group"]["ciphersuite"]
            );
            // The shipped default founds a device group post-quantum only.
            assert_eq!(group["ciphersuite"], 0x0020);
            let mut slots: Vec<_> = group["devices"]
                .as_array()
                .unwrap()
                .iter()
                .map(|device| device["slot_id_hex"].as_str().unwrap().to_owned())
                .collect();
            slots.sort_unstable();
            let mut expected = own_slots.clone();
            expected.sort_unstable();
            assert_eq!(slots, expected);
            let primary = &status["key_package_slots"][0];
            assert_eq!(primary["primary"], true);
            assert_eq!(primary["slot_id_hex"], own_slot.as_str());
        }
        let group_id = statuses[0]["device_group"]["group_id_hex"]
            .as_str()
            .unwrap();
        let plain_status = wn_plain(homes[0].path())
            .arg("--socket")
            .arg(&sockets[0])
            .args(["--account", accounts[0].as_str(), "devices", "status"])
            .env_remove("WN_DEV_SETTLEMENT_QUIESCENCE_MS")
            .output()
            .unwrap();
        assert!(plain_status.status.success(), "plain status should succeed");
        let plain_status = String::from_utf8(plain_status.stdout).unwrap();
        assert!(
            plain_status.contains(&format!(
                "device group {group_id}: suite 0x0020 (quantum-safe)"
            )),
            "plain status names the device group"
        );
        assert!(plain_status.contains("key package 0x0001 (primary): published"));
        // `keys maintenance-status` lists the same slots as `devices status`.
        let maintenance = invoke(
            homes[0].path(),
            &sockets[0],
            &[
                "--account",
                accounts[0].as_str(),
                "keys",
                "maintenance-status",
            ],
        );
        // A replacement may publish between the reads; the slots stay.
        let slots = |value: &Value| -> Vec<(Value, Value)> {
            value["key_package_slots"]
                .as_array()
                .unwrap()
                .iter()
                .map(|slot| (slot["ciphersuite"].clone(), slot["slot_id_hex"].clone()))
                .collect()
        };
        assert_eq!(slots(&maintenance), slots(&statuses[0]));
        let linked = lists[0]["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["slot_id_hex"] == own_slots[1])
            .unwrap();
        // The real roster accepts/preserves the label; only human output is sanitized.
        assert!(
            linked["label"] == label,
            "JSON should retain the approved label"
        );
        assert_eq!(linked["add_to_all_chats"], expected_settings);
        assert_eq!(linked["bring_history"], expected_settings);
        let plain_list = wn_plain(homes[0].path())
            .arg("--socket")
            .arg(&sockets[0])
            .args(["--account", accounts[0].as_str(), "devices", "list"])
            .env_remove("WN_DEV_SETTLEMENT_QUIESCENCE_MS")
            .output()
            .unwrap();
        assert!(plain_list.status.success(), "plain list should succeed");
        let plain_list = String::from_utf8(plain_list.stdout).unwrap();
        assert_eq!(plain_list.lines().count(), 2, "one line per linked device");
        assert!(
            plain_list.contains(safe_label),
            "plain list should retain visible label text"
        );
        assert!(
            !plain_list
                .chars()
                .any(|ch| matches!(ch, '\x1b' | '\x07' | '\u{202e}')),
            "unsafe roster controls must not reach the terminal"
        );
        if expected_settings {
            let unconfirmed = run_json_error(
                homes[1].path(),
                &[
                    "--socket",
                    sockets[1].to_str().unwrap(),
                    "--account",
                    accounts[1].as_str(),
                    "devices",
                    "link",
                    "reset",
                ],
            );
            assert_eq!(unconfirmed["code"], "confirmation_required");
            assert_eq!(
                selected(1, &["list"])["devices"].as_array().unwrap().len(),
                2
            );
            // Reset refuses unsettled device-group work as `device_group_busy`
            // and changes nothing; settlement clears it, with no deadline
            // promised. Each daemon's first 15 s maintenance tick after the
            // link commits in the device group, which leaves this device's
            // copy unsettled for the quiescence window; a slow run can reach
            // reset inside it (mdk#3203).
            let reset_args = [
                "--account",
                accounts[1].as_str(),
                "devices",
                "link",
                "reset",
                "--confirm",
            ];
            let reset = wait("busy device-group reset", || {
                match try_invoke(homes[1].path(), &sockets[1], &reset_args) {
                    Ok(reset) => Some(reset),
                    Err(error) if error["message"] == "device group refused: device_group_busy" => {
                        assert_eq!(
                            selected(1, &["list"])["devices"].as_array().unwrap().len(),
                            2,
                            "a busy reset keeps the device group"
                        );
                        None
                    }
                    Err(error) => panic!(
                        "`devices link reset --confirm` failed: {}: {}",
                        error["code"], error["message"]
                    ),
                }
            });
            assert!(reset["new_device"].is_null());
            assert!(
                selected(1, &["list"])["devices"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                selected(0, &["list"])["devices"].as_array().unwrap().len(),
                2,
                "the thin reset command publishes no remote removal"
            );
        }
        for daemon in daemons {
            daemon.stop();
        }
    }
}

/// Real local NIP-46 remote-signer peer talking kind-24133 NIP-44 encrypted RPCs over a
/// `TestRelay`. Supports `bunker://`, `nostrconnect://`, dynamic signing rejection, and
/// stopping cleanly to simulate an offline remote signer.
struct MockNip46Signer {
    runtime: tokio::runtime::Runtime,
    client: nostr_sdk::prelude::Client,
    task: Option<tokio::task::JoinHandle<()>>,
    relay_url: String,
    user: nostr::prelude::Keys,
    remote: nostr::prelude::Keys,
}

impl MockNip46Signer {
    fn start(relay_url: &str) -> Self {
        Self::start_with_options(
            relay_url,
            nostr::prelude::Keys::generate(),
            nostr::prelude::Keys::generate(),
            false,
            None,
        )
    }

    fn start_with_keys(
        relay_url: &str,
        user: nostr::prelude::Keys,
        remote: nostr::prelude::Keys,
        reject_sign: bool,
    ) -> Self {
        Self::start_with_options(relay_url, user, remote, reject_sign, None)
    }

    fn start_with_options(
        relay_url: &str,
        user: nostr::prelude::Keys,
        remote: nostr::prelude::Keys,
        reject_sign: bool,
        hold_sign: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    ) -> Self {
        use nostr::event::FinalizeEvent;
        use nostr::prelude::{EventBuilder, Filter, Kind, PublicKey, Tags, Timestamp, nip44};
        use nostr_sdk::prelude::{Client, ClientNotification, StreamExt};

        let runtime = tokio::runtime::Runtime::new().expect("nip46 mock signer runtime");
        let client = Client::default();
        let url = relay_url.to_owned();
        let mut notifications = runtime.block_on(async {
            let notifications = client.notifications();
            client.add_relay(url.as_str()).await.expect("add relay");
            client.connect().and_wait(Duration::from_secs(5)).await;
            client
                .subscribe(
                    Filter::new()
                        .kind(Kind::NostrConnect)
                        .pubkey(remote.public_key()),
                )
                .await
                .expect("subscribe kind 24133");
            notifications
        });
        let task = {
            let client = client.clone();
            let remote = remote.clone();
            let user = user.clone();
            let relay_url = url.clone();
            let mut hold_sign = hold_sign;
            runtime.spawn(async move {
                let mut seen = std::collections::HashSet::new();
                while let Some(notification) = notifications.next().await {
                    let ClientNotification::Event { event, .. } = notification else {
                        continue;
                    };
                    if !seen.insert(event.id) {
                        continue;
                    }
                    let Ok(plaintext) =
                        nip44::decrypt(remote.secret_key(), &event.pubkey, &event.content)
                    else {
                        continue;
                    };
                    let Ok(request) = serde_json::from_str::<Value>(&plaintext) else {
                        continue;
                    };
                    let Some(id) = request.get("id").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(method) = request.get("method").and_then(Value::as_str) else {
                        continue;
                    };
                    let params = request
                        .get("params")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let payload = match method {
                        "connect" | "logout" => serde_json::json!({
                            "id": id,
                            "result": "ack",
                        }),
                        "ping" => serde_json::json!({
                            "id": id,
                            "result": "pong",
                        }),
                        "get_public_key" => serde_json::json!({
                            "id": id,
                            "result": user.public_key().to_hex(),
                        }),
                        "switch_relays" => serde_json::json!({
                            "id": id,
                            "result": serde_json::json!([relay_url]).to_string(),
                        }),
                        "nip44_encrypt" => {
                            let peer = PublicKey::from_hex(
                                params[0].as_str().expect("nip44_encrypt pubkey"),
                            )
                            .expect("valid pubkey");
                            let encrypted = nip44::encrypt(
                                user.secret_key(),
                                &peer,
                                params[1].as_str().expect("nip44_encrypt plaintext"),
                                nip44::Version::V2,
                            )
                            .expect("nip44 encrypt");
                            serde_json::json!({ "id": id, "result": encrypted })
                        }
                        "nip44_decrypt" => {
                            let peer = PublicKey::from_hex(
                                params[0].as_str().expect("nip44_decrypt pubkey"),
                            )
                            .expect("valid pubkey");
                            let decrypted = nip44::decrypt(
                                user.secret_key(),
                                &peer,
                                params[1].as_str().expect("nip44_decrypt ciphertext"),
                            )
                            .expect("nip44 decrypt");
                            serde_json::json!({ "id": id, "result": decrypted })
                        }
                        "sign_event" => {
                            let unsigned: Value =
                                serde_json::from_str(params[0].as_str().expect("sign_event param"))
                                    .expect("unsigned event json");
                            if unsigned["kind"].as_u64() == Some(30443)
                                && let Some((seen_notify, release_notify)) = hold_sign.take()
                            {
                                seen_notify.notify_one();
                                release_notify.notified().await;
                            }
                            if reject_sign {
                                serde_json::json!({
                                    "id": id,
                                    "error": "user rejected",
                                })
                            } else {
                                let signed = EventBuilder::new(
                                    serde_json::from_value::<Kind>(unsigned["kind"].clone())
                                        .expect("kind"),
                                    unsigned["content"].as_str().expect("content"),
                                )
                                .tags(
                                    serde_json::from_value::<Tags>(unsigned["tags"].clone())
                                        .expect("tags"),
                                )
                                .custom_created_at(
                                    serde_json::from_value::<Timestamp>(
                                        unsigned["created_at"].clone(),
                                    )
                                    .expect("created_at"),
                                )
                                .finalize(&user)
                                .expect("sign event");
                                serde_json::json!({
                                    "id": id,
                                    "result": signed.as_json(),
                                })
                            }
                        }
                        other => serde_json::json!({
                            "id": id,
                            "error": format!("unsupported method: {other}"),
                        }),
                    };
                    let encrypted = nip44::encrypt(
                        remote.secret_key(),
                        &event.pubkey,
                        payload.to_string(),
                        nip44::Version::V2,
                    )
                    .expect("encrypt nip46 reply");
                    let reply = EventBuilder::new(Kind::NostrConnect, encrypted)
                        .tag(event.pubkey)
                        .finalize(&remote)
                        .expect("sign nip46 reply");
                    let _ = client.send_event(&reply).await;
                }
            })
        };
        Self {
            runtime,
            client,
            task: Some(task),
            relay_url: url,
            user,
            remote,
        }
    }

    fn bunker_uri(&self, secret: &str) -> String {
        let encoded_relay: String =
            url::form_urlencoded::byte_serialize(self.relay_url.as_bytes()).collect();
        let encoded_secret: String =
            url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
        format!(
            "bunker://{}?relay={encoded_relay}&secret={encoded_secret}",
            self.remote.public_key().to_hex()
        )
    }

    fn accept_nostrconnect(&self, offer_uri: &str) {
        use nostr::event::FinalizeEvent;
        use nostr::prelude::{EventBuilder, Kind, PublicKey, nip44};

        let parsed = url::Url::parse(offer_uri.trim()).expect("valid nostrconnect URI");
        assert_eq!(parsed.scheme(), "nostrconnect");
        let client_pub =
            PublicKey::from_hex(parsed.host_str().expect("client pubkey")).expect("valid pubkey");
        let secret = parsed
            .query_pairs()
            .find(|(k, _)| k == "secret")
            .map(|(_, v)| v.into_owned())
            .expect("pairing secret");
        let payload = serde_json::json!({
            "id": "pair-ack",
            "result": secret,
        });
        let encrypted = nip44::encrypt(
            self.remote.secret_key(),
            &client_pub,
            payload.to_string(),
            nip44::Version::V2,
        )
        .expect("encrypt pairing reply");
        let reply = EventBuilder::new(Kind::NostrConnect, encrypted)
            .tag(client_pub)
            .finalize(&self.remote)
            .expect("sign pairing reply");
        self.runtime.block_on(async {
            self.client
                .send_event(&reply)
                .await
                .expect("send pairing ack");
        });
    }

    fn user_pubkey_hex(&self) -> String {
        self.user.public_key().to_hex()
    }

    fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        self.runtime.block_on(async {
            self.client.disconnect().await;
        });
    }
}

impl Drop for MockNip46Signer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn start_daemon_on_relay(home: &std::path::Path, socket: &std::path::Path, relay_url: &str) {
    let mut cmd = cli_binary(env!("CARGO_BIN_EXE_wn"));
    cmd.arg("--home")
        .arg(home)
        .arg("--socket")
        .arg(socket)
        .arg("--secret-store")
        .arg("file")
        .env("WN_ALLOW_LOOPBACK_RELAYS", "1")
        .arg("--json")
        .args([
            "daemon",
            "start",
            "--discovery-relays",
            relay_url,
            "--default-account-relays",
            relay_url,
        ]);
    if cfg!(feature = "test-policy-overrides") {
        cmd.env("WN_DEV_SETTLEMENT_QUIESCENCE_MS", "0")
            .env("WN_DEV_DISCOVERY_INDEXERS", relay_url);
    }
    let start = cmd.output().expect("wn daemon start should run");
    assert!(
        start.status.success(),
        "daemon start failed\n{}",
        command_output_summary(&start)
    );
}

fn stop_daemon_cleanly(socket: &std::path::Path) {
    let stop = cli_binary(env!("CARGO_BIN_EXE_wn"))
        .arg("--socket")
        .arg(socket)
        .arg("--json")
        .args(["daemon", "stop"])
        .output()
        .expect("wn daemon stop should run");
    assert!(
        stop.status.success(),
        "daemon stop failed\n{}",
        command_output_summary(&stop)
    );
}

/// End-to-end NIP-46 bunker workflow through `wn` and `wnd`:
/// - rejects `bunker://` URI on argv without leaking its `?secret=`
/// - requires explicit permission approval (`--approve-permissions` non-interactively)
/// - logs in via `--bunker-stdin` without leaking the secret to stdout, stderr, or `wnd.log`
/// - exposes `local_signing: false`, `external_signing: true`, `signing_mode: "external"` across
///   `accounts list`, `accounts status`, `whoami`, and `accounts nip46 status`
/// - automatically resumes the persisted NIP-46 session via `nip46_resume` after `wnd` restart
/// - creates a group and sends a message (`wn messages send`) from the `external_signing` account
/// - rebinds via `accounts nip46 register` and removes via `accounts nip46 remove` while preserving
///   encrypted local history.
#[test]
fn nip46_bunker_login_restart_messaging_rebind_and_remove() {
    let relay = TestRelay::new();
    let signer = MockNip46Signer::start(relay.url());
    let secret_token = "bunker-secret-never-leak-7741";
    let bunker_uri = signer.bunker_uri(secret_token);

    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let socket_arg = socket.to_str().expect("socket utf8");
    let _daemon = DaemonGuard::detached(&socket);

    // 1. Passing bunker:// as a positional CLI argument must fail closed without leaking the secret.
    let argv_reject = wn_with_relay(home.path(), relay.url())
        .args(["login", &bunker_uri])
        .output()
        .expect("wn login argv reject");
    assert!(!argv_reject.status.success());
    let stdout = String::from_utf8_lossy(&argv_reject.stdout);
    let stderr = String::from_utf8_lossy(&argv_reject.stderr);
    assert!(
        !stdout.contains(secret_token) && !stderr.contains(secret_token),
        "bunker secret must never leak into output"
    );
    let argv_err: Value = serde_json::from_str(stdout.trim()).expect("json error");
    assert_eq!(argv_err["error"]["code"], "secret_argument_rejected");

    // 2. Non-interactive --bunker-stdin without --approve-permissions must fail with reviewed grants.
    let approval_err = run_json_error_with_stdin(
        home.path(),
        &["--relay", relay.url(), "login", "--bunker-stdin"],
        &format!("{bunker_uri}\n"),
    );
    assert_eq!(approval_err["code"], "nip46_permission_approval_required");
    assert!(
        approval_err["grants"]
            .as_array()
            .is_some_and(|grants| grants.iter().any(|g| g == "sign_event:450")),
        "expected reviewed grants in permission error: {approval_err}"
    );
    assert!(!approval_err.to_string().contains(secret_token));

    // 3. Start wnd, create a local account (Alice), and log in NIP-46 account (Bob) via stdin.
    start_daemon_on_relay(home.path(), &socket, relay.url());
    let alice = run_json(home.path(), &["--socket", socket_arg, "create-identity"]);
    let alice_id = alice["account_id"].as_str().expect("alice id").to_owned();

    let mut login_child = wn(home.path())
        .args([
            "--socket",
            socket_arg,
            "login",
            "--bunker-stdin",
            "--approve-permissions",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wn login --bunker-stdin");
    login_child
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{bunker_uri}\n").as_bytes())
        .expect("write bunker uri");
    let login_out = login_child.wait_with_output().expect("login finishes");
    assert!(
        login_out.status.success(),
        "NIP-46 bunker login failed\n{}",
        command_output_summary(&login_out)
    );
    let login_stdout = String::from_utf8_lossy(&login_out.stdout);
    let login_stderr = String::from_utf8_lossy(&login_out.stderr);
    assert!(
        !login_stdout.contains(secret_token) && !login_stderr.contains(secret_token),
        "bunker secret must never appear in stdout/stderr"
    );
    let login_json: Value = serde_json::from_str(login_stdout.trim()).expect("login json");
    assert_eq!(login_json["ok"], true);
    let bob = &login_json["result"];
    let bob_id = bob["account_id"].as_str().expect("bob id").to_owned();
    assert_eq!(bob_id, signer.user_pubkey_hex());
    assert_eq!(bob["local_signing"], false);
    assert_eq!(bob["external_signing"], true);
    assert_eq!(bob["signing_mode"], "external");

    // Verify daemon log exists and never recorded the bunker secret.
    let daemon_status = run_json(home.path(), &["--socket", socket_arg, "daemon", "status"]);
    let log_path = daemon_status["log"]
        .as_str()
        .expect("daemon status reports log");
    let log_contents =
        std::fs::read_to_string(log_path).expect("daemon log file must exist and be readable");
    assert!(
        !log_contents.contains(secret_token),
        "bunker secret must never appear in daemon logs"
    );

    // 4. Inspect accounts list, accounts status, whoami, nip46 status, and export-nsec.
    let list = run_json(home.path(), &["--socket", socket_arg, "accounts", "list"]);
    let bob_row = list["accounts"]
        .as_array()
        .expect("accounts array")
        .iter()
        .find(|row| row["account_id"] == bob_id)
        .expect("bob in accounts list");
    assert_eq!(bob_row["local_signing"], false);
    assert_eq!(bob_row["external_signing"], true);
    assert_eq!(bob_row["signing_mode"], "external");

    let status = run_json(
        home.path(),
        &["--socket", socket_arg, "accounts", "status", &bob_id],
    );
    assert_eq!(status["local_signing"], false);
    assert_eq!(status["external_signing"], true);
    assert_eq!(status["signing_mode"], "external");
    assert_eq!(status["nip46"]["configured"], true);

    let nip46_status = run_json(
        home.path(),
        &[
            "--socket", socket_arg, "accounts", "nip46", "status", &bob_id,
        ],
    );
    assert_eq!(nip46_status["external_signing"], true);
    assert_eq!(nip46_status["nip46"]["configured"], true);

    let export_err = run_json_error(
        home.path(),
        &["--socket", socket_arg, "export-nsec", &bob_id],
    );
    assert_eq!(export_err["code"], "private_key_export_disabled");

    // 4b. Send immediately after daemon-hosted bunker login (before any restart).
    let pre_restart_group = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "groups",
            "create",
            "nip46-immediate",
            &alice_id,
        ],
    );
    let pre_restart_group_id = pre_restart_group["group_id"]
        .as_str()
        .expect("pre-restart group id");
    let immediate_send = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "messages",
            "send",
            pre_restart_group_id,
            "hello before restart",
        ],
    );
    assert_eq!(immediate_send["published"], 1);

    // 5. Restart wnd cleanly and confirm Bob's NIP-46 session auto-resumes without re-login.
    stop_daemon_cleanly(&socket);
    start_daemon_on_relay(home.path(), &socket, relay.url());
    wait_for_daemon_worker_startup(home.path(), socket_arg, &alice_id);
    wait_for_daemon_worker_startup(home.path(), socket_arg, &bob_id);

    // 6. Create a group as Bob (external_signing) with Alice and send a message via `wn messages send`.
    let created_group = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "groups",
            "create",
            "nip46-alerts",
            &alice_id,
        ],
    );
    let group_id = created_group["group_id"]
        .as_str()
        .expect("group id")
        .to_owned();

    let sent = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "messages",
            "send",
            &group_id,
            "hello from nip46",
        ],
    );
    assert_eq!(sent["published"], 1);

    let bob_messages = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "messages",
            "list",
            &group_id,
        ],
    );
    assert!(
        bob_messages["messages"]
            .as_array()
            .expect("messages array")
            .iter()
            .any(|msg| msg["plaintext"] == "hello from nip46"),
        "expected sent message in Bob's projection: {bob_messages}"
    );

    // 7. Attempting to register a second communication key while a session is still active must
    // fail cleanly (`nip46_busy`), preserving MDK's one-active-communication-key invariant.
    let rebind_secret = "rebind-secret-8852";
    let rebind_uri = signer.bunker_uri(rebind_secret);
    let busy_rebind = wn(home.path())
        .args([
            "--socket",
            socket_arg,
            "accounts",
            "nip46",
            "register",
            &bob_id,
            "--bunker-stdin",
            "--approve-permissions",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(format!("{rebind_uri}\n").as_bytes())?;
            }
            child.wait_with_output()
        })
        .expect("run busy register");
    assert!(!busy_rebind.status.success());
    let busy_json: Value = serde_json::from_slice(&busy_rebind.stdout).expect("busy json");
    assert_eq!(busy_json["error"]["code"], "nip46_busy");
    assert!(
        !String::from_utf8_lossy(&busy_rebind.stdout).contains(rebind_secret)
            && !String::from_utf8_lossy(&busy_rebind.stderr).contains(rebind_secret),
        "bunker secret must not leak on register failure"
    );

    // 8. Remove Bob's NIP-46 pairing material while keeping encrypted local history readable.
    let removed = run_json(
        home.path(),
        &[
            "--socket", socket_arg, "accounts", "nip46", "remove", &bob_id,
        ],
    );
    assert_eq!(removed["removed"], true);
    assert_eq!(removed["history_preserved"], true);

    let after_remove_status = run_json(
        home.path(),
        &[
            "--socket", socket_arg, "accounts", "nip46", "status", &bob_id,
        ],
    );
    assert_eq!(after_remove_status["nip46"]["configured"], false);

    let preserved_messages = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "messages",
            "list",
            &group_id,
        ],
    );
    assert!(
        preserved_messages["messages"]
            .as_array()
            .expect("messages array")
            .iter()
            .any(|msg| msg["plaintext"] == "hello from nip46"),
        "removing NIP-46 credentials must preserve encrypted local history"
    );

    // Pure local group reads must also remain available after removing NIP-46 credentials.
    let preserved_admins = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "groups",
            "admins",
            &group_id,
        ],
    );
    assert!(preserved_admins["admins"].is_array());
    let preserved_relays = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "groups",
            "relays",
            &group_id,
        ],
    );
    assert!(preserved_relays["relays"].is_array());
    let preserved_invites = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "groups",
            "invites",
        ],
    );
    assert!(preserved_invites["invites"].is_array());
    let preserved_retention = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "groups",
            "retention",
            &group_id,
        ],
    );
    assert_eq!(preserved_retention["group_id"], group_id);

    // 9. Rebind Bob via `accounts nip46 register --bunker-stdin --approve-permissions`, then
    // verify the freshly bound session can sign and send again.
    let rebind = run_json_with_stdin(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "accounts",
            "nip46",
            "register",
            &bob_id,
            "--bunker-stdin",
            "--approve-permissions",
        ],
        &format!("{rebind_uri}\n"),
    );
    assert_eq!(rebind["registered"], true);
    assert_eq!(rebind["account_id"], bob_id);
    assert_eq!(rebind["nip46"]["configured"], true);

    let sent_after_rebind = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "messages",
            "send",
            &group_id,
            "hello after nip46 rebind",
        ],
    );
    assert_eq!(sent_after_rebind["published"], 1);

    stop_daemon_cleanly(&socket);
}

/// Client-initiated `nostrconnect://` pairing streams the offer URI immediately to stderr while
/// `wnd` awaits the remote signer response, then completes `nip46_login` with clean JSON stdout.
#[test]
fn nip46_nostrconnect_pairing_login_through_daemon() {
    let relay = TestRelay::new();
    let signer = MockNip46Signer::start(relay.url());
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let socket_arg = socket.to_str().expect("socket utf8");
    let _daemon = DaemonGuard::detached(&socket);

    start_daemon_on_relay(home.path(), &socket, relay.url());

    let mut child = wn(home.path())
        .args([
            "--socket",
            socket_arg,
            "login",
            "--nostrconnect",
            "--signer-relays",
            relay.url(),
            "--approve-permissions",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wn login --nostrconnect");

    let stderr = child.stderr.take().expect("piped stderr");
    let mut reader = BufReader::new(stderr);
    let mut offer_uri = None;
    let mut line = String::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        line.clear();
        let read = reader.read_line(&mut line).expect("read stderr line");
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("nostrconnect://") {
            offer_uri = Some(trimmed.to_owned());
            break;
        }
    }
    let offer_uri = offer_uri.expect("wn should emit nostrconnect:// offer URI on stderr");
    signer.accept_nostrconnect(&offer_uri);

    let output = child.wait_with_output().expect("nostrconnect finishes");
    assert!(
        output.status.success(),
        "nostrconnect login failed\n{}",
        command_output_summary(&output)
    );
    let parsed: Value =
        serde_json::from_slice(&output.stdout).expect("stdout must stay valid single JSON object");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["result"]["account_id"], signer.user_pubkey_hex());
    assert_eq!(parsed["result"]["local_signing"], false);
    assert_eq!(parsed["result"]["external_signing"], true);
    assert_eq!(parsed["result"]["signing_mode"], "external");

    stop_daemon_cleanly(&socket);
}

/// Offline remote signer and signing rejection degrade gracefully:
/// - restarting `wnd` while the remote signer is completely offline does not block local accounts
///   or crash `wnd` startup
/// - when the remote signer rejects a `sign_event` request, the command fails cleanly with an
///   error while `wnd` and local accounts stay healthy.
#[test]
fn nip46_offline_signer_and_rejection_handle_gracefully() {
    let relay = TestRelay::new();
    let user_keys = nostr::prelude::Keys::generate();
    let remote_keys = nostr::prelude::Keys::generate();
    let mut signer = MockNip46Signer::start_with_keys(
        relay.url(),
        user_keys.clone(),
        remote_keys.clone(),
        false,
    );
    let bunker_uri = signer.bunker_uri("offline-test-secret");

    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let socket_arg = socket.to_str().expect("socket utf8");
    let _daemon = DaemonGuard::detached(&socket);

    start_daemon_on_relay(home.path(), &socket, relay.url());
    let alice = run_json(home.path(), &["--socket", socket_arg, "create-identity"]);
    let alice_id = alice["account_id"].as_str().expect("alice id").to_owned();
    let bob = run_json_with_stdin(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "login",
            "--bunker-stdin",
            "--approve-permissions",
        ],
        &format!("{bunker_uri}\n"),
    );
    let bob_id = bob["account_id"].as_str().expect("bob id").to_owned();

    // Stop both wnd and the remote signer so Bob's remote signer is completely offline on restart.
    stop_daemon_cleanly(&socket);
    signer.stop();

    // Restart wnd while Bob's remote signer is offline: startup must succeed without blocking Alice.
    start_daemon_on_relay(home.path(), &socket, relay.url());
    wait_for_daemon_worker_startup(home.path(), socket_arg, &alice_id);

    let alice_group = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &alice_id,
            "groups",
            "create",
            "local-still-works",
        ],
    );
    assert!(alice_group["group_id"].is_string());

    let bob_offline_status = run_json(
        home.path(),
        &[
            "--socket", socket_arg, "accounts", "nip46", "status", &bob_id,
        ],
    );
    assert_eq!(bob_offline_status["nip46"]["configured"], true);

    // Now bring up the remote signer configured to reject `sign_event` requests.
    let rejecting_signer =
        MockNip46Signer::start_with_keys(relay.url(), user_keys, remote_keys, true);
    let rotate_err = run_json_error(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &bob_id,
            "keys",
            "rotate",
        ],
    );
    assert_eq!(
        rotate_err["code"], "command_failed",
        "unexpected rejection error shape: {rotate_err}"
    );
    assert!(
        rotate_err["message"]
            .as_str()
            .is_some_and(|msg| msg.to_ascii_lowercase().contains("reject")),
        "expected signer rejection message: {rotate_err}"
    );

    // Daemon and local account remain healthy after the signer rejection.
    let daemon_status = run_json(home.path(), &["--socket", socket_arg, "daemon", "status"]);
    assert_eq!(daemon_status["running"], true);
    let alice_sent = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &alice_id,
            "messages",
            "send",
            alice_group["group_id"].as_str().expect("alice group id"),
            "alice unaffected",
        ],
    );
    assert_eq!(alice_sent["published"], 1);

    drop(rejecting_signer);
    stop_daemon_cleanly(&socket);
}

/// A blocked NIP-46 pairing on `wnd` must not stall unrelated accounts on the daemon's global
/// workers lock, and disconnecting the pairing client early cleanly abandons the unbound session.
#[test]
fn nip46_blocked_pairing_does_not_stall_other_accounts_and_cancels_on_disconnect() {
    use std::io::{BufRead, BufReader};

    let relay = TestRelay::new();
    let home = tempfile::tempdir().expect("tempdir");
    let socket = home.path().join("dev").join("wnd.sock");
    let socket_arg = socket.to_str().expect("socket utf8");
    let _daemon = DaemonGuard::detached(&socket);

    start_daemon_on_relay(home.path(), &socket, relay.url());
    let alice = run_json(home.path(), &["--socket", socket_arg, "create-identity"]);
    let alice_id = alice["account_id"].as_str().expect("alice id").to_owned();

    // Start a nostrconnect pairing with no remote signer answering so it stays blocked in connect.
    let mut stalled_child = wn(home.path())
        .args([
            "--socket",
            socket_arg,
            "login",
            "--nostrconnect",
            "--signer-relays",
            relay.url(),
            "--approve-permissions",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn stalled nostrconnect");

    let stderr = stalled_child.stderr.take().expect("piped stderr");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let mut abandoned_offer = None;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        line.clear();
        let read = reader.read_line(&mut line).expect("read stderr line");
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("nostrconnect://") {
            abandoned_offer = Some(trimmed.to_owned());
            break;
        }
    }
    let abandoned_offer = abandoned_offer.expect("expected nostrconnect:// offer URI on stderr");

    // While the pairing is blocked awaiting a remote signer, Alice's hosted commands must proceed
    // immediately without stalling on the daemon workers lock.
    let alice_group = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &alice_id,
            "groups",
            "create",
            "concurrent-while-pairing",
        ],
    );
    let group_id = alice_group["group_id"].as_str().expect("group id");
    let alice_sent = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &alice_id,
            "messages",
            "send",
            group_id,
            "not blocked by pairing",
        ],
    );
    assert_eq!(alice_sent["published"], 1);

    // Kill the pairing client mid-flight (simulating Ctrl-C) and have a remote signer accept the
    // abandoned offer URI. Keep that signer alive across Bob's full bunker login below so an
    // uncancelled pairing session would have ample real relay round-trips to respond and adopt an
    // account; at the end, verify the abandoned account was never adopted.
    let _ = stalled_child.kill();
    let _ = stalled_child.wait();
    drop(reader);
    let _ = run_json(home.path(), &["--socket", socket_arg, "daemon", "status"]);
    let abandoned_signer = MockNip46Signer::start(relay.url());
    abandoned_signer.accept_nostrconnect(&abandoned_offer);

    // Now block a `bunker://` login mid-adoption (holding Bob's onboarding transaction while
    // waiting on `sign_event`) and confirm Alice's hosted command still completes without stalling.
    let sign_seen = Arc::new(tokio::sync::Notify::new());
    let sign_release = Arc::new(tokio::sync::Notify::new());
    let signer = MockNip46Signer::start_with_options(
        relay.url(),
        nostr::prelude::Keys::generate(),
        nostr::prelude::Keys::generate(),
        false,
        Some((sign_seen.clone(), sign_release.clone())),
    );
    let bunker_uri = signer.bunker_uri("blocked-adoption-secret");
    let mut adoption_child = wn(home.path())
        .args([
            "--socket",
            socket_arg,
            "login",
            "--bunker-stdin",
            "--approve-permissions",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn blocked adoption login");
    adoption_child
        .stdin
        .take()
        .expect("stdin")
        .write_all(format!("{bunker_uri}\n").as_bytes())
        .expect("write bunker uri");

    signer.runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), sign_seen.notified())
            .await
            .expect("signer should receive sign_event during nip46_login adoption");
    });

    // While Bob's adoption holds his onboarding gate, Alice's hosted send must not stall.
    let alice_during_adoption = run_json(
        home.path(),
        &[
            "--socket",
            socket_arg,
            "--account",
            &alice_id,
            "messages",
            "send",
            group_id,
            "not blocked by adoption",
        ],
    );
    assert_eq!(alice_during_adoption["published"], 1);

    // Release the remote signer and verify Bob's adoption completes cleanly.
    sign_release.notify_one();
    let adoption_out = adoption_child
        .wait_with_output()
        .expect("adoption finishes");
    assert!(
        adoption_out.status.success(),
        "released NIP-46 adoption failed\n{}",
        command_output_summary(&adoption_out)
    );
    let adoption_json: Value = serde_json::from_slice(&adoption_out.stdout).expect("adoption json");
    assert_eq!(adoption_json["ok"], true);
    assert_eq!(
        adoption_json["result"]["account_id"],
        signer.user_pubkey_hex()
    );
    assert_eq!(adoption_json["result"]["signing_mode"], "external");

    let accounts_after_cancel =
        run_json(home.path(), &["--socket", socket_arg, "accounts", "list"]);
    assert!(
        !accounts_after_cancel["accounts"]
            .as_array()
            .expect("accounts array")
            .iter()
            .any(|row| row["account_id"] == abandoned_signer.user_pubkey_hex()),
        "abandoned nostrconnect offer must not adopt an account after client disconnect: {accounts_after_cancel}"
    );
    drop(abandoned_signer);

    stop_daemon_cleanly(&socket);
}

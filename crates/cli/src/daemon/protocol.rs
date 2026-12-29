//! Daemon wire protocol: request/response types, framing, and the client.

use super::*;
use zeroize::Zeroizing;

pub(crate) const DAEMON_SERVER_BUSY_CODE: &str = "server_busy";
pub(crate) const DAEMON_SERVER_BUSY_MESSAGE: &str = "daemon connection capacity is busy";

#[derive(Debug, thiserror::Error)]
pub enum DaemonClientError {
    #[error("{} at {socket}: {source}", if nobody_listens(.source) { "daemon not running" } else { "cannot connect to the daemon" })]
    Connect {
        socket: PathBuf,
        source: std::io::Error,
    },
    #[error("daemon request failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("daemon protocol failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("daemon closed the connection without responding")]
    EmptyResponse,
    #[error("daemon request is {size} bytes, exceeding the {limit} byte limit")]
    RequestTooLarge { size: usize, limit: usize },
    #[error("{DAEMON_SERVER_BUSY_MESSAGE}")]
    ServerBusy,
}

impl DaemonClientError {
    /// Whether there is no daemon on the socket: nobody listens, or the path leads to no socket.
    /// After any other failure one can be alive, and then no command may run beside it.
    pub(crate) fn daemon_is_gone(&self) -> bool {
        matches!(self, Self::Connect { source, .. } if nobody_listens(source))
    }
}

fn nobody_listens(connect: &std::io::Error) -> bool {
    // A file that is no socket gives `ENOTSOCK` on macOS and `ConnectionRefused` on Linux.
    matches!(
        connect.kind(),
        ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::ConnectionRefused
    ) || connect.raw_os_error() == Some(libc::ENOTSOCK)
}

/// Failed daemon execute with the original `Cli` and stdin secret sidecars when
/// the client can safely retry locally (for example connect refused).
pub(crate) struct RecoverableDaemonExecute {
    pub err: DaemonClientError,
    pub cli: Box<Cli>,
    pub import_nsec: Option<crate::secret::ImportNsec>,
    pub import_bunker: Option<crate::secret::ImportBunkerUri>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DaemonRuntimeActivityReport {
    pub started_at: u64,
    pub finished_at: u64,
    pub accounts: usize,
    pub events: usize,
    pub joined_groups: usize,
    pub messages: usize,
    pub directory_accounts: usize,
    pub directory_follows: usize,
    pub directory_profiles: usize,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub running: bool,
    /// True while the daemon is still opening its accounts. It answers
    /// status, ping and stop meanwhile; other requests wait. A daemon from
    /// before this field answered only once it had started, so it reads as
    /// false.
    #[serde(default)]
    pub starting: bool,
    pub socket: PathBuf,
    pub pid: Option<u32>,
    pub pid_file: Option<PathBuf>,
    pub stale_pid: Option<u32>,
    pub started_at: Option<u64>,
    pub home: Option<PathBuf>,
    pub log: Option<PathBuf>,
    pub last_runtime_activity: Option<DaemonRuntimeActivityReport>,
    pub relay_health: Option<marmot_app::RelayPlaneHealth>,
    /// Whether this daemon runs with device groups on (`WN_DEVICE_GROUPS`),
    /// so clients follow the daemon's setting, not their own. A daemon from before this field reads as false.
    #[serde(default)]
    pub device_groups: bool,
    /// Whether this daemon honours `messages send --client-token`. A daemon
    /// from before this field ignores unknown `MessageCommand::Send` fields and
    /// would perform a non-idempotent send, so it reads as false and the client
    /// refuses to forward token sends to it.
    #[serde(default)]
    pub client_token_send: bool,
}

/// The daemon's answer to [`DaemonRequest::Shutdown`]: its pid, so
/// `wn daemon stop` can wait for that process to exit. A daemon answers
/// before it shuts down.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct DaemonShutdownAck {
    pub(crate) pid: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum DaemonRequest {
    Ping,
    Status,
    Shutdown,
    MessagesSubscribe {
        cli: Box<Cli>,
    },
    ChatsSubscribe {
        cli: Box<Cli>,
    },
    GroupStateSubscribe {
        cli: Box<Cli>,
    },
    NotificationsSubscribe {
        cli: Box<Cli>,
    },
    Nip46Pair {
        cli: Box<Cli>,
    },
    Execute {
        cli: Box<Cli>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        import_nsec: Option<crate::secret::ImportNsec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        import_bunker: Option<crate::secret::ImportBunkerUri>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonStreamResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<DaemonStreamError>,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub stream_end: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonStreamError {
    #[serde(default = "default_daemon_stream_error_code")]
    pub code: String,
    pub message: String,
}

fn default_daemon_stream_error_code() -> String {
    "stream_error".to_owned()
}

impl DaemonStreamResponse {
    pub(crate) fn ok(result: serde_json::Value) -> Self {
        Self {
            result: Some(result),
            error: None,
            stream_end: false,
        }
    }

    pub(crate) fn err(message: impl Into<String>) -> Self {
        Self::err_with_code("stream_error", message)
    }

    pub(crate) fn err_with_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            result: None,
            error: Some(DaemonStreamError {
                code: code.into(),
                message: message.into(),
            }),
            stream_end: false,
        }
    }
}

pub(crate) async fn send_execute(
    daemon: &DaemonClient,
    cli: Cli,
    import_nsec: Option<crate::secret::ImportNsec>,
    import_bunker: Option<crate::secret::ImportBunkerUri>,
) -> Result<CliOutput, RecoverableDaemonExecute> {
    let request = DaemonRequest::Execute {
        cli: Box::new(cli),
        import_nsec,
        import_bunker,
    };
    match send_request(daemon, &request).await {
        Ok(output) => Ok(output),
        Err(err) => {
            let DaemonRequest::Execute {
                cli,
                import_nsec,
                import_bunker,
            } = request
            else {
                unreachable!("send_execute only constructs Execute requests")
            };
            Err(RecoverableDaemonExecute {
                err,
                cli,
                import_nsec,
                import_bunker,
            })
        }
    }
}

pub(crate) async fn send_nip46_pair(
    daemon: &DaemonClient,
    cli: Cli,
) -> Result<CliOutput, RecoverableDaemonExecute> {
    let json_output = cli.json;
    let request = DaemonRequest::Nip46Pair { cli: Box::new(cli) };
    let result = async {
        let bytes = encode_daemon_request(&request)?;
        let mut reader = send_frame(daemon.connect().await?, &bytes).await?;
        let mut line = String::new();
        loop {
            line.clear();
            let read = reader.read_line(&mut line).await?;
            if read == 0 {
                return Err(DaemonClientError::EmptyResponse);
            }
            let response: DaemonStreamResponse = serde_json::from_str(line.trim_end())?;
            if response.stream_end {
                return Err(DaemonClientError::EmptyResponse);
            }
            if let Some(error) = response.error {
                if error.code == DAEMON_SERVER_BUSY_CODE {
                    return Err(DaemonClientError::ServerBusy);
                }
                return Ok(daemon_error(json_output, &error.code, error.message));
            }
            if let Some(result) = response.result {
                match result.get("type").and_then(serde_json::Value::as_str) {
                    Some("pairing_offer") => {
                        if let Some(uri) = result.get("uri").and_then(serde_json::Value::as_str) {
                            let _ = crate::commands::nip46::write_pairing_offer_to_stderr(uri);
                        }
                    }
                    Some("cli_output") => {
                        if let Some(output) = result.get("output") {
                            return Ok(serde_json::from_value(output.clone())?);
                        }
                        return Err(DaemonClientError::EmptyResponse);
                    }
                    _ => {}
                }
            }
        }
    }
    .await;
    match result {
        Ok(output) => Ok(output),
        Err(err) => {
            let DaemonRequest::Nip46Pair { cli } = request else {
                unreachable!("send_nip46_pair only constructs Nip46Pair requests")
            };
            Err(RecoverableDaemonExecute {
                err,
                cli,
                import_nsec: None,
                import_bunker: None,
            })
        }
    }
}

#[derive(Clone, Debug)]
pub struct DaemonClient {
    pub(crate) socket: PathBuf,
    /// The only process to talk to, once this client is settled on one.
    process: Option<libc::pid_t>,
}

impl DaemonClient {
    pub fn new(socket: impl AsRef<Path>) -> Self {
        Self {
            socket: socket.as_ref().to_path_buf(),
            process: None,
        }
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    pub async fn status(&self) -> Result<DaemonStatus, DaemonClientError> {
        decode_daemon_status(send_request(self, &DaemonRequest::Status).await?)
    }

    /// Ask for the status, and from then on talk only to the process that gave it. The kernel says
    /// which one that is: a daemon in a container knows itself by another pid.
    pub(crate) async fn settle(&mut self) -> Result<DaemonStatus, DaemonClientError> {
        let mut stream = self.connect().await?;
        // Linux says 0 for a process that is not in the caller's pid namespace.
        let Some(process) = stream.peer_cred()?.pid().filter(|pid| *pid > 0) else {
            let unknown = "the system does not say which process serves this socket";
            return Err(std::io::Error::new(ErrorKind::Unsupported, unknown).into());
        };
        let request = encode_daemon_request(&DaemonRequest::Status)?;
        let output = exchange_daemon_request(&mut stream, &request).await?;
        self.process = Some(process);
        decode_daemon_status(output)
    }

    pub async fn shutdown(&self) -> Result<CliOutput, DaemonClientError> {
        send_request(self, &DaemonRequest::Shutdown).await
    }

    /// Connect to a daemon of this user, and to no other process than the one this client is settled
    /// on. Once a daemon has gone, any process can take over a socket that is outside its home.
    async fn connect(&self) -> Result<UnixStream, DaemonClientError> {
        let failed = |source| DaemonClientError::Connect {
            socket: self.socket.clone(),
            source,
        };
        let stream = UnixStream::connect(&self.socket).await.map_err(failed)?;
        authorize_daemon_peer(&stream).map_err(failed)?;
        if let Some(process) = self.process
            && stream.peer_cred().map_err(failed)?.pid() != Some(process)
        {
            let taken = "another process has taken over this socket";
            return Err(failed(std::io::Error::new(ErrorKind::AddrInUse, taken)));
        }
        Ok(stream)
    }
}

pub(crate) async fn write_daemon_output(stream: &mut UnixStream, output: &CliOutput) {
    let _ = write_daemon_output_within(stream, output, DAEMON_RESPONSE_WRITE_TIMEOUT).await;
}

/// Write, flush, and close one daemon response within one deadline.
///
/// `false` is connection-fatal: the future may have been dropped after a
/// partial frame was written, so callers must drop the stream and never retry
/// or write another frame on it.
pub(crate) async fn write_daemon_output_within<W>(
    stream: &mut W,
    output: &CliOutput,
    timeout_after: Duration,
) -> bool
where
    W: AsyncWrite + Unpin,
{
    let Ok(mut response) = serde_json::to_vec(output) else {
        return false;
    };
    response.push(b'\n');
    matches!(
        tokio::time::timeout(timeout_after, async {
            stream.write_all(&response).await?;
            stream.flush().await?;
            stream.shutdown().await
        })
        .await,
        Ok(Ok(()))
    )
}

pub(crate) async fn read_daemon_request(
    stream: &mut UnixStream,
) -> Result<DaemonRequest, Box<dyn std::error::Error + Send + Sync>> {
    let mut request = Zeroizing::new(Vec::new());
    // Buffer the raw stream so a near-1-MiB frame (e.g. an `Execute` request
    // carrying the whole `Cli`) costs a handful of `read()` syscalls instead of
    // one per byte. Cap the read at one byte past the limit so a client that
    // never sends a newline cannot make us buffer unbounded memory before the
    // size check runs (read_until on a Take adapter stops silently at the limit
    // instead of erroring).
    //
    // `BufReader` may retain read-ahead bytes outside this `Zeroizing` buffer;
    // only the assembled frame payload is wiped on drop.
    let limit = (MAX_DAEMON_REQUEST_BYTES + 1) as u64;
    let read = {
        let mut reader = BufReader::new(&mut *stream).take(limit);
        reader.read_until(b'\n', &mut request).await?
    };
    if read == 0 {
        return Err(DaemonClientError::EmptyResponse.into());
    }
    // The size cap counts payload bytes only, excluding the framing newline.
    let payload = request.strip_suffix(b"\n").unwrap_or(&request);
    if payload.len() > MAX_DAEMON_REQUEST_BYTES {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("daemon request exceeds {MAX_DAEMON_REQUEST_BYTES} bytes"),
        )
        .into());
    }
    Ok(serde_json::from_slice(payload)?)
}

/// Read a daemon request frame, but give up after `timeout` if the client
/// connects without ever sending a complete newline-terminated frame. This
/// keeps the single accept loop responsive: a stalled (or slow-loris) same-UID
/// client cannot wedge the loop and starve other clients. A timeout surfaces as
/// an `io::Error` of kind `TimedOut`, which the accept loop treats like any
/// other per-connection read failure.
pub(crate) async fn read_daemon_request_within(
    stream: &mut UnixStream,
    timeout: Duration,
) -> Result<DaemonRequest, Box<dyn std::error::Error + Send + Sync>> {
    match tokio::time::timeout(timeout, read_daemon_request(stream)).await {
        Ok(result) => result,
        Err(_elapsed) => Err(std::io::Error::new(
            ErrorKind::TimedOut,
            "daemon client did not send a request within the read timeout",
        )
        .into()),
    }
}

pub(crate) async fn write_stream_response(
    stream: &mut UnixStream,
    response: &DaemonStreamResponse,
) -> bool {
    write_stream_response_within(stream, response, DAEMON_RESPONSE_WRITE_TIMEOUT).await
}

/// Write and flush one streaming response within one deadline.
///
/// `false` is connection-fatal: the future may have been dropped after a
/// partial frame was written, so callers must drop the stream and never retry
/// or write another frame on it.
pub(crate) async fn write_stream_response_within<W>(
    stream: &mut W,
    response: &DaemonStreamResponse,
    timeout_after: Duration,
) -> bool
where
    W: AsyncWrite + Unpin,
{
    let Ok(mut bytes) = serde_json::to_vec(response) else {
        return false;
    };
    bytes.push(b'\n');
    matches!(
        tokio::time::timeout(timeout_after, async {
            stream.write_all(&bytes).await?;
            stream.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

pub(crate) async fn write_stream_end(stream: &mut UnixStream) -> bool {
    write_stream_response(
        stream,
        &DaemonStreamResponse {
            result: None,
            error: None,
            stream_end: true,
        },
    )
    .await
}

/// Encode a daemon request as a newline-terminated JSON frame, rejecting
/// payloads that exceed the daemon's per-request size limit before they hit
/// the wire. The daemon enforces the same cap on read (see
/// `read_daemon_request` / `MAX_DAEMON_REQUEST_BYTES`); checking client-side
/// turns an oversized request (e.g. `messages send` with a huge body) into a
/// clear local error instead of a connection the daemon must reject.
///
/// The returned buffer is zeroized on drop. `serde_json::to_vec` and the
/// trailing `push` may leave transient copies in freed heap memory; this does
/// not wipe every intermediate allocation.
pub(crate) fn encode_daemon_request(
    request: &DaemonRequest,
) -> Result<Zeroizing<Vec<u8>>, DaemonClientError> {
    let mut bytes = Zeroizing::new(serde_json::to_vec(request)?);
    // The daemon reads up to and excluding the trailing newline, so compare the
    // JSON payload length (without the framing newline) against the limit.
    if bytes.len() > MAX_DAEMON_REQUEST_BYTES {
        return Err(DaemonClientError::RequestTooLarge {
            size: bytes.len(),
            limit: MAX_DAEMON_REQUEST_BYTES,
        });
    }
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) async fn send_request(
    daemon: &DaemonClient,
    request: &DaemonRequest,
) -> Result<CliOutput, DaemonClientError> {
    let bytes = encode_daemon_request(request)?;
    let mut stream = daemon.connect().await?;
    exchange_daemon_request(&mut stream, &bytes).await
}

/// Write one request frame. The daemon's answer is read from the result.
///
/// A daemon at its connection limit answers and hangs up without reading the
/// request, so the write can fail although there is an answer. Then the answer
/// says more than the write's error.
async fn send_frame<S>(stream: S, frame: &[u8]) -> Result<BufReader<S>, DaemonClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = BufReader::new(stream);
    if let Err(err) = stream.write_all(frame).await
        && stream.fill_buf().await.map_or(true, <[u8]>::is_empty)
    {
        return Err(err.into());
    }
    Ok(stream)
}

/// Write one request frame, then read the daemon's answer, which is one line.
/// What follows it is nothing, or on Linux a reset by a daemon that never read
/// the request.
///
/// The client does not half-close its write side. The daemon reads only up to
/// the frame's newline, so it may answer and close before a half-close runs,
/// and on macOS `shutdown` on a Unix socket whose peer has closed fails with
/// `ENOTCONN` even though the answer is already readable. `wn daemon stop`
/// reported such a stop as failed (mdk#2628, D66).
pub(crate) async fn exchange_daemon_request<S>(
    stream: &mut S,
    frame: &[u8],
) -> Result<CliOutput, DaemonClientError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut response = Vec::new();
    send_frame(stream, frame)
        .await?
        .read_until(b'\n', &mut response)
        .await?;
    if response.is_empty() {
        return Err(DaemonClientError::EmptyResponse);
    }
    decode_daemon_output(&response)
}

fn decode_daemon_status(output: CliOutput) -> Result<DaemonStatus, DaemonClientError> {
    if output.code != 0 {
        return Err(DaemonClientError::EmptyResponse);
    }
    Ok(serde_json::from_str(output.stdout.trim())?)
}

pub(crate) fn decode_daemon_output(response: &[u8]) -> Result<CliOutput, DaemonClientError> {
    let response: serde_json::Value = serde_json::from_slice(response)?;
    if response
        .pointer("/error/code")
        .and_then(serde_json::Value::as_str)
        == Some(DAEMON_SERVER_BUSY_CODE)
    {
        return Err(DaemonClientError::ServerBusy);
    }
    Ok(serde_json::from_value(response)?)
}

pub(crate) async fn stream_request(
    daemon: &DaemonClient,
    request: &DaemonRequest,
    json_output: bool,
) -> Result<CliOutput, DaemonClientError> {
    let bytes = encode_daemon_request(request)?;
    let mut reader = send_frame(daemon.connect().await?, &bytes).await?;
    let mut line = String::new();
    let mut had_error = false;
    loop {
        line.clear();
        let read = reader.read_line(&mut line).await?;
        if read == 0 {
            break;
        }
        let response: DaemonStreamResponse = serde_json::from_str(line.trim_end())?;
        if response.stream_end {
            break;
        }
        write_client_stream_response(json_output, &response)?;
        if let Some(error) = response.error {
            had_error = true;
            // A busy daemon hangs up after this line.
            if error.code == DAEMON_SERVER_BUSY_CODE {
                break;
            }
        }
    }

    Ok(CliOutput {
        code: if had_error { 1 } else { 0 },
        stdout: String::new(),
        stderr: String::new(),
    })
}

pub(crate) fn write_client_stream_response(
    json_output: bool,
    response: &DaemonStreamResponse,
) -> std::io::Result<()> {
    if json_output {
        let mut stdout = std::io::stdout().lock();
        serde_json::to_writer(&mut stdout, response)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
        return Ok(());
    }

    if let Some(error) = &response.error {
        let mut stderr = std::io::stderr().lock();
        writeln!(
            stderr,
            "error: {}",
            crate::terminal_safe_text(&error.message)
        )?;
        stderr.flush()?;
        return Ok(());
    }

    if let Some(result) = &response.result {
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{}", stream_result_plain(result))?;
        stdout.flush()?;
    }
    Ok(())
}

pub(crate) fn stream_result_plain(result: &serde_json::Value) -> String {
    match result.get("type").and_then(serde_json::Value::as_str) {
        Some("message") | Some("reaction") | Some("message_delete") | Some("media") => {
            let message = result.get("message").unwrap_or(&serde_json::Value::Null);
            let label = match result.get("type").and_then(serde_json::Value::as_str) {
                Some("reaction") => "reaction",
                Some("message_delete") => "message delete",
                Some("media") => "media",
                _ => "message",
            };
            format!(
                "{label} group={} from={}: {}",
                crate::terminal_safe_text(
                    message
                        .get("group_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("<unknown>")
                ),
                crate::terminal_safe_text(
                    message
                        .get("from")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("<unknown>")
                ),
                crate::terminal_safe_text(
                    message
                        .get("plaintext")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                )
            )
        }
        Some("timeline_subscription_ready") => {
            let group_id = result
                .get("group_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("<all>");
            format!(
                "timeline subscription ready group={}",
                crate::terminal_safe_text(group_id)
            )
        }
        Some("initial_timeline_page") | Some("timeline_updated") => {
            timeline_stream_page_plain(result)
        }
        Some("timeline_projection_updated") => timeline_projection_stream_plain(result),
        Some("notification_subscription_ready") => "notification subscription ready".to_owned(),
        Some("notification") => notification_stream_plain(result),
        _ => crate::terminal_safe_json_display(&result.to_string()),
    }
}

pub(crate) fn notification_stream_plain(result: &serde_json::Value) -> String {
    let notification = result
        .get("notification")
        .unwrap_or(&serde_json::Value::Null);
    let trigger = notification
        .get("trigger")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("<unknown>");
    let group_id = notification
        .get("group_id_hex")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("<unknown>");
    let sender = notification
        .get("sender")
        .and_then(|sender| sender.get("display_name"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            notification
                .get("sender")
                .and_then(|sender| sender.get("account_id_hex"))
                .and_then(serde_json::Value::as_str)
        })
        .unwrap_or("<unknown>");
    let preview = notification
        .get("preview_text")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    format!(
        "notification {} group={} from={}: {}",
        crate::terminal_safe_text(trigger),
        crate::terminal_safe_text(group_id),
        crate::terminal_safe_text(sender),
        crate::terminal_safe_text(preview)
    )
}

pub(crate) fn timeline_stream_page_plain(result: &serde_json::Value) -> String {
    let label = match result.get("type").and_then(serde_json::Value::as_str) {
        Some("initial_timeline_page") => "initial timeline page",
        Some("timeline_updated") => "timeline updated",
        _ => "timeline",
    };
    let has_more_before = result
        .get("has_more_before")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let has_more_after = result
        .get("has_more_after")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let messages = result
        .get("messages")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if messages.is_empty() {
        return format!(
            "{label} has_more_before={has_more_before} has_more_after={has_more_after}: no timeline messages"
        );
    }
    let body = messages
        .iter()
        .map(crate::commands::messages::timeline_message_plain)
        .collect::<Vec<_>>()
        .join("\n");
    format!("{label} has_more_before={has_more_before} has_more_after={has_more_after}\n{body}")
}

pub(crate) fn timeline_projection_stream_plain(result: &serde_json::Value) -> String {
    let group_id = result
        .get("group_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("<all>");
    let changes = result
        .get("changes")
        .and_then(serde_json::Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let chat_list_trigger = result
        .get("chat_list_trigger")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("SnapshotRefresh");
    format!(
        "timeline projection updated group={} changes={changes} chat_list_trigger={}",
        crate::terminal_safe_text(group_id),
        crate::terminal_safe_text(chat_list_trigger)
    )
}
